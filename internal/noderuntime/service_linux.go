package noderuntime

import (
	"bytes"
	"context"

	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

var ErrReply = errors.New("broker returned a rejection")

const journalDir = "/var/lib/vetomesh/node-observe"
const socketDir = "/run/vetomesh"
const maxPacket = 160 << 10

var shaPattern = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

// OfflineRecovery reopens the existing durable journal after the primary
// broker has stopped. Root access and a separately signed recovery grant
// are both required. Exclusive flock prevents a second owner.
func OfflineRecovery(ctx context.Context, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errDenied
	}
	r, err := readOfflineRequest(in)
	if err != nil {
		return err
	}
	b, err := install(ctx)
	if err != nil {
		return err
	}
	defer b.store.Close()
	reply, err := b.execute(ctx, r, true, nil)
	if err != nil && reply.Status == "" {
		reply.Status = errorStatus(err)
	}
	if encErr := json.NewEncoder(out).Encode(reply); encErr != nil {
		return encErr
	}
	return err
}

func readOfflineRequest(in io.Reader) (Request, error) {
	var r Request
	wire, err := io.ReadAll(io.LimitReader(in, maxPacket+1))
	if err != nil || len(wire) > maxPacket {
		return r, errDenied
	}
	if issues, err := kjson.UnmarshalStrict(wire, &r); err != nil || len(issues) > 0 {
		return Request{}, errDenied
	}
	return r, nil
}

func nodeClock() (time.Time, int64, string, error) {
	boot, err := capabilities.LocalBootID()
	var ts unix.Timespec
	if err == nil {
		err = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	}
	return time.Now(), ts.Nano(), boot, err
}

func configuration() (Config, func() bool, error) {
	if os.Geteuid() != 0 {
		return Config{}, nil, errDenied
	}
	for _, parent := range []string{"/var", "/var/lib", "/var/lib/vetomesh", "/run"} {
		s, err := os.Lstat(parent)
		if err != nil || !s.IsDir() || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Mode().Perm()&0022 != 0 {
			return Config{}, nil, errDenied
		}
	}
	raw, err := nodeinstall.Read("node-runtime.json")
	if err != nil {
		return Config{}, nil, errDenied
	}
	c, err := decodeConfiguration(raw)
	if err != nil {
		return Config{}, nil, err
	}
	hash := sha256.Sum256(raw)
	return c, func() bool {
		now, err := nodeinstall.Read("node-runtime.json")
		return err == nil && sha256.Sum256(now) == hash
	}, nil
}

func decodeConfiguration(raw []byte) (Config, error) {
	var c Config
	issues, err := kjson.UnmarshalStrict(raw, &c)
	if err != nil || len(issues) != 0 || c.Version != "v1alpha1" || c.Tenant == "" || c.ClusterUID == "" ||
		!shaPattern.MatchString(c.ReleaseDigest) || c.PrimaryUID == 0 || c.RecoveryUID == 0 || c.PrimaryUID == c.RecoveryUID ||
		!signatures.ValidEd25519Key(c.PrimaryKey) || !signatures.ValidEd25519Key(c.RecoveryKey) || bytes.Equal(c.PrimaryKey, c.RecoveryKey) ||
		!tetragon.ValidObservationTarget(c.Enrollment.Owner, c.Enrollment.NodeUID, c.Enrollment.BootID, c.Enrollment.PodUID, c.Enrollment.ContainerID) {
		return Config{}, errDenied
	}
	if pins := c.Enrollment.WorkerGuards; pins != nil && (bytes.Equal(pins.PublicKey, c.PrimaryKey) || bytes.Equal(pins.PublicKey, c.RecoveryKey)) {
		return Config{}, errDenied
	}
	return c, nil
}

// Construct the exact adapter only for backend work. Suppression can be
// recorded without a running sensor or Kubernetes control plane.
type installedBackend struct {
	tetragon.Enrollment
	workerRead tetragon.WorkerPolicyReader
	withdrawal bool
}

func installedObservationBackend(c Config) (installedBackend, error) {
	b := installedBackend{Enrollment: c.Enrollment}
	if err := c.Enrollment.Validate(); err != nil {
		return b, err
	}
	if c.Enrollment.Worker != nil {
		if c.SensorIdentity == nil {
			return b, errDenied
		}
		reader, err := c.SensorIdentity.WorkerPolicyReader(c.Enrollment, c.Tenant, c.ClusterUID)
		if err != nil {
			return b, err
		}
		b.workerRead = reader
	}
	return b, nil
}

func (b installedBackend) independentWithdrawal() journal.ObservationBackend {
	b.withdrawal = true
	return b
}

func (b installedBackend) open() (*tetragon.Observation, error) {
	if b.withdrawal {
		return tetragon.NewObservationForWithdrawal(b.Enrollment, b.workerRead)
	}
	if b.Enrollment.Worker != nil {
		return tetragon.NewWorkerObservation(b.Enrollment, b.workerRead)
	}
	return tetragon.NewObservation(b.Enrollment)
}

func (b installedBackend) Inspect(ctx context.Context) (string, error) {
	a, e := b.open()
	if e != nil {
		return "", e
	}
	return a.Inspect(ctx)
}
func (b installedBackend) Create(ctx context.Context, f func() error) (string, error) {
	a, e := b.open()
	if e != nil {
		return "", e
	}
	return a.Create(ctx, f)
}
func (b installedBackend) Remove(ctx context.Context, uid string, f func() error) error {
	a, e := b.open()
	if e != nil {
		return e
	}
	return a.Remove(ctx, uid, f)
}

func install(ctx context.Context) (*broker, error) {
	c, current, err := configuration()
	if err != nil {
		return nil, err
	}
	b, err := newInstalledBroker(ctx, c, current)
	if err != nil {
		return nil, err
	}
	if err := b.openJournal(journalDir); err != nil {
		return nil, err
	}
	b.openBindingReader, b.prepare = installedBindingAgent, prepareInstalledPlan
	return b, nil
}

func newInstalledBroker(ctx context.Context, c Config, current func() bool) (*broker, error) {
	backend, err := installedObservationBackend(c)
	if err != nil {
		return nil, err
	}
	return &broker{cfg: c, installed: current, backend: backend, clock: nodeClock, lifetime: ctx}, nil
}

func (b *broker) openJournal(dir string) error {
	d, err := journal.OpenDurable(dir, b.cfg.Binding)
	if err != nil {
		return err
	}
	b.store = d
	return nil
}

// Initialize is an explicit one-time local provisioning action. The journal
// owns its empty private directory and will refuse to replace prior state.
func Initialize() error {
	c, _, err := configuration()
	if err != nil {
		return err
	}
	if _, err := installedObservationBackend(c); err != nil {
		return err
	}
	d, err := journal.CreateDurable(journalDir, c.Binding, c.InitialGeneration, c.InitialFence, c.InitialRecovery)
	if err != nil {
		return err
	}
	return d.Close()
}

func socketPath(recovery bool) string {
	if recovery {
		return filepath.Join(socketDir, "node-recovery.sock")
	}
	return filepath.Join(socketDir, "node-broker.sock")
}

func listenSocket(path string, uid uint32) (*net.UnixListener, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errDenied
	}
	if old, err := os.Lstat(path); err == nil {
		if old.Mode()&os.ModeSocket == 0 || old.Sys().(*syscall.Stat_t).Uid != uid {
			return nil, errDenied
		}
		// The journal lock is exclusive. Remove only a refused, previously
		// owned socket in the root-owned directory after an unclean exit.
		conn, err := net.DialTimeout("unixpacket", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errDenied
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, errDenied
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err == nil {
		err = os.Chown(path, int(uid), -1)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var u *unix.Ucred
	var opErr error
	err = raw.Control(func(fd uintptr) { u, opErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || opErr != nil || u == nil {
		return 0, errDenied
	}
	return u.Uid, nil
}

func packet(c *net.UnixConn) ([]byte, error) {
	b := make([]byte, maxPacket)
	n, _, flags, _, err := c.ReadMsgUnix(b, nil)
	if err != nil {
		return nil, err
	}
	if n == 0 || flags&unix.MSG_TRUNC != 0 {
		return nil, errDenied
	}
	return b[:n], nil
}

func errorStatus(err error) string {
	switch {
	case errors.Is(err, errWrongBoot):
		return "TARGET_CHANGED"
	case errors.Is(err, journal.ErrClock):
		return "CLOCK_UNTRUSTED"
	case errors.Is(err, journal.ErrExpired):
		return "ENFORCEMENT_EXPIRED"
	case errors.Is(err, journal.ErrStaleRecovery):
		return "RECOVERY_SUPPRESSED"
	case errors.Is(err, journal.ErrStaleFence):
		return "STALE_FENCE"
	case errors.Is(err, journal.ErrGenerationConflict):
		return "GENERATION_CONFLICT"
	case errors.Is(err, journal.ErrConflict):
		return "CONFLICT"
	case errors.Is(err, journal.ErrNotFound):
		return "TRANSACTION_NOT_FOUND"
	case errors.Is(err, journal.ErrReconcile):
		return "RECONCILIATION_REQUIRED"
	case errors.Is(err, errDenied):
		return "PERMISSION_DENIED"
	default:
		return "UNAVAILABLE"
	}
}

func (b *broker) serveConn(ctx context.Context, c *net.UnixConn, uid uint32, recovery bool) {
	defer c.Close()
	deadline := time.Now().Add(30 * time.Second)
	if c.SetDeadline(deadline) != nil {
		return
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	send := func(v Reply) error {
		wire, err := json.Marshal(v)
		if err != nil || len(wire) > maxPacket {
			return errDenied
		}
		_, err = c.Write(wire)
		return err
	}
	id, err := peerUID(c)
	if err != nil || id != uid {
		// Drain a single opaque packet so the Unix peer can receive the rejection before close.
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = packet(c)
		_ = send(Reply{Status: "PERMISSION_DENIED"})
		return
	}
	wire, err := packet(c)
	if err != nil {
		return
	}
	var r Request
	if issues, err := kjson.UnmarshalStrict(wire, &r); err != nil || len(issues) > 0 {
		_ = send(Reply{Status: "INVALID_ARGUMENT"})
		return
	}
	reply, err := b.execute(ctx, r, recovery, send)
	if err != nil && reply.Status == "" {
		reply.Status = errorStatus(err)
	}
	_ = send(reply)
}

// Serve runs a separate authenticated endpoint for the scoped recovery key.
func Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	b, err := install(ctx)
	if err != nil {
		return err
	}
	defer b.store.Close()
	if identity := b.cfg.SensorIdentity; identity != nil {
		l, err := listenSensorIdentity(b.cfg, *identity)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sensor identity read endpoint unavailable")
		} else {
			done := make(chan struct{})
			go func() {
				defer close(done)
				identity.Serve(ctx, l, b.cfg.Enrollment, b.installed)
			}()
			defer func() {
				cancel()
				l.Close()
				<-done
			}()
		}
	}
	return b.serveEndpoints(ctx, cancel, listenSocket)
}

func listenSensorIdentity(cfg Config, identity observation.BrokerSensorIdentity) (*net.UnixListener, error) {
	if !identity.Valid(cfg.Enrollment, cfg.Tenant, cfg.ClusterUID) ||
		identity.CapabilityUID == cfg.PrimaryUID || identity.CapabilityUID == cfg.RecoveryUID {
		return nil, errDenied
	}
	path := observation.BrokerSensorIdentityPath
	parent, err := os.Lstat(socketDir)
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || parent.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errDenied
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0750 {
		return nil, errDenied
	}
	id := dir.Sys().(*syscall.Stat_t)
	if id.Uid != 0 || id.Gid != identity.CapabilityGID {
		return nil, errDenied
	}
	l, err := listenSocket(path, 0)
	if err != nil {
		return nil, err
	}
	if err = os.Chown(path, 0, int(identity.CapabilityGID)); err == nil {
		err = os.Chmod(path, 0660)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (b *broker) serveEndpoints(ctx context.Context, cancel context.CancelFunc, open func(string, uint32) (*net.UnixListener, error)) error {
	var listeners []*net.UnixListener
	var clients sync.WaitGroup
	defer func() {
		cancel()
		for _, l := range listeners {
			l.Close()
		}
		clients.Wait()
	}()
	uids := []uint32{b.cfg.PrimaryUID, b.cfg.RecoveryUID}
	// A connection can queue on the first socket during startup, but
	// neither role can dispatch until both independently scoped sockets exist.
	for index, uid := range uids {
		l, err := open(socketPath(index == 1), uid)
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
	}
	failed := make(chan error, len(listeners))
	for index, l := range listeners {
		uid, recovery := uids[index], index == 1
		clients.Go(func() {
			slots := make(chan struct{}, 4)
			for {
				c, err := l.AcceptUnix()
				if err != nil {
					failed <- err
					return
				}
				select {
				case slots <- struct{}{}:
					clients.Go(func() {
						defer func() { <-slots }()
						stop := context.AfterFunc(ctx, func() { c.Close() })
						defer stop()
						b.serveConn(ctx, c, uid, recovery)
					})
				default:
					c.Close()
				}
			}
		})
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-failed:
		return err
	}
}

// Exchange sends one bounded request to a root-authenticated local broker.
func Exchange(ctx context.Context, recovery bool, in io.Reader, out io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, maxPacket+1))
	if err != nil || len(data) > maxPacket {
		return errDenied
	}
	return exchangePackets(ctx, socketPath(recovery), 0, data, nil, func(wire []byte, _ Reply) error {
		_, err := out.Write(append(wire, '\n'))
		return err
	})
}

func exchangePackets(ctx context.Context, path string, serverUID uint32, data []byte, beforeSend func() error, receive func([]byte, Reply) error) error {
	if len(data) > maxPacket {
		return errDenied
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "unixpacket", path)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	c := conn.(*net.UnixConn)
	if uid, err := peerUID(c); err != nil || uid != serverUID {
		return errDenied
	}
	if err = c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if beforeSend != nil {
		if err := beforeSend(); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err = c.Write(data); err != nil {
		return err
	}
	for {
		wire, err := packet(c)
		if err != nil {
			return err
		}
		var reply Reply
		if json.Unmarshal(wire, &reply) != nil {
			return errDenied
		}
		if err = receive(wire, reply); err != nil {
			return err
		}
		switch reply.Status {
		case "WAITING_FOR_RUNTIME":
			continue
		case "OWNED_OBSERVATION_PRESENT", "OWNED_OBSERVATION_ABSENT", "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN", "OBSERVATION_PROPOSED", "RECOVERY_EPOCH_RECORDED", "FENCE_RECORDED", "CREATE_ABANDONED":
			return nil
		default:
			return ErrReply
		}
	}
}
