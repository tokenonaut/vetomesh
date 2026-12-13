package observation

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

// The vm34/vm37 reviewed image index and its independently recorded linux/amd64 manifest.
const (
	sensorIndexImage    = "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
	sensorSocket        = "/run/tetragon/tetragon.sock"
	serverVersionMethod = "/tetragon.FineGuidanceSensors/GetVersion"
)

type registrySensorEnrollment struct {
	PodName, PodUID, ContainerID, ExecutableDigest string
	SocketDevice, SocketInode                      uint64
}

// Owned by one pending frame until it has been sent or discarded.
type sensorProof struct {
	version    string
	validUntil time.Time
	current    func() bool
	close      func()
}

type sensorVersionRead func(context.Context, registrySensorEnrollment) (*sensorProof, error)

func (e registrySensorEnrollment) podRevision(get func(string, any) error, worker *tetragon.WorkerProfile) string {
	namespace, node, declaredImage, runtimeImage := "kube-system", "vm37-node", sensorIndexImage, sensorAMD64Image
	if worker != nil {
		namespace, node, declaredImage, runtimeImage = worker.SensorNamespace, worker.NodeName, worker.SensorImage, worker.SensorImage
	}
	path := "/api/v1/namespaces/" + namespace + "/pods/" + e.PodName
	var p registryPod
	if get(path, &p) != nil || p.Kind != "Pod" || p.APIVersion != "v1" || p.Meta.Namespace != namespace || p.Meta.Name != e.PodName ||
		string(p.Meta.UID) != e.PodUID || p.Meta.DeletionTimestamp != nil || !exactToken(p.Meta.ResourceVersion) || p.Spec.Node != node || p.Status.Phase != "Running" {
		return ""
	}
	declared, running := 0, 0
	for _, c := range p.Spec.Containers {
		if c.Name == "tetragon" {
			if c.Image != declaredImage && c.Image != runtimeImage {
				return ""
			}
			declared++
		}
	}
	for _, c := range p.Status.Containers {
		if c.Name == "tetragon" {
			image := strings.TrimPrefix(c.Image, "docker-pullable://")
			state, ok := c.State["running"].(map[string]any)
			matchesImage := image == runtimeImage
			if worker != nil {
				matchesImage = worker.MatchesSensorImage(c.Image)
			}
			if !ok || state == nil || len(c.State) != 1 || !c.Ready || c.ID != e.ContainerID || !matchesImage {
				return ""
			}
			running++
		}
	}
	if declared != 1 || running != 1 {
		return ""
	}
	return p.Meta.ResourceVersion
}

func (e registrySensorEnrollment) measure(ctx context.Context, get func(string, any) error, version sensorVersionRead, worker *tetragon.WorkerProfile) (*RegistrySensor, *sensorProof) {
	if !validSensorIdentity(e.PodName, e.PodUID, e.ContainerID) || e.SocketInode == 0 || !capabilityDigest.MatchString(e.ExecutableDigest) {
		return nil, nil
	}
	before := e.podRevision(get, worker)
	if before == "" {
		return nil, nil
	}
	p, err := version(ctx, e)
	if err != nil {
		return nil, nil
	}
	if !approvedSensorVersion(p.version) || before != e.podRevision(get, worker) || !p.current() {
		p.close()
		return nil, nil
	}
	return &RegistrySensor{Name: "tetragon", Version: p.version, PodName: e.PodName, PodUID: e.PodUID, ContainerID: e.ContainerID, PodRevision: before}, p
}

func sensorSocketCurrent(path string, e registrySensorEnrollment) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if dir == "/" {
			break
		}
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0002 != 0 {
		return false
	}
	id := st.Sys().(*syscall.Stat_t)
	return id.Uid == 0 && uint64(id.Dev) == e.SocketDevice && id.Ino == e.SocketInode
}

func peerProcess(c *net.UnixConn) (*unix.Ucred, int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, -1, err
	}
	var peer *unix.Ucred
	var e error
	pidfd := -1
	err = raw.Control(func(fd uintptr) {
		peer, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e == nil && peer.Pid > 0 {
			var received int
			received, e = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
			if e == nil {
				pidfd = received
			}
		}
	})
	if err != nil || e != nil || pidfd < 0 {
		if pidfd >= 0 {
			unix.Close(pidfd)
		}
		return nil, -1, errScope
	}
	return peer, pidfd, nil
}

func sensorProcessCurrent(peer *unix.Ucred, pidfd int, cid string) bool {
	if peer.Uid != 0 || peer.Pid <= 0 {
		return false
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/cgroup", peer.Pid), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(raw) > 64<<10 {
		return false
	}
	id := strings.TrimPrefix(cid, "containerd://")
	member := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && filepath.IsAbs(fields[2]) {
			base := filepath.Base(fields[2])
			if base == id || base == "cri-containerd-"+id+".scope" {
				member = true
			}
		}
	}
	// The pidfd belongs to the socket peer, even if a numeric PID is reused.
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
	return member && err == nil && n == 0
}

// Keep the kernel proc directory and the actual running executable open across
// the observation. The procfs magic link must be followed to identify the file.
type sensorExecutable struct {
	proc, file *os.File
	id         unix.Stat_t
}

func (e *sensorExecutable) Close() {
	e.file.Close()
	e.proc.Close()
}

func (e *sensorExecutable) current() bool {
	var st unix.Stat_t
	return unix.Fstatat(int(e.proc.Fd()), "exe", &st, 0) == nil &&
		st.Ino == e.id.Ino && st.Dev == e.id.Dev && st.Ctim == e.id.Ctim && st.Size == e.id.Size
}

func openSensorExecutable(ctx context.Context, pid int32, want string) (*sensorExecutable, error) {
	if !capabilityDigest.MatchString(want) || pid <= 0 {
		return nil, errScope
	}
	proc, err := os.OpenFile(fmt.Sprintf("/proc/%d", pid), os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(proc.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		proc.Close()
		return nil, errScope
	}
	fd, err := unix.Openat(int(proc.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		proc.Close()
		return nil, err
	}
	e := &sensorExecutable{proc: proc, file: os.NewFile(uintptr(fd), "peer-executable")}
	if unix.Fstat(fd, &e.id) != nil || e.id.Mode&unix.S_IFMT != unix.S_IFREG || e.id.Size <= 0 || e.id.Size > 512<<20 {
		e.Close()
		return nil, errScope
	}
	h := sha256.New()
	for left := e.id.Size; left > 0; {
		if ctx.Err() != nil {
			e.Close()
			return nil, ctx.Err()
		}
		n, err := io.CopyN(h, e.file, min(left, 1<<20))
		if err != nil {
			e.Close()
			return nil, err
		}
		left -= n
	}
	if fmt.Sprintf("sha256:%x", h.Sum(nil)) != want || !e.current() || ctx.Err() != nil {
		e.Close()
		return nil, errScope
	}
	return e, nil
}

func localSensorVersion(ctx context.Context, e registrySensorEnrollment) (*sensorProof, error) {
	return openSensorVersion(ctx, e, sensorSocket, sensorSocketCurrent, sensorProcessCurrent)
}

func openSensorVersion(ctx context.Context, e registrySensorEnrollment, path string, socketCurrent func(string, registrySensorEnrollment) bool, processCurrent func(*unix.Ucred, int, string) bool) (*sensorProof, error) {
	return openSensorVersionVerified(ctx, e, path, socketCurrent, processCurrent, nil)
}

type sensorExecVerifier func(context.Context, *net.UnixConn) error

func openSensorVersionVerified(ctx context.Context, e registrySensorEnrollment, path string, socketCurrent func(string, registrySensorEnrollment) bool, processCurrent func(*unix.Ucred, int, string) bool, verify sensorExecVerifier) (*sensorProof, error) {
	peer, err := openSensorPeer(ctx, e, path, socketCurrent, processCurrent, verify)
	if err != nil {
		return nil, err
	}
	v, stop, err := readDaemonVersion(ctx, peer.conn)
	if err != nil || !peer.current(ctx) {
		if stop != nil {
			stop()
		}
		peer.close()
		if err != nil {
			return nil, err
		}
		return nil, errScope
	}
	return &sensorProof{version: v, current: func() bool {
		if verify == nil {
			return peer.current(context.Background())
		}
		// The measurement acquisition context ends before the receipt does.
		// The bridge separately bounds the retained connection lifetime.
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
		defer cancel()
		return peer.current(check)
	}, close: func() {
		stop()
		peer.close()
	}}, nil
}

type sensorPeer struct {
	conn    net.Conn
	current func(context.Context) bool
	close   func()
}

func readEnrolledWorkerPolicies(ctx context.Context, e registrySensorEnrollment, path string, socketCurrent func(string, registrySensorEnrollment) bool, processCurrent func(*unix.Ucred, int, string) bool, verify sensorExecVerifier) ([]tetragon.SensorPolicy, error) {
	peer, err := openSensorPeer(ctx, e, path, socketCurrent, processCurrent, verify)
	if err != nil {
		return nil, err
	}
	defer peer.close()
	list, stop, err := readDaemonPolicies(ctx, peer.conn)
	if stop != nil {
		defer stop()
	}
	if err != nil {
		return nil, err
	}
	if !peer.current(ctx) {
		return nil, errScope
	}
	return list, nil
}

func openSensorPeer(ctx context.Context, e registrySensorEnrollment, path string, socketCurrent func(string, registrySensorEnrollment) bool, processCurrent func(*unix.Ucred, int, string) bool, verify sensorExecVerifier) (_ *sensorPeer, err error) {
	if !socketCurrent(path, e) {
		return nil, errScope
	}
	// Hold the named socket inode even if the daemon unlinks or replaces it.
	sock, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	var exe *sensorExecutable
	pidfd := -1
	closePeer := func() {
		if conn != nil {
			conn.Close()
		}
		if exe != nil {
			exe.Close()
		}
		if pidfd >= 0 {
			unix.Close(pidfd)
		}
		unix.Close(sock)
	}
	defer func() {
		if err != nil {
			closePeer()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(sock, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Dev != e.SocketDevice || st.Ino != e.SocketInode {
		return nil, errScope
	}
	conn, err = (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	u := conn.(*net.UnixConn)
	peer, pidfd, err := peerProcess(u)
	if err != nil {
		return nil, err
	}
	if !processCurrent(peer, pidfd, e.ContainerID) {
		return nil, errScope
	}
	if verify == nil {
		exe, err = openSensorExecutable(ctx, peer.Pid, e.ExecutableDigest)
		if err != nil {
			return nil, err
		}
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return nil, err
	}
	localCurrent := func() bool {
		connected := false
		if err := raw.Control(func(fd uintptr) {
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
			n, err := unix.Poll(poll, 0)
			connected = err == nil && n == 0
		}); err != nil || !connected {
			return false
		}
		return socketCurrent(path, e) && processCurrent(peer, pidfd, e.ContainerID)
	}
	current := func(check context.Context) bool {
		if check.Err() != nil || !localCurrent() {
			return false
		}
		if verify == nil {
			return exe.current()
		}
		return verify(check, u) == nil && check.Err() == nil && localCurrent()
	}
	if !current(ctx) {
		return nil, errScope
	}
	return &sensorPeer{conn: conn, current: current, close: closePeer}, nil
}

// Tetragon v1.8.0 sensors.proto defines an empty request and a single string
// (field 1). Accept exactly that bounded encoding, including one field only.
type versionWire struct{}

func (versionWire) Name() string { return "proto" }
func (versionWire) Marshal(v any) ([]byte, error) {
	if _, ok := v.(struct{}); !ok {
		return nil, errScope
	}
	return nil, nil
}
func (versionWire) Unmarshal(b []byte, dst any) error {
	out, ok := dst.(*string)
	if !ok {
		return errScope
	}
	num, typ, n := protowire.ConsumeTag(b)
	if n != 1 || num != 1 || typ != protowire.BytesType {
		return errScope
	}
	v, m := protowire.ConsumeString(b[n:])
	if m < 0 || m != len(b)-n || !approvedSensorVersion(v) {
		return errScope
	}
	*out = v
	return nil
}
func readDaemonVersion(ctx context.Context, c net.Conn) (string, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	client, err := singleSensorClient(c)
	if err != nil {
		return "", nil, err
	}
	var v string
	err = client.Invoke(ctx, serverVersionMethod, struct{}{}, &v, grpc.ForceCodec(versionWire{}), grpc.MaxCallRecvMsgSize(128), grpc.MaxCallSendMsgSize(16))
	if err != nil {
		client.Close()
		return "", nil, err
	}
	return v, func() { client.Close() }, nil
}

func singleSensorClient(c net.Conn) (*grpc.ClientConn, error) {
	var used atomic.Bool
	return grpc.NewClient("passthrough:///enrolled-tetragon", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableRetry(), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			if !used.CompareAndSwap(false, true) {
				return nil, errScope
			}
			return c, nil
		}))
}
