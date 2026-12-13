package sensorproof

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

const (
	proofDir       = "/run/vetomesh-sensor-proof"
	proofSocket    = proofDir + "/verify.sock"
	sensorPath     = "/run/tetragon/tetragon.sock"
	brokerCgroup   = "/system.slice/vetomesh-observe-worker-broker.service"
	recoveryCgroup = "/system.slice/vetomesh-observe-worker-offline-recovery.service"
	helperCgroup   = "/system.slice/vetomesh-observe-worker-sensor-proof.service"
)

type config struct {
	Version                string
	BrokerExecutableDigest string
	Sensor                 SensorPin
}

// Verify asks the installed helper to verify only the peer executable. The
// caller retains its sensor connection and continues to own the read RPC.
func Verify(ctx context.Context, sensor *net.UnixConn, pin SensorPin) error {
	if sensor == nil || !pin.valid() {
		return errProof
	}
	ctx, cancel := context.WithTimeout(ctx, proofBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	before, err := protectedSocket()
	if err != nil {
		return errProof
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", proofSocket)
	if err != nil {
		return errProof
	}
	defer conn.Close()
	ch := conn.(*net.UnixConn)
	if ch.SetDeadline(deadline) != nil {
		return errProof
	}
	peer, err := connPeer(ch, before.Uid)
	if err != nil {
		return errProof
	}
	defer peer.close()
	if peer.cgroup() != helperCgroup {
		return errProof
	}
	fds, err := sensorDescriptors(sensor, pin)
	if err != nil {
		return errProof
	}
	defer closeRights(fds)
	wire, rights := pin.packet(), unix.UnixRights(fds...)
	n, size, err := ch.WriteMsgUnix(wire, rights, nil)
	if err != nil || n != len(wire) || size != len(rights) || readReply(ch) != nil {
		return errProof
	}
	after, err := protectedSocket()
	if err != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Uid != after.Uid ||
		peer.cgroup() != helperCgroup || !pidfdAlive(fds[0]) || !sensorSocketCurrent(pin) || !currentStream(sensor) || ctx.Err() != nil {
		return errProof
	}
	return nil
}

// Serve runs the opt-in worker proof endpoint. Loading its configuration does
// not grant the helper any Kubernetes, CRI, or Tetragon RPC authority.
func Serve(ctx context.Context) error {
	uid := uint32(os.Geteuid())
	if uid == 0 {
		return errProof
	}
	raw, err := nodeinstall.Read("sensor-proof.json")
	if err != nil {
		return errProof
	}
	var cfg config
	if issues, err := kjson.UnmarshalStrict(raw, &cfg); err != nil || len(issues) != 0 ||
		cfg.Version != "v1alpha1" || !digest.MatchString(cfg.BrokerExecutableDigest) || !cfg.Sensor.valid() {
		return errProof
	}
	l, unlock, err := listen(uid)
	if err != nil {
		return errProof
	}
	defer unlock()
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	v := verifier{cfg: cfg}
	defer v.callerImage.close()
	defer v.sensor.close()
	for ctx.Err() == nil {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errProof
		}
		v.handle(ctx, conn)
	}
	return ctx.Err()
}

func proofDirectory() (unix.Stat_t, error) {
	var run, dir unix.Stat_t
	if unix.Lstat("/run", &run) != nil || run.Mode&unix.S_IFMT != unix.S_IFDIR || run.Uid != 0 || run.Mode&0022 != 0 ||
		unix.Lstat(proofDir, &dir) != nil || dir.Mode != unix.S_IFDIR|0700 || dir.Uid == 0 {
		return unix.Stat_t{}, errProof
	}
	return dir, nil
}

func protectedSocket() (unix.Stat_t, error) {
	dir, err := proofDirectory()
	var st unix.Stat_t
	if err != nil || unix.Lstat(proofSocket, &st) != nil || st.Mode != unix.S_IFSOCK|0600 || st.Uid != dir.Uid {
		return unix.Stat_t{}, errProof
	}
	return st, nil
}

func listen(uid uint32) (*net.UnixListener, func(), error) {
	dir, err := proofDirectory()
	if err != nil || dir.Uid != uid {
		return nil, nil, errProof
	}
	fd, err := unix.Open(proofDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, errProof
	}
	unlock := func() { _ = unix.Close(fd) }
	var opened unix.Stat_t
	if unix.Fstat(fd, &opened) != nil || opened.Dev != dir.Dev || opened.Ino != dir.Ino ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unlock()
		return nil, nil, errProof
	}
	if err := removeStale(); err != nil {
		unlock()
		return nil, nil, errProof
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: proofSocket, Net: "unixpacket"})
	if err != nil {
		unlock()
		return nil, nil, errProof
	}
	if os.Chmod(proofSocket, 0600) != nil {
		l.Close()
		unlock()
		return nil, nil, errProof
	}
	return l, unlock, nil
}

func removeStale() error {
	var old unix.Stat_t
	err := unix.Lstat(proofSocket, &old)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	checked, err := protectedSocket()
	if err != nil || old.Dev != checked.Dev || old.Ino != checked.Ino {
		return errProof
	}
	// The dedicated UID owns this directory. The caller holds its exclusive
	// listener lock, so no other instance can be bound at this path.
	return os.Remove(proofSocket)
}

type verifier struct {
	cfg                 config
	callerImage, sensor executable
}

func (v *verifier) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, proofBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	caller, err := connPeer(conn, 0)
	if err != nil {
		return
	}
	defer caller.close()
	cgroup := caller.cgroup()
	if !allowedCallerCgroup(cgroup) || !v.currentCaller(ctx, caller, cgroup) {
		return
	}
	verdict := handlePacket(ctx, conn, v.cfg.Sensor, v.verifySensor)
	if v.currentCaller(ctx, caller, cgroup) {
		_, _, _ = conn.WriteMsgUnix([]byte{verdict}, nil, nil)
	}
}

func allowedCallerCgroup(cgroup string) bool {
	return cgroup == brokerCgroup || cgroup == recoveryCgroup
}

func (v *verifier) currentCaller(ctx context.Context, caller process, cgroup string) bool {
	return caller.rootUID() && caller.cgroup() == cgroup &&
		v.callerImage.match(ctx, caller, v.cfg.BrokerExecutableDigest) == nil && caller.rootUID() && caller.cgroup() == cgroup
}

func (v *verifier) verifySensor(ctx context.Context, pidfd, socketfd int) error {
	pin := v.cfg.Sensor
	if !holdsSocket(socketfd, pin) {
		return errProof
	}
	pid, err := pidfdPID(pidfd)
	if err != nil {
		return errProof
	}
	peer, err := openProcess(pid, pidfd)
	if err != nil {
		return errProof
	}
	defer unix.Close(peer.proc)
	if !peer.rootUID() || !peer.inContainer(pin.ContainerID) || v.sensor.match(ctx, peer, pin.ExecutableDigest) != nil ||
		!peer.rootUID() || !peer.inContainer(pin.ContainerID) || !holdsSocket(socketfd, pin) || !peer.alive() {
		return errProof
	}
	return nil
}

func sensorDescriptors(conn *net.UnixConn, pin SensorPin) ([]int, error) {
	if !sensorSocketCurrent(pin) {
		return nil, errProof
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, errProof
	}
	pidfd, pid := -1, 0
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || cred.Uid != 0 || !connectedSensorStream(int(fd)) {
			return
		}
		received, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err == nil {
			pidfd, pid = received, int(cred.Pid)
		}
	}); err != nil || pidfd < 0 {
		if pidfd >= 0 {
			_ = unix.Close(pidfd)
		}
		return nil, errProof
	}
	identified, err := pidfdPID(pidfd)
	if err != nil || identified != pid {
		_ = unix.Close(pidfd)
		return nil, errProof
	}
	socketfd, err := unix.Open(sensorPath, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Close(pidfd)
		return nil, errProof
	}
	fds := []int{pidfd, socketfd}
	if !holdsSocket(socketfd, pin) {
		closeRights(fds)
		return nil, errProof
	}
	return fds, nil
}

func currentStream(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	current := false
	return raw.Control(func(fd uintptr) { current = connectedSensorStream(int(fd)) }) == nil && current
}

func connectedSensorStream(fd int) bool {
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_STREAM {
		return false
	}
	addr, err := unix.Getpeername(fd)
	peer, ok := addr.(*unix.SockaddrUnix)
	if err != nil || !ok || (!matchesSensorPeerName(peer.Name, sensorPath) && !matchesSensorPeerName(peer.Name, "/var/run/tetragon/tetragon.sock")) {
		return false
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}, 0)
	return err == nil && n == 0
}

func matchesSensorPeerName(name, published string) bool {
	if name == published {
		return true
	}
	// Linux reports Tetragon v1.8.0's original bind name after ListenWithRename.
	// MkdirTemp adds a canonical decimal uint32 directly after "-dir-".
	suffix, ok := strings.CutPrefix(name, published+"-dir-")
	if !ok {
		return false
	}
	number, ok := strings.CutSuffix(suffix, "/tetragon.sock")
	if !ok {
		return false
	}
	value, err := strconv.ParseUint(number, 10, 32)
	return err == nil && strconv.FormatUint(value, 10) == number
}

func sensorSocketCurrent(pin SensorPin) bool {
	var dir, sock unix.Stat_t
	return unix.Lstat("/run/tetragon", &dir) == nil && dir.Mode&unix.S_IFMT == unix.S_IFDIR && dir.Uid == 0 && dir.Mode&0022 == 0 &&
		unix.Lstat(sensorPath, &sock) == nil && sock.Mode&unix.S_IFMT == unix.S_IFSOCK && sock.Uid == 0 && sock.Mode&0002 == 0 &&
		sock.Dev == pin.SocketDevice && sock.Ino == pin.SocketInode
}

func holdsSocket(fd int, pin SensorPin) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var st unix.Stat_t
	return err == nil && flags&unix.O_PATH != 0 && unix.Fstat(fd, &st) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFSOCK && st.Uid == 0 && st.Mode&0002 == 0 &&
		st.Dev == pin.SocketDevice && st.Ino == pin.SocketInode
}
