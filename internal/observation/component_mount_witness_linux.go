package observation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"golang.org/x/sys/unix"
)

type mappedComponentEnrollment struct {
	MountRoot     string `json:"mountRoot"`
	Member        string `json:"member"`
	ImageDigest   string `json:"imageDigest"`
	WitnessSocket string `json:"witnessSocket"`
}

func (m mappedComponentEnrollment) valid() bool {
	return validMountPath(m.MountRoot, m.Member) && capabilityDigest.MatchString(m.ImageDigest) && m.WitnessSocket != ""
}

type componentMountWitnessEnrollment struct {
	Version            string `json:"version"`
	ReaderUID          uint32 `json:"readerUid"`
	ReaderGID          uint32 `json:"readerGid"`
	Socket             string `json:"socket"`
	ReaderConfigDigest string `json:"readerConfigDigest"`
	MountRoot          string `json:"mountRoot"`
	Member             string `json:"member"`
	ImageDigest        string `json:"imageDigest"`
	DiskSequence       uint64 `json:"diskSequence"`
	LeasePath          string `json:"leasePath"`
}

type mountWitnessChallenge struct {
	Phase        string `json:"phase"`
	Nonce        string `json:"nonce"`
	ConfigDigest string `json:"configDigest"`
}

type mountWitnessEvidence struct {
	Root         mountObject `json:"root"`
	Member       mountObject `json:"member"`
	BootID       string      `json:"bootId"`
	ConfigDigest string      `json:"configDigest"`
	ImageDigest  string      `json:"imageDigest"`
	MemberDigest string      `json:"memberDigest"`
	DiskSequence uint64      `json:"diskSequence"`
	ObservedAt   time.Time   `json:"observedAt"`
	ExpiresAt    time.Time   `json:"expiresAt"`
	BootExpires  int64       `json:"bootExpiresNs"`
	TimeNSDevice uint64      `json:"timeNsDevice"`
	TimeNSInode  uint64      `json:"timeNsInode"`
}

type mountWitnessReply struct {
	Challenge mountWitnessChallenge `json:"challenge"`
	Evidence  mountWitnessEvidence  `json:"evidence"`
}

var errMountWitness = errors.New("component mount witness unavailable")

// ServeComponentMountWitness measures one administrator-enrolled sealed
// SquashFS mount for one nonroot reader over an authenticated local connection.
// The supplied descriptor is a sealed regular file. It never leaves this process.
func ServeComponentMountWitness(ctx context.Context, path string, imageFD, leaseFD int) error {
	var e componentMountWitnessEnrollment
	b, err := readPrivateEnrollment(path, true)
	if os.Geteuid() != 0 || imageFD < 3 || leaseFD < 3 || leaseFD == imageFD || err != nil || !componentJSON(b, &e, true) ||
		e.Version != "v1alpha1" || e.ReaderUID == 0 || e.ReaderGID == 0 || e.DiskSequence == 0 ||
		!scopedSocketParents(e.Socket, true) || !validMountPath(e.MountRoot, e.Member) ||
		!capabilityDigest.MatchString(e.ReaderConfigDigest) || !capabilityDigest.MatchString(e.ImageDigest) {
		return errMountWitness
	}
	image := os.NewFile(uintptr(imageFD), "enrolled-squashfs-image")
	if image == nil {
		return errMountWitness
	}
	defer image.Close()
	unix.CloseOnExec(imageFD)
	imageID, ok := sealedComponentImage(image)
	if !ok {
		return errMountWitness
	}
	lease, err := openComponentMountLease(leaseFD, e.LeasePath)
	if err != nil {
		return errMountWitness
	}
	defer lease.file.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	server, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: e.Socket, Net: "unixpacket"})
	if err != nil {
		return errMountWitness
	}
	server.SetUnlinkOnClose(false)
	defer server.Close()
	socket, err := os.Lstat(e.Socket)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		return errMountWitness
	}
	socketCurrent := func() bool {
		current, err := os.Lstat(e.Socket)
		return err == nil && os.SameFile(socket, current)
	}
	defer func() {
		if socketCurrent() {
			_ = os.Remove(e.Socket)
		}
	}()
	if os.Chown(e.Socket, 0, int(e.ReaderGID)) != nil || os.Chmod(e.Socket, 0660) != nil || !socketCurrent() {
		return errMountWitness
	}
	enrollmentCurrent := func() bool {
		current, err := readPrivateEnrollment(path, true)
		return err == nil && bytes.Equal(b, current) && socketCurrent() && lease.current()
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	for range 16 {
		c, err := server.AcceptUnix()
		if err != nil {
			return errMountWitness
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		var first mountWitnessChallenge
		if !enrollmentCurrent() || !markerCRIPeer(c, e.ReaderUID) || !readMountWitnessPacket(c, &first) ||
			!first.valid("measure", e.ReaderConfigDigest) {
			c.Close()
			continue
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		return e.measure(ctx, c, image, imageID, first, enrollmentCurrent)
	}
	return errMountWitness
}

func (e componentMountWitnessEnrollment) measure(ctx context.Context, c *net.UnixConn, image *os.File, imageID unix.Stat_t,
	first mountWitnessChallenge, socketCurrent func() bool) error {
	start := time.Now()
	bootStart := mountBootTime()
	_ = c.SetDeadline(start.Add(componentWindow))
	ctx, cancel := context.WithDeadline(ctx, start.Add(componentWindow))
	defer cancel()
	boot, err := capabilities.LocalBootID()
	nsDev, nsIno := mountTimeNamespace()
	if err != nil || bootStart == 0 || nsIno == 0 {
		return errMountWitness
	}
	m, err := openComponentMount(e.MountRoot, e.Member)
	if err != nil {
		return errMountWitness
	}
	defer m.close()
	loop, err := openComponentLoop(m.rootID.Device)
	if err != nil {
		return errMountWitness
	}
	defer loop.file.Close()
	current := func() bool {
		stat, sealed := sealedComponentImage(image)
		return sealed && sameBackingExecutable(imageID, stat) && loop.current(stat) &&
			m.current(e.DiskSequence) && socketCurrent()
	}
	if !current() {
		return errMountWitness
	}
	imageDigest, err := hashComponentFile(ctx, image, imageID.Size)
	if err != nil || imageDigest != e.ImageDigest {
		return errMountWitness
	}
	memberDigest, err := hashComponentFile(ctx, m.member, m.memberSize)
	proof := mountWitnessEvidence{
		Root: m.rootID, Member: m.memberID, BootID: boot, ConfigDigest: e.ReaderConfigDigest, ImageDigest: imageDigest,
		MemberDigest: memberDigest, DiskSequence: e.DiskSequence, ObservedAt: start.UTC(), ExpiresAt: start.UTC().Add(componentWindow),
		BootExpires: bootStart + int64(componentWindow), TimeNSDevice: nsDev, TimeNSInode: nsIno,
	}
	if err != nil || !current() || !proof.fresh() || !writeMountWitnessPacket(c, mountWitnessReply{first, proof}) {
		return errMountWitness
	}
	var last mountWitnessChallenge
	if !readMountWitnessPacket(c, &last) || !last.valid("confirm", e.ReaderConfigDigest) || last.Nonce == first.Nonce ||
		!proof.fresh() || !current() {
		return errMountWitness
	}
	currentBoot, err := capabilities.LocalBootID()
	if err != nil || currentBoot != boot || !proof.fresh() || !writeMountWitnessPacket(c, mountWitnessReply{last, proof}) {
		return errMountWitness
	}
	return nil
}

type componentLoop struct {
	file *os.File
	node unix.Stat_t
}

func openComponentLoop(device uint64) (*componentLoop, error) {
	if unix.Major(device) != 7 {
		return nil, errMountWitness
	}
	p := fmt.Sprintf("/dev/loop%d", unix.Minor(device))
	if !scopedSocketParents(p, true) {
		return nil, errMountWitness
	}
	pinned, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errMountWitness
	}
	defer unix.Close(pinned)
	var expected, actual unix.Stat_t
	if unix.Fstat(pinned, &expected) != nil || !componentLoopNode(expected, device) {
		return nil, errMountWitness
	}
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", pinned), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errMountWitness
	}
	if unix.Fstat(fd, &actual) != nil || !componentLoopNode(actual, device) || actual.Dev != expected.Dev || actual.Ino != expected.Ino {
		unix.Close(fd)
		return nil, errMountWitness
	}
	return &componentLoop{os.NewFile(uintptr(fd), p), actual}, nil
}

func componentLoopNode(st unix.Stat_t, device uint64) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFBLK && st.Mode&0077 == 0 && st.Uid == 0 && st.Rdev == device
}

func (l *componentLoop) current(image unix.Stat_t) bool {
	device := l.node.Rdev
	fd := int(l.file.Fd())
	var held, path unix.Stat_t
	if unix.Fstat(fd, &held) != nil || unix.Lstat(l.file.Name(), &path) != nil {
		return false
	}
	for _, current := range []unix.Stat_t{held, path} {
		if !componentLoopNode(current, device) || current.Dev != l.node.Dev || current.Ino != l.node.Ino || current.Ctim != l.node.Ctim {
			return false
		}
	}
	info, err := unix.IoctlLoopGetStatus64(fd)
	return err == nil && info.Device == image.Dev && info.Inode == image.Ino &&
		info.Number == unix.Minor(device) && info.Offset == 0 && info.Sizelimit == 0 &&
		info.Flags&unix.LO_FLAGS_READ_ONLY != 0 && info.Flags&^(uint32(unix.LO_FLAGS_READ_ONLY|unix.LO_FLAGS_AUTOCLEAR)) == 0
}

func sealedComponentImage(image *os.File) (st unix.Stat_t, ok bool) {
	fd := image.Fd()
	mode, modeErr := unix.FcntlInt(fd, unix.F_GETFL, 0)
	seals, sealsErr := unix.FcntlInt(fd, unix.F_GET_SEALS, 0)
	ok = modeErr == nil && mode&unix.O_ACCMODE == unix.O_RDONLY &&
		sealsErr == nil && seals&componentSeals == componentSeals &&
		unix.Fstat(int(fd), &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size > 0 && st.Size <= componentImageLimit
	return st, ok
}

func mountBootTime() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return ts.Nano()
}

func mountTimeNamespace() (uint64, uint64) {
	f, err := os.Open("/proc/self/ns/time")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var st unix.Stat_t
	if !componentFilesystem(f, unix.NSFS_MAGIC) || unix.Fstat(int(f.Fd()), &st) != nil {
		return 0, 0
	}
	return st.Dev, st.Ino
}

func (p mountWitnessEvidence) fresh() bool {
	now := time.Now().UTC()
	boot := mountBootTime()
	dev, ino := mountTimeNamespace()
	return ino != 0 && dev == p.TimeNSDevice && ino == p.TimeNSInode &&
		boot > 0 && boot < p.BootExpires && !now.Before(p.ObservedAt) && now.Before(p.ExpiresAt) &&
		p.ExpiresAt.Equal(p.ObservedAt.Add(componentWindow))
}

func (q mountWitnessChallenge) valid(phase, digest string) bool {
	decoded, err := hex.DecodeString(q.Nonce)
	return err == nil && len(decoded) == 32 && q.Nonce == hex.EncodeToString(decoded) &&
		q.Phase == phase && q.ConfigDigest == digest
}

func readMountWitnessPacket(c *net.UnixConn, out any) bool {
	var raw [4097]byte
	n, err := c.Read(raw[:])
	return err == nil && n <= 4096 && componentJSON(raw[:n], out, true)
}

func writeMountWitnessPacket(c *net.UnixConn, value any) bool {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 4096 {
		return false
	}
	n, err := c.Write(raw)
	return err == nil && n == len(raw)
}

type componentMountWitness struct {
	conn          *net.UnixConn
	proof         mountWitnessEvidence
	authenticated func() bool
	configDigest  string
}

func openComponentMountWitness(ctx context.Context, cfg []byte, e componentEnrollment, m *componentMount) (*componentMountWitness, error) {
	socket, err := scopedCRISocket(e.Mapped.WitnessSocket, 0, true)
	if err != nil {
		return nil, errMountWitness
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", e.Mapped.WitnessSocket)
	if err != nil {
		return nil, errMountWitness
	}
	w := &componentMountWitness{
		conn:         raw.(*net.UnixConn),
		configDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(cfg)),
	}
	w.authenticated = func() bool {
		current, err := scopedCRISocket(e.Mapped.WitnessSocket, 0, true)
		return err == nil && os.SameFile(socket, current) && markerCRIPeer(w.conn, 0)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = w.conn.SetDeadline(deadline)
	}
	proof, ok := w.exchange("measure")
	if !ok || proof.ConfigDigest != w.configDigest || proof.BootID != e.BootID || proof.ImageDigest != e.Mapped.ImageDigest ||
		proof.Root != m.rootID || proof.Member != m.memberID || !capabilityDigest.MatchString(proof.MemberDigest) || !m.current(proof.DiskSequence) {
		w.conn.Close()
		return nil, errMountWitness
	}
	w.proof = proof
	return w, nil
}

func (w *componentMountWitness) exchange(phase string) (mountWitnessEvidence, bool) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return mountWitnessEvidence{}, false
	}
	q := mountWitnessChallenge{phase, hex.EncodeToString(nonce[:]), w.configDigest}
	var reply mountWitnessReply
	if !w.authenticated() || !writeMountWitnessPacket(w.conn, q) || !readMountWitnessPacket(w.conn, &reply) ||
		reply.Challenge != q || !reply.Evidence.fresh() {
		return mountWitnessEvidence{}, false
	}
	return reply.Evidence, true
}

func (w *componentMountWitness) confirm() *ObservedComponentMount {
	p, ok := w.exchange("confirm")
	if !ok || p != w.proof {
		return nil
	}
	return &ObservedComponentMount{Filesystem: "squashfs", ImageDigest: p.ImageDigest,
		Device: p.Root.Device, MountID: p.Root.MountID, RootInode: p.Root.Inode, MemberInode: p.Member.Inode,
		DiskSequence: p.DiskSequence, ObservedAt: p.ObservedAt, ExpiresAt: p.ExpiresAt}
}
