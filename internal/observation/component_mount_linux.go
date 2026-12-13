package observation

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	componentImageLimit  = 512 << 20
	componentMemberLimit = 128 << 20
	componentSeals       = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
)

var componentMountPath = regexp.MustCompile(`^[A-Za-z0-9._+/-]{1,512}$`)

func validMountPath(root, member string) bool {
	return componentMountPath.MatchString(root) && path.IsAbs(root) && root != "/" && path.Clean(root) == root &&
		componentMountPath.MatchString(member) && !path.IsAbs(member) && path.Clean(member) == member &&
		member != "." && member != ".." && !strings.HasPrefix(member, "../")
}

type mountObject struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	MountID uint64 `json:"mountId"`
}

func statComponentMount(file *os.File) (mountObject, bool) {
	var st unix.Statx_t
	const fields = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID
	if unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, fields, &st) != nil || st.Mask&fields != fields ||
		st.Ino == 0 || st.Mnt_id == 0 {
		return mountObject{}, false
	}
	return mountObject{unix.Mkdev(st.Dev_major, st.Dev_minor), st.Ino, st.Mnt_id}, true
}

type componentMount struct {
	root, member *os.File
	rootID       mountObject
	memberID     mountObject
	memberSize   int64
	rootPath     string
	memberPath   string
}

func openComponentMount(root, member string) (_ *componentMount, err error) {
	if !validMountPath(root, member) {
		return nil, errScope
	}
	m := &componentMount{rootPath: root, memberPath: member}
	defer func() {
		if err != nil {
			m.close()
		}
	}()
	start, err := os.Open("/")
	if err != nil {
		return nil, errScope
	}
	defer start.Close()
	const rooted = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	m.root, err = openMountRelative(start, root[1:], unix.O_PATH|unix.O_DIRECTORY, rooted)
	if err != nil {
		return nil, errScope
	}
	if !immutableComponentMount(m.root) {
		return nil, errScope
	}
	pinned, err := openMountRelative(m.root, member, unix.O_PATH, rooted|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return nil, errScope
	}
	defer pinned.Close()
	rootID, rootOK := statComponentMount(m.root)
	memberID, memberOK := statComponentMount(pinned)
	var file unix.Stat_t
	if !rootOK || !memberOK || unix.Major(rootID.Device) != 7 || rootID.Device != memberID.Device ||
		rootID.MountID != memberID.MountID || unix.Fstat(int(pinned.Fd()), &file) != nil ||
		file.Mode&unix.S_IFMT != unix.S_IFREG || file.Size < 4 || file.Size > componentMemberLimit {
		return nil, errScope
	}
	m.member, err = os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", pinned.Fd()), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil || !immutableComponentMount(m.member) {
		return nil, errScope
	}
	actual, ok := statComponentMount(m.member)
	if !ok || actual != memberID {
		return nil, errScope
	}
	m.rootID, m.memberID, m.memberSize = rootID, memberID, file.Size
	return m, nil
}

func openMountRelative(parent *os.File, name string, flags, resolve uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolve})
	if err != nil {
		return nil, errScope
	}
	return os.NewFile(uintptr(fd), name), nil
}

func immutableComponentMount(file *os.File) bool {
	var fs unix.Statfs_t
	const flags = unix.ST_RDONLY | unix.ST_NODEV
	return unix.Fstatfs(int(file.Fd()), &fs) == nil && fs.Type == unix.SQUASHFS_MAGIC && fs.Flags&flags == flags
}

func (m *componentMount) close() {
	if m.root != nil {
		m.root.Close()
	}
	if m.member != nil {
		m.member.Close()
	}
}

func (m *componentMount) current(diskSeq uint64) bool {
	// Keep the original root and member open while verifying that their
	// enrolled locations still resolve to the same mounted objects.
	current, err := openComponentMount(m.rootPath, m.memberPath)
	if err != nil {
		return false
	}
	defer current.close()
	return current.rootID == m.rootID && current.memberID == m.memberID && current.memberSize == m.memberSize &&
		componentDiskSequence(m.rootID.Device) == diskSeq && diskSeq != 0
}

func componentDiskSequence(device uint64) uint64 {
	sys, err := os.OpenFile("/sys", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0
	}
	defer sys.Close()
	if !componentFilesystem(sys, unix.SYSFS_MAGIC) {
		return 0
	}
	name := fmt.Sprintf("dev/block/%d:%d/diskseq", unix.Major(device), unix.Minor(device))
	fd, err := openMountRelative(sys, name, unix.O_RDONLY|unix.O_NONBLOCK, unix.RESOLVE_BENEATH|unix.RESOLVE_NO_MAGICLINKS|unix.RESOLVE_NO_XDEV)
	if err != nil {
		return 0
	}
	defer fd.Close()
	var st unix.Stat_t
	if unix.Fstat(int(fd.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 {
		return 0
	}
	b, err := io.ReadAll(io.LimitReader(fd, 22))
	if err != nil || len(b) > 21 || !strings.HasSuffix(string(b), "\n") {
		return 0
	}
	text := strings.TrimSuffix(string(b), "\n")
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != text {
		return 0
	}
	return n
}

func hashComponentFile(ctx context.Context, file *os.File, size int64) (string, error) {
	reader := io.NewSectionReader(file, 0, size)
	h := sha256.New()
	for size > 0 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := io.CopyN(h, reader, min(size, 1<<20))
		if err != nil {
			return "", errScope
		}
		size -= n
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}
