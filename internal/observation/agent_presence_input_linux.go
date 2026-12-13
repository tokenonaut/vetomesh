package observation

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ReadAgentPresenceInput reads one private, administrator- or service-owned
// enrollment. Open each component relative to its verified parent descriptor.
func ReadAgentPresenceInput(path string) ([]byte, error) {
	return readPrivateEnrollment(path, false)
}

func readPrivateEnrollment(path string, rootOwned bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errAgentPresenceConfig
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errAgentPresenceConfig
	}
	dir := os.NewFile(uintptr(fd), "/")
	var root unix.Stat_t
	if unix.Fstat(fd, &root) != nil || root.Uid != 0 || root.Mode&0022 != 0 {
		dir.Close()
		return nil, errAgentPresenceConfig
	}
	parts := strings.Split(path[1:], "/")
	var selected unix.Stat_t
	for i, part := range parts {
		isDir := i < len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if isDir {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(int(dir.Fd()), part, flags, 0)
		dir.Close()
		if err != nil {
			return nil, errAgentPresenceConfig
		}
		dir = os.NewFile(uintptr(next), part)
		var st unix.Stat_t
		if unix.Fstat(next, &st) != nil || !trustedPresenceComponent(st, isDir) || (rootOwned && st.Uid != 0) {
			dir.Close()
			return nil, errAgentPresenceConfig
		}
		if !isDir {
			selected = st
		}
	}
	defer dir.Close()
	raw, err := io.ReadAll(io.LimitReader(dir, MaxPresenceConfig+1))
	if err != nil || len(raw) == 0 || len(raw) > MaxPresenceConfig {
		return nil, errAgentPresenceConfig
	}
	var current unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &current) != nil || !trustedPresenceComponent(current, false) ||
		current.Uid != selected.Uid || current.Gid != selected.Gid || current.Mode != selected.Mode {
		return nil, errAgentPresenceConfig
	}
	return raw, nil
}

func trustedPresenceComponent(st unix.Stat_t, directory bool) bool {
	if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if directory {
		// A root-owned sticky ancestor prevents other users replacing a
		// trusted child. Each child is still independently checked.
		sticky := st.Uid == 0 && st.Mode&unix.S_ISVTX != 0
		return st.Mode&unix.S_IFMT == unix.S_IFDIR && (st.Mode&0022 == 0 || sticky)
	}
	mode := st.Mode & 07777
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || mode&0400 == 0 || mode&^0640 != 0 {
		return false
	}
	return mode&0040 == 0 || (st.Uid == 0 && st.Gid == uint32(os.Getegid()))
}
