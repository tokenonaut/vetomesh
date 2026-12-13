// Package nodeinstall reads fixed administrator-owned node configuration files.
package nodeinstall

import (
	"errors"
	"io"
	"os"
	"syscall"
)

var ErrUnsafe = errors.New("unsafe or unavailable installed node configuration")

// Anchor each component at its already-open parent. Only root can replace
// the installed directory entry or write the selected configuration.
func Read(name string) ([]byte, error) {
	switch name {
	case "observe-profile-evidence.json", "node-plan.json", "node-runtime.json", "binding-producer.json", "capability-producer.json", "worker-capability-measurement.json", "node-binding-agent.json", "node-binding-supervisor.json", "node-binding-status.json", "sensor-proof.json":
	default:
		return nil, ErrUnsafe
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "/")
	defer dir.Close()
	for _, name := range []string{"etc", "vetomesh"} {
		next, err := openNodeComponent(dir, name, true)
		if err != nil {
			return nil, err
		}
		defer next.Close()
		dir = next
	}
	f, err := openNodeComponent(dir, name, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return nil, ErrUnsafe
	}
	return raw, nil
}
func openNodeComponent(dir *os.File, name string, directory bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 || directory != info.IsDir() ||
		!directory && (!info.Mode().IsRegular() || info.Mode().Perm()&0007 != 0) {
		f.Close()
		return nil, ErrUnsafe
	}
	return f, nil
}
