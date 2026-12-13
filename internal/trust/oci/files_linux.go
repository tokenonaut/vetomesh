package oci

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// O_PATH is defined by Linux but absent from the frozen syscall API on amd64.
// It pins an inode without opening a device, blocking on a FIFO, or reading it.
const oPath = 0x200000

func openDirectoryAt(parent *os.File, name string) (*os.File, error) {
	fd, err := syscall.Openat(int(parent.Fd()), name, oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, integrity("missing or unsafe OCI layout directory")
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openLayoutDir(name string) (*os.File, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, invalid("invalid OCI layout directory")
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, integrity("local filesystem unavailable")
	}
	for _, part := range strings.FieldsFunc(abs, func(c rune) bool { return c == '/' }) {
		next, err := openDirectoryAt(current, part)
		current.Close()
		if err != nil {
			return nil, err
		}
		current = next
	}
	return current, nil
}

func readRegular(parent *os.File, name string, limit, exact int64) ([]byte, error) {
	fd, err := syscall.Openat(int(parent.Fd()), name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, integrity("missing or unsafe OCI file")
	}
	handle := os.NewFile(uintptr(fd), name)
	defer handle.Close()
	info, err := handle.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, integrity("OCI file must be a regular file")
	}
	size := info.Size()
	if exact >= 0 && size != exact {
		return nil, integrity("OCI descriptor size mismatch")
	}
	if size < 0 || size > limit {
		return nil, invalid("OCI file exceeds size limit")
	}
	// Reopen the pinned regular inode through kernel procfs. Looking it up
	// again in the layout would permit a replacement between stat and open.
	f, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, integrity("cannot open OCI file for reading")
	}
	defer f.Close()
	data := make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, integrity("OCI file truncated or unreadable")
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, integrity("OCI file length changed or unreadable")
	}
	return data, nil
}
