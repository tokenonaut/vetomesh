package capabilities

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// LocalHostFacts measures fixed Linux interfaces visible to this process.
func LocalHostFacts() HostFacts { return captureHost(localUname, openKernelFile) }

// LocalBootID measures the running kernel identity through verified procfs.
func LocalBootID() (string, error) {
	f, err := openKernelFile(bootIDPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readBootID(f)
}

func localUname() (string, string, error) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "", "", err
	}
	return utsString(u.Machine[:]), utsString(u.Release[:]), nil
}

// Utsname uses different C char types on different Linux architectures.
func utsString[T ~int8 | ~uint8](chars []T) string {
	b := make([]byte, 0, len(chars))
	for _, c := range chars {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func openKernelFile(path string) (io.ReadCloser, error) {
	switch path {
	case bootIDPath:
		return openFileOn(path, procMagic)
	case btfPath:
		return openFileOn(path, sysMagic)
	case lsmPath:
		return openFileOn(path, securityMagic)
	default:
		return nil, errFilesystem
	}
}

// Linux UAPI linux/magic.h.
const (
	procMagic     = 0x9fa0
	sysMagic      = 0x62656572
	securityMagic = 0x73636673
)

func openFileOn(path string, wantType int64) (io.ReadCloser, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errMalformed
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errMalformed
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil {
		f.Close()
		return nil, err
	}
	if int64(fs.Type) != wantType {
		f.Close()
		return nil, errFilesystem
	}
	return f, nil
}
