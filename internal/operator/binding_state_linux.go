//go:build linux

package operator

import (
	"errors"
	"io"
	"os"
	"syscall"
)

type bindingStateDir struct {
	root     *os.Root
	syncFile func(*os.File) error
}

func openBindingState(path string) (*bindingStateDir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		root.Close()
		return nil, errors.New("binding state requires a private 0700 directory owned by the operator")
	}
	return &bindingStateDir{root: root, syncFile: (*os.File).Sync}, nil
}

func (s *bindingStateDir) close() { s.root.Close() }

func (s *bindingStateDir) readDurable(name string) (string, error) {
	file, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	const maxStateBytes = 1024
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() == 0 || info.Size() > maxStateBytes ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", errors.New("invalid binding writer state file")
	}
	value, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil || len(value) != int(info.Size()) {
		return "", errors.New("incomplete binding writer state file")
	}
	// An exclusive creator may still be syncing. Persist what this reader saw
	// before using it as a decision reservation or reporting a pinned identity.
	if err := s.syncFile(file); err != nil {
		return "", err
	}
	if err := s.syncDirectory(); err != nil {
		return "", err
	}
	return string(value), nil
}

func (s *bindingStateDir) create(name, value string) error {
	file, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = file.Chmod(0600); err == nil {
		_, err = file.WriteString(value)
	}
	if err == nil {
		err = s.syncFile(file)
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return s.syncDirectory()
}

func (s *bindingStateDir) syncDirectory() error {
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return s.syncFile(dir)
}
