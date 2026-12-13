package noderuntime

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

type supervisorState struct {
	*os.File
	slot     string
	original []byte
}

func openSupervisorState(path string, cfg BindingAgentConfig) (*supervisorState, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, errDenied
	}
	// An explicitly enrolled new intent gets a separate slot. Changing a
	// credential or a resourceVersion cannot retire the old signed request.
	key := sum(fmt.Appendf(nil, "%s\n%d", cfg.BindingUID, cfg.DesiredGeneration))
	return &supervisorState{File: f, slot: "grant-" + key[7:] + ".json"}, nil
}

func (s *supervisorState) read() ([]byte, error) {
	fd, err := unix.Openat(int(s.Fd()), s.slot, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) && s.original == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), s.slot)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&(unix.S_IFMT|0777) != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size < 1 || st.Size > maxPacket {
		return nil, errDenied
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPacket+1))
	if err != nil || int64(len(raw)) != st.Size || s.original != nil && !bytes.Equal(raw, s.original) {
		return nil, errDenied
	}
	// A previous rename might have succeeded just before a failed sync.
	// Establish a durable name before any retry can submit these bytes.
	if err := s.Sync(); err != nil {
		return nil, err
	}
	s.original = raw
	return raw, nil
}

func (s *supervisorState) save(raw []byte) error {
	if len(raw) == 0 || len(raw) > maxPacket || s.original != nil {
		return errDenied
	}
	dir := int(s.Fd())
	stage := s.slot + ".pending"
	// A stage alone cannot have been sent to the broker.
	if err := unix.Unlinkat(dir, stage, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Openat(dir, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), stage)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := unix.Renameat2(dir, stage, dir, s.slot, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	s.original = bytes.Clone(raw)
	return s.Sync()
}
