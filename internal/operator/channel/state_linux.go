package channel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	stateFile     = "channels.v1"
	pendingFile   = ".channels-pending"
	maxStateBytes = 2 << 20
)

// Initialize provisions an existing private empty directory. Normal reads never create state.
func Initialize(ctx context.Context, path string, now time.Time) error {
	if now.IsZero() {
		return ErrClock
	}
	return withLockedDir(ctx, path, func(dir *os.File) error {
		if _, err := dir.Readdirnames(1); err != io.EOF {
			if err == nil {
				return errors.New("channel state directory is not empty")
			}
			return err
		}
		return persist(dir, diskState{Version: 1, Clock: now.UTC(), Entries: make(map[string]checkpoint)})
	})
}

func (s State) advance(ctx context.Context, operation func(*diskState, time.Time) error) error {
	if s.Now == nil {
		return ErrClock
	}
	return withLockedDir(ctx, s.Path, func(dir *os.File) error {
		d, err := load(dir)
		if err != nil {
			return err
		}
		now := s.Now().UTC()
		if now.IsZero() || now.Before(d.Clock) {
			return ErrClock
		}
		if err := discardPending(dir); err != nil {
			return err
		}
		result := operation(&d, now)
		d.Clock = now
		if err := persist(dir, d); err != nil {
			return err
		}
		return result
	})
}

func withLockedDir(ctx context.Context, path string, work func(*os.File) error) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("channel state requires a private directory owned by the operator")
	}
	wait, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := wait.Err(); err != nil {
			return err
		}
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return work(dir)
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-wait.Done():
			return wait.Err()
		case <-ticker.C:
		}
	}
}

func load(dir *os.File) (diskState, error) {
	var state diskState
	if err := dir.Sync(); err != nil {
		return state, err
	}
	fd, err := syscall.Openat(int(dir.Fd()), stateFile, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return state, err
	}
	f := os.NewFile(uintptr(fd), stateFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > maxStateBytes {
		return state, errors.New("invalid channel consumer state permissions or size")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return state, err
	}
	if int64(len(raw)) != info.Size() || len(raw) <= sha256.Size {
		return state, errors.New("invalid channel consumer state size")
	}
	body := raw[:len(raw)-sha256.Size]
	digest := sha256.Sum256(body)
	if !bytes.Equal(raw[len(body):], digest[:]) || json.Unmarshal(body, &state) != nil ||
		state.Version != 1 || state.Clock.IsZero() || state.Entries == nil || len(state.Entries) > maxScopes {
		return diskState{}, errors.New("invalid channel consumer state")
	}
	return state, nil
}

func discardPending(dir *os.File) error {
	const oPath = 0x200000
	fd, err := syscall.Openat(int(dir.Fd()), pendingFile, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&07777&^0600 != 0 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > maxStateBytes {
		return errors.New("invalid channel consumer staging file")
	}
	return syscall.Unlinkat(int(dir.Fd()), pendingFile)
}

func persist(dir *os.File, state diskState) error {
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(body)
	if len(body)+len(hash) > maxStateBytes {
		return errors.New("channel consumer state exceeds its size limit")
	}
	parent := int(dir.Fd())
	fd, err := syscall.Openat(parent, pendingFile, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), pendingFile)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(append(body, hash[:]...))
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := syscall.Renameat(parent, pendingFile, parent, stateFile); err != nil {
		return err
	}
	return dir.Sync()
}
