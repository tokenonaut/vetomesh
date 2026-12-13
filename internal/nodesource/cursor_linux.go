package nodesource

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"golang.org/x/sys/unix"
)

const (
	cursorFile  = "source.v1"
	cursorStage = ".source-pending"
	cursorCap   = 16 << 10
)

var errCursor = errors.New("invalid enrolled export cursor or spool ownership")

type position struct {
	Offset int64
	Anchor [32]byte
}

type intent struct {
	Next          position
	Native        []byte
	Witness       *PolicyWitness
	Marker        *markerCapture
	SourceBytes   int            `json:",omitempty"`
	SourceDigests *sourceDigests `json:",omitempty"`
}

type sourceDigests struct {
	Record, Capture string
}

func (i intent) frameBytes() int {
	if i.SourceBytes != 0 {
		return i.SourceBytes
	}
	return len(i.Native) + 1
}

type cursorState struct {
	Enrollment    [32]byte
	File          fileID
	Position      position
	WAL           telemetry.WALPosition
	Pending       *intent
	Statistics    Statistics
	Discarding    bool
	Truncated     bool
	ExportMissing bool
	Gaps          *gapState `json:",omitempty"`
}

// Statistics classify gaps and exclusions before the local spool boundary.
// Rotations and MissingExports count discontinuities, not missing records.
type Statistics struct {
	Rotations, Truncations, Oversized, Excluded, UnprovenPolicy, MissingExports uint64
}

func lockCursor(path string) (*os.File, error) {
	dir, err := openTrusted(path, true)
	if err != nil {
		return nil, err
	}
	st, err := dir.Stat()
	if err != nil || st.Mode().Perm() != 0700 {
		dir.Close()
		return nil, errCursor
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func saveCursor(dir *os.File, state cursorState) error {
	if !state.Gaps.valid(state) {
		return errCursor
	}
	body, err := json.Marshal(state)
	if err != nil || len(body)+sha256.Size > cursorCap {
		return errCursor
	}
	digest := sha256.Sum256(body)
	fd, err := unix.Openat(int(dir.Fd()), cursorStage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), cursorStage)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(append(body, digest[:]...))
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return publishCursor(dir)
}

func publishCursor(dir *os.File) error {
	if err := unix.Renameat(int(dir.Fd()), cursorStage, int(dir.Fd()), cursorFile); err != nil {
		return err
	}
	return dir.Sync()
}

func openCursorFile(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		f.Close()
		return nil, errCursor
	}
	return f, nil
}

func readCursor(f *os.File, configHash [32]byte) (cursorState, error) {
	var state cursorState
	raw, err := io.ReadAll(io.LimitReader(f, cursorCap+1))
	if err != nil || len(raw) > cursorCap || len(raw) <= sha256.Size {
		return state, errCursor
	}
	body := raw[:len(raw)-sha256.Size]
	digest := sha256.Sum256(body)
	if !bytes.Equal(digest[:], raw[len(body):]) || !decode(body, &state) ||
		state.Enrollment != configHash || state.Position.Offset < 0 ||
		state.File.Inode == 0 || state.File.BirthSecond <= 0 || state.File.BirthNano >= 1e9 || !state.Gaps.valid(state) ||
		state.Pending != nil && (state.Truncated || state.Discarding || state.ExportMissing || state.Pending.Next.Offset <= state.Position.Offset ||
			state.Pending.Next.Offset-state.Position.Offset != int64(state.Pending.frameBytes()) ||
			state.Pending.frameBytes() > maxLine+1 || state.Pending.SourceBytes == 1 ||
			len(state.Pending.Native) == 0 || len(state.Pending.Native) > maxLine) {
		return state, errCursor
	}
	return state, nil
}

func loadCursor(dir *os.File, configHash [32]byte) (cursorState, error) {
	f, err := openCursorFile(dir, cursorFile)
	if err != nil {
		return cursorState{}, err
	}
	defer f.Close()
	state, err := readCursor(f, configHash)
	if err != nil {
		return state, err
	}
	if state.Gaps == nil {
		state.legacyGaps()
		if !state.Gaps.valid(state) {
			return state, errCursor
		}
	}
	var stage unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), cursorStage, &stage, unix.AT_SYMLINK_NOFOLLOW); err != nil && !errors.Is(err, os.ErrNotExist) {
		return state, err
	} else if err == nil {
		if stage.Mode&unix.S_IFMT != unix.S_IFREG || stage.Mode&07777&^0600 != 0 ||
			stage.Uid != uint32(os.Geteuid()) || stage.Nlink != 1 || stage.Size > cursorCap {
			return state, errCursor
		}
		if err := unix.Unlinkat(int(dir.Fd()), cursorStage, 0); err != nil {
			return state, err
		}
	}
	return state, dir.Sync()
}
