// Linux node-local WAL for the trusted, asynchronous telemetry worker.
package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"sync"
	"syscall"
)

const (
	walPending = ".vetomesh-wal-pending"
	walVersion = "VMW1"
	walHeader  = len(walVersion) + 8
	// Linux O_PATH permits descriptor-relative inspection of a mode-000 staging file.
	walPathOnly       = 0x200000
	maxWALRecordBytes = 2 * MaxNativeBytes
	WALCapacity       = "WAL_CAPACITY"
)

var (
	ErrWALCorrupt   = errors.New("invalid or corrupt node WAL")
	ErrWALLocked    = errors.New("node WAL already in use")
	ErrWALUncertain = errors.New("node WAL must be reopened after a storage failure")
)

type WALPosition uint64

// WALPressure identifies a rejected source position. The caller retains the event.
type WALPressure struct{ Gap Gap }

func (e *WALPressure) Error() string { return "node WAL capacity exceeded" }

type walEntry struct {
	position WALPosition
	digest   [sha256.Size]byte
	charge   int64
}

// NodeWAL holds one exclusively owned local log. Use Append off the hot path.
type NodeWAL struct {
	mu              sync.Mutex
	dir             *os.File
	index           map[string]walEntry
	maxRecords      int
	bytes, maxBytes int64
	allocationUnit  int64
	uncertain       bool
	write           func(*os.File, []byte) (int, error)
	syncFile        func(*os.File) error
	syncDirectory   func(*os.File) error
}

// OpenWAL opens an existing private directory on a local Linux filesystem.
// Recovery verifies every visible record before allowing reads or appends.
func OpenWAL(directory string, maxRecords int, maxBytes int64) (*NodeWAL, error) {
	if maxRecords < 1 || maxRecords > 1<<22 || maxBytes < 1 || maxBytes > 4<<30 {
		return nil, ErrInvalidLimits
	}
	fd, err := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), directory)
	w := &NodeWAL{dir: dir, index: make(map[string]walEntry), maxRecords: maxRecords, maxBytes: maxBytes,
		write: (*os.File).Write, syncFile: (*os.File).Sync, syncDirectory: (*os.File).Sync}
	if err = w.open(); err != nil {
		dir.Close()
		return nil, err
	}
	return w, nil
}

func (w *NodeWAL) open() error {
	fd := int(w.dir.Fd())
	st, err := w.dir.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("node WAL directory must be private and owned by this user")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrWALLocked
		}
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return err
	}
	w.allocationUnit = int64(fs.Frsize)
	if w.allocationUnit == 0 {
		w.allocationUnit = int64(fs.Bsize)
	}
	if w.allocationUnit < 1 || w.allocationUnit > 4<<30 {
		return ErrInvalidLimits
	}
	var last WALPosition
	var pendingReservation int64 = -1
	for {
		items, readErr := w.dir.ReadDir(128)
		for _, item := range items {
			if !item.Type().IsRegular() {
				return ErrWALCorrupt
			}
			name := item.Name()
			if name == walPending {
				f, size, _, err := w.openRecord(name)
				if err != nil {
					return err
				}
				if err = f.Close(); err != nil {
					return err
				}
				pendingReservation = w.roundedSize(size)
				continue
			}
			if len(name) != 20 || name[16:] != ".wal" {
				return ErrWALCorrupt
			}
			n, err := strconv.ParseUint(name[:16], 16, 64)
			pos := WALPosition(n)
			if err != nil || n == 0 || walName(pos) != name || n > uint64(w.maxRecords) || len(w.index) >= w.maxRecords {
				return ErrWALCorrupt
			}
			e, charge, err := w.readRecord(pos, w.maxBytes-w.bytes)
			if err != nil {
				return err
			}
			if _, dup := w.index[e.id]; dup {
				return ErrWALCorrupt
			}
			w.index[e.id] = walEntry{pos, e.digest, charge}
			w.bytes += charge
			last = max(last, pos)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if last != WALPosition(len(w.index)) {
		return ErrWALCorrupt
	}
	if pendingReservation >= 0 {
		// A crash can leave extra filesystem-allocated blocks before persist
		// retires this inode. Its logical reservation must still fit.
		if len(w.index) >= w.maxRecords || pendingReservation > w.maxBytes-w.bytes {
			return ErrWALCorrupt
		}
		if err := syscall.Unlinkat(fd, walPending); err != nil {
			return err
		}
	}
	return w.dir.Sync()
}

func walName(p WALPosition) string { return fmt.Sprintf("%016x.wal", uint64(p)) }

func (w *NodeWAL) openRecord(name string) (*os.File, int64, int64, error) {
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK
	if name == walPending {
		flags = walPathOnly
	}
	fd, err := syscall.Openat(int(w.dir.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, 0, err
	}
	f := os.NewFile(uintptr(fd), name)
	size, charge, err := w.recordSize(f, name == walPending)
	if err != nil {
		f.Close()
		return nil, 0, 0, err
	}
	return f, size, charge, nil
}

// For a bounded record size and validated allocation unit the sum fits int64.
func (w *NodeWAL) roundedSize(size int64) int64 {
	return ((size + w.allocationUnit - 1) / w.allocationUnit) * w.allocationUnit
}

func (w *NodeWAL) recordSize(f *os.File, pending bool) (int64, int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm()&^0600 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		(!pending && st.Mode().Perm()&0400 == 0) || sys.Nlink != 1 || sys.Uid != uint32(os.Geteuid()) ||
		st.Size() < 0 || st.Size() > maxWALRecordBytes || sys.Blocks < 0 || sys.Blocks > math.MaxInt64/512 {
		return 0, 0, ErrWALCorrupt
	}
	return st.Size(), max(w.roundedSize(st.Size()), sys.Blocks*512), nil
}

func encodeWAL(p WALPosition, e Envelope) ([]byte, error) {
	body, err := json.Marshal(e.source)
	if err != nil {
		return nil, err
	}
	record := make([]byte, 0, walHeader+len(body)+sha256.Size)
	record = append(record, walVersion...)
	record = binary.BigEndian.AppendUint64(record, uint64(p))
	record = append(record, body...)
	check := sha256.Sum256(record)
	return append(record, check[:]...), nil
}

func (w *NodeWAL) readRecord(p WALPosition, budget int64) (Envelope, int64, error) {
	f, size, charge, err := w.openRecord(walName(p))
	if err != nil {
		return Envelope{}, 0, err
	}
	defer f.Close()
	if size <= int64(walHeader+sha256.Size) || charge > budget {
		return Envelope{}, 0, ErrWALCorrupt
	}
	record := make([]byte, int(size))
	if _, err := io.ReadFull(f, record); err != nil {
		return Envelope{}, 0, err
	}
	data := record[:len(record)-sha256.Size]
	sum := sha256.Sum256(data)
	if !bytes.Equal(sum[:], record[len(data):]) || string(data[:len(walVersion)]) != walVersion || binary.BigEndian.Uint64(data[len(walVersion):walHeader]) != uint64(p) {
		return Envelope{}, 0, ErrWALCorrupt
	}
	var src Observation
	body := data[walHeader:]
	if err := json.Unmarshal(body, &src); err != nil {
		return Envelope{}, 0, ErrWALCorrupt
	}
	canonical, err := json.Marshal(src)
	if err != nil || !bytes.Equal(canonical, body) {
		return Envelope{}, 0, ErrWALCorrupt
	}
	e, err := BuildEnvelope(src)
	if err != nil {
		return Envelope{}, 0, ErrWALCorrupt
	}
	return e, charge, nil
}

// Append returns a one-based local position only after record and directory
// sync. Exact retries return the same position, including at capacity.
func (w *NodeWAL) Append(e Envelope) (WALPosition, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return 0, err
	}
	if e.id == "" {
		return 0, ErrInvalidObservation
	}
	if prior, ok := w.index[e.id]; ok {
		if prior.digest != e.digest {
			return 0, ErrConflict
		}
		if _, err := w.replay(prior.position); err != nil {
			return 0, err
		}
		return prior.position, nil
	}
	p := WALPosition(len(w.index)) + 1
	record, err := encodeWAL(p, e)
	if err != nil {
		return 0, err
	}
	pressure := &WALPressure{Gap{Stream: e.source.Stream, Sequence: e.source.Sequence, Reason: WALCapacity}}
	remaining := w.maxBytes - w.bytes
	if len(w.index) >= w.maxRecords || w.roundedSize(int64(len(record))) > remaining {
		return 0, pressure
	}
	charge, err := w.persist(p, record, remaining, pressure)
	if err != nil {
		if err != pressure {
			w.uncertain = true
		}
		return 0, err
	}
	w.index[e.id] = walEntry{p, e.digest, charge}
	w.bytes += charge
	return p, nil
}

func (w *NodeWAL) persist(p WALPosition, record []byte, remaining int64, pressure *WALPressure) (int64, error) {
	fd := int(w.dir.Fd())
	fno, err := syscall.Openat(fd, walPending, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fno), walPending)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return 0, err
	}
	n, err := w.write(f, record)
	if err == nil && n != len(record) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.syncFile(f)
	}
	var size, charge int64
	if err == nil {
		size, charge, err = w.recordSize(f, false)
		if err == nil && size != int64(len(record)) {
			err = ErrWALCorrupt
		}
	}
	closeErr := f.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if charge > remaining {
		// Allocation can exceed the rounded charge on this filesystem.
		// Retire the staging inode before returning ordinary backpressure.
		if err := syscall.Unlinkat(fd, walPending); err != nil {
			return 0, err
		}
		if err := w.syncDirectory(w.dir); err != nil {
			return 0, err
		}
		return 0, pressure
	}
	if err := syscall.Renameat(fd, walPending, fd, walName(p)); err != nil {
		return 0, err
	}
	return charge, w.syncDirectory(w.dir)
}

// Replay reads one retained position. Positions are contiguous from one.
// io.EOF at the next position tells a consumer it has reached the current end.
func (w *NodeWAL) Replay(p WALPosition) (Envelope, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return Envelope{}, err
	}
	if p == 0 || p > WALPosition(len(w.index))+1 {
		return Envelope{}, errors.New("invalid node WAL position")
	}
	if p == WALPosition(len(w.index))+1 {
		return Envelope{}, io.EOF
	}
	return w.replay(p)
}

func (w *NodeWAL) replay(p WALPosition) (Envelope, error) {
	e, charge, err := w.readRecord(p, w.maxBytes)
	if err != nil {
		w.uncertain = true
		return Envelope{}, err
	}
	prior := w.index[e.id]
	if prior.position != p || prior.digest != e.digest || charge > w.maxBytes-(w.bytes-prior.charge) {
		w.uncertain = true
		return Envelope{}, ErrWALCorrupt
	}
	w.bytes += charge - prior.charge
	prior.charge = charge
	w.index[e.id] = prior
	return e, nil
}

func (w *NodeWAL) usable() error {
	if w.dir == nil {
		return os.ErrClosed
	}
	if w.uncertain {
		return ErrWALUncertain
	}
	return nil
}

func (w *NodeWAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dir == nil {
		return os.ErrClosed
	}
	err := w.dir.Close()
	w.dir = nil
	return err
}
