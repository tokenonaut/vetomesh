package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

const (
	compactStateFile = "compact.v1"
	compactLogFile   = "collector.compact"
	compactStateSize = 4096
)

var (
	ErrCompactCapacity  = errors.New("compact collector capacity exhausted")
	ErrCompactUncertain = errors.New("compact collector commit outcome requires reopen")
)

type CompactLimits struct {
	MaxRecords int
	MaxBytes   int64
}

type compactState struct {
	ID     string
	Limits CompactLimits
	End    int64
	Count  int
}

// CompactStore retains all accepted event identities and original receipts in
// one append-only ledger. Provision an independent empty directory explicitly.
type CompactStore struct {
	mu        sync.Mutex
	published sync.RWMutex // protects index publication and the corresponding committed end
	lookup    *compactLookup
	base      *Store
	log       *os.File
	index     map[string]int64
	state     compactState
	block     int64
	fenced    bool
	saveHook  func(compactState) error
}

func openCompact(dir, id string, limits CompactLimits) (*CompactStore, error) {
	if limits.MaxRecords <= 0 || limits.MaxRecords > 1<<22 || limits.MaxBytes <= 0 || limits.MaxBytes > 32<<30 {
		return nil, errors.New("invalid compact collector storage limits")
	}
	base, err := lock(dir, id)
	if err != nil {
		return nil, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(base.dir.Fd()), &fs); err != nil {
		base.Close()
		return nil, err
	}
	s := &CompactStore{base: base, state: compactState{ID: id, Limits: limits}, block: int64(fs.Bsize), index: make(map[string]int64)}
	if s.block <= 0 || s.block > 1<<20 || limits.MaxBytes < 2*s.round(compactStateSize)+s.block {
		base.Close()
		return nil, errors.New("compact collector filesystem exceeds configured limits")
	}
	s.saveHook = s.save
	return s, nil
}

func InitializeCompact(dir, id string, limits CompactLimits) error {
	s, err := openCompact(dir, id, limits)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.base.dir.Readdirnames(1); err != io.EOF {
		if err == nil {
			return os.ErrExist
		}
		return err
	}
	s.log, err = openCompactLog(s.base.dir, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL)
	if err != nil {
		return err
	}
	if err := s.log.Sync(); err != nil {
		return err
	}
	if err := s.base.dir.Sync(); err != nil {
		return err
	}
	return s.save(s.state)
}

func OpenCompact(dir, id string, limits CompactLimits) (*CompactStore, error) {
	s, err := openCompact(dir, id, limits)
	if err != nil {
		return nil, err
	}
	s.log, err = openCompactLog(s.base.dir, syscall.O_RDWR)
	if err == nil {
		err = s.recover()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func openCompactLog(dir *os.File, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), compactLogFile, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), compactLogFile)
	if flags&syscall.O_CREAT != 0 {
		if err := file.Chmod(0600); err != nil {
			file.Close()
			return nil, err
		}
	}
	st, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || sys.Nlink != 1 || sys.Uid != uint32(os.Geteuid()) {
		file.Close()
		return nil, errCorrupt
	}
	return file, nil
}

func (s *CompactStore) round(n int64) int64 { return ((n + s.block - 1) / s.block) * s.block }

func (s *CompactStore) logBudget() int64 {
	return s.state.Limits.MaxBytes - 2*s.round(compactStateSize)
}

func (s *CompactStore) withinAllocation(file *os.File, budget int64) (bool, error) {
	st, err := file.Stat()
	if err != nil {
		return false, err
	}
	blocks := st.Sys().(*syscall.Stat_t).Blocks
	if st.Size() < 0 || blocks < 0 || blocks > math.MaxInt64/512 {
		return false, errCorrupt
	}
	return st.Size() <= budget && max(s.round(st.Size()), blocks*512) <= budget, nil
}

func (s *CompactStore) verifyStateAllocation(name string) error {
	fd, err := syscall.Openat(int(s.base.dir.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	ok, err := s.withinAllocation(f, s.round(compactStateSize))
	if err != nil {
		return err
	}
	if !ok {
		return ErrCompactCapacity
	}
	return nil
}

func (s *CompactStore) save(state compactState) error {
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(body)
	if err := stage(s.base.dir, append(body, hash[:]...)); err != nil {
		return err
	}
	if err := s.verifyStateAllocation(pendingFile); err != nil {
		return err
	}
	fd := int(s.base.dir.Fd())
	if err := syscall.Renameat(fd, pendingFile, fd, compactStateFile); err != nil {
		return err
	}
	return s.base.dir.Sync()
}

func (s *CompactStore) recover() error {
	names, err := s.base.dir.Readdirnames(5)
	if (err != nil && err != io.EOF) || len(names) >= 5 {
		return errCorrupt
	}
	staleSocket := false
	for _, name := range names {
		if name == compactSocketName {
			if err := checkCompactSocket(s.base.dir, false); err != nil {
				return err
			}
			staleSocket = true
			continue
		}
		if name != compactLogFile && name != compactStateFile && name != pendingFile {
			return errCorrupt
		}
	}
	raw, err := readFile(s.base.dir, compactStateFile, compactStateSize)
	if err != nil {
		return err
	}
	if err := s.verifyStateAllocation(compactStateFile); err != nil {
		return err
	}
	if len(raw) <= sha256.Size {
		return errCorrupt
	}
	body := raw[:len(raw)-sha256.Size]
	hash := sha256.Sum256(body)
	var state compactState
	if !bytes.Equal(raw[len(body):], hash[:]) || json.Unmarshal(body, &state) != nil ||
		state.ID != s.state.ID || state.Limits != s.state.Limits || state.End < 0 || state.End > s.logBudget() ||
		state.Count < 0 || state.Count > state.Limits.MaxRecords || (state.End == 0) != (state.Count == 0) {
		return errCorrupt
	}
	canonical, err := json.Marshal(state)
	if err != nil || !bytes.Equal(body, canonical) {
		return errCorrupt
	}
	st, err := s.log.Stat()
	if err != nil || st.Size() < state.End {
		return errCorrupt
	}
	for offset := int64(0); offset < state.End; {
		if len(s.index) >= state.Count {
			return errCorrupt
		}
		e, _, next, err := readCompactRecord(s.base, s.log, offset, state.End)
		if err != nil {
			return err
		}
		if _, seen := s.index[e.ID()]; seen {
			return errCorrupt
		}
		s.index[e.ID()] = offset
		offset = next
	}
	if len(s.index) != state.Count {
		return errCorrupt
	}
	if st.Size() > state.End {
		if err := s.truncate(state.End); err != nil {
			return err
		}
	}
	n, err := s.withinAllocation(s.log, s.logBudget())
	if err != nil {
		return err
	}
	if !n {
		return ErrCompactCapacity
	}
	if staleSocket {
		// Only the exclusive recovered writer cleans up after an unclean shutdown.
		if err := removeCompactSocket(s.base.dir); err != nil {
			return err
		}
	}
	if err := discardPending(s.base.dir, nil); err != nil {
		return err
	}
	if err := s.base.dir.Sync(); err != nil {
		return err
	}
	s.state = state
	return nil
}

func readCompactRecord(base *Store, log *os.File, offset, end int64) (telemetry.Envelope, telemetry.CommitProof, int64, error) {
	fail := func() (telemetry.Envelope, telemetry.CommitProof, int64, error) {
		return telemetry.Envelope{}, telemetry.CommitProof{}, 0, errCorrupt
	}
	var length [4]byte
	if offset < 0 || end-offset < 4 {
		return fail()
	}
	if _, err := log.ReadAt(length[:], offset); err != nil {
		return fail()
	}
	size := int64(binary.BigEndian.Uint32(length[:]))
	if size <= sha256.Size || size > maxRecord || size > end-offset-4 {
		return fail()
	}
	data := make([]byte, int(size))
	if _, err := log.ReadAt(data, offset+4); err != nil {
		return fail()
	}
	e, p, err := base.decodeRecord(data)
	return e, p, offset + 4 + size, err
}

func (s *CompactStore) read(id string) (telemetry.Envelope, telemetry.CommitProof, error) {
	if !eventID.MatchString(id) {
		return telemetry.Envelope{}, telemetry.CommitProof{}, telemetry.ErrInvalidObservation
	}
	offset, ok := s.index[id]
	if !ok {
		return telemetry.Envelope{}, telemetry.CommitProof{}, os.ErrNotExist
	}
	e, proof, _, err := readCompactRecord(s.base, s.log, offset, s.state.End)
	if err == nil && e.ID() != id {
		err = errCorrupt
	}
	return e, proof, err
}

func (s *CompactStore) usable() error {
	if s.fenced {
		return ErrCompactUncertain
	}
	if s.log == nil {
		return os.ErrClosed
	}
	return nil
}

func (s *CompactStore) Read(id string) (telemetry.Envelope, telemetry.CommitProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return telemetry.Envelope{}, telemetry.CommitProof{}, err
	}
	return s.read(id)
}

func (s *CompactStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.lookup != nil {
		err = s.lookup.listener.Close()
		<-s.lookup.done
		s.lookup = nil
	}
	if s.log != nil {
		err = errors.Join(err, s.log.Close())
		s.log = nil
	}
	return errors.Join(err, s.base.Close())
}

func (s *CompactStore) Commit(ctx context.Context, e telemetry.Envelope) (telemetry.CommitProof, error) {
	proofs, err := s.CommitBatch(ctx, []telemetry.Envelope{e})
	if err != nil {
		return telemetry.CommitProof{}, err
	}
	return proofs[0], nil
}

type compactAddition struct {
	offset int64
	proof  telemetry.CommitProof
}

func (s *CompactStore) CommitBatch(ctx context.Context, events []telemetry.Envelope) ([]telemetry.CommitProof, error) {
	if err := telemetry.ValidateCollectorBatch(events); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	at := time.Now().UTC()
	proofs := make([]telemetry.CommitProof, len(events))
	fresh := make(map[string]compactAddition, len(events))
	var data []byte
	for i, e := range events {
		if prior, ok := fresh[e.ID()]; ok {
			if prior.proof.Digest != e.Digest() {
				return nil, telemetry.ErrConflict
			}
			proofs[i] = prior.proof
			continue
		}
		_, p, err := s.read(e.ID())
		if err == nil {
			if p.Digest != e.Digest() {
				return nil, telemetry.ErrConflict
			}
			proofs[i] = p
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		body, err := json.Marshal(record{Destination: s.state.ID, CommitTime: at, Observation: e.Source()})
		if err != nil {
			return nil, err
		}
		size := len(body) + sha256.Size
		if size > maxRecord {
			return nil, telemetry.ErrInvalidObservation
		}
		commit := s.base.proof(e, at)
		fresh[e.ID()] = compactAddition{s.state.End + int64(len(data)), commit}
		proofs[i] = commit
		hash := sha256.Sum256(body)
		data = binary.BigEndian.AppendUint32(data, uint32(size))
		data = append(data, body...)
		data = append(data, hash[:]...)
	}
	if len(data) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := s.commit(data, fresh); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return proofs, nil
}

func (s *CompactStore) commit(data []byte, fresh map[string]compactAddition) error {
	state := s.state
	state.End, state.Count = state.End+int64(len(data)), state.Count+len(fresh)
	if s.round(state.End) > s.logBudget() || state.Count > state.Limits.MaxRecords {
		return ErrCompactCapacity
	}
	if _, err := s.log.WriteAt(data, s.state.End); err != nil {
		return s.fence(err)
	}
	if err := s.log.Sync(); err != nil {
		return s.fence(err)
	}
	ok, err := s.withinAllocation(s.log, s.logBudget())
	if err != nil {
		return s.fence(err)
	}
	if !ok {
		if err := s.truncate(s.state.End); err != nil {
			return s.fence(err)
		}
		ok, err := s.withinAllocation(s.log, s.logBudget())
		if err != nil || !ok {
			return s.fence(errors.Join(err, ErrCompactCapacity))
		}
		return ErrCompactCapacity
	}
	if err := s.saveHook(state); err != nil {
		return s.fence(err)
	}
	// Only publish offsets after the state rename and parent directory fsync.
	s.published.Lock()
	defer s.published.Unlock()
	for id, entry := range fresh {
		s.index[id] = entry.offset
	}
	s.state = state
	return nil
}

func (s *CompactStore) truncate(end int64) error {
	if err := s.log.Truncate(end); err != nil {
		return err
	}
	return s.log.Sync()
}

func (s *CompactStore) fence(err error) error {
	s.fenced = true
	return errors.Join(ErrCompactUncertain, err)
}
