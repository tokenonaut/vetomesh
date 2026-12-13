package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"syscall"
)

const (
	spoolStateFile    = "spool-v2"
	spoolStatePending = ".spool-v2.pending"
	spoolStateBytes   = 4 << 10
	spoolSegmentBytes = 16 << 20
	spoolMaxSegments  = 4096
)

type spoolState struct {
	Config                     SpoolConfig
	Tail, TailSegment          WALPosition
	TailOffset                 int64
	TailSequence, SequenceGaps uint64
	Acknowledged, Retired      WALPosition
	RetiredSequence            uint64
	Receipt                    *DeliveryReceipt
}

func (m spoolState) valid(cfg SpoolConfig) bool {
	if m.Config != cfg || m.Tail >= math.MaxUint64 || m.Retired > m.Acknowledged || m.Acknowledged > m.Tail ||
		m.Tail-m.Retired > WALPosition(cfg.MaxRecords) || m.RetiredSequence > m.TailSequence ||
		(m.Tail == 0) != (m.TailSequence == 0) || (m.Retired == 0) != (m.RetiredSequence == 0) ||
		m.SequenceGaps > m.TailSequence || (m.Receipt == nil) != (m.Acknowledged == 0) {
		return false
	}
	if m.Receipt != nil && !m.Receipt.valid(cfg.DestinationID, cfg.Boundary) {
		return false
	}
	if m.Tail == m.Retired {
		return m.TailSegment == 0 && m.TailOffset == 0 && m.TailSequence == m.RetiredSequence
	}
	return m.TailSegment > m.Retired && m.TailSegment <= m.Tail &&
		m.TailOffset > 0 && m.TailOffset <= spoolSegmentBytes && m.TailSequence > m.RetiredSequence
}

type segment struct {
	start        WALPosition
	offsets      []uint32
	size, charge int64
	lastSequence uint64
}

func (s segment) end() WALPosition { return s.start + WALPosition(len(s.offsets)) - 1 }

func segmentName(start WALPosition) string { return fmt.Sprintf("%016x.seg", uint64(start)) }

func openSpoolDirectory(path string, cfg SpoolConfig) (*Spool, error) {
	if !identityPart.MatchString(cfg.ID) || !identityPart.MatchString(cfg.DestinationID) || !cfg.Stream.valid() || !validBoundary(cfg.Boundary) ||
		cfg.MaxRecords <= 0 || cfg.MaxRecords > 1<<22 || cfg.MaxBytes <= 0 || cfg.MaxBytes > 4<<30 {
		return nil, ErrInvalidSpool
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	s := &Spool{dir: dir, state: spoolState{Config: cfg}, index: make(map[uint64]WALPosition), syncDirectory: (*os.File).Sync}
	if err := s.lockDirectory(); err != nil {
		dir.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) lockDirectory() error {
	st, err := s.dir.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return ErrInvalidSpool
	}
	fd := int(s.dir.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrWALLocked
		}
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return err
	}
	s.block = int64(fs.Bsize)
	if s.block <= 0 || s.block > 1<<20 || s.state.Config.MaxBytes < 2*s.round(spoolStateBytes)+s.block {
		return ErrInvalidSpool
	}
	s.bytes = 2 * s.round(spoolStateBytes)
	return nil
}

func (s *Spool) round(n int64) int64 { return ((n + s.block - 1) / s.block) * s.block }

func (s *Spool) openFile(name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(s.dir.Fd()), name, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if flags&syscall.O_CREAT != 0 {
		if err := f.Chmod(0600); err != nil {
			f.Close()
			return nil, err
		}
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm()&^0600 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		sys.Nlink != 1 || sys.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, ErrWALCorrupt
	}
	return f, nil
}

func (s *Spool) fileUsage(f *os.File, limit int64) (length, charge int64, err error) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	blocks := st.Sys().(*syscall.Stat_t).Blocks
	if st.Size() < 0 || st.Size() > limit || blocks < 0 || blocks > math.MaxInt64/512 {
		return 0, 0, ErrWALCorrupt
	}
	return st.Size(), max(s.round(st.Size()), blocks*512), nil
}

func (s *Spool) save(state spoolState) error {
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	check := sha256.Sum256(body)
	raw := append(body, check[:]...)
	if len(raw) > spoolStateBytes {
		return ErrWALCorrupt
	}
	f, err := s.openFile(spoolStatePending, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	err = errors.Join(writeErr, f.Sync())
	if err == nil {
		_, charge, statErr := s.fileUsage(f, spoolStateBytes)
		err = statErr
		if err == nil && charge > s.round(spoolStateBytes) {
			err = ErrWALCorrupt
		}
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fd := int(s.dir.Fd())
	if err := syscall.Renameat(fd, spoolStatePending, fd, spoolStateFile); err != nil {
		return err
	}
	return s.syncDirectory(s.dir)
}

func (s *Spool) load(cfg SpoolConfig) error {
	f, err := s.openFile(spoolStateFile, syscall.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, spoolStateBytes+1))
	if err != nil || len(raw) <= sha256.Size || len(raw) > spoolStateBytes {
		return ErrWALCorrupt
	}
	if _, charge, err := s.fileUsage(f, spoolStateBytes); err != nil || charge > s.round(spoolStateBytes) {
		return ErrWALCorrupt
	}
	body := raw[:len(raw)-sha256.Size]
	check := sha256.Sum256(body)
	if !bytes.Equal(check[:], raw[len(body):]) || json.Unmarshal(body, &s.state) != nil || !s.state.valid(cfg) {
		return ErrWALCorrupt
	}
	canonical, err := json.Marshal(s.state)
	if err != nil || !bytes.Equal(canonical, body) {
		return ErrWALCorrupt
	}
	return nil
}

func (s *Spool) recover() error {
	names, err := s.dir.Readdirnames(spoolMaxSegments + 3)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) >= spoolMaxSegments+3 {
		return ErrWALCorrupt
	}
	sort.Strings(names)
	pos, seq := s.state.Retired, s.state.RetiredSequence
	var discard []string
	var truncate bool
	for _, name := range names {
		switch name {
		case spoolStateFile:
			continue
		case spoolStatePending:
			discard = append(discard, name)
			continue
		}
		if len(name) != len(segmentName(1)) {
			return ErrWALCorrupt
		}
		raw, err := strconv.ParseUint(name[:16], 16, 64)
		start := WALPosition(raw)
		if err != nil || start == 0 || name != segmentName(start) || start > s.state.Tail+1 {
			return ErrWALCorrupt
		}
		if start <= s.state.Retired || start == s.state.Tail+1 {
			discard = append(discard, name)
			continue
		}
		if start != pos+1 {
			return ErrWALCorrupt
		}
		part, partial, err := s.recoverSegment(start, &pos, &seq)
		if err != nil {
			return err
		}
		truncate = truncate || partial
		s.segments = append(s.segments, part)
	}
	if pos != s.state.Tail || seq != s.state.TailSequence ||
		(len(s.segments) > 0 && s.segments[len(s.segments)-1].start != s.state.TailSegment) {
		return ErrWALCorrupt
	}
	for _, name := range discard {
		f, err := s.openFile(name, walPathOnly)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if truncate {
		tail := &s.segments[len(s.segments)-1]
		f, err := s.openFile(segmentName(tail.start), syscall.O_RDWR)
		if err != nil {
			return err
		}
		err = s.restoreTail(f, tail)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	for _, name := range discard {
		if err := syscall.Unlinkat(int(s.dir.Fd()), name); err != nil {
			return err
		}
	}
	if s.bytes > s.state.Config.MaxBytes {
		return ErrWALCorrupt
	}
	return s.syncDirectory(s.dir)
}

func (s *Spool) recoverSegment(start WALPosition, pos *WALPosition, seq *uint64) (segment, bool, error) {
	f, err := s.openFile(segmentName(start), syscall.O_RDONLY)
	if err != nil {
		return segment{}, false, err
	}
	defer f.Close()
	size, charge, err := s.fileUsage(f, spoolSegmentBytes)
	if err != nil || size == 0 {
		return segment{}, false, ErrWALCorrupt
	}
	part := segment{start: start, size: size, charge: charge}
	if start == s.state.TailSegment {
		part.size = s.state.TailOffset
		if part.size > size {
			return segment{}, false, ErrWALCorrupt
		}
	}
	for offset := int64(0); offset < part.size; {
		e, next, err := readSpoolFrame(f, offset, part.size, s.state.Config.Stream)
		if err != nil || e.source.Sequence <= *seq || *pos >= s.state.Tail {
			return segment{}, false, ErrWALCorrupt
		}
		*pos++
		*seq = e.source.Sequence
		if *pos == s.state.Acknowledged && !s.state.Receipt.matches(e) {
			return segment{}, false, ErrWALCorrupt
		}
		s.index[*seq] = *pos
		part.offsets = append(part.offsets, uint32(offset))
		offset = next
	}
	part.lastSequence = *seq
	s.bytes += part.charge
	return part, part.size < size, nil
}

func (s *Spool) restoreTail(f *os.File, tail *segment) error {
	if err := f.Truncate(tail.size); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	_, charge, err := s.fileUsage(f, spoolSegmentBytes)
	if err == nil {
		s.bytes += charge - tail.charge
		tail.charge = charge
	}
	return err
}
