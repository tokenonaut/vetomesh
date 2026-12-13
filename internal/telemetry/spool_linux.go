package telemetry

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"sort"
	"sync"
	"syscall"
)

const (
	spoolFrameHeader = 4 + 4 + 8 + 4 + 8 + 1 + 32
	// MaxSpoolBatch bounds both append groups and checkpoint intervals.
	MaxSpoolBatch = 256
)

var (
	ErrInvalidSpool     = errors.New("invalid enrolled spool configuration or directory")
	ErrSpoolSequence    = errors.New("new source sequence must increase within the enrolled spool")
	ErrSpoolRetired     = errors.New("source sequence or spool position has been retired")
	ErrSpoolBatch       = errors.New("spool group exceeds its record or byte limit")
	ErrDeliveryBusy     = errors.New("spool delivery already in progress")
	ErrSpoolDestination = errors.New("collector enrollment does not match the spool")
)

// SpoolConfig pins one origin stream and one named collector commit boundary.
type SpoolConfig struct {
	ID, DestinationID string
	Stream            Stream
	Boundary          Boundary
	MaxRecords        int
	MaxBytes          int64
}

// Spool stores source records compactly, with one writer per private directory.
// Disk I/O belongs on an asynchronous worker.
type Spool struct {
	mu, delivery                       sync.Mutex
	dir                                *os.File
	state                              spoolState
	segments                           []segment
	index                              map[uint64]WALPosition
	block, bytes                       int64
	pressureRejected, deliveryFailures uint64
	uncertain                          bool
	syncDirectory                      func(*os.File) error
}

// SpoolStats keeps source gaps distinct from rejection and receipt progress.
type SpoolStats struct {
	Tail, Acknowledged, Retired                      WALPosition
	Retained                                         int
	Bytes                                            int64
	Segments                                         int
	SequenceGaps, PressureRejected, DeliveryFailures uint64
}

// InitializeSpool provisions only an already-created, private empty directory.
func InitializeSpool(directory string, cfg SpoolConfig) error {
	s, err := openSpoolDirectory(directory, cfg)
	if err != nil {
		return err
	}
	defer s.dir.Close()
	names, err := s.dir.Readdirnames(1)
	if !errors.Is(err, io.EOF) || len(names) != 0 {
		return ErrInvalidSpool
	}
	return s.save(s.state)
}

// OpenSpool checks the external enrollment and verifies committed data before
// discarding an interrupted write beyond the durable state.
func OpenSpool(directory string, cfg SpoolConfig) (*Spool, error) {
	s, err := openSpoolDirectory(directory, cfg)
	if err != nil {
		return nil, err
	}
	if err = s.load(cfg); err == nil {
		err = s.recover()
	}
	if err != nil {
		s.dir.Close()
		return nil, err
	}
	return s, nil
}

func (s *Spool) usable() error {
	if s.dir == nil {
		return os.ErrClosed
	}
	if s.uncertain {
		return ErrWALUncertain
	}
	return nil
}

func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == nil {
		return os.ErrClosed
	}
	err := s.dir.Close()
	s.dir = nil
	return err
}

func (s *Spool) Stats() (SpoolStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return SpoolStats{}, err
	}
	m := s.state
	return SpoolStats{
		Tail: m.Tail, Acknowledged: m.Acknowledged, Retired: m.Retired,
		Retained: len(s.index), Bytes: s.bytes, Segments: len(s.segments),
		SequenceGaps: m.SequenceGaps, PressureRejected: s.pressureRejected, DeliveryFailures: s.deliveryFailures,
	}, nil
}

func appendSpoolFrame(dst []byte, e Envelope) []byte {
	dst = append(dst, "VMW2"...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(e.source.Native)))
	dst = binary.BigEndian.AppendUint64(dst, e.source.Sequence)
	dst = binary.BigEndian.AppendUint32(dst, e.source.Process.HostPID)
	dst = binary.BigEndian.AppendUint64(dst, e.source.Process.StartTimeNS)
	switch e.source.Fact {
	case Matched:
		dst = append(dst, 1)
	case DenyReturned:
		dst = append(dst, 2)
	case OperationDenied:
		dst = append(dst, 3)
	}
	dst = append(dst, e.digest[:]...)
	return append(dst, e.source.Native...)
}

func readSpoolFrame(r io.ReaderAt, offset, end int64, stream Stream) (Envelope, int64, error) {
	var header [spoolFrameHeader]byte
	if end-offset < spoolFrameHeader {
		return Envelope{}, 0, ErrWALCorrupt
	}
	if _, err := r.ReadAt(header[:], offset); err != nil || string(header[:4]) != "VMW2" {
		return Envelope{}, 0, ErrWALCorrupt
	}
	size := int64(binary.BigEndian.Uint32(header[4:8]))
	next := offset + spoolFrameHeader + size
	if size <= 0 || size > MaxNativeBytes || next > end {
		return Envelope{}, 0, ErrWALCorrupt
	}
	o := Observation{Stream: stream, Sequence: binary.BigEndian.Uint64(header[8:16]),
		Process: Process{HostPID: binary.BigEndian.Uint32(header[16:20]), StartTimeNS: binary.BigEndian.Uint64(header[20:28])},
		Native:  make([]byte, int(size)),
	}
	switch header[28] {
	case 1:
		o.Fact = Matched
	case 2:
		o.Fact = DenyReturned
	case 3:
		o.Fact = OperationDenied
	default:
		return Envelope{}, 0, ErrWALCorrupt
	}
	if _, err := r.ReadAt(o.Native, offset+spoolFrameHeader); err != nil {
		return Envelope{}, 0, ErrWALCorrupt
	}
	e, err := BuildEnvelope(o)
	if err != nil || !bytes.Equal(e.digest[:], header[29:]) {
		return Envelope{}, 0, ErrWALCorrupt
	}
	return e, next, nil
}

func (s *Spool) Append(e Envelope) (WALPosition, error) {
	positions, err := s.AppendBatch([]Envelope{e})
	if err != nil {
		return 0, err
	}
	return positions[0], nil
}

// AppendBatch validates every input before writing. A successful call returns
// one durable position per input, preserving existing positions for replays.
func (s *Spool) AppendBatch(events []Envelope) ([]WALPosition, error) {
	if len(events) == 0 || len(events) > MaxSpoolBatch {
		return nil, ErrSpoolBatch
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	m := s.state
	positions := make([]WALPosition, len(events))
	fresh := make([]Envelope, 0, len(events))
	pending := make(map[uint64]int, len(events))
	var total int64
	for i, e := range events {
		if e.id == "" || e.source.Stream != m.Config.Stream {
			return nil, ErrUnauthenticated
		}
		seq := e.source.Sequence
		if seq <= m.RetiredSequence {
			return nil, ErrSpoolRetired
		}
		if pos := s.index[seq]; pos != 0 {
			old, err := s.replay(pos)
			if err != nil {
				return nil, err
			}
			if old.digest != e.digest {
				return nil, ErrConflict
			}
			positions[i] = pos
			continue
		}
		if k, ok := pending[seq]; ok {
			if fresh[k].digest != e.digest {
				return nil, ErrConflict
			}
			positions[i] = s.state.Tail + WALPosition(k+1)
			continue
		}
		if seq <= m.TailSequence {
			return nil, ErrSpoolSequence
		}
		if m.Tail >= math.MaxUint64-1 {
			return nil, ErrSpoolBatch
		}
		total += int64(spoolFrameHeader + len(e.source.Native))
		if total > spoolSegmentBytes {
			return nil, ErrSpoolBatch
		}
		if m.TailSequence != 0 {
			m.SequenceGaps += seq - m.TailSequence - 1
		}
		m.TailSequence, m.Tail = seq, m.Tail+1
		positions[i] = m.Tail
		pending[seq] = len(fresh)
		fresh = append(fresh, e)
	}
	if len(fresh) == 0 {
		return positions, nil
	}
	tail := segment{start: s.state.Tail + 1}
	if n := len(s.segments); n > 0 && s.segments[n-1].size+total <= spoolSegmentBytes {
		tail = s.segments[n-1]
	}
	remaining := m.Config.MaxBytes - s.bytes + tail.charge
	pressure := &WALPressure{Gap{Stream: m.Config.Stream, Sequence: fresh[0].source.Sequence, Reason: WALCapacity}}
	if len(s.index)+len(fresh) > m.Config.MaxRecords || max(s.round(tail.size+total), tail.charge) > remaining {
		s.pressureRejected += uint64(len(fresh))
		return nil, pressure
	}
	if err := s.appendGroup(&tail, m, fresh, total, remaining); err != nil {
		if errors.Is(err, errSpoolAllocation) {
			s.pressureRejected += uint64(len(fresh))
			return nil, pressure
		}
		s.uncertain = true
		return nil, errors.Join(ErrWALUncertain, err)
	}
	return positions, nil
}

var errSpoolAllocation = errors.New("filesystem allocated more space than the spool budget")

func (s *Spool) appendGroup(tail *segment, state spoolState, fresh []Envelope, total, limit int64) error {
	newSegment := tail.size == 0
	flags := syscall.O_WRONLY
	if newSegment {
		flags |= syscall.O_CREAT | syscall.O_EXCL
	}
	name := segmentName(tail.start)
	f, err := s.openFile(name, flags)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() != tail.size {
		return ErrWALCorrupt
	}
	group := make([]byte, 0, int(total))
	offsets := make([]uint32, 0, len(fresh))
	for _, e := range fresh {
		offsets = append(offsets, uint32(tail.size+int64(len(group))))
		group = appendSpoolFrame(group, e)
	}
	if _, err := f.WriteAt(group, tail.size); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	size, charge, err := s.fileUsage(f, spoolSegmentBytes)
	if err != nil || size != tail.size+total {
		return ErrWALCorrupt
	}
	if charge > limit {
		if newSegment {
			if err := syscall.Unlinkat(int(s.dir.Fd()), name); err != nil {
				return err
			}
		} else if err := s.restoreTail(f, tail); err != nil {
			return err
		} else {
			s.segments[len(s.segments)-1].charge = tail.charge
		}
		if err := s.syncDirectory(s.dir); err != nil {
			return err
		}
		if s.bytes > state.Config.MaxBytes {
			return ErrWALCorrupt
		}
		return errSpoolAllocation
	}
	if newSegment {
		// Commit the segment directory entry before metadata can name it.
		if err := s.syncDirectory(s.dir); err != nil {
			return err
		}
	}
	state.TailSegment, state.TailOffset = tail.start, size
	if err := s.save(state); err != nil {
		return err
	}
	s.bytes += charge - tail.charge
	tail.size, tail.charge, tail.lastSequence = size, charge, state.TailSequence
	tail.offsets = append(tail.offsets, offsets...)
	if newSegment {
		s.segments = append(s.segments, *tail)
	} else {
		s.segments[len(s.segments)-1] = *tail
	}
	for i, e := range fresh {
		s.index[e.source.Sequence] = s.state.Tail + WALPosition(i+1)
	}
	s.state = state
	return nil
}

func (s *Spool) Replay(position WALPosition) (Envelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return Envelope{}, err
	}
	return s.replay(position)
}

func (s *Spool) replay(pos WALPosition) (Envelope, error) {
	if pos == 0 || pos > s.state.Tail {
		return Envelope{}, io.EOF
	}
	if pos <= s.state.Retired {
		return Envelope{}, ErrSpoolRetired
	}
	i := sort.Search(len(s.segments), func(i int) bool { return s.segments[i].end() >= pos })
	if i == len(s.segments) {
		return Envelope{}, ErrWALCorrupt
	}
	segment := s.segments[i]
	index := pos - segment.start
	if index >= WALPosition(len(segment.offsets)) {
		return Envelope{}, ErrWALCorrupt
	}
	end := segment.size
	if index+1 < WALPosition(len(segment.offsets)) {
		end = int64(segment.offsets[index+1])
	}
	f, err := s.openFile(segmentName(segment.start), syscall.O_RDONLY)
	if err != nil {
		return Envelope{}, err
	}
	defer f.Close()
	e, next, err := readSpoolFrame(f, int64(segment.offsets[index]), end, s.state.Config.Stream)
	if err != nil || next != end || s.index[e.source.Sequence] != pos {
		return Envelope{}, ErrWALCorrupt
	}
	return e, nil
}

// DeliveryResult reports network attempts and verified receipts separately from
// the locally durable checkpoint. Receipt is the last checkpointed response.
type DeliveryResult struct {
	Attempted, Verified int
	Checkpoint          WALPosition
	Receipt             *DeliveryReceipt
}

// Deliver sends a bounded prefix. Verified receipts are checkpointed together.
// A failed request stops the prefix, leaving that position available for replay.
func (s *Spool) Deliver(ctx context.Context, c *CollectorClient, limit int) (DeliveryResult, error) {
	if limit <= 0 || limit > MaxSpoolBatch {
		return DeliveryResult{}, ErrSpoolBatch
	}
	if !s.delivery.TryLock() {
		return DeliveryResult{}, ErrDeliveryBusy
	}
	defer s.delivery.Unlock()
	s.mu.Lock()
	m, err := s.state, s.usable()
	s.mu.Unlock()
	if err != nil {
		return DeliveryResult{}, err
	}
	if c == nil || c.client == nil || c.dest.Stream != m.Config.Stream || c.dest.ID != m.Config.DestinationID || c.dest.Boundary != m.Config.Boundary {
		return DeliveryResult{}, ErrSpoolDestination
	}
	if c.dest.Batch {
		return s.deliverBatch(ctx, m, c, limit)
	}
	res := DeliveryResult{Checkpoint: m.Acknowledged, Receipt: cloneReceipt(m.Receipt)}
	var last DeliveryReceipt
	for pos := m.Acknowledged + 1; pos <= m.Tail && res.Attempted < limit; pos++ {
		if err = ctx.Err(); err != nil {
			break
		}
		e, readErr := s.Replay(pos)
		if readErr != nil {
			err = readErr
			break
		}
		res.Attempted++
		receipt, sendErr := c.send(ctx, e)
		if sendErr != nil {
			err = sendErr
			break
		}
		res.Verified++
		last = receipt
	}
	if res.Attempted > res.Verified {
		s.mu.Lock()
		s.deliveryFailures++
		s.mu.Unlock()
	}
	if res.Verified == 0 {
		return res, err
	}
	checkpoint := m.Acknowledged + WALPosition(res.Verified)
	if commitErr := s.checkpoint(checkpoint, last); commitErr != nil {
		return res, errors.Join(err, commitErr)
	}
	res.Checkpoint, res.Receipt = checkpoint, cloneReceipt(&last)
	return res, err
}

func (s *Spool) deliverBatch(ctx context.Context, m spoolState, c *CollectorClient, limit int) (DeliveryResult, error) {
	res := DeliveryResult{Checkpoint: m.Acknowledged, Receipt: cloneReceipt(m.Receipt)}
	var events []Envelope
	var total int
	for pos := m.Acknowledged + 1; pos <= m.Tail && len(events) < limit; pos++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		e, err := s.Replay(pos)
		if err != nil {
			return res, err
		}
		total += len(e.source.Native)
		if total > MaxCollectorBatchNativeBytes {
			break
		}
		events = append(events, e)
	}
	if len(events) == 0 {
		return res, nil
	}
	res.Attempted = len(events)
	receipts, err := c.sendBatch(ctx, events)
	if err != nil {
		s.mu.Lock()
		s.deliveryFailures += uint64(res.Attempted)
		s.mu.Unlock()
		return res, err
	}
	res.Verified = len(receipts)
	checkpoint, last := m.Acknowledged+WALPosition(res.Verified), receipts[len(receipts)-1]
	if err := s.checkpoint(checkpoint, last); err != nil {
		return res, err
	}
	res.Checkpoint, res.Receipt = checkpoint, cloneReceipt(&last)
	return res, nil
}

// LastReceipt returns a copy of the last checkpointed receipt, or nil before
// the first acknowledgement. It does not attempt delivery.
func (s *Spool) LastReceipt() (*DeliveryReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	return cloneReceipt(s.state.Receipt), nil
}

func cloneReceipt(r *DeliveryReceipt) *DeliveryReceipt {
	if r == nil {
		return nil
	}
	copy := *r
	return &copy
}

func (s *Spool) checkpoint(pos WALPosition, receipt DeliveryReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	state := s.state
	state.Acknowledged, state.Receipt = pos, &receipt
	if err := s.save(state); err != nil {
		s.uncertain = true
		return errors.Join(ErrWALUncertain, err)
	}
	s.state = state
	return nil
}

// PruneAcknowledged explicitly retires fully acknowledged segments. Positions
// stay stable and older source positions cannot be admitted after retirement.
func (s *Spool) PruneAcknowledged() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return 0, err
	}
	state := s.state
	n := sort.Search(len(s.segments), func(i int) bool { return s.segments[i].end() > state.Acknowledged })
	if n == 0 {
		return 0, nil
	}
	state.Retired, state.RetiredSequence = s.segments[n-1].end(), s.segments[n-1].lastSequence
	if state.Retired == state.Tail {
		state.TailSegment, state.TailOffset = 0, 0
	}
	if err := s.save(state); err != nil {
		s.uncertain = true
		return 0, errors.Join(ErrWALUncertain, err)
	}
	for _, part := range s.segments[:n] {
		if err := syscall.Unlinkat(int(s.dir.Fd()), segmentName(part.start)); err != nil {
			s.uncertain = true
			return 0, errors.Join(ErrWALUncertain, err)
		}
		s.bytes -= part.charge
	}
	if err := s.syncDirectory(s.dir); err != nil {
		s.uncertain = true
		return 0, errors.Join(ErrWALUncertain, err)
	}
	removed := int(state.Retired - s.state.Retired)
	clear(s.segments[:n])
	s.segments = s.segments[n:]
	for seq := range s.index {
		if seq <= state.RetiredSequence {
			delete(s.index, seq)
		}
	}
	s.state = state
	return removed, nil
}
