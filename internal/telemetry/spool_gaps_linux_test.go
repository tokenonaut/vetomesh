package telemetry

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"testing"
	"time"
)

func checkWindow(t *testing.T, w SequenceWindow, retired, tail, total, hidden uint64, want ...[2]uint64) {
	t.Helper()
	var got [][2]uint64
	for first, last := range w.Gaps() {
		got = append(got, [2]uint64{first, last})
	}
	if w.RetiredSequence != retired || w.TailSequence != tail || w.SequenceGaps != total ||
		w.RetiredGaps != hidden || !slices.Equal(got, want) {
		t.Fatalf("retired=%d tail=%d gaps=%d retired gaps=%d ranges=%v", w.RetiredSequence, w.TailSequence, w.SequenceGaps, w.RetiredGaps, got)
	}
}

func snapshotWindow(t *testing.T, s *Spool) SequenceWindow {
	t.Helper()
	w, err := s.SequenceWindow()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func openWindowSpool(t *testing.T) (*Spool, string, SpoolConfig) {
	t.Helper()
	dir := walDir(t)
	cfg := SpoolConfig{ID: "test", Stream: walEvent(t, 1, []byte("fixture")).Source().Stream, DestinationID: "sink",
		Boundary: LocalWALFsync, MaxBytes: 4 << 20, MaxRecords: 4}
	if err := InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir, cfg
}

func TestSequenceWindowSurvivesRestartAndAppend(t *testing.T) {
	s, dir, cfg := openWindowSpool(t)
	first := walEvent(t, 11, []byte("first"))
	checkWindow(t, snapshotWindow(t, s), 0, 0, 0, 0)
	if _, err := s.AppendBatch([]Envelope{first, first, walEvent(t, 12, []byte("next")), walEvent(t, 15, []byte("later"))}); err != nil {
		t.Fatal(err)
	}
	before := snapshotWindow(t, s)
	if _, err := s.Append(walEvent(t, math.MaxUint64, []byte("last"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SequenceWindow(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed spool returned a snapshot: %v", err)
	}
	checkWindow(t, before, 0, 15, 2, 0, [2]uint64{13, 14})
	reopened, err := OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	w := snapshotWindow(t, reopened)
	for range w.Gaps() {
		break
	}
	checkWindow(t, w, 0, math.MaxUint64, math.MaxUint64-14, 0,
		[2]uint64{13, 14}, [2]uint64{16, math.MaxUint64 - 1})
}

func TestSequenceWindowRetainsTheBoundaryAfterPrune(t *testing.T) {
	s, dir, cfg := openWindowSpool(t)
	last := walEvent(t, 15, []byte("last"))
	if _, err := s.AppendBatch([]Envelope{walEvent(t, 10, []byte("first")), last}); err != nil {
		t.Fatal(err)
	}
	before := snapshotWindow(t, s)
	// Supply a synthetic checkpoint so pruning can retire the entire segment.
	receipt := DeliveryReceipt{
		EventID: last.ID(), Digest: fmt.Sprintf("%x", last.Digest()), NativeSHA256: fmt.Sprintf("%x", sha256.Sum256(last.Source().Native)),
		BoundaryID: cfg.DestinationID, Boundary: cfg.Boundary, Fact: ReceivedDurably, AckID: "ack", CommittedAt: time.Unix(42, 0).UTC(),
	}
	if err := s.checkpoint(2, receipt); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneAcknowledged(); err != nil || n != 2 {
		t.Fatalf("prune: %d %v", n, err)
	}
	checkWindow(t, before, 0, 15, 4, 0, [2]uint64{11, 14})
	checkWindow(t, snapshotWindow(t, s), 15, 15, 4, 4)
	if _, err := s.Append(walEvent(t, 17, []byte("retained"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	checkWindow(t, snapshotWindow(t, reopened), 15, 17, 5, 4, [2]uint64{16, 16})
	// No more than 13 skipped positions could precede two records ending at 15.
	reopened.state.SequenceGaps = 15
	if _, err := reopened.SequenceWindow(); !errors.Is(err, ErrWALCorrupt) {
		t.Fatalf("accepted more retired positions than the left anchor allows: %v", err)
	}
	reopened.state.SequenceGaps = 4
	reopened.state.Retired = 1
	reopened.index[16] = 2
	if _, err := reopened.SequenceWindow(); !errors.Is(err, ErrWALCorrupt) {
		t.Fatal("one retired position cannot enclose a gap")
	}
}

func TestSequenceWindowRefusesUncertainOrContradictoryEvidence(t *testing.T) {
	s, _, _ := openWindowSpool(t)
	if _, err := s.AppendBatch([]Envelope{walEvent(t, 3, []byte("first")), walEvent(t, 7, []byte("second"))}); err != nil {
		t.Fatal(err)
	}
	s.uncertain = true
	if _, err := s.SequenceWindow(); !errors.Is(err, ErrWALUncertain) {
		t.Fatalf("uncertain spool returned a snapshot: %v", err)
	}
	s.uncertain = false
	for _, tc := range []struct {
		name  string
		index map[uint64]WALPosition
		gaps  uint64
	}{
		{"missing position", map[uint64]WALPosition{3: 1}, 3},
		{"position before first", map[uint64]WALPosition{3: 0, 7: 2}, 3},
		{"position after tail", map[uint64]WALPosition{3: 1, 7: 3}, 3},
		{"duplicate position", map[uint64]WALPosition{3: 2, 7: 2}, 3},
		{"wrong tail", map[uint64]WALPosition{2: 1, 6: 2}, 3},
		{"out of order", map[uint64]WALPosition{8: 1, 7: 2}, 3},
		{"missing skips", map[uint64]WALPosition{3: 1, 7: 2}, 2},
		{"invented skips", map[uint64]WALPosition{3: 1, 7: 2}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.index, s.state.SequenceGaps = tc.index, tc.gaps
			if _, err := s.SequenceWindow(); !errors.Is(err, ErrWALCorrupt) {
				t.Fatalf("accepted contradictory index or counter: %v", err)
			}
		})
	}
}
