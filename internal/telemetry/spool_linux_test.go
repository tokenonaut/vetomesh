package telemetry_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func testSpoolConfig() telemetry.SpoolConfig {
	return telemetry.SpoolConfig{
		ID: "node-qa", DestinationID: "sink-qa", Boundary: telemetry.LocalWALFsync,
		Stream: telemetry.Stream{TenantID: "tenant-qa", ClusterUID: "cluster-qa", NodeUID: "node-qa",
			BootID: "boot-qa", AgentInstanceID: "instance-qa", Epoch: 7},
		MaxRecords: 3, MaxBytes: 4 << 20,
	}
}

func envelope(t testing.TB, stream telemetry.Stream, sequence uint64, native []byte) telemetry.Envelope {
	t.Helper()
	e, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream: stream, Sequence: sequence, Fact: telemetry.DenyReturned,
		Process: telemetry.Process{HostPID: 3, StartTimeNS: 99}, Native: native,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func privateSpoolDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSegmentedSpoolDurableBatchAndReplay(t *testing.T) {
	cfg := testSpoolConfig()
	dir := privateSpoolDir(t)
	if _, err := telemetry.OpenSpool(dir, cfg); err == nil {
		t.Fatal("opening existing data initialized it implicitly")
	}
	if err := telemetry.InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := envelope(t, cfg.Stream, 2, []byte{0, 0xff, 0, 'a'})
	third := envelope(t, cfg.Stream, 4, []byte("second source record"))
	if _, err := telemetry.OpenSpool(dir, cfg); !errors.Is(err, telemetry.ErrWALLocked) {
		t.Fatalf("parallel writer could open: %v", err)
	}
	positions, err := s.AppendBatch([]telemetry.Envelope{first, first, third})
	if err != nil || len(positions) != 3 || positions[0] != 1 || positions[1] != 1 || positions[2] != 2 {
		t.Fatalf("exact replay in batch: %v %v", positions, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	other := cfg
	other.Stream.TenantID = "elsewhere"
	if _, err := telemetry.OpenSpool(dir, other); err == nil {
		t.Fatal("spool trust could be changed by opening it as another tenant")
	}
	s, err = telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	loaded, err := s.Replay(1)
	if err != nil || loaded.ID() != first.ID() || loaded.Digest() != first.Digest() ||
		loaded.Source().Fact != telemetry.DenyReturned || !bytes.Equal(loaded.Source().Native, []byte{0, 0xff, 0, 'a'}) {
		t.Fatalf("replayed the wrong native event: %v", err)
	}
	if got, err := s.Append(first); err != nil || got != 1 {
		t.Fatalf("exact replay did not retain its position: %v %v", got, err)
	}
	if _, err := s.Append(envelope(t, cfg.Stream, 2, []byte("different"))); !errors.Is(err, telemetry.ErrConflict) {
		t.Fatalf("different bytes at existing position were not a conflict: %v", err)
	}
	if _, err := s.Append(envelope(t, cfg.Stream, 3, []byte("late"))); !errors.Is(err, telemetry.ErrSpoolSequence) {
		t.Fatalf("missing source position was silently reinterpreted: %v", err)
	}
	if _, err := s.Replay(3); !errors.Is(err, io.EOF) {
		t.Fatalf("expected end of log: %v", err)
	}
	if _, err := s.AppendBatch([]telemetry.Envelope{
		envelope(t, cfg.Stream, 5, []byte("fits")),
		envelope(t, cfg.Stream, 6, []byte("exceeds maxRecords as a batch")),
	}); err == nil {
		t.Fatal("capacity admitted part of a bounded batch")
	}
	if got, err := s.Stats(); err != nil || got.Tail != 2 || got.Acknowledged != 0 || got.SequenceGaps != 1 || got.PressureRejected != 2 {
		t.Fatalf("unexpected spool accounting: %+v %v", got, err)
	}
}

func TestSegmentedInitializationPreservesLegacyWAL(t *testing.T) {
	cfg := testSpoolConfig()
	dir := privateSpoolDir(t)
	w, err := telemetry.OpenWAL(dir, 3, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	first := envelope(t, cfg.Stream, 2, []byte("legacy"))
	if p, err := w.Append(first); err != nil || p != 1 {
		t.Fatalf("legacy append: %d %v", p, err)
	}
	w.Close()
	path := filepath.Join(dir, "0000000000000001.wal")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := telemetry.InitializeSpool(dir, cfg); err == nil {
		t.Fatal("segmented initialization overwrote legacy data")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("legacy data was modified: %v", err)
	}
	w, err = telemetry.OpenWAL(dir, 3, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	got, err := w.Replay(1)
	if err != nil || got.ID() != first.ID() {
		t.Fatalf("legacy recovery broke: %v", err)
	}
}
