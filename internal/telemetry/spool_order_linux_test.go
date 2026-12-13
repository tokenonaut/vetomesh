package telemetry

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestNewSegmentSyncPrecedesDurableMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := SpoolConfig{ID: "test", Stream: Stream{TenantID: "t", ClusterUID: "c", NodeUID: "n", BootID: "b",
		AgentInstanceID: "a", Epoch: 1}, DestinationID: "sink", Boundary: LocalWALFsync, MaxBytes: 4 << 20, MaxRecords: 2}
	if err := InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, spoolStateFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := BuildEnvelope(Observation{Stream: cfg.Stream, Sequence: 1, Fact: Matched, Native: []byte("first group")})
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fail := errors.New("injected first segment directory sync failure")
	var checked bool
	s.syncDirectory = func(f *os.File) error {
		pending, err := os.Stat(filepath.Join(dir, segmentName(1)))
		current, readErr := os.ReadFile(path)
		if err != nil || pending.Size() == 0 || readErr != nil || !bytes.Equal(current, before) {
			t.Errorf("first directory sync did not preserve the previous checkpoint: %v %v", err, readErr)
		}
		checked = true
		return fail
	}
	if p, err := s.Append(e); p != 0 || !checked || !errors.Is(err, ErrWALUncertain) || !errors.Is(err, fail) {
		t.Fatalf("new segment was accepted without its directory entry: %d %v", p, err)
	}
	if _, err := s.Append(e); !errors.Is(err, ErrWALUncertain) {
		t.Fatalf("uncertain writer continued: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Replay(1); !errors.Is(err, io.EOF) {
		t.Fatalf("uncertain segment passed the original checkpoint: %v", err)
	}
	if p, err := s.Append(e); p != 1 || err != nil {
		t.Fatalf("restart could not reuse the uncommitted position: %d %v", p, err)
	}
}
