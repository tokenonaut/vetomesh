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

func TestSegmentedSpoolRecoversOnlyDurablePrefix(t *testing.T) {
	cfg := testSpoolConfig()
	first := envelope(t, cfg.Stream, 1, []byte("durable source bytes"))
	second := envelope(t, cfg.Stream, 2, []byte("next source bytes"))
	for _, corrupt := range []bool{false, true} {
		name := "only uncommitted suffix"
		if corrupt {
			name = "committed bytes damaged"
		}
		t.Run(name, func(t *testing.T) {
			dir := privateSpoolDir(t)
			if err := telemetry.InitializeSpool(dir, cfg); err != nil {
				t.Fatal(err)
			}
			s, err := telemetry.OpenSpool(dir, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if p, err := s.Append(first); err != nil || p != 1 {
				t.Fatalf("append: %d %v", p, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "0000000000000001.seg")
			durable, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if corrupt {
				durable[len(durable)-1] ^= 0xff
			}
			damaged := append(bytes.Clone(durable), []byte("torn group")...)
			if err := os.WriteFile(path, damaged, 0600); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"0000000000000002.seg", ".spool-v2.pending"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("interrupted"), 0000); err != nil {
					t.Fatal(err)
				}
			}
			s, err = telemetry.OpenSpool(dir, cfg)
			if corrupt {
				if !errors.Is(err, telemetry.ErrWALCorrupt) {
					t.Fatalf("committed corruption was discarded as an interrupted append: %v", err)
				}
				after, readErr := os.ReadFile(path)
				if readErr != nil || !bytes.Equal(after, damaged) {
					t.Fatalf("failed recovery changed committed data: %v", readErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, durable) {
				t.Fatalf("recovery changed the durable prefix: %v", err)
			}
			if _, err := s.Replay(2); !errors.Is(err, io.EOF) {
				t.Fatalf("interrupted append became visible: %v", err)
			}
			if p, err := s.Append(second); err != nil || p != 2 {
				t.Fatalf("could not resume append after interruption: %d %v", p, err)
			}
		})
	}
}

func TestSegmentedSpoolBoundsStorageAndRollsOver(t *testing.T) {
	cfg := testSpoolConfig()
	cfg.MaxRecords = 25
	cfg.MaxBytes = 17 << 20
	dir := privateSpoolDir(t)
	if err := telemetry.InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xaa}, telemetry.MaxNativeBytes-1200)
	events := make([]telemetry.Envelope, 16)
	for i := range events {
		events[i] = envelope(t, cfg.Stream, uint64(i+1), payload)
	}
	if p, err := s.AppendBatch(events); err != nil || p[len(p)-1] != 16 {
		t.Fatalf("first segment: %v %v", p, err)
	}
	// The seventeenth frame fits in a new segment and in the remaining
	// filesystem allocation budget. The eighteenth would exceed the budget.
	if pos, err := s.Append(envelope(t, cfg.Stream, 17, payload)); err != nil || pos != 17 {
		t.Fatalf("next segment: %d %v", pos, err)
	}
	var pressure *telemetry.WALPressure
	if _, err := s.Append(envelope(t, cfg.Stream, 18, payload)); !errors.As(err, &pressure) || pressure.Gap.Sequence != 18 {
		t.Fatalf("allocation bound was bypassed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if stats, err := s.Stats(); err != nil || stats.Segments != 2 || stats.Retained != 17 || stats.Bytes > cfg.MaxBytes {
		t.Fatalf("incorrect roll-over charge: %+v %v", stats, err)
	}
	for i := range uint64(17) {
		e, err := s.Replay(telemetry.WALPosition(i + 1))
		if err != nil || e.Source().Sequence != i+1 {
			t.Fatalf("lost record at segment boundary: %d %v", i+1, err)
		}
	}
}
