package nodesource

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestInitializeRecoversOriginalExportEOFFromPristineStage(t *testing.T) {
	cfg, authority := sourceFixture(t, 3)
	historical := fixtureLine(cfg, time.Now().Add(-time.Second))
	appendFixture(t, cfg.ExportPath, historical)
	stageInitialization(t, cfg)
	tail := fixtureLine(cfg, time.Now())
	authority.record(t, cfg, tail, int64(len(historical)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, tail)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	defer s.Close()
	if status, err := s.Status(); err != nil || status.Offset != int64(len(historical)) || status.Spool.Tail != 0 {
		t.Fatalf("initialization changed the original EOF or admitted an event: %+v %v", status, err)
	}
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("entry after the original EOF was lost: %+v %v", r, err)
	}
}

func TestInitializeRejectsAmbiguousStage(t *testing.T) {
	for _, name := range []string{"corrupt", "different enrollment", "non-pristine", "changed export", "used spool", "extra file"} {
		t.Run(name, func(t *testing.T) {
			cfg, authority := sourceFixture(t, 3)
			appendFixture(t, cfg.ExportPath, fixtureLine(cfg, time.Now()))
			if err := Initialize(cfg); err != nil {
				t.Fatal(err)
			}
			if name == "non-pristine" {
				s := openFixture(t, cfg, authority.evidence())
				later := s.state
				later.Statistics.Excluded++
				if err := errors.Join(s.save(later), s.Close()); err != nil {
					t.Fatal(err)
				}
			}
			moveToStage(t, cfg)
			staged := filepath.Join(cfg.CursorDir, cursorStage)
			switch name {
			case "corrupt":
				if err := os.WriteFile(staged, []byte("torn record"), 0600); err != nil {
					t.Fatal(err)
				}
			case "different enrollment":
				cfg.NotBefore = cfg.NotBefore.Add(-time.Second)
			case "changed export":
				if err := os.Truncate(cfg.ExportPath, 0); err != nil {
					t.Fatal(err)
				}
			case "used spool":
				spool, err := telemetry.OpenSpool(cfg.SpoolDir, cfg.Spool)
				if err != nil {
					t.Fatal(err)
				}
				e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: cfg.Spool.Stream, Sequence: 1,
					Fact: telemetry.Matched, Native: []byte("fixture event")})
				if err != nil {
					t.Fatal(err)
				}
				_, err = spool.Append(e)
				if err := errors.Join(err, spool.Close()); err != nil {
					t.Fatal(err)
				}
			case "extra file":
				if err := os.WriteFile(filepath.Join(cfg.CursorDir, "extra"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := Initialize(cfg); !errors.Is(err, errCursor) {
				t.Fatalf("ambiguous stage did not fail closed: %v", err)
			}
			if _, err := os.Stat(filepath.Join(cfg.CursorDir, cursorFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed initialization published a cursor: %v", err)
			}
			if _, err := os.Stat(staged); err != nil {
				t.Fatalf("failed initialization discarded the stage: %v", err)
			}
		})
	}
}

func stageInitialization(t *testing.T, cfg Config) {
	t.Helper()
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	moveToStage(t, cfg)
}

func moveToStage(t *testing.T, cfg Config) {
	t.Helper()
	if err := os.Rename(filepath.Join(cfg.CursorDir, cursorFile), filepath.Join(cfg.CursorDir, cursorStage)); err != nil {
		t.Fatal(err)
	}
}
