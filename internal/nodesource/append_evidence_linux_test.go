package nodesource

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppendEvidenceWithholdsUncertainTimingWithoutLosingDurableEvent(t *testing.T) {
	for _, failure := range []string{"clock-rollback", "cursor-publication"} {
		t.Run(failure, func(t *testing.T) {
			cfg, authority := sourceFixture(t, 2)
			if err := Initialize(cfg); err != nil {
				t.Fatal(err)
			}
			line := fixtureLine(cfg, time.Now())
			authority.record(t, cfg, line, 0, cfg.PolicyUID)
			appendFixture(t, cfg.ExportPath, line)
			s := openFixture(t, cfg, authority.evidence())
			before := time.Now()
			calls := 0
			s.appendClock = func() time.Time {
				calls++
				if calls == 1 {
					return before
				}
				if failure == "clock-rollback" {
					return before.Add(-time.Millisecond)
				}
				// Fail final cursor publication after a successful spool append.
				if err := os.WriteFile(filepath.Join(cfg.CursorDir, cursorStage), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return time.Now()
			}
			result, err := s.Step(t.Context())
			if result.AppendEvidence != nil || calls != 2 {
				t.Fatalf("published inconclusive evidence: %+v, %d samples", result, calls)
			}
			if failure == "clock-rollback" && (err != nil || result.Position != 1) ||
				failure == "cursor-publication" && (!errors.Is(err, os.ErrExist) || result.Position != 0) {
				t.Fatalf("unexpected source result: %+v %v", result, err)
			}
			original, err := s.spool.Replay(1)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = openFixture(t, cfg, authority.evidence())
			defer s.Close()
			s.EnableAppendEvidence()
			result, err = s.Step(t.Context())
			if err != nil || result.AppendEvidence != nil || failure == "cursor-publication" && result.Position != 1 {
				t.Fatalf("reopened source invented append timing: %+v %v", result, err)
			}
			restored, err := s.spool.Replay(1)
			if err != nil || restored.ID() != original.ID() || restored.Digest() != original.Digest() {
				t.Fatalf("reopen lost the committed observation: %+v %v", restored, err)
			}
		})
	}
}
