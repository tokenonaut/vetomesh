package nodesource

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func gapStatus(t *testing.T, s *Source) Status {
	t.Helper()
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func stepGap(t *testing.T, s *Source) {
	t.Helper()
	if result, err := s.Step(t.Context()); err != nil || !result.Progress || result.Position != 0 {
		t.Fatalf("expected a source-only transition: %+v %v", result, err)
	}
}

func readGapCursor(t *testing.T, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cfg.CursorDir, cursorFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSourceTracksExactOversizedPrefixUntilDelimiterOrReplacement(t *testing.T) {
	cfg, authority := sourceFixture(t, 2)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	oversized := strings.Repeat("X", maxLine+9)
	appendFixture(t, cfg.ExportPath, oversized)
	stepGap(t, s)
	first := gapStatus(t, s)
	if len(first.Gaps.Entries) != 1 {
		t.Fatalf("oversized frame did not open one interval: %+v", first)
	}
	gap := first.Gaps.Entries[0]
	if gap.Reason != GapOversizedRecord || gap.Opened.Offset != 0 || gap.DiscardedThrough != maxLine+1 || gap.EndReason != "" {
		t.Fatalf("wrong initial oversized prefix: %+v", gap)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, authority.evidence())
	defer s.Close()
	stepGap(t, s)
	status := gapStatus(t, s)
	if status.Statistics.Oversized != 1 || len(status.Gaps.Entries) != 1 ||
		status.Gaps.Entries[0].DiscardedThrough != int64(len(oversized)) || status.Gaps.Entries[0].Opened != gap.Opened {
		t.Fatalf("reopened discard changed the original interval: %+v", status)
	}
	line := fixtureLine(cfg, time.Now())
	authority.record(t, cfg, line, int64(len(oversized)+1), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, "\n"+line)
	stepGap(t, s)
	complete := gapStatus(t, s).Gaps.Entries[0]
	if complete.EndReason != GapDelimiter || complete.Closed.File != gap.Opened.File ||
		complete.DiscardedThrough != int64(len(oversized)+1) || complete.Closed.Offset != complete.DiscardedThrough {
		t.Fatalf("discard did not end at the observed delimiter: %+v", complete)
	}
	if result, err := s.Step(t.Context()); err != nil || result.Position != 1 {
		t.Fatalf("source did not resume admission after the delimiter: %+v %v", result, err)
	}
	appendFixture(t, cfg.ExportPath, oversized)
	stepGap(t, s)
	if err := os.Rename(cfg.ExportPath, cfg.ExportPath+".archived"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ExportPath, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	status = gapStatus(t, s)
	if status.Statistics.Oversized != 2 || len(status.Gaps.Entries) != 3 {
		t.Fatalf("replacement lost the in-progress oversized frame: %+v", status)
	}
	interrupted, rotation := status.Gaps.Entries[1], status.Gaps.Entries[2]
	start := int64(len(oversized) + 1 + len(line))
	if interrupted.Reason != GapOversizedRecord || interrupted.EndReason != GapReplacement ||
		interrupted.Opened.Offset != start || interrupted.DiscardedThrough != start+maxLine+1 ||
		interrupted.Closed != rotation.Closed || interrupted.Closed.File == interrupted.Opened.File {
		t.Fatalf("replacement implied a complete discard across file incarnations: %+v %+v", interrupted, rotation)
	}
}

func TestSourceRetainsLegacyFlagsWithoutBackdatingHistory(t *testing.T) {
	cfg, authority := sourceFixture(t, 2)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	appendFixture(t, cfg.ExportPath, strings.Repeat("X", maxLine+1))
	stepGap(t, s)
	if err := os.Truncate(cfg.ExportPath, 0); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	old := cfg.ExportPath + ".old"
	if err := os.Rename(cfg.ExportPath, old); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)

	// Older writers emitted the same cursor fields without Gaps.
	legacy := s.state
	legacy.Gaps = nil
	legacy.Statistics.MissingExports += 12
	if err := errors.Join(saveCursor(s.dir, legacy), s.Close()); err != nil {
		t.Fatal(err)
	}
	original := readGapCursor(t, cfg)
	drain, err := OpenDrain(cfg)
	if err != nil {
		t.Fatal(err)
	}
	status := gapStatus(t, drain)
	if err := drain.Close(); err != nil {
		t.Fatal(err)
	}
	if !status.ExportMissing || !status.Truncated || status.Statistics.MissingExports != 13 || status.Gaps.LastEpoch != 3 ||
		len(status.Gaps.Entries) != 3 || !bytes.Equal(original, readGapCursor(t, cfg)) {
		t.Fatalf("read-only status did not preserve legacy flags and cursor bytes: %+v", status)
	}
	for i, reason := range []GapReason{GapMissingExport, GapTruncation, GapOversizedRecord} {
		e := status.Gaps.Entries[i]
		if e.Reason != reason || e.Epoch != uint64(i+1) || e.Opened != (GapObservation{}) ||
			e.EndReason != "" || e.DiscardedThrough != 0 {
			t.Fatalf("invented a retrospective opening or discard: %+v", e)
		}
	}
	s = openFixture(t, cfg, authority.evidence())
	defer s.Close()
	if err := os.Rename(old, cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	status = gapStatus(t, s)
	if status.ExportMissing || !status.Truncated || status.Gaps.LastEpoch != 3 ||
		status.Gaps.Entries[0].EndReason != GapExportPresent || status.Gaps.Entries[1].EndReason != "" ||
		status.Gaps.Entries[2].EndReason != "" {
		t.Fatalf("same-file return resolved an independent legacy gap: %+v", status)
	}
	if err := os.Rename(cfg.ExportPath, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ExportPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	status = gapStatus(t, s)
	if len(status.Gaps.Entries) != 4 || status.Gaps.LastEpoch != 4 {
		t.Fatalf("replacement did not retain the legacy evidence: %+v", status)
	}
	for _, e := range status.Gaps.Entries[1:3] {
		if e.Opened != (GapObservation{}) || e.EndReason != GapReplacement || e.Closed.ObservedAt.IsZero() ||
			e.Closed.Offset != 0 || e.DiscardedThrough != 0 {
			t.Fatalf("replacement invented a legacy opening or lost its observed close: %+v", e)
		}
	}
}

func TestSourceEvictsOnlyClosedGapsAndReportsClockRollback(t *testing.T) {
	cfg, authority := sourceFixture(t, 2)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	s.gapClock = func() time.Time { return at }
	appendFixture(t, cfg.ExportPath, strings.Repeat("X", maxLine+1))
	stepGap(t, s)
	// Every later sample regresses after the first observation, even after reopening.
	at = at.Add(-time.Hour)
	parked := cfg.ExportPath + ".parked"
	for range retainedClosedGaps + 3 {
		if err := os.Rename(cfg.ExportPath, parked); err != nil {
			t.Fatal(err)
		}
		stepGap(t, s)
		if err := os.Rename(parked, cfg.ExportPath); err != nil {
			t.Fatal(err)
		}
		stepGap(t, s)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, authority.evidence())
	defer func() { _ = s.Close() }()
	status := gapStatus(t, s)
	if status.Gaps.Evicted != 3 || status.Gaps.LastEpoch != 12 || len(status.Gaps.Entries) != 9 ||
		status.Statistics.MissingExports != 11 || status.Statistics.Oversized != 1 {
		t.Fatalf("wrong bounded gap history: %+v", status)
	}
	e := status.Gaps.Entries[0]
	if e.Epoch != 1 || e.Reason != GapOversizedRecord || e.EndReason != "" || !e.Opened.ObservedAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("open older interval was evicted or rewritten: %+v", e)
	}
	for i, e := range status.Gaps.Entries[1:] {
		if e.Epoch != uint64(i+5) || e.Reason != GapMissingExport || e.EndReason != GapExportPresent ||
			!e.Opened.ObservedAt.IsZero() || !e.Closed.ObservedAt.IsZero() ||
			e.Opened.File != e.Closed.File || e.Opened.Offset != maxLine+1 || e.Closed.Offset != maxLine+1 {
			t.Fatalf("reordered history or fabricated a wall-clock sample: %+v", e)
		}
	}
	s.gapClock = func() time.Time { return at }
	appendFixture(t, cfg.ExportPath, "\n")
	stepGap(t, s)
	evicted := gapStatus(t, s)
	if evicted.Gaps.Evicted != 4 || evicted.Gaps.LastEpoch != 12 || len(evicted.Gaps.Entries) != 8 {
		t.Fatalf("the old open interval did not become eligible for eviction: %+v", evicted)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, authority.evidence())
	s.gapClock = func() time.Time { return at }
	if err := os.Rename(cfg.ExportPath, parked); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	reopened := gapStatus(t, s)
	if e := reopened.Gaps.Entries[len(reopened.Gaps.Entries)-1]; e.Epoch != 13 || !e.Opened.ObservedAt.IsZero() {
		t.Fatalf("reopen forgot the previous valid sample after eviction: %+v", e)
	}
	at = at.Add(2 * time.Hour)
	if err := os.Rename(parked, cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	recovered := gapStatus(t, s)
	if e := recovered.Gaps.Entries[len(recovered.Gaps.Entries)-1]; !e.Opened.ObservedAt.IsZero() || !e.Closed.ObservedAt.Equal(at) {
		t.Fatalf("clock recovery rewrote the opening or lost the new sample: %+v", e)
	}
}

func TestSourceGapSaveFailureKeepsCommittedHistory(t *testing.T) {
	cfg, authority := sourceFixture(t, 2)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	defer s.Close()
	old := cfg.ExportPath + ".old"
	if err := os.Rename(cfg.ExportPath, old); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	before := gapStatus(t, s)
	snapshot := gapStatus(t, s)
	snapshot.Gaps.Entries[0] = SourceGap{}
	if got := gapStatus(t, s); !reflect.DeepEqual(got, before) {
		t.Fatalf("status aliased the live cursor: %+v", got)
	}
	original := readGapCursor(t, cfg)
	if err := os.Rename(old, cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	// Force publication failure while closing an existing entry.
	if err := os.WriteFile(filepath.Join(cfg.CursorDir, cursorStage), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := s.Step(t.Context()); !errors.Is(err, os.ErrExist) || result.Progress {
		t.Fatalf("forced cursor failure reported success: %+v %v", result, err)
	}
	if got := gapStatus(t, s); !reflect.DeepEqual(got, before) || !bytes.Equal(original, readGapCursor(t, cfg)) {
		t.Fatalf("failed publication changed committed status: %+v", got)
	}
	if _, err := s.Step(t.Context()); !errors.Is(err, errCursor) {
		t.Fatalf("cursor write failure did not fence the source: %v", err)
	}
}

func TestSourceMaxRecordReservationFitsWithFullGapHistory(t *testing.T) {
	cfg, authority := sourceFixture(t, 1)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	oversize := strings.Repeat("X", maxLine+1) + "\n"
	for range retainedClosedGaps {
		appendFixture(t, cfg.ExportPath, oversize)
		stepGap(t, s)
		stepGap(t, s)
	}
	start := int64(retainedClosedGaps * len(oversize))
	now := time.Now()
	first, next := fixtureLine(cfg, now.Add(-time.Second)), fixtureLine(cfg, now)
	next = strings.Repeat(" ", maxLine+1-len(next)) + next
	if len(next) != maxLine+1 {
		t.Fatal("fixture did not reach the record size limit")
	}
	authority.record(t, cfg, first, start, cfg.PolicyUID)
	authority.record(t, cfg, next, start+int64(len(first)), cfg.PolicyUID)
	appendFixture(t, cfg.ExportPath, first+next)
	if r, err := s.Step(t.Context()); err != nil || r.Position != 1 {
		t.Fatalf("first record did not fill the spool: %+v %v", r, err)
	}
	var pressure *telemetry.WALPressure
	if r, err := s.Step(t.Context()); !errors.As(err, &pressure) || r.Position != 0 {
		t.Fatalf("maximum-sized record was not durably reserved: %+v %v", r, err)
	}
	original := readGapCursor(t, cfg)
	t.Logf("full history with max native and policy witness occupies %d of %d cursor bytes", len(original), cursorCap)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openFixture(t, cfg, authority.evidence())
	defer s.Close()
	status := gapStatus(t, s)
	if !status.Pending || status.Offset != start+int64(len(first)) || len(status.Gaps.Entries) != retainedClosedGaps ||
		s.state.Pending.Witness == nil || !bytes.Equal(s.state.Pending.Native, []byte(next[:maxLine])) ||
		!bytes.Equal(original, readGapCursor(t, cfg)) {
		t.Fatalf("reopening lost the maximum reservation or history: %+v", status)
	}
}

func TestOpenDrainRejectsRechecksummedInvalidGapHistory(t *testing.T) {
	cfg, authority := sourceFixture(t, 2)
	if err := Initialize(cfg); err != nil {
		t.Fatal(err)
	}
	s := openFixture(t, cfg, authority.evidence())
	if err := os.Remove(cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	stepGap(t, s)
	valid := s.state
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*gapState)
	}{
		{"zero epoch", func(g *gapState) { g.Entries[0].Epoch = 0 }},
		{"impossible eviction", func(g *gapState) { g.Evicted++; g.LastEpoch++ }},
		{"wrong file witness", func(g *gapState) { g.Entries[0].Opened.File.Inode++ }},
		{"flag disagrees", func(g *gapState) {
			g.Entries[0].EndReason = GapExportPresent
			g.Entries[0].Closed = g.Entries[0].Opened
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			test.change(candidate.editGaps())
			body, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(body)
			if err := os.WriteFile(filepath.Join(cfg.CursorDir, cursorFile), append(body, digest[:]...), 0600); err != nil {
				t.Fatal(err)
			}
			drain, err := OpenDrain(cfg)
			if err == nil {
				_ = drain.Close()
			}
			if !errors.Is(err, errCursor) {
				t.Fatalf("cursor trusted malformed gap evidence: %v", err)
			}
		})
	}
}
