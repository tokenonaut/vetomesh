package ledger_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestStreamStatusClockRollbackAndUnavailableFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	pub, priv := sourceKey(t)
	s := signedStore(t, dir, pub)
	x := roster("from-later", 4)
	x.AsOf = now.Add(time.Hour)
	x.ExpiresAt = x.AsOf.Add(time.Hour)
	raw := wire(t, x)
	if err := s.ImportSigned(raw, sign(priv, raw), x.AsOf); err != nil {
		t.Fatal(err)
	}
	want := model.StreamStatus{Storage: "FILE", Signed: true, Revision: 4, CompleteRevision: 4,
		Freshness: "STALE", CompleteFreshness: "STALE"}
	if got, err := s.Status(); err != nil || got != want {
		t.Fatalf("status = %+v, %v, want %+v", got, err, want)
	}
	if err := os.Remove(filepath.Join(dir, "ledger.json")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Status(); err == nil || got != (model.StreamStatus{}) {
		t.Fatalf("missing file returned status %+v, %v", got, err)
	}
}

func TestStreamStatusTracksCompleteDeadlineAcrossGaps(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "state"))
	check := func(revision, complete int64, freshness, completeFreshness string) {
		t.Helper()
		want := model.StreamStatus{Storage: "FILE", Revision: revision, CompleteRevision: complete,
			Freshness: freshness, CompleteFreshness: completeFreshness}
		if got, err := s.Status(); err != nil || got != want {
			t.Fatalf("status = %+v, %v, want %+v", got, err, want)
		}
	}
	check(0, 0, "EMPTY", "EMPTY")
	gap := roster("gap", 2)
	gap.Completeness, gap.Gaps = "PARTIAL", []string{"source down"}
	importSnapshot(t, s, gap)
	check(2, 0, "PARTIAL", "EMPTY")
	expired := roster("expired", 5)
	expired.ExpiresAt = now.Add(time.Minute)
	importSnapshot(t, s, expired)
	check(5, 5, "STALE", "STALE")
	gap.SnapshotID, gap.Revision = "gap2", 7
	importSnapshot(t, s, gap)
	check(7, 5, "PARTIAL", "STALE")
	importSnapshot(t, s, roster("current", 8))
	check(8, 8, "FRESH", "FRESH")
	gap.SnapshotID, gap.Revision = "gap3", 9
	importSnapshot(t, s, gap)
	check(9, 8, "PARTIAL", "FRESH")
}
