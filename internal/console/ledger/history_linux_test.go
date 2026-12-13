package ledger_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

var now = time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)

func roster(id string, rev int64) model.Snapshot {
	return model.Snapshot{
		APIVersion: "v1alpha1", TenantID: "tenant", SourceID: "source", SnapshotID: id, Revision: rev,
		AsOf: now, ExpiresAt: now.Add(time.Hour), Completeness: "COMPLETE",
		Hosts:   []model.Host{{ID: "host", Name: "linux", Kind: "LINUX", Status: "ONLINE", BootID: "boot", LastSeen: now.Format(time.RFC3339), EntitiesState: "COMPLETE", SoftwareState: "COMPLETE", UsagesState: "COMPLETE"}},
		Systems: []model.System{}, Entities: []model.Entity{}, Software: []model.Software{}, Usages: []model.Usage{},
		Policies:    []model.Policy{{ID: "policy", Name: "example", Version: "v1", Owner: "API", Digest: "sha256:" + strings.Repeat("a", 64), Scenario: "test", Effect: "OBSERVE", Operation: "read", Maturity: "UNTESTED"}},
		Assignments: []model.Assignment{},
	}
}

func wire(t *testing.T, item model.Snapshot) []byte {
	t.Helper()
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func importSnapshot(t *testing.T, s *ledger.Store, item model.Snapshot) {
	t.Helper()
	if err := s.Import(wire(t, item), now); err != nil {
		t.Fatal(err)
	}
}

func state(t *testing.T, s *ledger.Store, id string) model.State {
	t.Helper()
	x, err := s.State(id, now)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestSnapshotHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	if got := state(t, s, ""); got.Snapshot != nil || got.Freshness != "EMPTY" {
		t.Fatal(got)
	}
	first := roster("first", 1)
	importSnapshot(t, s, first)
	got := state(t, s, "first")
	if got.Snapshot == nil || got.Snapshot.SnapshotID != "first" || got.Freshness != "FRESH" || len(got.History) != 1 || !strings.HasPrefix(got.SnapshotDigest, "sha256:") {
		t.Fatal(got)
	}
	got.Snapshot.Hosts[0].Name = "changed by caller"
	if stale, err := s.State("", first.ExpiresAt); err != nil || stale.Freshness != "STALE" {
		t.Fatal(stale, err)
	}
	partial := roster("diagnostic", 2)
	partial.Completeness = "PARTIAL"
	partial.Gaps = []string{"source down"}
	partial.Hosts = nil
	importSnapshot(t, s, partial)
	if current := state(t, s, ""); current.Snapshot.SnapshotID != "first" || current.Freshness != "PARTIAL" || current.SnapshotDigest != got.SnapshotDigest {
		t.Fatal(current)
	}
	if current := state(t, s, "first"); current.Freshness != "PARTIAL" {
		t.Fatal(current)
	}
	if diagnostic := state(t, s, "diagnostic"); diagnostic.Freshness != "PARTIAL" || len(diagnostic.Snapshot.Gaps) != 1 {
		t.Fatal(diagnostic)
	}
	next := roster("next", 3)
	next.Hosts[0].Name = "changed"
	importSnapshot(t, s, next)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, dir)
	importSnapshot(t, s, first)
	if historical := state(t, s, "first"); historical.Freshness != "HISTORICAL" || historical.Snapshot.Hosts[0].Name != "linux" {
		t.Fatal(historical)
	}
	current := state(t, s, "")
	if len(current.History) != 3 || current.Snapshot.SnapshotID != "next" || current.Freshness != "FRESH" {
		t.Fatal(current)
	}
	if _, err := s.State("unknown", now); err == nil {
		t.Fatal("missing history silently resolved")
	}
}

func TestRejectedImportIsAtomic(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "state"))
	importSnapshot(t, s, roster("first", 1))
	raw := wire(t, roster("second", 2))
	for name, bad := range map[string][]byte{
		"duplicate":      bytes.Replace(raw, []byte(`"name":"linux"`), []byte(`"name":"other","name":"linux"`), 1),
		"unknown":        bytes.Replace(raw, []byte(`"name":"linux"`), []byte(`"name":"linux","extra":false`), 1),
		"tenant":         bytes.Replace(raw, []byte(`"tenant"`), []byte(`"other"`), 1),
		"source":         bytes.Replace(raw, []byte(`"source"`), []byte(`"other"`), 1),
		"future":         bytes.Replace(raw, []byte(now.Format(time.RFC3339)), []byte(now.Add(time.Second).Format(time.RFC3339)), 1),
		"unsafe version": bytes.Replace(raw, []byte(`"v1alpha1"`), []byte(`"v2"`), 1),
		"too large":      append(bytes.Repeat([]byte(" "), ledger.MaxImportBytes), raw...),
		"stale revision": wire(t, roster("third", 1)),
		"id collision":   wire(t, roster("first", 2)),
	} {
		if err := s.Import(bad, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got := state(t, s, ""); len(got.History) != 1 || got.Snapshot.SnapshotID != "first" {
		t.Fatal(got)
	}
}

func TestProposalReplayAndFencing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	importSnapshot(t, s, roster("first", 1))
	current := state(t, s, "")
	current.CanProposeHost = true
	req := model.Request{SnapshotDigest: current.SnapshotDigest, PolicyID: "policy", TargetKind: "HOST", TargetID: "host"}
	p := plan.Calculate(current, req, now)
	for name, change := range map[string]func(*model.Preview){
		"activation": func(p *model.Preview) { p.ActivationAuthorized = true },
		"fabricated": func(p *model.Preview) { p.HostIDs = []string{"other"} },
		"expired":    func(p *model.Preview) { p.CreatedAt = current.Snapshot.ExpiresAt },
		"blocked":    func(p *model.Preview) { p.Allowed = false },
	} {
		invalid := p
		change(&invalid)
		if err := s.Save(invalid); err == nil {
			t.Errorf("%s proposal accepted", name)
		}
	}
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, dir)
	if err := s.Save(plan.Calculate(current, req, now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	saved := state(t, s, "").Proposals
	if len(saved) != 1 || !saved[0].CreatedAt.Equal(now) || saved[0].ActivationAuthorized {
		t.Fatal(saved)
	}
	partial := roster("partial", 2)
	partial.Completeness = "PARTIAL"
	partial.Gaps = []string{"missing sources"}
	importSnapshot(t, s, partial)
	if err := s.Save(p); err == nil {
		t.Fatal("proposal accepted after partial import")
	}
	importSnapshot(t, s, roster("next", 3))
	if err := s.Save(p); err == nil {
		t.Fatal("proposal accepted against superseded digest")
	}
}

func TestMembershipSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	first := observed("first", 1)
	first.Systems = []model.System{{ID: "system", Name: "example", Owner: "ops", Scope: "linux", SelectorRevision: "1", EntityIDs: []string{"process"}}}
	importSnapshot(t, s, first)
	importSnapshot(t, s, roster("next", 2))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	intervals := state(t, openStore(t, dir), "").Membership
	if len(intervals) != 1 || intervals[0].FromSnapshotID != "first" || intervals[0].ToSnapshotID != "next" {
		t.Fatal(intervals)
	}
}

func TestImportedIDFitsHistoryAndExport(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	importSnapshot(t, db, roster(strings.Repeat("x", 512), 1))
	if db.Import(wire(t, roster(strings.Repeat("x", 513), 2)), now) == nil {
		t.Fatal("oversize snapshot ID")
	}
}
