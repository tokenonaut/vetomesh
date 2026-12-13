package ledger

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestProjectionPreservesFileHistory(t *testing.T) {
	var p projection
	var file document
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	archive := map[string]model.Snapshot{}
	lookup := func(id string) (model.Snapshot, error) {
		s, ok := archive[id]
		if !ok {
			return model.Snapshot{}, errors.New("missing snapshot")
		}
		return s, nil
	}
	if state, err := p.state("", now, lookup); err != nil || state.Freshness != "EMPTY" {
		t.Fatal(state, err)
	}
	for _, s := range []model.Snapshot{
		{SnapshotID: "gap", Revision: 1, Completeness: "PARTIAL", Gaps: []string{"offline"}},
		{
			SnapshotID: "first", Revision: 3, Completeness: "COMPLETE",
			Recovery: model.Recovery{Epoch: "2"},
			Policies: []model.Policy{{ID: "watch", Version: "v1", Owner: "API"}},
			Hosts:    []model.Host{{ID: "host", BootID: "boot", Kind: "LINUX"}},
			Systems:  []model.System{{ID: "sys", EntityIDs: []string{"proc"}}},
			Entities: []model.Entity{{ID: "proc", Kind: "PROCESS", PID: 5, HostID: "host"}},
		},
		{SnapshotID: "later", Revision: 5, Completeness: "PARTIAL", Recovery: model.Recovery{Epoch: "1"}},
		{
			SnapshotID: "current", Revision: 6, Completeness: "COMPLETE",
			Recovery: model.Recovery{Epoch: "2", RevokedDigests: []string{"digest"}},
			Policies: []model.Policy{{ID: "watch", Version: "v1", Owner: "API", Suppressed: true}},
		},
		{
			SnapshotID: "resolved", Revision: 7, Completeness: "COMPLETE",
			Recovery: model.Recovery{Epoch: "3"},
			Policies: []model.Policy{{ID: "watch", Version: "v2", Owner: "API"}},
		},
	} {
		s.AsOf = now.Add(time.Duration(s.Revision) * time.Minute)
		s.ExpiresAt = now.Add(time.Hour)
		sum, err := snapshotDigest(s)
		if err != nil {
			t.Fatal(err)
		}
		if err = p.add(s, sum, lookup); err != nil {
			t.Fatal(err)
		}
		archive[s.SnapshotID] = s
		file.Snapshots = append(file.Snapshots, s)
		ids := []string{""}
		for _, row := range file.Snapshots {
			ids = append(ids, row.SnapshotID)
		}
		for _, id := range ids {
			for _, at := range []time.Time{now, now.Add(30 * time.Minute), now.Add(time.Hour)} {
				got, err := p.state(id, at, lookup)
				if err != nil {
					t.Fatal(err)
				}
				want, err := file.state(id, at)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("after %s selecting %q: got %+v, want %+v (%v)", s.SnapshotID, id, got, want, err)
				}
			}
		}
	}
	if head, complete := p.head(); head != 7 || complete != 7 || len(p.history()) != 5 {
		t.Fatal(head, complete)
	}
}

func TestProjectionChecksHistoricalOriginsAndIsolatesReaders(t *testing.T) {
	var p projection
	first := model.Snapshot{
		SnapshotID: "first", Revision: 1, Completeness: "COMPLETE",
		Hosts:    []model.Host{{ID: "host", BootID: "boot", Kind: "LINUX"}},
		Entities: []model.Entity{{ID: "proc", Kind: "PROCESS", PID: 5, HostID: "host"}},
		Systems:  []model.System{{ID: "sys", EntityIDs: []string{"proc"}}},
		Policies: []model.Policy{{ID: "watch", Version: "v1", Owner: "API", Effect: "OBSERVE"}},
	}
	gap := model.Snapshot{SnapshotID: "gap", Revision: 2, Completeness: "PARTIAL", Gaps: []string{"offline"}}
	alert := model.Alert{
		EventID: "a", Correlation: "EXACT", OriginSnapshotID: "first", HostID: "host", BootID: "boot", EntityID: "proc",
		PolicyID: "watch", Version: "v1", Effect: "OBSERVE", Evidence: []string{"MATCHED"},
	}
	late := model.Snapshot{SnapshotID: "late", Revision: 3, Completeness: "COMPLETE", Alerts: []model.Alert{alert}}
	receipt := alert
	receipt.Evidence = []string{"MATCHED", "RECEIVED_DURABLY"}
	receipt.ReceiptAt = "2026-01-01T10:00:00Z"
	receipt.Boundary = "LOCAL_WAL_FSYNC"
	next := model.Snapshot{SnapshotID: "receipt", Revision: 4, Completeness: "COMPLETE", Alerts: []model.Alert{receipt}}
	archive := map[string]model.Snapshot{}
	var reads []string
	lookup := func(id string) (model.Snapshot, error) {
		reads = append(reads, id)
		return archive[id], nil
	}
	for _, x := range []model.Snapshot{first, gap, late, next} {
		digest, err := snapshotDigest(x)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.add(x, digest, lookup); err != nil {
			t.Fatal(err)
		}
		archive[x.SnapshotID] = x
	}
	if !reflect.DeepEqual(reads, []string{"first"}) {
		t.Fatalf("expected one origin lookup, got %v", reads)
	}
	selectFirst := func() model.State {
		t.Helper()
		s, err := p.state("first", time.Time{}, lookup)
		if err != nil {
			t.Fatal(err)
		}
		if s.Freshness != "HISTORICAL" || len(s.Alerts) != 1 || s.Alerts[0].SnapshotID != "first" ||
			s.Alerts[0].ReceiptAt != receipt.ReceiptAt || s.Alerts[0].Evidence[0] != "MATCHED" ||
			s.History[1].Gaps[0] != "offline" || s.Snapshot.Systems[0].EntityIDs[0] != "proc" ||
			len(s.Membership) != 1 || s.Membership[0].To == nil || !s.Membership[0].To.IsZero() {
			t.Fatalf("historical state changed: %+v", s)
		}
		return s
	}
	s := selectFirst()
	s.Alerts[0].Evidence[0] = "changed"
	s.History[1].Gaps[0] = "changed"
	*s.Membership[0].To = time.Now()
	s.Snapshot.Systems[0].EntityIDs[0] = "changed"
	selectFirst()
	wrong := next
	wrong.Alerts = nil
	archive["receipt"] = wrong
	if _, err := p.state("", time.Time{}, lookup); err == nil {
		t.Fatal("accepted substituted current snapshot")
	}
}

func TestRejectedRevisionDoesNotPublishEarlierChanges(t *testing.T) {
	var p projection
	first := model.Snapshot{
		SnapshotID: "first", Revision: 1, Completeness: "COMPLETE",
		Alerts: []model.Alert{{EventID: "event", Evidence: []string{"MATCHED"}}},
	}
	lookup := func(string) (model.Snapshot, error) { return first, nil }
	sum, _ := snapshotDigest(first)
	if err := p.add(first, sum, lookup); err != nil {
		t.Fatal(err)
	}
	second := model.Snapshot{
		SnapshotID: "next", Revision: 2, Completeness: "COMPLETE",
		Policies: []model.Policy{{ID: "watch", Version: "v1", Owner: "API"}},
		Alerts: []model.Alert{
			{EventID: "event", Evidence: []string{"MATCHED", "RECEIVED_DURABLY"}, ReceiptAt: "2026-01-01T00:00:00Z"},
			{EventID: "late", OriginSnapshotID: "missing"},
		},
	}
	sum, _ = snapshotDigest(second)
	if err := p.add(second, sum, lookup); !errors.Is(err, ErrRejected) {
		t.Fatal("missing origin accepted", err)
	}
	got, err := p.state("", time.Time{}, lookup)
	if err != nil || len(got.History) != 1 || len(got.Alerts) != 1 || got.Alerts[0].ReceiptAt != "" {
		t.Fatal("rejected report changed committed events", err)
	}
	second.Policies[0].Owner = "GITOPS"
	second.Alerts = nil
	sum, _ = snapshotDigest(second)
	if err := p.add(second, sum, lookup); err != nil {
		t.Fatal("rejected report reserved a policy owner", err)
	}
}

func TestProjectionRejectsUnboundOrigins(t *testing.T) {
	unavailable := errors.New("source unavailable")
	for _, tc := range []struct {
		id       string
		expected error
	}{
		{"missing", ErrRejected}, {"partial", ErrRejected}, {"original", unavailable},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var p projection
			lookup := func(id string) (model.Snapshot, error) { return model.Snapshot{}, unavailable }
			for _, s := range []model.Snapshot{
				{SnapshotID: "original", Revision: 1, Completeness: "COMPLETE"},
				{SnapshotID: "partial", Revision: 2, Completeness: "PARTIAL"},
			} {
				sum, _ := snapshotDigest(s)
				if err := p.add(s, sum, lookup); err != nil {
					t.Fatal(err)
				}
			}
			late := model.Snapshot{
				SnapshotID: "late", Revision: 3, Completeness: "COMPLETE",
				Alerts: []model.Alert{{EventID: "e", OriginSnapshotID: tc.id, Correlation: "EXACT"}},
			}
			sum, _ := snapshotDigest(late)
			if err := p.add(late, sum, lookup); !errors.Is(err, tc.expected) {
				t.Fatalf("got %v, want %v", err, tc.expected)
			}
		})
	}
}
