package ledger_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func observed(id string, revision int64) model.Snapshot {
	s := roster(id, revision)
	s.Entities = []model.Entity{{ID: "process", Name: "worker", Kind: "PROCESS", HostID: "host", PID: 12, StartedAt: now.Add(-time.Hour).Format(time.RFC3339)}}
	s.Alerts = []model.Alert{{
		EventID: "event", IncidentID: "incident", HostID: "host", BootID: "boot", EntityID: "process", PolicyID: "policy", Version: "v1", Scenario: "test", Digest: s.Policies[0].Digest,
		Generation: "1", Effect: "OBSERVE", Measure: "OBSERVE", Correlation: "EXACT", ObservedAt: now.Add(-time.Minute).Format(time.RFC3339), ReceivedAt: now.Format(time.RFC3339),
		Severity: "HIGH", Title: "alert", Status: "OPEN", Evidence: []string{"MATCHED"},
	}}
	return s
}

func TestAlertReplayAndLateReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	importSnapshot(t, s, observed("first", 1))
	second := observed("second", 2)
	second.Policies[0].Version = "v2"
	second.Hosts[0].BootID = "other"
	second.Entities[0].ID = "reused-pid"
	a := &second.Alerts[0]
	a.Evidence = append(a.Evidence, "RECEIVED_DURABLY")
	a.ReceiptAt = now.Format(time.RFC3339)
	a.Boundary = "LOCAL_WAL_FSYNC"
	a.Actions = []model.Action{{At: a.ReceiptAt, Actor: "operator", Measure: "REVIEW", Result: "started"}}
	importSnapshot(t, s, second)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, dir)
	third := observed("third", 3)
	third.Policies = nil
	third.Hosts = []model.Host{}
	third.Entities = nil
	importSnapshot(t, s, third)
	got := state(t, s, "")
	if len(got.Alerts) != 1 {
		t.Fatal(got.Alerts)
	}
	event := got.Alerts[0]
	if event.SnapshotID != "first" || event.Version != "v1" || event.BootID != "boot" || len(event.Evidence) != 2 || event.Evidence[1] != "RECEIVED_DURABLY" || event.Boundary != "LOCAL_WAL_FSYNC" || len(event.Actions) != 1 {
		t.Fatal(event)
	}
	if historical := state(t, s, event.SnapshotID); historical.Snapshot.Alerts[0].ReceiptAt != "" || historical.Snapshot.Policies[0].Version != "v1" {
		t.Fatal(historical)
	}
	fourth := observed("fourth", 4)
	fourth.Alerts[0].EventID = "separate"
	importSnapshot(t, s, fourth)
	if got := state(t, s, ""); len(got.Alerts) != 2 {
		t.Fatal("incident merged distinct events")
	}
}

func TestIdentityConflictCannotRewriteHistory(t *testing.T) {
	for name, change := range map[string]func(*model.Snapshot){
		"event content":    func(x *model.Snapshot) { x.Alerts[0].Title = "changed" },
		"event target":     func(x *model.Snapshot) { x.Alerts[0].EntityID = "" },
		"policy content":   func(x *model.Snapshot) { x.Policies[0].Operation = "write" },
		"new owner":        func(x *model.Snapshot) { x.Policies[0].Version = "v2"; x.Policies[0].Owner = "GITOPS" },
		"old boot":         func(x *model.Snapshot) { x.Alerts[0].EventID = "new"; x.Alerts[0].BootID = "old" },
		"foreign policy":   func(x *model.Snapshot) { x.Alerts[0].EventID = "new"; x.Alerts[0].Version = "other" },
		"missing entity":   func(x *model.Snapshot) { x.Alerts[0].EventID = "new"; x.Alerts[0].EntityID = "wrong" },
		"reused PID":       func(x *model.Snapshot) { x.Entities[0].StartedAt = now.Format(time.RFC3339) },
		"reused entity ID": func(x *model.Snapshot) { x.Hosts[0].BootID = "rebooted" },
	} {
		t.Run(name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "state"))
			importSnapshot(t, s, observed("first", 1))
			next := observed("second", 2)
			change(&next)
			if err := s.Import(wire(t, next), now); err == nil {
				t.Errorf("%s accepted", name)
			}
			if got := state(t, s, ""); len(got.History) != 1 {
				t.Fatal(got)
			}
		})
	}
}

func TestLateEventRequiresExplicitOrigin(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "state"))
	first := observed("first", 1)
	first.Alerts = nil
	importSnapshot(t, s, first)
	second := observed("second", 2)
	second.Policies[0].Version = "v2"
	second.Hosts[0].BootID = "other"
	second.Entities[0].ID = "reused-pid"
	for _, origin := range []string{"", "missing", "second"} {
		second.Alerts[0].OriginSnapshotID = origin
		if err := s.Import(wire(t, second), now); err == nil {
			t.Fatalf("unresolved event accepted with origin %q", origin)
		}
	}
	second.Alerts[0].OriginSnapshotID = "first"
	importSnapshot(t, s, second)
	events := state(t, s, "").Alerts
	if len(events) != 1 || events[0].SnapshotID != "first" {
		t.Fatal(events)
	}
	next := observed("third", 3)
	next.Alerts[0].OriginSnapshotID = "third"
	if err := s.Import(wire(t, next), now); err == nil {
		t.Fatal("origin changed on replay")
	}
}

func TestNodeReplacementRequiresNewHostID(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "state"))
	first := roster("first", 1)
	h := &first.Hosts[0]
	h.Kind, h.ClusterUID, h.NodeUID = "KUBERNETES", "cluster", "node"
	importSnapshot(t, s, first)
	first.SnapshotID, first.Revision, h.BootID = "second", 2, "other"
	importSnapshot(t, s, first)
	first.SnapshotID, first.Revision, h.NodeUID = "third", 3, "replacement"
	if err := s.Import(wire(t, first), now); err == nil {
		t.Fatal("node reassigned to existing host ID")
	}
	h.ID = "new"
	importSnapshot(t, s, first)
}

func TestExecIdentityAcrossMissingObservations(t *testing.T) {
	for _, field := range []string{"path", "build"} {
		t.Run(field, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "state"))
			first := observed("first", 1)
			first.Entities[0].Path = "/bin/old"
			first.Entities[0].BuildID = "v1"
			importSnapshot(t, s, first)
			importSnapshot(t, s, observed("gap", 2))
			next := observed("next", 3)
			if field == "path" {
				next.Entities[0].Path = "/bin/new"
			} else {
				next.Entities[0].BuildID = "v2"
			}
			if err := s.Import(wire(t, next), now); err == nil {
				t.Fatal("exec under the original ID")
			}
			next.Entities[0].ID = "new"
			next.Alerts = nil
			importSnapshot(t, s, next)
		})
	}
}

func TestSuppressionIsStatusOfSameVersion(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "state"))
	importSnapshot(t, s, roster("first", 1))
	next := roster("second", 2)
	next.Policies[0].Suppressed = true
	importSnapshot(t, s, next)
	if !state(t, s, "").Snapshot.Policies[0].Suppressed || state(t, s, "first").Snapshot.Policies[0].Suppressed {
		t.Fatal("suppression did not track snapshot")
	}
}
