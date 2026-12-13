package ledger_test

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

func TestExplicitEmptyDeliveryGapsSurviveReplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	for i, id := range []string{"a", "b"} {
		db := openStore(t, dir)
		// The producer explicitly sends an empty array even though our
		// canonical writer omits this optional field.
		raw := bytes.Replace(wire(t, observed(id, int64(i+1))), []byte(`"eventId":`), []byte(`"deliveryGaps":[],"eventId":`), 1)
		if !bytes.Contains(raw, []byte(`"deliveryGaps":[]`)) {
			t.Fatal("missing explicit delivery gaps in test input")
		}
		if err := db.Import(raw, now); err != nil {
			t.Fatal(err)
		}
		if got := state(t, db, ""); len(got.Alerts) != 1 || got.Alerts[0].SnapshotID != "a" || len(got.History) != i+1 {
			t.Fatal(got)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReceiptAloneCanFollowMissingFacts(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	s := observed("a", 1)
	a := &s.Alerts[0]
	a.Evidence = nil
	a.Gaps = []string{"source gap"}
	importSnapshot(t, db, s)
	s.SnapshotID, s.Revision = "b", 2
	a.Evidence = []string{"RECEIVED_DURABLY"}
	a.ReceiptAt, a.Boundary = a.ReceivedAt, "local"
	importSnapshot(t, db, s)
	alerts := state(t, db, "").Alerts
	if len(alerts) != 1 || len(alerts[0].Evidence) != 1 || alerts[0].SnapshotID != "a" {
		t.Fatal(alerts)
	}
}

func TestContainerCannotMoveBetweenPodInstances(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	s := roster("a", 1)
	h := &s.Hosts[0]
	h.Kind, h.ClusterUID, h.NodeUID = "KUBERNETES", "c", "n"
	s.Entities = []model.Entity{
		{ID: "pod", Kind: "POD", HostID: h.ID, Name: "app", Namespace: "ns", UID: "first"},
		{ID: "container", Kind: "CONTAINER", HostID: h.ID, Name: "main", Role: "REGULAR", ContainerID: "runtime", ImageDigest: s.Policies[0].Digest, Root: "r", PlacementID: "pod"},
	}
	importSnapshot(t, db, s)
	s.SnapshotID, s.Revision = "b", 2
	s.Entities[0].UID, s.Entities[0].ID, s.Entities[1].PlacementID = "second", "replacement", "replacement"
	if db.Import(wire(t, s), now) == nil {
		t.Fatal("container ID outlived its Pod")
	}
}

func TestPreviewUsesAssignedVersion(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	first := roster("a", 1)
	first.Policies[0].Effect = "DENY_OPERATION"
	importSnapshot(t, db, first)
	second := roster("b", 2)
	second.Policies[0].Version = "v2"
	second.Assignments = []model.Assignment{{TargetKind: "HOST", TargetID: "host", PolicyID: "policy", Desired: "v1"}}
	importSnapshot(t, db, second)
	current := state(t, db, "")
	current.CanProposeHost = true
	q := model.Request{SnapshotDigest: current.SnapshotDigest, TargetKind: "HOST", TargetID: "host", PolicyID: "policy"}
	for _, version := range []string{"v1", "absent", ""} {
		if version == "" {
			current.Snapshot.Assignments = nil
		} else {
			current.Snapshot.Assignments[0].Desired = version
		}
		if p := plan.Calculate(current, q, now); p.Allowed {
			t.Errorf("failed to block conflicting or unresolved assignment %q", version)
		}
	}
}

func TestExpiredWhileSaving(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	s := roster("a", 1)
	s.Assignments = []model.Assignment{}
	elapsed := time.Now().UTC().Add(-time.Hour)
	s.AsOf, s.ExpiresAt = elapsed, elapsed.Add(time.Minute)
	s.Hosts[0].LastSeen = elapsed.Format(time.RFC3339)
	if err := db.Import(wire(t, s), elapsed); err != nil {
		t.Fatal(err)
	}
	current, err := db.State("", elapsed)
	if err != nil {
		t.Fatal(err)
	}
	current.CanProposeHost = true
	q := model.Request{SnapshotDigest: current.SnapshotDigest, TargetKind: "HOST", TargetID: "host", PolicyID: "policy"}
	p := plan.Calculate(current, q, elapsed)
	if !p.Allowed {
		t.Fatal(p)
	}
	if db.Save(p) == nil {
		t.Fatal("committed an expired draft using creation time alone")
	}
}

func TestRecoveryEpochCannotRegressOrSilentlyUnrevoke(t *testing.T) {
	db := openStore(t, filepath.Join(t.TempDir(), "state"))
	first := roster("first", 1)
	first.Recovery = model.Recovery{Epoch: "10", RevokedDigests: []string{first.Policies[0].Digest}}
	importSnapshot(t, db, first)
	for i, epoch := range []string{"9", "", "10", "11"} {
		next := roster([]string{"rollback", "missing", "contradiction", "restored"}[i], int64(i+2))
		next.Recovery.Epoch = epoch
		importSnapshot(t, db, next)
		current := state(t, db, "")
		current.CanProposeHost = true
		q := model.Request{SnapshotDigest: current.SnapshotDigest, TargetKind: "HOST", TargetID: "host", PolicyID: "policy"}
		if p := plan.Calculate(current, q, now); p.Allowed != (epoch == "11") {
			t.Errorf("epoch %q: %+v", epoch, p)
		}
	}
}
