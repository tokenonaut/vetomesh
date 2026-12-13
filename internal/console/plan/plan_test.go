package plan_test

import (
	"slices"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

func TestSharedHostAndConflictingEffects(t *testing.T) {
	now := time.Now().UTC()
	snapshot := &model.Snapshot{
		Completeness: "COMPLETE", AsOf: now, ExpiresAt: now.Add(time.Hour),
		Hosts:       []model.Host{{ID: "h", BootID: "b", Status: "ONLINE", EntitiesState: "COMPLETE"}},
		Entities:    []model.Entity{{ID: "a", HostID: "h"}, {ID: "b", HostID: "h"}},
		Systems:     []model.System{{ID: "red", EntityIDs: []string{"a"}}, {ID: "blue", EntityIDs: []string{"b"}}},
		Policies:    []model.Policy{{ID: "observe", Owner: "GITOPS", Effect: "OBSERVE", Operation: "read", Version: "2"}, {ID: "deny", Owner: "API", Effect: "DENY_OPERATION", Operation: "read", Maturity: "UNTESTED"}},
		Assignments: []model.Assignment{{TargetKind: "SYSTEM", TargetID: "blue", PolicyID: "deny"}},
	}
	state := model.State{Snapshot: snapshot, SnapshotDigest: "d", Freshness: "FRESH", CanProposeSystem: true, CanProposeHost: true}
	req := model.Request{SnapshotDigest: "d", PolicyID: "observe", TargetKind: "SYSTEM", TargetID: "red"}
	p := plan.Calculate(state, req, now)
	if !p.Allowed || p.ActivationAuthorized || !slices.Equal(p.EntityIDs, []string{"a"}) || len(p.Overlaps) != 0 {
		t.Fatalf("system: %+v", p)
	}
	req.TargetKind, req.TargetID = "HOST", "h"
	p = plan.Calculate(state, req, now)
	if p.Allowed || len(p.Overlaps) != 1 || !slices.Equal(p.SystemIDs, []string{"blue", "red"}) {
		t.Fatalf("host: %+v", p)
	}
	snapshot.Assignments = []model.Assignment{}
	for _, change := range []string{"grant", "revoked", "stale", "partial", "digest", "enforcement", "boot", "suppressed", "unknown"} {
		t.Run(change, func(t *testing.T) {
			s, q, copy := state, req, *snapshot
			s.Snapshot = &copy
			copy.Hosts = slices.Clone(snapshot.Hosts)
			copy.Policies = slices.Clone(snapshot.Policies)
			switch change {
			case "grant":
				s.CanProposeHost = false
			case "revoked":
				copy.Recovery.RevokedDigests = []string{copy.Policies[0].Digest}
			case "stale":
				copy.ExpiresAt = now
			case "partial":
				s.Freshness = "PARTIAL"
			case "digest":
				q.SnapshotDigest = "old"
			case "enforcement":
				q.PolicyID = "deny"
			case "boot":
				copy.Hosts[0].BootID = ""
			case "suppressed":
				copy.Policies[0].Suppressed = true
			case "unknown":
				q.TargetID = "missing"
			}
			if got := plan.Calculate(s, q, now); got.Allowed || got.ActivationAuthorized || len(got.Blockers) == 0 {
				t.Fatalf("%+v", got)
			}
		})
	}
}
