package fleet

import (
	"slices"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestP020FleetKeepsCohortAcrossMissingHeartbeatAndBootChange(t *testing.T) {
	bundle := testfixture.NewAudit(t, nil).Release
	scenario := bundle.Reference().GetDigest()
	start := inventory.Timestamp(bundle.CheckedAt().Add(time.Second).UnixMilli())
	at := start + 2
	cutoff := at + inventory.MaxOperationObservationAgeMS
	window := inventory.Window{ObservedAt: start - 1, ExpiresAt: cutoff + 30000}
	source := testfixture.Digest([]byte("original two-node roster"))
	combo := Combination{
		ProfileDigest: testfixture.Digest([]byte("fixture compatibility")),
		Kernel:        "fixture", Architecture: "amd64", Runtime: "fixture", CNI: "fixture",
	}
	active := inventory.HostKey("cluster", "node-a", "boot-a")
	waiting := inventory.HostKey("cluster", "node-b", "boot-b")
	req := Request{
		Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 9,
		Policy:   Policy{Combinations: []Combination{combo}, Waves: []int{100}, AuditMS: 5, CanaryMS: 5, WaveMS: 5},
		Roster:   inventory.SnapshotInput{SourceDigest: source, IntentRevision: "1", Complete: true, Window: window},
		Coverage: inventory.CoverageInput{ScenarioDigest: scenario, Effect: domain.Observe},
	}
	for _, key := range []inventory.TargetKey{active, waiting} {
		req.Roster.Targets = append(req.Roster.Targets, inventory.Target{Key: key})
		req.Assignments = append(req.Assignments, Assignment{Target: key, Combination: combo})
		req.Coverage.Applicability = append(req.Coverage.Applicability, inventory.ApplicabilityEvidence{
			Target: key, SourceDigest: source, ScenarioDigest: scenario, State: domain.Affected, Window: window, ProofReference: source,
		})
		req.Coverage.Capabilities = append(req.Coverage.Capabilities, inventory.CapabilityEvidence{
			Target: key, SourceDigest: source, ScenarioDigest: scenario, Effect: domain.Observe,
			Scope: domain.NodeRuntime, Window: window, Verified: true,
		})
		req.Coverage.Expectations = append(req.Coverage.Expectations, inventory.OperationExpectation{
			Target: key, IntentRevision: "1", ScenarioDigest: scenario, Effect: domain.Observe,
			Scope: domain.NodeRuntime, PlanDigest: source, Generation: 1, RecoveryEpoch: 9, RequiredHooks: []string{"fixture-marker"},
		})
	}
	pin := func() string {
		t.Helper()
		pinned, err := TargetDigest(req.Roster, req.Assignments)
		if err != nil {
			t.Fatal(err)
		}
		return pinned
	}
	req.PinnedTargetDigest = pin()
	requireMembers := func(previous *Decision, sample inventory.Timestamp, wantProtected bool, wantGap inventory.Gap) Decision {
		t.Helper()
		if previous != nil {
			req.PreviousRevision = previous.Revision
		}
		d, err := assess(previous, req, bundle, sample)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Members) != 2 || d.TargetDigest != req.PinnedTargetDigest || d.Reason != "AUDIT_ONLY_RELEASE" {
			t.Fatalf("unexpected fleet decision: %+v", d)
		}
		target, missing := d.Members[0], d.Members[1]
		if target.Target != req.Roster.Targets[0].Key || !target.Eligible || target.Protected != wantProtected || (wantGap != "" && !slices.Contains(target.Gaps, wantGap)) {
			t.Fatalf("unexpected current member: %+v", target)
		}
		if missing.Target != waiting || !missing.Eligible || missing.Protected || missing.State != "OFFLINE" || !slices.Contains(missing.Gaps, inventory.GapOffline) {
			t.Fatalf("missing agent left the enrolled cohort: %+v", missing)
		}
		return d
	}
	startup := requireMembers(nil, start, false, inventory.GapOffline)
	req.Roster.Targets[0].AgentOnline = true
	if pin() != startup.TargetDigest {
		t.Fatal("agent arrival changed the cohort")
	}
	online := requireMembers(&startup, start+1, false, inventory.GapMissingOperation)
	operation := inventory.OperationStatus{
		Target: active, IntentRevision: "1", ScenarioDigest: scenario, Effect: domain.Observe,
		Scope: domain.NodeRuntime, PlanDigest: source, Generation: 1, RecoveryEpoch: 9,
		ConfirmedActive: true, ActiveHooks: []string{"fixture-marker"},
		Observation:   inventory.Window{ObservedAt: at, ExpiresAt: window.ExpiresAt},
		Authorization: inventory.Authorization{Mode: inventory.Lease, Window: window},
	}
	req.Coverage.Operations = []inventory.OperationStatus{operation}
	confirmed := requireMembers(&online, at, true, "")
	lastFresh := requireMembers(&confirmed, cutoff-1, true, "")
	if confirmed.CoverageValidUntil != cutoff {
		t.Fatalf("coverage cutoff=%d want %d", confirmed.CoverageValidUntil, cutoff)
	}
	firstExpired := requireMembers(&lastFresh, cutoff, false, inventory.GapInvalidOperation)
	expired := requireMembers(&firstExpired, cutoff+1, false, inventory.GapInvalidOperation)
	if !confirmed.Members[0].Protected {
		t.Fatal("later evaluation changed the earlier decision")
	}

	// A replacement boot of the same stable Node requires a new cohort decision.
	replacement := inventory.HostKey("cluster", "node-a", "boot-new")
	req.Roster.Targets[0].Key = replacement
	req.Assignments[0].Target = replacement
	req.PinnedTargetDigest = pin()
	if req.PinnedTargetDigest == startup.TargetDigest {
		t.Fatal("replacement boot reused cohort pin")
	}
	if _, err := assess(&expired, req, bundle, cutoff+2); err == nil {
		t.Fatal("generation accepted different target membership")
	}
	req.Generation, req.Roster.IntentRevision = 2, "2"
	req.Roster.SourceDigest = testfixture.Digest([]byte("two-node roster after boot change"))
	req.Coverage.Applicability[0].Target, req.Coverage.Capabilities[0].Target, req.Coverage.Expectations[0].Target = replacement, replacement, replacement
	for i := range req.Coverage.Expectations {
		req.Coverage.Expectations[i].IntentRevision = "2"
		req.Coverage.Applicability[i].SourceDigest = req.Roster.SourceDigest
		req.Coverage.Capabilities[i].SourceDigest = req.Roster.SourceDigest
	}
	// Make the old operation fresh and otherwise current. Its boot remains wrong.
	operation.Observation.ObservedAt, operation.IntentRevision = cutoff+2, "2"
	req.Coverage.Operations[0] = operation
	replaced := requireMembers(&expired, cutoff+2, false, inventory.GapMissingOperation)
	req.Coverage.Operations[0].Target = replacement
	requireMembers(&replaced, cutoff+3, true, "")
}
