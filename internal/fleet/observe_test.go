package fleet

import (
	"slices"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestScopedObserveAssessmentPreservesEligibilityAfterPresenceExpiry(t *testing.T) {
	bundle := testfixture.NewAudit(t, nil).Release
	start := inventory.Timestamp(bundle.CheckedAt().Add(time.Second).UnixMilli())
	window := inventory.Window{ObservedAt: start, ExpiresAt: start + 5000}
	source := testfixture.Digest([]byte("pinned independent fixture"))
	digest := bundle.Reference().GetDigest()
	key := inventory.WorkloadKey("cluster", "node", "boot", "pod", "containerd://example")
	combo := Combination{ProfileDigest: source, Kernel: "fixture", Architecture: "amd64", Runtime: "fixture", CNI: "fixture"}
	req := Request{DeploymentUID: "11111111-1111-4111-8111-111111111111", Generation: 1, ControllerEpoch: 1, RecoveryEpoch: 3,
		Roster:      inventory.SnapshotInput{SourceDigest: source, IntentRevision: "1", Complete: true, Window: window, Targets: []inventory.Target{{Key: key}}},
		Policy:      Policy{Combinations: []Combination{combo}, Waves: []int{100}, AuditMS: 1, CanaryMS: 1, WaveMS: 1},
		Assignments: []Assignment{{Target: key, Combination: combo}},
		Assessment: &ObserveAssessment{EnrollmentDigest: source, CohortDigest: source, ReleaseDigest: digest,
			AuthorityID: "fixture", AuthorityKeyDigest: source, CompatibilityID: "exact-fixture", AttestedReportDigest: bundle.Evidence().EvidenceDigest,
			ReleaseWindow: window,
			Deployment: ObserveDeployment{Namespace: "fixture", Name: "observe", UID: "11111111-1111-4111-8111-111111111111",
				ResourceVersion: "1", Generation: 1, IntentDigest: source, ObservedAt: start},
			Sources: []ObserveSource{
				{ID: "kubernetes-pods", Digest: source, StartedAt: start, Window: window},
				{ID: "kubernetes-nodes", Digest: source, StartedAt: start, Window: window},
				{ID: "eligibility-authority", Digest: source, StartedAt: start, Window: window},
			}},
		Coverage: inventory.CoverageInput{ScenarioDigest: digest, Effect: domain.Observe,
			Applicability: []inventory.ApplicabilityEvidence{{Target: key, SourceDigest: source, ScenarioDigest: digest, State: domain.Affected, Window: window, ProofReference: source}},
			Capabilities:  []inventory.CapabilityEvidence{{Target: key, SourceDigest: source, ScenarioDigest: digest, Effect: domain.Observe, Scope: domain.NodeRuntime, Window: window, Verified: true}},
			Expectations:  []inventory.OperationExpectation{{Target: key, IntentRevision: "1", ScenarioDigest: digest, Effect: domain.Observe, Scope: domain.NodeRuntime, PlanDigest: source, Generation: 1, RecoveryEpoch: 3, RequiredHooks: []string{"fixture"}}},
		}}
	var err error
	req.PinnedTargetDigest, err = TargetDigest(req.Roster, req.Assignments)
	if err != nil {
		t.Fatal(err)
	}
	req.Assessment.Presence = []ObservePresence{{ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentID: "agent", Epoch: 7,
		EnrollmentDigest: source, Window: inventory.Window{ObservedAt: start + 2, ExpiresAt: start + 4}}}
	var last *Decision
	for _, state := range []struct {
		at, until              inventory.Timestamp
		offline, readerExpired bool
	}{{start + 1, start + 5000, true, false}, {start + 2, start + 4, false, false},
		{start + 3, start + 5000, true, true}, {start + 4, start + 5000, true, true}} {
		req.Assessment.Presence[0].ReaderExpired = state.readerExpired
		d, err := assess(last, req, bundle, state.at)
		if err != nil || len(d.Members) != 1 || !d.Members[0].Eligible || d.Members[0].Protected ||
			slices.Contains(d.Members[0].Gaps, inventory.GapOffline) != state.offline || d.CoverageValidUntil != state.until ||
			d.Reason != "AUDIT_ONLY_RELEASE" || d.TargetDigest != req.PinnedTargetDigest {
			t.Fatalf("unexpected scoped assessment at %d: %+v, %v", state.at, d, err)
		}
		if req.Roster.Targets[0].AgentOnline {
			t.Fatal("evaluation mutated the original input")
		}
		last = &d
		req.PreviousRevision = d.Revision
	}
	req.Roster.Targets[0].AgentOnline = true
	if _, err := assess(last, req, bundle, start+5); err == nil {
		t.Fatal("accepted caller-preassembled presence")
	}
	req.Roster.Targets[0].AgentOnline = false
	req.Coverage.Operations = []inventory.OperationStatus{{Target: key}}
	if _, err := assess(last, req, bundle, start+5); err == nil {
		t.Fatal("accepted caller-preassembled operation evidence")
	}
}
