package qualification_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

const (
	nodeAt    inventory.Timestamp = 2_000_000
	leaseEnds inventory.Timestamp = 2_010_000
)

func nodeRoster(t *testing.T, revision string, target inventory.TargetKey, hooks []string) (*inventory.TargetSnapshot, inventory.CoverageInput, inventory.OperationStatus) {
	t.Helper()
	const intent, scenario, plan = "fixture-intent", "fixture-scenario", "fixture-plan"
	window := inventory.Window{ObservedAt: 1_999_000, ExpiresAt: 2_100_000}
	snapshot, err := inventory.BuildSnapshot(inventory.SnapshotInput{
		SourceDigest: revision, IntentRevision: intent, Window: window, Complete: true,
		Targets: []inventory.Target{
			{Key: target, AgentOnline: true},
			{Key: inventory.HostKey("cluster", "awaiting-agent", "")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := inventory.CoverageInput{
		ScenarioDigest: scenario, Effect: domain.DenyOperation, Now: nodeAt,
		Applicability: []inventory.ApplicabilityEvidence{{
			Target: target, SourceDigest: revision, ScenarioDigest: scenario, State: domain.Affected,
			Window: window, ProofReference: "inert-applicability",
		}},
		Capabilities: []inventory.CapabilityEvidence{{
			Target: target, SourceDigest: revision, ScenarioDigest: scenario, Effect: domain.DenyOperation,
			Scope: domain.NodeRuntime, Window: window, Verified: true,
		}},
		Expectations: []inventory.OperationExpectation{{
			Target: target, IntentRevision: intent, ScenarioDigest: scenario, Effect: domain.DenyOperation,
			Scope: domain.NodeRuntime, PlanDigest: plan, Generation: 7, RecoveryEpoch: 2, RequiredHooks: hooks,
		}},
	}
	status := inventory.OperationStatus{
		Target: target, IntentRevision: intent, ScenarioDigest: scenario, Effect: domain.DenyOperation,
		Scope: domain.NodeRuntime, PlanDigest: plan, Generation: 7, RecoveryEpoch: 2, ConfirmedActive: true,
		ActiveHooks: hooks, Observation: window,
		Authorization: inventory.Authorization{Mode: inventory.Lease, Window: inventory.Window{
			ObservedAt: 1_999_000, ExpiresAt: leaseEnds,
		}},
	}
	return snapshot, in, status
}

func assertNodeCoverage(t *testing.T, snapshot *inventory.TargetSnapshot, in inventory.CoverageInput, target inventory.TargetKey, wantEligible int, wantGap inventory.Gap) {
	t.Helper()
	got, err := inventory.ComputeCoverage(snapshot, in)
	if err != nil {
		t.Fatal(err)
	}
	startup := inventory.HostKey("cluster", "awaiting-agent", "")
	if len(got.Affected) != 1 || !got.Affected.Has(target) || len(got.Unknown) != 1 || !got.Unknown.Has(startup) ||
		!got.HasGap(startup, inventory.GapOffline) || len(got.Eligible) != wantEligible {
		t.Fatalf("expected the current affected target and the offline startup member: %+v", got)
	}
	wantProtected := 0
	if wantGap == "" {
		wantProtected = 1
	}
	if len(got.Protected) != wantProtected || (wantProtected == 1 && !got.Protected.Has(target)) ||
		(wantGap != "" && !got.HasGap(target, wantGap)) {
		t.Fatalf("protected = %v, gaps = %v; want %d protected and gap %q", got.Protected, got.Gaps, wantProtected, wantGap)
	}
	if got.Conservative == nil || *got.Conservative != (inventory.Ratio{Numerator: wantProtected, Denominator: 2}) {
		t.Fatalf("conservative = %v; want %d/2", got.Conservative, wantProtected)
	}
	if wantEligible == 0 && got.Qualified != nil ||
		wantEligible > 0 && (got.Qualified == nil || *got.Qualified != (inventory.Ratio{Numerator: wantProtected, Denominator: wantEligible})) {
		t.Fatalf("qualified = %v; want %d eligible and %d protected", got.Qualified, wantEligible, wantProtected)
	}
}

func TestQualificationExactDenialNeedsSupportedAndAttachedHooks(t *testing.T) {
	target := inventory.HostKey("cluster", "node", "boot")
	read := capabilities.FactID{Kind: capabilities.Hook, Name: "fixture-read"}
	write := capabilities.FactID{Kind: capabilities.Hook, Name: "fixture-write"}
	digest := "sha256:" + strings.Repeat("a", 64)
	build := capabilities.BuildFingerprint{
		Provider: "fixture", ProviderMode: "local", Architecture: "amd64", NodeImageDigest: digest,
		KernelRelease: "fixture", KernelBuildID: "fixture", KernelConfigDigest: digest, BTFDigest: digest,
		RuntimeBuild: "fixture", CgroupMode: "v2", CNIBuild: "fixture", CNIMode: "fixture",
		BackendBuildDigest: digest, AdapterDigest: digest, CompilerDigest: digest, NativePayloadDigest: digest,
	}
	at := time.UnixMilli(int64(nodeAt))
	req := capabilities.CandidateRequirements{
		Target: capabilities.NodeIdentity{ClusterUID: "cluster", NodeUID: "node", BootID: "boot"},
		Build:  build, At: at, Scope: domain.NodeRuntime, Effect: domain.DenyOperation,
		RequiredFacts: []capabilities.FactID{read, write},
	}
	for _, tc := range []struct {
		name         string
		observed     capabilities.State
		partial      bool
		want         capabilities.CompatibilityResult
		wantEligible int
		wantGap      inventory.Gap
	}{
		{"complete", capabilities.Supported, false, capabilities.CompatibilityResult{State: capabilities.Supported, Reason: capabilities.Matched}, 1, ""},
		{"unsupported hook", capabilities.Unsupported, false, capabilities.CompatibilityResult{State: capabilities.Unsupported, Reason: capabilities.FactUnsupported, Fact: write}, 0, inventory.GapUnsupported},
		{"unobserved hook", "", false, capabilities.CompatibilityResult{State: capabilities.Unknown, Reason: capabilities.FactNotObserved, Fact: write}, 0, inventory.GapUnsupported},
		{"partial attachment", capabilities.Supported, true, capabilities.CompatibilityResult{State: capabilities.Supported, Reason: capabilities.Matched}, 1, inventory.GapInvalidOperation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := []capabilities.CapabilityFact{{ID: read, State: capabilities.Supported, EvidenceDigest: digest}}
			if tc.observed != "" {
				facts = append(facts, capabilities.CapabilityFact{ID: write, State: tc.observed, EvidenceDigest: digest})
			}
			snapshot := capabilities.CapabilitySnapshot{
				Target: req.Target, Build: build, IssuedAt: at.Add(-time.Second), ExpiresAt: at.Add(time.Minute),
				Profiles: []capabilities.ProfileEvidence{
					{Scope: domain.NodeRuntime, Effect: domain.DenyOperation, Facts: facts},
					{Scope: domain.NodeRuntime, Effect: domain.Observe, Facts: []capabilities.CapabilityFact{
						{ID: read, State: capabilities.Supported, EvidenceDigest: digest},
						{ID: write, State: capabilities.Supported, EvidenceDigest: digest},
					}},
				},
			}
			match := capabilities.CheckCompatibility(snapshot, req)
			if match != tc.want {
				t.Fatalf("exact denial capability = %+v; want %+v", match, tc.want)
			}
			roster, in, status := nodeRoster(t, "current", target, []string{read.Name, write.Name})
			// The fixture passes the comparison result across the prepared evidence seam.
			in.Capabilities[0].Verified = match.State == capabilities.Supported
			if tc.partial {
				status.ActiveHooks = []string{read.Name}
			}
			in.Operations = []inventory.OperationStatus{status}
			assertNodeCoverage(t, roster, in, target, tc.wantEligible, tc.wantGap)
		})
	}
}
