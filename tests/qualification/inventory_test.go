package qualification_test

import (
	"fmt"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

const fixtureTime inventory.Timestamp = 1_000_000

// Every ten entries have the same externally specified pattern: three fresh
// exact-effect confirmations, one weaker effect, one missing hook, one offline
// agent with a valid-looking receipt, two ineligible affected targets, and two
// unknown targets. The roster and evidence are synthetic and already prepared.
func inventoryFixture(tb testing.TB, groups int) (*inventory.TargetSnapshot, inventory.CoverageInput) {
	tb.Helper()
	fresh := inventory.Window{ObservedAt: fixtureTime - 25_000, ExpiresAt: fixtureTime + 120_000}
	roster := inventory.SnapshotInput{
		SourceDigest: "inert-roster", IntentRevision: "inert-intent", Complete: true, Window: fresh,
	}
	in := inventory.CoverageInput{
		ScenarioDigest: "inert-scenario", Effect: domain.DenyOperation, Now: fixtureTime,
	}
	for i := range groups * 10 {
		category := i % 10
		key := inventory.HostKey("inert-cluster", fmt.Sprintf("node-%04d", i), "inert-boot")
		roster.Targets = append(roster.Targets, inventory.Target{Key: key, AgentOnline: category != 5})
		if category >= 8 {
			continue
		}
		in.Applicability = append(in.Applicability, inventory.ApplicabilityEvidence{
			Target: key, SourceDigest: roster.SourceDigest, ScenarioDigest: in.ScenarioDigest,
			State: domain.Affected, Window: fresh, ProofReference: "inert-fixture",
		})
		in.Expectations = append(in.Expectations, inventory.OperationExpectation{
			Target: key, ScenarioDigest: in.ScenarioDigest, IntentRevision: roster.IntentRevision,
			Effect: in.Effect, Scope: domain.HostKernel, PlanDigest: "inert-plan", Generation: 1,
			RecoveryEpoch: 1, RequiredHooks: []string{"sentinel-a", "sentinel-b"},
		})
		if category >= 6 {
			continue
		}
		in.Capabilities = append(in.Capabilities, inventory.CapabilityEvidence{
			Target: key, ScenarioDigest: in.ScenarioDigest, SourceDigest: roster.SourceDigest,
			Effect: in.Effect, Scope: domain.HostKernel, Window: fresh, Verified: true,
		})
		status := inventory.OperationStatus{
			Target: key, ScenarioDigest: in.ScenarioDigest, IntentRevision: roster.IntentRevision,
			Effect: in.Effect, Scope: domain.HostKernel, PlanDigest: "inert-plan", Generation: 1,
			RecoveryEpoch: 1, ConfirmedActive: true, ActiveHooks: []string{"sentinel-a", "sentinel-b"},
			Observation: fresh, Authorization: inventory.Authorization{Mode: inventory.Lease, Window: fresh},
		}
		if category == 3 {
			status.Effect = domain.Contain
		}
		if category == 4 {
			status.ActiveHooks = []string{"sentinel-a"}
		}
		in.Operations = append(in.Operations, status)
	}
	snapshot, err := inventory.BuildSnapshot(roster)
	if err != nil {
		tb.Fatal(err)
	}
	return snapshot, in
}

func TestQualificationCoverageRetainsUnknownAndExpiredTargets(t *testing.T) {
	snapshot, in := inventoryFixture(t, 1)
	first, err := inventory.ComputeCoverage(snapshot, in)
	if err != nil {
		t.Fatal(err)
	}
	assertCoverage(t, first, 3)
	if !first.HasGap(inventory.HostKey("inert-cluster", "node-0003", "inert-boot"), inventory.GapMissingOperation) ||
		!first.HasGap(inventory.HostKey("inert-cluster", "node-0004", "inert-boot"), inventory.GapInvalidOperation) ||
		!first.HasGap(inventory.HostKey("inert-cluster", "node-0005", "inert-boot"), inventory.GapOffline) {
		t.Fatal("weaker, partial, or offline evidence did not retain its expected gap")
	}

	// The receipt's own lease and validity still run, but its observation is
	// now older than the independent freshness cap. The denominators stay put.
	in.Now += 35_001
	later, err := inventory.ComputeCoverage(snapshot, in)
	if err != nil {
		t.Fatal(err)
	}
	assertCoverage(t, later, 0)
	if len(first.Protected) != 3 {
		t.Fatal("the later evaluation mutated the earlier observation")
	}
}

func assertCoverage(t *testing.T, got *inventory.CoverageSnapshot, protected int) {
	t.Helper()
	if len(got.Affected) != 8 || len(got.Unknown) != 2 || len(got.Eligible) != 6 || len(got.Protected) != protected {
		t.Fatalf("unexpected counts A=%d U=%d E=%d F=%d", len(got.Affected), len(got.Unknown), len(got.Eligible), len(got.Protected))
	}
	if got.Conservative == nil || *got.Conservative != (inventory.Ratio{Numerator: protected, Denominator: 10}) ||
		got.Qualified == nil || *got.Qualified != (inventory.Ratio{Numerator: protected, Denominator: 6}) {
		t.Fatalf("unexpected ratios: fleet=%v eligible=%v", got.Conservative, got.Qualified)
	}
}

func BenchmarkOfflineCoverage(b *testing.B) {
	for _, groups := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("targets_%d", groups*10), func(b *testing.B) {
			snapshot, in := inventoryFixture(b, groups)
			b.ReportAllocs()
			for b.Loop() {
				got, err := inventory.ComputeCoverage(snapshot, in)
				if err != nil || len(got.Protected) != groups*3 {
					b.Fatalf("unexpected coverage: %v, %v", got, err)
				}
			}
		})
	}
}
