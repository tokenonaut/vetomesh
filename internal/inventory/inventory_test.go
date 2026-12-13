package inventory

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

const scenario = "scenario-1"

func fixture() (SnapshotInput, CoverageInput) {
	window := Window{ObservedAt: 10, ExpiresAt: 100_000}
	snapshot := SnapshotInput{SourceDigest: "snapshot-1", IntentRevision: "intent-1", Window: window, Complete: true}
	in := CoverageInput{ScenarioDigest: scenario, Effect: domain.DenyOperation, Now: 20}
	for i := range 12 {
		key := WorkloadKey("cluster", "node", "boot", fmt.Sprintf("pod-%d", i), "container")
		snapshot.Targets = append(snapshot.Targets, Target{Key: key, RunningBuild: "build", AgentOnline: i != 3})
		state := domain.Affected
		if i >= 8 && i < 10 {
			continue
		}
		if i >= 10 {
			state = domain.NotAffected
		}
		in.Applicability = append(in.Applicability, ApplicabilityEvidence{
			Target: key, ScenarioDigest: scenario, SourceDigest: snapshot.SourceDigest,
			State: state, Window: window, ProofReference: "test-proof",
		})
		if i >= 6 {
			continue
		}
		in.Capabilities = append(in.Capabilities, CapabilityEvidence{
			Target: key, ScenarioDigest: scenario, SourceDigest: snapshot.SourceDigest,
			Effect: in.Effect, Scope: domain.WorkloadRecreate, Window: window, Verified: true,
		})
		in.Expectations = append(in.Expectations, OperationExpectation{
			Target: key, ScenarioDigest: scenario, IntentRevision: snapshot.IntentRevision,
			Effect: in.Effect, Scope: domain.WorkloadRecreate, PlanDigest: "plan",
			Generation: 1, RecoveryEpoch: 5, RequiredHooks: []string{"hook-a", "hook-b"},
			ApprovedBaselineDigest: "baseline",
		})
		if i >= 4 {
			continue
		}
		in.Operations = append(in.Operations, OperationStatus{
			Target: key, ScenarioDigest: scenario, IntentRevision: snapshot.IntentRevision,
			Effect: in.Effect, Scope: domain.WorkloadRecreate, PlanDigest: "plan",
			Generation: 1, RecoveryEpoch: 5, ConfirmedActive: true, ActiveHooks: []string{"hook-b", "hook-a"},
			Observation: window, Authorization: Authorization{Mode: Lease, Window: window},
		})
	}
	return snapshot, in
}

func evaluateFixture(t *testing.T, sr SnapshotInput, input CoverageInput) *CoverageSnapshot {
	t.Helper()
	snapshot, err := BuildSnapshot(sr)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ComputeCoverage(snapshot, input)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertRatio(t *testing.T, got *Ratio, n, d int) {
	t.Helper()
	want := Ratio{Numerator: n, Denominator: d}
	if got == nil || *got != want {
		t.Fatalf("got ratio %v, want %v", got, want)
	}
}

func TestCoverageDenominatorsAndOfflineRetention(t *testing.T) {
	sr, in := fixture()
	out := evaluateFixture(t, sr, in)
	if len(out.Affected) != 8 || len(out.Unknown) != 2 || len(out.NotAffected) != 2 || len(out.Eligible) != 6 || len(out.Protected) != 3 {
		t.Fatalf("unexpected coverage counts: %#v", out)
	}
	assertRatio(t, out.Conservative, 3, 10)
	assertRatio(t, out.Qualified, 3, 6)
	offline := sr.Targets[3].Key
	if !out.Affected.Has(offline) || !out.Eligible.Has(offline) || out.Protected.Has(offline) || !out.HasGap(offline, GapOffline) {
		t.Fatalf("offline target's evidence or visibility is incorrect: %#v", out)
	}
	// The lost page held both unknown targets. Never emit 3/8.
	sr.Targets = append(sr.Targets[:8:8], sr.Targets[10:]...)
	sr.Complete = false
	if _, err := BuildSnapshot(sr); !errors.Is(err, ErrIncompleteSnapshot) {
		t.Fatalf("partial roster should be rejected, got %v", err)
	}
}

func TestExpiryAndPinnedReceiptBindings(t *testing.T) {
	tests := map[string]func(*CoverageInput){
		"effect":     func(in *CoverageInput) { in.Operations[0].Effect = domain.Contain },
		"intent":     func(in *CoverageInput) { in.Operations[0].IntentRevision = "old-intent" },
		"scope":      func(in *CoverageInput) { in.Operations[0].Scope = domain.ApplicationConfig },
		"generation": func(in *CoverageInput) { in.Operations[0].Generation++ },
		"recovery":   func(in *CoverageInput) { in.Operations[0].RecoveryEpoch++ },
		"inactive":   func(in *CoverageInput) { in.Operations[0].ConfirmedActive = false },
		"partial":    func(in *CoverageInput) { in.Operations[0].ActiveHooks = []string{"hook-a"} },
		"duplicated hook": func(in *CoverageInput) {
			in.Operations[0].ActiveHooks = []string{"hook-a", "hook-a"}
		},
		"observation boundary": func(in *CoverageInput) { in.Operations[0].Observation.ExpiresAt = in.Now },
		"lease boundary":       func(in *CoverageInput) { in.Operations[0].Authorization.Window.ExpiresAt = in.Now },
		"max observation age": func(in *CoverageInput) {
			in.Now = 60_011
			for i := 1; i < len(in.Operations); i++ {
				in.Operations[i].Observation.ObservedAt = in.Now
			}
		},
		"duplicate": func(in *CoverageInput) { in.Operations = append(in.Operations, in.Operations[0]) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			sr, in := fixture()
			mutate(&in)
			out := evaluateFixture(t, sr, in)
			if out.Protected.Has(sr.Targets[0].Key) {
				t.Fatal("invalid receipt increased coverage")
			}
			assertRatio(t, out.Conservative, 2, 10)
			assertRatio(t, out.Qualified, 2, 6)
		})
	}
}

func TestOperationObservationAgeCutoffIsExclusive(t *testing.T) {
	snapshot, in := fixture()
	key := in.Operations[0].Target
	// This receipt was observed at 10 and has a fresh lease and an explicit
	// observation end of 100000. Its independent 60-second age cap is earlier.
	in.Now = 60_009
	if got := evaluateFixture(t, snapshot, in); !got.Protected.Has(key) {
		t.Fatal("receipt expired before the age cutoff")
	}
	in.Now = 60_010
	if got := evaluateFixture(t, snapshot, in); got.Protected.Has(key) || !got.Eligible.Has(key) {
		t.Fatal("receipt remained confirmed at its exclusive age cutoff")
	}
}

func TestApprovedBaselineAndIdentityReplacement(t *testing.T) {
	sr, in := fixture()
	in.Operations[0].Authorization.Mode = Baseline
	in.Operations[0].Authorization.BaselineDigest = "other-baseline"
	if result := evaluateFixture(t, sr, in); result.Protected.Has(sr.Targets[0].Key) {
		t.Fatal("non-equivalent baseline must not count")
	}
	in.Operations[0].Authorization.BaselineDigest = "baseline"
	if result := evaluateFixture(t, sr, in); !result.Protected.Has(sr.Targets[0].Key) {
		t.Fatal("explicitly approved equivalent baseline should count")
	}
	old := sr.Targets[0].Key
	sr.Targets[0].Key.PodUID = "replacement-pod"
	out := evaluateFixture(t, sr, in)
	if !out.Unknown.Has(sr.Targets[0].Key) || out.Affected.Has(old) || out.Protected.Has(old) {
		t.Fatal("status transferred to a different pod incarnation")
	}
	assertRatio(t, out.Conservative, 2, 10)
}

func TestPriorSnapshotCannotClearCurrentRoster(t *testing.T) {
	sr, in := fixture()
	old := in.Applicability[len(in.Applicability)-1].Target
	in.Applicability[len(in.Applicability)-1].SourceDigest = "prior-snapshot"
	result := evaluateFixture(t, sr, in)
	if !result.Unknown.Has(old) || result.NotAffected.Has(old) {
		t.Fatal("prior-snapshot negative proof reduced the current denominator")
	}
	assertRatio(t, result.Conservative, 3, 11)
}

func TestInvalidAndImmutableSnapshots(t *testing.T) {
	sr, in := fixture()
	snapshot, err := BuildSnapshot(sr)
	if err != nil {
		t.Fatal(err)
	}
	sr.Targets[0].AgentOnline = false
	copyOfTargets := snapshot.Targets()
	copyOfTargets[0].AgentOnline = false
	if out, err := ComputeCoverage(snapshot, in); err != nil || len(out.Protected) != 3 {
		t.Fatalf("external writes modified a snapshot: %#v %v", out, err)
	}
	in.Now = sr.Window.ExpiresAt
	if _, err := ComputeCoverage(snapshot, in); !errors.Is(err, ErrStaleSnapshot) {
		t.Fatalf("evaluation with expired roster returned %v", err)
	}
	sr.Targets = append(sr.Targets, sr.Targets[0])
	if _, err := BuildSnapshot(sr); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("duplicate target should be rejected, got %v", err)
	}
}

func TestRequiresRunningBuildAndCurrentSourceForNegativeProof(t *testing.T) {
	sr, in := fixture()
	snapshot, err := BuildSnapshot(sr)
	if err != nil {
		t.Fatal(err)
	}
	ev := in.Applicability[0]
	ev.State = domain.Fixed
	ev.FixedRunningBuild = "installed-not-running"
	for _, test := range []struct {
		name string
		ev   ApplicabilityEvidence
		now  Timestamp
		want domain.ApplicabilityStatus
	}{
		{"wrong running build", ev, 20, domain.ApplicabilityUnknown},
		{"fix tied to actual running build", func() ApplicabilityEvidence { e := ev; e.FixedRunningBuild = "build"; return e }(), 20, domain.Fixed},
		{"expired negative proof", func() ApplicabilityEvidence {
			e := ev
			e.State = domain.NotAffected
			e.Window.ExpiresAt = 20
			return e
		}(), 20, domain.ApplicabilityUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows, err := EvaluateApplicability(snapshot, scenario, test.now, []ApplicabilityEvidence{test.ev})
			if err != nil || rows[0].State != test.want {
				t.Fatalf("got %v %v, want %v", rows, err, test.want)
			}
		})
	}
}

func TestStaleCapabilityAndWrongExpectationCannotQualify(t *testing.T) {
	tests := map[string]func(*CoverageInput){
		"capability from another snapshot": func(in *CoverageInput) { in.Capabilities[0].SourceDigest = "older" },
		"expectation from another intent":  func(in *CoverageInput) { in.Expectations[0].IntentRevision = "older" },
		"unsupported scope":                func(in *CoverageInput) { in.Expectations[0].Scope = domain.HostKernel },
		"capability source expired":        func(in *CoverageInput) { in.Capabilities[0].Window.ExpiresAt = in.Now },
		"duplicate capabilities":           func(in *CoverageInput) { in.Capabilities = append(in.Capabilities, in.Capabilities[0]) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			sr, in := fixture()
			mutate(&in)
			out := evaluateFixture(t, sr, in)
			if out.Eligible.Has(sr.Targets[0].Key) || out.Protected.Has(sr.Targets[0].Key) {
				t.Fatal("invalid capability or expectation qualified for coverage")
			}
			assertRatio(t, out.Conservative, 2, 10)
			assertRatio(t, out.Qualified, 2, 5)
		})
	}
}

func TestUnknownIdentityAndEmptyDenominators(t *testing.T) {
	sr, in := fixture()
	sr.Targets[0].Key.BootID = ""
	result := evaluateFixture(t, sr, in)
	if !result.Unknown.Has(sr.Targets[0].Key) {
		t.Fatal("a missing boot ID removed the target from the roster")
	}
	assertRatio(t, result.Conservative, 2, 10)
	sr.Targets = nil
	result = evaluateFixture(t, sr, in)
	if result.Conservative != nil || result.Qualified != nil {
		t.Fatalf("empty denominators must be N/A: %#v", result)
	}
}

func TestContradictoryBootIDsRejectTheSnapshot(t *testing.T) {
	sr, _ := fixture()
	sr.Targets[0].Key.BootID = "another-boot"
	if _, err := BuildSnapshot(sr); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("mixed boot IDs for one node should be rejected, got %v", err)
	}
}
