package fleet

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestCanaryStopsOnRegression(t *testing.T) {
	first := inventory.HostKey("cluster", "node-a", "boot-a")
	second := inventory.HostKey("cluster", "node-b", "boot-b")
	base := Decision{Phase: domain.RolloutCanary, Targets: []inventory.TargetKey{first, second}}
	members := []Member{{Target: first, State: "HEALTHY"}, {Target: second, State: "REGRESSION", RegressionValidUntil: 120}}
	got := decide(base, Policy{}, false, members, 100, 120)
	if got.Phase != domain.RolloutRejected || got.Reason != "CANARY_REGRESSION" || len(got.Members) != 2 || got.Members[1].State != "REGRESSION" {
		t.Fatalf("canary regression was hidden: %+v", got)
	}
}

func TestRetireRequiresCurrentCompletionAndQualifiedMembers(t *testing.T) {
	a := inventory.HostKey("cluster", "node-a", "boot-a")
	b := inventory.HostKey("cluster", "node-b", "boot-b")
	combo := Combination{Kernel: "fixture"}
	p := Policy{Combinations: []Combination{combo}, Waves: []int{100}, WaveMS: 5}
	for _, test := range []struct {
		name, state, reason       string
		previous, regressionUntil inventory.Timestamp
		gaps                      []inventory.Gap
		protected                 bool
		phase                     domain.RolloutPhase
	}{
		{"regression outranks retirement", "REGRESSION", "WAVE_REGRESSION", 120, 115, nil, false, domain.RolloutDegraded},
		{"offline member blocks retirement", "OFFLINE", "RETIREMENT_MEMBER_UNQUALIFIED", 120, 0, []inventory.Gap{inventory.GapOffline}, false, domain.RolloutEnforcing},
		{"expired completion blocks retirement", "HEALTHY", "PRIOR_COMPLETION_EXPIRED", 100, 0, nil, true, domain.RolloutEnforcing},
		{"unprotected member blocks retirement", "HEALTHY", "RETIREMENT_MEMBER_UNQUALIFIED", 120, 0, []inventory.Gap{inventory.GapMissingOperation}, false, domain.RolloutEnforcing},
		{"contradictory fixed projection blocks retirement", "FIXED", "RETIREMENT_MEMBER_UNQUALIFIED", 120, 0, []inventory.Gap{inventory.GapOffline}, false, domain.RolloutEnforcing},
		{"fixed member permits entry", "FIXED", "RETIRE_REQUESTED", 120, 0, nil, false, domain.RolloutRetiring},
	} {
		t.Run(test.name, func(t *testing.T) {
			last := Decision{Phase: domain.RolloutEnforcing, Complete: true, FreshThrough: test.previous, Targets: []inventory.TargetKey{a, b}}
			members := []Member{{Target: a, Combination: combo, State: "HEALTHY", Eligible: true, Protected: true},
				{Target: b, Combination: combo, State: test.state, Eligible: test.state == "HEALTHY", Protected: test.protected, Gaps: test.gaps, RegressionValidUntil: test.regressionUntil}}
			got := decide(last, p, true, members, 100, 140)
			if got.Phase != test.phase || got.Reason != test.reason || got.Complete || len(got.Members) != 2 || got.Members[1].State != test.state ||
				(test.gaps != nil && (len(got.Members[1].Gaps) != 1 || got.Members[1].Gaps[0] != test.gaps[0])) {
				t.Fatalf("unsafe retirement decision: %+v", got)
			}
			if test.phase == domain.RolloutRetiring && got.FreshThrough != test.previous {
				t.Fatalf("retirement outlived its prerequisite completion: %+v", got)
			}
		})
	}
	last := Decision{Phase: domain.RolloutEnforcing, Complete: true, FreshThrough: 100, Targets: []inventory.TargetKey{a}}
	members := []Member{{Target: a, Combination: combo, State: "HEALTHY", Protected: true}}
	got := decide(last, p, false, members, 100, 140)
	if got.Complete || got.StableSince != 100 || got.Reason != "STABILITY_WINDOW_PENDING" {
		t.Fatalf("ordinary reassessment revived expired completion: %+v", got)
	}
}

func TestAuthenticatedRegressionAndOfflineRemainVisible(t *testing.T) {
	verified := testfixture.NewAudit(t, nil).Release
	now := inventory.Timestamp(time.Now().UnixMilli())
	window := inventory.Window{ObservedAt: now - 100, ExpiresAt: now + 5000}
	target := inventory.HostKey("cluster", "node-a", "boot-a")
	source := testfixture.Digest([]byte("fixture-observation"))
	combo := Combination{ProfileDigest: source, Kernel: "fixture", Architecture: "amd64", Runtime: "fixture", CNI: "fixture"}
	req := Request{Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 3,
		Policy:      Policy{Combinations: []Combination{combo}, Waves: []int{100}, AuditMS: 1, CanaryMS: 1, WaveMS: 1},
		Roster:      inventory.SnapshotInput{SourceDigest: source, IntentRevision: "1", Complete: true, Window: window, Targets: []inventory.Target{{Key: target, AgentOnline: false}}},
		Assignments: []Assignment{{target, combo}}, Coverage: inventory.CoverageInput{ScenarioDigest: verified.Reference().GetDigest(), Effect: domain.Observe},
		Health: []Health{{Target: target, Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 3, SourceDigest: source, ProfileDigest: source, ProofReference: source, Window: window, Outcome: "REGRESSION"}},
	}
	var err error
	req.PinnedTargetDigest, err = TargetDigest(req.Roster, req.Assignments)
	if err != nil {
		t.Fatal(err)
	}
	sample, err := assess(nil, req, verified, now)
	if err != nil || len(sample.Members) != 1 {
		t.Fatalf("bad member assessment: %+v %v", sample, err)
	}
	m := sample.Members[0]
	if m.State != "REGRESSION" || m.RegressionValidUntil != window.ExpiresAt || !slices.Contains(m.Gaps, inventory.GapOffline) {
		t.Fatalf("offline assessment hid regression or offline evidence: %+v", m)
	}
	for _, test := range []struct {
		phase, want domain.RolloutPhase
		reason      string
	}{
		{domain.RolloutCanary, domain.RolloutRejected, "CANARY_REGRESSION"},
		{domain.RolloutEnforcing, domain.RolloutDegraded, "WAVE_REGRESSION"},
		{domain.RolloutRetiring, domain.RolloutRetiring, "RETIREMENT_REGRESSION"},
		{domain.RolloutRejected, domain.RolloutRejected, "TERMINAL_PHASE"},
		{domain.RolloutRetired, domain.RolloutRetired, "TERMINAL_PHASE"},
	} {
		last := Decision{Phase: test.phase, Complete: test.phase == domain.RolloutEnforcing, Targets: []inventory.TargetKey{target}}
		got := decide(last, req.Policy, true, sample.Members, now, now)
		if got.Phase != test.want || got.Reason != test.reason || got.Complete || len(got.Members) != 1 ||
			got.Members[0].State != "REGRESSION" || !slices.Contains(got.Members[0].Gaps, inventory.GapOffline) {
			t.Fatalf("%s did not retain the negative findings: %+v", test.phase, got)
		}
		if got.Phase == domain.RolloutRejected {
			later := decide(got, req.Policy, false, []Member{{Target: target, Combination: combo, State: "HEALTHY", Protected: true}}, now+1, now+500)
			if later.Phase != domain.RolloutRejected || later.Outcome != "HOLD" {
				t.Fatalf("rejected canary resumed: %+v", later)
			}
		}
	}
}

func TestDeclaredCombinationsAndWaveAccounting(t *testing.T) {
	a := inventory.HostKey("cluster", "node-a", "boot-a")
	b := inventory.HostKey("cluster", "node-b", "boot-b")
	c := inventory.HostKey("cluster", "node-c", "boot-c")
	one := Combination{ProfileDigest: "sha256:" + strings.Repeat("a", 64), Kernel: "same", Architecture: "amd64", Runtime: "same", CNI: "same"}
	two := one
	// These profiles differ in other Registry B dimensions, such as backend build.
	two.ProfileDigest = "sha256:" + strings.Repeat("b", 64)
	members := []Member{{Target: a, Combination: one, State: "HEALTHY"},
		{Target: b, Combination: one, State: "HEALTHY"}, {Target: c, Combination: two, State: "HEALTHY"}}
	p := Policy{Combinations: []Combination{one, two}, Waves: []int{50, 100}, AuditMS: 5, CanaryMS: 5, WaveMS: 5}
	d := Decision{Phase: domain.RolloutAudit}
	if got := decide(d, p, false, members[:2], 100, 200); got.Reason != "MISSING_COMPATIBILITY_COMBINATION" {
		t.Fatalf("missing declared combination was ignored: %+v", got)
	}
	d = decide(d, p, false, members, 100, 200)
	d = decide(d, p, false, members, 105, 200)
	if d.Phase != domain.RolloutCanary || len(d.Targets) != 2 || d.Targets[0] != a || d.Targets[1] != c {
		t.Fatalf("canaries do not cover both combinations: %+v", d)
	}
	members[0].Protected, members[2].Protected = true, true
	for _, now := range []inventory.Timestamp{106, 111, 112, 117} {
		d = decide(d, p, false, members, now, 200)
	}
	if d.Phase != domain.RolloutEnforcing || d.Wave != 1 || len(d.Targets) != 3 || d.Complete {
		t.Fatalf("full wave was not selected after qualifying earlier members: %+v", d)
	}
	if got := decide(d, p, false, members, 130, 200); got.Reason != "MEMBER_NOT_PROTECTED" || got.Complete {
		t.Fatalf("unprotected member disappeared at completion: %+v", got)
	}
	members[1].Protected = true
	d = decide(d, p, false, members, 130, 200)
	d = decide(d, p, false, members, 135, 200)
	if !d.Complete || d.Reason != "ROLLOUT_COMPLETE" {
		t.Fatalf("fully observed wave remained incomplete: %+v", d)
	}
}

func TestStaleNodeNeverCompletesRollout(t *testing.T) {
	key := inventory.HostKey("cluster", "node-a", "boot-a")
	combination := Combination{Kernel: "one"}
	p := Policy{Combinations: []Combination{combination}, Waves: []int{100}, WaveMS: 5}
	d := Decision{Phase: domain.RolloutEnforcing, Targets: []inventory.TargetKey{key}, StableSince: 100, FreshThrough: 104}
	m := []Member{{Target: key, Combination: combination, State: "HEALTHY", Protected: true}}
	if got := decide(d, p, false, m, 110, 120); got.Complete || got.StableSince != 110 {
		t.Fatalf("stale continuity completed a wave: %+v", got)
	}
	m[0].State = "OFFLINE"
	if got := decide(d, p, false, m, 111, 120); got.Complete || got.Reason != "MEMBER_UNQUALIFIED" || len(got.Members) != 1 {
		t.Fatalf("offline member was hidden: %+v", got)
	}
}

func TestOperationGapsFromCoverageBlockSelection(t *testing.T) {
	bundle := testfixture.NewAudit(t, nil).Release
	now := inventory.Timestamp(time.Now().UnixMilli())
	window := inventory.Window{ObservedAt: now - 100, ExpiresAt: now + 5000}
	key := inventory.HostKey("cluster", "node-a", "boot-a")
	source := testfixture.Digest([]byte("source"))
	pin := bundle.Reference().GetDigest()
	combo := Combination{ProfileDigest: source, Kernel: "fixture", Architecture: "amd64", Runtime: "fixture", CNI: "fixture"}
	p := Policy{Combinations: []Combination{combo}, Waves: []int{50, 100}, AuditMS: 5, CanaryMS: 5, WaveMS: 5}
	expect := inventory.OperationExpectation{Target: key, ScenarioDigest: pin, IntentRevision: "1", Effect: domain.Observe,
		Scope: domain.NodeRuntime, PlanDigest: source, Generation: 3, RecoveryEpoch: 9, RequiredHooks: []string{"fixture-hook"}}
	valid := inventory.OperationStatus{Target: key, ScenarioDigest: pin, IntentRevision: "1", Effect: domain.Observe,
		Scope: domain.NodeRuntime, PlanDigest: source, Generation: 3, RecoveryEpoch: 9, ConfirmedActive: true,
		ActiveHooks: []string{"fixture-hook"}, Observation: window, Authorization: inventory.Authorization{Mode: inventory.Lease, Window: window}}
	invalidOperation := valid
	invalidOperation.PlanDigest = testfixture.Digest([]byte("mismatched plan"))
	affected := inventory.ApplicabilityEvidence{Target: key, SourceDigest: source, ScenarioDigest: pin, State: domain.Affected, Window: window, ProofReference: source}
	fixed := affected
	fixed.State, fixed.FixedRunningBuild = domain.Fixed, "fixed-build"
	for _, test := range []struct {
		name, state string
		facts       []inventory.ApplicabilityEvidence
		operations  []inventory.OperationStatus
		gap         inventory.Gap
	}{
		{"missing operation can qualify before selection", "HEALTHY", []inventory.ApplicabilityEvidence{affected}, nil, inventory.GapMissingOperation},
		{"invalid operation does not qualify", "UNKNOWN", []inventory.ApplicabilityEvidence{affected}, []inventory.OperationStatus{invalidOperation}, inventory.GapInvalidOperation},
		{"conflicting operations do not qualify", "UNKNOWN", []inventory.ApplicabilityEvidence{affected}, []inventory.OperationStatus{valid, valid}, inventory.GapConflictingOperation},
		{"independent fixed running build", "FIXED", []inventory.ApplicabilityEvidence{fixed}, nil, ""},
		{"conflicting applicability cannot retire", "UNKNOWN", []inventory.ApplicabilityEvidence{fixed, affected}, nil, inventory.GapUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := Request{Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 9, Policy: p,
				Roster: inventory.SnapshotInput{SourceDigest: source, IntentRevision: "1", Complete: true, Window: window,
					Targets: []inventory.Target{{Key: key, AgentOnline: true, RunningBuild: "fixed-build"}}}, Assignments: []Assignment{{key, combo}},
				Coverage: inventory.CoverageInput{ScenarioDigest: pin, Effect: domain.Observe, Applicability: test.facts,
					Operations: test.operations, Expectations: []inventory.OperationExpectation{expect},
					Capabilities: []inventory.CapabilityEvidence{{Target: key, SourceDigest: source, ScenarioDigest: pin, Effect: domain.Observe, Scope: domain.NodeRuntime, Window: window, Verified: true}}},
				Health: []Health{{Target: key, Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 9, SourceDigest: source, ProfileDigest: source, ProofReference: source, Window: window, Outcome: "HEALTHY"}}}
			var err error
			req.PinnedTargetDigest, err = TargetDigest(req.Roster, req.Assignments)
			if err != nil {
				t.Fatal(err)
			}
			sampled, err := assess(nil, req, bundle, now)
			if err != nil || len(sampled.Members) != 1 || sampled.Members[0].State != test.state ||
				(test.gap != "" && !slices.Contains(sampled.Members[0].Gaps, test.gap)) {
				t.Fatalf("unexpected classification from real coverage: %+v %v", sampled.Members, err)
			}
			base := Decision{Phase: domain.RolloutAudit, StableSince: now - 10, FreshThrough: window.ExpiresAt}
			got := decide(base, p, false, sampled.Members, now, window.ExpiresAt)
			if (got.Phase == domain.RolloutCanary) != (test.state == "HEALTHY") {
				t.Fatalf("unexpected canary selection: %+v", got)
			}
			if test.gap == inventory.GapInvalidOperation || test.gap == inventory.GapConflictingOperation {
				base.Phase = domain.RolloutEnforcing
				if got := decide(base, p, false, sampled.Members, now, window.ExpiresAt); got.Outcome != "HOLD" || got.Wave != 0 {
					t.Fatalf("coverage disagreement expanded the wave: %+v", got)
				}
			}
			base.Phase = domain.RolloutRetiring
			got = decide(base, p, true, sampled.Members, now, window.ExpiresAt)
			if (got.Phase == domain.RolloutRetired) != (test.state == "FIXED") {
				t.Fatalf("unexpected retirement result: %+v", got)
			}
			if test.state == "FIXED" {
				sampled.Phase, sampled.Complete, sampled.EvaluatedAt, sampled.FreshThrough = domain.RolloutEnforcing, true, now+1, window.ExpiresAt
				req.Retire = true
				_, err := assess(&sampled, req, bundle, now)
				var detail *domain.Error
				if !errors.As(err, &detail) || detail.Code != domain.CodeConflict {
					t.Fatalf("clock rollback admitted retirement from a complete rollout: %v", err)
				}
			}
			if test.state == "HEALTHY" {
				req.Roster.Window.ExpiresAt = now
				got, err := assess(&sampled, req, domain.VerifiedBundle{}, now)
				if err != nil || got.Reason != "STALE_SNAPSHOT" || got.Outcome != "HOLD" {
					t.Fatalf("later stale assessment did not retain an explicit hold: %+v %v", got, err)
				}
			}
		})
	}
}

func TestRetireWaitsForRuntimeFixedEvidence(t *testing.T) {
	d := Decision{Phase: domain.RolloutRetiring}
	members := []Member{{State: "FIXED"}, {State: "UNKNOWN"}}
	if got := decide(d, Policy{}, true, members, 100, 120); got.Phase != domain.RolloutRetiring || got.Reason != "WAITING_FOR_FIXED_RUNNING_INSTANCE" {
		t.Fatalf("unqualified member allowed retirement: %+v", got)
	}
	members[1].State = "FIXED"
	members[1].Gaps = []inventory.Gap{inventory.GapOffline}
	if got := decide(d, Policy{}, true, members, 105, 120); got.Phase != domain.RolloutRetiring || got.Reason != "WAITING_FOR_FIXED_RUNNING_INSTANCE" {
		t.Fatalf("contradictory fixed and offline evidence allowed retirement: %+v", got)
	}
	members[1].Gaps = nil
	if got := decide(d, Policy{}, true, members, 110, 120); got.Phase != domain.RolloutRetired {
		t.Fatalf("qualified fixed targets did not allow retirement: %+v", got)
	}
}

func TestRetireCannotReplaceThePreviouslyPinnedRoster(t *testing.T) {
	a := inventory.HostKey("cluster", "node-a", "boot-a")
	b := inventory.HostKey("cluster", "node-b", "boot-b")
	source := "sha256:" + strings.Repeat("d", 64)
	combo := Combination{ProfileDigest: source, Kernel: "fixture", Architecture: "amd64", Runtime: "fixture", CNI: "fixture"}
	p := Policy{Combinations: []Combination{combo}, Waves: []int{100}, AuditMS: 1, CanaryMS: 1, WaveMS: 1}
	pin, _ := digest(p)
	roster := inventory.SnapshotInput{IntentRevision: "1", SourceDigest: source, Window: inventory.Window{ObservedAt: 10, ExpiresAt: 20}, Complete: true,
		Targets: []inventory.Target{{Key: a}, {Key: b}}}
	full, err := TargetDigest(roster, []Assignment{{a, combo}, {b, combo}})
	if err != nil {
		t.Fatal(err)
	}
	prior := Decision{Generation: 1, Phase: domain.RolloutRetiring, PolicyDigest: pin, TargetDigest: full, ScenarioDigest: source, Effect: domain.DenyOperation}
	for _, key := range []inventory.TargetKey{a, inventory.HostKey("cluster", "new-node", "new-boot")} {
		req := Request{Generation: 1, Retire: true, Policy: p, Roster: roster, Assignments: []Assignment{{key, combo}},
			Coverage: inventory.CoverageInput{ScenarioDigest: source, Effect: domain.DenyOperation}}
		req.Roster.Targets = []inventory.Target{{Key: key, RunningBuild: "purported-fixed", AgentOnline: true}}
		req.PinnedTargetDigest, err = TargetDigest(req.Roster, req.Assignments)
		if err != nil {
			t.Fatal(err)
		}
		_, err := assess(&prior, req, domain.VerifiedBundle{}, 15)
		var contract *domain.Error
		if !errors.As(err, &contract) || contract.Code != domain.CodeConflict {
			t.Fatalf("retirement accepted a different roster: %v", err)
		}
	}
}
