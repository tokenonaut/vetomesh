package observation_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestInstalledCapabilityProducerToObservePlanner(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	for _, mode := range []string{"complete", "expired", "withdrawn", "substituted", "publisher-key", "wrong-boot", "wrong-build", "wrong-target", "wrong-operation", "missing-hook", "wrong-report", "late-target", "late-image", "stale-local", "conflicting-artifact", "foreign-binding", "release-mismatch", "legacy-reader", "reader-withdrawal", "legacy-for-new", "forged-profile"} {
		t.Run(mode, func(t *testing.T) {
			node, native, proofUntil, _, err := observation.ReadProfileFixtureNode(t, owner, mode)
			if mode != "complete" {
				if err == nil || node.Current() {
					t.Fatalf("invalid evidence produced installation: %v", err)
				}
				var gap *observation.ProbeUnavailable
				if !slices.Contains([]string{"late-target", "release-mismatch", "legacy-reader", "reader-withdrawal", "legacy-for-new", "forged-profile"}, mode) && (!errors.As(err, &gap) || gap.Gap.Status != "UNKNOWN") {
					t.Fatalf("expected authenticated partial diagnostic: %v", err)
				}
				if mode == "late-image" && !slices.Contains(gap.Gap.Missing, "workloadImageDigest") {
					t.Fatal("changed image still reported as measured")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			decision := planner.CompileNodeDecision(node)
			if decision.Rejection != "" {
				t.Fatal(decision.Rejection)
			}
			if err := decision.Plan.WithCurrent(func(d planner.NodePlanData) error {
				if d.ValidUntil.After(proofUntil) || d.NativePolicyDigest != native || testfixture.Digest(d.NativePolicy) != native || len(d.Capabilities.Profiles) != 1 || d.Capabilities.Profiles[0].Effect != "OBSERVE" || d.Capabilities.Profiles[0].Facts[0].ID.Name != "sys-enter-getpid" {
					t.Fatal("incorrect measured artifact or effect")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInstalledHookFactIdentifiesSignedQualification(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	var reports, facts [2]string
	for i := range facts {
		node, _, _, envelope, err := observation.ReadProfileFixtureNode(t, owner, "complete")
		if err != nil {
			t.Fatal(err)
		}
		decision := planner.CompileNodeDecision(node)
		if decision.Rejection != "" {
			t.Fatal(decision.Rejection)
		}
		if err := decision.Plan.WithCurrent(func(d planner.NodePlanData) error {
			reports[i] = d.ReportDigest
			facts[i] = d.Capabilities.Profiles[0].Facts[0].EvidenceDigest
			if facts[i] != envelope {
				t.Errorf("hook fact %s does not identify signed qualification %s", facts[i], envelope)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if reports[0] != reports[1] || facts[0] == facts[1] {
		t.Fatalf("shared T02 report and distinct qualification observations required: reports=%v facts=%v", reports, facts)
	}
}

func TestInstalledWorkerPlansOnlySignedObserve(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	node, native, until, qualification, err := observation.ReadProfileFixtureNode(t, owner, "worker-complete")
	if err != nil {
		t.Fatal(err)
	}
	decision := planner.CompileNodeDecision(node)
	if decision.Rejection != "" {
		t.Fatal(decision.Rejection)
	}
	if err := decision.Plan.WithCurrent(func(d planner.NodePlanData) error {
		if d.WorkerSnapshot == "" || d.SensorExecutableDigest != testfixture.Digest([]byte("worker daemon")) ||
			d.NativePolicyDigest != native || d.ValidUntil.After(until) || !strings.Contains(string(d.NativePolicy), `"vetomesh.security.example/observe-worker":"`+owner+`"`) ||
			d.Candidate.Effect != "OBSERVE" || d.Candidate.Scope != "NODE_RUNTIME" ||
			d.Dimensions.StartupGate != "none" || !slices.Equal(d.Dimensions.PersistentPolicyCapabilities, []string{"none"}) ||
			d.Capabilities.Profiles[0].Facts[0].EvidenceDigest != qualification {
			t.Fatalf("incorrect measured worker proposal: %+v", d)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInstalledWorkerRejectsSignedMeasurementsForAnotherSensor(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	for _, mode := range []string{"worker-other-socket", "worker-other-executable"} {
		t.Run(mode, func(t *testing.T) {
			node, _, _, _, err := observation.ReadProfileFixtureNode(t, owner, mode)
			if err == nil || node.Current() {
				t.Fatal("signed evidence for another sensor produced a worker plan")
			}
		})
	}
}
