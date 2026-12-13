package planner

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestNodePlanRejectsStandaloneOrInertInputs(t *testing.T) {
	var zero NodePlan
	if err := zero.WithCurrent(func(NodePlanData) error { t.Fatal("zero plan reached consumer"); return nil }); err == nil {
		t.Fatal("zero plan accepted")
	}
	a := testfixture.NewAudit(t, nil)
	if _, err := compileNative(a.Release, a.Build.NativePayloadDigest, (tetragon.Enrollment{Owner: "0123456789abcdef0123456789abcdef"}).CompilePolicy); !errors.Is(err, errNativePolicy) {
		t.Fatalf("inert payload: %v", err)
	}
}

func TestSignedNativeTemplateMatchesIndependentCompiler(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"event":"sys_enter_getpid"`)) || !bytes.Contains(raw, []byte(`"kind":"TracingPolicyNamespaced"`)) {
		t.Fatalf("unexpected native policy %s", raw)
	}
	a := testfixture.NewNodeAudit(t, raw)
	compile := (tetragon.Enrollment{Owner: owner}).CompilePolicy
	got, err := compileNative(a.Release, a.Build.NativePayloadDigest, compile)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("signed policy mismatch: %v", err)
	}
	modified := bytes.Replace(raw, []byte("sys_enter_getpid"), []byte("sys_enter_getuid"), 1)
	other := testfixture.NewNodeAudit(t, modified)
	if _, err := compileNative(other.Release, other.Build.NativePayloadDigest, compile); !errors.Is(err, errNativePolicy) {
		t.Fatalf("alternate signed hook: %v", err)
	}
}

func TestNodePlanRejectsAdditionalCoverage(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	a := testfixture.NewNodeAudit(t, raw)
	for _, change := range []string{"fd", "route", "extra", "unknown"} {
		t.Run(change, func(t *testing.T) {
			var spec scenarioProjection
			if err := json.Unmarshal(a.Release.ScenarioJSON(), &spec); err != nil {
				t.Fatal(err)
			}
			c := &spec.Spec.Coverage
			switch change {
			case "fd":
				c.ExistingFileDescriptors.Status = "COVERED"
			case "route":
				c.Routes[0].RouteClass = "IO_URING"
			case "extra":
				c.Routes = append(c.Routes, c.Routes[0])
			case "unknown":
				c.Routes[0].Assessment.Status = "UNKNOWN"
			}
			if _, rejected := requirements(spec.Spec, Request{nodeOwner: owner, Scope: domain.NodeRuntime, Effect: domain.Observe}, a.Release.Evidence().EvidenceDigest); rejected != UnsupportedSemantics {
				t.Fatalf("wider or unknown coverage: %v", rejected)
			}
		})
	}
}
