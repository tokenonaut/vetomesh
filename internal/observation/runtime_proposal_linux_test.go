package observation_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/noderuntime"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestRuntimeProposalUsesActualSealedPlannerAndSignedLease(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	raw, err := tetragon.CompileObservationPolicy(owner)
	if err != nil {
		t.Fatal(err)
	}
	i, input, err := observation.ReadFixtureNode(t, testfixture.NewNodeAudit(t, raw), owner, "complete")
	if err != nil {
		t.Fatal(err)
	}
	p, err := noderuntime.CompileInstalled(i)
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxLease() != time.Minute {
		t.Fatal("signed lease was lost")
	}
	if err := p.WithCurrent(func(d planner.NodePlanData) error {
		if !bytes.Equal(raw, d.NativePolicy) {
			t.Fatal("native mismatch")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	input.Cancel()
	if err := p.WithCurrent(func(planner.NodePlanData) error { t.Fatal("retired proposal reached broker"); return nil }); err == nil {
		t.Fatal("canceled proposal")
	}
	if _, err := noderuntime.CompileInstalled(observation.InstalledNode{}); err == nil {
		t.Fatal("standalone inputs accepted")
	}
}
