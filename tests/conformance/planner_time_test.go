package conformance_test

import (
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/planner"
	"github.com/tokenonaut/vetomesh/internal/trust"
)

func TestPreflightCannotAdvanceTheSharedReleaseClockFromARequest(t *testing.T) {
	f := newTrustFixture(t, time.Hour)
	bundle, err := trust.VerifyBundle(f.ref, f.snapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	req := planner.Request{
		Release: bundle, ReleaseDigest: f.ref.Digest, RosterDigest: qaDigest,
		Target: inventory.WorkloadKey("cluster", "node", "boot", "pod", "containerd://test"),
		Effect: domain.Observe, Scope: domain.NodeRuntime, VariantID: "fixture", CompatibilityID: "exact",
		At: bundle.ValidUntil().Add(time.Hour),
	}
	got := planner.Evaluate(req)
	if !bundle.CurrentAt(time.Now().UTC()) {
		t.Fatal("a rejected request advanced the shared release clock beyond its validity")
	}
	if got.Rejection != planner.InvalidRoster || got.Candidate != nil {
		t.Fatalf("the current release requires an independently confirmed roster: %+v", got)
	}
}
