package conformance_test

import (
	"errors"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/trust"
)

func TestVerifiedReleaseDoesNotCreateCoverage(t *testing.T) {
	f := newTrustFixture(t, time.Hour)
	bundle, err := trust.VerifyBundle(f.ref, f.snapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	now := inventory.Timestamp(f.now.UnixMilli())
	key := inventory.HostKey("cluster-1", "node-1", "boot-1")
	snapshot, err := inventory.BuildSnapshot(inventory.SnapshotInput{
		SourceDigest: "test-source", IntentRevision: "intent-1", Complete: true,
		Window:  inventory.Window{ObservedAt: now, ExpiresAt: now + 60_000},
		Targets: []inventory.Target{{Key: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := inventory.CoverageInput{ScenarioDigest: f.ref.Digest, Effect: domain.Contain}
	got, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, in, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown.Has(key) || len(got.Protected) != 0 {
		t.Fatalf("signature alone affected runtime coverage: %+v", got)
	}
	if _, err := inventory.ComputeVerifiedCoverage(domain.VerifiedBundle{}, snapshot, in, f.now); !errors.Is(err, inventory.ErrUnverifiedRelease) {
		t.Fatalf("empty receipt: got %v", err)
	}
	if _, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, in, bundle.ValidUntil()); !errors.Is(err, inventory.ErrExpiredRelease) {
		t.Fatalf("exclusive expiry: got %v", err)
	}
	if _, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, in, f.now); !errors.Is(err, inventory.ErrExpiredRelease) {
		t.Fatalf("expired receipt was revived by an earlier wall time: %v", err)
	}
	if _, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, in, f.now.Add(-time.Millisecond)); !errors.Is(err, inventory.ErrUntrustedClock) {
		t.Fatalf("time earlier than verification: got %v", err)
	}
	in.ScenarioDigest = qaDigest
	if _, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, in, f.now); !errors.Is(err, inventory.ErrUnverifiedRelease) {
		t.Fatalf("another digest: got %v", err)
	}
}
