package inventory_test

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestMappedVendorRequiresTheExactImageAndArtifactKind(t *testing.T) {
	key := testfixture.NewKey(t)
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	scope := inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "libfixture.so", Package: "example-lib",
		Distribution: "example-stable", Architecture: "amd64", Advisory: "vendor-fixture-01"}
	manifest := testfixture.Digest([]byte("OCI manifest"))
	image := testfixture.Digest([]byte("immutable SquashFS image"))
	member := testfixture.Digest([]byte("backported member bytes"))
	payload, err := json.Marshal(struct {
		inventory.ComponentVendorScope
		Version        string                     `json:"version"`
		ArtifactKind   string                     `json:"artifactKind"`
		ManifestDigest string                     `json:"manifestDigest"`
		ImageDigest    string                     `json:"imageDigest"`
		NotBefore      time.Time                  `json:"notBefore"`
		ExpiresAt      time.Time                  `json:"expiresAt"`
		Builds         []inventory.ComponentBuild `json:"builds"`
	}{scope, "v1alpha1", "linux-shared-object", manifest, image, now, now.Add(time.Minute),
		[]inventory.ComponentBuild{{Digest: member, BuildID: "fixed", PackageVersion: "1.0", State: domain.Fixed, FixKind: "vendor-backport", FixID: "stable-01"}}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(map[string][]byte{"payload": payload,
		"signature": ed25519.Sign(key, append([]byte("vetomesh-running-component-v1\x00"), payload...))})
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public().(ed25519.PublicKey)
	proof, ok := inventory.VerifyMappedComponentVendor(wire, public, testfixture.Digest(wire), manifest, image, scope, now)
	if !ok {
		t.Fatal("declared fixed shared-object image was withheld")
	}
	build, ok := proof.Evaluate(member, now)
	if !ok || build.State != domain.Fixed || build.FixKind != "vendor-backport" || build.PackageVersion != "1.0" {
		t.Fatalf("same-version backport lost its exact artifact identity: %+v", build)
	}
	if _, ok := inventory.VerifyMappedComponentVendor(wire, public, testfixture.Digest(wire), manifest, member, scope, now); ok {
		t.Fatal("different image supplied a vendor classification")
	}
	if _, ok := inventory.VerifyComponentVendor(wire, public, testfixture.Digest(wire), manifest, scope, now); ok {
		t.Fatal("shared-object evidence was accepted as an executable")
	}
}
