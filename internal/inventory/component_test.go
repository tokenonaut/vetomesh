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

func TestVendorComponentBuildRequiresExactArtifactAndScope(t *testing.T) {
	key, other := testfixture.NewKey(t), testfixture.NewKey(t)
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	scope := inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "example", Package: "example-bin",
		Distribution: "example-stable", Architecture: "amd64", Advisory: "vendor-fixture-01"}
	old := testfixture.Digest([]byte("benign old build"))
	fixed := testfixture.Digest([]byte("benign fixed build"))
	image := testfixture.Digest([]byte("enrolled image"))
	statement := map[string]any{"version": "v1alpha1", "issuer": scope.Issuer, "component": scope.Component, "package": scope.Package,
		"distribution": scope.Distribution, "architecture": scope.Architecture, "advisory": scope.Advisory, "artifactKind": "linux-executable",
		"manifestDigest": image, "notBefore": now, "expiresAt": now.Add(time.Hour), "builds": []map[string]string{
			{"digest": old, "buildId": "old", "packageVersion": "1.0-1", "state": "AFFECTED"},
			{"digest": fixed, "buildId": "fixed", "packageVersion": "1.0-2", "state": "FIXED", "fixKind": "vendor-backport", "fixId": "stable-01"},
		}}
	marshal := func(value any) []byte {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sign := func(payload []byte) []byte {
		return marshal(map[string][]byte{"payload": payload,
			"signature": ed25519.Sign(key, append([]byte("vetomesh-running-component-v1\x00"), payload...))})
	}
	payload := marshal(statement)
	wire := sign(payload)
	public := key.Public().(ed25519.PublicKey)
	verifier, ok := inventory.VerifyComponentVendor(wire, public, testfixture.Digest(wire), image, scope, now)
	if !ok {
		t.Fatal("original signed component declaration rejected")
	}
	if row, ok := verifier.Evaluate(old, now); !ok || row.State != domain.Affected || row.BuildID != "old" {
		t.Fatalf("old artifact was not independently classified as affected: %+v", row)
	}
	if row, ok := verifier.Evaluate(fixed, now); !ok || row.State != domain.Fixed || row.FixKind != "vendor-backport" || row.FixID != "stable-01" {
		t.Fatalf("fixed artifact lost the exact vendor backport provenance: %+v", row)
	}
	if _, ok := verifier.Evaluate("sha256:unknown", now); ok {
		t.Fatal("undeclared bytes acquired a vendor classification")
	}
	if _, ok := verifier.Evaluate(fixed, now.Add(time.Hour)); ok {
		t.Fatal("expired original evidence supplied FIXED")
	}
	changed := scope
	changed.Package = "other-bin"
	if _, ok := inventory.VerifyComponentVendor(wire, public, testfixture.Digest(wire), image, changed, now); ok {
		t.Fatal("original vendor statement transferred to another package")
	}
	if _, ok := inventory.VerifyComponentVendor(wire, public, testfixture.Digest(wire), testfixture.Digest([]byte("other image")), scope, now); ok {
		t.Fatal("original vendor statement transferred to another image")
	}
	if _, ok := inventory.VerifyComponentVendor(wire, other.Public().(ed25519.PublicKey), testfixture.Digest(wire), image, scope, now); ok {
		t.Fatal("a different vendor key authenticated the declaration")
	}
	duplicate := sign(append(append([]byte(nil), payload[:len(payload)-1]...), []byte(`,"version":"v1alpha1"}`)...))
	if _, ok := inventory.VerifyComponentVendor(duplicate, public, testfixture.Digest(duplicate), image, scope, now); ok {
		t.Fatal("signed ambiguous duplicate declaration field was accepted")
	}
}
