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

func TestVendorDirectImageAuthorizesOnlyDeclaredReferenceAndConfig(t *testing.T) {
	key := testfixture.NewKey(t)
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	scope := inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "tool", Package: "tool-bin",
		Distribution: "example-stable", Architecture: "amd64", Advisory: "fixture-142"}
	manifest := testfixture.Digest([]byte("OCI manifest A"))
	config := testfixture.Digest([]byte("shared OCI config"))
	image := "registry.example/a/tool@" + manifest
	artifact := testfixture.Digest([]byte("observed executable"))
	statement := map[string]any{"version": "v1alpha1", "issuer": scope.Issuer, "component": scope.Component, "package": scope.Package,
		"distribution": scope.Distribution, "architecture": scope.Architecture, "advisory": scope.Advisory, "artifactKind": "linux-executable",
		"requestedImage": image, "configDigest": config, "notBefore": now, "expiresAt": now.Add(time.Minute),
		"builds": []inventory.ComponentBuild{{Digest: artifact, BuildID: "fixed", PackageVersion: "1.0", State: domain.Fixed, FixKind: "vendor-backport", FixID: "bp-142"}}}
	marshal := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	sign := func(purpose string, payload []byte) []byte {
		return marshal(map[string][]byte{"payload": payload, "signature": ed25519.Sign(key, append([]byte(purpose), payload...))})
	}
	wire := sign("vetomesh-running-component-direct-image-v1\x00", marshal(statement))
	public := key.Public().(ed25519.PublicKey)
	proof, ok := inventory.VerifyDirectComponentVendor(wire, public, testfixture.Digest(wire), image, config, scope, now)
	if !ok {
		t.Fatal("vendor declaration for exact reference and config was withheld")
	}
	if build, ok := proof.Evaluate(artifact, now); !ok || build.State != domain.Fixed || build.FixKind != "vendor-backport" {
		t.Fatalf("exact measured component lost its backport provenance: %+v", build)
	}
	for _, alias := range []string{"registry.example/b/tool@" + manifest, "registry.example/a/tool@" + testfixture.Digest([]byte("OCI manifest B, same config"))} {
		if _, ok := inventory.VerifyDirectComponentVendor(wire, public, testfixture.Digest(wire), alias, config, scope, now); ok {
			t.Fatal("config identity transferred authority to another image or repository")
		}
	}
	if _, ok := inventory.VerifyDirectComponentVendor(wire, public, testfixture.Digest(wire), image, manifest, scope, now); ok {
		t.Fatal("manifest digest substituted for the runtime config")
	}
	delete(statement, "requestedImage")
	delete(statement, "configDigest")
	statement["manifestDigest"] = manifest
	legacy := sign("vetomesh-running-component-v1\x00", marshal(statement))
	if _, ok := inventory.VerifyDirectComponentVendor(legacy, public, testfixture.Digest(legacy), image, config, scope, now); ok {
		t.Fatal("legacy vendor signature authorized config/content association")
	}
}
