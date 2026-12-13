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

func TestSyntheticAdvisoryClassifiesExactBuilds(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	expires := now.Add(time.Minute)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	scope := inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "fixture-tool", Package: "fixture-tool-bin", Distribution: "example-stable", Architecture: "amd64", Advisory: "synthetic-advisory-165"}
	manifest := testfixture.Digest([]byte("synthetic image manifest"))
	affected := testfixture.Digest([]byte("synthetic affected build"))
	fixed := testfixture.Digest([]byte("synthetic fixed backport build"))
	notAffected := testfixture.Digest([]byte("synthetic not-affected build"))
	absent := testfixture.Digest([]byte("synthetic unlisted build"))
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	payload := marshal(map[string]any{
		"version": "v1alpha1", "issuer": scope.Issuer, "component": scope.Component, "package": scope.Package,
		"distribution": scope.Distribution, "architecture": scope.Architecture, "advisory": scope.Advisory,
		"artifactKind": inventory.ExecutableArtifact, "manifestDigest": manifest, "notBefore": now, "expiresAt": expires,
		"builds": []inventory.ComponentBuild{
			{Digest: affected, BuildID: "pre-fix", PackageVersion: "1.0", State: domain.Affected},
			{Digest: fixed, BuildID: "with-backport", PackageVersion: "1.0", State: domain.Fixed, FixKind: "vendor-backport", FixID: "backport-165"},
			{Digest: notAffected, BuildID: "unaffected", PackageVersion: "1.0", State: domain.NotAffected},
		},
	})
	signature := ed25519.Sign(key, append([]byte("vetomesh-running-component-v1\x00"), payload...))
	wire := marshal(map[string][]byte{"payload": payload, "signature": signature})
	badSignature := append([]byte(nil), signature...)
	badSignature[0] ^= 1
	tampered := marshal(map[string][]byte{"payload": payload, "signature": badSignature})
	wrongScope := scope
	wrongScope.Advisory = "synthetic-advisory-other"
	for _, tt := range []struct {
		name                 string
		wire                 []byte
		scope                inventory.ComponentVendorScope
		verifyAt, evaluateAt time.Time
		artifact             string
		verified             bool
		want                 domain.ApplicabilityStatus
	}{
		{"affected", wire, scope, now, now, affected, true, domain.Affected},
		{"fixed even with unchanged package version", wire, scope, now, now, fixed, true, domain.Fixed},
		{"explicitly not affected", wire, scope, now, now, notAffected, true, domain.NotAffected},
		{"unlisted digest is unknown", wire, scope, now, now, absent, true, ""},
		{"missing declaration is unknown", nil, scope, now, now, affected, false, ""},
		{"different advisory is unknown", wire, wrongScope, now, now, affected, false, ""},
		{"expired declaration is unknown", wire, scope, expires, expires, affected, false, ""},
		{"expired after verification is unknown", wire, scope, now, expires, affected, true, ""},
		{"tampered signature is unknown", tampered, scope, now, now, affected, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proof, verified := inventory.VerifyComponentVendor(tt.wire, public, testfixture.Digest(tt.wire), manifest, tt.scope, tt.verifyAt)
			if verified != tt.verified {
				t.Fatalf("verified = %t, want %t", verified, tt.verified)
			}
			got, known := proof.Evaluate(tt.artifact, tt.evaluateAt)
			if known != (tt.want != "") || got.State != tt.want {
				t.Fatalf("classification = %q, known = %t; want %q (empty means unknown)", got.State, known, tt.want)
			}
			if !known && got != (inventory.ComponentBuild{}) {
				t.Fatalf("unknown result contains build data: %+v", got)
			}
			if known && got.Digest != tt.artifact {
				t.Fatalf("reported build %q, want exact digest %q", got.Digest, tt.artifact)
			}
			if tt.want == domain.Fixed && (got.FixKind != "vendor-backport" || got.FixID != "backport-165") {
				t.Fatalf("missing exact fix provenance: %+v", got)
			}
		})
	}
}
