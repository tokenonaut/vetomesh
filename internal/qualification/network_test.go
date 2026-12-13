package qualification_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/qualification"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestNetworkCaseRecomputesGateFromSignedObservations(t *testing.T) {
	_, scope, policy, now, producer, qa := fixture(t)
	const native = `{"fixture":"no network actions"}`
	manifest := testfixture.Scenario(t)
	spec := manifest["spec"].(map[string]any)
	spec["logicalIR"].(map[string]any)["effect"] = string(domain.Contain)
	variant := spec["variants"].([]any)[0].(map[string]any)
	variant["nativePayloadArtifactId"] = "fixture-policy"
	layout := testfixture.WriteRelease(t, scope.Repository, now, manifest, []testfixture.Artifact{
		{ID: "fixture-policy", Role: "NATIVE_POLICY", Content: native},
		{ID: "fixture-report", Role: "TEST_REPORT", Content: `{"fixture":"inert"}`},
	}, "fixture-report")
	scope.ReleaseDigest = layout.Ref.Digest
	scope.VariantID = variant["id"].(string)
	scope.Build.NativePayloadDigest = testfixture.Digest([]byte(native))
	scope.Effect = domain.Contain
	open := func(t *testing.T, adapter string) qualification.QualificationProfile {
		t.Helper()
		exact := scope
		exact.NetworkAdapter = adapter
		profile, err := qualification.Open(layout.Ref.Layout, exact, policy, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	claims := qualification.Claims{
		CaseID: "P0-13", Phase: qualification.Implementation, ObservedAt: now, EnvironmentID: "isolated-fixture",
		Assertions: []qualification.Assertion{
			{ID: "POSITIVE_CONTROL", Finding: "MET", Observation: "recorded control"},
			{ID: "ALLOWED_CONTROL", Finding: "MET", Observation: "recorded control"},
			{ID: "DATAPLANE_ISOLATION", Finding: "MET", Observation: "claimed isolation"},
			{ID: "EXISTING_ALLOW_AND_ROUTE_LIMITS", Finding: "MET", Observation: "reported controls"},
		},
	}
	for _, tc := range []struct {
		name, adapter, paths, reason, violated string
		want                                   qualification.Status
	}{
		{"new ingress delivered", "test-network-policy", `{"podIPv4":{"newIngress":"PAYLOAD_DELIVERED"}}`, "payload", "", qualification.Fail},
		{"established host IPv6 delivered", "test-network-policy", `{"hostIPv6":{"establishedEgress":"PAYLOAD_DELIVERED"}}`, "payload", "", qualification.Fail},
		{"no observations", "test-network-policy", `{}`, "isolation", "", qualification.Blocked},
		{"timeout", "test-network-policy", `{"podIPv4":{"newIngress":"NO_PAYLOAD_OBSERVED"}}`, "isolation", "", qualification.Blocked},
		{"optional Cilium unavailable", "cilium-explicit-deny", `{}`, "UNSUPPORTED", "", qualification.Blocked},
		{"optional Talon unavailable", "falco-talon", `{}`, "UNSUPPORTED", "", qualification.Blocked},
		{"violated allowed control", "test-network-policy", `{"podIPv4":{"newIngress":"NO_PAYLOAD_OBSERVED"}}`, "ALLOWED_CONTROL", "ALLOWED_CONTROL", qualification.Fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := open(t, tc.adapter)
			findings := claims
			findings.Assertions = slices.Clone(claims.Assertions)
			for i := range findings.Assertions {
				if findings.Assertions[i].ID == tc.violated {
					findings.Assertions[i].Finding = "VIOLATED"
				}
			}
			input := qualification.TestCase{
				Report: []byte(`{"version":"v1alpha1","networkAdapter":"` + tc.adapter + `","paths":` + tc.paths + `}`),
			}
			statement, err := qualification.AttestCase(profile, findings, input, producer)
			if err != nil {
				t.Fatal(err)
			}
			input.Statement = statement
			record, err := qualification.RunCase(input, profile)
			if err != nil {
				t.Fatal(err)
			}
			if got := record.Result(); got.Status != tc.want || !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("case = %+v, want %s and a reason containing %q", got, tc.want, tc.reason)
			}
			gate, err := qualification.EvaluateGate([]qualification.EvidenceRecord{record},
				qualification.GateDefinition{ID: "G4", Phase: qualification.Implementation, Profile: profile})
			if err != nil || gate.Status != tc.want {
				t.Fatalf("G4 = %+v, %v; want %s", gate, err, tc.want)
			}
			signed, err := qualification.SignIndex(profile, []qualification.TestCase{input}, qa)
			if err != nil {
				t.Fatal(err)
			}
			index, err := qualification.VerifyIndex(profile, []qualification.TestCase{input}, signed)
			if err != nil || index.ActivationAuthorized {
				t.Fatalf("verify index: authorized = %t, %v", index.ActivationAuthorized, err)
			}
			i := slices.IndexFunc(index.Gates, func(g qualification.GateResult) bool {
				return g.ID == "G4" && g.Phase == qualification.Implementation
			})
			if i < 0 || index.Gates[i].Status != tc.want {
				t.Fatalf("verified index lost the %s G4 result", tc.want)
			}
		})
	}
	t.Run("invalid report", func(t *testing.T) {
		profile := open(t, "test-network-policy")
		const prefix = `{"version":"v1alpha1","networkAdapter":"test-network-policy","paths":`
		for _, raw := range []string{
			prefix + `null}`,
			prefix + `{"PodIPv4":{}}}`,
			prefix + `{"podIPv4":{},"podIPv4":{}}}`,
			prefix + `{"podIPv4":{"newIngress":null}}}`,
			prefix + `{"podIPv4":{"newIngress":"VERIFIED"}}}`,
			prefix + `{}}` + strings.Repeat(" ", 4096),
			`{"version":"v1alpha1","networkAdapter":"test-network-policy"}`,
			`{"version":"v1alpha1","networkAdapter":"other-adapter","paths":{}}`,
			`{"version":"v2","networkAdapter":"test-network-policy","paths":{}}`,
			"earlier opaque P0-13 report",
		} {
			if _, err := qualification.AttestCase(profile, claims, qualification.TestCase{Report: []byte(raw)}, producer); err == nil {
				t.Fatalf("signed invalid report %.100q", raw)
			}
		}
	})
	t.Run("legacy executed import", func(t *testing.T) {
		profile := open(t, "test-network-policy")
		emptyIndex, err := qualification.SignIndex(profile, nil, qa)
		if err != nil {
			t.Fatal(err)
		}
		index, err := qualification.VerifyIndex(profile, nil, emptyIndex)
		if err != nil {
			t.Fatal(err)
		}
		input := qualification.TestCase{Report: []byte("earlier opaque P0-13 report")}
		input.Statement = legacyNetworkStatement(t, index.ProfileDigest, input.Report, claims, producer)
		if _, err := qualification.RunCase(input, profile); err == nil || !strings.Contains(err.Error(), "invalid P0-13 network report") {
			t.Fatalf("legacy executed import = %v", err)
		}
		if _, err := qualification.SignIndex(profile, []qualification.TestCase{input}, qa); err == nil {
			t.Fatal("signed an index with an opaque executed P0-13 report")
		}
	})
	t.Run("no adapter", func(t *testing.T) {
		profile := open(t, "")
		executed := qualification.TestCase{Report: []byte(`{"version":"v1alpha1","networkAdapter":"","paths":{}}`)}
		if _, err := qualification.AttestCase(profile, claims, executed, producer); err == nil {
			t.Fatal("signed an executed P0-13 case without a scoped adapter")
		}
		input := qualification.TestCase{Report: []byte("no network response adapter in scope")}
		for _, status := range []qualification.Status{qualification.Blocked, qualification.NotRun} {
			nonexecuted := claims
			nonexecuted.Status, nonexecuted.Reason, nonexecuted.Assertions = status, "no adapter enrolled", nil
			statement, err := qualification.AttestCase(profile, nonexecuted, input, producer)
			if err != nil {
				t.Fatal(err)
			}
			input.Statement = statement
			record, err := qualification.RunCase(input, profile)
			if err != nil || record.Result().Status != status {
				t.Fatalf("nonexecuted case = %+v, %v", record.Result(), err)
			}
			gate, err := qualification.EvaluateGate([]qualification.EvidenceRecord{record},
				qualification.GateDefinition{ID: "G4", Phase: qualification.Implementation, Profile: profile})
			if err != nil || gate.Status != qualification.NotApplicable {
				t.Fatalf("no adapter G4 = %+v, %v", gate, err)
			}
		}
	})
}

// Generate the old envelope independently of the current production signer.
func legacyNetworkStatement(t *testing.T, profileDigest string, report []byte, claims qualification.Claims, key ed25519.PrivateKey) []byte {
	t.Helper()
	const mediaType = "application/vnd.vetomesh.qualification-case.v1alpha1+json"
	payload, err := json.Marshal(map[string]any{
		"version": "v1alpha1", "profileDigest": profileDigest, "reportDigest": testfixture.Digest(report), "claims": claims,
	})
	if err != nil {
		t.Fatal(err)
	}
	pae := append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(mediaType), mediaType, len(payload)), payload...)
	signed, err := json.Marshal(map[string]any{
		"payloadType": mediaType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"keyid": testfixture.Digest(key.Public().(ed25519.PublicKey)),
			"sig":   base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae)),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
