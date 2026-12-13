// Synthetic trust inputs and mutation support for public conformance tests.
package conformance_test

import (
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

const (
	trustRepo          = "registry.example.invalid/qa/scenarios"
	wrapperMedia       = "application/vnd.oci.image.manifest.v1+json"
	additionalReport   = `{"fixture":"additional validation report"}`
	unreferencedReport = `{"fixture":"unreferenced validation report"}`
)

type trustFixture struct {
	testfixture.Signing
	ref                     trust.BundleRef
	now                     time.Time
	layerPath, configDigest string
}

func (f *trustFixture) snapshot(t *testing.T) trust.TrustSnapshot {
	t.Helper()
	return f.Signing.Snapshot(t, f.now)
}

func newTrustFixture(t *testing.T, window time.Duration) *trustFixture {
	t.Helper()
	return trustFixtureWithWindow(t, trustRepo, -2*time.Hour, window)
}

func trustFixtureWithWindow(t *testing.T, repository string, start, end time.Duration) *trustFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	scenario := manifest(t)
	spec := object(scenario["spec"])
	spec["enabled"], spec["designOnly"], spec["mode"] = true, false, "ENFORCE"
	spec["evidenceMaturity"], spec["localValidation"] = "DOCUMENTED_MECHANISM", "PASSED"
	object(array(spec["sourceEvidence"])[0])["recordedAt"] = now.Add(-time.Hour).Format(time.RFC3339)
	assessment := object(spec["applicability"])
	assessment["status"], assessment["advisoryIds"] = "AFFECTED", []string{"QA-SYNTHETIC"}
	object(spec["logicalIR"])["effect"] = "CONTAIN"
	object(array(spec["evidenceMatrix"])[0])["localValidation"] = "PASSED"
	spec["validityForNewActivation"] = map[string]string{
		"notBefore": now.Add(start).Format(time.RFC3339),
		"notAfter":  now.Add(end).Format(time.RFC3339),
	}
	variant := object(array(spec["variants"])[0])
	variant["nativePayloadArtifactId"], variant["requiredCapabilities"] = "fixture-payload", []string{"qa-capability"}
	compat := object(array(spec["compatibility"])[0])
	compat["localValidation"], compat["testedAt"] = "PASSED", now.Add(-time.Minute).Format(time.RFC3339)
	compat["testSuiteDigest"], compat["testReportArtifactIds"] = qaDigest, []string{"fixture-report", "additional-report"}
	tuple := object(compat["tuple"])
	for field := range tuple {
		tuple[field] = map[string]any{"state": "KNOWN", "value": "fixture"}
	}
	for _, field := range []string{"kernelConfigDigest", "btfDigest", "workloadImageDigest", "backendBuildDigest", "adapterDigest"} {
		tuple[field] = map[string]any{"state": "KNOWN", "value": qaDigest}
	}
	for _, field := range []string{"activeLsmChain", "persistentPolicyCapabilities"} {
		tuple[field] = map[string]any{"state": "KNOWN", "value": []string{"fixture"}}
	}

	layout := testfixture.WriteRelease(t, repository, now, scenario, []testfixture.Artifact{
		{ID: "fixture-payload", Role: "NATIVE_POLICY", Content: `{"fixture":"inert policy"}`},
		{ID: "fixture-report", Role: "TEST_REPORT", Content: `{"fixture":"synthetic validation report"}`},
		{ID: "additional-report", Role: "TEST_REPORT", Content: additionalReport},
		{ID: "unreferenced-report", Role: "TEST_REPORT", Content: unreferencedReport},
	}, "fixture-report")
	assertValidWithoutAuthority(t, validateManifest(t, scenario))
	return &trustFixture{Signing: layout.Signing, ref: layout.Ref, now: now, layerPath: layout.LayerPath, configDigest: layout.ConfigDigest}
}
