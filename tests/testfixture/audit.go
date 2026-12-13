package testfixture

import (
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust"
)

type Audit struct {
	Layout     SignedLayout
	Release    domain.VerifiedBundle
	Build      capabilities.BuildFingerprint
	Dimensions capabilities.CompatibilityDimensions
}

// NewAudit verifies a fresh OCI layout for the synthetic observation fixture.
// The optional report replaces only the attested report bytes for negative tests.
func NewAudit(t *testing.T, report []byte) Audit {
	t.Helper()
	return NewAuditWithBoundarySideEffects(t, report, []string{})
}

// NewAuditWithBoundarySideEffects signs the supplied boundary declaration as
// part of the OCI scenario. It does not execute the declared effects.
func NewAuditWithBoundarySideEffects(t *testing.T, report []byte, effects []string) Audit {
	t.Helper()
	return newAudit(t, report, effects, domain.NodeRuntime, nil)
}

// NewAuditWithAdaptationScope verifies a signed scenario declaring this scope.
func NewAuditWithAdaptationScope(t *testing.T, scope domain.AdaptationScope) Audit {
	t.Helper()
	return newAudit(t, nil, []string{}, scope, nil)
}

// NewNodeAudit signs the getpid observation fixture with the supplied native layer.
func NewNodeAudit(t *testing.T, native []byte) Audit {
	t.Helper()
	return newAudit(t, nil, []string{}, domain.NodeRuntime, native)
}

// NewObservedNodeAudit signs the release side of a controlled installed producer test.
func NewObservedNodeAudit(t *testing.T, native []byte, build capabilities.BuildFingerprint, dimensions capabilities.CompatibilityDimensions) Audit {
	return buildAudit(t, nil, []string{}, domain.NodeRuntime, native, &Audit{Build: build, Dimensions: dimensions}, false)
}

func NewObservedWorkerAudit(t *testing.T, native []byte, build capabilities.BuildFingerprint, dimensions capabilities.CompatibilityDimensions) Audit {
	return buildAudit(t, nil, []string{}, domain.NodeRuntime, native, &Audit{Build: build, Dimensions: dimensions}, true)
}

func newAudit(t *testing.T, report []byte, effects []string, scope domain.AdaptationScope, native []byte) Audit {
	return buildAudit(t, report, effects, scope, native, nil, false)
}

func buildAudit(t *testing.T, report []byte, effects []string, scope domain.AdaptationScope, native []byte, observed *Audit, worker bool) Audit {
	t.Helper()
	payload := `{"fixture":"inert policy"}`
	if native != nil {
		payload = string(native)
	}
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	build := capabilities.BuildFingerprint{
		Provider: "fixture", ProviderMode: "lab", Architecture: "amd64",
		NodeImageDigest: digest("1"), KernelRelease: "fixture-kernel", KernelBuildID: "fixture-build",
		KernelConfigDigest: digest("2"), BTFDigest: digest("3"), RuntimeBuild: "fixture-runtime@build-a",
		CgroupMode: "v2", CNIBuild: "fixture-cni@build-b", CNIMode: "fixture-mode",
		BackendBuildDigest: digest("4"), AdapterDigest: digest("5"), CompilerDigest: digest("6"),
		NativePayloadDigest: Digest([]byte(payload)),
	}
	dim := capabilities.CompatibilityDimensions{
		KubernetesVersion: "fixture-kube", BackendName: "tetragon", BackendVersion: "fixture-backend",
		AdapterVersion: "fixture-adapter", WorkloadImageDigest: digest("d"), ApplicationBuildID: "fixture-application",
		StartupGate: "fixture-gate", ActiveLSMChain: []string{"fixture", "bpf"}, PersistentPolicyCapabilities: []string{"fixture", "persistent"},
	}
	if observed != nil {
		build, dim = observed.Build, observed.Dimensions
	}
	rt, rtVersion, _ := strings.Cut(build.RuntimeBuild, "@")
	cni, cniVersion, _ := strings.Cut(build.CNIBuild, "@")
	const variantID, recordID = "safe-fixture", "exact-fixture"
	suite := digest("f")
	if report == nil {
		report = manifestJSON(t, struct {
			Version         string `json:"version"`
			VariantID       string `json:"variantId"`
			CompatibilityID string `json:"compatibilityId"`
			TestSuiteDigest string `json:"testSuiteDigest"`
			CompilerDigest  string `json:"compilerDigest"`
		}{"v1alpha1", variantID, recordID, suite, build.CompilerDigest})
	}

	scenario := Scenario(t)
	spec := scenario["spec"].(map[string]any)
	spec["adaptationScope"] = string(scope)
	now := time.Now().UTC().Truncate(time.Second)
	spec["enabled"], spec["designOnly"], spec["mode"] = true, false, "AUDIT"
	spec["evidenceMaturity"], spec["localValidation"] = "DOCUMENTED_MECHANISM", "PASSED"
	firstEntry(spec, "sourceEvidence")["recordedAt"] = now.Add(-time.Hour).Format(time.RFC3339)
	firstEntry(spec, "evidenceMatrix")["localValidation"] = "PASSED"
	spec["validityForNewActivation"] = map[string]string{
		"notBefore": now.Add(-time.Hour).Format(time.RFC3339),
		"notAfter":  now.Add(time.Hour).Format(time.RFC3339),
	}
	app := spec["applicability"].(map[string]any)
	app["status"], app["advisoryIds"] = "AFFECTED", []string{"VETOMESH-INERT-FIXTURE"}
	app["assessment"] = "Synthetic offline accounting fixture; no workload classification."
	op, hookID, prototype := "vetomesh.fixture.observe", "fixture-hook", "void fixture_event(void)"
	if native != nil {
		op, hookID, prototype = "syscalls.sys_enter_getpid", "sys-enter-getpid", "syscalls/sys_enter_getpid (no arguments)"
		app["advisoryIds"] = []string{"VETOMESH-VM37-OBSERVATION"}
		app["assessment"] = "Observe getpid on the enrolled vm37 workload."
		if worker {
			app["advisoryIds"] = []string{"VETOMESH-ENROLLED-WORKER-OBSERVATION"}
			app["assessment"] = "Observe getpid on the enrolled worker workload."
		}
	}
	spec["logicalIR"].(map[string]any)["operation"] = op
	spec["logicalIR"].(map[string]any)["boundary"].(map[string]any)["preBoundarySideEffects"] = effects
	coverage := spec["coverage"].(map[string]any)
	firstEntry(coverage, "routes")["assessment"].(map[string]any)["hookIds"] = []string{hookID}
	coverage["existingFileDescriptors"].(map[string]any)["hookIds"] = []string{hookID}
	if native != nil {
		route := firstEntry(coverage, "routes")
		route["id"] = hookID
		assessment := route["assessment"].(map[string]any)
		assessment["status"] = "COVERED"
		assessment["description"] = "Observe getpid from the selected workload."
		assessment["mechanism"] = "One monitor-only Tetragon syscall tracepoint."
		fd := coverage["existingFileDescriptors"].(map[string]any)
		fd["status"], fd["hookIds"] = "NOT_APPLICABLE", []string{}
		fd["description"] = "The getpid syscall consumes no file descriptor."
		fd["mechanism"] = "There is no file descriptor enforcement."
		firstEntry(spec, "evidenceMatrix")["routeIds"] = []string{hookID}
	}
	variant := firstEntry(spec, "variants")
	variant["id"], variant["nativePayloadArtifactId"] = variantID, "fixture-payload"
	variant["requiredCapabilities"], variant["sideEffects"] = []string{"active-lsm.bpf", "helper.synthetic"}, []string{}
	variant["privileges"].(map[string]any)["permissionProfileRef"] = "fixture-profile"
	if native != nil {
		variant["requiredCapabilities"] = []string{}
		variant["privileges"].(map[string]any)["permissionProfileRef"] = "vm37-observe"
		if worker {
			variant["privileges"].(map[string]any)["permissionProfileRef"] = "enrolled-worker-observe"
		}
	}
	hook := firstEntry(variant, "hooks")
	hook["id"], hook["name"], hook["prototype"], hook["phase"] = hookID, op, prototype, "NOT_APPLICABLE"
	if native != nil {
		hook["name"] = "syscalls/sys_enter_getpid"
	}
	record := firstEntry(spec, "compatibility")
	record["adaptationScope"] = string(scope)
	record["id"], record["variantId"], record["localValidation"] = recordID, variantID, "PASSED"
	record["testedAt"], record["testSuiteDigest"], record["testReportArtifactIds"] = now.Add(-time.Minute).Format(time.RFC3339), suite, []string{"fixture-report"}
	tuple := record["tuple"].(map[string]any)
	for key, value := range map[string]any{
		"architecture": build.Architecture, "kernelRelease": build.KernelRelease, "kernelBuildId": build.KernelBuildID,
		"kernelConfigDigest": build.KernelConfigDigest, "btfDigest": build.BTFDigest, "cgroupVersion": build.CgroupMode,
		"containerRuntimeName": rt, "containerRuntimeVersion": rtVersion,
		"provider": build.Provider, "providerMode": build.ProviderMode, "nodeOsImage": build.NodeImageDigest,
		"cniName": cni, "cniVersion": cniVersion, "cniDataplaneMode": build.CNIMode,
		"backendName": dim.BackendName, "backendBuildDigest": build.BackendBuildDigest, "adapterDigest": build.AdapterDigest,
		"kubernetesVersion": dim.KubernetesVersion, "backendVersion": dim.BackendVersion, "adapterVersion": dim.AdapterVersion,
		"workloadImageDigest": dim.WorkloadImageDigest, "applicationBuildId": dim.ApplicationBuildID, "startupGate": dim.StartupGate,
		"activeLsmChain": dim.ActiveLSMChain, "persistentPolicyCapabilities": dim.PersistentPolicyCapabilities,
	} {
		tuple[key] = map[string]any{"state": "KNOWN", "value": value}
	}
	layout := WriteRelease(t, "registry.example.invalid/qa/scenarios", now, scenario, []Artifact{
		{ID: "fixture-payload", Role: "NATIVE_POLICY", Content: payload},
		{ID: "fixture-report", Role: "TEST_REPORT", Content: string(report)},
	}, "fixture-report")
	release, err := trust.VerifyBundle(layout.Ref, layout.Snapshot(t, now))
	if err != nil {
		t.Fatalf("verify inert audit release: %v", err)
	}
	return Audit{Layout: layout, Release: release, Build: build, Dimensions: dim}
}

func firstEntry(parent map[string]any, key string) map[string]any {
	return parent[key].([]any)[0].(map[string]any)
}
