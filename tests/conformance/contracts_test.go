// Package conformance_test checks the declared G0 contract through receiving
// boundaries. These fixtures are synthetic and never claim runtime protection.
package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestDisabledManifestHasNoAuthority(t *testing.T) {
	raw, err := os.ReadFile("../../docs/spec/contracts/scenario.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := scenario.Read(bytes.NewReader(raw), scenario.YAML)
	if err != nil {
		t.Fatalf("documented disabled fixture must parse: %v", err)
	}
	assertValidWithoutAuthority(t, scenario.ValidateContract(doc))

	// The independently decoded YAML fixture must also pass the JSON boundary.
	encoded := manifestJSON(t, manifest(t))
	doc, err = scenario.Read(bytes.NewReader(encoded), scenario.JSON)
	if err != nil {
		t.Fatalf("JSON form of disabled fixture must parse: %v", err)
	}
	assertValidWithoutAuthority(t, scenario.ValidateContract(doc))
}

func TestParserRejectsAmbiguousInput(t *testing.T) {
	for _, tc := range malformedDocuments() {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := scenario.Read(bytes.NewReader(tc.input), tc.format); err == nil {
				t.Fatal("ambiguous or out-of-model input was accepted")
			}
		})
	}
}

func TestConstructedDocumentCannotBypassJSONBoundary(t *testing.T) {
	for _, tc := range malformedDocuments() {
		if tc.format != scenario.JSON {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			assertInvalidWithoutAuthority(t, scenario.ValidateContract(domain.NewDocumentJSON(tc.input)))
		})
	}
}

func TestParserPreservesUnambiguousValues(t *testing.T) {
	cases := []struct {
		name   string
		format scenario.Format
		input  string
		want   string
	}{
		{"unicode pair", scenario.JSON, `{"text":"\ud83d\ude80"}`, `{"text":"🚀"}`},
		{"literal escaped surrogate text", scenario.JSON, `{"text":"\\uD800"}`, `{"text":"\\uD800"}`},
		{"replacement character", scenario.JSON, `{"text":"�"}`, `{"text":"�"}`},
		{"maximum safe integer", scenario.JSON, `{"n":9007199254740991}`, `{"n":9007199254740991}`},
		{"minimum safe integer", scenario.JSON, `{"n":-9007199254740991}`, `{"n":-9007199254740991}`},
		{"fraction", scenario.JSON, `{"n":0.125}`, `{"n":0.125}`},
		{"quoted YAML security strings", scenario.YAML, "text: 'on'\ncode: '01'\n", `{"code":"01","text":"on"}`},
		{"YAML JSON booleans", scenario.YAML, "disabled: false\nenabled: true\noptional: null\n", `{"disabled":false,"enabled":true,"optional":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := scenario.Read(strings.NewReader(tc.input), tc.format)
			if err != nil {
				t.Fatalf("unambiguous input rejected: %v", err)
			}
			if got := string(doc.JSON()); got != tc.want {
				t.Fatalf("values changed: got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestManifestRejectsUnknownRequiredSemantics(t *testing.T) {
	cases := []struct {
		name  string
		path  []string
		value any
	}{
		{"API major", []string{"apiVersion"}, "vetomesh.security.example/v2"},
		{"specification major", []string{"spec", "specVersion"}, "2.0.0"},
		{"ABI major", []string{"spec", "pluginAbiVersion"}, "v2"},
		{"IR major", []string{"spec", "logicalIR", "version"}, "v2"},
		{"effect", []string{"spec", "logicalIR", "effect"}, "BLOCK_EVERYTHING"},
		{"scope", []string{"spec", "adaptationScope"}, "LIVE_MIGRATION"},
		{"mode", []string{"spec", "mode"}, "PROTECTED"},
		{"local validation", []string{"spec", "localValidation"}, "PASS"},
		{"evidence maturity", []string{"spec", "evidenceMaturity"}, "CERTIFIED"},
		{"applicability", []string{"spec", "applicability", "status"}, "PROBABLY_SAFE"},
		{"empty effect", []string{"spec", "logicalIR", "effect"}, ""},
		{"null effect", []string{"spec", "logicalIR", "effect"}, nil},
		{"numeric effect", []string{"spec", "logicalIR", "effect"}, 1},
		{"multiple scopes", []string{"spec", "adaptationScope"}, []any{"NODE_RUNTIME", "HOST_KERNEL"}},
		{"case alias", []string{"ApiVersion"}, "vetomesh.security.example/v1alpha1"},
		{"nested case alias", []string{"spec", "RequiresRestart"}, false},
		{"self-issued authority", []string{"spec", "activationAuthorized"}, true},
		{"manifest wrapper digest", []string{"spec", "bundleDigest"}, "sha256:" + strings.Repeat("a", 64)},
		{"embedded attestation", []string{"spec", "attestationDigest"}, "sha256:" + strings.Repeat("b", 64)},
		{"string instead of restart boolean", []string{"spec", "requiresRestart"}, "false"},
		{"revision fraction", []string{"metadata", "revision"}, 1.5},
		{"invalid calendar date", []string{"spec", "validityForNewActivation", "notAfter"}, "2026-02-30T00:00:00Z"},
		{"non-UTC date", []string{"spec", "validityForNewActivation", "notAfter"}, "2026-12-04T00:00:00+01:00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value := manifest(t)
			setPath(value, tc.path, tc.value)
			result := validateManifest(t, value)
			assertInvalidWithoutAuthority(t, result)
			if strings.Contains(tc.name, "major") {
				assertViolationCode(t, result, domain.CodeUnsupportedVersion)
			}
		})
	}
}

func TestManifestRequiresExplicitFields(t *testing.T) {
	// These lists come from the canonical schema, not from implementation reflection.
	for _, key := range []string{"apiVersion", "kind", "metadata", "spec"} {
		t.Run("root/"+key, func(t *testing.T) {
			value := manifest(t)
			delete(value, key)
			assertInvalidWithoutAuthority(t, validateManifest(t, value))
		})
	}
	for _, key := range []string{
		"specVersion", "pluginAbiVersion", "designOnly", "enabled", "mode",
		"adaptationScope", "requiresRestart", "evidenceMaturity", "localValidation",
		"applicability", "sourceEvidence", "logicalIR", "coverage", "artifacts", "variants",
		"compatibility", "evidenceMatrix", "rollback", "validityForNewActivation",
		"activeLease", "offlineAction", "failurePolicy", "attestationRequirements",
	} {
		t.Run("spec/"+key, func(t *testing.T) {
			value := manifest(t)
			delete(object(value["spec"]), key)
			assertInvalidWithoutAuthority(t, validateManifest(t, value))
		})
	}
	for _, tc := range []struct {
		name   string
		locate func(map[string]any) map[string]any
		key    string
	}{
		{"payload nullable", func(s map[string]any) map[string]any { return object(array(s["variants"])[0]) }, "nativePayloadArtifactId"},
		{"tested-at nullable", func(s map[string]any) map[string]any { return object(array(s["compatibility"])[0]) }, "testedAt"},
		{"test-suite nullable", func(s map[string]any) map[string]any { return object(array(s["compatibility"])[0]) }, "testSuiteDigest"},
		{"source digest nullable", func(s map[string]any) map[string]any { return object(array(s["sourceEvidence"])[0]) }, "contentDigest"},
		{"rollback baseline nullable", func(s map[string]any) map[string]any { return object(s["rollback"]) }, "baselineRequirement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := manifest(t)
			delete(tc.locate(object(value["spec"])), tc.key)
			assertInvalidWithoutAuthority(t, validateManifest(t, value))
		})
	}
}

func TestManifestScopeRequiresRestart(t *testing.T) {
	value := manifest(t)
	spec := object(value["spec"])
	spec["adaptationScope"] = "WORKLOAD_RECREATE"
	object(array(spec["compatibility"])[0])["adaptationScope"] = "WORKLOAD_RECREATE"
	assertInvalidWithoutAuthority(t, validateManifest(t, value))
	spec["requiresRestart"] = true
	assertValidWithoutAuthority(t, validateManifest(t, value))
	object(array(spec["compatibility"])[0])["adaptationScope"] = "NODE_RUNTIME"
	assertInvalidWithoutAuthority(t, validateManifest(t, value))
}

func TestManifestRejectsInvalidReferencesAndPermissions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"duplicate source ID", func(s map[string]any) {
			first := object(array(s["sourceEvidence"])[0])
			copy := make(map[string]any)
			for k, v := range first {
				copy[k] = v
			}
			copy["claim"] = "A different declaration cannot reuse the same source ID."
			s["sourceEvidence"] = append(array(s["sourceEvidence"]), copy)
		}},
		{"unknown evidence reference", func(s map[string]any) { object(s["applicability"])["evidenceIds"] = []any{"missing-evidence"} }},
		{"unknown variant reference", func(s map[string]any) { object(array(s["compatibility"])[0])["variantId"] = "missing-variant" }},
		{"unknown route reference", func(s map[string]any) { object(array(s["evidenceMatrix"])[0])["routeIds"] = []any{"missing-route"} }},
		{"unknown payload reference", func(s map[string]any) { object(array(s["variants"])[0])["nativePayloadArtifactId"] = "missing-payload" }},
		{"arbitrary shell", func(s map[string]any) { privileges(s)["arbitraryShell"] = true }},
		{"arbitrary host paths", func(s map[string]any) { privileges(s)["arbitraryHostPaths"] = true }},
		{"unprivileged Linux capability", func(s map[string]any) { privileges(s)["linuxCapabilities"] = []any{"CAP_SYS_ADMIN"} }},
		{"generic Kubernetes exec", func(s map[string]any) {
			privileges(s)["kubernetesOperations"] = []any{map[string]any{"apiGroup": "", "resource": "pods/exec", "verbs": []any{"create"}, "scope": "BOUND_OBJECT"}}
		}},
		{"cluster write grant", func(s map[string]any) {
			privileges(s)["kubernetesOperations"] = []any{map[string]any{"apiGroup": "", "resource": "pods", "verbs": []any{"delete"}, "scope": "CLUSTER_READ_ONLY"}}
		}},
		{"source network credentials", func(s map[string]any) {
			object(array(s["sourceEvidence"])[0])["uri"] = "https://user:password@example.com/source"
		}},
		{"invalid URI escape", func(s map[string]any) { object(array(s["sourceEvidence"])[0])["uri"] = "https://example.com/%GG" }},
		{"reversed activation dates", func(s map[string]any) { object(s["validityForNewActivation"])["notAfter"] = "2026-12-02T00:00:00Z" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := manifest(t)
			tc.mutate(object(value["spec"]))
			assertInvalidWithoutAuthority(t, validateManifest(t, value))
		})
	}
}

func TestDeclarationsCannotAuthorizeActivation(t *testing.T) {
	value := manifest(t)
	spec := object(value["spec"])
	// This is an intentionally self-asserted set of declarations. No signatures,
	// runtime measurements or external attestations are produced by this test.
	spec["designOnly"] = false
	spec["enabled"] = true
	spec["mode"] = "ENFORCE"
	spec["evidenceMaturity"] = "DOCUMENTED_MECHANISM"
	spec["localValidation"] = "PASSED"
	object(spec["applicability"])["status"] = "AFFECTED"
	object(spec["applicability"])["advisoryIds"] = []any{"QA-SYNTHETIC-DECLARATION"}
	object(spec["logicalIR"])["effect"] = "CONTAIN"
	spec["artifacts"] = []any{
		map[string]any{"id": "qa-payload", "role": "NATIVE_POLICY", "mediaType": "application/json", "digest": qaDigest, "sizeBytes": 1},
		map[string]any{"id": "qa-report", "role": "TEST_REPORT", "mediaType": "application/json", "digest": qaOtherDigest, "sizeBytes": 1},
	}
	variant := object(array(spec["variants"])[0])
	variant["nativePayloadArtifactId"] = "qa-payload"
	variant["requiredCapabilities"] = []any{"qa-declared-capability"}
	compatibility := object(array(spec["compatibility"])[0])
	compatibility["localValidation"] = "PASSED"
	compatibility["testedAt"] = "2026-12-03T00:00:00Z"
	compatibility["testSuiteDigest"] = qaDigest
	compatibility["testReportArtifactIds"] = []any{"qa-report"}
	tuple := object(compatibility["tuple"])
	for key := range tuple {
		tuple[key] = map[string]any{"state": "KNOWN", "value": "synthetic-declaration"}
	}
	for _, key := range []string{"kernelConfigDigest", "btfDigest", "workloadImageDigest", "backendBuildDigest", "adapterDigest"} {
		tuple[key] = map[string]any{"state": "KNOWN", "value": qaDigest}
	}
	for _, key := range []string{"activeLsmChain", "persistentPolicyCapabilities"} {
		tuple[key] = map[string]any{"state": "KNOWN", "value": []any{"synthetic-declaration"}}
	}
	object(array(spec["evidenceMatrix"])[0])["localValidation"] = "PASSED"
	assertValidWithoutAuthority(t, validateManifest(t, value))

	for _, field := range []string{"evidenceMaturity", "localValidation"} {
		t.Run(field, func(t *testing.T) {
			previous := spec[field]
			if field == "evidenceMaturity" {
				spec[field] = "UNKNOWN"
			} else {
				spec[field] = "UNTESTED"
			}
			assertInvalidWithoutAuthority(t, validateManifest(t, value))
			spec[field] = previous
		})
	}
}

func TestSDKProcessIdentityUsesExplicitScope(t *testing.T) {
	host := hostProcess()
	if err := plugin.ValidateMessage(host); err != nil {
		t.Fatalf("explicit HOST identity rejected: %v", err)
	}
	raw, err := plugin.MarshalJSON(host)
	if err != nil {
		t.Fatal(err)
	}
	var output map[string]json.RawMessage
	if err := json.Unmarshal(raw, &output); err != nil {
		t.Fatal(err)
	}
	if string(output["workload"]) != "null" {
		t.Fatalf("HOST serialization invented a workload: %s", raw)
	}
	var recovered pb.ProcessIdentity
	if err := plugin.UnmarshalJSON(raw, &recovered); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(host, &recovered) {
		t.Fatal("typed HOST identity changed during JSON round trip")
	}

	workloadProcess := hostProcess()
	workloadProcess.ProcessScope = pb.ProcessScope_WORKLOAD.Enum()
	workloadProcess.Workload = workloadIdentity()
	if err := plugin.ValidateMessage(workloadProcess); err != nil {
		t.Fatalf("explicit WORKLOAD identity rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*pb.ProcessIdentity)
	}{
		{"host with fabricated workload", func(p *pb.ProcessIdentity) { p.Workload = workloadIdentity() }},
		{"workload without Pod identity", func(p *pb.ProcessIdentity) { p.ProcessScope = pb.ProcessScope_WORKLOAD.Enum() }},
		{"workload node mismatch", func(p *pb.ProcessIdentity) {
			p.ProcessScope = pb.ProcessScope_WORKLOAD.Enum()
			p.Workload = workloadIdentity()
			p.Workload.Node.BootId = proto.String(qaOtherUUID)
		}},
		{"missing node", func(p *pb.ProcessIdentity) { p.Node = nil }},
		{"missing boot", func(p *pb.ProcessIdentity) { p.Node.BootId = nil }},
		{"missing process scope", func(p *pb.ProcessIdentity) { p.ProcessScope = nil }},
		{"zero process scope", func(p *pb.ProcessIdentity) { p.ProcessScope = pb.ProcessScope_UNSPECIFIED.Enum() }},
		{"unknown process scope", func(p *pb.ProcessIdentity) { p.ProcessScope = pb.ProcessScope_Value(500).Enum() }},
		{"missing host PID", func(p *pb.ProcessIdentity) { p.HostPid = nil }},
		{"missing PID namespace", func(p *pb.ProcessIdentity) { p.PidNamespaceId = nil }},
		{"missing process start", func(p *pb.ProcessIdentity) { p.StartTimeNs = nil }},
		{"unknown nested identity field", func(p *pb.ProcessIdentity) { p.Node.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := hostProcess()
			tc.mutate(value)
			if err := plugin.ValidateMessage(value); err == nil {
				t.Fatal("invalid identity accepted")
			}
		})
	}
	for _, message := range []proto.Message{nil, &pb.ProcessIdentity{}, &pb.OperationStatus{}, &pb.CandidatePlan{}, &pb.OperationContext{}} {
		if err := plugin.ValidateMessage(message); err == nil {
			t.Fatalf("zero value accepted: %T", message)
		}
	}
}

func TestSDKJSONBoundaryRejectsAmbiguityAndMissingSemantics(t *testing.T) {
	const valid = `{"node":{"cluster_uid":"11111111-1111-4111-8111-111111111111","node_uid":"11111111-1111-4111-8111-111111111111","boot_id":"11111111-1111-4111-8111-111111111111"},"process_scope":"HOST","workload":null,"host_pid":17,"pid_namespace_id":"1","start_time_ns":"2"}`
	var accepted pb.ProcessIdentity
	if err := plugin.UnmarshalJSON([]byte(valid), &accepted); err != nil {
		t.Fatalf("independent JSON identity fixture rejected: %v", err)
	}

	cases := []struct{ name, input string }{
		{"unknown field", strings.TrimSuffix(valid, "}") + `,"authorized":true}`},
		{"case alias", strings.Replace(valid, `"host_pid"`, `"Host_pid"`, 1)},
		{"camelCase alias", strings.Replace(valid, `"host_pid"`, `"hostPid"`, 1)},
		{"duplicate field", strings.TrimSuffix(valid, "}") + `,"host_pid":18}`},
		{"escaped duplicate field", strings.TrimSuffix(valid, "}") + `,"host_\u0070id":18}`},
		{"nested duplicate field", strings.Replace(valid, `"node_uid":`, `"cluster_uid":"22222222-2222-4222-8222-222222222222","node_uid":`, 1)},
		{"numeric enum", strings.Replace(valid, `"HOST"`, `1`, 1)},
		{"unknown enum", strings.Replace(valid, `"HOST"`, `"KERNEL"`, 1)},
		{"zero enum", strings.Replace(valid, `"HOST"`, `"UNSPECIFIED"`, 1)},
		{"null enum", strings.Replace(valid, `"HOST"`, `null`, 1)},
		{"numeric UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":1`, 1)},
		{"leading zero UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"01"`, 1)},
		{"signed UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"+1"`, 1)},
		{"negative UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"-1"`, 1)},
		{"exponent UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"1e0"`, 1)},
		{"overflow UInt64", strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"18446744073709551616"`, 1)},
		{"overflow UInt32", strings.Replace(valid, `"host_pid":17`, `"host_pid":4294967296`, 1)},
		{"trailing document", valid + `{}`},
		{"surrogate", strings.Replace(valid, qaUUID, `\ud800`, 1)},
		{"invalid UTF-8", strings.Replace(valid, qaUUID, string([]byte{0xff}), 1)},
		{"oversized input", strings.TrimSuffix(valid, "}") + `,"extra":"` + strings.Repeat("x", 4<<20) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := hostProcess()
			candidate := proto.Clone(before).(*pb.ProcessIdentity)
			if err := plugin.UnmarshalJSON([]byte(tc.input), candidate); err == nil {
				t.Fatal("invalid SDK JSON accepted")
			}
			if !proto.Equal(candidate, before) {
				t.Fatal("rejected input modified the destination identity")
			}
		})
	}
	for _, missing := range []string{"node", "process_scope", "host_pid", "pid_namespace_id", "start_time_ns"} {
		t.Run("missing/"+missing, func(t *testing.T) {
			var value map[string]json.RawMessage
			if err := json.Unmarshal([]byte(valid), &value); err != nil {
				t.Fatal(err)
			}
			delete(value, missing)
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := plugin.UnmarshalJSON(raw, &pb.ProcessIdentity{}); err == nil {
				t.Fatal("required identity field omitted without rejection")
			}
		})
	}
	maximum := strings.Replace(valid, `"pid_namespace_id":"1"`, `"pid_namespace_id":"18446744073709551615"`, 1)
	if err := plugin.UnmarshalJSON([]byte(maximum), &accepted); err != nil {
		t.Fatalf("ABI UInt64 maximum rejected: %v", err)
	}
	if accepted.GetPidNamespaceId() != ^uint64(0) {
		t.Fatal("ABI UInt64 maximum lost precision")
	}
}

func TestSDKBinaryBoundaryRejectsUnknownAndOverwrite(t *testing.T) {
	base := hostProcess()
	raw, err := proto.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var accepted pb.ProcessIdentity
	if err := plugin.UnmarshalBinary(raw, &accepted); err != nil {
		t.Fatalf("independent protobuf encoder rejected: %v", err)
	}
	if !proto.Equal(base, &accepted) {
		t.Fatal("binary identity changed")
	}
	unknown := protowire.AppendTag(bytes.Clone(raw), 1000, protowire.VarintType)
	unknown = protowire.AppendVarint(unknown, 1)
	duplicate := protowire.AppendTag(bytes.Clone(raw), 4, protowire.VarintType)
	duplicate = protowire.AppendVarint(duplicate, 999)
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"unknown field", unknown},
		{"duplicate host PID", duplicate},
		{"truncated field", append(bytes.Clone(raw), 0x80)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := proto.Clone(base).(*pb.ProcessIdentity)
			if err := plugin.UnmarshalBinary(tc.input, candidate); err == nil {
				t.Fatal("ambiguous binary identity accepted")
			}
			if !proto.Equal(candidate, base) {
				t.Fatal("rejected binary input modified the destination")
			}
		})
	}
}

func TestSDKRegistrationRejectsBeforeHandler(t *testing.T) {
	handler := &countingLifecycle{}
	client := lifecycleClient(t, plugin.Registration{Lifecycle: handler})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	valid := stageRequest(t)
	if err := plugin.ValidateMessage(valid); err != nil {
		t.Fatalf("baseline Stage fixture rejected: %v", err)
	}
	response, err := client.Stage(ctx, valid)
	if err != nil {
		t.Fatalf("valid request did not reach registered handler: %v", err)
	}
	if response.GetOk() || response.GetError().GetCode() != pb.ErrorCode_UNSUPPORTED {
		t.Fatalf("unimplemented stage claimed success: %+v", response)
	}
	if handler.calls.Load() != 1 {
		t.Fatalf("baseline handler calls = %d, want 1", handler.calls.Load())
	}

	for _, tc := range []struct {
		name   string
		mutate func(*pb.StageRequest)
	}{
		{"unknown top-level field", func(r *pb.StageRequest) { r.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) }},
		{"unknown nested field", func(r *pb.StageRequest) { r.Context.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) }},
		{"duplicate binary context field", func(r *pb.StageRequest) {
			// The stock client encoder preserves this second occurrence of the
			// already populated field. Only the receiving boundary can reject it.
			duplicate := protowire.AppendTag(nil, 7, protowire.VarintType)
			r.Context.ProtoReflect().SetUnknown(protowire.AppendVarint(duplicate, 2))
		}},
		{"unknown effect", func(r *pb.StageRequest) { r.Plan.RequiredEffect = pb.Effect_Value(999).Enum() }},
		{"zero effect", func(r *pb.StageRequest) { r.Plan.RequiredEffect = pb.Effect_UNSPECIFIED.Enum() }},
		{"missing effect", func(r *pb.StageRequest) { r.Plan.RequiredEffect = nil }},
		{"unknown scope", func(r *pb.StageRequest) { r.Plan.AdaptationScope = pb.AdaptationScope_Value(999).Enum() }},
		{"missing restart declaration", func(r *pb.StageRequest) { r.Plan.RequiresRestart = nil }},
		{"scope requires restart", func(r *pb.StageRequest) {
			r.Plan.AdaptationScope = pb.AdaptationScope_WORKLOAD_RECREATE.Enum()
			r.Plan.Targets.Workloads = []*pb.WorkloadIdentity{workloadIdentity()}
			r.Plan.RequiresRestart = proto.Bool(false)
		}},
		{"audit cannot claim containment", func(r *pb.StageRequest) { r.Plan.DeliveredEffect = pb.Effect_CONTAIN.Enum() }},
		{"enforce cannot downgrade effect", func(r *pb.StageRequest) {
			r.Plan.Mode = pb.PlanMode_ENFORCE.Enum()
			r.Plan.RequiredEffect = pb.Effect_DENY_OPERATION.Enum()
			r.Plan.DeliveredEffect = pb.Effect_CONTAIN.Enum()
		}},
		{"missing context", func(r *pb.StageRequest) { r.Context = nil }},
		{"missing context generation", func(r *pb.StageRequest) { r.Context.ExpectedGeneration = nil }},
		{"missing context intent", func(r *pb.StageRequest) { r.Context.IntentDigest = nil }},
		{"missing context plan", func(r *pb.StageRequest) { r.Context.PlanDigest = nil }},
		{"missing context snapshot", func(r *pb.StageRequest) { r.Context.TargetSnapshotDigest = nil }},
		{"missing recovery epoch", func(r *pb.StageRequest) { r.Context.RecoveryEpoch = nil }},
		{"zero fencing epoch", func(r *pb.StageRequest) { r.Context.FencingEpoch = proto.Uint64(0) }},
		{"zero execution budget", func(r *pb.StageRequest) { r.Context.MaxExecutionMs = proto.Uint32(0) }},
		{"reversed context time", func(r *pb.StageRequest) { r.Context.NotAfter = proto.String("2026-12-02T00:00:00Z") }},
		{"non-UTC context time", func(r *pb.StageRequest) { r.Context.NotAfter = proto.String("2026-12-04T00:00:00+01:00") }},
		{"missing authorization reference", func(r *pb.StageRequest) { r.Authorization = nil }},
		{"host with forged workload", func(r *pb.StageRequest) { r.Plan.Targets.Processes[0].Workload = workloadIdentity() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := handler.calls.Load()
			candidate := proto.Clone(valid).(*pb.StageRequest)
			tc.mutate(candidate)
			if err := plugin.ValidateMessage(candidate); err == nil {
				t.Error("public validator accepted invalid Stage request")
			}
			// The generated client uses the stock protobuf encoder, so the server
			// must independently reject these bytes before application dispatch.
			if _, err := client.Stage(ctx, candidate); err == nil {
				t.Error("registered server accepted invalid Stage request")
			}
			if handler.calls.Load() != before {
				t.Fatalf("invalid request reached handler; total calls = %d", handler.calls.Load())
			}
		})
	}
}

func TestSDKRegistrationWorkloadRecreateRequiresRestart(t *testing.T) {
	valid := stageRequest(t)
	valid.Plan.AdaptationScope = pb.AdaptationScope_WORKLOAD_RECREATE.Enum()
	valid.Plan.Targets.Workloads = []*pb.WorkloadIdentity{workloadIdentity()}
	for _, tc := range []struct {
		name            string
		requiresRestart bool
		wantCode        codes.Code
		wantCalls       int32
	}{
		{"restart declared", true, codes.OK, 1},
		{"restart denied", false, codes.InvalidArgument, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := &countingLifecycle{}
			client := lifecycleClient(t, plugin.Registration{Lifecycle: handler})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			candidate := proto.Clone(valid).(*pb.StageRequest)
			candidate.Plan.RequiresRestart = proto.Bool(tc.requiresRestart)
			_, err := client.Stage(ctx, candidate)
			if got := status.Code(err); got != tc.wantCode {
				t.Errorf("Stage code = %v, want %v: %v", got, tc.wantCode, err)
			}
			if got := handler.calls.Load(); got != tc.wantCalls {
				t.Fatalf("handler calls = %d, want %d", got, tc.wantCalls)
			}
		})
	}
}

const qaUUID = "11111111-1111-4111-8111-111111111111"
const qaOtherUUID = "22222222-2222-4222-8222-222222222222"
const qaDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const qaOtherDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func nodeIdentity() *pb.NodeIdentity {
	return &pb.NodeIdentity{ClusterUid: proto.String(qaUUID), NodeUid: proto.String(qaUUID), BootId: proto.String(qaUUID)}
}

func workloadIdentity() *pb.WorkloadIdentity {
	return &pb.WorkloadIdentity{PodUid: proto.String(qaOtherUUID), ContainerId: proto.String("synthetic-container"), ImageDigest: proto.String(qaDigest), Node: nodeIdentity(), CgroupId: proto.Uint64(2)}
}

func hostProcess() *pb.ProcessIdentity {
	return &pb.ProcessIdentity{Node: nodeIdentity(), ProcessScope: pb.ProcessScope_HOST.Enum(), HostPid: proto.Uint32(17), PidNamespaceId: proto.Uint64(1), StartTimeNs: proto.Uint64(2)}
}

func stageRequest(t *testing.T) *pb.StageRequest {
	t.Helper()
	spec := object(manifest(t)["spec"])
	plan := &pb.CandidatePlan{
		PlanDigest: proto.String(qaDigest), BindingId: proto.String(qaUUID),
		Bundle:    &pb.BundleReference{Registry: proto.String("https://registry.example"), Repository: proto.String("qa/bundle"), Digest: proto.String(qaDigest), MediaType: proto.String("application/vnd.oci.image.manifest.v1+json"), SizeBytes: proto.Uint64(1)},
		VariantId: proto.String("synthetic-observation"), AdaptationScope: pb.AdaptationScope_NODE_RUNTIME.Enum(), RequiresRestart: proto.Bool(false),
		RequiredEffect: pb.Effect_CONTAIN.Enum(), DeliveredEffect: pb.Effect_OBSERVE.Enum(), Mode: pb.PlanMode_AUDIT.Enum(),
		Targets:                  &pb.TargetSnapshot{Digest: proto.String(qaDigest), CapturedAt: proto.String("2026-12-03T00:00:00Z"), ExpiresAt: proto.String("2026-12-04T00:00:00Z"), Nodes: []*pb.NodeIdentity{nodeIdentity()}, Processes: []*pb.ProcessIdentity{hostProcess()}},
		CapabilitySnapshotDigest: proto.String(qaDigest), CompatibilityRecordId: proto.String("synthetic-compatibility"),
		Boundary: &pb.Boundary{}, Coverage: &pb.Coverage{}, Privileges: &pb.Privileges{}, Budgets: &pb.Budgets{}, ActiveLease: &pb.Lease{}, OfflineAction: &pb.OfflineAction{},
		StageMode: pb.StageMode_SERIALIZE_ONLY.Enum(), TransitionMode: pb.TransitionMode_GAPPED.Enum(), AtomicityScope: pb.AtomicityScope_NONE.Enum(),
		TransitionDescription: proto.String("Synthetic audit request for structural validation only."), RollbackPlanDigest: proto.String(qaOtherDigest), ExpiresAt: proto.String("2026-12-04T00:00:00Z"),
	}
	variant := object(array(spec["variants"])[0])
	for _, part := range []struct {
		value   any
		message proto.Message
	}{
		{object(spec["logicalIR"])["boundary"], plan.Boundary}, {spec["coverage"], plan.Coverage},
		{variant["privileges"], plan.Privileges}, {variant["budgets"], plan.Budgets}, {spec["activeLease"], plan.ActiveLease}, {spec["offlineAction"], plan.OfflineAction},
	} {
		raw, err := json.Marshal(part.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := protojson.Unmarshal(raw, part.message); err != nil {
			t.Fatalf("schema fixture cannot populate typed ABI: %v", err)
		}
	}
	return &pb.StageRequest{
		Context:       &pb.OperationContext{TransactionId: proto.String(qaUUID), IdempotencyKey: proto.String("synthetic-qa-request"), RequestDigest: proto.String(qaDigest), IntentDigest: proto.String(qaDigest), PlanDigest: proto.String(qaDigest), ExpectedGeneration: proto.Uint64(0), FencingEpoch: proto.Uint64(1), RecoveryEpoch: proto.Uint64(0), TargetSnapshotDigest: proto.String(qaDigest), RequestedAt: proto.String("2026-12-03T00:00:00Z"), NotAfter: proto.String("2026-12-04T00:00:00Z"), MaxExecutionMs: proto.Uint32(100)},
		Plan:          plan,
		Authorization: &pb.AuthorizationReference{PolicyId: proto.String("synthetic-policy"), DecisionId: proto.String(qaUUID), DecisionDigest: proto.String(qaDigest), ExpiresAt: proto.String("2026-12-04T00:00:00Z")},
	}
}

type countingLifecycle struct {
	plugin.UnimplementedLifecycleServer
	calls atomic.Int32
}

func (s *countingLifecycle) Stage(ctx context.Context, request *pb.StageRequest) (*pb.StageResult, error) {
	s.calls.Add(1)
	return s.UnimplementedLifecycleServer.Stage(ctx, request)
}

func lifecycleClient(t *testing.T, registration plugin.Registration) pb.LifecycleClient {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := plugin.NewServer(registration)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	connection, err := grpc.NewClient("passthrough:///conformance", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return pb.NewLifecycleClient(connection)
}

type malformedDocument struct {
	name   string
	format scenario.Format
	input  []byte
}

func malformedDocuments() []malformedDocument {
	jsonInputs := map[string]string{
		"duplicate key":                  `{"effect":"OBSERVE","effect":"CONTAIN"}`,
		"escaped duplicate key":          `{"effect":"OBSERVE","\u0065ffect":"CONTAIN"}`,
		"nested escaped duplicate":       `{"security":{"scope":1,"sco\u0070e":2}}`,
		"escaped slash duplicate":        `{"a/b":1,"a\/b":2}`,
		"duplicate Unicode spelling":     `{"🚀":1,"\ud83d\ude80":2}`,
		"unpaired high surrogate":        `{"x":"\ud800"}`,
		"unpaired low surrogate":         `{"x":"\udfff"}`,
		"high followed by non-surrogate": `{"x":"\ud800\u0041"}`,
		"high followed by high":          `{"x":"\ud800\ud800"}`,
		"surrogate key":                  `{"\ud800":1}`,
		"trailing object":                `{} {}`,
		"trailing scalar":                `{} true`,
		"trailing comma":                 `{"x":1,}`,
		"array root":                     `[]`,
		"null root":                      `null`,
		"NaN":                            `{"x":NaN}`,
		"Infinity":                       `{"x":Infinity}`,
		"positive unsafe integer":        `{"x":9007199254740992}`,
		"negative unsafe integer":        `{"x":-9007199254740992}`,
		"fraction above safe range":      `{"x":9007199254740991.1}`,
		"exponent above safe range":      `{"x":9.007199254740992e15}`,
		"huge positive exponent":         `{"x":1e1000000}`,
		"huge negative exponent":         `{"x":1e-1000000}`,
		"leading zero":                   `{"x":01}`,
		"too deep":                       strings.Repeat(`{"x":`, 256) + `0` + strings.Repeat(`}`, 256),
		"too many list items":            `{"x":[` + strings.Repeat(`0,`, 4096) + `0]}`,
		"too many bytes":                 `{"x":"` + strings.Repeat("x", 1<<20) + `"}`,
	}
	yamlInputs := map[string]string{
		"duplicate key":             "effect: OBSERVE\neffect: CONTAIN\n",
		"escaped duplicate key":     "effect: OBSERVE\n\"\\u0065ffect\": CONTAIN\n",
		"unused anchor":             "effect: &value OBSERVE\n",
		"alias":                     "effect: &value OBSERVE\ncopy: *value\n",
		"recursive alias":           "effect: &value [*value]\n",
		"merge key":                 "effect: OBSERVE\n<<: {mode: ENFORCE}\n",
		"custom tag":                "effect: !security OBSERVE\n",
		"multiple documents":        "effect: OBSERVE\n---\neffect: CONTAIN\n",
		"trailing empty document":   "effect: OBSERVE\n---\n",
		"integer key":               "42: value\n",
		"boolean key":               "true: value\n",
		"sequence key":              "? [a, b]\n: value\n",
		"array root":                "[1, 2]\n",
		"NaN":                       "value: .nan\n",
		"Infinity":                  "value: .inf\n",
		"negative Infinity":         "value: -.inf\n",
		"positive unsafe integer":   "value: 9007199254740992\n",
		"fraction above safe range": "value: 9007199254740991.1\n",
		"huge positive exponent":    "value: 1e1000000\n",
		"legacy octal":              "value: 010\n",
		"legacy hex":                "value: 0x10\n",
		"underscore integer":        "value: 1_000\n",
		"implicit timestamp":        "value: 2026-12-03T00:00:00Z\n",
		"surrogate escape":          "value: \"\\uD800\"\n",
		"too deep":                  "value: " + strings.Repeat("[", 256) + "0" + strings.Repeat("]", 256),
		"too many bytes":            "value: '" + strings.Repeat("x", 1<<20) + "'\n",
	}
	var cases []malformedDocument
	for name, input := range jsonInputs {
		cases = append(cases, malformedDocument{"JSON/" + name, scenario.JSON, []byte(input)})
	}
	for name, input := range yamlInputs {
		cases = append(cases, malformedDocument{"YAML/" + name, scenario.YAML, []byte(input)})
	}
	for _, format := range []scenario.Format{scenario.JSON, scenario.YAML} {
		cases = append(cases, malformedDocument{string(format) + "/invalid UTF-8", format, []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}})
		cases = append(cases, malformedDocument{string(format) + "/invalid UTF-8 key", format, []byte{'{', '"', 0xc3, 0x28, '"', ':', '0', '}'}})
	}
	return cases
}

func manifest(t *testing.T) map[string]any {
	t.Helper()
	return testfixture.Scenario(t)
}

func manifestJSON(t *testing.T, value map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validateManifest(t *testing.T, value map[string]any) domain.ValidationResult {
	t.Helper()
	return scenario.ValidateContract(domain.NewDocumentJSON(manifestJSON(t, value)))
}

func object(value any) map[string]any { return value.(map[string]any) }
func array(value any) []any           { return value.([]any) }
func privileges(spec map[string]any) map[string]any {
	return object(object(array(spec["variants"])[0])["privileges"])
}

func setPath(value map[string]any, path []string, replacement any) {
	for _, key := range path[:len(path)-1] {
		value = object(value[key])
	}
	value[path[len(path)-1]] = replacement
}

func assertValidWithoutAuthority(t *testing.T, result domain.ValidationResult) {
	t.Helper()
	if !result.Valid || len(result.Violations) != 0 {
		t.Fatalf("valid declaration rejected: %+v", result)
	}
	if result.ActivationAuthorized {
		t.Fatal("structural validation granted activation authority")
	}
}

func assertInvalidWithoutAuthority(t *testing.T, result domain.ValidationResult) {
	t.Helper()
	if result.Valid || len(result.Violations) == 0 {
		t.Fatalf("invalid declaration accepted: %+v", result)
	}
	if result.ActivationAuthorized {
		t.Fatal("invalid declaration granted activation authority")
	}
}

func assertViolationCode(t *testing.T, result domain.ValidationResult, want domain.ErrorCode) {
	t.Helper()
	for _, violation := range result.Violations {
		if violation.Code == want {
			return
		}
	}
	t.Fatalf("missing violation code %s: %+v", want, result)
}
