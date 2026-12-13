package scenario_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

func exampleDocument(t *testing.T) domain.Document {
	t.Helper()
	f, err := os.Open("../../docs/spec/contracts/scenario.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := scenario.Read(f, scenario.YAML)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func mutateDocument(t *testing.T, mutate func(map[string]any)) domain.Document {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(exampleDocument(t).JSON(), &value); err != nil {
		t.Fatal(err)
	}
	mutate(value)
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return domain.NewDocumentJSON(raw)
}

func TestDisabledExampleIsOnlyContractValid(t *testing.T) {
	result := scenario.ValidateContract(exampleDocument(t))
	if !result.Valid || len(result.Violations) != 0 {
		t.Fatalf("disabled example rejected: %+v", result)
	}
	if result.ActivationAuthorized {
		t.Fatal("contract validation granted activation authority")
	}
}

func TestRejectUnknownRequiredSemantics(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		code   domain.ErrorCode
		mutate func(map[string]any)
	}{
		{"effect", "/spec/logicalIR/effect", domain.CodeInvalidArgument, func(v map[string]any) {
			v["spec"].(map[string]any)["logicalIR"].(map[string]any)["effect"] = "FUTURE_EFFECT"
		}},
		{"schema major", "/apiVersion", domain.CodeUnsupportedVersion, func(v map[string]any) { v["apiVersion"] = "vetomesh.security.example/v2" }},
		{"spec version", "/spec/specVersion", domain.CodeUnsupportedVersion, func(v map[string]any) { v["spec"].(map[string]any)["specVersion"] = "2.0.0" }},
		{"ABI version", "/spec/pluginAbiVersion", domain.CodeUnsupportedVersion, func(v map[string]any) { v["spec"].(map[string]any)["pluginAbiVersion"] = "v2" }},
		{"IR version", "/spec/logicalIR/version", domain.CodeUnsupportedVersion, func(v map[string]any) { v["spec"].(map[string]any)["logicalIR"].(map[string]any)["version"] = "v2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireViolation(t, scenario.ValidateContract(mutateDocument(t, tc.mutate)), tc.code, tc.path)
		})
	}
}

func requireViolation(t *testing.T, result domain.ValidationResult, code domain.ErrorCode, path string) {
	t.Helper()
	if result.Valid || result.ActivationAuthorized {
		t.Fatalf("invalid document accepted: %+v", result)
	}
	for _, violation := range result.Violations {
		if violation.Code == code && violation.Path == path {
			return
		}
	}
	t.Fatalf("missing %s at %s: %+v", code, path, result.Violations)
}

func TestStaticReferencesAndIDUniqueness(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		mutate func(map[string]any)
	}{
		{"missing evidence", "/spec/applicability/evidenceIds/0", func(s map[string]any) { s["applicability"].(map[string]any)["evidenceIds"] = []any{"missing"} }},
		{"missing boundary evidence", "/spec/evidenceMatrix/0/boundaryEvidenceIds/0", func(s map[string]any) {
			s["evidenceMatrix"].([]any)[0].(map[string]any)["boundaryEvidenceIds"] = []any{"missing"}
		}},
		{"missing hook", "/spec/coverage/routes/0/assessment/hookIds/0", func(s map[string]any) {
			s["coverage"].(map[string]any)["routes"].([]any)[0].(map[string]any)["assessment"].(map[string]any)["hookIds"] = []any{"missing"}
		}},
		{"missing variant", "/spec/compatibility/0/variantId", func(s map[string]any) { s["compatibility"].([]any)[0].(map[string]any)["variantId"] = "missing" }},
		{"missing payload", "/spec/variants/0/nativePayloadArtifactId", func(s map[string]any) {
			s["variants"].([]any)[0].(map[string]any)["nativePayloadArtifactId"] = "missing"
		}},
		{"missing route", "/spec/evidenceMatrix/0/routeIds/0", func(s map[string]any) { s["evidenceMatrix"].([]any)[0].(map[string]any)["routeIds"] = []any{"missing"} }},
		{"missing excluded route", "/spec/coverage/excludedRouteIds/0", func(s map[string]any) { s["coverage"].(map[string]any)["excludedRouteIds"] = []any{"missing"} }},
		{"duplicate evidence ID", "/spec/sourceEvidence/1/id", func(s map[string]any) {
			s["sourceEvidence"] = append(s["sourceEvidence"].([]any), s["sourceEvidence"].([]any)[0])
		}},
		{"duplicate variant ID", "/spec/variants/1/id", func(s map[string]any) { s["variants"] = append(s["variants"].([]any), s["variants"].([]any)[0]) }},
		{"duplicate route ID", "/spec/coverage/routes/1/id", func(s map[string]any) {
			c := s["coverage"].(map[string]any)
			c["routes"] = append(c["routes"].([]any), c["routes"].([]any)[0])
		}},
		{"duplicate compatibility ID", "/spec/compatibility/1/id", func(s map[string]any) {
			s["compatibility"] = append(s["compatibility"].([]any), s["compatibility"].([]any)[0])
		}},
		{"duplicate matrix ID", "/spec/evidenceMatrix/1/id", func(s map[string]any) {
			s["evidenceMatrix"] = append(s["evidenceMatrix"].([]any), s["evidenceMatrix"].([]any)[0])
		}},
		{"duplicate hook ID", "/spec/variants/0/hooks/1/id", func(s map[string]any) {
			v := s["variants"].([]any)[0].(map[string]any)
			v["hooks"] = append(v["hooks"].([]any), v["hooks"].([]any)[0])
		}},
		{"scope mismatch", "/spec/compatibility/0/adaptationScope", func(s map[string]any) {
			s["compatibility"].([]any)[0].(map[string]any)["adaptationScope"] = "HOST_KERNEL"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := mutateDocument(t, func(v map[string]any) { tc.mutate(v["spec"].(map[string]any)) })
			requireViolation(t, scenario.ValidateContract(doc), domain.CodeInvalidArgument, tc.path)
		})
	}
}

func TestActivationWindowHasPositiveDuration(t *testing.T) {
	for _, notAfter := range []string{"2026-12-03T00:00:00Z", "2026-12-02T00:00:00Z"} {
		doc := mutateDocument(t, func(v map[string]any) {
			v["spec"].(map[string]any)["validityForNewActivation"].(map[string]any)["notAfter"] = notAfter
		})
		requireViolation(t, scenario.ValidateContract(doc), domain.CodeInvalidArgument, "/spec/validityForNewActivation/notAfter")
	}
}

func TestScopeRequiresRestart(t *testing.T) {
	doc := mutateDocument(t, func(v map[string]any) { v["spec"].(map[string]any)["adaptationScope"] = "WORKLOAD_RECREATE" })
	requireViolation(t, scenario.ValidateContract(doc), domain.CodeInvalidArgument, "/spec/requiresRestart")
	valid := mutateDocument(t, func(v map[string]any) {
		s := v["spec"].(map[string]any)
		s["adaptationScope"], s["requiresRestart"] = "WORKLOAD_RECREATE", true
		s["compatibility"].([]any)[0].(map[string]any)["adaptationScope"] = "WORKLOAD_RECREATE"
	})
	if result := scenario.ValidateContract(valid); !result.Valid || result.ActivationAuthorized {
		t.Fatalf("valid restart declaration rejected: %+v", result)
	}
}

func TestSchemaRejectsUnknownFieldsEnumsAndInvalidFormats(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		mutate     func(map[string]any)
	}{
		{"unknown root", "/bundleDigest", func(v map[string]any) { v["bundleDigest"] = "sha256:" + strings.Repeat("a", 64) }},
		{"unknown security field", "/spec/failurePolicy/allowSilentFallback", func(v map[string]any) {
			v["spec"].(map[string]any)["failurePolicy"].(map[string]any)["allowSilentFallback"] = true
		}},
		{"unknown scope", "/spec/adaptationScope", func(v map[string]any) { v["spec"].(map[string]any)["adaptationScope"] = "FUTURE_SCOPE" }},
		{"unknown mode", "/spec/mode", func(v map[string]any) { v["spec"].(map[string]any)["mode"] = "FUTURE_MODE" }},
		{"missing required boolean", "/spec/requiresRestart", func(v map[string]any) { delete(v["spec"].(map[string]any), "requiresRestart") }},
		{"wrong boolean type", "/spec/enabled", func(v map[string]any) { v["spec"].(map[string]any)["enabled"] = "false" }},
		{"designOnly passed", "/spec/localValidation", func(v map[string]any) { v["spec"].(map[string]any)["localValidation"] = "PASSED" }},
		{"designOnly audit", "/spec/mode", func(v map[string]any) { s := v["spec"].(map[string]any); s["mode"], s["enabled"] = "AUDIT", true }},
		{"revision zero", "/metadata/revision", func(v map[string]any) { v["metadata"].(map[string]any)["revision"] = 0 }},
		{"revision upper bound", "/metadata/revision", func(v map[string]any) { v["metadata"].(map[string]any)["revision"] = int64(2147483648) }},
		{"revision fraction", "/metadata/revision", func(v map[string]any) { v["metadata"].(map[string]any)["revision"] = 1.5 }},
		{"negative budget", "/spec/variants/0/budgets/maxMaps", func(v map[string]any) {
			v["spec"].(map[string]any)["variants"].([]any)[0].(map[string]any)["budgets"].(map[string]any)["maxMaps"] = -1
		}},
		{"impossible UTC date", "/spec/sourceEvidence/0/recordedAt", func(v map[string]any) {
			v["spec"].(map[string]any)["sourceEvidence"].([]any)[0].(map[string]any)["recordedAt"] = "2026-02-31T12:00:00Z"
		}},
		{"non-UTC date", "/spec/sourceEvidence/0/recordedAt", func(v map[string]any) {
			v["spec"].(map[string]any)["sourceEvidence"].([]any)[0].(map[string]any)["recordedAt"] = "2026-12-03T12:00:00+01:00"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireViolation(t, scenario.ValidateContract(mutateDocument(t, tc.mutate)), domain.CodeInvalidArgument, tc.path)
		})
	}
	for _, uri := range []string{"http://example.com/doc", "https://user:pass@example.com/doc", "https://example.com:443/doc", "https://127.0.0.1/doc", "https://localhost/doc", "https://example..com/doc", "https://example.com/%0d%0aHeader:value", "https://example.com/%00", "https://example.com/%ZZ", "https://example.com/doc?x=%ZZ"} {
		t.Run(uri, func(t *testing.T) {
			doc := mutateDocument(t, func(v map[string]any) {
				v["spec"].(map[string]any)["sourceEvidence"].([]any)[0].(map[string]any)["uri"] = uri
			})
			requireViolation(t, scenario.ValidateContract(doc), domain.CodeInvalidArgument, "/spec/sourceEvidence/0/uri")
		})
	}
}

func enforcementDeclaration(t *testing.T, mutate func(map[string]any)) domain.Document {
	t.Helper()
	return mutateDocument(t, func(v map[string]any) {
		s := v["spec"].(map[string]any)
		s["designOnly"], s["enabled"], s["mode"] = false, true, "ENFORCE"
		s["evidenceMaturity"], s["localValidation"] = "DOCUMENTED_MECHANISM", "PASSED"
		a := s["applicability"].(map[string]any)
		a["status"], a["advisoryIds"] = "AFFECTED", []any{"VETOMESH-SYNTHETIC-CONTRACT-TEST"}
		ir := s["logicalIR"].(map[string]any)
		ir["effect"] = "DENY_OPERATION"
		ir["boundary"].(map[string]any)["phase"] = "BEFORE_PROTECTED_EFFECT"
		s["coverage"].(map[string]any)["claim"] = "DECLARED_ROUTES_ONLY"
		s["artifacts"] = []any{
			map[string]any{"id": "synthetic-native", "role": "NATIVE_POLICY", "mediaType": "application/json", "digest": "sha256:" + strings.Repeat("a", 64), "sizeBytes": 1},
			map[string]any{"id": "synthetic-report", "role": "TEST_REPORT", "mediaType": "application/json", "digest": "sha256:" + strings.Repeat("b", 64), "sizeBytes": 1},
		}
		variant := s["variants"].([]any)[0].(map[string]any)
		variant["nativePayloadArtifactId"], variant["requiredCapabilities"] = "synthetic-native", []any{"synthetic-capability"}
		h := variant["hooks"].([]any)[0].(map[string]any)
		h["kind"], h["attachType"], h["hookReturnType"], h["canDeny"], h["phase"] = "LSM", "BPF_LSM_MAC", "INT_ERRNO", true, "BEFORE_PROTECTED_EFFECT"
		r := h["returnSemantics"].(map[string]any)
		r["convention"], r["successValue"], r["denialValue"] = "MAC_ERRNO", "0", "NEGATIVE_ERRNO"
		for _, row := range s["compatibility"].([]any) {
			c := row.(map[string]any)
			c["localValidation"], c["testedAt"], c["testSuiteDigest"], c["testReportArtifactIds"] = "PASSED", "2026-12-03T12:00:00Z", "sha256:"+strings.Repeat("c", 64), []any{"synthetic-report"}
			tuple := c["tuple"].(map[string]any)
			for key := range tuple {
				var value any = "synthetic"
				if key == "activeLsmChain" || key == "persistentPolicyCapabilities" {
					value = []any{"synthetic"}
				} else if strings.HasSuffix(key, "Digest") {
					value = "sha256:" + strings.Repeat("d", 64)
				}
				tuple[key] = map[string]any{"state": "KNOWN", "value": value}
			}
		}
		for _, row := range s["evidenceMatrix"].([]any) {
			row.(map[string]any)["localValidation"] = "PASSED"
		}
		if mutate != nil {
			mutate(s)
		}
	})
}

func TestSelfDeclaredPassedNeverAuthorizesEnforcement(t *testing.T) {
	result := scenario.ValidateContract(enforcementDeclaration(t, nil))
	if !result.Valid {
		t.Fatalf("synthetic schema control rejected: %+v", result)
	}
	if result.ActivationAuthorized {
		t.Fatal("manifest PASSED declaration granted authority")
	}
}

func TestArtifactReferencesRequireMatchingRoles(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		mutate     func(map[string]any)
	}{
		{"missing test report", "/spec/compatibility/0/testReportArtifactIds/0", func(s map[string]any) {
			s["compatibility"].([]any)[0].(map[string]any)["testReportArtifactIds"] = []any{"missing"}
		}},
		{"wrong test report role", "/spec/compatibility/0/testReportArtifactIds/0", func(s map[string]any) {
			s["compatibility"].([]any)[0].(map[string]any)["testReportArtifactIds"] = []any{"synthetic-native"}
		}},
		{"wrong native role", "/spec/variants/0/nativePayloadArtifactId", func(s map[string]any) {
			s["variants"].([]any)[0].(map[string]any)["nativePayloadArtifactId"] = "synthetic-report"
		}},
		{"duplicate artifact", "/spec/artifacts/2/id", func(s map[string]any) { s["artifacts"] = append(s["artifacts"].([]any), s["artifacts"].([]any)[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireViolation(t, scenario.ValidateContract(enforcementDeclaration(t, tc.mutate)), domain.CodeInvalidArgument, tc.path)
		})
	}
}

func TestConstructedDocumentCannotBypassStrictReader(t *testing.T) {
	for _, input := range []string{`{"mode":"DISABLED","mode":"ENFORCE"}`, `{"number":9007199254740992}`, strings.Repeat(" ", scenario.MaxInputBytes+1)} {
		result := scenario.ValidateContract(domain.NewDocumentJSON([]byte(input)))
		if result.Valid || result.ActivationAuthorized || len(result.Violations) == 0 {
			t.Fatalf("raw document bypass: %+v", result)
		}
	}
}

func TestSchemaDefinitionValidationUsesFormatsAndClosedObjects(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"UtcTimestamp", "2026-02-31T00:00:00Z"},
		{"HttpsUri", "https://example.com/?x=%ZZ"},
		{"Effect", "FUTURE_EFFECT"},
		{"https://example.com/external-schema", map[string]any{}},
		{"Artifact", map[string]any{"id": "sample", "role": "NATIVE_POLICY", "mediaType": "application/json", "digest": "sha256:" + strings.Repeat("a", 64), "sizeBytes": 1, "extra": true}},
	} {
		if err := scenario.ValidateDefinition(tc.name, tc.value); err == nil {
			t.Fatalf("invalid definition %s accepted", tc.name)
		}
	}
	if err := scenario.ValidateDefinition("UtcTimestamp", "2026-12-03T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := scenario.ValidateDefinition("HttpsUri", "https://example.com/doc?x=%20"); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticsAreStable(t *testing.T) {
	doc := mutateDocument(t, func(v map[string]any) { v["a"], v["z"] = true, true; v["spec"].(map[string]any)["mode"] = "UNKNOWN" })
	first, err := json.Marshal(scenario.ValidateContract(doc))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		next, err := json.Marshal(scenario.ValidateContract(doc))
		if err != nil {
			t.Fatal(err)
		}
		if string(first) != string(next) {
			t.Fatalf("unstable diagnostics:\n%s\n%s", first, next)
		}
	}
}

func TestDefinitionRejectsLossyAndUnboundedGoValues(t *testing.T) {
	if err := scenario.ValidateDefinition("StringFact", map[string]any{"state": "KNOWN", "value": string([]byte{0xff})}); err == nil {
		t.Fatal("invalid UTF-8 was silently converted")
	}
	cycle := map[string]any{}
	cycle["cycle"] = cycle
	if err := scenario.ValidateDefinition("StringFact", cycle); err == nil {
		t.Fatal("cyclic graph accepted")
	}
	if err := scenario.ValidateDefinition("StringFact", map[int]any{1: "value"}); err == nil {
		t.Fatal("non-string map keys converted")
	}
}

func TestValidateCVEIDUsesCanonicalScalarPattern(t *testing.T) {
	for _, value := range []string{"CVE-2026-1234", "CVE-2026-1234567890123456789"} {
		if err := scenario.ValidateCVEID(value); err != nil {
			t.Fatalf("valid CVE ID %q rejected: %v", value, err)
		}
	}
	for _, value := range []string{
		"CVE-2026-1", "cve-2026-1234", "CVE-2026-1234-extra",
		"prefix-CVE-2026-1234", "CVE-2026-1234\n",
		"CVE-2026-12345678901234567890", "", string([]byte{0xff}),
		strings.Repeat("x", scenario.MaxInputBytes+1),
	} {
		if err := scenario.ValidateCVEID(value); err == nil {
			t.Fatalf("invalid CVE ID accepted (length %d)", len(value))
		}
	}
}
