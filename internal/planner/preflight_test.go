package planner

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

func testDigest(value string) string { return "sha256:" + strings.Repeat(value, 64) }

func TestUnsealedReceiptCannotProduceCandidate(t *testing.T) {
	req := Request{
		At: time.Unix(100, 0), ReleaseDigest: testDigest("a"), RosterDigest: testDigest("b"),
		Target:    inventory.WorkloadKey("cluster", "node", "boot", "pod", "container"),
		VariantID: "safe-fixture", CompatibilityID: "exact-fixture",
		Effect: domain.Observe, Scope: domain.NodeRuntime,
	}
	if got := Evaluate(req); got.Candidate != nil || got.Rejection != InvalidRelease {
		t.Fatalf("want closed release gate, got %+v", got)
	}
}

func TestConcreteRosterDoesNotAcceptZeroValues(t *testing.T) {
	req := Request{
		At: time.Unix(100, 0), RosterDigest: testDigest("b"),
		Target: inventory.WorkloadKey("cluster", "node", "boot", "pod", "container"),
	}
	if got := checkRoster(req); got != InvalidRoster {
		t.Fatalf("nil roster: %s", got)
	}
	req.Roster = new(roster.Result)
	if got := checkRoster(req); got != InvalidRoster {
		t.Fatalf("zero concrete roster: %s", got)
	}
}

func syntheticManifest() (scenarioSpec, Request, string) {
	now := time.Unix(100, 0).UTC()
	testedAt := now.Add(-time.Second)
	req := Request{
		At: now, ReleaseDigest: testDigest("a"), RosterDigest: testDigest("b"),
		Target:    inventory.WorkloadKey("cluster", "node", "boot", "pod", "container"),
		VariantID: "safe-fixture", CompatibilityID: "exact-fixture",
		Effect: domain.Observe, Scope: domain.NodeRuntime,
		Build: capabilities.BuildFingerprint{
			Provider: "fixture", ProviderMode: "lab", Architecture: "amd64",
			NodeImageDigest: testDigest("1"), KernelRelease: "fixture-kernel", KernelBuildID: "fixture-build",
			KernelConfigDigest: testDigest("2"), BTFDigest: testDigest("3"), RuntimeBuild: "fixture-runtime@build-a",
			CgroupMode: "v2", CNIBuild: "fixture-cni@build-b", CNIMode: "fixture-mode",
			BackendBuildDigest: testDigest("4"), AdapterDigest: testDigest("5"), CompilerDigest: testDigest("6"),
			NativePayloadDigest: testDigest("7"),
		},
	}
	report := testDigest("8")
	spec := scenarioSpec{
		SpecVersion: "0.1.0", PluginABIVersion: "v1alpha1", Mode: "AUDIT", LocalValidation: "PASSED",
		EvidenceMaturity: domain.DocumentedMechanism, Enabled: true, AdaptationScope: domain.NodeRuntime,
		LogicalIR: logicalIR{
			Version: "v1alpha1", TargetBinding: "EXPLICIT_INSTANCE_BINDING", Operation: fixtureOperation, Effect: domain.Observe,
		},
		Coverage: coverage{Claim: "OBSERVATION_ONLY"},
		Artifacts: []artifact{
			{ID: "fixture-policy", Role: "NATIVE_POLICY", Digest: testDigest("7")},
			{ID: "fixture-report", Role: "TEST_REPORT", Digest: report},
			{ID: "other-report", Role: "TEST_REPORT", Digest: testDigest("9")},
		},
		Variants: []variant{{
			ID: "safe-fixture", BackendID: "tetragon", AdapterID: "vetomesh.adapter.tetragon",
			SideEffects:             []string{},
			NativePayloadArtifactID: "fixture-policy", RequiredCapabilities: []string{"active-lsm.bpf", "helper.synthetic"},
			Hooks: []hook{{
				ID: "fixture-hook", Kind: "AUDIT_EVENT", AttachType: "BACKEND_NATIVE",
				Name: fixtureOperation, Prototype: fixturePrototype,
				Phase: "NOT_APPLICABLE", HookReturnType: "VOID",
				ReturnSemantics: hookReturn{Convention: "VOID_AUDIT", SuccessValue: "NOT_APPLICABLE", DenialValue: "NONE", PreservesPriorDeny: true},
			}},
			Privileges: privileges{
				TrustTier: "T1_UNPRIVILEGED", ExecutionModel: "OUT_OF_PROCESS_GRPC", PermissionProfileRef: "fixture-profile",
				HostAccess: "NONE", NetworkAccess: "BROKER_ONLY",
			},
		}},
		Compatibility: []compatibilityRecord{{
			ID: "exact-fixture", VariantID: "safe-fixture", AdaptationScope: domain.NodeRuntime, LocalValidation: "PASSED",
			TestedAt: &testedAt, TestSuiteDigest: testDigest("f"), TestReportArtifactIDs: []string{"fixture-report"},
			Tuple: make(map[string]tupleFact),
		}},
	}
	spec.Applicability = applicability{
		Status: "AFFECTED", UnknownPolicy: "REJECT_ENFORCEMENT", Assessment: fixtureAssessment,
		AdvisoryIDs: []string{fixtureAdvisory}, CVEIDs: []string{}, ProductIdentifiers: []string{},
		Preconditions: []string{}, Exclusions: []string{}, KnownContradictions: []string{},
		ExistingDangerousObjects: []string{}, ProductMatchers: []json.RawMessage{},
	}
	spec.LogicalIR.Boundary.Phase = "NOT_APPLICABLE"
	spec.LogicalIR.Boundary.PreBoundarySideEffects = []string{}
	tuple := spec.Compatibility[0].Tuple
	for key, value := range map[string]string{
		"architecture": "amd64", "kernelRelease": "fixture-kernel", "kernelBuildId": "fixture-build",
		"kernelConfigDigest": testDigest("2"), "btfDigest": testDigest("3"), "cgroupVersion": "v2",
		"containerRuntimeName": "fixture-runtime", "containerRuntimeVersion": "build-a",
		"provider": "fixture", "providerMode": "lab", "nodeOsImage": testDigest("1"),
		"cniName": "fixture-cni", "cniVersion": "build-b", "cniDataplaneMode": "fixture-mode",
		"backendName": "tetragon", "backendBuildDigest": testDigest("4"), "adapterDigest": testDigest("5"),
		"kubernetesVersion": "fixture-kube", "backendVersion": "fixture-backend", "adapterVersion": "fixture-adapter",
		"workloadImageDigest": testDigest("d"), "applicationBuildId": "fixture-application", "startupGate": "fixture-gate",
	} {
		value, _ := json.Marshal(value)
		tuple[key] = tupleFact{State: "KNOWN", Value: value}
	}
	tuple["activeLsmChain"] = tupleFact{State: "KNOWN", Value: json.RawMessage(`["fixture","bpf"]`)}
	tuple["persistentPolicyCapabilities"] = tupleFact{State: "KNOWN", Value: json.RawMessage(`["fixture","persistent"]`)}
	return spec, req, report
}

func TestSignedProjectionDerivesFactsAndUsesExactCapabilities(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejection := requirements(spec, req, report)
	if rejection != "" {
		t.Fatal(rejection)
	}
	want := []capabilities.FactID{
		{Kind: capabilities.Hook, Name: "fixture-hook"},
		{Kind: capabilities.ActiveLSM, Name: "bpf"},
		{Kind: capabilities.Helper, Name: "synthetic"},
	}
	if !reflect.DeepEqual(r.facts, want) {
		t.Fatalf("want only the three actual capability observations, got %v", r.facts)
	}
	snapshot := capabilities.CapabilitySnapshot{
		Target: capabilities.NodeIdentity{ClusterUID: "cluster", NodeUID: "node", BootID: "boot"},
		Build:  req.Build, IssuedAt: req.At.Add(-time.Second), ExpiresAt: req.At.Add(time.Second),
		Profiles: []capabilities.ProfileEvidence{{Scope: domain.NodeRuntime, Effect: domain.Observe}},
	}
	p := &snapshot.Profiles[0]
	for _, id := range r.facts {
		p.Facts = append(p.Facts, capabilities.CapabilityFact{ID: id, State: capabilities.Supported, EvidenceDigest: testDigest("e")})
	}
	if got := checkCapabilities(req, snapshot, r.facts); got.State != capabilities.Supported {
		t.Fatalf("tested exact fixture facts should match: %+v", got)
	}
	req.Build.CompilerDigest = testDigest("d")
	if got := checkCapabilities(req, snapshot, r.facts); got.Reason != capabilities.DifferentBuild {
		t.Fatalf("compiler mismatch reused capability evidence: %+v", got)
	}
	changed, rejection := requirements(spec, req, report)
	if rejection != "" || changed.selection == r.selection {
		t.Fatal("different compiler reused the original selection")
	}
	previousBuild := snapshot.Build
	snapshot.Build = req.Build
	req.proof = &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: snapshot}
	if got, rejected := checkCapabilityProof(req, changed); rejected != CapabilitiesUntrusted || got.State == capabilities.Supported {
		t.Fatalf("restamping the old facts with a new compiler reused the proof: %+v %s", got, rejected)
	}
	req.Build = previousBuild
	snapshot.Build = previousBuild
	p.Facts = p.Facts[:2]
	if got := checkCapabilities(req, snapshot, r.facts); got.Reason != capabilities.FactNotObserved {
		t.Fatalf("incomplete capability evidence matched: %+v", got)
	}
}

func TestProjectionRejectsUnboundAndUnmappedSemantics(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*scenarioSpec, *Request)
		want   Rejection
	}{
		{"effect downgrade", func(_ *scenarioSpec, r *Request) { r.Effect = domain.DenyOperation }, EffectOrScopeMismatch},
		{"scope mismatch", func(_ *scenarioSpec, r *Request) { r.Scope = domain.WorkloadRecreate }, EffectOrScopeMismatch},
		{"opaque capability", func(s *scenarioSpec, _ *Request) {
			s.Variants[0].RequiredCapabilities = append(s.Variants[0].RequiredCapabilities, "unmapped")
		}, UnsupportedSemantics},
		{"stale kernel identity", func(_ *scenarioSpec, r *Request) { r.Build.KernelBuildID = "another-build" }, BuildMismatch},
		{"unattested selected record", func(s *scenarioSpec, _ *Request) { s.Compatibility[0].TestReportArtifactIDs = []string{"other-report"} }, UnqualifiedVariant},
		{"unvalidated record", func(s *scenarioSpec, _ *Request) { s.Compatibility[0].LocalValidation = "UNTESTED" }, UnqualifiedVariant},
		{"record for another variant", func(s *scenarioSpec, _ *Request) { s.Compatibility[0].VariantID = "different-variant" }, UnqualifiedVariant},
		{"missing tuple member", func(s *scenarioSpec, _ *Request) { delete(s.Compatibility[0].Tuple, "startupGate") }, BuildMismatch},
		{"unknown kernel config", func(s *scenarioSpec, _ *Request) {
			s.Compatibility[0].Tuple["kernelConfigDigest"] = tupleFact{State: "UNKNOWN"}
		}, BuildMismatch},
		{"different native artifact digest", func(_ *scenarioSpec, r *Request) { r.Build.NativePayloadDigest = testDigest("d") }, BuildMismatch},
		{"unverified predicate meaning", func(s *scenarioSpec, _ *Request) { s.LogicalIR.Predicates = []json.RawMessage{json.RawMessage(`{}`)} }, UnsupportedSemantics},
		{"unmapped privilege", func(s *scenarioSpec, _ *Request) { s.Variants[0].Privileges.TrustTier = "T3_PRIVILEGED_PROVIDER" }, UnsupportedSemantics},
		{"unmapped operation", func(s *scenarioSpec, _ *Request) { s.LogicalIR.Operation = "fixture.other.operation" }, UnsupportedSemantics},
		{"missing pre-boundary side effects", func(s *scenarioSpec, _ *Request) { s.LogicalIR.Boundary.PreBoundarySideEffects = nil }, UnsupportedSemantics},
		{"different hook name", func(s *scenarioSpec, _ *Request) { s.Variants[0].Hooks[0].Name = "other_hook" }, UnsupportedSemantics},
		{"mismatched hook prototype", func(s *scenarioSpec, _ *Request) { s.Variants[0].Hooks[0].Prototype = "void other(void)" }, UnsupportedSemantics},
		{"unmapped deny", func(s *scenarioSpec, r *Request) {
			s.LogicalIR.Effect, r.Effect = domain.DenyPrerequisite, domain.DenyPrerequisite
		}, UnsupportedSemantics},
		{"missing condition declaration", func(s *scenarioSpec, _ *Request) { s.Applicability.Preconditions = nil }, UnsupportedSemantics},
		{"unevaluated precondition", func(s *scenarioSpec, _ *Request) { s.Applicability.Preconditions = []string{"fixture only"} }, UnsupportedSemantics},
		{"unevaluated exclusion", func(s *scenarioSpec, _ *Request) { s.Applicability.Exclusions = []string{"fixture only"} }, UnsupportedSemantics},
		{"unevaluated product identifier", func(s *scenarioSpec, _ *Request) { s.Applicability.ProductIdentifiers = []string{"fixture product"} }, UnsupportedSemantics},
		{"unevaluated product matcher", func(s *scenarioSpec, _ *Request) {
			s.Applicability.ProductMatchers = []json.RawMessage{json.RawMessage(`{}`)}
		}, UnsupportedSemantics},
		{"unevaluated CVE match", func(s *scenarioSpec, _ *Request) { s.Applicability.CVEIDs = []string{"CVE-2000-0001"} }, UnsupportedSemantics},
		{"unknown advisory", func(s *scenarioSpec, _ *Request) { s.Applicability.AdvisoryIDs = []string{"UNMAPPED-ADVISORY"} }, UnsupportedSemantics},
		{"unevaluated contradiction", func(s *scenarioSpec, _ *Request) { s.Applicability.KnownContradictions = []string{"fixture only"} }, UnsupportedSemantics},
		{"unevaluated existing object", func(s *scenarioSpec, _ *Request) { s.Applicability.ExistingDangerousObjects = []string{"fixture only"} }, UnsupportedSemantics},
		{"uninterpreted applicability assessment", func(s *scenarioSpec, _ *Request) {
			s.Applicability.Assessment = "A condition the diagnostic cannot evaluate."
		}, UnsupportedSemantics},
		{"ambiguous attested report", func(s *scenarioSpec, _ *Request) {
			other := s.Compatibility[0]
			other.ID = "different-record"
			other.VariantID = "another-variant"
			s.Compatibility = append(s.Compatibility, other)
		}, UnqualifiedVariant},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec, req, report := syntheticManifest()
			tt.mutate(&spec, &req)
			if got, reason := requirements(spec, req, report); reason != tt.want || got != nil {
				t.Fatalf("want rejected without requirements (%s), got %v, %s", tt.want, got, reason)
			}
		})
	}
}

func TestRawCapabilitiesCannotSatisfyPrivateProof(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejection := requirements(spec, req, report)
	if rejection != "" {
		t.Fatal(rejection)
	}
	snapshot := compatibleFixture(req, r.facts)
	if got := checkCapabilities(req, snapshot, r.facts); got.State != capabilities.Supported {
		t.Fatalf("want raw fixture to match the arithmetic: %+v", got)
	}
	field, ok := reflect.TypeFor[Request]().FieldByName("proof")
	if !ok || field.IsExported() {
		t.Fatal("proof boundary is externally accessible")
	}
	if _, ok := reflect.TypeFor[Request]().FieldByName("Capabilities"); ok {
		t.Fatal("public request may not receive a raw capability snapshot")
	}
	if got, rejected := checkCapabilityProof(req, r); rejected != CapabilitiesUntrusted || got.State == capabilities.Supported {
		t.Fatalf("raw fixture bypassed the proof boundary: %+v %s", got, rejected)
	}
	if got := Evaluate(req); got.Candidate != nil {
		t.Fatalf("public request produced a candidate: %+v", got)
	}
}

func TestInertProjectionRequiresAnExplicitEmptySideEffectList(t *testing.T) {
	spec, req, report := syntheticManifest()
	for _, sample := range []struct {
		json string
		want Rejection
	}{
		{`{"sideEffects":[]}`, ""},
		{`{"sideEffects":["changes test state"]}`, UnsupportedSemantics},
		{`{"sideEffects":null}`, UnsupportedSemantics},
	} {
		v := spec.Variants[0]
		if err := json.Unmarshal([]byte(sample.json), &v); err != nil {
			t.Fatal(err)
		}
		spec.Variants[0] = v
		if _, rejected := requirements(spec, req, report); rejected != sample.want {
			t.Fatalf("%s: want %s, got %s", sample.json, sample.want, rejected)
		}
	}
}

func TestContradictoryReportedListFactsRejectTheMeasurement(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejected := requirements(spec, req, report)
	if rejected != "" {
		t.Fatal(rejected)
	}
	for _, sample := range []struct {
		kind  capabilities.FactKind
		name  string
		state capabilities.State
		want  Rejection
	}{
		{capabilities.ActiveLSM, "absent", capabilities.Supported, CapabilitiesNotConfirmed},
		{capabilities.ActiveLSM, "fixture", capabilities.Unsupported, CapabilitiesNotConfirmed},
		{capabilities.ActiveLSM, "absent", capabilities.Unsupported, ""},
		{capabilities.ActiveLSM, "fixture", capabilities.Supported, ""},
		{capabilities.ConfiguredLSM, "absent", capabilities.Supported, ""},
		{capabilities.Persistence, "absent", capabilities.Supported, CapabilitiesNotConfirmed},
		{capabilities.Persistence, "persistent", capabilities.Unsupported, CapabilitiesNotConfirmed},
		{capabilities.Persistence, "absent", capabilities.Unsupported, ""},
		{capabilities.Persistence, "persistent", capabilities.Supported, ""},
	} {
		req.proof = &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: compatibleFixture(req, r.facts)}
		profile := &req.proof.snapshot.Profiles[0]
		profile.Facts = append(profile.Facts, capabilities.CapabilityFact{
			ID: capabilities.FactID{Kind: sample.kind, Name: sample.name}, State: sample.state, EvidenceDigest: testDigest("e"),
		})
		got, rejected := checkCapabilityProof(req, r)
		if rejected != sample.want || (got.State == capabilities.Supported) != (sample.want == "") {
			t.Fatalf("%s %s %s: got %+v %s", sample.kind, sample.name, sample.state, got, rejected)
		}
	}
}

func TestRequiredPersistenceFactDisagreesWithMeasuredList(t *testing.T) {
	spec, req, report := syntheticManifest()
	spec.Variants[0].RequiredCapabilities = append(spec.Variants[0].RequiredCapabilities, "persistence.absent")
	r, rejected := requirements(spec, req, report)
	if rejected != "" {
		t.Fatal(rejected)
	}
	req.proof = &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: compatibleFixture(req, r.facts)}
	if got, rejected := checkCapabilityProof(req, r); rejected != CapabilitiesNotConfirmed || got.Reason != capabilities.InvalidEvidence {
		t.Fatalf("required persistence assertion survived contrary measurement: %+v %s", got, rejected)
	}
}

func TestSignedTupleFactCannotStandInForMeasurement(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejection := requirements(spec, req, report)
	if rejection != "" {
		t.Fatal(rejection)
	}
	facts := append([]capabilities.FactID{{Kind: capabilities.Runtime, Name: "signed-tuple." + strings.Repeat("a", 64)}}, r.facts...)
	req.proof = &capabilityProof{selection: r.selection, snapshot: compatibleFixture(req, facts)}
	if got, rejected := checkCapabilityProof(req, r); rejected != BuildMismatch || got.State == capabilities.Supported {
		t.Fatal("a signed-tuple fact without a measured workload tuple was accepted")
	}
}

func measuredFixture() capabilities.CompatibilityDimensions {
	return capabilities.CompatibilityDimensions{
		KubernetesVersion: "fixture-kube", BackendName: "tetragon", BackendVersion: "fixture-backend",
		AdapterVersion: "fixture-adapter", WorkloadImageDigest: testDigest("d"), ApplicationBuildID: "fixture-application",
		StartupGate: "fixture-gate", ActiveLSMChain: []string{"fixture", "bpf"},
		PersistentPolicyCapabilities: []string{"fixture", "persistent"},
	}
}

func TestEverySignedTupleFieldMustMatchTheWorkloadMeasurement(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejected := requirements(spec, req, report)
	if rejected != "" {
		t.Fatal(rejected)
	}
	req.proof = &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: compatibleFixture(req, r.facts)}
	if got, rejected := checkCapabilityProof(req, r); rejected != "" || got.State != capabilities.Supported {
		t.Fatalf("matching independent measurements rejected: %s %+v", rejected, got)
	}
	// Each alternative is still a known value of the correct JSON type.
	changes := map[string]any{
		"architecture": "arm64", "kernelRelease": "next-release", "kernelBuildId": "next-build",
		"kernelConfigDigest": testDigest("e"), "btfDigest": testDigest("e"), "cgroupVersion": "v1",
		"containerRuntimeName": "next-runtime", "containerRuntimeVersion": "v2",
		"kubernetesVersion": "v2", "backendName": "other", "backendVersion": "v3", "adapterVersion": "v4",
		"workloadImageDigest": testDigest("e"), "applicationBuildId": "next-app-build", "startupGate": "next-gate",
		"provider": "next-provider", "providerMode": "next-mode", "nodeOsImage": testDigest("e"),
		"cniName": "next-cni", "cniVersion": "v5", "cniDataplaneMode": "next-dataplane",
		"backendBuildDigest": testDigest("e"), "adapterDigest": testDigest("e"),
		"activeLsmChain": []string{"bpf", "fixture"}, "persistentPolicyCapabilities": []string{"persistent", "fixture"},
	}
	for field, changed := range changes {
		t.Run(field, func(t *testing.T) {
			other, _, _ := syntheticManifest()
			data, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			other.Compatibility[0].Tuple[field] = tupleFact{State: "KNOWN", Value: data}
			required, rejected := requirements(other, req, report)
			if rejected == "" {
				_, rejected = checkCapabilityProof(req, required)
			}
			if rejected != BuildMismatch {
				t.Fatalf("mismatched %s did not reject the measured build: %s", field, rejected)
			}
		})
	}
}

func TestTupleProofRequiresItsExactReleaseAndSelection(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejected := requirements(spec, req, report)
	if rejected != "" {
		t.Fatal(rejected)
	}
	for name, change := range map[string]func(*selection){
		"release": func(s *selection) { s.release = testDigest("b") },
		"report":  func(s *selection) { s.report = testDigest("c") },
		"suite":   func(s *selection) { s.suite = testDigest("d") },
		"variant": func(s *selection) { s.variant = "another-variant" },
		"record":  func(s *selection) { s.record = "other-record" },
		"scope":   func(s *selection) { s.scope = domain.WorkloadRecreate },
		"effect":  func(s *selection) { s.effect = domain.Contain },
	} {
		t.Run(name, func(t *testing.T) {
			proof := &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: compatibleFixture(req, r.facts)}
			change(&proof.selection)
			input := req
			input.proof = proof
			if got, rejected := checkCapabilityProof(input, r); rejected != CapabilitiesUntrusted || got.State == capabilities.Supported {
				t.Fatalf("different %s matched: %s %+v", name, rejected, got)
			}
		})
	}
}

func TestTupleProofDoesNotCrossWorkloadsOrRosters(t *testing.T) {
	spec, req, report := syntheticManifest()
	r, rejection := requirements(spec, req, report)
	if rejection != "" {
		t.Fatal(rejection)
	}
	p := &capabilityProof{selection: r.selection, measured: measuredFixture(), snapshot: compatibleFixture(req, r.facts)}
	req.proof = p
	if got, rejected := checkCapabilityProof(req, r); rejected != "" || got.State != capabilities.Supported {
		t.Fatalf("test-only proof should match its context: %+v %s", got, rejected)
	}
	for name, change := range map[string]func(*Request){
		"same node different pod":        func(r *Request) { r.Target.PodUID = "replacement-pod" },
		"same pod different container":   func(r *Request) { r.Target.ContainerID = "replacement-container" },
		"same workload different roster": func(r *Request) { r.RosterDigest = testDigest("f") },
	} {
		t.Run(name, func(t *testing.T) {
			other := req
			change(&other)
			otherRequirements, rejected := requirements(spec, other, report)
			if rejected != "" {
				t.Fatal(rejected)
			}
			if got, rejected := checkCapabilityProof(other, otherRequirements); rejected != CapabilitiesUntrusted || got.State == capabilities.Supported {
				t.Fatalf("replayed target proof accepted: %+v %s", got, rejected)
			}
		})
	}
}

func compatibleFixture(req Request, facts []capabilities.FactID) capabilities.CapabilitySnapshot {
	snapshot := capabilities.CapabilitySnapshot{
		Target: capabilities.NodeIdentity{ClusterUID: req.Target.ClusterUID, NodeUID: req.Target.NodeUID, BootID: req.Target.BootID},
		Build:  req.Build, IssuedAt: req.At.Add(-time.Second), ExpiresAt: req.At.Add(time.Second),
		Profiles: []capabilities.ProfileEvidence{{Scope: req.Scope, Effect: req.Effect}},
	}
	for _, id := range facts {
		snapshot.Profiles[0].Facts = append(snapshot.Profiles[0].Facts, capabilities.CapabilityFact{
			ID: id, State: capabilities.Supported, EvidenceDigest: testDigest("e"),
		})
	}
	return snapshot
}

func TestApplicabilityProjectionRecognizesLiteralJSONConditions(t *testing.T) {
	const input = `{
	  "status":"AFFECTED",
	  "unknownPolicy":"REJECT_ENFORCEMENT",
	  "assessment":"Synthetic offline accounting fixture; no workload classification.",
	  "advisoryIds":["VETOMESH-INERT-FIXTURE"],
	  "cveIds":[],"productIdentifiers":[],"preconditions":[],"exclusions":[],
	  "knownContradictions":[],"existingDangerousObjects":[],"productMatchers":[]
	}`
	for _, tt := range []struct {
		input string
		want  bool
	}{
		{input, true},
		{strings.Replace(input, `"cveIds":[]`, `"cveIds":["CVE-2000-0001"]`, 1), false},
		{strings.Replace(input, `"preconditions":[]`, `"preconditions":null`, 1), false},
		{strings.Replace(input, `"exclusions":[]`, `"exclusions":["inert lab only"]`, 1), false},
	} {
		var got applicability
		if err := json.Unmarshal([]byte(tt.input), &got); err != nil {
			t.Fatal(err)
		}
		if got.inert() != tt.want {
			t.Fatalf("applicability projection with input %s: got %t, want %t", tt.input, got.inert(), tt.want)
		}
	}
}
