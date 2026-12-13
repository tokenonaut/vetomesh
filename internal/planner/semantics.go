package planner

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

type scenarioProjection struct {
	Spec scenarioSpec
}

type scenarioSpec struct {
	SpecVersion, PluginABIVersion string
	Mode, LocalValidation         string
	EvidenceMaturity              domain.EvidenceMaturity
	Enabled, DesignOnly           bool
	AdaptationScope               domain.AdaptationScope
	RequiresRestart               bool
	Applicability                 applicability
	LogicalIR                     logicalIR
	Coverage                      coverage
	Artifacts                     []artifact
	Variants                      []variant
	Compatibility                 []compatibilityRecord
}

type logicalIR struct {
	Version, TargetBinding, Operation string
	Effect                            domain.Effect
	Predicates                        []json.RawMessage
	Boundary                          struct {
		Phase                  string
		PreBoundarySideEffects []string
	}
}

const (
	fixtureOperation  = "vetomesh.fixture.observe"
	fixturePrototype  = "void fixture_event(void)"
	fixtureAdvisory   = "VETOMESH-INERT-FIXTURE"
	fixtureAssessment = "Synthetic offline accounting fixture; no workload classification."
)

type applicability struct {
	Status, UnknownPolicy, Assessment                                  string
	CVEIDs, AdvisoryIDs, ProductIdentifiers, Preconditions, Exclusions []string
	KnownContradictions, ExistingDangerousObjects                      []string
	ProductMatchers                                                    []json.RawMessage
}

const nodeOperation = "syscalls.sys_enter_getpid"
const nodeHook = "syscalls/sys_enter_getpid"
const nodePrototype = "syscalls/sys_enter_getpid (no arguments)"
const nodeAdvisory = "VETOMESH-VM37-OBSERVATION"
const nodeAssessment = "Observe getpid on the enrolled vm37 workload."
const workerAdvisory = "VETOMESH-ENROLLED-WORKER-OBSERVATION"
const workerAssessment = "Observe getpid on the enrolled worker workload."

func (a applicability) inert() bool { return a.observation(fixtureAdvisory, fixtureAssessment) }
func (a applicability) observation(advisory, assessment string) bool {
	return a.Status == "AFFECTED" && a.UnknownPolicy == "REJECT_ENFORCEMENT" && a.Assessment == assessment &&
		len(a.AdvisoryIDs) == 1 && a.AdvisoryIDs[0] == advisory && empty(a.CVEIDs) && empty(a.ProductIdentifiers) &&
		empty(a.Preconditions) && empty(a.Exclusions) && empty(a.KnownContradictions) && empty(a.ExistingDangerousObjects) && empty(a.ProductMatchers)
}

func empty[T any](items []T) bool { return items != nil && len(items) == 0 }

type routeAssessment struct {
	Status  string
	HookIDs []string
}

type coverage struct {
	Claim  string
	Routes []struct {
		ID, RouteClass string
		Assessment     routeAssessment
	}
	ExistingFileDescriptors routeAssessment
	ExcludedRouteIDs        []string
}

func (c coverage) nodeObservation() bool {
	if len(c.Routes) != 1 || !empty(c.ExcludedRouteIDs) {
		return false
	}
	route := c.Routes[0]
	return route.ID == "sys-enter-getpid" && route.RouteClass == "NEW_OPERATION" &&
		route.Assessment.Status == "COVERED" && slices.Equal(route.Assessment.HookIDs, []string{route.ID}) &&
		c.ExistingFileDescriptors.Status == "NOT_APPLICABLE" && empty(c.ExistingFileDescriptors.HookIDs)
}

type artifact struct {
	ID, Role, Digest string
	SizeBytes        uint64
}

type variant struct {
	ID, BackendID, AdapterID string
	NativePayloadArtifactID  string
	RequiredCapabilities     []string
	SideEffects              []string
	Hooks                    []hook
	Privileges               privileges
}

// The first slice accounts only for an unprivileged adapter. Explicit extra
// permissions remain an unsupported semantic, even if structurally valid.
type privileges struct {
	TrustTier, ExecutionModel, PermissionProfileRef string
	HostAccess, NetworkAccess                       string
	ArbitraryShell, ArbitraryHostPaths              bool
	LinuxCapabilities, BrokerOperations             []string
	KubernetesOperations                            []json.RawMessage
}

func (p privileges) supported() bool {
	return p.TrustTier == "T1_UNPRIVILEGED" && p.ExecutionModel == "OUT_OF_PROCESS_GRPC" &&
		identifier(p.PermissionProfileRef) && p.HostAccess == "NONE" && p.NetworkAccess == "BROKER_ONLY" &&
		!p.ArbitraryShell && !p.ArbitraryHostPaths && len(p.LinuxCapabilities) == 0 &&
		len(p.BrokerOperations) == 0 && len(p.KubernetesOperations) == 0
}

type hook struct {
	ID, Kind, AttachType, HookReturnType, Phase, Name, Prototype string
	CanDeny                                                      bool
	ReturnSemantics                                              hookReturn
}

type hookReturn struct {
	Convention, SuccessValue, DenialValue string
	PreservesPriorDeny, UsesSetRetval     bool
}

type compatibilityRecord struct {
	ID, VariantID, LocalValidation string
	AdaptationScope                domain.AdaptationScope
	TestedAt                       *time.Time
	TestSuiteDigest                string
	TestReportArtifactIDs          []string
	Tuple                          map[string]tupleFact
}

type tupleFact struct {
	State  string
	Value  json.RawMessage
	Reason string
}

// selection pins a compatibility evaluation to one signed record and one
// requested instance. It contains values only and conveys no provenance.
type selection struct {
	release, variant, record, suite, report, roster string
	target                                          inventory.TargetKey
	build                                           capabilities.BuildFingerprint
	effect                                          domain.Effect
	scope                                           domain.AdaptationScope
}

type signedRequirements struct {
	selection  selection
	dimensions capabilities.CompatibilityDimensions
	facts      []capabilities.FactID
}

func requirements(spec scenarioSpec, req Request, reportDigest string) (*signedRequirements, Rejection) {
	operation, prototype := fixtureOperation, fixturePrototype
	permissionProfile := "vm37-observe"
	applicable := spec.Applicability.inert()
	if req.nodeOwner != "" {
		operation, prototype = nodeOperation, nodePrototype
		advisory, assessment := nodeAdvisory, nodeAssessment
		if req.worker {
			advisory, assessment, permissionProfile = workerAdvisory, workerAssessment, "enrolled-worker-observe"
		}
		applicable = spec.Applicability.observation(advisory, assessment) && spec.Coverage.nodeObservation()
	}
	if spec.SpecVersion != "0.1.0" || spec.PluginABIVersion != "v1alpha1" || spec.LogicalIR.Version != "v1alpha1" ||
		!spec.Enabled || spec.DesignOnly || spec.LocalValidation != "PASSED" || !applicable ||
		spec.LogicalIR.TargetBinding != "EXPLICIT_INSTANCE_BINDING" || len(spec.LogicalIR.Predicates) != 0 ||
		spec.EvidenceMaturity.Validate() != nil || spec.EvidenceMaturity == domain.EvidenceUnknown || spec.EvidenceMaturity == domain.DesignOnly {
		return nil, UnsupportedSemantics
	}
	if spec.LogicalIR.Effect != req.Effect || spec.AdaptationScope != req.Scope {
		return nil, EffectOrScopeMismatch
	}
	if req.Scope != domain.NodeRuntime || req.Effect != domain.Observe ||
		spec.Mode != "AUDIT" || spec.RequiresRestart ||
		spec.LogicalIR.Operation != operation || spec.LogicalIR.Boundary.Phase != "NOT_APPLICABLE" ||
		!empty(spec.LogicalIR.Boundary.PreBoundarySideEffects) ||
		spec.Coverage.Claim != "OBSERVATION_ONLY" {
		return nil, UnsupportedSemantics
	}

	v, r, ok := selectVariant(spec, req)
	if !ok || !digest(reportDigest) || !matchesAttestedReport(spec.Artifacts, spec.Compatibility, r, reportDigest, req.At) {
		return nil, UnqualifiedVariant
	}
	if v.BackendID != "tetragon" || v.AdapterID != "vetomesh.adapter.tetragon" ||
		!v.Privileges.supported() || !empty(v.SideEffects) {
		return nil, UnsupportedSemantics
	}
	dimensions, ok := readDimensions(r.Tuple)
	if !ok || dimensions.BackendName != v.BackendID || !matchesBuild(r.Tuple, req.Build) ||
		!matchesArtifact(spec.Artifacts, v.NativePayloadArtifactID, "NATIVE_POLICY", req.Build.NativePayloadDigest) {
		return nil, BuildMismatch
	}
	if req.worker && (dimensions.StartupGate != "none" || !slices.Equal(dimensions.PersistentPolicyCapabilities, []string{"none"})) {
		return nil, UnsupportedSemantics
	}
	if req.nodeOwner != "" && (v.Privileges.PermissionProfileRef != permissionProfile || len(v.Hooks) != 1 || v.Hooks[0].ID != "sys-enter-getpid") {
		return nil, UnsupportedSemantics
	}
	hookName := operation
	if req.nodeOwner != "" {
		hookName = nodeHook
	}
	facts, ok := requiredFacts(v, hookName, prototype)
	if !ok {
		return nil, UnsupportedSemantics
	}
	return &signedRequirements{
		selection: selection{release: req.ReleaseDigest, variant: v.ID, record: r.ID, suite: r.TestSuiteDigest,
			report: reportDigest, roster: req.RosterDigest, target: req.Target, build: req.Build,
			effect: req.Effect, scope: req.Scope},
		dimensions: dimensions, facts: facts,
	}, ""
}

func selectVariant(spec scenarioSpec, req Request) (v variant, r compatibilityRecord, ok bool) {
	for _, x := range spec.Variants {
		if x.ID == req.VariantID {
			if v.ID != "" {
				return variant{}, compatibilityRecord{}, false
			}
			v = x
		}
	}
	for _, x := range spec.Compatibility {
		if x.ID == req.CompatibilityID {
			if r.ID != "" {
				return variant{}, compatibilityRecord{}, false
			}
			r = x
		}
	}
	return v, r, v.ID != "" && r.ID != "" && r.VariantID == v.ID && r.AdaptationScope == req.Scope
}

func matchesAttestedReport(artifacts []artifact, records []compatibilityRecord, selected compatibilityRecord, attested string, now time.Time) bool {
	if selected.LocalValidation != "PASSED" || selected.TestedAt == nil || selected.TestedAt.IsZero() ||
		selected.TestedAt.After(now) || !digest(selected.TestSuiteDigest) {
		return false
	}
	linked := ""
	for _, record := range records {
		if record.LocalValidation != "PASSED" {
			continue
		}
		for _, id := range record.TestReportArtifactIDs {
			if matchesArtifact(artifacts, id, "TEST_REPORT", attested) {
				if linked != "" || !identifier(record.ID) {
					return false
				}
				linked = record.ID
				break
			}
		}
	}
	return linked != "" && linked == selected.ID
}

func matchesArtifact(artifacts []artifact, id, role, expected string) bool {
	if !identifier(id) || !digest(expected) {
		return false
	}
	found := false
	for _, a := range artifacts {
		if a.ID == id {
			if found || a.Role != role || a.Digest != expected {
				return false
			}
			found = true
		}
	}
	return found
}

func matchesBuild(tuple map[string]tupleFact, build capabilities.BuildFingerprint) bool {
	expected := map[string]string{
		"architecture": build.Architecture, "kernelRelease": build.KernelRelease,
		"kernelBuildId": build.KernelBuildID, "kernelConfigDigest": build.KernelConfigDigest,
		"btfDigest": build.BTFDigest, "cgroupVersion": build.CgroupMode,
		"provider": build.Provider, "providerMode": build.ProviderMode, "nodeOsImage": build.NodeImageDigest,
		"cniDataplaneMode":   build.CNIMode,
		"backendBuildDigest": build.BackendBuildDigest, "adapterDigest": build.AdapterDigest,
	}
	for _, input := range []struct{ name, version, combined string }{
		{"containerRuntimeName", "containerRuntimeVersion", build.RuntimeBuild},
		{"cniName", "cniVersion", build.CNIBuild},
	} {
		name, version, ok := strings.Cut(input.combined, "@")
		if !ok || name == "" || version == "" || strings.Contains(version, "@") {
			return false
		}
		expected[input.name], expected[input.version] = name, version
	}

	for name, wanted := range expected {
		value := tupleString(tuple[name])
		if value == "" || value != wanted {
			return false
		}
	}
	// readDimensions handles the seven remaining strings and two ordered lists.
	return len(tuple) == len(expected)+9
}

func tupleString(fact tupleFact) string {
	var value string
	if fact.State != "KNOWN" || fact.Reason != "" || json.Unmarshal(fact.Value, &value) != nil {
		return ""
	}
	return value
}

func readDimensions(tuple map[string]tupleFact) (capabilities.CompatibilityDimensions, bool) {
	d := capabilities.CompatibilityDimensions{
		KubernetesVersion: tupleString(tuple["kubernetesVersion"]), BackendName: tupleString(tuple["backendName"]),
		BackendVersion: tupleString(tuple["backendVersion"]), AdapterVersion: tupleString(tuple["adapterVersion"]),
		WorkloadImageDigest: tupleString(tuple["workloadImageDigest"]), ApplicationBuildID: tupleString(tuple["applicationBuildId"]),
		StartupGate: tupleString(tuple["startupGate"]), ActiveLSMChain: tupleList(tuple["activeLsmChain"]),
		PersistentPolicyCapabilities: tupleList(tuple["persistentPolicyCapabilities"]),
	}
	ok := d.KubernetesVersion != "" && d.BackendName != "" && d.BackendVersion != "" && d.AdapterVersion != "" &&
		digest(d.WorkloadImageDigest) && d.ApplicationBuildID != "" && d.StartupGate != "" &&
		len(d.ActiveLSMChain) != 0 && len(d.PersistentPolicyCapabilities) != 0
	return d, ok
}

func tupleList(fact tupleFact) []string {
	var values []string
	if fact.State != "KNOWN" || fact.Reason != "" || json.Unmarshal(fact.Value, &values) != nil {
		return nil
	}
	for _, s := range values {
		if s == "" {
			return nil
		}
	}
	return values
}

func requiredFacts(v variant, operation, prototype string) ([]capabilities.FactID, bool) {
	if len(v.Hooks) != 1 || !supportsHook(v.Hooks[0], operation, prototype) {
		return nil, false
	}
	facts := []capabilities.FactID{{Kind: capabilities.Hook, Name: v.Hooks[0].ID}}
	seen := make(map[capabilities.FactID]bool, len(v.RequiredCapabilities))
	for _, name := range v.RequiredCapabilities {
		fact, ok := capability(name)
		if !ok || seen[fact] {
			return nil, false
		}
		facts, seen[fact] = append(facts, fact), true
	}
	return facts, true
}

func capability(name string) (capabilities.FactID, bool) {
	prefix, value, ok := strings.Cut(name, ".")
	if !ok || !identifier(value) {
		return capabilities.FactID{}, false
	}
	var kind capabilities.FactKind
	switch prefix {
	case "active-lsm":
		kind = capabilities.ActiveLSM
	case "helper":
		kind = capabilities.Helper
	case "btf":
		kind = capabilities.BTF
	case "privilege":
		kind = capabilities.Privilege
	case "runtime":
		if strings.HasPrefix(value, "signed-tuple.") {
			return capabilities.FactID{}, false
		}
		kind = capabilities.Runtime
	case "cni":
		kind = capabilities.CNI
	case "persistence":
		kind = capabilities.Persistence
	default:
		return capabilities.FactID{}, false
	}
	return capabilities.FactID{Kind: kind, Name: value}, true
}

func supportsHook(h hook, operation, prototype string) bool {
	r := h.ReturnSemantics
	return identifier(h.ID) && h.Name == operation && h.Prototype == prototype &&
		h.Kind == "AUDIT_EVENT" && h.AttachType == "BACKEND_NATIVE" &&
		h.Phase == "NOT_APPLICABLE" && !h.CanDeny && h.HookReturnType == "VOID" &&
		r.PreservesPriorDeny && !r.UsesSetRetval &&
		r.Convention == "VOID_AUDIT" && r.SuccessValue == "NOT_APPLICABLE" && r.DenialValue == "NONE"
}
