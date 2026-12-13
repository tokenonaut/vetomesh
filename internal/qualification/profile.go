// Package qualification indexes offline, independently enrolled test evidence.
// Its results carry no activation or release-signing authority.
package qualification

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

const Version = "v1alpha1"

type Phase string

const (
	Implementation Phase = "IMPLEMENTATION"
	Integration    Phase = "INTEGRATION"
	Qualification  Phase = "QUALIFICATION"
)

var phases = [...]Phase{Implementation, Integration, Qualification}

type ProfileKind string

const (
	OfflineFixture ProfileKind = "OFFLINE_FIXTURE"
	LabCandidate   ProfileKind = "LAB_CANDIDATE"
)

// Scope is pinned by the verifier, independently of the evidence directory.
// The exact release, executing build, corpus and effect cannot be substituted.
type Scope struct {
	Version                string                               `json:"version"`
	ProfileID              string                               `json:"profileId"`
	Kind                   ProfileKind                          `json:"kind"`
	Repository             string                               `json:"repository"`
	ReleaseDigest          string                               `json:"releaseDigest"`
	ScenarioID             string                               `json:"scenarioId"`
	VariantID              string                               `json:"variantId"`
	Revision               string                               `json:"sourceRevision"`
	FixtureDigest          string                               `json:"fixtureDigest"`
	BenchmarkProfileDigest string                               `json:"benchmarkProfileDigest,omitempty"`
	Effect                 domain.Effect                        `json:"effect"`
	AdaptationScope        domain.AdaptationScope               `json:"adaptationScope"`
	Build                  capabilities.BuildFingerprint        `json:"build"`
	Dimensions             capabilities.CompatibilityDimensions `json:"dimensions"`
	NetworkAdapter         string                               `json:"networkAdapter,omitempty"`
	Exclusions             []Exclusion                          `json:"exclusions,omitempty"`
	Expansion              *Expansion                           `json:"expansion,omitempty"`
}

type Exclusion struct {
	CaseID string `json:"caseId"`
	Owner  string `json:"owner"`
	Reason string `json:"reason"`
}

type Expansion struct {
	PriorProfileDigest string `json:"priorProfileDigest"`
	PriorBuildDigest   string `json:"priorBuildDigest"`
}

type SourcePin struct {
	Phase                Phase  `json:"phase"`
	Key                  string `json:"publicKey"`
	EnvironmentID        string `json:"environmentId"`
	OperationsPlanDigest string `json:"operationsPlanDigest,omitempty"`
}

// Policy is an offline Ed25519 enrollment snapshot for this scope. Configure
// it separately from both the release trust policy and the evidence directory.
type Policy struct {
	Version   string      `json:"version"`
	NotBefore time.Time   `json:"notBefore"`
	NotAfter  time.Time   `json:"notAfter"`
	QAKey     string      `json:"qaPublicKey"`
	Sources   []SourcePin `json:"sources"`
}

type QualificationProfile struct {
	scope                             Scope
	digest, buildDigest, policyDigest string
	notBefore, notAfter               time.Time
	clock                             *profileClock
	keys                              map[Phase]credential
	environments                      map[Phase]string
	operationsPlans                   map[Phase]string
	qa                                credential
	designOnly                        bool
}

var revision = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)

type profileClock struct {
	mu          sync.Mutex
	now         func() time.Time
	elapsedFrom time.Time
	first, last time.Time
	rejected    error
}

func Open(layout string, scope Scope, policy Policy, now func() time.Time) (QualificationProfile, error) {
	if now == nil {
		return QualificationProfile{}, errors.New("trusted qualification clock is required")
	}
	started := time.Now()
	first := now().UTC()
	buildDigest, err := validateScope(scope)
	if err != nil {
		return QualificationProfile{}, err
	}
	if policy.Version != Version || !utc(first) || !utc(policy.NotBefore) || !utc(policy.NotAfter) ||
		first.Before(policy.NotBefore) || !first.Before(policy.NotAfter) || len(policy.Sources) > len(phases) {
		return QualificationProfile{}, errors.New("invalid or expired qualification enrollment")
	}
	qa, err := parseCredential(policy.QAKey)
	if err != nil {
		return QualificationProfile{}, fmt.Errorf("QA enrollment: %w", err)
	}
	keys := make(map[Phase]credential, len(policy.Sources))
	environments := make(map[Phase]string, len(policy.Sources))
	operationsPlans := make(map[Phase]string, len(policy.Sources))
	seen := map[string]bool{qa.id: true}
	for _, pin := range policy.Sources {
		key, err := parseCredential(pin.Key)
		if err != nil || !validPhase(pin.Phase) || !identifier(pin.EnvironmentID) || keys[pin.Phase].id != "" || seen[key.id] ||
			pin.OperationsPlanDigest != "" && !validDigest(pin.OperationsPlanDigest) {
			return QualificationProfile{}, errors.New("each evidence phase requires a distinct enrolled key separate from QA")
		}
		keys[pin.Phase], seen[key.id] = key, true
		environments[pin.Phase] = pin.EnvironmentID
		operationsPlans[pin.Phase] = pin.OperationsPlanDigest
	}
	designOnly, err := checkRelease(layout, scope)
	if err != nil {
		return QualificationProfile{}, err
	}
	scope = copyScope(scope)
	slices.SortFunc(scope.Exclusions, func(a, b Exclusion) int { return strings.Compare(a.CaseID, b.CaseID) })
	policy.Sources = slices.Clone(policy.Sources)
	slices.SortFunc(policy.Sources, func(a, b SourcePin) int { return strings.Compare(string(a.Phase), string(b.Phase)) })
	profile := QualificationProfile{
		scope: scope, digest: objectDigest(scope), buildDigest: buildDigest, policyDigest: objectDigest(policy),
		notBefore: policy.NotBefore, notAfter: policy.NotAfter, keys: keys,
		clock:        &profileClock{now: now, elapsedFrom: started, first: first, last: first},
		environments: environments, operationsPlans: operationsPlans, qa: qa, designOnly: designOnly,
	}
	if err := profile.checkCurrent(); err != nil {
		return QualificationProfile{}, err
	}
	return profile, nil
}

func (p QualificationProfile) current() (time.Time, error) {
	clock := p.clock
	if clock == nil {
		return time.Time{}, errors.New("trusted qualification clock is required")
	}
	clock.mu.Lock()
	defer clock.mu.Unlock()
	if clock.rejected != nil {
		return time.Time{}, clock.rejected
	}
	now := clock.now().UTC()
	switch {
	case now.IsZero() || now.Before(clock.last):
		clock.rejected = errors.New("qualification clock unavailable or moved backward")
	case !now.Before(p.notAfter) || !clock.first.Add(time.Since(clock.elapsedFrom)).Before(p.notAfter):
		clock.rejected = errors.New("qualification enrollment expired")
	default:
		clock.last = now
	}
	return now, clock.rejected
}

func (p QualificationProfile) checkCurrent() error {
	_, err := p.current()
	return err
}

func validateScope(s Scope) (string, error) {
	if s.Version != Version || !identifier(s.ProfileID) || !identifier(s.ScenarioID) || !identifier(s.VariantID) ||
		(s.Kind != OfflineFixture && s.Kind != LabCandidate) ||
		!revision.MatchString(s.Revision) || s.Effect.Validate() != nil || s.AdaptationScope.Validate() != nil ||
		!validDigest(s.ReleaseDigest) || !validDigest(s.FixtureDigest) || !s.Build.Valid() || !validDimensions(s.Dimensions) {
		return "", errors.New("qualification scope requires an immutable release, scenario, variant, effect, corpus and exact build")
	}
	if s.Kind == LabCandidate && !exactLabTuple(s.Build, s.Dimensions) {
		return "", errors.New("lab qualification requires exact build and dimension values without wildcards")
	}
	if _, err := location.Parse(s.Repository); err != nil {
		return "", err
	}
	if s.BenchmarkProfileDigest != "" && !validDigest(s.BenchmarkProfileDigest) {
		return "", errors.New("benchmark profile must name the SHA-256 of the original profile file")
	}
	if s.NetworkAdapter != "" && (!identifier(s.NetworkAdapter) || s.Effect != domain.Contain) {
		return "", errors.New("network response scope requires an exact adapter and the CONTAIN effect")
	}
	if len(s.Exclusions) > 3 {
		return "", errors.New("too many qualification exclusions")
	}
	seen := make(map[string]bool)
	for _, x := range s.Exclusions {
		if !s.canExclude(x.CaseID) || !identifier(x.Owner) || !text(x.Reason) || seen[x.CaseID] {
			return "", errors.New("invalid case exclusion or missing approved owner and reason")
		}
		seen[x.CaseID] = true
	}
	build := objectDigest(struct {
		Build      capabilities.BuildFingerprint
		Dimensions capabilities.CompatibilityDimensions
	}{s.Build, s.Dimensions})
	if x := s.Expansion; x != nil && (!validDigest(x.PriorProfileDigest) || !validDigest(x.PriorBuildDigest) || x.PriorBuildDigest == build) {
		return "", errors.New("expansion requires a pinned prior profile and a different exact build")
	}
	return build, nil
}

func exactLabTuple(b capabilities.BuildFingerprint, d capabilities.CompatibilityDimensions) bool {
	for _, value := range []string{
		b.Provider, b.ProviderMode, b.Architecture, b.KernelRelease, b.KernelBuildID,
		b.RuntimeBuild, b.CgroupMode, b.CNIBuild, b.CNIMode,
		d.KubernetesVersion, d.BackendName, d.BackendVersion, d.AdapterVersion, d.ApplicationBuildID, d.StartupGate,
	} {
		if strings.ContainsAny(value, "*?") {
			return false
		}
	}
	// Scope validates all digest fields and both dimension identifier lists.
	return true
}

func validDimensions(d capabilities.CompatibilityDimensions) bool {
	if !validDigest(d.WorkloadImageDigest) || d.ActiveLSMChain == nil || d.PersistentPolicyCapabilities == nil {
		return false
	}
	for _, value := range []string{d.KubernetesVersion, d.BackendName, d.BackendVersion, d.AdapterVersion, d.ApplicationBuildID, d.StartupGate} {
		if value == "" || len(value) > 256 || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return false
		}
	}
	for _, values := range [][]string{d.ActiveLSMChain, d.PersistentPolicyCapabilities} {
		seen := make(map[string]bool)
		if len(values) > 64 {
			return false
		}
		for _, v := range values {
			if !identifier(v) || seen[v] {
				return false
			}
			seen[v] = true
		}
	}
	return true
}

func checkRelease(layout string, s Scope) (bool, error) {
	release, err := oci.Read(layout, s.ReleaseDigest)
	if err != nil {
		return false, fmt.Errorf("qualification release: %w", err)
	}
	var manifest struct {
		Metadata struct{ Name string }
		Spec     struct {
			DesignOnly      bool
			AdaptationScope domain.AdaptationScope
			LogicalIR       struct{ Effect domain.Effect }
			Variants        []struct{ ID, BackendID, NativePayloadArtifactID string }
			Artifacts       []struct{ ID, Digest, Role string }
		}
	}
	if err := json.Unmarshal(release.Scenario.JSON(), &manifest); err != nil {
		return false, errors.New("could not read qualification release identity")
	}
	spec := manifest.Spec
	if manifest.Metadata.Name != s.ScenarioID || spec.AdaptationScope != s.AdaptationScope || spec.LogicalIR.Effect != s.Effect {
		return false, errors.New("qualification scope differs from the release scenario, effect or adaptation scope")
	}
	for _, variant := range spec.Variants {
		if variant.ID != s.VariantID || variant.BackendID != s.Dimensions.BackendName {
			continue
		}
		if spec.DesignOnly && variant.NativePayloadArtifactID == "" {
			return true, nil
		}
		for _, artifact := range spec.Artifacts {
			if artifact.ID == variant.NativePayloadArtifactID && artifact.Role == "NATIVE_POLICY" && artifact.Digest == s.Build.NativePayloadDigest {
				return spec.DesignOnly, nil
			}
		}
	}
	return false, errors.New("qualification variant, backend or native payload differs from the release")
}

func copyScope(s Scope) Scope {
	s.Dimensions.ActiveLSMChain = slices.Clone(s.Dimensions.ActiveLSMChain)
	s.Dimensions.PersistentPolicyCapabilities = slices.Clone(s.Dimensions.PersistentPolicyCapabilities)
	s.Exclusions = slices.Clone(s.Exclusions)
	if s.Expansion != nil {
		value := *s.Expansion
		s.Expansion = &value
	}
	return s
}

func (s Scope) denial() bool {
	return s.Effect == domain.DenyOperation || s.Effect == domain.DenyPrerequisite
}

func (s Scope) canExclude(id string) bool {
	switch id {
	case "P0-04":
		return !s.denial()
	case "P0-05":
		return !s.denial() && s.Effect != domain.Contain
	case "P0-13":
		return s.NetworkAdapter == ""
	default:
		return false
	}
}

func utc(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

func identifier(s string) bool { return scenario.ValidateDefinition("Identifier", s) == nil }

func text(s string) bool {
	return len(s) <= 512 && strings.TrimSpace(s) != "" && !strings.ContainsFunc(s, unicode.IsControl)
}
