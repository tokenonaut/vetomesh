// Package capabilities measures local Linux host facts and compares exact
// capability profiles. The local diagnostic and offline comparisons are unsigned.
package capabilities

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

type State string

const (
	Supported   State = "SUPPORTED"
	Unsupported State = "UNSUPPORTED"
	Unknown     State = "UNKNOWN"
)

type FactKind string

const (
	ConfiguredLSM FactKind = "CONFIGURED_LSM"
	ActiveLSM     FactKind = "ACTIVE_LSM"
	Hook          FactKind = "HOOK"
	Helper        FactKind = "HELPER"
	BTF           FactKind = "BTF"
	Privilege     FactKind = "PRIVILEGE"
	Runtime       FactKind = "RUNTIME"
	CNI           FactKind = "CNI"
	Persistence   FactKind = "PERSISTENCE"
)

// FactID names one observation with closed semantics. Configuration does not
// prove activation; for example, CONFIGURED_LSM and ACTIVE_LSM differ.
type FactID struct {
	Kind FactKind
	Name string
}

type CapabilityFact struct {
	ID             FactID
	State          State
	EvidenceDigest string
}

// NodeIdentity ensures evidence cannot cross cluster, node, or boot boundaries.
type NodeIdentity struct {
	ClusterUID string
	NodeUID    string
	BootID     string
}

// BuildFingerprint is the exact platform and tested artifact tuple. All fields
// are mandatory and compared with no inheritance, ranges, or wildcards.
type BuildFingerprint struct {
	Provider, ProviderMode, Architecture             string
	NodeImageDigest                                  string
	KernelRelease, KernelBuildID, KernelConfigDigest string
	BTFDigest                                        string
	RuntimeBuild, CgroupMode, CNIBuild, CNIMode      string
	BackendBuildDigest, AdapterDigest                string
	CompilerDigest, NativePayloadDigest              string
}

type ProfileEvidence struct {
	Scope  domain.AdaptationScope
	Effect domain.Effect
	Facts  []CapabilityFact
}

// CapabilitySnapshot is prepared input, not a certificate. A downstream trust
// boundary must authenticate the evidence before using it outside fixtures.
type CapabilitySnapshot struct {
	Target              NodeIdentity
	Build               BuildFingerprint
	IssuedAt, ExpiresAt time.Time
	Profiles            []ProfileEvidence
}

type ProbeRequest struct {
	Target NodeIdentity
	Build  BuildFingerprint
}

// Probe is an injected observation source. This package implements only fixtures.
type Probe interface {
	Probe(context.Context, ProbeRequest) (CapabilitySnapshot, error)
}

type FixtureProbe struct {
	snapshots map[ProbeRequest]CapabilitySnapshot
}

var (
	ErrInvalidFixture  = errors.New("invalid or duplicate capability fixture")
	ErrFixtureNotFound = errors.New("no exact capability fixture")
	ErrInvalidRequest  = errors.New("invalid capability probe request")
)

const maxEntries = 4096

// NewFixtureProbe takes independent copies of bounded synthetic snapshots.
func NewFixtureProbe(fixtures ...CapabilitySnapshot) (*FixtureProbe, error) {
	if len(fixtures) == 0 || len(fixtures) > maxEntries {
		return nil, ErrInvalidFixture
	}
	p := &FixtureProbe{snapshots: make(map[ProbeRequest]CapabilitySnapshot, len(fixtures))}
	for _, fixture := range fixtures {
		key := ProbeRequest{Target: fixture.Target, Build: fixture.Build}
		if !fixture.Valid() {
			return nil, ErrInvalidFixture
		}
		if _, ok := p.snapshots[key]; ok {
			return nil, ErrInvalidFixture
		}
		p.snapshots[key] = cloneSnapshot(fixture)
	}
	return p, nil
}

func (p *FixtureProbe) Probe(ctx context.Context, req ProbeRequest) (CapabilitySnapshot, error) {
	if ctx == nil || !req.Target.valid() || !req.Build.Valid() {
		return CapabilitySnapshot{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return CapabilitySnapshot{}, err
	}
	if p != nil {
		if fixture, ok := p.snapshots[req]; ok {
			return cloneSnapshot(fixture), nil
		}
	}
	return CapabilitySnapshot{}, ErrFixtureNotFound
}

type CandidateRequirements struct {
	Target        NodeIdentity
	Build         BuildFingerprint
	At            time.Time
	Scope         domain.AdaptationScope
	Effect        domain.Effect
	RequiredFacts []FactID
}

type Reason string

const (
	Matched             Reason = "MATCHED"
	InvalidEvidence     Reason = "INVALID_EVIDENCE"
	InvalidRequirements Reason = "INVALID_REQUIREMENTS"
	DifferentTarget     Reason = "DIFFERENT_TARGET"
	DifferentBuild      Reason = "DIFFERENT_BUILD"
	FutureEvidence      Reason = "FUTURE_EVIDENCE"
	ExpiredEvidence     Reason = "EXPIRED_EVIDENCE"
	ProfileNotObserved  Reason = "PROFILE_NOT_OBSERVED"
	FactNotObserved     Reason = "FACT_NOT_OBSERVED"
	FactUnknown         Reason = "FACT_UNKNOWN"
	FactUnsupported     Reason = "FACT_UNSUPPORTED"
)

type CompatibilityResult struct {
	State  State
	Reason Reason
	Fact   FactID
}

// CheckCompatibility matches one exact profile and all its requested facts.
// Supported signifies only that the supplied bounded evidence matched.
func CheckCompatibility(snapshot CapabilitySnapshot, req CandidateRequirements) CompatibilityResult {
	if !validRequirements(req) {
		return CompatibilityResult{State: Unknown, Reason: InvalidRequirements}
	}
	switch {
	case !snapshot.Valid():
		return CompatibilityResult{State: Unknown, Reason: InvalidEvidence}
	case snapshot.Target != req.Target:
		return CompatibilityResult{State: Unknown, Reason: DifferentTarget}
	case snapshot.Build != req.Build:
		return CompatibilityResult{State: Unknown, Reason: DifferentBuild}
	case req.At.Before(snapshot.IssuedAt):
		return CompatibilityResult{State: Unknown, Reason: FutureEvidence}
	case !req.At.Before(snapshot.ExpiresAt):
		return CompatibilityResult{State: Unknown, Reason: ExpiredEvidence}
	}
	for _, profile := range snapshot.Profiles {
		if profile.Scope != req.Scope || profile.Effect != req.Effect {
			continue
		}
		states := make(map[FactID]State, len(profile.Facts))
		for _, fact := range profile.Facts {
			states[fact.ID] = fact.State
		}
		for _, id := range req.RequiredFacts {
			switch states[id] {
			case Supported:
				continue
			case Unsupported:
				return CompatibilityResult{State: Unsupported, Reason: FactUnsupported, Fact: id}
			case Unknown:
				return CompatibilityResult{State: Unknown, Reason: FactUnknown, Fact: id}
			default:
				return CompatibilityResult{State: Unknown, Reason: FactNotObserved, Fact: id}
			}
		}
		return CompatibilityResult{State: Supported, Reason: Matched}
	}
	return CompatibilityResult{State: Unknown, Reason: ProfileNotObserved}
}

func validRequirements(req CandidateRequirements) bool {
	if !req.Target.valid() || !req.Build.Valid() || req.At.IsZero() ||
		req.Scope.Validate() != nil || req.Effect.Validate() != nil ||
		len(req.RequiredFacts) == 0 || len(req.RequiredFacts) > maxEntries {
		return false
	}
	facts := make(map[FactID]bool, len(req.RequiredFacts))
	for _, id := range req.RequiredFacts {
		if !id.valid() || facts[id] {
			return false
		}
		facts[id] = true
	}
	if req.Effect == domain.DenyOperation || req.Effect == domain.DenyPrerequisite {
		hook := false
		for id := range facts {
			hook = hook || id.Kind == Hook
			if id.Kind == ConfiguredLSM && !facts[FactID{Kind: ActiveLSM, Name: id.Name}] {
				return false
			}
		}
		return hook
	}
	return true
}

// Valid checks the structure of the measured data. It grants no provenance.
func (s CapabilitySnapshot) Valid() bool {
	if !s.Target.valid() || !s.Build.Valid() || s.IssuedAt.IsZero() ||
		!s.IssuedAt.Before(s.ExpiresAt) || len(s.Profiles) == 0 || len(s.Profiles) > maxEntries {
		return false
	}
	type profileKey struct {
		scope  domain.AdaptationScope
		effect domain.Effect
	}
	profiles := make(map[profileKey]bool, len(s.Profiles))
	budget := maxEntries
	for _, p := range s.Profiles {
		key := profileKey{p.Scope, p.Effect}
		if p.Scope.Validate() != nil || p.Effect.Validate() != nil || profiles[key] ||
			len(p.Facts) == 0 || len(p.Facts) > budget {
			return false
		}
		budget -= len(p.Facts)
		profiles[key] = true
		facts := make(map[FactID]bool, len(p.Facts))
		for _, f := range p.Facts {
			if !f.ID.valid() || facts[f.ID] || !f.valid() {
				return false
			}
			facts[f.ID] = true
		}
	}
	return true
}

func cloneSnapshot(s CapabilitySnapshot) CapabilitySnapshot {
	s.Profiles = append([]ProfileEvidence(nil), s.Profiles...)
	for i := range s.Profiles {
		s.Profiles[i].Facts = append([]CapabilityFact(nil), s.Profiles[i].Facts...)
	}
	return s
}

func (n NodeIdentity) valid() bool {
	return token(n.ClusterUID) && token(n.NodeUID) && token(n.BootID)
}

// Valid checks that every required build component has its expected format.
func (b BuildFingerprint) Valid() bool {
	for _, value := range []string{
		b.Provider, b.ProviderMode, b.Architecture, b.KernelRelease, b.KernelBuildID,
		b.RuntimeBuild, b.CgroupMode, b.CNIBuild, b.CNIMode,
	} {
		if !token(value) {
			return false
		}
	}
	for _, value := range []string{
		b.NodeImageDigest, b.KernelConfigDigest, b.BTFDigest, b.BackendBuildDigest,
		b.AdapterDigest, b.CompilerDigest, b.NativePayloadDigest,
	} {
		if !sha256Digest(value) {
			return false
		}
	}
	return true
}

func (id FactID) valid() bool {
	switch id.Kind {
	case ConfiguredLSM, ActiveLSM, Hook, Helper, BTF, Privilege, Runtime, CNI, Persistence:
		return token(id.Name)
	default:
		return false
	}
}

func (f CapabilityFact) valid() bool {
	switch f.State {
	case Supported:
		return sha256Digest(f.EvidenceDigest)
	case Unsupported, Unknown:
		return f.EvidenceDigest == "" || sha256Digest(f.EvidenceDigest)
	default:
		return false
	}
}

func token(s string) bool {
	return len(s) > 0 && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func sha256Digest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hex) != 64 {
		return false
	}
	for _, c := range hex {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
