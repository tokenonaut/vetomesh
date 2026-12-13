// Package planner provides diagnostic preflight and compiles the installed
// observation profiles. Authorization and attachment belong to other owners.
package planner

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/roster"
)

type Request struct {
	Release                     domain.VerifiedBundle
	ReleaseDigest, RosterDigest string
	Roster                      *roster.Result
	Target                      inventory.TargetKey
	VariantID, CompatibilityID  string
	Effect                      domain.Effect
	Scope                       domain.AdaptationScope
	Build                       capabilities.BuildFingerprint
	proof                       *capabilityProof
	nodeOwner                   string
	worker                      bool
	// Deprecated: Evaluate samples process time. Its caller cannot set the clock.
	At time.Time
}

type Rejection string

const (
	InvalidRequest           Rejection = "INVALID_REQUEST"
	InvalidRelease           Rejection = "INVALID_RELEASE"
	ReleaseDigestMismatch    Rejection = "RELEASE_DIGEST_MISMATCH"
	ReleaseNotCurrent        Rejection = "RELEASE_NOT_CURRENT"
	InvalidRoster            Rejection = "INVALID_ROSTER"
	RosterDigestMismatch     Rejection = "ROSTER_DIGEST_MISMATCH"
	RosterNotCurrent         Rejection = "ROSTER_NOT_CURRENT"
	TargetNotInRoster        Rejection = "TARGET_NOT_IN_ROSTER"
	UnsupportedSemantics     Rejection = "UNSUPPORTED_SEMANTICS"
	EffectOrScopeMismatch    Rejection = "EFFECT_OR_SCOPE_MISMATCH"
	UnqualifiedVariant       Rejection = "UNQUALIFIED_VARIANT"
	BuildMismatch            Rejection = "BUILD_MISMATCH"
	CapabilitiesNotConfirmed Rejection = "CAPABILITIES_NOT_CONFIRMED"
	CapabilitiesUntrusted    Rejection = "CAPABILITIES_UNTRUSTED"
)

// Only the installed diagnostic publisher issues this private binding.
type capabilityProof struct {
	selection selection
	measured  capabilities.CompatibilityDimensions
	snapshot  capabilities.CapabilitySnapshot
}

// Candidate is a point-in-time accounting diagnostic, not an admission token.
// No caller may use it as runtime authorization.
type Candidate struct {
	ReleaseDigest, RosterDigest                          string
	Target                                               inventory.TargetKey
	VariantID, CompatibilityID                           string
	Effect                                               domain.Effect
	Scope                                                domain.AdaptationScope
	Build                                                capabilities.BuildFingerprint
	EvaluatedAt                                          time.Time
	PublicationRevision                                  uint64
	PolicyRevision, RosterRevision, CapabilityGeneration uint64
	CapabilityDigest                                     [32]byte
}

type Result struct {
	Candidate     *Candidate
	Rejection     Rejection
	Compatibility capabilities.CompatibilityResult
}

// Evaluate is the unprivileged rejection-only entry point.
func Evaluate(req Request) Result {
	req.At = time.Now().UTC()
	if !digest(req.ReleaseDigest) || !digest(req.RosterDigest) ||
		req.At.IsZero() || req.At.UnixMilli() <= 0 ||
		req.Scope.Validate() != nil || req.Effect.Validate() != nil ||
		!identifier(req.VariantID) || !identifier(req.CompatibilityID) || !workload(req.Target) {
		return Result{Rejection: InvalidRequest}
	}
	ref := req.Release.Reference()
	switch {
	case ref == nil || !digest(ref.GetDigest()):
		return Result{Rejection: InvalidRelease}
	case ref.GetDigest() != req.ReleaseDigest:
		return Result{Rejection: ReleaseDigestMismatch}
	case !req.Release.CurrentAt(req.At):
		return Result{Rejection: ReleaseNotCurrent}
	}
	if rejected := checkRoster(req); rejected != "" {
		return Result{Rejection: rejected}
	}
	var signed scenarioProjection
	// T02 verified the underlying canonical ScenarioBundle. Decode its copied
	// immutable bytes only; never re-read configuration or a mutable OCI layer.
	if err := json.Unmarshal(req.Release.ScenarioJSON(), &signed); err != nil {
		return Result{Rejection: InvalidRelease}
	}
	required, rejection := requirements(signed.Spec, req, req.Release.Evidence().EvidenceDigest)
	if rejection != "" {
		return Result{Rejection: rejection}
	}
	match, rejection := checkCapabilityProof(req, required)
	if rejection != "" {
		return Result{Rejection: rejection, Compatibility: match}
	}
	return Result{Candidate: &Candidate{
		ReleaseDigest: req.ReleaseDigest, RosterDigest: req.RosterDigest, Target: req.Target,
		VariantID: req.VariantID, CompatibilityID: req.CompatibilityID, Effect: req.Effect,
		Scope: req.Scope, Build: req.Build, EvaluatedAt: req.At,
	}, Compatibility: match}
}

func checkRoster(req Request) Rejection {
	return checkRosterSlot(req, "")
}

func checkRosterSlot(req Request, slot string) Rejection {
	r := req.Roster
	if r == nil || !digest(r.Digest()) || !r.AccountingReady() {
		return InvalidRoster
	}
	if r.Digest() != req.RosterDigest {
		return RosterDigestMismatch
	}
	now := req.At.UnixMilli()
	if now <= 0 || r.EvaluatedAt() == 0 || uint64(now) < r.EvaluatedAt() || uint64(now) >= r.ExpiresAt() {
		return RosterNotCurrent
	}
	found := false
	for _, member := range r.Members() {
		if !member.Resolved || !workload(member.RuntimeKey) {
			return InvalidRoster
		}
		if member.RuntimeKey == req.Target {
			if found || slot != "" && member.Expected.Slot != slot {
				return InvalidRoster
			}
			found = true
		}
	}
	if !found {
		return TargetNotInRoster
	}
	return ""
}

func checkCapabilityProof(req Request, required *signedRequirements) (capabilities.CompatibilityResult, Rejection) {
	p := req.proof
	if p == nil || p.selection != required.selection {
		return capabilities.CompatibilityResult{}, CapabilitiesUntrusted
	}
	if !p.measured.Equal(required.dimensions) {
		return capabilities.CompatibilityResult{}, BuildMismatch
	}
	match := checkCapabilities(req, p.snapshot, required.facts)
	if match.State != capabilities.Supported {
		return match, CapabilitiesNotConfirmed
	}
	for _, profile := range p.snapshot.Profiles {
		if !p.measured.MatchesListFacts(profile.Facts) {
			return capabilities.CompatibilityResult{State: capabilities.Unknown, Reason: capabilities.InvalidEvidence}, CapabilitiesNotConfirmed
		}
	}
	return match, ""
}

// checkCapabilities compares raw fixture data without conferring provenance.
func checkCapabilities(req Request, snapshot capabilities.CapabilitySnapshot, facts []capabilities.FactID) capabilities.CompatibilityResult {
	return capabilities.CheckCompatibility(snapshot, capabilities.CandidateRequirements{
		Target: capabilities.NodeIdentity{ClusterUID: req.Target.ClusterUID, NodeUID: req.Target.NodeUID, BootID: req.Target.BootID},
		Build:  req.Build, Scope: req.Scope, Effect: req.Effect, At: req.At, RequiredFacts: facts,
	})
}

func workload(target inventory.TargetKey) bool {
	return target.Kind == inventory.Workload && target.ClusterUID != "" && target.NodeUID != "" &&
		target.BootID != "" && target.PodUID != "" && target.ContainerID != ""
}

func digest(value string) bool {
	hex, ok := strings.CutPrefix(value, "sha256:")
	return ok && len(hex) == 64 && strings.IndexFunc(hex, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
}

func identifier(value string) bool {
	if len(value) == 0 || len(value) > 128 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	separator := false
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			separator = false
			continue
		}
		if separator || r != '.' && r != '-' && r != '_' {
			return false
		}
		separator = true
	}
	return !separator
}
