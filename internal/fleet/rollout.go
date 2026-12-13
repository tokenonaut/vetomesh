// Package fleet records proposed rollout decisions from trusted controller inputs.
package fleet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

// Combination identifies the exact Registry B tuple selected by the trusted caller.
type Combination struct{ ProfileDigest, Kernel, Architecture, Runtime, CNI string }

type Assignment struct {
	Target      inventory.TargetKey
	Combination Combination
}

type Policy struct {
	Combinations              []Combination
	Waves                     []int
	AuditMS, CanaryMS, WaveMS inventory.Timestamp
}

// Health binds independently verified health findings to the rollout and roster.
type Health struct {
	Target                                      inventory.TargetKey
	Generation, ControllerEpoch, RecoveryEpoch  int64
	SourceDigest, ProfileDigest, ProofReference string
	Window                                      inventory.Window
	Outcome                                     string // HEALTHY or REGRESSION
}

// Request is submitted by the enrolled trusted controller after evidence verification.
// The shared inventory model accounts for the exact release, effect and runtime instance.
type Request struct {
	DeploymentUID, RequestID                                     string
	PreviousRevision, Generation, ControllerEpoch, RecoveryEpoch int64
	Policy                                                       Policy
	PinnedTargetDigest                                           string
	Roster                                                       inventory.SnapshotInput
	Assignments                                                  []Assignment
	Coverage                                                     inventory.CoverageInput
	Health                                                       []Health
	Retire                                                       bool
	Assessment                                                   *ObserveAssessment `json:",omitempty"`
}

type Member struct {
	Target               inventory.TargetKey `json:"target"`
	Combination          Combination         `json:"combination"`
	State                string              `json:"state"`
	Gaps                 []inventory.Gap     `json:"gaps,omitempty"`
	RegressionValidUntil inventory.Timestamp `json:"regressionValidUntil,omitempty"`
	Eligible, Protected  bool
}

// Decision is controller history and planning state. It grants no action authority.
type Decision struct {
	Revision, Generation, ControllerEpoch, RecoveryEpoch int64
	Phase                                                domain.RolloutPhase
	Outcome, Reason                                      string
	ScenarioDigest, PolicyDigest, TargetDigest           string
	Effect                                               domain.Effect
	Members                                              []Member
	Targets                                              []inventory.TargetKey
	Wave                                                 int
	Complete                                             bool
	EvaluatedAt, StableSince, FreshThrough               inventory.Timestamp
	CoverageValidUntil                                   inventory.Timestamp `json:"CoverageValidUntil,omitempty"`
}

func digest(value any) (string, error) {
	data, err := json.Marshal(value)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), err
}

func identifier(s string) bool  { return scenario.ValidateDefinition("Identifier", s) == nil }
func validDigest(s string) bool { return scenario.ValidateDefinition("Sha256Digest", s) == nil }

func (c Combination) valid() bool {
	if !validDigest(c.ProfileDigest) {
		return false
	}
	for _, value := range []string{c.Kernel, c.Architecture, c.Runtime, c.CNI} {
		if value == "" || len(value) > 256 || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r)
		}) {
			return false
		}
	}
	return true
}

func (p Policy) valid() bool {
	if len(p.Combinations) == 0 || len(p.Combinations) > 256 || len(p.Waves) == 0 ||
		p.Waves[len(p.Waves)-1] != 100 || p.AuditMS == 0 || p.CanaryMS == 0 || p.WaveMS == 0 {
		return false
	}
	seen := make(map[string]bool, len(p.Combinations))
	for _, combination := range p.Combinations {
		if !combination.valid() || seen[combination.ProfileDigest] {
			return false
		}
		seen[combination.ProfileDigest] = true
	}
	var last int
	for _, wave := range p.Waves {
		if wave <= last {
			return false
		}
		last = wave
	}
	return true
}

// TargetDigest computes a stable identity for the complete declared roster.
// Freshness and running build are checked separately at each assessment.
func TargetDigest(in inventory.SnapshotInput, assignments []Assignment) (string, error) {
	snapshot, err := inventory.BuildSnapshot(in)
	if err != nil {
		return "", err
	}
	ordered, err := assigned(snapshot.Targets(), assignments)
	if err != nil {
		return "", err
	}
	return digest(ordered)
}

func assigned(targets []inventory.Target, assignments []Assignment) ([]Assignment, error) {
	if len(targets) == 0 || len(targets) > 4096 || len(assignments) != len(targets) {
		return nil, invalid("require a nonempty bounded and fully assigned target snapshot")
	}
	entries := make(map[inventory.TargetKey]Combination, len(assignments))
	for _, a := range assignments {
		if _, present := entries[a.Target]; present || !a.Combination.valid() {
			return nil, invalid("invalid or duplicate target assignment")
		}
		entries[a.Target] = a.Combination
	}
	ordered := make([]Assignment, 0, len(targets))
	for _, target := range targets {
		c, exists := entries[target.Key]
		if !exists {
			return nil, invalid("target omitted from compatibility assignments")
		}
		ordered = append(ordered, Assignment{Target: target.Key, Combination: c})
	}
	return ordered, nil
}

func assess(last *Decision, req Request, bundle domain.VerifiedBundle, now inventory.Timestamp) (Decision, error) {
	if last != nil && now < last.EvaluatedAt {
		return Decision{}, conflict("fleet evaluation clock precedes the journal head")
	}
	if !req.Policy.valid() || req.Coverage.Now != 0 || req.Roster.IntentRevision != strconv.FormatInt(req.Generation, 10) || !validDigest(req.Roster.SourceDigest) ||
		!validDigest(req.Coverage.ScenarioDigest) || len(req.Health) > 4096 {
		return Decision{}, invalid("invalid rollout policy, snapshot, or coverage scope")
	}
	snapshot, presenceUntil, err := req.snapshotAt(now)
	if err != nil {
		return Decision{}, invalid("invalid or incomplete target snapshot")
	}
	targets := snapshot.Targets()
	assignments, err := assigned(targets, req.Assignments)
	if err != nil {
		return Decision{}, err
	}
	targetDigest, err := digest(assignments)
	if err != nil || targetDigest != req.PinnedTargetDigest {
		return Decision{}, invalid("target snapshot does not match the pinned digest")
	}
	for _, a := range assignments {
		if !slices.Contains(req.Policy.Combinations, a.Combination) {
			return Decision{}, invalid("target has undeclared compatibility combination")
		}
	}
	policyDigest, err := digest(req.Policy)
	if err != nil {
		return Decision{}, err
	}
	base := Decision{Phase: domain.RolloutAudit, TargetDigest: targetDigest, PolicyDigest: policyDigest,
		ScenarioDigest: req.Coverage.ScenarioDigest, Effect: req.Coverage.Effect}
	if last != nil && last.Generation == req.Generation {
		if last.Wave < 0 || last.Wave >= len(req.Policy.Waves) {
			return Decision{}, unavailable("stored fleet wave is outside its pinned policy")
		}
		if last.PolicyDigest != policyDigest || last.ScenarioDigest != req.Coverage.ScenarioDigest || last.Effect != req.Coverage.Effect {
			return Decision{}, conflict("policy or release changed within a rollout generation")
		}
		if last.TargetDigest != targetDigest {
			return Decision{}, conflict("target membership changed within a rollout generation")
		}
		base = *last
		if last.ControllerEpoch != req.ControllerEpoch || last.RecoveryEpoch != req.RecoveryEpoch {
			base.Complete = false
			base.StableSince, base.FreshThrough = 0, 0
		}
	}
	base.Generation, base.ControllerEpoch, base.RecoveryEpoch = req.Generation, req.ControllerEpoch, req.RecoveryEpoch
	base.EvaluatedAt = now
	base.Revision = req.PreviousRevision + 1
	base.CoverageValidUntil = 0
	if !snapshot.Window().Current(now) {
		if req.Assessment != nil || last == nil || last.Generation != req.Generation {
			return Decision{}, invalid("establishing a rollout generation requires a current roster")
		}
		var members []Member
		for _, a := range assignments {
			members = append(members, Member{Target: a.Target, Combination: a.Combination, State: "UNKNOWN", Gaps: []inventory.Gap{inventory.GapUnknown}})
		}
		base.Members = members
		return hold(base, "STALE_SNAPSHOT"), nil
	}
	coverage, err := inventory.ComputeVerifiedCoverage(bundle, snapshot, req.Coverage, timeAt(now))
	if err != nil {
		return Decision{}, invalid("release or coverage inputs could not be verified")
	}
	var release struct {
		Spec struct {
			Enabled, DesignOnly, RequiresRestart bool
			Mode, LocalValidation                string
			EvidenceMaturity                     domain.EvidenceMaturity
			LogicalIR                            struct{ Effect domain.Effect }
		}
	}
	if json.Unmarshal(bundle.ScenarioJSON(), &release) != nil || !release.Spec.Enabled || release.Spec.DesignOnly ||
		release.Spec.LogicalIR.Effect != req.Coverage.Effect || release.Spec.LocalValidation != "PASSED" ||
		release.Spec.EvidenceMaturity == domain.EvidenceUnknown || release.Spec.EvidenceMaturity == domain.DesignOnly ||
		(release.Spec.Mode != "ENFORCE" && release.Spec.Mode != "AUDIT") {
		return Decision{}, invalid("signed release does not qualify for the requested rollout effect")
	}
	if req.Assessment != nil && (release.Spec.Mode != "AUDIT" || release.Spec.RequiresRestart ||
		req.Assessment.AttestedReportDigest != bundle.Evidence().EvidenceDigest || !req.Assessment.ReleaseWindow.Current(now)) {
		return Decision{}, invalid("scoped OBSERVE assessment requires a current audit-only release")
	}
	for _, e := range req.Coverage.Expectations {
		if e.Generation == 0 || e.RecoveryEpoch != uint64(req.RecoveryEpoch) || e.IntentRevision != req.Roster.IntentRevision {
			return Decision{}, invalid("operation expectation does not match the rollout intent revision or recovery epoch")
		}
	}
	byTarget := make(map[inventory.TargetKey]Health, len(req.Health))
	expected := make(map[inventory.TargetKey]bool, len(targets))
	for _, target := range targets {
		expected[target.Key] = true
	}
	for _, h := range req.Health {
		if _, duplicate := byTarget[h.Target]; duplicate || !expected[h.Target] {
			return Decision{}, invalid("unknown or duplicate target health finding")
		}
		byTarget[h.Target] = h
	}
	sourceUntil := min(snapshot.Window().ExpiresAt, inventory.Timestamp(bundle.ValidUntil().UnixMilli()), inventory.Timestamp(bundle.ElapsedDeadline().UnixMilli()))
	until := sourceUntil
	if req.Assessment != nil {
		until = min(until, req.Assessment.ReleaseWindow.ExpiresAt)
	}
	if presenceUntil != 0 {
		until = min(until, presenceUntil)
	}
	for _, fact := range req.Coverage.Applicability {
		if expected[fact.Target] && fact.Window.Current(now) {
			until = min(until, fact.Window.ExpiresAt)
		}
	}
	for _, fact := range req.Coverage.Capabilities {
		if expected[fact.Target] && fact.Window.Current(now) {
			until = min(until, fact.Window.ExpiresAt)
		}
	}
	for _, fact := range req.Coverage.Operations {
		if coverage.Protected.Has(fact.Target) && fact.Observation.Current(now) && fact.Authorization.Window.Current(now) {
			until = min(until, fact.ValidUntil())
		}
	}
	base.CoverageValidUntil = until
	members := make([]Member, 0, len(targets))
	for i, target := range targets {
		key := target.Key
		member := Member{Target: key, Combination: assignments[i].Combination, State: "UNKNOWN", Gaps: coverage.Gaps[key], Eligible: coverage.Eligible.Has(key), Protected: coverage.Protected.Has(key)}
		h := byTarget[key]
		current := h.Generation == req.Generation && h.ControllerEpoch == req.ControllerEpoch && h.RecoveryEpoch == req.RecoveryEpoch &&
			h.SourceDigest == coverage.SourceDigest && h.ProfileDigest == member.Combination.ProfileDigest && validDigest(h.ProofReference) &&
			h.Window.Current(now) && now-h.Window.ObservedAt < inventory.MaxOperationObservationAgeMS
		switch {
		case current && h.Outcome == "REGRESSION":
			member.State = "REGRESSION"
			member.RegressionValidUntil = min(sourceUntil, h.Window.ExpiresAt, h.Window.ObservedAt+inventory.MaxOperationObservationAgeMS)
		case !target.AgentOnline:
			member.State = "OFFLINE"
		case coverage.Fixed.Has(key):
			member.State = "FIXED"
		case coverage.NotAffected.Has(key):
			member.State = "NOT_AFFECTED"
		case current && h.Outcome == "HEALTHY" && !coverage.Unknown.Has(key) && member.Eligible &&
			!slices.ContainsFunc(member.Gaps, func(gap inventory.Gap) bool { return gap != inventory.GapMissingOperation }):
			member.State = "HEALTHY"
		}
		if current {
			until = min(until, h.Window.ExpiresAt, h.Window.ObservedAt+inventory.MaxOperationObservationAgeMS)
		}
		members = append(members, member)
	}
	if release.Spec.Mode != "ENFORCE" || req.Coverage.Effect == domain.Observe || release.Spec.RequiresRestart {
		base.Members = members
		if until <= now {
			return hold(base, "STALE_EVIDENCE"), nil
		}
		return hold(base, "AUDIT_ONLY_RELEASE"), nil
	}
	return decide(base, req.Policy, req.Retire, members, now, until), nil
}

func hold(d Decision, reason string) Decision {
	d.Outcome, d.Reason, d.StableSince, d.FreshThrough = "HOLD", reason, 0, 0
	d.Complete = false
	return d
}

func advance(d Decision, phase domain.RolloutPhase, reason string, until inventory.Timestamp) Decision {
	d.Phase, d.Outcome, d.Reason, d.StableSince, d.FreshThrough = phase, "ADVANCE", reason, 0, until
	return d
}

func decide(d Decision, p Policy, retire bool, members []Member, now, until inventory.Timestamp) Decision {
	d.Members = members
	if d.Phase == domain.RolloutRejected || d.Phase == domain.RolloutRetired {
		return hold(d, "TERMINAL_PHASE")
	}
	if stopped, ok := haltOnRegression(d, now); ok {
		return stopped
	}
	if until <= now {
		return hold(d, "STALE_EVIDENCE")
	}
	if d.Phase == domain.RolloutRetiring {
		if len(members) == 0 {
			return hold(d, "WAITING_FOR_FIXED_RUNNING_INSTANCE")
		}
		for _, m := range members {
			if m.State != "FIXED" || len(m.Gaps) != 0 {
				return hold(d, "WAITING_FOR_FIXED_RUNNING_INSTANCE")
			}
		}
		return advance(d, domain.RolloutRetired, "ALL_RUNNING_INSTANCES_FIXED", until)
	}
	canaries, seen := []inventory.TargetKey{}, map[Combination]bool{}
	for _, m := range members {
		if !seen[m.Combination] {
			seen[m.Combination] = true
			canaries = append(canaries, m.Target)
		}
	}
	if len(seen) != len(p.Combinations) {
		return hold(d, "MISSING_COMPATIBILITY_COMBINATION")
	}
	if d.Phase == domain.RolloutEnforcing && d.Complete {
		if d.FreshThrough <= now {
			if retire {
				return hold(d, "PRIOR_COMPLETION_EXPIRED")
			}
			d.Complete = false
		} else if retire {
			for _, m := range members {
				if len(m.Gaps) != 0 || (m.State != "FIXED" && (m.State != "HEALTHY" || !m.Eligible || !m.Protected)) {
					return hold(d, "RETIREMENT_MEMBER_UNQUALIFIED")
				}
			}
			if len(members) == 0 {
				return hold(d, "RETIREMENT_MEMBER_UNQUALIFIED")
			}
			d.Complete = false
			return advance(d, domain.RolloutRetiring, "RETIRE_REQUESTED", min(until, d.FreshThrough))
		}
	}
	for _, m := range members {
		if m.State != "HEALTHY" {
			return hold(d, "MEMBER_UNQUALIFIED")
		}
		if slices.Contains(d.Targets, m.Target) && !m.Protected {
			return hold(d, "MEMBER_NOT_PROTECTED")
		}
	}
	switch d.Phase {
	case domain.RolloutAudit:
		if stable(&d, now, until, p.AuditMS) {
			d.Targets = canaries
			return advance(d, domain.RolloutCanary, "CANARY_SELECTED", until)
		}
	case domain.RolloutCanary:
		if stable(&d, now, until, p.CanaryMS) {
			d.Targets = waveTargets(members, canaries, p.Waves[0])
			return advance(d, domain.RolloutEnforcing, "FIRST_WAVE_SELECTED", until)
		}
	case domain.RolloutDegraded:
		d.Complete = false
		return advance(d, domain.RolloutEnforcing, "WAVE_HEALTH_RESTORED", until)
	case domain.RolloutEnforcing:
		if d.Complete {
			d.Outcome, d.Reason, d.FreshThrough = "HOLD", "ROLLOUT_COMPLETE", until
			return d
		}
		if stable(&d, now, until, p.WaveMS) {
			if d.Wave+1 == len(p.Waves) {
				d.Complete = true
				return advance(d, domain.RolloutEnforcing, "ROLLOUT_COMPLETE", until)
			}
			d.Wave++
			d.Targets = waveTargets(members, canaries, p.Waves[d.Wave])
			return advance(d, domain.RolloutEnforcing, "NEXT_WAVE_SELECTED", until)
		}
	}
	d.Outcome, d.Reason = "HOLD", "STABILITY_WINDOW_PENDING"
	return d
}

func haltOnRegression(d Decision, now inventory.Timestamp) (Decision, bool) {
	var until inventory.Timestamp
	for _, member := range d.Members {
		if member.State == "REGRESSION" && member.RegressionValidUntil > now {
			until = max(until, member.RegressionValidUntil)
		}
	}
	if until == 0 {
		return Decision{}, false
	}
	d.Complete = false
	switch d.Phase {
	case domain.RolloutCanary:
		return advance(d, domain.RolloutRejected, "CANARY_REGRESSION", until), true
	case domain.RolloutEnforcing:
		return advance(d, domain.RolloutDegraded, "WAVE_REGRESSION", until), true
	case domain.RolloutRetiring:
		return hold(d, "RETIREMENT_REGRESSION"), true
	default:
		return Decision{}, false
	}
}

func stable(d *Decision, now, until, interval inventory.Timestamp) bool {
	if d.StableSince == 0 || d.StableSince > now || d.FreshThrough <= now {
		d.StableSince = now
	}
	d.FreshThrough = until
	return now-d.StableSince >= interval
}

func waveTargets(members []Member, canaries []inventory.TargetKey, percent int) []inventory.TargetKey {
	targets := slices.Clone(canaries)
	count := (len(members)*percent + 99) / 100
	for _, member := range members {
		if len(targets) >= count {
			break
		}
		if !slices.Contains(targets, member.Target) {
			targets = append(targets, member.Target)
		}
	}
	return targets
}
