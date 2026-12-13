package inventory

import (
	"errors"
	"slices"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

// MaxOperationObservationAgeMS is the exclusive age limit for an operation observation.
const MaxOperationObservationAgeMS Timestamp = 60_000

var ErrInvalidEffect = errors.New("invalid requested coverage effect")

type CapabilityEvidence struct {
	Target         TargetKey
	SourceDigest   string
	ScenarioDigest string
	Effect         domain.Effect
	Scope          domain.AdaptationScope
	Window         Window
	Verified       bool
}

// OperationExpectation is resolved for the current trusted scenario and intent
// by the caller. This package does not select variants or verify the plan.
type OperationExpectation struct {
	Target                 TargetKey
	ScenarioDigest         string
	IntentRevision         string
	Effect                 domain.Effect
	Scope                  domain.AdaptationScope
	PlanDigest             string
	Generation             uint64
	RecoveryEpoch          uint64
	RequiredHooks          []string
	ApprovedBaselineDigest string
}

type AuthorizationMode string

const (
	Lease    AuthorizationMode = "LEASE"
	Baseline AuthorizationMode = "BASELINE"
)

type Authorization struct {
	Mode           AuthorizationMode
	Window         Window
	BaselineDigest string
}

// OperationStatus is authenticated and bound to its original intent by the
// caller. Replaying a receipt must not give it a newer intent or observation.
type OperationStatus struct {
	Target          TargetKey
	IntentRevision  string
	Effect          domain.Effect
	Scope           domain.AdaptationScope
	ScenarioDigest  string
	PlanDigest      string
	Generation      uint64
	RecoveryEpoch   uint64
	ConfirmedActive bool
	ActiveHooks     []string
	Observation     Window
	Authorization   Authorization
}

// ValidUntil is the earliest exclusive cutoff for the operation evidence.
func (o OperationStatus) ValidUntil() Timestamp {
	until := min(o.Observation.ExpiresAt, o.Authorization.Window.ExpiresAt)
	observed := o.Observation.ObservedAt
	if until > observed && until-observed > MaxOperationObservationAgeMS {
		return observed + MaxOperationObservationAgeMS
	}
	return until
}

type CoverageInput struct {
	ScenarioDigest string
	Effect         domain.Effect
	Now            Timestamp
	Applicability  []ApplicabilityEvidence
	Capabilities   []CapabilityEvidence
	Expectations   []OperationExpectation
	Operations     []OperationStatus
}

type Ratio struct {
	Numerator   int
	Denominator int
}

type TargetSet map[TargetKey]struct{}

func (s TargetSet) Has(k TargetKey) bool {
	_, ok := s[k]
	return ok
}

type Gap string

const (
	GapOffline                Gap = "OFFLINE"
	GapUnknown                Gap = "UNKNOWN"
	GapUnsupported            Gap = "UNSUPPORTED"
	GapMissingExpectation     Gap = "MISSING_EXPECTATION"
	GapConflictingExpectation Gap = "CONFLICTING_EXPECTATION"
	GapConflictingCapability  Gap = "CONFLICTING_CAPABILITY"
	GapMissingOperation       Gap = "MISSING_OPERATION"
	GapConflictingOperation   Gap = "CONFLICTING_OPERATION"
	GapInvalidOperation       Gap = "INVALID_OPERATION"
)

// CoverageSnapshot is an evaluation at one point in time. RosterExpiresAt
// bounds the roster, not the freshness of the evidence or published coverage.
type CoverageSnapshot struct {
	SourceDigest    string
	IntentRevision  string
	ScenarioDigest  string
	ObservedAt      Timestamp
	EvaluatedAt     Timestamp
	RosterExpiresAt Timestamp
	Effect          domain.Effect
	Affected        TargetSet
	Unknown         TargetSet
	NotAffected     TargetSet
	Fixed           TargetSet
	Eligible        TargetSet
	Protected       TargetSet
	Gaps            map[TargetKey][]Gap
	Conservative    *Ratio // F/(A+U), nil when the denominator is zero.
	Qualified       *Ratio // F/E, nil when the denominator is zero.
}

func (c *CoverageSnapshot) HasGap(key TargetKey, gap Gap) bool {
	return slices.Contains(c.Gaps[key], gap)
}

func ratio(n, d int) *Ratio {
	if d == 0 {
		return nil
	}
	return &Ratio{Numerator: n, Denominator: d}
}

func scopeMatchesTarget(scope domain.AdaptationScope, target TargetKey) bool {
	switch scope {
	case domain.NodeRuntime:
		return true
	case domain.HostKernel:
		return target.Kind == Host
	case domain.WorkloadRecreate, domain.ApplicationConfig, domain.ApplicationRuntime:
		return target.Kind == Workload
	default:
		return false
	}
}

func confirm(expect OperationExpectation, got OperationStatus, now Timestamp) bool {
	if !present(expect.PlanDigest) || got.IntentRevision != expect.IntentRevision ||
		got.Scope != expect.Scope || got.PlanDigest != expect.PlanDigest ||
		got.Generation != expect.Generation || got.RecoveryEpoch != expect.RecoveryEpoch ||
		!got.ConfirmedActive || now < got.Observation.ObservedAt ||
		now < got.Authorization.Window.ObservedAt || now >= got.ValidUntil() ||
		!equalHooks(expect.RequiredHooks, got.ActiveHooks) {
		return false
	}
	switch got.Authorization.Mode {
	case Lease:
		return got.Authorization.BaselineDigest == ""
	case Baseline:
		return present(got.Authorization.BaselineDigest) && got.Authorization.BaselineDigest == expect.ApprovedBaselineDigest
	default:
		return false
	}
}

func equalHooks(required, active []string) bool {
	if len(required) == 0 || len(required) != len(active) {
		return false
	}
	remaining := make(map[string]struct{}, len(required))
	for _, name := range required {
		if !present(name) {
			return false
		}
		remaining[name] = struct{}{}
	}
	if len(remaining) != len(required) {
		return false
	}
	for _, name := range active {
		if _, ok := remaining[name]; !ok {
			return false
		}
		delete(remaining, name)
	}
	return len(remaining) == 0
}

// ComputeCoverage measures only the exact requested effect. It never uses a
// weaker effect to fill a coverage gap, and it has no external side effects.
func ComputeCoverage(snapshot *TargetSnapshot, in CoverageInput) (*CoverageSnapshot, error) {
	if in.Effect.Validate() != nil {
		return nil, ErrInvalidEffect
	}
	classifications, err := EvaluateApplicability(snapshot, in.ScenarioDigest, in.Now, in.Applicability)
	if err != nil {
		return nil, err
	}
	groups := coverageInputs(snapshot, in)
	out := &CoverageSnapshot{
		SourceDigest: snapshot.sourceDigest, IntentRevision: snapshot.intentRevision,
		ScenarioDigest: in.ScenarioDigest, ObservedAt: snapshot.window.ObservedAt,
		EvaluatedAt: in.Now, RosterExpiresAt: snapshot.window.ExpiresAt, Effect: in.Effect,
		Affected: make(TargetSet), Unknown: make(TargetSet), NotAffected: make(TargetSet),
		Fixed: make(TargetSet), Eligible: make(TargetSet), Protected: make(TargetSet),
		Gaps: make(map[TargetKey][]Gap),
	}
	for i, row := range classifications {
		target := snapshot.targets[i]
		key := row.Target
		if !target.AgentOnline {
			out.Gaps[key] = append(out.Gaps[key], GapOffline)
		}
		switch row.State {
		case domain.Affected:
			out.Affected[key] = struct{}{}
			out.measureTarget(target, groups, in.Now)
		case domain.NotAffected:
			out.NotAffected[key] = struct{}{}
		case domain.Fixed:
			out.Fixed[key] = struct{}{}
		default:
			out.Unknown[key] = struct{}{}
			out.Gaps[key] = append(out.Gaps[key], GapUnknown)
		}
	}
	f := len(out.Protected)
	out.Conservative = ratio(f, len(out.Affected)+len(out.Unknown))
	out.Qualified = ratio(f, len(out.Eligible))
	return out, nil
}

type groupedCoverageInput struct {
	capabilities map[TargetKey][]CapabilityEvidence
	expectations map[TargetKey][]OperationExpectation
	operations   map[TargetKey][]OperationStatus
}

func coverageInputs(snapshot *TargetSnapshot, in CoverageInput) groupedCoverageInput {
	group := groupedCoverageInput{
		capabilities: make(map[TargetKey][]CapabilityEvidence),
		expectations: make(map[TargetKey][]OperationExpectation),
		operations:   make(map[TargetKey][]OperationStatus),
	}
	for _, item := range in.Capabilities {
		if item.Effect == in.Effect && item.ScenarioDigest == in.ScenarioDigest && item.SourceDigest == snapshot.sourceDigest {
			group.capabilities[item.Target] = append(group.capabilities[item.Target], item)
		}
	}
	for _, item := range in.Expectations {
		if item.Effect == in.Effect && item.ScenarioDigest == in.ScenarioDigest && item.IntentRevision == snapshot.intentRevision {
			group.expectations[item.Target] = append(group.expectations[item.Target], item)
		}
	}
	for _, item := range in.Operations {
		if item.Effect == in.Effect && item.ScenarioDigest == in.ScenarioDigest && item.IntentRevision == snapshot.intentRevision {
			group.operations[item.Target] = append(group.operations[item.Target], item)
		}
	}
	return group
}

func (c *CoverageSnapshot) measureTarget(target Target, in groupedCoverageInput, now Timestamp) {
	key := target.Key
	expectations := in.expectations[key]
	switch len(expectations) {
	case 0:
		c.Gaps[key] = append(c.Gaps[key], GapMissingExpectation)
		return
	case 1:
	default:
		c.Gaps[key] = append(c.Gaps[key], GapConflictingExpectation)
		return
	}
	expect := expectations[0]
	if !scopeMatchesTarget(expect.Scope, key) {
		c.Gaps[key] = append(c.Gaps[key], GapUnsupported)
		return
	}
	var capability CapabilityEvidence
	foundCapability := false
	for _, item := range in.capabilities[key] {
		if item.Scope != expect.Scope {
			continue
		}
		if foundCapability {
			c.Gaps[key] = append(c.Gaps[key], GapConflictingCapability)
			return
		}
		capability, foundCapability = item, true
	}
	if !foundCapability || !capability.Verified || !capability.Window.Current(now) {
		c.Gaps[key] = append(c.Gaps[key], GapUnsupported)
		return
	}
	c.Eligible[key] = struct{}{}
	operations := in.operations[key]
	switch len(operations) {
	case 0:
		c.Gaps[key] = append(c.Gaps[key], GapMissingOperation)
	case 1:
		if !confirm(expect, operations[0], now) {
			c.Gaps[key] = append(c.Gaps[key], GapInvalidOperation)
		} else if target.AgentOnline {
			c.Protected[key] = struct{}{}
		}
	default:
		c.Gaps[key] = append(c.Gaps[key], GapConflictingOperation)
	}
}
