package inventory

import "github.com/tokenonaut/vetomesh/internal/domain"

type ApplicabilityEvidence struct {
	Target            TargetKey
	SourceDigest      string
	ScenarioDigest    string
	State             domain.ApplicabilityStatus
	Window            Window
	ProofReference    string
	FixedRunningBuild string
}

type ApplicabilityRecord struct {
	Target TargetKey
	State  domain.ApplicabilityStatus
	Reason ApplicabilityReason
}

type ApplicabilityReason string

const (
	ReasonVerified        ApplicabilityReason = "VERIFIED"
	ReasonIdentityUnknown ApplicabilityReason = "IDENTITY_UNKNOWN"
	ReasonMissingEvidence ApplicabilityReason = "MISSING_EVIDENCE"
	ReasonConflicting     ApplicabilityReason = "CONFLICTING_EVIDENCE"
	ReasonStale           ApplicabilityReason = "STALE_EVIDENCE"
	ReasonMissingProof    ApplicabilityReason = "MISSING_PROOF"
	ReasonBuildMismatch   ApplicabilityReason = "BUILD_MISMATCH"
	ReasonExplicitUnknown ApplicabilityReason = "EXPLICIT_UNKNOWN"
	ReasonInvalidState    ApplicabilityReason = "INVALID_STATE"
)

// EvaluateApplicability classifies every expected target using evidence scoped
// to the same snapshot and caller-verified scenario. Unknown or bad evidence
// never becomes NOT_AFFECTED or FIXED.
func EvaluateApplicability(snapshot *TargetSnapshot, scenarioDigest string, now Timestamp, evidence []ApplicabilityEvidence) ([]ApplicabilityRecord, error) {
	if err := snapshot.validateEvaluation(scenarioDigest, now); err != nil {
		return nil, err
	}
	index := make(map[TargetKey][]ApplicabilityEvidence)
	for _, e := range evidence {
		if e.ScenarioDigest == scenarioDigest && e.SourceDigest == snapshot.sourceDigest {
			index[e.Target] = append(index[e.Target], e)
		}
	}
	out := make([]ApplicabilityRecord, 0, len(snapshot.targets))
	for _, target := range snapshot.targets {
		state, reason := classify(target, index[target.Key], now)
		out = append(out, ApplicabilityRecord{Target: target.Key, State: state, Reason: reason})
	}
	return out, nil
}

func classify(target Target, evidence []ApplicabilityEvidence, now Timestamp) (domain.ApplicabilityStatus, ApplicabilityReason) {
	switch {
	case !target.Key.knownInstance():
		return domain.ApplicabilityUnknown, ReasonIdentityUnknown
	case len(evidence) == 0:
		return domain.ApplicabilityUnknown, ReasonMissingEvidence
	case len(evidence) > 1:
		return domain.ApplicabilityUnknown, ReasonConflicting
	}
	e := evidence[0]
	switch {
	case !e.Window.Current(now):
		return domain.ApplicabilityUnknown, ReasonStale
	case e.State.Validate() != nil:
		return domain.ApplicabilityUnknown, ReasonInvalidState
	case e.State == domain.ApplicabilityUnknown:
		return domain.ApplicabilityUnknown, ReasonExplicitUnknown
	case !present(e.ProofReference):
		return domain.ApplicabilityUnknown, ReasonMissingProof
	case e.State == domain.Fixed && (e.FixedRunningBuild == "" || e.FixedRunningBuild != target.RunningBuild):
		return domain.ApplicabilityUnknown, ReasonBuildMismatch
	default:
		return e.State, ReasonVerified
	}
}
