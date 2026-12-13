package qualification

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

const (
	maxTimingTrials      = 4096
	maxOperationsTrace   = 16 << 20
	operationsSinkMedia  = "application/vnd.vetomesh.operations-sink.v1+ndjson"
	maxOperationalWindow = 366 * 24 * time.Hour
)

// OperationsEvidence contains the original plan and measurements. Report in
// TestCase is the original pilot-minutes comparator output.
type OperationsEvidence struct {
	Plan, Timings, Roster, Intervals, Appends, Sink, SinkSignature []byte
}

type operationsDigests struct {
	Plan          string `json:"plan"`
	Timings       string `json:"timings"`
	Roster        string `json:"roster"`
	Intervals     string `json:"intervals"`
	Appends       string `json:"appends"`
	Sink          string `json:"sink"`
	SinkSignature string `json:"sinkSignature"`
}

type OperationsResult struct {
	Digests    operationsDigests `json:"digests"`
	Drift      timingSummary     `json:"drift"`
	Activation timingSummary     `json:"activation"`
	Recovery   []recoveryResult  `json:"recovery"`
	Minutes    pilotMinutes      `json:"minutes"`
	Delivery   deliverySummary   `json:"delivery"`
}

type operationPlan struct {
	Version            string           `json:"version"`
	ProfileDigest      string           `json:"profileDigest"`
	Phase              Phase            `json:"phase"`
	EnvironmentID      string           `json:"environmentId"`
	ClockID            string           `json:"clockId"`
	ClockUncertaintyNS int64            `json:"clockUncertaintyNs"`
	WindowStart        time.Time        `json:"windowStart"`
	WindowEnd          time.Time        `json:"windowEnd"`
	RosterDigest       string           `json:"rosterDigest"`
	Drift              []scheduledTrial `json:"drift"`
	Activation         []scheduledTrial `json:"activation"`
	Recovery           []scheduledTrial `json:"recovery"`
	Delivery           deliveryPlan     `json:"delivery"`
}

type scheduledTrial struct {
	ID            string `json:"id"`
	SubjectDigest string `json:"subjectDigest"`
	RecoveryCase  string `json:"recoveryCase,omitempty"`
	BlockedReason string `json:"blockedReason,omitempty"`
}

type deliveryPlan struct {
	Stream        telemetry.Stream `json:"stream"`
	FirstSequence uint64           `json:"firstSequence"`
	Count         int              `json:"count"`
	DestinationID string           `json:"destinationId"`
	SinkPublicKey string           `json:"sinkPublicKey"`
	HealthyStart  time.Time        `json:"healthyStart"`
	HealthyEnd    time.Time        `json:"healthyEnd"`
	DrainEnd      time.Time        `json:"drainEnd"`
}

type traceScope struct {
	Version       string `json:"version"`
	ProfileDigest string `json:"profileDigest"`
	PlanDigest    string `json:"planDigest"`
	Phase         Phase  `json:"phase"`
	EnvironmentID string `json:"environmentId"`
	ClockID       string `json:"clockId"`
}

func (p QualificationProfile) checkOperations(c Claims, input TestCase, out CaseResult) (CaseResult, error) {
	b := input.Operations
	if b == nil {
		return CaseResult{}, errors.New("executed G5-OPERATIONS requires an independently pinned plan and original measurements")
	}
	plan, scope, err := p.enrolledOperationsPlan(c.Phase, c.ObservedAt, b.Plan)
	if err != nil {
		return CaseResult{}, err
	}
	if len(b.Roster) > MaxReportBytes || digest(b.Roster) != plan.RosterDigest {
		return CaseResult{}, errors.New("original operations plan or pilot roster is missing, oversized or differs from enrollment")
	}
	evidence := DeliveryEvidence{Plan: b.Plan, Appends: b.Appends, Sink: b.Sink, SinkSignature: b.SinkSignature}
	key, err := p.enrolledSink(plan, evidence)
	if err != nil {
		return CaseResult{}, err
	}
	drift, activation, recovery, timingState, err := measureTimings(plan, scope, b.Timings)
	if err != nil {
		return CaseResult{}, err
	}
	minutes, err := measureMinutes(plan, p.scope.Effect, b.Roster, b.Intervals, input.Report)
	if err != nil {
		return CaseResult{}, err
	}
	delivery, deliveryState, err := measureDelivery(plan, scope, key, evidence)
	if err != nil {
		return CaseResult{}, err
	}
	if out.Status == Fail || timingState == Fail || deliveryState == Fail || !minutes.ThresholdMet {
		out.Status = Fail
	} else if timingState == Blocked || deliveryState == Blocked {
		out.Status = Blocked
		out.Reason = "the enrolled operations measurement population is incomplete"
	}
	out.Operations = &OperationsResult{
		Digests: operationsDigests{scope.PlanDigest, digest(b.Timings), plan.RosterDigest, digest(b.Intervals),
			digest(b.Appends), digest(b.Sink), digest(b.SinkSignature)},
		Drift: drift, Activation: activation, Recovery: recovery, Minutes: minutes, Delivery: delivery,
	}
	return out, nil
}

func (p QualificationProfile) enrolledOperationsPlan(phase Phase, latest time.Time, raw []byte) (operationPlan, traceScope, error) {
	pin, environment := p.operationsPlans[phase], p.environments[phase]
	if p.keys[phase].id == "" || pin == "" {
		return operationPlan{}, traceScope{}, errors.New("operations requires an independently pinned plan for the enrolled phase")
	}
	if len(raw) > MaxReportBytes || digest(raw) != pin {
		return operationPlan{}, traceScope{}, errors.New("original operations plan is missing, oversized or differs from enrollment")
	}
	plan, err := decodeExact[operationPlan](raw)
	if err != nil || plan.Version != Version || plan.ProfileDigest != p.digest || plan.Phase != phase ||
		plan.EnvironmentID != environment || !identifier(plan.ClockID) || plan.ClockUncertaintyNS < 0 ||
		plan.ClockUncertaintyNS > int64(maxOperationalWindow) || !utc(plan.WindowStart) || !utc(plan.WindowEnd) ||
		!plan.WindowStart.Before(plan.WindowEnd) || plan.WindowEnd.Sub(plan.WindowStart) > maxOperationalWindow ||
		plan.WindowStart.Before(p.notBefore) || plan.WindowEnd.After(latest) || !validDigest(plan.RosterDigest) {
		return operationPlan{}, traceScope{}, errors.New("operations plan does not match the authorized profile, phase, environment, clock, window or pilot roster")
	}
	return plan, traceScope{Version, p.digest, pin, phase, environment, plan.ClockID}, nil
}

func (p operationPlan) contains(t time.Time) bool {
	return utc(t) && !t.Before(p.WindowStart) && !t.After(p.WindowEnd)
}

func traceRows[T any](raw []byte, scope traceScope, maxRows int) ([]T, error) {
	if len(raw) > maxOperationsTrace {
		return nil, errors.New("operations trace exceeds its byte limit")
	}
	rows := bufio.NewScanner(bytes.NewReader(raw))
	rows.Buffer(make([]byte, 4096), 8192)
	if !rows.Scan() {
		return nil, errors.New("operations trace scope header is missing")
	}
	header, err := decodeExact[traceScope](rows.Bytes())
	if err != nil || header != scope {
		return nil, errors.New("operations trace scope does not match the plan")
	}
	var result []T
	for rows.Scan() {
		if len(result) == maxRows {
			return nil, errors.New("operations trace exceeds its enrolled population")
		}
		row, err := decodeExact[T](rows.Bytes())
		if err != nil {
			return nil, fmt.Errorf("invalid operations trace row %d: %w", len(result)+1, err)
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

type timingObservation struct {
	ID            string    `json:"id"`
	SubjectDigest string    `json:"subjectDigest"`
	StartedAt     time.Time `json:"startedAt"`
	FinishedAt    time.Time `json:"finishedAt"`
	StartFact     string    `json:"startFact"`
	FinishFact    string    `json:"finishFact"`
	Outcome       string    `json:"outcome"`
	ReportDigest  string    `json:"reportDigest"`
}

type timingSummary struct {
	Expected   int   `json:"expected"`
	Observed   int   `json:"observed"`
	Within     int   `json:"within"`
	Timeouts   int   `json:"timeouts"`
	Violations int   `json:"violations"`
	P99Known   bool  `json:"p99Known"`
	P99UpperNS int64 `json:"p99UpperNs"`
}

type recoveryResult struct {
	ID           string `json:"id"`
	RecoveryCase string `json:"recoveryCase"`
	Status       Status `json:"status"`
	Outcome      string `json:"outcome,omitempty"`
	UpperNS      int64  `json:"upperNs"`
	Reason       string `json:"reason,omitempty"`
}

const (
	timingVerified = "VERIFIED"
	timingTimeout  = "TIMEOUT"
	timingViolated = "VIOLATED"
)

func measureTimings(plan operationPlan, scope traceScope, raw []byte) (timingSummary, timingSummary, []recoveryResult, Status, error) {
	var drift, activation timingSummary
	type admittedTrial struct {
		scheduledTrial
		facts [2]string
	}
	wanted := make(map[string]admittedTrial)
	activationSubjects := make(map[string]bool)
	required := map[string]bool{"INDEPENDENT_OFFLINE": false, "BACKEND_RESTART": false, "HOST_REBOOT": false}
	for i, group := range [][]scheduledTrial{plan.Drift, plan.Activation, plan.Recovery} {
		for _, trial := range group {
			_, mandatory := required[trial.RecoveryCase]
			if len(wanted) == maxTimingTrials || !identifier(trial.ID) || !validDigest(trial.SubjectDigest) || wanted[trial.ID].ID != "" ||
				i != 2 && (trial.RecoveryCase != "" || trial.BlockedReason != "") || i == 1 && activationSubjects[trial.SubjectDigest] ||
				i == 2 && (!mandatory && !identifier(trial.RecoveryCase) || trial.BlockedReason != "" && !text(trial.BlockedReason)) {
				return drift, activation, nil, "", errors.New("invalid, duplicate or unscoped operations timing trial")
			}
			wanted[trial.ID] = admittedTrial{trial, timingFacts(i, trial.RecoveryCase)}
			if i == 1 {
				activationSubjects[trial.SubjectDigest] = true
			}
			if mandatory {
				required[trial.RecoveryCase] = true
			}
		}
	}
	for category, present := range required {
		if !present {
			return drift, activation, nil, "", fmt.Errorf("operations plan omits required recovery case %s", category)
		}
	}
	rows, err := traceRows[timingObservation](raw, scope, len(wanted))
	if err != nil {
		return drift, activation, nil, "", err
	}
	byID := make(map[string]timingObservation, len(rows))
	for _, row := range rows {
		target := wanted[row.ID]
		start, finish := target.facts[0], row.Outcome
		if row.Outcome == timingVerified {
			finish = target.facts[1]
		}
		if target.ID == "" || target.BlockedReason != "" || byID[row.ID].ID != "" || row.SubjectDigest != target.SubjectDigest ||
			!validDigest(row.ReportDigest) || !plan.contains(row.StartedAt) || !plan.contains(row.FinishedAt) || row.FinishedAt.Before(row.StartedAt) ||
			row.StartFact != start || row.FinishFact != finish ||
			(row.Outcome != timingVerified && row.Outcome != timingTimeout && row.Outcome != timingViolated) {
			return drift, activation, nil, "", errors.New("timing observation is duplicate, out of scope or lacks original evidence")
		}
		byID[row.ID] = row
	}
	drift, ds := timingPercentile(plan.Drift, byID, plan.ClockUncertaintyNS, 60*time.Second)
	activation, as := timingPercentile(plan.Activation, byID, plan.ClockUncertaintyNS, 120*time.Second)
	state := mergeOperationalStatus(ds, as)
	var recovery []recoveryResult
	for _, trial := range plan.Recovery {
		row, measured := byID[trial.ID]
		r := recoveryResult{ID: trial.ID, RecoveryCase: trial.RecoveryCase, Status: Blocked, Reason: trial.BlockedReason}
		if measured {
			r.UpperNS = upperDuration(row, plan.ClockUncertaintyNS)
			r.Outcome = row.Outcome
			r.Status = Fail
			if row.Outcome == timingVerified && r.UpperNS <= int64(5*time.Minute) {
				r.Status = Pass
			}
		}
		state = mergeOperationalStatus(state, r.Status)
		recovery = append(recovery, r)
	}
	return drift, activation, recovery, state, nil
}

func timingFacts(group int, category string) [2]string {
	switch group {
	case 0:
		return [2]string{"BENIGN_DRIFT_INJECTED_CONTROL_PLANE_AVAILABLE", "DRIFT_OBSERVED"}
	case 1:
		return [2]string{"AUTHORIZED_PREPARED_ONLINE_ELIGIBLE", "FULL_SCOPE_VERIFIED"}
	default:
		return [2]string{"AUTHORIZED_RECOVERY_" + category, "RECOVERY_POSTCONDITION_VERIFIED"}
	}
}

func upperDuration(row timingObservation, uncertainty int64) int64 {
	return int64(row.FinishedAt.Sub(row.StartedAt)) + uncertainty
}

func timingPercentile(targets []scheduledTrial, byID map[string]timingObservation, uncertainty int64, limit time.Duration) (timingSummary, Status) {
	result := timingSummary{Expected: len(targets)}
	var durations []int64
	for _, trial := range targets {
		row, ok := byID[trial.ID]
		if !ok {
			continue
		}
		result.Observed++
		switch row.Outcome {
		case timingTimeout:
			result.Timeouts++
		case timingViolated:
			result.Violations++
		case timingVerified:
			duration := upperDuration(row, uncertainty)
			if duration <= int64(limit) {
				result.Within++
			}
			durations = append(durations, duration)
		}
	}
	if result.Expected < 100 || result.Observed != result.Expected {
		return result, Blocked
	}
	rank := (99*result.Expected + 99) / 100
	if rank <= len(durations) {
		slices.Sort(durations)
		result.P99Known, result.P99UpperNS = true, durations[rank-1]
	}
	if result.Within < rank {
		return result, Fail
	}
	return result, Pass
}

func mergeOperationalStatus(a, b Status) Status {
	if a == Fail || b == Fail {
		return Fail
	}
	if a == Blocked || b == Blocked {
		return Blocked
	}
	return Pass
}
