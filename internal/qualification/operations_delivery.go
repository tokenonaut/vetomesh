package qualification

import (
	"crypto/ed25519"
	"errors"
	"math"
	"regexp"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

const maxDeliveryEvents = 20_000

var deliveryIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// DeliveryEvidence is the original plan and the two exact delivery traces.
type DeliveryEvidence struct {
	Plan, Appends, Sink, SinkSignature []byte
}

type deliveryDigests struct {
	Plan          string `json:"plan"`
	Appends       string `json:"appends"`
	Sink          string `json:"sink"`
	SinkSignature string `json:"sinkSignature"`
}

// DeliveryReplayResult evaluates the delivery population without creating a case.
type DeliveryReplayResult struct {
	Version              string          `json:"version"`
	Kind                 string          `json:"kind"`
	ProfileDigest        string          `json:"profileDigest"`
	PolicyDigest         string          `json:"policyDigest"`
	Phase                Phase           `json:"phase"`
	EnvironmentID        string          `json:"environmentId"`
	ClockID              string          `json:"clockId"`
	Status               Status          `json:"status"`
	Digests              deliveryDigests `json:"digests"`
	Delivery             deliverySummary `json:"delivery"`
	Signed               bool            `json:"signed"`
	ActivationAuthorized bool            `json:"activationAuthorized"`
}

// ReplayDelivery checks retained delivery measurements using the existing
// qualification enrollment and an independent pin for the original append trace.
func ReplayDelivery(p QualificationProfile, phase Phase, expectedAppendDigest string, b DeliveryEvidence) (DeliveryReplayResult, error) {
	now, err := p.current()
	if err != nil {
		return DeliveryReplayResult{}, err
	}
	if !validPhase(phase) || !p.permitsExecutedPhase(phase) {
		return DeliveryReplayResult{}, errors.New("delivery replay requires an eligible qualification phase")
	}
	if !validDigest(expectedAppendDigest) || len(b.Appends) > maxOperationsTrace || digest(b.Appends) != expectedAppendDigest {
		return DeliveryReplayResult{}, errors.New("original append trace differs from its independent SHA-256 pin or exceeds its byte limit")
	}
	plan, scope, err := p.enrolledOperationsPlan(phase, now, b.Plan)
	if err != nil {
		return DeliveryReplayResult{}, err
	}
	key, err := p.enrolledSink(plan, b)
	if err != nil {
		return DeliveryReplayResult{}, err
	}
	delivery, status, err := measureDelivery(plan, scope, key, b)
	if err != nil {
		return DeliveryReplayResult{}, err
	}
	out := DeliveryReplayResult{
		Version: Version, Kind: "DELIVERY_REPLAY_ONLY", ProfileDigest: p.digest, PolicyDigest: p.policyDigest,
		Phase: scope.Phase, EnvironmentID: scope.EnvironmentID, ClockID: scope.ClockID, Status: status,
		Digests:  deliveryDigests{scope.PlanDigest, expectedAppendDigest, digest(b.Sink), digest(b.SinkSignature)},
		Delivery: delivery,
	}
	if err := p.checkCurrent(); err != nil {
		return DeliveryReplayResult{}, err
	}
	return out, nil
}

func (p QualificationProfile) enrolledSink(plan operationPlan, b DeliveryEvidence) (credential, error) {
	key, err := parseCredential(plan.Delivery.SinkPublicKey)
	if err != nil || key.id == p.qa.id || len(b.SinkSignature) != ed25519.SignatureSize || len(b.Sink) > maxOperationsTrace {
		return credential{}, errors.New("a separate enrolled sink readback signature is required")
	}
	for _, source := range p.keys {
		if key.id == source.id {
			return credential{}, errors.New("sink readback key must be separate from all producer and QA keys")
		}
	}
	return key, nil
}

type appendObservation struct {
	Sequence     uint64    `json:"sequence"`
	EventID      string    `json:"eventID"`
	Digest       string    `json:"digest"`
	NativeSHA256 string    `json:"nativeSHA256"`
	AppendedAt   time.Time `json:"appendedAt"`
}

type sinkObservation struct {
	Sequence     uint64                     `json:"sequence,omitempty"`
	Outcome      string                     `json:"outcome,omitempty"`
	Receipt      *telemetry.DeliveryReceipt `json:"receipt,omitempty"`
	Confirmation *postDurableConfirmation   `json:"confirmation,omitempty"`
	Readback     *sinkReadback              `json:"readback,omitempty"`
}

type postDurableConfirmation struct {
	ObservedAt   time.Time `json:"observedAt"`
	ReportDigest string    `json:"reportDigest"`
}

type sinkReadback struct {
	HealthyFrom        time.Time `json:"healthyFrom"`
	HealthyThrough     time.Time `json:"healthyThrough"`
	HealthReportDigest string    `json:"healthReportDigest"`
	ReconciledAt       time.Time `json:"reconciledAt"`
}

type deliverySummary struct {
	Expected    int `json:"expected"`
	Appended    int `json:"appended"`
	Verified    int `json:"verified"`
	Within30    int `json:"within30Seconds"`
	Late        int `json:"outside30Seconds"`
	Unconfirmed int `json:"missingPostDurableConfirmation"`
	Missing     int `json:"confirmedMissingAfterDrain"`
	Unobserved  int `json:"unobserved"`
}

func measureDelivery(plan operationPlan, scope traceScope, key credential, b DeliveryEvidence) (deliverySummary, Status, error) {
	d := plan.Delivery
	var result deliverySummary
	if d.Count < 1 || d.Count > maxDeliveryEvents || d.FirstSequence == 0 || uint64(d.Count-1) > math.MaxUint64-d.FirstSequence ||
		!deliveryIdentity.MatchString(d.DestinationID) || !plan.contains(d.HealthyStart) || !plan.contains(d.HealthyEnd) ||
		!plan.contains(d.DrainEnd) || !d.HealthyStart.Before(d.HealthyEnd) || d.DrainEnd.Before(d.HealthyEnd.Add(30*time.Second)) {
		return result, "", errors.New("delivery requires a bounded enrolled stream, destination, healthy window and drain deadline")
	}
	if _, err := deliveryEvent(d.Stream, d.FirstSequence); err != nil {
		return result, "", errors.New("delivery plan stream is invalid")
	}
	if !ed25519.Verify(key.key, pae(operationsSinkMedia, b.Sink), b.SinkSignature) {
		return result, "", errors.New("original sink readback does not match the independently enrolled signature")
	}
	appends, err := traceRows[appendObservation](b.Appends, scope, d.Count)
	if err != nil {
		return result, "", err
	}
	sink, err := traceRows[sinkObservation](b.Sink, scope, d.Count+1)
	if err != nil {
		return result, "", err
	}
	if len(sink) == 0 || sink[len(sink)-1].Readback == nil || sink[len(sink)-1].Sequence != 0 ||
		sink[len(sink)-1].Outcome != "" || sink[len(sink)-1].Receipt != nil || sink[len(sink)-1].Confirmation != nil {
		return result, "", errors.New("signed delivery readback lacks the completed drain and health observation")
	}
	audit := sink[len(sink)-1].Readback
	uncertainty := time.Duration(plan.ClockUncertaintyNS)
	if !plan.contains(audit.HealthyFrom) || !plan.contains(audit.HealthyThrough) || !plan.contains(audit.ReconciledAt) ||
		!validDigest(audit.HealthReportDigest) || d.HealthyStart.Sub(audit.HealthyFrom) < uncertainty ||
		audit.HealthyThrough.Sub(d.HealthyEnd) < 30*time.Second+uncertainty || audit.ReconciledAt.Before(audit.HealthyThrough) ||
		audit.ReconciledAt.Sub(d.DrainEnd) < uncertainty || plan.WindowEnd.Sub(audit.ReconciledAt) < uncertainty {
		return result, "", errors.New("sink readback health or completed drain window does not match enrollment")
	}
	accepted := make(map[uint64]appendObservation, len(appends))
	for _, a := range appends {
		if a.Sequence < d.FirstSequence || a.Sequence-d.FirstSequence >= uint64(d.Count) || accepted[a.Sequence].Sequence != 0 ||
			!utc(a.AppendedAt) || a.AppendedAt.Before(d.HealthyStart) || a.AppendedAt.After(d.HealthyEnd) ||
			!validRawDigest(a.Digest) || !validRawDigest(a.NativeSHA256) {
			return result, "", errors.New("invalid, duplicate or unscoped durable append evidence")
		}
		// Event IDs derive only from stream and sequence, as in the offline drain check.
		identity, err := deliveryEvent(d.Stream, a.Sequence)
		if err != nil || identity.ID() != a.EventID {
			return result, "", errors.New("durable append event ID does not bind to the enrolled stream and sequence")
		}
		accepted[a.Sequence] = a
	}
	result.Expected, result.Appended = d.Count, len(accepted)
	seen := make(map[uint64]bool, len(sink)-1)
	for _, entry := range sink[:len(sink)-1] {
		a, ok := accepted[entry.Sequence]
		if !ok || seen[entry.Sequence] || entry.Readback != nil {
			return result, "", errors.New("sink readback includes a duplicate or unenrolled append")
		}
		seen[entry.Sequence] = true
		if entry.Outcome == "MISSING" && entry.Receipt == nil && entry.Confirmation == nil {
			result.Missing++
			continue
		}
		r := entry.Receipt
		if entry.Outcome != "FOUND" || r == nil || r.Fact != telemetry.ReceivedDurably || r.EventID != a.EventID ||
			r.Digest != a.Digest || r.NativeSHA256 != a.NativeSHA256 || !deliveryIdentity.MatchString(r.AckID) ||
			r.Boundary != telemetry.FinalDestinationCommit || r.BoundaryID != d.DestinationID ||
			!plan.contains(r.CommittedAt) || r.CommittedAt.After(audit.ReconciledAt) || r.CommittedAt.Sub(a.AppendedAt) < -uncertainty {
			return result, "", errors.New("sink readback does not match the exact durable append and enrolled final receipt")
		}
		result.Verified++
		confirmation := entry.Confirmation
		if confirmation == nil {
			result.Unconfirmed++
			continue
		}
		// A store may put a timestamp in the receipt before it commits. Only
		// the independent observation of a durable completion bounds latency.
		upper := confirmation.ObservedAt.Sub(a.AppendedAt) + uncertainty
		if !plan.contains(confirmation.ObservedAt) || !validDigest(confirmation.ReportDigest) ||
			confirmation.ObservedAt.After(audit.ReconciledAt) || confirmation.ObservedAt.Sub(r.CommittedAt) < -uncertainty || upper < 0 {
			return result, "", errors.New("invalid post-durability confirmation for the exact final receipt")
		}
		if upper <= 30*time.Second {
			result.Within30++
		} else {
			result.Late++
		}
	}
	result.Unobserved = result.Expected - result.Verified - result.Missing
	if result.Missing > 0 {
		return result, Fail, nil
	}
	if (result.Within30+result.Unconfirmed+result.Unobserved)*1000 < result.Expected*999 {
		return result, Fail, nil
	}
	if result.Unobserved > 0 || result.Expected < 10_000 || result.Within30*1000 < result.Expected*999 {
		return result, Blocked, nil
	}
	return result, Pass, nil
}

func deliveryEvent(stream telemetry.Stream, sequence uint64) (telemetry.Envelope, error) {
	return telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: sequence, Fact: telemetry.Matched, Native: []byte("identity")})
}

func validRawDigest(d string) bool { return validDigest("sha256:" + d) }
