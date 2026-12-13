package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

const (
	preparedSource  = "KUBERNETES_INTENT_PREPARED_OBSERVATIONS"
	liveSource      = "KUBERNETES_OBSERVATIONS"
	qualifiedSource = "KUBERNETES_ENROLLED_RUNTIME"
	evidenceMaxAge  = 10 * time.Second
)

var errObservationEnrollmentChanged = errors.New("Kubernetes observation enrollment changed")

type liveReport struct {
	planReport
	*operator.LiveEvidence
	TargetEvidence  *operator.TargetEvidence `json:"targetEvidence,omitempty"`
	Namespace       string                   `json:"namespace"`
	Name            string                   `json:"name"`
	UID             string                   `json:"deploymentUID,omitempty"`
	ResourceVersion string                   `json:"deploymentResourceVersion,omitempty"`
	EvidenceState   string                   `json:"evidenceState"`
	Reason          string                   `json:"reason,omitempty"`
}

type observationInput struct {
	viewPath, enrollmentPath string
	enrollment               operator.Enrollment
	pinnedEnrollment         []byte
	runtime                  *targetInput
}

func (o observationInput) enrollmentCurrent() bool {
	data, err := readTargetInput(o.enrollmentPath, scenario.MaxInputBytes)
	return err == nil && bytes.Equal(data, o.pinnedEnrollment)
}

func sameTrust(a, b releaseTrustSnapshot) bool {
	return a.evidenceID == b.evidenceID && bytes.Equal(a.Policy, b.Policy) &&
		bytes.Equal(a.Publisher, b.Publisher) && bytes.Equal(a.Attestation, b.Attestation)
}

func reconcile(ctx context.Context, intent *operator.KubernetesIntent, opts previewOptions, observations observationInput, namespace, name string, out io.Writer) error {
	var last liveReport
	var lastView []byte
	var lastLive operator.LiveObservation
	var verified domain.VerifiedBundle
	var verificationInputs releaseTrustSnapshot
	var verifiedUID, verifiedRevision string
	enc := json.NewEncoder(out)
	publish := func(report liveReport) error {
		if report == last {
			return nil
		}
		last = report
		return enc.Encode(struct {
			liveReport
			ObservedAt time.Time `json:"observedAt"`
		}{report, time.Now().UTC()})
	}
	source := preparedSource
	isLive := observations.enrollmentPath != ""
	if isLive {
		source = liveSource
	}
	return intent.Run(ctx, func(ctx context.Context, read operator.IntentRead) error {
		report := liveReport{
			Namespace: namespace, Name: name,
			planReport: planReport{Source: source, KubernetesWrite: "NOT_ATTEMPTED", NodeState: "UNKNOWN"},
		}
		reject := func(state, reason string) error {
			report.EvidenceState, report.Reason = state, reason
			return publish(report)
		}
		d := read.Deployment
		if d == nil {
			verified = domain.VerifiedBundle{}
			state := "INTENT_UNAVAILABLE"
			switch read.Reason {
			case "intent_absent":
				state = "INTENT_ABSENT"
			case "reconciliation_stopped":
				state = "STOPPED"
			}
			return reject(state, read.Reason)
		}
		report.UID, report.ResourceVersion, report.Generation = string(d.UID), d.ResourceVersion, uint64(d.Generation)
		if d.DeletionTimestamp != nil {
			return reject("INTENT_ABSENT", "intent_terminating")
		}
		if d.Spec.Scenario.Validate() != nil {
			return reject("PREVIEW_REJECTED", "release_not_pinned")
		}
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		selected, err := opts.resolve(ctx, d)
		if err != nil {
			return reject("PREVIEW_REJECTED", "release_selection_unavailable")
		}
		var view operator.PreparedView
		var raw []byte
		var live operator.LiveObservation
		if isLive {
			if !observations.enrollmentCurrent() {
				return reject("PREVIEW_REJECTED", "observation_enrollment_changed")
			}
			live, err = intent.Observe(ctx, observations.enrollment, d, selected.resolutions()...)
			if err != nil {
				return reject("PREVIEW_REJECTED", "live_observations_unavailable")
			}
		} else {
			raw, err = oci.ReadSidecar(observations.viewPath, scenario.MaxInputBytes)
			if err != nil || readJSON(bytes.NewReader(raw), &view) != nil {
				return reject("PREVIEW_REJECTED", "prepared_view_invalid")
			}
			if view.DeploymentUID != d.UID || view.DeploymentGeneration != d.Generation ||
				view.DeploymentResourceVersion != d.ResourceVersion || view.TenantID != d.Spec.TenantID {
				return reject("PREVIEW_REJECTED", "prepared_view_revision_mismatch")
			}
			if now := time.Now(); now.Before(view.Target.ObservedAt) || !now.Before(view.Target.ExpiresAt) {
				return reject("PREVIEW_REJECTED", "prepared_view_stale")
			}
		}
		snapshot, err := opts.snapshot(ctx, selected)
		if err != nil {
			return reject("PREVIEW_REJECTED", "trust_inputs_unavailable")
		}
		selected.evidenceID = snapshot.evidenceID
		var channelDigest string
		if selected.channel != nil {
			channelDigest = selected.channel.EnvelopeDigest()
		}
		needsVerification := verifiedUID != report.UID || verifiedRevision != report.ResourceVersion ||
			verified.Reference().GetDigest() != selected.ref.Digest ||
			!sameTrust(snapshot, verificationInputs) || !verified.CurrentAt(time.Now())
		if (last.EvidenceState == "PREVIEW_READY" || last.EvidenceState == "OBSERVATION_CANDIDATE") &&
			(last.UID != report.UID || last.ResourceVersion != report.ResourceVersion ||
				!bytes.Equal(raw, lastView) || (isLive && !live.SameInputs(lastLive)) ||
				channelDigest != last.ChannelEnvelopeDigest || needsVerification) {
			if err := reject("PREVIEW_CHECKING", "preview_inputs_changed"); err != nil {
				return err
			}
		}
		if needsVerification {
			verified, err = opts.verify(ctx, selected, snapshot)
			if err != nil {
				return reject("PREVIEW_REJECTED", "release_unverified")
			}
			verificationInputs = snapshot
			verifiedUID, verifiedRevision = report.UID, report.ResourceVersion
		}
		targetExpiry := view.Target.ExpiresAt
		var qualification operator.QualifiedTarget
		var admission operator.TargetAdmission
		var qualifiedPlan operator.Decision
		var proofReady, planReady bool
		runtimeCtx := ctx
		if isLive {
			if _, err := live.Candidate(*d, opts.scenarioID, verified, selected.resolutions()...); err != nil {
				return reject("PREVIEW_REJECTED", "candidate_checks_failed")
			}
			targetExpiry = live.ExpiresAt()
			if input := observations.runtime; input != nil {
				var stop func()
				runtimeCtx, stop = input.watch(ctx)
				defer stop()
				var outputErr error
				qualification, err = intent.QualifyTarget(runtimeCtx, input.enrollment, input.config, input.current, func(challenge operator.TargetChallenge) error {
					outputErr = publishTargetChallenge(enc, challenge)
					return outputErr
				})
				if outputErr != nil {
					return outputErr
				}
				proofReady = err == nil
			}
		} else if _, err := operator.Preview(*d, view, opts.scenarioID, verified, selected.resolutions()...); err != nil {
			return reject("PREVIEW_REJECTED", "preview_checks_failed")
		}
		currentTrust, trustErr := opts.snapshot(ctx, selected)
		if trustErr != nil || !sameTrust(snapshot, currentTrust) {
			return reject("PREVIEW_REJECTED", "preview_inputs_changed_during_verification")
		}
		if err := opts.revalidateChannel(ctx, d, selected); err != nil {
			return reject("PREVIEW_REJECTED", "channel_changed_during_verification")
		}
		confirmStarted := time.Now()
		if isLive {
			// A release or channel read may finish after a scoped Binding or
			// target change. Recheck the exact presence or absence after it.
			latest, err := intent.Observe(ctx, observations.enrollment, d, selected.resolutions()...)
			if err != nil || !latest.SameInputs(live) || latest.LeaseRenewedAt.Before(live.LeaseRenewedAt) {
				return reject("PREVIEW_REJECTED", "live_observations_changed_during_verification")
			}
			if latest.ExpiresAt().Before(targetExpiry) {
				targetExpiry = latest.ExpiresAt()
			}
			live = latest
			if proofReady {
				qualifiedPlan, err = qualification.Preview(*d, live, opts.scenarioID, verified, selected.resolutions()...)
				planReady = err == nil
				admission, err = qualification.Check(runtimeCtx)
				proofReady = err == nil && admission.Corroborates(*d, live)
			}
		}
		if err := intent.Confirm(ctx, d); err != nil {
			return reject("INTENT_UNAVAILABLE", "intent_revision_unconfirmed")
		}
		if !isLive {
			currentView, viewErr := oci.ReadSidecar(observations.viewPath, scenario.MaxInputBytes)
			if viewErr != nil || !bytes.Equal(raw, currentView) {
				return reject("PREVIEW_REJECTED", "preview_inputs_changed_during_verification")
			}
		}
		validity := selected.publicationValidity(verified, targetExpiry, confirmStarted.Add(evidenceMaxAge))
		confirm := func() error { return opts.confirmPublication(ctx, selected, verificationInputs) }
		digest := verified.Reference().GetDigest()
		if isLive {
			candidate, err := live.Candidate(*d, opts.scenarioID, verified, selected.resolutions()...)
			if err != nil {
				return reject("PREVIEW_REJECTED", "preview_no_longer_current")
			}
			var confirmRuntime func() error
			if proofReady {
				confirmRuntime = func() error {
					checked, err := admission.ConfirmEnrollment()
					admission = checked
					return err
				}
			}
			proofReady, err = confirmLivePublication(ctx, opts, selected, verificationInputs, confirmRuntime, observations.enrollmentCurrent)
			if errors.Is(err, errObservationEnrollmentChanged) {
				return reject("PREVIEW_REJECTED", "observation_enrollment_changed")
			}
			if err != nil {
				return reject("PREVIEW_REJECTED", "preview_no_longer_current")
			}
			validUntil, err := validity.current(ctx, time.Now())
			if err != nil {
				return reject("PREVIEW_REJECTED", "preview_no_longer_current")
			}
			lastLive = live
			report.LiveEvidence = &live.Evidence
			if proofReady {
				var final operator.TargetEvidence
				err := admission.WithCurrent(runtimeCtx, func(target operator.TargetEvidence) error {
					bound := validity
					if target.ValidUntil.Before(bound.wall) {
						bound.wall = target.ValidUntil
					}
					var err error
					validUntil, err = bound.current(ctx, time.Now())
					final = target
					return err
				})
				if err == nil {
					evidence := live.Evidence
					evidence.BootCorrelation = "VERIFIED"
					report.LiveEvidence, report.TargetEvidence = &evidence, &final
					if planReady {
						report.planReport = reportPlan(qualifiedSource, qualifiedPlan, digest)
						report.EvidenceState = "PREVIEW_READY"
					} else {
						report.Source = qualifiedSource
						report.Policy, report.IntentDigest, report.ReleaseDigest = candidate.Policy, candidate.Digest, digest
						report.EvidenceState, report.Reason = "TARGET_EVIDENCE_VERIFIED", "binding_preview_unavailable"
					}
					report.ValidUntil = validUntil
					selected.annotate(&report.planReport)
					return publish(report)
				}
				// The guarded proof may have expired since enrollment was read.
				// A candidate still needs the release and intent horizons.
				validUntil, err = validity.current(ctx, time.Now())
				if err != nil {
					return reject("PREVIEW_REJECTED", "preview_no_longer_current")
				}
			}
			report.Policy, report.IntentDigest, report.ReleaseDigest = candidate.Policy, candidate.Digest, digest
			report.EvidenceState, report.Reason = "OBSERVATION_CANDIDATE", "pod_boot_correlation_unknown"
			report.ValidUntil = validUntil
			selected.annotate(&report.planReport)
			return publish(report)
		}
		plan, err := operator.Preview(*d, view, opts.scenarioID, verified, selected.resolutions()...)
		if _, currentErr := validity.current(ctx, time.Now()); err != nil || currentErr != nil {
			return reject("PREVIEW_REJECTED", "preview_no_longer_current")
		}
		validUntil, err := validity.admit(ctx, confirm)
		if err != nil {
			return reject("PREVIEW_REJECTED", "preview_no_longer_current")
		}
		lastView = raw
		report.planReport = reportPlan(source, plan, digest)
		report.EvidenceState, report.Reason = "PREVIEW_READY", ""
		report.ValidUntil = validUntil
		selected.annotate(&report.planReport)
		return publish(report)
	})
}

// The final durable channel check follows every local enrollment and trust
// read, including when a failed runtime input leaves only a candidate.
func confirmLivePublication(ctx context.Context, opts previewOptions, selected releaseSelection, verified releaseTrustSnapshot,
	confirmRuntime func() error, enrollmentCurrent func() bool) (bool, error) {
	runtimeCurrent := confirmRuntime != nil && confirmRuntime() == nil
	if !enrollmentCurrent() {
		return false, errObservationEnrollmentChanged
	}
	if err := opts.confirmReleaseTrust(verified); err != nil {
		return false, err
	}
	if err := opts.confirmChannel(ctx, selected); err != nil {
		return false, err
	}
	return runtimeCurrent, nil
}
