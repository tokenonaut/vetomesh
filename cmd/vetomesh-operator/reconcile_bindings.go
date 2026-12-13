package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/operator"
)

const bindingReconcileMinInterval = time.Second

type bindingReport struct {
	planReport
	Namespace       string                       `json:"namespace"`
	Name            string                       `json:"name"`
	UID             string                       `json:"deploymentUID,omitempty"`
	ResourceVersion string                       `json:"deploymentResourceVersion,omitempty"`
	Condition       string                       `json:"condition"`
	Reason          string                       `json:"reason"`
	Binding         *operator.BindingWriteResult `json:"binding,omitempty"`
	Qualification   string                       `json:"qualification"`
	ApprovalInput   *operator.BindingOffer       `json:"approvalInput,omitempty"`
}

func reconcileBindings(ctx context.Context, out io.Writer, writer *operator.KubernetesIntent, opts previewOptions, namespace, name, enrollmentPath, authoritiesPath, statePath string, openAuthority projectorAuthorityOpener, runtimeInput *targetInput) error {
	check, closeAuthority, err := openAuthority()
	if err != nil {
		return err
	}
	defer closeAuthority()

	var last []byte
	enc := json.NewEncoder(out)
	publish := func(report bindingReport) error {
		// An authoritative replay of the same UID and revision leaves the
		// condition unchanged. Still report the original outcome on transitions.
		comparison := report
		if report.Binding != nil {
			binding := *report.Binding
			binding.Outcome = ""
			comparison.Binding = &binding
		}
		key, err := json.Marshal(comparison)
		if err != nil {
			return err
		}
		if string(key) == string(last) {
			return nil
		}
		last = key
		return enc.Encode(struct {
			bindingReport
			ObservedAt time.Time `json:"observedAt"`
		}{report, time.Now().UTC()})
	}

	var next time.Time
	return writer.Run(ctx, func(ctx context.Context, read operator.IntentRead) error {
		report := bindingReport{
			planReport: planReport{Source: "KUBERNETES_BINDING_RECONCILER", KubernetesWrite: "NOT_ATTEMPTED", NodeState: "UNKNOWN"},
			Namespace:  namespace, Name: name,
			Qualification: "EXTERNAL_APPROVAL",
		}
		if runtimeInput != nil {
			report.Qualification = "ENROLLED_RUNTIME"
		}
		condition := func(state, reason string) error {
			report.Condition, report.Reason = state, reason
			return publish(report)
		}
		d := read.Deployment
		if d == nil {
			switch read.Reason {
			case "reconciliation_stopped":
				return condition("STOPPED", read.Reason)
			case "intent_absent":
				return condition("WAITING_FOR_TRUSTED_INPUT", read.Reason)
			default:
				return condition("DEGRADED_READ", read.Reason)
			}
		}
		report.UID, report.ResourceVersion, report.Generation = string(d.UID), d.ResourceVersion, uint64(d.Generation)
		if d.DeletionTimestamp != nil {
			return condition("WAITING_FOR_TRUSTED_INPUT", "intent_terminating")
		}
		if time.Now().Before(next) {
			return nil
		}
		defer func() { next = time.Now().Add(bindingReconcileMinInterval) }()
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()

		if err := writer.Confirm(ctx, d); err != nil {
			return condition("DEGRADED_READ", "intent_revision_unconfirmed")
		}
		inputs, err := readBindingInputs(enrollmentPath, authoritiesPath)
		if err != nil {
			return condition("WAITING_FOR_TRUSTED_INPUT", "binding_inputs_unavailable")
		}
		e := inputs.enrollment
		if e.DeploymentUID != d.UID || e.TenantID != d.Spec.TenantID || e.OwnerMode != d.Spec.OwnerMode {
			return condition("CONFLICT", "intent_enrollment_mismatch")
		}
		selected, err := opts.resolve(ctx, d)
		if err != nil {
			return condition("WAITING_FOR_TRUSTED_INPUT", "release_selection_unavailable")
		}
		snapshot, err := opts.snapshot(ctx, selected)
		if err != nil {
			return condition("WAITING_FOR_TRUSTED_INPUT", "release_evidence_unavailable")
		}
		bundle, err := opts.verify(ctx, selected, snapshot)
		if err != nil {
			return condition("WAITING_FOR_TRUSTED_INPUT", "release_unverified")
		}
		selected.evidenceID = snapshot.evidenceID
		selected.annotate(&report.planReport)
		report.ReleaseDigest = bundle.Reference().GetDigest()

		var guarded *operator.GuardedBinding
		if input := runtimeInput; input != nil {
			if !bytes.Equal(inputs.enrollmentBytes, input.pinnedEnrollment) {
				return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_enrollment_changed")
			}
			runtimeCtx, stop := input.watch(ctx)
			defer stop()
			var outputErr error
			qualified, err := writer.QualifyTarget(runtimeCtx, e, input.config, input.current, func(challenge operator.TargetChallenge) error {
				outputErr = publishTargetChallenge(enc, challenge)
				return outputErr
			})
			if outputErr != nil {
				return outputErr
			}
			if err != nil {
				if runtimeEnrollmentChanged(runtimeCtx, err) {
					return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_enrollment_changed")
				}
				return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_proof_unavailable")
			}
			proof, offer, err := writer.OfferBinding(runtimeCtx, d, e, inputs.authorities, qualified, opts.scenarioID, bundle, selected.resolutions()...)
			switch {
			case err != nil && runtimeEnrollmentChanged(runtimeCtx, err):
				return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_enrollment_changed")
			case errors.Is(err, operator.ErrGuardedBindingObserved):
				return condition("WAITING_FOR_TRUSTED_INPUT", "current_generation_already_observed")
			case errors.Is(err, operator.ErrGuardedBindingFence):
				return condition("WAITING_FOR_TRUSTED_INPUT", "binding_fence_unavailable")
			case err != nil:
				return condition("WAITING_FOR_TRUSTED_INPUT", "qualified_binding_offer_unavailable")
			}
			report.ApprovalInput = &offer
			if err := condition("WAITING_FOR_APPROVAL", "independent_approval_required"); err != nil {
				return err
			}
			wait, finish := context.WithDeadline(runtimeCtx, offer.MaxNotAfter)
			err = waitForBindingGrant(wait, func(ctx context.Context) error {
				return writer.CheckBindingOffer(ctx, d, inputs.authorities, proof, check, selected.resolutions()...)
			})
			finish()
			report.ApprovalInput = nil
			switch {
			case err != nil && runtimeEnrollmentChanged(runtimeCtx, err):
				return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_enrollment_changed")
			case errors.Is(err, operator.ErrGuardedBindingFence):
				return condition("WAITING_FOR_TRUSTED_INPUT", "binding_fence_changed")
			case errors.Is(err, context.DeadlineExceeded) && errors.Is(err, operator.ErrGuardedBindingGrantPending):
				return condition("WAITING_FOR_TRUSTED_INPUT", "binding_ledger_grant_unavailable_before_expiry")
			case errors.Is(err, context.DeadlineExceeded):
				return condition("WAITING_FOR_TRUSTED_INPUT", "binding_approval_window_expired")
			case err != nil:
				return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_proof_no_longer_current")
			}
			guarded, ctx = proof, runtimeCtx
		}

		result, err := writer.WriteBinding(ctx, d, e, inputs.authorities, statePath, opts.scenarioID, bundle, operator.BindingChecks{
			ConfirmGrant:  check,
			GuardedTarget: guarded,
			RefreshRelease: func(ctx context.Context) error {
				current, err := opts.snapshot(ctx, selected)
				if err != nil || !sameTrust(snapshot, current) {
					return errReleaseRevalidation
				}
				if err := opts.revalidateChannel(ctx, d, selected); err != nil {
					return errors.Join(errReleaseRevalidation, err)
				}
				return nil
			},
			ConfirmLocal: func(ctx context.Context) error {
				return confirmBindingInputs(ctx, opts, selected, snapshot, inputs.confirm)
			},
		}, selected.resolutions()...)
		var rejected operator.BindingWriteRejected
		switch {
		case err == nil:
			report.Binding, report.KubernetesWrite = &result, "RECORDED"
			return condition("RECORDED_DESIRED_INTENT", "binding_authoritatively_confirmed")
		case errors.As(err, &rejected):
			report.KubernetesWrite = "REJECTED"
			if rejected.StatusCode == http.StatusConflict || rejected.StatusCode == http.StatusUnprocessableEntity {
				return condition("CONFLICT", "binding_write_rejected")
			}
			return condition("WAITING_FOR_TRUSTED_INPUT", "binding_write_rejected")
		case errors.Is(err, operator.ErrBindingWriteUnknown):
			report.KubernetesWrite = "UNCONFIRMED"
			return condition("COMMIT_UNCERTAIN", "binding_commit_unconfirmed")
		case guarded != nil && runtimeEnrollmentChanged(ctx, err):
			return condition("WAITING_FOR_TRUSTED_INPUT", "runtime_enrollment_changed")
		case errors.Is(err, operator.ErrOwnerConflict), errors.Is(err, operator.ErrGenerationConflict), errors.Is(err, bindingauthority.ErrConflict):
			return condition("CONFLICT", "binding_revision_or_authority_conflict")
		case errors.Is(err, errReleaseRevalidation):
			return condition("WAITING_FOR_TRUSTED_INPUT", "release_changed_before_admission")
		case errors.Is(err, bindingauthority.ErrUnavailable), errors.Is(err, operator.ErrKubernetesReadUnavailable), errors.Is(err, context.DeadlineExceeded):
			return condition("DEGRADED_READ", "binding_admission_read_unavailable")
		default:
			return condition("WAITING_FOR_TRUSTED_INPUT", "binding_admission_rejected")
		}
	})
}

func runtimeEnrollmentChanged(ctx context.Context, err error) bool {
	return errors.Is(err, errTargetEnrollmentChanged) || errors.Is(context.Cause(ctx), errTargetEnrollmentChanged)
}

func waitForBindingGrant(ctx context.Context, check func(context.Context) error) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var pending error
	deadline, bounded := ctx.Deadline()
	waitErr := func() error {
		if err := ctx.Err(); err != nil {
			return errors.Join(err, pending)
		}
		// The context timer can run after a check crosses the offer cutoff.
		if bounded && !time.Now().Before(deadline) {
			return errors.Join(context.DeadlineExceeded, pending)
		}
		return nil
	}
	for {
		if err := waitErr(); err != nil {
			return err
		}
		err := check(ctx)
		if err := waitErr(); err != nil {
			return err
		}
		if !errors.Is(err, operator.ErrGuardedBindingPending) {
			return err
		}
		pending = err
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), pending)
		case <-tick.C:
		}
	}
}

// Read all trusted local files before confirming the durable channel decision.
func confirmBindingInputs(ctx context.Context, opts previewOptions, selected releaseSelection, snapshot releaseTrustSnapshot, confirmFiles func() error) error {
	if err := confirmFiles(); err != nil {
		return err
	}
	if err := opts.confirmReleaseTrust(snapshot); err != nil {
		return errors.Join(errReleaseRevalidation, err)
	}
	if err := opts.confirmChannel(ctx, selected); err != nil {
		return errors.Join(errReleaseRevalidation, err)
	}
	return nil
}

var errReleaseRevalidation = errors.New("release trust changed before binding admission")
