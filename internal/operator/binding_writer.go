package operator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const bindingApprovalAnnotation = api.GroupName + "/binding-approval"

var ErrBindingWriteUnknown = errors.New("binding write outcome unknown after authoritative read")

// BindingWriteRejected reports a definitive HTTP refusal of a sent request.
type BindingWriteRejected struct{ StatusCode int }

func (e BindingWriteRejected) Error() string {
	return fmt.Sprintf("Kubernetes refused binding write: HTTP %d", e.StatusCode)
}

// BindingWriteResult acknowledges Kubernetes desired intent only.
type BindingWriteResult struct {
	Outcome              string      `json:"outcome"`
	BindingName          string      `json:"bindingName"`
	BindingUID           string      `json:"bindingUID"`
	ResourceVersion      string      `json:"resourceVersion"`
	Generation           int64       `json:"generation"`
	NotAfter             metav1.Time `json:"notAfter"`
	ActivationAuthorized bool        `json:"activationAuthorized"`
	AuthorityConsistency string      `json:"authorityConsistency"`
}

// ReadDeployment reads the named intent from the authenticated API.
func (k *KubernetesIntent) ReadDeployment(ctx context.Context) (*api.MitigationDeployment, error) {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	body, err := k.read(ctx, true, "")
	if err != nil {
		return nil, err
	}
	raw, err := readKubernetesJSON(body)
	if err != nil {
		return nil, err
	}
	return k.deployment(raw)
}

func (k *KubernetesIntent) bindingCollection() string {
	return "/apis/" + api.SchemeGroupVersion.String() + "/namespaces/" + k.namespace + "/mitigationbindings"
}

func (k *KubernetesIntent) readBinding(ctx context.Context, d *api.MitigationDeployment, o LiveObservation) (*api.MitigationBinding, uint64, error) {
	name := o.Evidence.BindingName
	raw, err := k.observePath(ctx, k.bindingCollection()+"/"+name, nil)
	if errors.Is(err, kubeStatus(http.StatusNotFound)) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return decodeBinding(raw, name, d, o)
}

func decodeBinding(raw []byte, name string, d *api.MitigationDeployment, o LiveObservation) (*api.MitigationBinding, uint64, error) {
	var wire struct {
		metav1.TypeMeta   `json:",inline"`
		metav1.ObjectMeta `json:"metadata"`
		Spec              api.MitigationBindingSpec `json:"spec"`
		Status            json.RawMessage           `json:"status"`
	}
	if err := decodeKubernetes(raw, &wire); err != nil || wire.Name != name {
		return nil, 0, ErrBindingUnknown
	}
	binding := api.MitigationBinding{TypeMeta: wire.TypeMeta, ObjectMeta: wire.ObjectMeta, Spec: wire.Spec}
	target, generation, err := correlateBinding(d, binding, o.view, d.Namespace+"/"+string(d.UID))
	if err != nil || target != o.view.Target.ID {
		return nil, 0, errors.Join(ErrBindingUnknown, err)
	}
	return &binding, generation, nil
}

func observedRevision(o LiveObservation) bindingRevision {
	e := o.Evidence
	return bindingRevision{State: e.BindingObservation, UID: e.BindingUID, ResourceVersion: e.BindingResourceVersion, Generation: e.BindingGeneration}
}

func bindingResult(outcome string, b *api.MitigationBinding) BindingWriteResult {
	return BindingWriteResult{Outcome: outcome, BindingName: b.Name, BindingUID: string(b.UID), ResourceVersion: b.ResourceVersion,
		Generation: b.Generation, NotAfter: b.Spec.NotAfter, AuthorityConsistency: "PRE_WRITE_RECHECK"}
}

func sameApprovedBinding(b *api.MitigationBinding, wanted api.MitigationBinding, expected bindingRevision) bool {
	return b != nil && b.Annotations[bindingApprovalAnnotation] == wanted.Annotations[bindingApprovalAnnotation] &&
		b.Annotations[deploymentGenerationAnnotation] == wanted.Annotations[deploymentGenerationAnnotation] &&
		(expected.State != Present || (string(b.UID) == expected.UID && b.Generation > expected.Generation && b.ResourceVersion != expected.ResourceVersion)) &&
		sameKubernetesJSON(b.Spec, wanted.Spec)
}

// BindingChecks carries the independent release and authority admission checks.
// RefreshRelease checks any remote release inputs before the final Kubernetes reads.
// ConfirmLocal rechecks local trust and durable channel state after the ledger check.
type BindingChecks struct {
	RefreshRelease func(context.Context) error
	ConfirmGrant   func(context.Context, bindingauthority.Approval) error
	ConfirmLocal   func(context.Context) error
	GuardedTarget  *GuardedBinding
}

// WriteBinding sends at most one mutation. The binding itself has an atomic
// Kubernetes CAS. Other objects are checked with most-recent GETs before dispatch.
func (k *KubernetesIntent) WriteBinding(ctx context.Context, d *api.MitigationDeployment, e Enrollment, authorities BindingAuthorities, stateDir, scenarioID string, bundle domain.VerifiedBundle, checks BindingChecks, resolved ...channel.Resolution) (BindingWriteResult, error) {
	defer k.client.CloseIdleConnections()
	if d == nil || checks.ConfirmLocal == nil || checks.ConfirmGrant == nil ||
		(d.Spec.Scenario.SignedChannel != nil && checks.RefreshRelease == nil) {
		return BindingWriteResult{}, errors.New("writer requires a verified release, current trust and enrolled binding authority")
	}
	if err := authorities.Validate(); err != nil {
		return BindingWriteResult{}, err
	}
	journal, err := openBindingState(stateDir)
	if err != nil {
		return BindingWriteResult{}, err
	}
	defer journal.close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	a, f, state, err := k.readAuthorities(ctx, authorities)
	if err != nil {
		return BindingWriteResult{}, err
	}
	if g := checks.GuardedTarget; g != nil && !g.matchesApproval(a, d) {
		return BindingWriteResult{}, ErrGuardedBindingPending
	}
	first, err := k.Observe(ctx, e, d, resolved...)
	if err != nil {
		return BindingWriteResult{}, err
	}
	candidate, err := first.Candidate(*d, scenarioID, bundle, resolved...)
	if err != nil {
		return BindingWriteResult{}, err
	}
	until, err := a.deadline(d, e, first, candidate, f, authorities.PolicyID, bundle, time.Now(), resolved)
	if err != nil {
		return BindingWriteResult{}, err
	}
	if err := a.validateExpected(); err != nil {
		return BindingWriteResult{}, err
	}
	controller := true
	wanted := api.MitigationBinding{
		TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "MitigationBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: first.Evidence.BindingName, Namespace: d.Namespace,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: d.APIVersion, Kind: d.Kind, Name: d.Name, UID: d.UID, Controller: &controller}},
			Annotations: map[string]string{podUIDAnnotation: string(a.Target.PodUID), deploymentGenerationAnnotation: strconv.FormatInt(d.Generation, 10),
				bindingApprovalAnnotation: fmt.Sprintf("sha256:%x", state.approval.content)}},
		Spec: a.Spec,
	}
	current, priorGeneration, err := k.readBinding(ctx, d, first)
	if err != nil {
		return BindingWriteResult{}, err
	}
	observed := observedRevision(first)
	if !observed.Matches(current) {
		return BindingWriteResult{}, fmt.Errorf("%w: binding changed during reconciliation", ErrGenerationConflict)
	}
	auth := a.Spec.Authorization.Message
	key := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s\n%s\n%s\n%s\n%s", e.ClusterUID, e.TenantID, e.DeploymentUID, auth.GetPolicyId(), auth.GetDecisionId())))
	marker := wanted.Annotations[bindingApprovalAnnotation]
	replay, err := priorBindingAttempt(journal, key, marker, current, wanted, a.Expected)
	if err != nil {
		return BindingWriteResult{}, err
	}
	if replay == "" {
		if err := a.checkPredecessor(observed, current, priorGeneration); err != nil {
			return BindingWriteResult{}, err
		}
	}
	second, err := k.Observe(ctx, e, d, resolved...)
	if err != nil || !first.SameInputs(second) {
		return BindingWriteResult{}, errors.Join(errors.New("Kubernetes binding or target changed before admission"), err)
	}
	if second.LeaseRenewedAt.Before(first.LeaseRenewedAt) {
		return BindingWriteResult{}, errors.New("assigned Node heartbeat renewal regressed before admission")
	}
	until = until.limitByObservation(second)
	if err := k.Confirm(ctx, d); err != nil {
		return BindingWriteResult{}, err
	}
	confirmAuthorities := func(ctx context.Context) error {
		_, _, latest, err := k.readAuthorities(ctx, authorities)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return cancelErr
		}
		if err != nil || latest != state {
			return errors.Join(errors.New("binding approval or recovery fence changed before admission"), err)
		}
		if !until.current(time.Now()) {
			return errors.New("binding approval or evidence expired before admission")
		}
		return nil
	}
	admit := func(ctx context.Context) error {
		var runtime TargetAdmission
		if g := checks.GuardedTarget; g != nil {
			checked, err := g.check(ctx, d, second)
			if err != nil {
				return err
			}
			runtime = checked
			if err := confirmAuthorities(ctx); err != nil {
				return err
			}
		}
		if err := checks.ConfirmGrant(ctx, bindingauthority.Approval(a)); err != nil {
			return err
		}
		if checks.GuardedTarget != nil {
			checked, err := runtime.ConfirmEnrollment()
			if err != nil {
				return err
			}
			runtime = checked
		}
		if err := checks.ConfirmLocal(ctx); err != nil {
			return err
		}
		if checks.GuardedTarget != nil {
			if err := runtime.WithCurrent(ctx, func(proof TargetEvidence) error {
				if a.Spec.NotAfter.After(proof.ValidUntil) {
					return ErrTargetNotReady
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if !bundle.CurrentAt(time.Now()) || !until.current(time.Now()) {
			return errors.New("binding approval or evidence expired before admission")
		}
		return ctx.Err()
	}
	if replay == "" && checks.GuardedTarget == nil {
		if err := admit(ctx); err != nil {
			return BindingWriteResult{}, err
		}
	}
	if checks.RefreshRelease != nil {
		if err := checks.RefreshRelease(ctx); err != nil {
			return BindingWriteResult{}, err
		}
		fresh, err := k.Observe(ctx, e, d, resolved...)
		if err != nil || !second.SameInputs(fresh) || fresh.LeaseRenewedAt.Before(second.LeaseRenewedAt) {
			return BindingWriteResult{}, errors.Join(errors.New("Kubernetes binding or target changed during release revalidation"), err)
		}
		until = until.limitByObservation(fresh)
		second = fresh
		if err := k.Confirm(ctx, d); err != nil {
			return BindingWriteResult{}, err
		}
		if err := ctx.Err(); err != nil {
			return BindingWriteResult{}, err
		}
		if !until.current(time.Now()) {
			return BindingWriteResult{}, errors.New("binding approval or evidence expired before admission")
		}
	}
	if replay == "" {
		if checks.GuardedTarget != nil {
			if err := admit(ctx); err != nil {
				return BindingWriteResult{}, err
			}
		}
		// Persist a single attempt before dispatch. A crash or uncertain reply
		// consumes the grant even when the API did not apply the mutation.
		if err := journal.create(key, bindingReservationV2+marker); err != nil {
			return BindingWriteResult{}, fmt.Errorf("reserve binding decision: %w", err)
		}
	}
	if checks.GuardedTarget == nil {
		if err := confirmAuthorities(ctx); err != nil {
			return BindingWriteResult{}, err
		}
	}
	if replay != "" {
		if err := admit(ctx); err != nil {
			return BindingWriteResult{}, err
		}
		return bindingResult(replay, current), nil
	}
	method, path, contentType, payload, err := bindingMutation(k.bindingCollection(), wanted, current)
	if err != nil {
		return BindingWriteResult{}, err
	}
	writeCtx, finish := context.WithDeadline(ctx, until.elapsed)
	defer finish()
	return k.sendBinding(writeCtx, d, second, wanted, a.Expected, method, path, contentType, payload, journal, key, admit)
}

func priorBindingAttempt(journal *bindingStateDir, key, marker string, current *api.MitigationBinding, wanted api.MitigationBinding, expected bindingRevision) (string, error) {
	used, err := journal.readDurable(key)
	if errors.Is(err, os.ErrNotExist) {
		if sameApprovedBinding(current, wanted, expected) {
			return "", errors.New("matching binding has no local decision history")
		}
		return "", nil
	}
	canPin := used == bindingReservationV2+marker
	if err != nil || (!canPin && used != marker) {
		return "", errors.Join(ErrGenerationConflict, err)
	}
	if !sameApprovedBinding(current, wanted, expected) {
		return "", ErrBindingWriteUnknown
	}
	// A legacy reservation without a receipt may already have confirmed a
	// different UID. Only the versioned reservation can adopt a first match.
	kind, err := journal.confirmReceipt(key, bindingReceipt{current.UID, bindingObserved}, canPin)
	if err != nil {
		return "", errors.Join(ErrBindingWriteUnknown, err)
	}
	if kind == bindingObserved {
		return "CONFIRMED", nil
	}
	return "REPLAYED", nil
}

func (a bindingApproval) validateExpected() error {
	r := a.Expected
	if (r.State == Absent && r.UID == "" && r.ResourceVersion == "" && r.Generation == 0 && a.Spec.ExpectedGeneration == 0) ||
		(r.State == Present && present(r.UID) && validVersion(r.ResourceVersion) && r.Generation > 0 && a.Spec.ExpectedGeneration > 0) {
		return nil
	}
	return errors.New("binding approval lacks an exact predecessor revision")
}

func (a bindingApproval) checkPredecessor(observed bindingRevision, existing *api.MitigationBinding, generation uint64) error {
	if a.Expected != observed {
		return fmt.Errorf("%w: binding approval predecessor does not match the observed revision", ErrGenerationConflict)
	}
	if existing != nil {
		prior, next := existing.Spec, a.Spec
		if !validDigest(existing.Annotations[bindingApprovalAnnotation]) || prior.Authorization == nil || next.Authorization == nil ||
			prior.Authorization.Message.GetPolicyId() != next.Authorization.Message.GetPolicyId() {
			return ErrOwnerConflict
		}
		if generation != uint64(next.ExpectedGeneration) || generation >= uint64(a.DeploymentGeneration) ||
			prior.FencingEpoch > next.FencingEpoch || prior.RecoveryEpoch > next.RecoveryEpoch ||
			prior.Authorization.Message.GetDecisionId() == next.Authorization.Message.GetDecisionId() {
			return ErrGenerationConflict
		}
	}
	return nil
}

func bindingMutation(collection string, wanted api.MitigationBinding, previous *api.MitigationBinding) (method, path, contentType string, payload []byte, err error) {
	if previous == nil {
		// Use only desired fields. The status subresource has its own owner.
		body := struct {
			metav1.TypeMeta   `json:",inline"`
			metav1.ObjectMeta `json:"metadata"`
			Spec              api.MitigationBindingSpec `json:"spec"`
		}{wanted.TypeMeta, wanted.ObjectMeta, wanted.Spec}
		payload, err = json.Marshal(body)
		return http.MethodPost, collection, "application/json", payload, err
	}
	type patchOperation struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	annotationPath := func(key string) string { return "/metadata/annotations/" + strings.ReplaceAll(key, "/", "~1") }
	payload, err = json.Marshal([]patchOperation{
		{"test", "/metadata/uid", previous.UID},
		{"test", "/metadata/resourceVersion", previous.ResourceVersion},
		{"test", "/metadata/generation", previous.Generation},
		{"replace", "/spec", wanted.Spec},
		{"add", annotationPath(deploymentGenerationAnnotation), wanted.Annotations[deploymentGenerationAnnotation]},
		{"add", annotationPath(bindingApprovalAnnotation), wanted.Annotations[bindingApprovalAnnotation]},
	})
	return http.MethodPatch, collection + "/" + wanted.Name, "application/json-patch+json", payload, err
}

func (k *KubernetesIntent) sendBinding(ctx context.Context, d *api.MitigationDeployment, o LiveObservation, wanted api.MitigationBinding, expected bindingRevision, method, path, contentType string, payload []byte, journal *bindingStateDir, key string, admit func(context.Context) error) (BindingWriteResult, error) {
	u := k.endpoint
	u.Path, u.RawQuery = path, "fieldValidation=Strict"
	req, err := k.request(ctx, method, u, bytes.NewReader(payload))
	if err != nil {
		return BindingWriteResult{}, err
	}
	req.Header.Set("Content-Type", contentType)
	if err := admit(ctx); err != nil {
		return BindingWriteResult{}, fmt.Errorf("binding decision reserved but not dispatched: %w", err)
	}
	resp, transportErr := k.client.Do(req)
	status := 0
	var returned *api.MitigationBinding
	if resp != nil {
		status = resp.StatusCode
		if (status == http.StatusCreated && method == http.MethodPost) || (status == http.StatusOK && method == http.MethodPatch) {
			if raw, err := readKubernetesJSON(resp.Body); err == nil {
				returned, _, _ = decodeBinding(raw, wanted.Name, d, o)
			}
		} else {
			resp.Body.Close()
		}
	}
	explicitRefusal := transportErr == nil && (status == http.StatusConflict || status == http.StatusUnprocessableEntity)
	// The mutation may have committed even if the request context or response failed.
	// Read the named object on a fresh context. Never resend during this invocation.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), kubeReadTimeout)
	defer cancel()
	current, _, readErr := k.readBinding(readCtx, d, o)
	if readErr == nil && sameApprovedBinding(current, wanted, expected) {
		outcome := "CONFIRMED"
		kind := bindingObserved
		if transportErr == nil && sameApprovedBinding(returned, wanted, expected) && returned.UID == current.UID {
			kind = bindingAcknowledged
			outcome = "CREATED"
			if method == http.MethodPatch {
				outcome = "UPDATED"
			}
		}
		pinned, err := journal.confirmReceipt(key, bindingReceipt{current.UID, kind}, true)
		if explicitRefusal {
			// A concurrent actor can produce the same approved Binding. Retain the
			// observed UID for replay while reporting the actual request refusal.
			return BindingWriteResult{}, errors.Join(BindingWriteRejected{StatusCode: status}, err)
		}
		if err != nil {
			return BindingWriteResult{}, errors.Join(ErrBindingWriteUnknown, err)
		}
		if pinned == bindingObserved {
			outcome = "CONFIRMED"
		}
		return bindingResult(outcome, current), nil
	}
	if explicitRefusal || (readErr == nil && transportErr == nil && status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout && status != http.StatusTooManyRequests) {
		return BindingWriteResult{}, BindingWriteRejected{StatusCode: status}
	}
	return BindingWriteResult{}, ErrBindingWriteUnknown
}
