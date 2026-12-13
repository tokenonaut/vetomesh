package operator

import (
	"context"
	"errors"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"k8s.io/apimachinery/pkg/types"
)

var (
	ErrGuardedBindingObserved     = errors.New("a binding already records this desired generation")
	ErrGuardedBindingPending      = errors.New("exact live target approval and ledger grant are pending")
	ErrGuardedBindingGrantPending = errors.New("exact binding ledger grant is pending")
	ErrGuardedBindingFence        = errors.New("live target approval fence changed or expired")
)

// BindingOffer describes the scope an independent authority may approve.
// Only the process-held GuardedBinding can enter the writer's live path.
type BindingOffer struct {
	Target               bindingauthority.QualifiedPod `json:"target"`
	Expected             bindingauthority.Predecessor  `json:"expected"`
	ExpectedGeneration   domain.UInt64                 `json:"expectedGeneration"`
	BindingName          string                        `json:"bindingName"`
	IntentDigest         string                        `json:"intentDigest"`
	TargetSnapshotDigest string                        `json:"targetSnapshotDigest"`
	OwnerMode            api.OwnerMode                 `json:"ownerMode"`
	PolicyID             string                        `json:"policyID"`
	FencingEpoch         domain.UInt64                 `json:"fencingEpoch"`
	RecoveryEpoch        domain.UInt64                 `json:"recoveryEpoch"`
	MaxNotAfter          time.Time                     `json:"maxNotAfter"`
}

type GuardedBinding struct {
	proof    QualifiedTarget
	offer    BindingOffer
	initial  LiveObservation
	scenario string
}

func (k *KubernetesIntent) OfferBinding(ctx context.Context, d *api.MitigationDeployment, e Enrollment, authorities BindingAuthorities, q QualifiedTarget,
	scenarioID string, bundle domain.VerifiedBundle, resolved ...channel.Resolution) (*GuardedBinding, BindingOffer, error) {
	live, err := k.Observe(ctx, e, d, resolved...)
	if err != nil {
		return nil, BindingOffer{}, err
	}
	candidate, err := live.Candidate(*d, scenarioID, bundle, resolved...)
	if err != nil {
		return nil, BindingOffer{}, err
	}
	existing, generation, err := k.readBinding(ctx, d, live)
	rev := observedRevision(live)
	if err != nil || !rev.Matches(existing) {
		return nil, BindingOffer{}, errors.Join(ErrGenerationConflict, err)
	}
	if existing != nil && generation == uint64(d.Generation) {
		return nil, BindingOffer{}, ErrGuardedBindingObserved
	}
	var fence bindingFence
	if _, err := k.readAuthority(ctx, authorities.Fence, "fence.json", &fence); err != nil {
		return nil, BindingOffer{}, err
	}
	if !fence.current(d, e.TenantID, time.Now()) {
		return nil, BindingOffer{}, ErrGuardedBindingFence
	}
	guard := &GuardedBinding{proof: q, initial: live, scenario: bundle.Reference().GetDigest()}
	admission, err := guard.check(ctx, d, live)
	if err != nil {
		return nil, BindingOffer{}, err
	}
	admission, err = admission.ConfirmEnrollment()
	if err != nil {
		return nil, BindingOffer{}, err
	}
	var offer BindingOffer
	err = admission.WithCurrent(ctx, func(proof TargetEvidence) error {
		now := time.Now()
		releaseUntil := minTargetTime(bundle.ValidUntil(), now.UTC().Add(bundle.ElapsedDeadline().Sub(now)))
		maxUntil := minTargetTime(proof.ValidUntil, minTargetTime(live.ExpiresAt(), releaseUntil))
		maxUntil = minTargetTime(maxUntil, fence.ExpiresAt)
		if len(resolved) == 1 {
			maxUntil = minTargetTime(maxUntil, resolved[0].Expires())
		}
		maxUntil = maxUntil.UTC().Truncate(time.Second)
		if !now.Before(maxUntil) {
			return ErrTargetNotReady
		}
		t := proof.Target
		offer = BindingOffer{
			Target: bindingauthority.QualifiedPod{ClusterUID: types.UID(t.ClusterUID), NamespaceUID: types.UID(t.NamespaceUID),
				PodUID: types.UID(t.PodUID), NodeUID: types.UID(t.NodeUID), BootID: t.BootID, Scope: proof.Scope,
				EvidenceDigest: proof.EvidenceDigest, ObservedAt: proof.ObservedAt, ExpiresAt: proof.ValidUntil},
			Expected: rev, ExpectedGeneration: domain.UInt64(generation), BindingName: live.Evidence.BindingName,
			IntentDigest: candidate.Digest, TargetSnapshotDigest: live.Evidence.TargetSnapshotDigest,
			OwnerMode: e.OwnerMode, PolicyID: authorities.PolicyID, FencingEpoch: *fence.FencingEpoch,
			RecoveryEpoch: *fence.RecoveryEpoch, MaxNotAfter: maxUntil,
		}
		return nil
	})
	if err != nil {
		return nil, BindingOffer{}, err
	}
	guard.offer = offer
	return guard, offer, nil
}

func (f bindingFence) current(d *api.MitigationDeployment, tenant string, now time.Time) bool {
	return f.TenantID == tenant && f.DeploymentUID == d.UID && f.FencingEpoch != nil && *f.FencingEpoch != 0 &&
		f.RecoveryEpoch != nil && f.Revoked != nil && !*f.Revoked && now.Before(f.ExpiresAt) &&
		f.ExpiresAt.Sub(now) <= bindingAuthorityMaxAge
}

// CheckBindingOffer only reads the pinned authorities and the separate ledger.
// A pending or incompatible approval spends no durable writer attempt.
func (k *KubernetesIntent) CheckBindingOffer(ctx context.Context, d *api.MitigationDeployment, a BindingAuthorities,
	g *GuardedBinding, confirm func(context.Context, bindingauthority.Approval) error, resolved ...channel.Resolution) error {
	if g == nil || confirm == nil || !time.Now().Before(g.offer.MaxNotAfter) {
		return ErrTargetNotReady
	}
	if err := g.proof.roster.WithCurrent(func(time.Time) error { return ctx.Err() }); err != nil {
		return err
	}
	var fence bindingFence
	if _, err := k.readAuthority(ctx, a.Fence, "fence.json", &fence); err != nil {
		return errors.Join(ErrGuardedBindingFence, err)
	}
	var approved bindingApproval
	if _, err := k.readAuthority(ctx, a.Approval, "approval.json", &approved); err != nil {
		return errors.Join(ErrGuardedBindingPending, err)
	}
	if !fence.current(d, g.proof.evidence.Target.TenantID, time.Now()) ||
		*fence.FencingEpoch != g.offer.FencingEpoch || *fence.RecoveryEpoch != g.offer.RecoveryEpoch {
		return ErrGuardedBindingFence
	}
	if !g.matchesApproval(approved, d) || !approved.matchesChannel(resolved) {
		return ErrGuardedBindingPending
	}
	if err := confirm(ctx, bindingauthority.Approval(approved)); err != nil {
		return errors.Join(ErrGuardedBindingPending, ErrGuardedBindingGrantPending, err)
	}
	return nil
}

func (g *GuardedBinding) matchesApproval(a bindingApproval, d *api.MitigationDeployment) bool {
	want, got := g.offer, a.Target
	if !got.ObservedAt.Equal(want.Target.ObservedAt) || !got.ExpiresAt.Equal(want.Target.ExpiresAt) {
		return false
	}
	got.ObservedAt, got.ExpiresAt = want.Target.ObservedAt, want.Target.ExpiresAt
	return got == want.Target && a.TenantID == g.proof.evidence.Target.TenantID && a.OwnerMode == want.OwnerMode &&
		a.DeploymentUID == d.UID && a.DeploymentGeneration == d.Generation && a.DeploymentResourceVersion == d.ResourceVersion &&
		a.Expected == want.Expected && a.Spec.ExpectedGeneration == want.ExpectedGeneration &&
		a.Spec.IntentDigest == want.IntentDigest && a.Spec.TargetSnapshotDigest == want.TargetSnapshotDigest &&
		a.Spec.ScenarioDigest == g.scenario && a.Spec.FencingEpoch == want.FencingEpoch && a.Spec.RecoveryEpoch == want.RecoveryEpoch &&
		a.Spec.Authorization != nil && a.Spec.Authorization.Message.GetPolicyId() == want.PolicyID &&
		time.Now().Before(a.Spec.NotAfter.Time) && !a.Spec.NotAfter.After(want.MaxNotAfter)
}

func (g *GuardedBinding) check(ctx context.Context, d *api.MitigationDeployment, live LiveObservation) (TargetAdmission, error) {
	if !g.initial.SameInputs(live) || live.LeaseRenewedAt.Before(g.initial.LeaseRenewedAt) {
		return TargetAdmission{}, ErrTargetNotReady
	}
	a, err := g.proof.Check(ctx)
	if err != nil || !a.Corroborates(*d, live) {
		return TargetAdmission{}, ErrTargetNotReady
	}
	return a, nil
}
