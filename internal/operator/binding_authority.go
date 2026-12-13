package operator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

const bindingAuthorityMaxAge = time.Minute

// BindingAuthorities pins ConfigMaps provisioned by separate, trusted authorities.
type BindingAuthorities struct {
	Approval ConfigMapPin `json:"approval"`
	Fence    ConfigMapPin `json:"fence"`
	PolicyID string       `json:"policyID"`
}

type ConfigMapPin struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
}

func (a BindingAuthorities) Validate() error {
	for _, pin := range []ConfigMapPin{a.Approval, a.Fence} {
		if !validUID(pin.UID) || len(validation.IsDNS1123Label(pin.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(pin.Name)) != 0 {
			return errors.New("invalid binding authority ConfigMap pin")
		}
	}
	if a.Approval.UID == a.Fence.UID || (a.Approval.Namespace == a.Fence.Namespace && a.Approval.Name == a.Fence.Name) ||
		scenario.ValidateDefinition("Identifier", a.PolicyID) != nil {
		return errors.New("binding approval and recovery fence require distinct authority records and a policy ID")
	}
	return nil
}

type bindingApproval bindingauthority.Approval
type bindingRevision = bindingauthority.Predecessor

type bindingFence struct {
	TenantID      string         `json:"tenantID"`
	DeploymentUID types.UID      `json:"deploymentUID"`
	FencingEpoch  *domain.UInt64 `json:"fencingEpoch"`
	RecoveryEpoch *domain.UInt64 `json:"recoveryEpoch"`
	Revoked       *bool          `json:"revoked"`
	ExpiresAt     time.Time      `json:"expiresAt"`
}

type authorityState struct {
	approval, fence authorityRevision
}

type authorityRevision struct {
	resourceVersion string
	content         [sha256.Size]byte
}

type bindingDeadline struct{ wall, elapsed time.Time }

func (d bindingDeadline) current(now time.Time) bool {
	return now.UTC().Before(d.wall) && now.Before(d.elapsed)
}

func (d bindingDeadline) limitByObservation(o LiveObservation) bindingDeadline {
	for _, bound := range []time.Time{o.view.Target.ObservedAt.Add(maxLiveObservationAge), o.leaseExpiry} {
		if wall := bound.UTC(); wall.Before(d.wall) {
			d.wall = wall
		}
		if bound.Before(d.elapsed) {
			d.elapsed = bound
		}
	}
	return d
}

func (k *KubernetesIntent) readAuthority(ctx context.Context, pin ConfigMapPin, key string, value any) (authorityRevision, error) {
	path := "/api/v1/namespaces/" + pin.Namespace + "/configmaps/" + pin.Name
	raw, err := k.observePath(ctx, path, nil)
	if err != nil {
		return authorityRevision{}, err
	}
	var cm struct {
		metav1.TypeMeta   `json:",inline"`
		metav1.ObjectMeta `json:"metadata"`
		Data              map[string]string `json:"data"`
		Immutable         *bool             `json:"immutable,omitempty"`
	}
	if decodeKubernetes(raw, &cm) != nil || cm.APIVersion != "v1" || cm.Kind != "ConfigMap" ||
		cm.Name != pin.Name || cm.Namespace != pin.Namespace || cm.UID != pin.UID || cm.DeletionTimestamp != nil || !validVersion(cm.ResourceVersion) || len(cm.Data) != 1 {
		return authorityRevision{}, errors.New("binding authority identity or record is invalid")
	}
	record := []byte(cm.Data[key])
	if len(record) == 0 || len(record) > 16<<10 || decodeKubernetes(record, value) != nil {
		return authorityRevision{}, errors.New("binding authority record is incomplete or invalid")
	}
	if key == "approval.json" && !bindingauthority.CompleteSpec(record) {
		return authorityRevision{}, errors.New("approved binding spec is incomplete")
	}
	return authorityRevision{cm.ResourceVersion, sha256.Sum256(record)}, nil
}

func (k *KubernetesIntent) readAuthorities(ctx context.Context, a BindingAuthorities) (bindingApproval, bindingFence, authorityState, error) {
	var approve bindingApproval
	var fence bindingFence
	ar, err := k.readAuthority(ctx, a.Approval, "approval.json", &approve)
	if err != nil {
		return approve, fence, authorityState{}, fmt.Errorf("binding approval: %w", err)
	}
	fr, err := k.readAuthority(ctx, a.Fence, "fence.json", &fence)
	if err != nil {
		return approve, fence, authorityState{}, fmt.Errorf("binding fence: %w", err)
	}
	return approve, fence, authorityState{ar, fr}, nil
}

func (a bindingApproval) deadline(d *api.MitigationDeployment, e Enrollment, o LiveObservation, desired CandidateIntent, f bindingFence, policyID string, bundle domain.VerifiedBundle, now time.Time, resolved []channel.Resolution) (bindingDeadline, error) {
	t := a.Target
	s := a.Spec
	if a.TenantID != e.TenantID || a.DeploymentUID != d.UID || a.DeploymentGeneration != d.Generation || a.DeploymentResourceVersion != d.ResourceVersion ||
		a.OwnerMode != e.OwnerMode || s.DeploymentUID != d.UID || s.IntentDigest != desired.Digest {
		return bindingDeadline{}, errors.New("binding approval does not match the current deployment and owner")
	}
	if t.Scope != "POD" || t.ClusterUID != e.ClusterUID || t.NamespaceUID != e.TargetNamespaceUID || t.PodUID != o.view.PodUID || t.NodeUID != o.view.NodeUID || t.BootID != o.view.BootID ||
		!validDigest(t.EvidenceDigest) || t.ObservedAt.IsZero() || now.Before(t.ObservedAt) || !now.Before(t.ExpiresAt) || t.ExpiresAt.Sub(t.ObservedAt) > bindingAuthorityMaxAge ||
		s.Node == nil || s.Node.Message.GetClusterUid() != string(t.ClusterUID) || s.Node.Message.GetNodeUid() != string(t.NodeUID) || s.Node.Message.GetBootId() != t.BootID ||
		!bootUUID.MatchString(string(t.ClusterUID)) || !bootUUID.MatchString(string(t.NodeUID)) || s.TargetSnapshotDigest != o.Evidence.TargetSnapshotDigest {
		return bindingDeadline{}, errors.New("qualified binding target evidence does not match the current Pod, Node and boot")
	}
	if f.TenantID != a.TenantID || f.DeploymentUID != a.DeploymentUID || f.FencingEpoch == nil || f.RecoveryEpoch == nil || f.Revoked == nil || *f.Revoked ||
		s.FencingEpoch == 0 || s.FencingEpoch != *f.FencingEpoch || s.RecoveryEpoch != *f.RecoveryEpoch || !now.Before(f.ExpiresAt) || f.ExpiresAt.Sub(now) > bindingAuthorityMaxAge {
		return bindingDeadline{}, errors.New("binding approval is revoked, expired or fenced")
	}
	if len(resolved) == 0 && a.Channel != nil {
		return bindingDeadline{}, errors.New("pinned release cannot consume a channel-bound binding approval")
	}
	if !a.matchesChannel(resolved) {
		return bindingDeadline{}, fmt.Errorf("%w: binding approval does not match the verified channel selection", ErrGenerationConflict)
	}
	if s.RequiredEffect != domain.Observe || s.AdaptationScope != domain.NodeRuntime || s.RestartAllowed || len(s.DependencyBindingUIDs) != 0 || s.Budgets == nil ||
		s.ScenarioDigest != bundle.Reference().GetDigest() || !validDigest(s.PlanDigest) || !a.signedCompatibility(bundle, d.Spec.Admission) {
		return bindingDeadline{}, errors.New("binding spec exceeds the supported effect, scope or verified release")
	}
	if s.Authorization == nil || s.Authorization.Message.GetPolicyId() != policyID || !bootUUID.MatchString(s.Authorization.Message.GetDecisionId()) ||
		s.Authorization.Message.GetDecisionId() == "00000000-0000-0000-0000-000000000000" || !validDigest(s.Authorization.Message.GetDecisionDigest()) {
		return bindingDeadline{}, errors.New("binding spec lacks a scoped authorization reference")
	}
	authExpiry, err := time.Parse(time.RFC3339Nano, s.Authorization.Message.GetExpiresAt())
	if err != nil || s.NotAfter.Nanosecond() != 0 || !now.Before(s.NotAfter.Time) || s.NotAfter.After(authExpiry) ||
		s.NotAfter.After(t.ExpiresAt) || s.NotAfter.After(f.ExpiresAt) || s.NotAfter.After(bundle.ValidUntil()) {
		return bindingDeadline{}, errors.New("binding deadline exceeds its authorization, target, fence or verified release")
	}
	wall := s.NotAfter.Time.UTC()
	elapsed := now.Add(wall.Sub(now.UTC()))
	if release := bundle.ElapsedDeadline(); release.Before(elapsed) {
		elapsed = release
	}
	return (bindingDeadline{wall, elapsed}).limitByObservation(o), nil
}

func (a bindingApproval) matchesChannel(resolved []channel.Resolution) bool {
	if len(resolved) == 0 {
		return a.Channel == nil
	}
	if len(resolved) != 1 || a.Channel == nil {
		return false
	}
	release := resolved[0]
	return a.Channel.ID == release.Scope().Channel && strconv.FormatUint(uint64(a.Channel.Sequence), 10) == release.Sequence() &&
		a.Channel.EnvelopeDigest == release.EnvelopeDigest() && !a.Spec.NotAfter.After(release.Expires())
}

func validDigest(value string) bool { return scenario.ValidateDefinition("Sha256Digest", value) == nil }

func (a bindingApproval) signedCompatibility(bundle domain.VerifiedBundle, admission api.AdmissionPolicy) bool {
	evidence := bundle.Evidence()
	if (len(admission.CompatibilityProfileIDs) != 0 && !slices.Contains(admission.CompatibilityProfileIDs, a.CompatibilityID)) ||
		(len(admission.SignerPolicyIDs) != 0 && !slices.Contains(admission.SignerPolicyIDs, evidence.Publisher.PolicyRef)) {
		return false
	}
	var doc struct {
		Spec struct {
			LocalValidation  string
			EvidenceMaturity domain.EvidenceMaturity
			Artifacts        []struct{ ID, Role, Digest string }
			Compatibility    []struct {
				ID, VariantID, LocalValidation string
				AdaptationScope                domain.AdaptationScope
				TestedAt                       time.Time
				TestReportArtifactIDs          []string
				Tuple                          struct {
					AdapterDigest struct{ State, Value string }
				}
			}
		}
	}
	if json.Unmarshal(bundle.ScenarioJSON(), &doc) != nil || doc.Spec.LocalValidation != "PASSED" ||
		(len(admission.RequiredEvidence) != 0 && !slices.Contains(admission.RequiredEvidence, doc.Spec.EvidenceMaturity)) ||
		!validDigest(a.Spec.AdapterDigest) || scenario.ValidateDefinition("Identifier", a.CompatibilityID) != nil {
		return false
	}
	for _, r := range doc.Spec.Compatibility {
		if r.ID == a.CompatibilityID && r.VariantID == a.Spec.VariantID && r.LocalValidation == "PASSED" &&
			!r.TestedAt.IsZero() && !r.TestedAt.After(bundle.CheckedAt()) && r.AdaptationScope == domain.NodeRuntime &&
			r.Tuple.AdapterDigest.State == "KNOWN" && r.Tuple.AdapterDigest.Value == a.Spec.AdapterDigest {
			for _, artifact := range doc.Spec.Artifacts {
				if artifact.Role == "TEST_REPORT" && artifact.Digest == evidence.EvidenceDigest && slices.Contains(r.TestReportArtifactIDs, artifact.ID) {
					return true
				}
			}
		}
	}
	return false
}
