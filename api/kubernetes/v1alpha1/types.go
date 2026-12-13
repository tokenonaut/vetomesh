// Package v1alpha1 defines resource contracts. It installs no CRD or admission controller.
package v1alpha1

import (
	"encoding/json"
	"fmt"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

type OwnerMode string

const (
	OwnerGitOps OwnerMode = "GITOPS"
	OwnerAPI    OwnerMode = "API"
)

func (m OwnerMode) Validate() error {
	if m != OwnerGitOps && m != OwnerAPI {
		return fmt.Errorf("unknown owner mode %q", m)
	}
	return nil
}
func (m OwnerMode) MarshalJSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(m))
}
func (m *OwnerMode) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	candidate := OwnerMode(value)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*m = candidate
	return nil
}

type SignedChannelReference struct {
	ID             string `json:"id"`
	SignerPolicyID string `json:"signerPolicyID"`
}
type ScenarioReference struct {
	PinnedDigest  *string                 `json:"pinnedDigest,omitempty"`
	SignedChannel *SignedChannelReference `json:"signedChannel,omitempty"`
}

func (r ScenarioReference) Validate() error {
	if (r.PinnedDigest == nil) == (r.SignedChannel == nil) {
		return fmt.Errorf("exactly one pinned digest or signed channel is required")
	}
	if r.PinnedDigest != nil {
		return scenario.ValidateDefinition("Sha256Digest", *r.PinnedDigest)
	}
	if err := scenario.ValidateDefinition("Identifier", r.SignedChannel.ID); err != nil {
		return err
	}
	return scenario.ValidateDefinition("Identifier", r.SignedChannel.SignerPolicyID)
}

type TargetSelector struct {
	ClusterUIDs []types.UID          `json:"clusterUIDs"`
	Pools       []string             `json:"pools"`
	Namespaces  []string             `json:"namespaces"`
	Workloads   metav1.LabelSelector `json:"workloads"`
}
type SecurityRequirement struct {
	RequiredEffect     domain.Effect          `json:"requiredEffect"`
	ProtectedOperation string                 `json:"protectedOperation"`
	AdaptationScope    domain.AdaptationScope `json:"adaptationScope"`
	Constraints        []string               `json:"constraints"`
}
type ExecutionWindow struct {
	NotBefore metav1.Time `json:"notBefore"`
	NotAfter  metav1.Time `json:"notAfter"`
}
type RestartPolicy struct {
	Allowed        bool             `json:"allowed"`
	AllowedActions []string         `json:"allowedActions"`
	Window         *ExecutionWindow `json:"window,omitempty"`
}
type RolloutWave struct {
	Percent                uint32 `json:"percent"`
	CompatibilityProfileID string `json:"compatibilityProfileID"`
}
type RolloutPolicy struct {
	AuditProfileID  string             `json:"auditProfileID"`
	CanaryProfileID string             `json:"canaryProfileID"`
	Waves           []RolloutWave      `json:"waves"`
	StopCriteria    []string           `json:"stopCriteria"`
	MaxUnavailable  intstr.IntOrString `json:"maxUnavailable"`
}
type FailurePolicy struct {
	ActiveLease       *ABIRecord[*pb.Lease]           `json:"activeLease"`
	OfflineBaseline   *ABIRecord[*pb.BundleReference] `json:"offlineBaseline,omitempty"`
	RecoveryProfileID string                          `json:"recoveryProfileID"`
}
type AdmissionPolicy struct {
	RequiredEvidence        []domain.EvidenceMaturity `json:"requiredEvidence"`
	SignerPolicyIDs         []string                  `json:"signerPolicyIDs"`
	CompatibilityProfileIDs []string                  `json:"compatibilityProfileIDs"`
}
type RetirePolicy struct {
	PermanentFixProfileID string   `json:"permanentFixProfileID"`
	Conditions            []string `json:"conditions"`
}
type MitigationDeploymentSpec struct {
	TenantID  string              `json:"tenantID"`
	OwnerMode OwnerMode           `json:"ownerMode"`
	Scenario  ScenarioReference   `json:"scenario"`
	Targets   TargetSelector      `json:"targets"`
	Security  SecurityRequirement `json:"security"`
	Restart   RestartPolicy       `json:"restart"`
	Rollout   RolloutPolicy       `json:"rollout"`
	Failure   FailurePolicy       `json:"failure"`
	Admission AdmissionPolicy     `json:"admission"`
	Retire    RetirePolicy        `json:"retire"`
}
type MitigationDeploymentStatus struct {
	ObservedGeneration   int64                `json:"observedGeneration,omitempty"`
	Phase                *domain.RolloutPhase `json:"phase,omitempty"`
	TargetSnapshotDigest string               `json:"targetSnapshotDigest,omitempty"`
	Conditions           []metav1.Condition   `json:"conditions,omitempty"`
	BindingUIDs          []types.UID          `json:"bindingUIDs,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type MitigationDeployment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MitigationDeploymentSpec   `json:"spec"`
	Status            MitigationDeploymentStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type MitigationDeploymentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MitigationDeployment `json:"items"`
}

type MitigationBindingSpec struct {
	DeploymentUID         types.UID                              `json:"deploymentUID"`
	Node                  *ABIRecord[*pb.NodeIdentity]           `json:"node"`
	IntentDigest          string                                 `json:"intentDigest"`
	TargetSnapshotDigest  string                                 `json:"targetSnapshotDigest"`
	ScenarioDigest        string                                 `json:"scenarioDigest"`
	VariantID             string                                 `json:"variantID"`
	AdapterDigest         string                                 `json:"adapterDigest"`
	Authorization         *ABIRecord[*pb.AuthorizationReference] `json:"authorization"`
	AdaptationScope       domain.AdaptationScope                 `json:"adaptationScope"`
	NotAfter              metav1.Time                            `json:"notAfter"`
	FencingEpoch          domain.UInt64                          `json:"fencingEpoch"`
	RecoveryEpoch         domain.UInt64                          `json:"recoveryEpoch"`
	PlanDigest            string                                 `json:"planDigest"`
	ExpectedGeneration    domain.UInt64                          `json:"expectedGeneration"`
	RequiredEffect        domain.Effect                          `json:"requiredEffect"`
	RestartAllowed        bool                                   `json:"restartAllowed"`
	Budgets               *ABIRecord[*pb.Budgets]                `json:"budgets"`
	DependencyBindingUIDs []types.UID                            `json:"dependencyBindingUIDs"`
}
type MitigationBindingStatus struct {
	ObservedGeneration     int64                               `json:"observedGeneration,omitempty"`
	BackendBuildDigest     string                              `json:"backendBuildDigest,omitempty"`
	Operation              *ABIRecord[*pb.OperationStatus]     `json:"operation,omitempty"`
	SnapshotExpiresAt      *metav1.Time                        `json:"snapshotExpiresAt,omitempty"`
	Conditions             []metav1.Condition                  `json:"conditions,omitempty"`
	IncompatibilityReasons []string                            `json:"incompatibilityReasons,omitempty"`
	ReceiptReferences      []*ABIRecord[*pb.ArtifactReference] `json:"receiptReferences,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type MitigationBinding struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MitigationBindingSpec   `json:"spec"`
	Status            MitigationBindingStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type MitigationBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MitigationBinding `json:"items"`
}

type NodeCapabilitySpec struct {
	Node *ABIRecord[*pb.NodeIdentity] `json:"node"`
}
type NodeCapabilityStatus struct {
	Snapshot   *ABIRecord[*pb.CapabilitySnapshot] `json:"snapshot,omitempty"`
	Conditions []metav1.Condition                 `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type NodeCapability struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              NodeCapabilitySpec   `json:"spec"`
	Status            NodeCapabilityStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type NodeCapabilityList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NodeCapability `json:"items"`
}

type PluginRegistrationSpec struct {
	ImageDigest        string                   `json:"imageDigest"`
	ABIVersion         string                   `json:"abiVersion"`
	Interfaces         []domain.InterfaceName   `json:"interfaces"`
	Scopes             []domain.AdaptationScope `json:"scopes"`
	PrivilegeProfileID string                   `json:"privilegeProfileID"`
}
type PluginRegistrationStatus struct {
	ObservedGeneration  int64                              `json:"observedGeneration,omitempty"`
	AcceptedImageDigest string                             `json:"acceptedImageDigest,omitempty"`
	Conditions          []metav1.Condition                 `json:"conditions,omitempty"`
	LastProbe           *ABIRecord[*pb.CapabilitySnapshot] `json:"lastProbe,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type PluginRegistration struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              PluginRegistrationSpec   `json:"spec"`
	Status            PluginRegistrationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type PluginRegistrationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PluginRegistration `json:"items"`
}
