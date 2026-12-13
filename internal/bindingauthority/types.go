// Package bindingauthority commits enrolled desired Binding authority in PostgreSQL.
package bindingauthority

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

type Scope struct {
	TenantID      string    `json:"tenantID"`
	ClusterUID    types.UID `json:"clusterUID"`
	DeploymentUID types.UID `json:"deploymentUID"`
}

// Approval is the same exact typed grant used by the qualified target supplier
// and the projector. It is an input until the enrolled ledger commits it.
type Approval struct {
	TenantID                  string                    `json:"tenantID"`
	DeploymentUID             types.UID                 `json:"deploymentUID"`
	DeploymentGeneration      int64                     `json:"deploymentGeneration"`
	DeploymentResourceVersion string                    `json:"deploymentResourceVersion"`
	OwnerMode                 api.OwnerMode             `json:"ownerMode"`
	CompatibilityID           string                    `json:"compatibilityID"`
	Target                    QualifiedPod              `json:"target"`
	Expected                  Predecessor               `json:"expected"`
	Spec                      api.MitigationBindingSpec `json:"spec"`
	Channel                   *ChannelApproval          `json:"channel,omitempty"`
}

// ChannelApproval pins the verified channel envelope selecting the approved OCI digest.
type ChannelApproval struct {
	ID             string        `json:"id"`
	Sequence       domain.UInt64 `json:"sequence"`
	EnvelopeDigest string        `json:"envelopeDigest"`
}

func (c ChannelApproval) valid() bool {
	return identifier(c.ID) && c.Sequence != 0 && digest(c.EnvelopeDigest)
}

type QualifiedPod struct {
	ClusterUID     types.UID `json:"clusterUID"`
	NamespaceUID   types.UID `json:"namespaceUID"`
	PodUID         types.UID `json:"podUID"`
	NodeUID        types.UID `json:"nodeUID"`
	BootID         string    `json:"bootID"`
	Scope          string    `json:"scope"`
	EvidenceDigest string    `json:"evidenceDigest"`
	ObservedAt     time.Time `json:"observedAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type BindingState string

const (
	Absent  BindingState = "ABSENT"
	Present BindingState = "PRESENT"
)

type Predecessor struct {
	State           BindingState `json:"state"`
	UID             string       `json:"uid,omitempty"`
	ResourceVersion string       `json:"resourceVersion,omitempty"`
	Generation      int64        `json:"generation,omitempty"`
}

func (r Predecessor) Matches(binding *api.MitigationBinding) bool {
	if binding == nil {
		return r.State == Absent
	}
	return r.State == Present && r.UID == string(binding.UID) && r.ResourceVersion == binding.ResourceVersion && r.Generation == binding.Generation
}

type Request struct {
	PreviousRevision *int64    `json:"previousRevision"`
	IssuedAt         time.Time `json:"issuedAt"`
	Approval         Approval  `json:"approval"`
}

type Enrollment struct {
	Scope
	OwnerMode      api.OwnerMode `json:"ownerMode"`
	RecoveryLogin  string        `json:"recoveryLogin"`
	ProjectorLogin string        `json:"projectorLogin"`
}

type Recovery struct {
	Scope
	PreviousRecoveryEpoch *int64 `json:"previousRecoveryEpoch"`
	RecoveryEpoch         int64  `json:"recoveryEpoch"`
}

type Failover struct {
	Scope
	PreviousControllerEpoch int64  `json:"previousControllerEpoch"`
	ControllerEpoch         int64  `json:"controllerEpoch"`
	ControllerLogin         string `json:"controllerLogin"`
}

type State string

const (
	Authorized State = "AUTHORIZED"
	Revoked    State = "REVOKED"
	Expired    State = "EXPIRED"
	Unknown    State = "UNKNOWN"
)

type Record struct {
	State          State      `json:"state"`
	Revision       int64      `json:"revision,omitempty"`
	OriginalExpiry *time.Time `json:"originalExpiry,omitempty"`
	RecordedAt     *time.Time `json:"recordedAt,omitempty"`
	ApprovalDigest string     `json:"approvalDigest,omitempty"`
	SpecDigest     string     `json:"specDigest,omitempty"`
	Approval       *Approval  `json:"approval,omitempty"`
	Replay         bool       `json:"replay"`
}

const maxEvidenceAge = time.Minute

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuid(id string) bool {
	return canonicalUUID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}
func identifier(s string) bool { return scenario.ValidateDefinition("Identifier", s) == nil }
func digest(s string) bool     { return scenario.ValidateDefinition("Sha256Digest", s) == nil }

func (s Scope) valid() bool {
	return identifier(s.TenantID) && uuid(string(s.ClusterUID)) && uuid(string(s.DeploymentUID))
}

func (a Approval) Scope() Scope { return Scope{a.TenantID, a.Target.ClusterUID, a.DeploymentUID} }

func (a Approval) DecisionID() string {
	if a.Spec.Authorization == nil {
		return ""
	}
	return a.Spec.Authorization.Message.GetDecisionId()
}

func version(s string) bool {
	return s != "" && s != "0" && len(s) <= 4096 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func (a Approval) normalized() (Approval, error) {
	t := &a.Target
	s := &a.Spec
	if !a.Scope().valid() || a.DeploymentGeneration <= 0 || !version(a.DeploymentResourceVersion) || a.OwnerMode.Validate() != nil || !identifier(a.CompatibilityID) ||
		t.Scope != "POD" || !uuid(string(t.NamespaceUID)) || !uuid(string(t.PodUID)) || !uuid(string(t.NodeUID)) || !uuid(t.BootID) ||
		!digest(t.EvidenceDigest) || t.ObservedAt.IsZero() || !t.ExpiresAt.After(t.ObservedAt) || t.ExpiresAt.Sub(t.ObservedAt) > maxEvidenceAge {
		return Approval{}, errors.New("invalid binding authority scope or qualified target")
	}
	if c := a.Channel; c != nil && !c.valid() {
		return Approval{}, errors.New("invalid binding approval signed channel provenance")
	}
	if s.DeploymentUID != a.DeploymentUID || s.Node == nil || s.Node.Message.GetClusterUid() != string(t.ClusterUID) ||
		s.Node.Message.GetNodeUid() != string(t.NodeUID) || s.Node.Message.GetBootId() != t.BootID ||
		!digest(s.IntentDigest) || !digest(s.TargetSnapshotDigest) || !digest(s.ScenarioDigest) || !identifier(s.VariantID) ||
		!digest(s.AdapterDigest) || !digest(s.PlanDigest) || s.Authorization == nil || s.Budgets == nil ||
		s.FencingEpoch == 0 || s.FencingEpoch > math.MaxInt64 || s.RecoveryEpoch > math.MaxInt64 || s.ExpectedGeneration > math.MaxInt64 ||
		s.RequiredEffect != domain.Observe || s.AdaptationScope != domain.NodeRuntime || s.RestartAllowed || len(s.DependencyBindingUIDs) != 0 {
		return Approval{}, errors.New("invalid or unsupported approved binding spec")
	}
	ref := s.Authorization.Message
	authorizationExpiry, err := time.Parse(time.RFC3339Nano, ref.GetExpiresAt())
	if err != nil || !identifier(ref.GetPolicyId()) || !uuid(ref.GetDecisionId()) || !digest(ref.GetDecisionDigest()) ||
		s.NotAfter.Nanosecond() != 0 || !s.NotAfter.Time.After(t.ObservedAt) || s.NotAfter.After(t.ExpiresAt) || s.NotAfter.After(authorizationExpiry) {
		return Approval{}, errors.New("invalid binding authorization reference or original expiry")
	}
	r := a.Expected
	if !((r.State == Absent && r.UID == "" && r.ResourceVersion == "" && r.Generation == 0 && s.ExpectedGeneration == 0) ||
		(r.State == Present && uuid(r.UID) && version(r.ResourceVersion) && r.Generation > 0 && s.ExpectedGeneration > 0 && uint64(s.ExpectedGeneration) < uint64(a.DeploymentGeneration))) {
		return Approval{}, errors.New("binding authorization requires confirmed absence or an exact predecessor")
	}
	t.ObservedAt, t.ExpiresAt = t.ObservedAt.UTC(), t.ExpiresAt.UTC()
	return a, nil
}

// CompleteSpec requires the wire fields that have valid typed zero values and
// validates a channel field whenever it is present.
func CompleteSpec(record []byte) bool {
	var wire struct {
		Spec    map[string]json.RawMessage
		Channel json.RawMessage
	}
	if json.Unmarshal(record, &wire) != nil {
		return false
	}
	if len(wire.Channel) != 0 {
		var channel ChannelApproval
		strict, err := kjson.UnmarshalStrict(wire.Channel, &channel)
		if err != nil || len(strict) != 0 || !channel.valid() {
			return false
		}
	}
	for _, field := range []string{"deploymentUID", "node", "intentDigest", "targetSnapshotDigest", "scenarioDigest", "variantID", "adapterDigest",
		"authorization", "adaptationScope", "notAfter", "fencingEpoch", "recoveryEpoch", "planDigest", "expectedGeneration", "requiredEffect", "restartAllowed", "budgets"} {
		if raw := wire.Spec[field]; len(raw) == 0 || string(raw) == "null" {
			return false
		}
	}
	return true
}

func (a Approval) encoded() (approval, spec []byte, err error) {
	a, err = a.normalized()
	if err != nil {
		return nil, nil, err
	}
	approval, err = json.Marshal(a)
	if err != nil {
		return nil, nil, err
	}
	spec, err = json.Marshal(a.Spec)
	return approval, spec, err
}

func typedDigest(tag string, raw []byte) string {
	value := sha256.New()
	value.Write([]byte(tag + "\n"))
	value.Write(raw)
	return fmt.Sprintf("sha256:%x", value.Sum(nil))
}
