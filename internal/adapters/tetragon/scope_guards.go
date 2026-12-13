package tetragon

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	admission "k8s.io/api/admissionregistration/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	WorkerNodeReservationLabel = "vetomesh.security.example/observe-worker"
	WorkerPodReservationLabel  = "vetomesh.security.example/observe-workload"
	admissionAPI               = "admissionregistration.k8s.io/v1"
	scopeStatementDomain       = "vetomesh/worker-scope-guard/v1\n"
)

var errScopeGuards = errors.New("missing or invalid worker admission guard enrollment")

// WorkerScopeGuards pins the original guards and an independently trusted signer.
// The signed cutoff controls verification. The guards remain installed through withdrawal.
type WorkerScopeGuards struct {
	NodePolicyUID, NodeBindingUID string
	PodPolicyUID, PodBindingUID   string
	PublicKey                     []byte
	NotBefore, ValidUntil         time.Time
	Signature                     []byte
}

func (g *WorkerScopeGuards) validPins() bool {
	if g == nil || !signatures.ValidEd25519Key(g.PublicKey) {
		return false
	}
	seen := map[string]bool{}
	for _, id := range []string{g.NodePolicyUID, g.NodeBindingUID, g.PodPolicyUID, g.PodBindingUID} {
		if !uuid.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func (e Enrollment) validateGuards() error {
	wire, err := e.ScopeGuardStatement()
	if err != nil || !ed25519.Verify(e.WorkerGuards.PublicKey, wire, e.WorkerGuards.Signature) {
		return errScopeGuards
	}
	return nil
}

// GuardsCover checks a live worker attestation through the requested cutoff.
// Exact owner withdrawal deliberately has no dependency on this cutoff.
func (e Enrollment) GuardsCover(at, until time.Time) bool {
	g := e.WorkerGuards
	return e.Worker != nil && g != nil && !at.Before(g.NotBefore) && at.Before(g.ValidUntil) &&
		!until.After(g.ValidUntil) && e.validateGuards() == nil
}

// ScopeGuardStatement returns the exact bytes signed by the guard authority.
// The signer establishes policy enforcement on the enrolled API before signing.
func (e Enrollment) ScopeGuardStatement() ([]byte, error) {
	g := e.WorkerGuards
	if e.Worker == nil || !e.WorkerSensor.Valid() || !g.validPins() || g.NotBefore.IsZero() || g.NotBefore.Location() != time.UTC ||
		g.ValidUntil.Location() != time.UTC || !g.ValidUntil.After(g.NotBefore) || g.ValidUntil.Sub(g.NotBefore) > 24*time.Hour {
		return nil, errScopeGuards
	}
	if err := e.validWorkerScope(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Snapshot              domain.Digest
		NotBefore, ValidUntil time.Time
	}{e.SnapshotDigest(), g.NotBefore, g.ValidUntil})
	if err != nil {
		return nil, err
	}
	return append([]byte(scopeStatementDomain), body...), nil
}

type admissionGuard struct {
	policy  admission.ValidatingAdmissionPolicy
	binding admission.ValidatingAdmissionPolicyBinding
}

// ScopeGuardManifests creates the admission objects to install before applying
// the reserved labels to the already-existing Node and Pod.
func (e Enrollment) ScopeGuardManifests() ([]byte, error) {
	if err := e.validWorkerScope(); err != nil {
		return nil, err
	}
	return marshalScopeGuards(e.scopeGuards())
}

func marshalScopeGuards(guards [2]admissionGuard) ([]byte, error) {
	return json.Marshal(struct {
		meta.TypeMeta
		Items []any `json:"items"`
	}{meta.TypeMeta{APIVersion: "v1", Kind: "List"}, []any{guards[0].policy, guards[0].binding, guards[1].policy, guards[1].binding}})
}

func (e Enrollment) validWorkerScope() error {
	if e.Worker == nil || !ValidObservationTarget(e.Owner, e.NodeUID, e.BootID, e.PodUID, e.ContainerID) {
		return errScopeGuards
	}
	return e.Worker.Validate()
}

func (e Enrollment) scopeGuards() [2]admissionGuard {
	w := e.Worker
	nodeIdentity := "object.metadata.name == " + strconv.Quote(w.NodeName) + " && " +
		labelEquals("object", nodeLabel, w.NodeHostnameLabel)
	podIdentity := strings.Join([]string{
		"object.metadata.name == " + strconv.Quote(w.WorkloadPodName),
		"object.metadata.namespace == " + strconv.Quote(w.WorkloadNamespace),
		"object.spec.nodeName == " + strconv.Quote(w.NodeName),
		labelEquals("object", workloadLabel, w.WorkloadLabel),
		"object.spec.restartPolicy == 'Never'",
		"(!has(object.spec.initContainers) || size(object.spec.initContainers) == 0)",
		"(!has(object.spec.ephemeralContainers) || size(object.spec.ephemeralContainers) == 0)",
		"size(object.spec.containers) == 1",
		"object.spec.containers[0].name == 'target'",
		"object.spec.containers[0].image == " + strconv.Quote(w.WorkloadImage),
		"!has(object.spec.containers[0].restartPolicy)",
		"(!has(object.spec.containers[0].restartPolicyRules) || size(object.spec.containers[0].restartPolicyRules) == 0)",
	}, " && ")
	return [2]admissionGuard{
		e.scopeGuard("node", WorkerNodeReservationLabel, e.NodeUID, nodeIdentity, admission.ClusterScope, "nodes", "nodes/status"),
		e.scopeGuard("pod", WorkerPodReservationLabel, e.PodUID, podIdentity, admission.NamespacedScope, "pods", "pods/ephemeralcontainers", "pods/status"),
	}
}

func labelEquals(object, key, value string) string {
	labels := object + ".metadata.labels"
	key, value = strconv.Quote(key), strconv.Quote(value)
	return "(has(" + labels + ") && " + key + " in " + labels + " && " + labels + "[" + key + "] == " + value + ")"
}

func (e Enrollment) scopeGuard(suffix, label, uid, identity string, scope admission.ScopeType, resources ...string) admissionGuard {
	name := e.PolicyName() + "-guard-" + suffix
	fail, exact := admission.Fail, admission.Exact
	selected := labelEquals("object", label, e.Owner)
	wasSelected := labelEquals("oldObject", label, e.Owner)
	uid = strconv.Quote(uid)
	return admissionGuard{
		policy: admission.ValidatingAdmissionPolicy{
			TypeMeta:   meta.TypeMeta{APIVersion: admissionAPI, Kind: "ValidatingAdmissionPolicy"},
			ObjectMeta: meta.ObjectMeta{Name: name},
			Spec: admission.ValidatingAdmissionPolicySpec{
				FailurePolicy: &fail,
				MatchConstraints: &admission.MatchResources{
					MatchPolicy:       &exact,
					NamespaceSelector: &meta.LabelSelector{},
					ObjectSelector:    &meta.LabelSelector{},
					ResourceRules: []admission.NamedRuleWithOperations{{RuleWithOperations: admission.RuleWithOperations{
						Operations: []admission.OperationType{admission.Create, admission.Update},
						Rule:       admission.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: resources, Scope: &scope},
					}}},
				},
				Validations: []admission.Validation{
					{Expression: "!" + selected + " || (request.operation == 'UPDATE' && object.metadata.uid == " + uid +
						" && oldObject.metadata.uid == " + uid + " && " + identity + ")", Message: "Reserved VetoMesh observation label is limited to the exact enrolled UID."},
					{Expression: "request.operation != 'UPDATE' || oldObject.metadata.uid != " + uid + " || !" + wasSelected + " || " + selected,
						Message: "Reserved VetoMesh observation label remains pinned until withdrawal."},
				},
			},
		},
		binding: admission.ValidatingAdmissionPolicyBinding{
			TypeMeta:   meta.TypeMeta{APIVersion: admissionAPI, Kind: "ValidatingAdmissionPolicyBinding"},
			ObjectMeta: meta.ObjectMeta{Name: name},
			Spec: admission.ValidatingAdmissionPolicyBindingSpec{
				PolicyName: name, ValidationActions: []admission.ValidationAction{admission.Deny},
			},
		},
	}
}
