package operator

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/roster"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

// TargetInstance identifies a specific enrolled workload observation.
type TargetInstance struct {
	TenantID     string `json:"tenantID"`
	ClusterUID   string `json:"clusterUID"`
	Namespace    string `json:"namespace"`
	NamespaceUID string `json:"namespaceUID"`
	PodName      string `json:"podName"`
	PodUID       string `json:"podUID"`
	NodeUID      string `json:"nodeUID"`
	BootID       string `json:"bootID"`
	Slot         string `json:"slot"`
	ContainerID  string `json:"containerID"`
}

type TargetChallenge struct {
	observation.BindingReadChallenge
	Target         TargetInstance `json:"target"`
	IntentRevision uint64         `json:"intentRevision"`
	IntentDigest   string         `json:"intentDigest"`
}

// TargetEvidence is a report of one guarded observation. It is not a guard
// or a binding approval and cannot be loaded back into the qualified handle.
type TargetEvidence struct {
	Target                    TargetInstance      `json:"target"`
	Scope                     string              `json:"scope"`
	DeploymentUID             string              `json:"deploymentUID"`
	DeploymentGeneration      int64               `json:"deploymentGeneration"`
	DeploymentResourceVersion string              `json:"deploymentResourceVersion"`
	EvidenceDigest            string              `json:"evidenceDigest"`
	ObservedAt                time.Time           `json:"observedAt"`
	ValidUntil                time.Time           `json:"validUntil"`
	RuntimeSource             roster.SourceVector `json:"runtimeSource"`
}

// QualifiedTarget is issued with live Kubernetes and runtime guards.
// It must stay in the process owning those sources.
type QualifiedTarget struct {
	evidence     TargetEvidence
	original     targetSample
	recheck      func(context.Context) (targetSample, error)
	roster       observation.RosterView
	localCurrent func() error
}

type targetSample struct {
	target                                          TargetInstance
	clusterRV, namespaceRV, podRV, nodeRV, nodeName string
	heartbeat                                       nodeHeartbeat
	startedAt                                       time.Time
	validUntil                                      time.Time
}

func (s targetSample) matches(next targetSample) bool {
	return s.target == next.target && s.clusterRV == next.clusterRV && s.namespaceRV == next.namespaceRV &&
		s.podRV == next.podRV && s.nodeRV == next.nodeRV && s.nodeName == next.nodeName &&
		s.heartbeat.uid == next.heartbeat.uid && !next.heartbeat.renewedAt.Before(s.heartbeat.renewedAt) &&
		!next.startedAt.UTC().Before(s.startedAt.UTC())
}

// TargetAdmission retains a checked API sample for final local admission.
type TargetAdmission struct {
	target              QualifiedTarget
	bound               time.Time
	leaseRenewedAt      time.Time
	enrollmentConfirmed bool
}

func (q QualifiedTarget) Check(ctx context.Context) (TargetAdmission, error) {
	if q.recheck == nil {
		return TargetAdmission{}, ErrTargetNotReady
	}
	next, err := q.recheck(ctx)
	if err != nil || !q.original.matches(next) {
		return TargetAdmission{}, ErrTargetNotReady
	}
	return TargetAdmission{target: q, bound: minTargetTime(q.original.validUntil, next.validUntil),
		leaseRenewedAt: next.heartbeat.renewedAt}, nil
}

// Corroborates checks that the final runtime-bound API sample did not fall
// behind the independently refreshed binding observation.
func (a TargetAdmission) Corroborates(d api.MitigationDeployment, live LiveObservation) bool {
	return !a.leaseRenewedAt.IsZero() && !a.leaseRenewedAt.Before(live.LeaseRenewedAt) && a.target.matchesLive(d, live)
}

// ConfirmEnrollment reads local trust inputs before a caller's final release
// and channel checks.
func (a TargetAdmission) ConfirmEnrollment() (TargetAdmission, error) {
	if a.target.localCurrent == nil {
		return TargetAdmission{}, ErrTargetNotReady
	}
	if err := a.target.localCurrent(); err != nil {
		return TargetAdmission{}, err
	}
	a.enrollmentConfirmed = true
	return a, nil
}

// WithCurrent supplies the scoped evidence under the original watch and
// runtime guards. It performs no I/O and its callback must also avoid I/O.
func (a TargetAdmission) WithCurrent(ctx context.Context, admit func(TargetEvidence) error) error {
	if !a.enrollmentConfirmed || admit == nil {
		return ErrTargetNotReady
	}
	q := a.target
	return q.roster.WithCurrentUntil(func(now, cutoff time.Time) error {
		if !time.Now().Before(a.bound) || !now.Before(a.bound.Round(0)) || !now.Before(q.evidence.ValidUntil) || ctx.Err() != nil {
			return ErrTargetNotReady
		}
		report := q.evidence
		report.ValidUntil = minTargetTime(report.ValidUntil, minTargetTime(a.bound.UTC(), cutoff))
		return admit(report)
	})
}

// Preview requires release verification, current scoped binding observations,
// and the same Kubernetes identity/revisions corroborated by the runtime.
// The caller must complete Check and final admission before publishing.
func (q QualifiedTarget) Preview(d api.MitigationDeployment, live LiveObservation, scenarioID string, bundle domain.VerifiedBundle, resolved ...channel.Resolution) (Decision, error) {
	if !q.matchesLive(d, live) {
		return Decision{}, ErrTargetNotReady
	}
	v := live.view
	v.Target.Readiness, v.Target.Generation = Ready, q.evidence.RuntimeSource.Generation
	v.Target.ObservedAt = q.evidence.ObservedAt
	v.Target.ExpiresAt = minTargetTime(v.Target.ExpiresAt, q.evidence.ValidUntil)
	return Preview(d, v, scenarioID, bundle, resolved...)
}

func (q QualifiedTarget) matchesLive(d api.MitigationDeployment, live LiveObservation) bool {
	v, e, observed := live.view, live.Evidence, q.original
	t := observed.target
	return q.roster.Revision() != 0 && q.evidence.DeploymentUID == string(d.UID) &&
		q.evidence.DeploymentGeneration == d.Generation && q.evidence.DeploymentResourceVersion == d.ResourceVersion &&
		t.TenantID == v.TenantID && t.ClusterUID == string(v.ClusterUID) && t.Namespace == v.Namespace &&
		t.PodUID == string(v.PodUID) && t.NodeUID == string(v.NodeUID) && t.BootID == v.BootID &&
		observed.clusterRV == e.ClusterResourceVersion && observed.namespaceRV == e.NamespaceResourceVersion &&
		observed.podRV == e.PodResourceVersion && observed.nodeRV == e.NodeResourceVersion &&
		observed.heartbeat.uid == e.NodeLeaseUID && !live.LeaseRenewedAt.Before(observed.heartbeat.renewedAt)
}

func minTargetTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// QualifyTarget holds one independent source enrollment while acquiring one
// point-in-time proof for the selected intent.
func (k *KubernetesIntent) QualifyTarget(ctx context.Context, e Enrollment, cfg observation.BindingReadConfig, confirmLocal func() error, ready func(TargetChallenge) error) (QualifiedTarget, error) {
	if confirmLocal == nil || ready == nil {
		return QualifiedTarget{}, ErrTargetNotReady
	}
	if err := confirmLocal(); err != nil {
		return QualifiedTarget{}, err
	}
	d, err := k.ReadDeployment(ctx)
	if err != nil {
		return QualifiedTarget{}, err
	}
	recheck := func(ctx context.Context) (targetSample, error) {
		sample, err := k.readTargetSample(ctx, e, d, cfg.Enrollment.Slot)
		if err != nil {
			return targetSample{}, err
		}
		return sample, k.Confirm(ctx, d)
	}
	first, err := recheck(ctx)
	if err != nil {
		return QualifiedTarget{}, err
	}
	target := first.target
	runtime := cfg.Enrollment
	if runtime.TenantID != target.TenantID || runtime.ClusterUID != target.ClusterUID ||
		runtime.NodeUID != target.NodeUID || runtime.BootID != target.BootID {
		return QualifiedTarget{}, ErrTargetNotReady
	}
	// Scope the timed frame to this attempt, the exact observed deployment
	// and the installed enrollment. A former frame cannot satisfy a new read.
	var nonce [32]byte
	rand.Read(nonce[:])
	key := struct {
		Nonce                          [32]byte
		DeploymentUID, ResourceVersion string
		Target                         TargetInstance
		Enrollment                     observation.BindingReaderEnrollment
	}{nonce, string(d.UID), d.ResourceVersion, target, runtime}
	record, err := json.Marshal(key)
	if err != nil {
		return QualifiedTarget{}, err
	}
	cfg.IntentDigest = sha256.Sum256(append([]byte("vetomesh-enrolled-target-attempt-v1\n"), record...))
	cfg.IntentRevision = uint64(d.Generation)
	cfg.Origin, cfg.Namespace = "https://"+k.endpoint.Host, e.TargetNamespace
	cfg.PodUID, cfg.AssignedNode, cfg.ContainerID = target.PodUID, first.nodeName, target.ContainerID
	cfg.ValidUntil = first.validUntil
	view, err := observation.ReadEnrolledBinding(ctx, cfg, func(c observation.BindingReadChallenge) error {
		if err := confirmLocal(); err != nil {
			return err
		}
		return ready(TargetChallenge{c, target, cfg.IntentRevision, fmt.Sprintf("sha256:%x", cfg.IntentDigest)})
	})
	if err != nil {
		return QualifiedTarget{}, err
	}
	result, err := roster.JoinCurrent(view)
	if err != nil {
		return QualifiedTarget{}, err
	}
	members := result.Members()
	if !slices.ContainsFunc(members, func(m roster.Member) bool {
		return m.Resolved && m.Expected.PodUID == target.PodUID && m.Expected.Slot == target.Slot
	}) {
		return QualifiedTarget{}, ErrTargetNotReady
	}
	report := TargetEvidence{
		Target: target, Scope: "POD", DeploymentUID: string(d.UID), DeploymentGeneration: d.Generation,
		DeploymentResourceVersion: d.ResourceVersion, ObservedAt: result.Runtime().OriginalWindow.ObservedAt,
		ValidUntil:    time.UnixMilli(int64(result.ExpiresAt())).UTC(),
		RuntimeSource: result.Runtime(),
	}
	payload, err := json.Marshal(struct {
		Target                         TargetInstance
		DeploymentUID, ResourceVersion string
		DeploymentGeneration           int64
		Runtime                        roster.SourceVector
	}{target, report.DeploymentUID, d.ResourceVersion, d.Generation, report.RuntimeSource})
	if err != nil {
		return QualifiedTarget{}, err
	}
	report.EvidenceDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("vetomesh-enrolled-target-evidence-v2\n"), payload...)))
	return QualifiedTarget{report, first, recheck, view, confirmLocal}, nil
}

func (k *KubernetesIntent) readTargetSample(ctx context.Context, e Enrollment, d *api.MitigationDeployment, slot string) (targetSample, error) {
	started := time.Now()
	if e.Validate() != nil || d.UID != e.DeploymentUID || d.Spec.TenantID != e.TenantID || d.Spec.OwnerMode != e.OwnerMode ||
		d.DeletionTimestamp != nil || !slices.Contains(d.Spec.Targets.ClusterUIDs, e.ClusterUID) ||
		!slices.Contains(d.Spec.Targets.Namespaces, e.TargetNamespace) || len(d.Spec.Targets.Pools) != 0 ||
		len(validation.IsDNS1123Label(slot)) != 0 {
		return targetSample{}, ErrTargetNotReady
	}
	cluster, err := k.readCore(ctx, "namespaces/kube-system", "Namespace", "", "kube-system")
	if err != nil || cluster.Metadata.UID != e.ClusterUID {
		return targetSample{}, ErrTargetNotReady
	}
	ns, err := k.readCore(ctx, "namespaces/"+e.TargetNamespace, "Namespace", "", e.TargetNamespace)
	if err != nil || ns.Metadata.UID != e.TargetNamespaceUID {
		return targetSample{}, ErrTargetNotReady
	}
	pod, container, err := k.readTargetPod(ctx, e, slot)
	if err != nil {
		return targetSample{}, err
	}
	workloads, err := metav1.LabelSelectorAsSelector(&d.Spec.Targets.Workloads)
	if err != nil || !workloads.Matches(labels.Set(pod.Metadata.Labels)) {
		return targetSample{}, ErrTargetNotReady
	}
	node, err := k.readCore(ctx, "nodes/"+pod.Spec.NodeName, "Node", "", pod.Spec.NodeName)
	if err != nil || !node.ready() {
		return targetSample{}, ErrTargetNotReady
	}
	instance := PreparedView{ClusterUID: e.ClusterUID, NodeUID: node.Metadata.UID, BootID: node.Status.NodeInfo.BootID,
		PodUID: pod.Metadata.UID, TargetScope: "POD"}
	if _, err := instance.podInstance(); err != nil {
		return targetSample{}, ErrTargetNotReady
	}
	heartbeat, err := k.heartbeat(ctx, node.Metadata)
	if err != nil {
		return targetSample{}, err
	}
	if time.Now().UTC().Before(started.UTC()) {
		return targetSample{}, ErrTargetNotReady
	}
	return targetSample{TargetInstance{e.TenantID, string(e.ClusterUID), e.TargetNamespace, string(e.TargetNamespaceUID), e.PodName,
		string(pod.Metadata.UID), string(node.Metadata.UID), node.Status.NodeInfo.BootID, slot, container},
		cluster.Metadata.ResourceVersion, ns.Metadata.ResourceVersion, pod.Metadata.ResourceVersion, node.Metadata.ResourceVersion,
		pod.Spec.NodeName, heartbeat, started, minTargetTime(started.Add(maxLiveObservationAge), heartbeat.expiry)}, nil
}

// Read the named Pod current state independently of the original LIST. The
// initial consumer supports a running regular container.
func (k *KubernetesIntent) readTargetPod(ctx context.Context, e Enrollment, slot string) (coreRead, string, error) {
	raw, err := k.observePath(ctx, "/api/v1/namespaces/"+e.TargetNamespace+"/pods/"+e.PodName, nil)
	if err != nil {
		return coreRead{}, "", err
	}
	var pod coreRead
	if decodeProjection(raw, &pod) != nil || pod.APIVersion != "v1" || pod.Kind != "Pod" ||
		pod.Metadata.Namespace != e.TargetNamespace || pod.Metadata.Name != e.PodName || pod.Metadata.DeletionTimestamp != nil ||
		!validUID(pod.Metadata.UID) || !validVersion(pod.Metadata.ResourceVersion) ||
		pod.Status.Phase != "Running" || !pod.ready() || len(validation.IsDNS1123Subdomain(pod.Spec.NodeName)) != 0 {
		return coreRead{}, "", ErrTargetNotReady
	}
	var statuses struct {
		Status struct {
			ContainerStatuses []struct {
				Name        string `json:"name"`
				ContainerID string `json:"containerID"`
				State       struct {
					Running    *struct{} `json:"running"`
					Waiting    *struct{} `json:"waiting"`
					Terminated *struct{} `json:"terminated"`
				} `json:"state"`
			} `json:"containerStatuses"`
		} `json:"status"`
	}
	if decodeProjection(raw, &statuses) != nil {
		return coreRead{}, "", ErrTargetNotReady
	}
	var container string
	for _, status := range statuses.Status.ContainerStatuses {
		if status.Name == slot {
			if status.ContainerID == "" || status.State.Running == nil ||
				status.State.Waiting != nil || status.State.Terminated != nil || container != "" {
				return coreRead{}, "", ErrTargetNotReady
			}
			container = status.ContainerID
		}
	}
	if container == "" {
		return coreRead{}, "", errors.New("enrolled Pod container slot is not running")
	}
	return pod, container, nil
}
