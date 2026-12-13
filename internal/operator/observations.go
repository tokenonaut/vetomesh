package operator

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

const (
	podUIDAnnotation               = api.GroupName + "/pod-uid"
	deploymentGenerationAnnotation = api.GroupName + "/deployment-generation"
	nodeLeaseNamespace             = "kube-node-lease"
	maxNodeLeaseSeconds            = 60
	maxLiveObservationAge          = 10 * time.Second
	bindingMaxPages                = 32
	bindingMaxTotalBytes           = 16 << 20
)

// Enrollment is the administrator's exclusive ownership and workload grant.
// The cluster identity is the UID of the enrolled API's kube-system namespace.
type Enrollment struct {
	ClusterUID         types.UID     `json:"clusterUID"`
	TargetNamespace    string        `json:"targetNamespace"`
	TargetNamespaceUID types.UID     `json:"targetNamespaceUID"`
	PodName            string        `json:"podName"`
	TenantID           string        `json:"tenantID"`
	DeploymentUID      types.UID     `json:"deploymentUID"`
	OwnerMode          api.OwnerMode `json:"ownerMode"`
}

func validUID(uid types.UID) bool {
	return present(string(uid)) && len(uid) <= 253 && !strings.Contains(string(uid), "/")
}

func (e Enrollment) Validate() error {
	if !validUID(e.ClusterUID) || !validUID(e.TargetNamespaceUID) || !validUID(e.DeploymentUID) ||
		len(validation.IsDNS1123Label(e.TargetNamespace)) != 0 || len(validation.IsDNS1123Subdomain(e.PodName)) != 0 ||
		!present(e.TenantID) || len(e.TenantID) > 128 || e.OwnerMode.Validate() != nil {
		return errors.New("invalid Kubernetes observations enrollment")
	}
	return nil
}

// LiveEvidence records resource versions as observed preconditions. No value
// authorizes a Kubernetes write or implies an atomic cross-resource read.
type LiveEvidence struct {
	CandidateTarget          string       `json:"candidateTarget"`
	BootCorrelation          string       `json:"bootCorrelation"`
	BindingObservation       BindingState `json:"bindingObservation"`
	ClusterResourceVersion   string       `json:"clusterResourceVersion"`
	NamespaceResourceVersion string       `json:"targetNamespaceResourceVersion"`
	PodResourceVersion       string       `json:"podResourceVersion"`
	NodeResourceVersion      string       `json:"nodeResourceVersion"`
	NodeLeaseUID             string       `json:"nodeLeaseUID"`
	NodeLeaseResourceVersion string       `json:"nodeLeaseResourceVersion"`
	NodeLeaseValidUntil      string       `json:"nodeLeaseValidUntil"`
	TargetSnapshotDigest     string       `json:"targetSnapshotDigest"`
	BindingName              string       `json:"bindingName"`
	BindingListVersion       string       `json:"bindingListResourceVersion"`
	BindingUID               string       `json:"bindingUID,omitempty"`
	BindingResourceVersion   string       `json:"bindingResourceVersion,omitempty"`
	BindingGeneration        int64        `json:"bindingGeneration,omitempty"`
	BindingIntentDigest      string       `json:"bindingIntentDigest,omitempty"`
}

type LiveObservation struct {
	view           PreparedView
	Evidence       LiveEvidence
	LeaseRenewedAt time.Time
	leaseExpiry    time.Time
}

func (o LiveObservation) ExpiresAt() time.Time { return o.view.Target.ExpiresAt }

type CandidateIntent struct{ Policy, Digest string }

// Candidate verifies the selected intent without claiming that the Pod was
// observed running in the Node's reported boot or producing a binding action.
func (o LiveObservation) Candidate(d api.MitigationDeployment, name string, bundle domain.VerifiedBundle, resolved ...channel.Resolution) (CandidateIntent, error) {
	desired, err := selectedIntent(d, o.view, name, bundle, resolved)
	if err != nil {
		return CandidateIntent{}, err
	}
	now := time.Now()
	if !bundle.CurrentAt(now) || now.Before(o.view.Target.ObservedAt) || !now.Before(o.ExpiresAt()) {
		return CandidateIntent{}, ErrTargetNotReady
	}
	binding := o.view.Binding
	if binding.State == Present && (binding.Generation > desired.Generation ||
		(binding.Generation == desired.Generation && binding.Digest != desired.Digest)) {
		return CandidateIntent{}, ErrGenerationConflict
	}
	return CandidateIntent{Policy: desired.Policy, Digest: desired.Digest}, nil
}

// SameInputs compares two scoped samples. A newer collection version alone
// does not change the observed binding or the scoped absence result.
func (o LiveObservation) SameInputs(other LiveObservation) bool {
	left, right := o.Evidence, other.Evidence
	left.BindingListVersion, right.BindingListVersion = "", ""
	left.NodeLeaseResourceVersion, right.NodeLeaseResourceVersion = "", ""
	left.NodeLeaseValidUntil, right.NodeLeaseValidUntil = "", ""
	return left == right && o.view.Binding == other.view.Binding
}

type coreRead struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ObjectMeta `json:"metadata"`
	Spec            struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		NodeInfo struct {
			BootID string `json:"bootID"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

func (r coreRead) ready() bool {
	found := false
	for _, condition := range r.Status.Conditions {
		if condition.Type == "Ready" {
			if found || condition.Status != "True" {
				return false
			}
			found = true
		}
	}
	return found
}

func decodeProjection(raw []byte, dst any) error {
	problems, err := kjson.UnmarshalStrict(raw, dst, kjson.DisallowDuplicateFields)
	if err != nil || len(problems) != 0 {
		return errKubeProtocol
	}
	return nil
}

func (k *KubernetesIntent) observePath(ctx context.Context, path string, query url.Values) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	u := k.endpoint
	u.Path = path
	u.RawQuery = query.Encode()
	body, err := k.readURL(ctx, u)
	if err != nil {
		return nil, err
	}
	return readKubernetesJSON(body)
}

func (k *KubernetesIntent) readCore(ctx context.Context, path, kind, namespace, name string) (coreRead, error) {
	raw, err := k.observePath(ctx, "/api/v1/"+path, nil)
	if err != nil {
		return coreRead{}, err
	}
	var result coreRead
	if err := decodeProjection(raw, &result); err != nil || result.APIVersion != "v1" || result.Kind != kind ||
		result.Metadata.Namespace != namespace || result.Metadata.Name != name || result.Metadata.DeletionTimestamp != nil ||
		!validUID(result.Metadata.UID) || !validVersion(result.Metadata.ResourceVersion) {
		return coreRead{}, errKubeProtocol
	}
	return result, nil
}

type nodeHeartbeat struct {
	uid, version      string
	renewedAt, expiry time.Time
}

func (k *KubernetesIntent) heartbeat(ctx context.Context, node metav1.ObjectMeta) (nodeHeartbeat, error) {
	const group = "coordination.k8s.io/v1"
	path := "/apis/" + group + "/namespaces/" + nodeLeaseNamespace + "/leases/" + node.Name
	raw, err := k.observePath(ctx, path, nil)
	if err != nil {
		return nodeHeartbeat{}, err
	}
	var lease struct {
		metav1.TypeMeta `json:",inline"`
		Metadata        metav1.ObjectMeta `json:"metadata"`
		Spec            struct {
			Holder  string           `json:"holderIdentity"`
			Seconds int32            `json:"leaseDurationSeconds"`
			Renewed metav1.MicroTime `json:"renewTime"`
		} `json:"spec"`
	}
	if err := decodeProjection(raw, &lease); err != nil || lease.APIVersion != group || lease.Kind != "Lease" ||
		lease.Metadata.Namespace != nodeLeaseNamespace || lease.Metadata.Name != node.Name || lease.Metadata.DeletionTimestamp != nil ||
		!validUID(lease.Metadata.UID) || !validVersion(lease.Metadata.ResourceVersion) || len(lease.Metadata.OwnerReferences) != 1 ||
		lease.Spec.Holder != node.Name || lease.Spec.Seconds <= 0 || lease.Spec.Seconds > maxNodeLeaseSeconds || lease.Spec.Renewed.IsZero() {
		return nodeHeartbeat{}, errKubeProtocol
	}
	owner := lease.Metadata.OwnerReferences[0]
	if owner.APIVersion != "v1" || owner.Kind != "Node" || owner.Name != node.Name || owner.UID != node.UID {
		return nodeHeartbeat{}, errors.New("Node heartbeat has a different owner")
	}
	now := time.Now()
	renewedAt := lease.Spec.Renewed.Time
	expiry := now.Add(renewedAt.Add(time.Duration(lease.Spec.Seconds) * time.Second).Sub(now))
	if now.Before(renewedAt) || !now.Before(expiry) {
		return nodeHeartbeat{}, errors.New("Node heartbeat is expired or from the future")
	}
	return nodeHeartbeat{uid: string(lease.Metadata.UID), version: lease.Metadata.ResourceVersion, renewedAt: renewedAt, expiry: expiry}, nil
}

// Observe reads one enrolled workload and its assigned node, plus the complete
// binding collection in the policy namespace. It returns API observations only.
func (k *KubernetesIntent) Observe(ctx context.Context, e Enrollment, d *api.MitigationDeployment, resolved ...channel.Resolution) (LiveObservation, error) {
	start := time.Now()
	if e.Validate() != nil || d == nil || d.Name != k.name || d.Namespace != k.namespace ||
		d.UID != e.DeploymentUID || d.Spec.TenantID != e.TenantID || d.Spec.OwnerMode != e.OwnerMode ||
		!slices.Contains(d.Spec.Targets.ClusterUIDs, e.ClusterUID) || !slices.Contains(d.Spec.Targets.Namespaces, e.TargetNamespace) ||
		len(d.Spec.Targets.Pools) != 0 {
		return LiveObservation{}, errors.New("deployment does not match enrolled ownership and target scope")
	}
	digest := effectiveReleaseDigest(*d, resolved)
	if digest == "" {
		return LiveObservation{}, errors.New("deployment release selection is unavailable")
	}
	cluster, err := k.readCore(ctx, "namespaces/kube-system", "Namespace", "", "kube-system")
	if err != nil || cluster.Metadata.UID != e.ClusterUID {
		return LiveObservation{}, errors.Join(errors.New("Kubernetes cluster identity unconfirmed"), err)
	}
	nsPath := "namespaces/" + e.TargetNamespace
	ns, err := k.readCore(ctx, nsPath, "Namespace", "", e.TargetNamespace)
	if err != nil || ns.Metadata.UID != e.TargetNamespaceUID {
		return LiveObservation{}, errors.Join(errors.New("target namespace identity unconfirmed"), err)
	}
	pod, err := k.readCore(ctx, nsPath+"/pods/"+e.PodName, "Pod", e.TargetNamespace, e.PodName)
	if err != nil || pod.Status.Phase != "Running" || !pod.ready() || len(validation.IsDNS1123Subdomain(pod.Spec.NodeName)) != 0 {
		return LiveObservation{}, errors.Join(errors.New("selected Pod is unavailable or unready"), err)
	}
	node, err := k.readCore(ctx, "nodes/"+pod.Spec.NodeName, "Node", "", pod.Spec.NodeName)
	if err != nil || !node.ready() {
		return LiveObservation{}, errors.Join(errors.New("assigned Node is unavailable or unready"), err)
	}
	heartbeat, err := k.heartbeat(ctx, node.Metadata)
	if err != nil {
		return LiveObservation{}, fmt.Errorf("assigned Node heartbeat unconfirmed: %w", err)
	}
	if pod.Metadata.Labels == nil {
		pod.Metadata.Labels = map[string]string{}
	}
	policy := d.Namespace + "/" + string(d.UID)
	v := PreparedView{
		TenantID: e.TenantID, DeploymentUID: d.UID, DeploymentGeneration: d.Generation, DeploymentResourceVersion: d.ResourceVersion,
		ClusterUID: e.ClusterUID, NodeUID: node.Metadata.UID, BootID: node.Status.NodeInfo.BootID, PodUID: pod.Metadata.UID,
		TargetScope: "POD", Namespace: e.TargetNamespace, Labels: pod.Metadata.Labels,
		Ownership: Ownership{Policy: policy, Complete: true, Claims: []Owner{{Mode: OwnerMode(e.OwnerMode), UID: string(e.DeploymentUID)}}},
	}
	target, err := v.podInstance()
	if err != nil {
		return LiveObservation{}, err
	}
	expires := start.Add(maxLiveObservationAge)
	if heartbeat.expiry.Before(expires) {
		expires = heartbeat.expiry
	}
	v.Target = TargetObservation{ID: target, ObservedAt: start, ExpiresAt: expires}
	evidence := LiveEvidence{
		CandidateTarget: target, BootCorrelation: "UNKNOWN",
		ClusterResourceVersion: cluster.Metadata.ResourceVersion, NamespaceResourceVersion: ns.Metadata.ResourceVersion,
		PodResourceVersion: pod.Metadata.ResourceVersion, NodeResourceVersion: node.Metadata.ResourceVersion, BindingName: bindingName(policy, target),
		NodeLeaseUID: heartbeat.uid, NodeLeaseResourceVersion: heartbeat.version, NodeLeaseValidUntil: heartbeat.expiry.UTC().Format(time.RFC3339Nano),
	}
	// Resource versions are checked across the reads, independently of target identity.
	snapshot, err := json.Marshal(struct {
		Target, NamespaceUID string
		Labels               map[string]string
	}{target, string(ns.Metadata.UID), v.Labels})
	if err != nil {
		return LiveObservation{}, err
	}
	evidence.TargetSnapshotDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(snapshot))
	v.Binding, err = k.observeBinding(ctx, d, v, policy, digest, &evidence)
	if err != nil {
		return LiveObservation{}, err
	}
	evidence.BindingObservation = v.Binding.State
	return LiveObservation{view: v, Evidence: evidence, LeaseRenewedAt: heartbeat.renewedAt, leaseExpiry: heartbeat.expiry}, nil
}

func bindingName(policy, target string) string {
	sum := sha256.Sum256([]byte(policy + "\n" + target))
	return "vm-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

func (k *KubernetesIntent) observeBinding(ctx context.Context, d *api.MitigationDeployment, v PreparedView, policy, digest string, evidence *LiveEvidence) (BindingObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	path := "/apis/" + api.SchemeGroupVersion.String() + "/namespaces/" + k.namespace + "/mitigationbindings"
	observed := BindingObservation{State: Absent, Policy: policy, Target: v.Target.ID}
	seenNames, seenTokens := make(map[string]bool), make(map[string]bool)
	// Large status fields consume only their individual page and the total byte budget.
	query := url.Values{"limit": {"1"}}
	var totalBytes int
	var expectedRemaining *int64
	for page := 0; page < bindingMaxPages; page++ {
		raw, err := k.observePath(ctx, path, query)
		if err != nil {
			return BindingObservation{}, err
		}
		totalBytes += len(raw)
		var list struct {
			metav1.TypeMeta `json:",inline"`
			Metadata        metav1.ListMeta   `json:"metadata"`
			Items           []json.RawMessage `json:"items"`
		}
		if totalBytes > bindingMaxTotalBytes || decodeKubernetes(raw, &list) != nil || list.APIVersion != api.SchemeGroupVersion.String() ||
			list.Kind != "MitigationBindingList" || !validVersion(list.Metadata.ResourceVersion) || list.Items == nil || len(list.Items) > 1 {
			return BindingObservation{}, errKubeProtocol
		}
		if page == 0 {
			evidence.BindingListVersion = list.Metadata.ResourceVersion
		} else if list.Metadata.ResourceVersion != evidence.BindingListVersion {
			return BindingObservation{}, errKubeProtocol
		}
		continuation, remaining := list.Metadata.Continue, list.Metadata.RemainingItemCount
		if expectedRemaining != nil {
			afterPage := *expectedRemaining - int64(len(list.Items))
			if remaining != nil && *remaining != afterPage {
				return BindingObservation{}, errKubeProtocol
			}
			remaining = &afterPage
		}
		if remaining != nil && (*remaining < 0 || (continuation == "" && *remaining != 0) || *remaining > int64(bindingMaxPages-page-1)) {
			return BindingObservation{}, errKubeProtocol
		}
		expectedRemaining = remaining
		if len(list.Items) == 1 {
			if err := observeBindingItem(list.Items[0], d, v, policy, digest, evidence, &observed, seenNames); err != nil {
				return BindingObservation{}, err
			}
		}
		if continuation == "" {
			return observed, nil
		}
		if len(continuation) > 4096 || !present(continuation) || seenTokens[continuation] {
			return BindingObservation{}, errKubeProtocol
		}
		seenTokens[continuation] = true
		query.Set("continue", continuation)
	}
	return BindingObservation{}, errKubeProtocol
}

func observeBindingItem(item json.RawMessage, d *api.MitigationDeployment, v PreparedView, policy, digest string, evidence *LiveEvidence, observed *BindingObservation, seenNames map[string]bool) error {
	var scope struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			DeploymentUID types.UID `json:"deploymentUID"`
		} `json:"spec"`
	}
	if err := decodeProjection(item, &scope); err != nil || !present(scope.Metadata.Name) ||
		!validUID(scope.Spec.DeploymentUID) || seenNames[scope.Metadata.Name] {
		return ErrBindingUnknown
	}
	seenNames[scope.Metadata.Name] = true
	if scope.Metadata.Name != evidence.BindingName && scope.Spec.DeploymentUID != d.UID {
		return nil
	}
	var wire struct {
		metav1.TypeMeta   `json:",inline"`
		metav1.ObjectMeta `json:"metadata"`
		Spec              api.MitigationBindingSpec `json:"spec"`
		Status            json.RawMessage           `json:"status"`
	}
	if err := decodeKubernetes(item, &wire); err != nil {
		return ErrBindingUnknown
	}
	b := api.MitigationBinding{TypeMeta: wire.TypeMeta, ObjectMeta: wire.ObjectMeta, Spec: wire.Spec}
	target, generation, err := correlateBinding(d, b, v, policy)
	if err != nil {
		return err
	}
	if target != v.Target.ID {
		return nil
	}
	if b.Spec.TargetSnapshotDigest != evidence.TargetSnapshotDigest {
		return ErrBindingUnknown
	}
	if generation == uint64(d.Generation) && b.Spec.ScenarioDigest != digest {
		return ErrGenerationConflict
	}
	evidence.BindingUID, evidence.BindingResourceVersion, evidence.BindingGeneration = string(b.UID), b.ResourceVersion, b.Generation
	evidence.BindingIntentDigest = b.Spec.IntentDigest
	observed.State, observed.Owner, observed.Generation = Present, v.Ownership.Claims[0], generation
	observed.Digest = b.Spec.IntentDigest
	observed.ScenarioDigest = b.Spec.ScenarioDigest
	return nil
}

func correlateBinding(d *api.MitigationDeployment, b api.MitigationBinding, v PreparedView, policy string) (string, uint64, error) {
	if b.APIVersion != api.SchemeGroupVersion.String() || b.Kind != "MitigationBinding" || b.Namespace != d.Namespace ||
		b.Spec.DeploymentUID != d.UID || !validUID(b.UID) || b.Generation <= 0 || !validVersion(b.ResourceVersion) ||
		b.Spec.Node == nil || b.Spec.RequiredEffect != domain.Observe || b.Spec.AdaptationScope != domain.NodeRuntime ||
		scenario.ValidateDefinition("Sha256Digest", b.Spec.IntentDigest) != nil || scenario.ValidateDefinition("Sha256Digest", b.Spec.ScenarioDigest) != nil ||
		scenario.ValidateDefinition("Sha256Digest", b.Spec.TargetSnapshotDigest) != nil || len(b.OwnerReferences) != 1 {
		return "", 0, ErrBindingUnknown
	}
	owner := b.OwnerReferences[0]
	if owner.APIVersion != d.APIVersion || owner.Kind != d.Kind || owner.Name != d.Name || owner.UID != d.UID ||
		owner.Controller == nil || !*owner.Controller {
		return "", 0, ErrOwnerConflict
	}
	node := b.Spec.Node.Message
	instance := PreparedView{TargetScope: "POD", ClusterUID: types.UID(node.GetClusterUid()), NodeUID: types.UID(node.GetNodeUid()), BootID: node.GetBootId(), PodUID: types.UID(b.Annotations[podUIDAnnotation])}
	target, err := instance.podInstance()
	gen := b.Annotations[deploymentGenerationAnnotation]
	generation, genErr := strconv.ParseUint(gen, 10, 63)
	if err != nil || instance.ClusterUID != v.ClusterUID || b.Name != bindingName(policy, target) ||
		genErr != nil || generation == 0 || gen != strconv.FormatUint(generation, 10) ||
		(target == v.Target.ID && b.DeletionTimestamp != nil) {
		return "", 0, ErrBindingUnknown
	}
	return target, generation, nil
}
