package replacement

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

var (
	ErrCensus     = errors.New("replacement workload census is missing, incomplete, or ambiguous")
	ErrController = errors.New("enrolled workload controller or generation changed")
	apiToken      = regexp.MustCompile("^[A-Za-z0-9._~+/-]+=*$")
)

type CensusReader struct {
	client *http.Client
	origin url.URL
	token  string
}

func NewCensusReader(origin, token string, ca []byte, keyDigest string) (*CensusReader, error) {
	u, err := url.Parse(origin)
	roots := x509.NewCertPool()
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || !digest.MatchString(keyDigest) ||
		len(token) > 16384 || !apiToken.MatchString(token) || !roots.AppendCertsFromPEM(ca) {
		return nil, ErrScope
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
				fmt.Sprintf("sha256:%x", sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)) != keyDigest {
				return ErrAuthentication
			}
			return nil
		}}}
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &CensusReader{c, *u, token}, nil
}

type OwnerCut struct{ UID, Name, ResourceVersion string }
type Census struct {
	Controller, ReplicaSet, Pod, Node                     OwnerCut
	PreviousReplicaSet                                    *OwnerCut
	ControllerGeneration                                  int64
	PodListResourceVersion, ReplicaSetListResourceVersion string
	IdentityDigest                                        string
	ObservedAt, ExpiresAt                                 time.Time
}

func cut(m metav1.ObjectMeta) OwnerCut { return OwnerCut{string(m.UID), m.Name, m.ResourceVersion} }
func validRV(s string) bool {
	return s != "" && s != "0" && len(s) <= 4096 && len(strings.Fields(s)) == 1
}

func (r *CensusReader) read(ctx context.Context, path string, query url.Values, out any) error {
	u := r.origin
	u.Path = path
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ErrScope
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "application/json")
	res, err := r.client.Do(req)
	if err != nil {
		return ErrCensus
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ErrCensus
	}
	const maxJSON = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJSON+1))
	if err != nil || len(raw) > maxJSON {
		return ErrCensus
	}
	strict, err := kjson.UnmarshalStrict(raw, out, kjson.DisallowDuplicateFields)
	if err != nil || len(strict) != 0 {
		return ErrCensus
	}
	return nil
}

type listPage[T any] struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ListMeta `json:"metadata"`
	Items           []T             `json:"items"`
}

func list[T any](ctx context.Context, r *CensusReader, path, kind, api string) ([]T, string, error) {
	var all []T
	var listRV, token string
	seen := map[string]bool{}
	for range 8 {
		q := url.Values{"limit": {"128"}}
		if token != "" {
			q.Set("continue", token)
		}
		var page listPage[T]
		if err := r.read(ctx, path, q, &page); err != nil {
			return nil, "", err
		}
		if page.Kind != kind || page.APIVersion != api || page.Items == nil || !validRV(page.Metadata.ResourceVersion) ||
			(listRV != "" && listRV != page.Metadata.ResourceVersion) || len(page.Items) > 128 {
			return nil, "", ErrCensus
		}
		listRV = page.Metadata.ResourceVersion
		all = append(all, page.Items...)
		token = page.Metadata.Continue
		if token == "" {
			return all, listRV, nil
		}
		if len(token) > 4096 || seen[token] {
			return nil, "", ErrCensus
		}
		seen[token] = true
	}
	return nil, "", ErrCensus
}

func owner(meta metav1.ObjectMeta) (metav1.OwnerReference, bool, error) {
	var out metav1.OwnerReference
	found := false
	for _, ref := range meta.OwnerReferences {
		if ref.Controller == nil || !*ref.Controller {
			continue
		}
		if found {
			return metav1.OwnerReference{}, false, ErrCensus
		}
		out, found = ref, true
	}
	return out, found, nil
}

func oneSlot(spec corev1.PodSpec, slot, image string) bool {
	return len(spec.Containers) == 1 && len(spec.InitContainers) == 0 && len(spec.EphemeralContainers) == 0 &&
		spec.Containers[0].Name == slot && spec.Containers[0].Image == image
}

func selectedDeployment(d appsv1.Deployment, scope Scope, kind Kind) bool {
	generation := scope.WorkloadGeneration
	if kind == Successor {
		generation++
	}
	return d.Kind == "Deployment" && d.APIVersion == "apps/v1" && d.Namespace == scope.Namespace && d.Name == scope.Workload &&
		string(d.UID) == scope.WorkloadUID && validRV(d.ResourceVersion) && d.DeletionTimestamp == nil &&
		d.Generation == generation && d.Status.ObservedGeneration == generation && d.Spec.Replicas != nil && *d.Spec.Replicas == 1 &&
		d.Spec.Strategy.Type == appsv1.RecreateDeploymentStrategyType && d.Status.ReadyReplicas == 1 && d.Status.AvailableReplicas == 1 &&
		oneSlot(d.Spec.Template.Spec, scope.Slot, scope.Image(kind).Reference)
}

func selectedPod(p corev1.Pod, scope Scope, e Evidence) bool {
	target := e.Result.Target
	if p.Name != e.PodName || string(p.UID) != target.PodUID || p.DeletionTimestamp != nil || !validRV(p.ResourceVersion) ||
		len(validation.IsDNS1123Subdomain(p.Spec.NodeName)) != 0 || p.Status.Phase != corev1.PodRunning ||
		!oneSlot(p.Spec, scope.Slot, scope.Image(e.Kind).Reference) || len(p.Status.ContainerStatuses) != 1 {
		return false
	}
	s := p.Status.ContainerStatuses[0]
	return s.Name == scope.Slot && s.Ready && s.State.Running != nil && s.State.Terminated == nil && s.RestartCount == 0 &&
		s.ContainerID == target.ContainerID && s.ImageID == scope.Image(e.Kind).Reference &&
		s.State.Running.StartedAt.Time.Truncate(time.Second).Equal(e.RuntimeStartedAt.Truncate(time.Second))
}

// Collect authenticates both lists and follows immutable controller owner
// references through every linked ReplicaSet and Pod. A record is not a
// statement about unrelated workloads outside this Deployment.
func (r *CensusReader) Collect(ctx context.Context, scope Scope, measurement Verified, original *Census) (Census, error) {
	e := measurement.evidence
	if e.Result == nil || (e.Kind == Original && original != nil) || (e.Kind == Successor && original == nil) {
		return Census{}, ErrScope
	}
	start := time.Now()
	deadline := start.Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	app := "/apis/apps/v1/namespaces/" + scope.Namespace
	deploymentPath := app + "/deployments/" + scope.Workload
	var d appsv1.Deployment
	if err := r.read(ctx, deploymentPath, nil, &d); err != nil {
		return Census{}, err
	}
	if !selectedDeployment(d, scope, e.Kind) {
		return Census{}, ErrController
	}
	selector, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil || selector.Empty() || d.Spec.Selector == nil || !selector.Matches(labels.Set(d.Spec.Template.Labels)) {
		return Census{}, ErrCensus
	}
	sets, rsRV, err := list[appsv1.ReplicaSet](ctx, r, app+"/replicasets", "ReplicaSetList", "apps/v1")
	if err != nil {
		return Census{}, err
	}
	pods, podRV, err := list[corev1.Pod](ctx, r, "/api/v1/namespaces/"+scope.Namespace+"/pods", "PodList", "v1")
	if err != nil {
		return Census{}, err
	}
	byUID := map[string]appsv1.ReplicaSet{}
	controlSelectors := map[string]labels.Selector{}
	seen := map[string]bool{}
	var previous *OwnerCut
	for _, rs := range sets {
		rsUID := string(rs.UID)
		if rs.Namespace != scope.Namespace || !uuid.MatchString(rsUID) || seen[rsUID] {
			return Census{}, ErrCensus
		}
		seen[rsUID] = true
		own, present, err := owner(rs.ObjectMeta)
		if err != nil {
			return Census{}, err
		}
		if !present || string(own.UID) != scope.WorkloadUID {
			continue
		}
		if own.Kind != "Deployment" || own.APIVersion != "apps/v1" || own.Name != scope.Workload ||
			!validRV(rs.ResourceVersion) || rs.DeletionTimestamp != nil || rs.Spec.Replicas == nil {
			return Census{}, ErrCensus
		}
		rsSelector, err := metav1.LabelSelectorAsSelector(rs.Spec.Selector)
		if err != nil || rs.Spec.Selector == nil || rsSelector.Empty() || !rsSelector.Matches(labels.Set(rs.Spec.Template.Labels)) ||
			!selector.Matches(labels.Set(rs.Spec.Template.Labels)) {
			return Census{}, ErrCensus
		}
		byUID[rsUID] = rs
		controlSelectors[rsUID] = rsSelector
		if original != nil && original.ReplicaSet.UID == rsUID && *rs.Spec.Replicas == 0 {
			c := cut(rs.ObjectMeta)
			previous = &c
		}
	}
	var pod corev1.Pod
	var active appsv1.ReplicaSet
	clear(seen)
	for _, p := range pods {
		pUID := string(p.UID)
		if p.Namespace != scope.Namespace || !uuid.MatchString(pUID) || seen[pUID] {
			return Census{}, ErrCensus
		}
		seen[pUID] = true
		if original != nil && original.Pod.UID == pUID {
			return Census{}, ErrOverlap
		}
		own, present, err := owner(p.ObjectMeta)
		if err != nil {
			return Census{}, err
		}
		rs, linked := byUID[string(own.UID)]
		if !present || !linked {
			// A label cannot establish ownership, but a matching orphan makes the
			// successor census ambiguous until its controller relationship is known.
			if selector.Matches(labels.Set(p.Labels)) {
				return Census{}, ErrCensus
			}
			continue
		}
		if own.Kind != "ReplicaSet" || own.APIVersion != "apps/v1" || own.Name != rs.Name || pod.UID != "" ||
			*rs.Spec.Replicas != 1 || !selector.Matches(labels.Set(p.Labels)) || !controlSelectors[string(rs.UID)].Matches(labels.Set(p.Labels)) ||
			!oneSlot(rs.Spec.Template.Spec, scope.Slot, scope.Image(e.Kind).Reference) || !selectedPod(p, scope, e) {
			return Census{}, ErrCensus
		}
		pod, active = p, rs
	}
	if pod.UID == "" || (original != nil && (previous == nil || previous.UID == string(active.UID))) {
		return Census{}, ErrCensus
	}
	var memberSets []OwnerCut
	for _, rs := range byUID {
		if rs.UID != active.UID && *rs.Spec.Replicas != 0 {
			return Census{}, ErrCensus
		}
		memberSets = append(memberSets, cut(rs.ObjectMeta))
	}
	slices.SortFunc(memberSets, func(a, b OwnerCut) int { return strings.Compare(a.UID, b.UID) })
	var node corev1.Node
	if err := r.read(ctx, "/api/v1/nodes/"+pod.Spec.NodeName, nil, &node); err != nil {
		return Census{}, err
	}
	if node.APIVersion != "v1" || node.Kind != "Node" || node.Name != pod.Spec.NodeName || string(node.UID) != scope.NodeUID || node.DeletionTimestamp != nil ||
		!validRV(node.ResourceVersion) || node.Status.NodeInfo.BootID != scope.BootID {
		return Census{}, ErrCensus
	}
	var again appsv1.Deployment
	if err := r.read(ctx, deploymentPath, nil, &again); err != nil {
		return Census{}, err
	}
	if !selectedDeployment(again, scope, e.Kind) || again.ResourceVersion != d.ResourceVersion {
		return Census{}, ErrController
	}
	sample := Census{Controller: cut(d.ObjectMeta), ReplicaSet: cut(active.ObjectMeta), Pod: cut(pod.ObjectMeta), Node: cut(node.ObjectMeta),
		PreviousReplicaSet: previous, ControllerGeneration: d.Generation, PodListResourceVersion: podRV, ReplicaSetListResourceVersion: rsRV,
		ObservedAt: time.Now().UTC(), ExpiresAt: deadline.UTC()}
	stable, err := json.Marshal(struct {
		Controller, ReplicaSet, Pod, Node OwnerCut
		MemberSets                        []OwnerCut
	}{sample.Controller, sample.ReplicaSet, sample.Pod, sample.Node, memberSets})
	if err != nil || ctx.Err() != nil || !sample.ObservedAt.Before(sample.ExpiresAt) {
		return Census{}, ErrCensus
	}
	sample.IdentityDigest = Digest(stable)
	return sample, nil
}

func (c Census) matches(scope Scope, e Evidence) bool {
	generation := scope.WorkloadGeneration
	if e.Kind == Successor {
		generation++
	}
	return c.Controller.UID == scope.WorkloadUID && c.Controller.Name == scope.Workload &&
		c.ControllerGeneration == generation && c.Pod.UID == e.Result.Target.PodUID && c.Pod.Name == e.PodName &&
		c.Node.UID == scope.NodeUID && uuid.MatchString(c.ReplicaSet.UID) && digest.MatchString(c.IdentityDigest) &&
		validRV(c.PodListResourceVersion) && validRV(c.ReplicaSetListResourceVersion) &&
		c.ObservedAt.Before(c.ExpiresAt) && c.ExpiresAt.Sub(c.ObservedAt) <= 5*time.Second
}

// Matches reports whether a stored source cut agrees with the actual sample.
func (c Census) Matches(scope Scope, v Verified) bool {
	return v.evidence.Result != nil && c.matches(scope, v.evidence)
}

func (r *CensusReader) Close() { r.client.CloseIdleConnections() }
