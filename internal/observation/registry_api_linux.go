package observation

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kjson "sigs.k8s.io/json"
)

// registryAPIEnrollment is installed with the VMC1 source. Only named GETs
// use its credential. Pin the API server's SPKI in addition to its private CA.
type registryAPIEnrollment struct {
	Origin, Bearer, ServerKeyDigest string
	Roots                           []byte
	Sensor                          *registrySensorEnrollment `json:",omitempty"`
	worker                          *tetragon.WorkerProfile
	owner                           string
}

const (
	nodeResource  = "/api/v1/nodes/vm37-node"
	podResource   = "/api/v1/namespaces/vm37/pods/vm37-observer"
	leaseResource = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/vm37-node"
)

type registryNode struct {
	metav1.TypeMeta `json:",inline"`
	Meta            metav1.ObjectMeta `json:"metadata"`
	Status          struct {
		Info struct {
			BootID          string `json:"bootID"`
			Architecture    string `json:"architecture"`
			OperatingSystem string `json:"operatingSystem"`
		} `json:"nodeInfo"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}
type registryPod struct {
	metav1.TypeMeta `json:",inline"`
	Meta            metav1.ObjectMeta `json:"metadata"`
	Spec            struct {
		Node       string `json:"nodeName"`
		Containers []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Containers []struct {
			Name  string         `json:"name"`
			ID    string         `json:"containerID"`
			Image string         `json:"imageID"`
			Ready bool           `json:"ready"`
			State map[string]any `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}
type registryLease struct {
	metav1.TypeMeta `json:",inline"`
	Meta            metav1.ObjectMeta `json:"metadata"`
	Spec            struct {
		Holder   string    `json:"holderIdentity"`
		Renew    time.Time `json:"renewTime"`
		Duration int       `json:"leaseDurationSeconds"`
	} `json:"spec"`
}

type registrySensorProof struct {
	*sensorProof
	recheck func(context.Context) (scopeCurrent, podCurrent bool)
}

func (e registryAPIEnrollment) read(ctx context.Context, peer BindingReaderEnrollment, cri criSample, measure sensorVersionRead) (*RegistryKubernetes, *registrySensorProof, error) {
	nodeName, namespace, podName := "vm37-node", "vm37", "vm37-observer"
	nodePath, podPath, leasePath := nodeResource, podResource, leaseResource
	if w := e.worker; w != nil {
		if e.Origin != w.APIOrigin || e.ServerKeyDigest != w.APIServerKeyDigest || !bytes.Equal(e.Roots, w.APICA) {
			return nil, nil, errKubeAPIEnrollment
		}
		nodeName, namespace, podName = w.NodeName, w.WorkloadNamespace, w.WorkloadPodName
		nodePath = "/api/v1/nodes/" + nodeName
		podPath = "/api/v1/namespaces/" + namespace + "/pods/" + podName
		leasePath = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/" + nodeName
	}
	origin, err := enrolledHTTPSOrigin(e.Origin)
	if err != nil || !readerBearerToken(e.Bearer) || !capabilityDigest.MatchString(e.ServerKeyDigest) {
		return nil, nil, errKubeAPIEnrollment
	}
	roots, err := enrolledAPIRoots(e.Roots)
	if err != nil {
		return nil, nil, err
	}
	get := func(readCtx context.Context, path string, dst any) error {
		client := newKubeReader(origin, path, e.Bearer, roots)
		pinKubeReader(client, e.ServerKeyDigest)
		req, err := http.NewRequestWithContext(readCtx, http.MethodGet, e.Origin+path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errScope
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(b) > 1<<20 {
			return errScope
		}
		issues, err := kjson.UnmarshalStrict(b, dst, kjson.DisallowDuplicateFields)
		if err != nil || len(issues) > 0 {
			return errScope
		}
		return nil
	}
	sample := func(ctx context.Context) (RegistryKubernetes, error) {
		var n registryNode
		var p registryPod
		var l registryLease
		for _, req := range []struct {
			path string
			dst  any
		}{{nodePath, &n}, {podPath, &p}, {leasePath, &l}} {
			if err := get(ctx, req.path, req.dst); err != nil {
				return RegistryKubernetes{}, err
			}
		}
		if n.Kind != "Node" || n.APIVersion != "v1" || n.Meta.Name != nodeName || n.Meta.Namespace != "" || string(n.Meta.UID) != peer.NodeUID || n.Meta.DeletionTimestamp != nil || n.Status.Info.BootID != cri.Boot || !exactToken(n.Meta.ResourceVersion) ||
			e.worker != nil && (n.Meta.Labels["kubernetes.io/hostname"] != e.worker.NodeHostnameLabel ||
				n.Meta.Labels[kubeinventory.WorkerNodeLabel] != e.owner) {
			return RegistryKubernetes{}, errScope
		}
		ready := 0
		for _, v := range n.Status.Conditions {
			if v.Type == "Ready" {
				if v.Status != "True" {
					return RegistryKubernetes{}, errScope
				}
				ready++
			}
		}
		if ready != 1 || p.Kind != "Pod" || p.APIVersion != "v1" || p.Meta.Namespace != namespace || p.Meta.Name != podName || string(p.Meta.UID) != cri.Pod || p.Meta.DeletionTimestamp != nil || !exactToken(p.Meta.ResourceVersion) || p.Spec.Node != n.Meta.Name || p.Status.Phase != "Running" ||
			e.worker != nil && (p.Meta.Labels["vetomesh-observe"] != e.worker.WorkloadLabel ||
				p.Meta.Labels[kubeinventory.WorkerPodLabel] != e.owner || len(p.Spec.Containers) != 1) {
			return RegistryKubernetes{}, errScope
		}
		declared, running := 0, 0
		for _, c := range p.Spec.Containers {
			if c.Name == peer.Slot {
				if e.worker != nil && c.Image != e.worker.WorkloadImage {
					return RegistryKubernetes{}, errScope
				}
				declared++
			}
		}
		var img string
		for _, s := range p.Status.Containers {
			if s.Name == peer.Slot {
				running++
				run, ok := s.State["running"].(map[string]any)
				if s.ID != cri.Container || !ok || run == nil || len(s.State) != 1 ||
					e.worker != nil && (!e.worker.MatchesWorkloadImage(s.Image) || !s.Ready) {
					return RegistryKubernetes{}, errScope
				}
				img = imageManifest(s.Image)
				if e.worker != nil && e.worker.WorkloadImageAlias != nil {
					img = ""
					if report := strings.TrimPrefix(s.Image, "docker-pullable://"); cri.ImageReport == report {
						img = imageManifest(e.worker.WorkloadImage)
					}
				}
			}
		}
		if running != 1 || declared != 1 {
			return RegistryKubernetes{}, errScope
		}
		if img != cri.ImageDigest {
			img = ""
		}
		if l.Kind != "Lease" || l.APIVersion != "coordination.k8s.io/v1" || l.Meta.Name != n.Meta.Name || l.Meta.Namespace != "kube-node-lease" || l.Meta.DeletionTimestamp != nil || l.Meta.UID == "" || !exactToken(l.Meta.ResourceVersion) || l.Spec.Holder != n.Meta.Name || l.Spec.Duration < 1 || l.Spec.Duration > 60 || len(l.Meta.OwnerReferences) != 1 {
			return RegistryKubernetes{}, errScope
		}
		owner := l.Meta.OwnerReferences[0]
		if owner.APIVersion != "v1" || owner.Kind != "Node" || owner.Name != n.Meta.Name || owner.UID != n.Meta.UID {
			return RegistryKubernetes{}, errScope
		}
		until := l.Spec.Renew.Add(time.Duration(l.Spec.Duration) * time.Second)
		now := time.Now().UTC()
		if l.Spec.Renew.After(now) || !now.Before(until) {
			return RegistryKubernetes{}, errTime
		}
		return RegistryKubernetes{NodeRevision: n.Meta.ResourceVersion, PodRevision: p.Meta.ResourceVersion, LeaseRevision: l.Meta.ResourceVersion, ServerKeyDigest: e.ServerKeyDigest, WorkloadImageDigest: img, LeaseUntil: until.UTC()}, nil
	}
	before, err := sample(ctx)
	if err != nil {
		return nil, nil, err
	}
	var v struct {
		Version string `json:"gitVersion"`
	}
	if err := get(ctx, "/version", &v); err != nil {
		return nil, nil, err
	}
	var sensor *RegistrySensor
	var proof *sensorProof
	if e.Sensor != nil && e.Sensor.PodUID != cri.Pod && e.Sensor.ContainerID != cri.Container {
		// Reserve time for the original target/node/lease checks when the
		// optional version source is slow or unavailable.
		budget := 500 * time.Millisecond
		if until, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(until)/3)
		}
		sensorCtx, cancel := context.WithTimeout(ctx, budget)
		sensor, proof = e.Sensor.measure(sensorCtx, func(path string, dst any) error { return get(sensorCtx, path, dst) }, measure, e.worker)
		cancel()
	}
	after, err := sample(ctx)
	if err != nil || before != after || len(v.Version) > 128 || !apiVersionPattern.MatchString(v.Version) {
		if proof != nil {
			proof.close()
		}
		return nil, nil, errScope
	}
	after.APIServerVersion = v.Version
	after.Sensor = sensor
	if proof == nil {
		return &after, nil, nil
	}
	// Bind the independent API identity to this exact peer observation. The
	// acquisition context expires before publication; final reads use its caller's budget.
	recheck := func(ctx context.Context) (bool, bool) {
		scope, err := sample(ctx)
		if err != nil || scope != before {
			return false, false
		}
		revision := e.Sensor.podRevision(func(path string, dst any) error { return get(ctx, path, dst) }, e.worker)
		return true, ctx.Err() == nil && revision == sensor.PodRevision
	}
	return &after, &registrySensorProof{proof, recheck}, nil
}
