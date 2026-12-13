package tetragon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

const workerTokenFile = "/run/vetomesh/worker-api.token"

func workerHTTPClient(profile WorkerProfile) (*http.Client, error) {
	api, roots, err := profile.apiIdentity()
	if err != nil {
		return nil, err
	}
	client := guestHTTPClient(roots)
	tlsConfig := client.Transport.(*http.Transport).TLSClientConfig
	tlsConfig.ServerName = api.Hostname()
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		// Normal CA and name verification runs before this additional pin.
		if len(state.PeerCertificates) == 0 ||
			fmt.Sprintf("sha256:%x", sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)) != profile.APIServerKeyDigest {
			return errWorkerAPI
		}
		return nil
	}
	return client, nil
}

type selectionList[T any] struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		ResourceVersion    string `json:"resourceVersion"`
		Continue           string `json:"continue"`
		RemainingItemCount *int64 `json:"remainingItemCount"`
	} `json:"metadata"`
	Items []T `json:"items"`
}

func (l *selectionList[T]) singleton(kind string) *T {
	if l.APIVersion != "v1" || l.Kind != kind || l.Metadata.ResourceVersion == "" || l.Metadata.Continue != "" || len(l.Items) != 1 ||
		l.Metadata.RemainingItemCount != nil && *l.Metadata.RemainingItemCount != 0 {
		return nil
	}
	return &l.Items[0]
}

func selectionQuery(key, value string) string {
	return "?" + url.Values{"labelSelector": {key + "=" + value}, "limit": {"2"}}.Encode()
}

func (g *guest) checkWorkerIdentity(ctx context.Context) error {
	w := g.e.Worker
	if err := g.checkScopeGuards(ctx); err != nil {
		return err
	}
	var nodes selectionList[struct {
		Metadata metadata `json:"metadata"`
		Status   struct {
			NodeInfo struct {
				BootID string `json:"bootID"`
			} `json:"nodeInfo"`
		} `json:"status"`
	}]
	if _, err := g.request(ctx, "GET", "/api/v1/nodes"+selectionQuery(WorkerNodeReservationLabel, g.e.Owner), nil, &nodes, nil); err != nil {
		return err
	}
	n := nodes.singleton("NodeList")
	if n == nil || n.Metadata.Name != w.NodeName || n.Metadata.UID != g.e.NodeUID || n.Metadata.DeletionTimestamp != nil ||
		n.Metadata.ResourceVersion == "" || n.Metadata.Labels[nodeLabel] != w.NodeHostnameLabel ||
		n.Metadata.Labels[WorkerNodeReservationLabel] != g.e.Owner || n.Status.NodeInfo.BootID != g.e.BootID {
		return errors.New("selected node differs from worker enrollment")
	}

	var pods selectionList[pod]
	if _, err := g.request(ctx, "GET", "/api/v1/namespaces/"+w.WorkloadNamespace+"/pods"+selectionQuery(WorkerPodReservationLabel, g.e.Owner), nil, &pods, nil); err != nil {
		return err
	}
	p := pods.singleton("PodList")
	if p == nil || p.Metadata.Labels[workloadLabel] != w.WorkloadLabel || p.Metadata.Labels[WorkerPodReservationLabel] != g.e.Owner || !p.fixedWorkerWorkload() ||
		!p.workerRunning(g.e.PodUID, w.WorkloadPodName, w.WorkloadNamespace, w.NodeName, workloadSlot, g.e.ContainerID, w.WorkloadImage, w.MatchesWorkloadImage) {
		return errors.New("selected workload differs from worker enrollment")
	}
	return g.checkWorkerSensor(ctx)
}

func (g *guest) checkWorkerSensor(ctx context.Context) error {
	w := g.e.Worker
	var sensor pod
	if _, err := g.request(ctx, "GET", "/api/v1/namespaces/"+w.SensorNamespace+"/pods/"+g.e.SensorPodName, nil, &sensor, nil); err != nil {
		return err
	}
	if sensor.APIVersion != "v1" || sensor.Kind != "Pod" ||
		!sensor.workerRunning(g.e.SensorPodUID, g.e.SensorPodName, w.SensorNamespace, w.NodeName, sensorSlot, g.e.SensorContainerID, w.SensorImage, w.MatchesSensorImage) {
		return errors.New("Tetragon container differs from worker enrollment")
	}
	return nil
}

func (p *pod) fixedWorkerWorkload() bool {
	if p.Spec.RestartPolicy != "Never" || len(p.Spec.InitContainers) != 0 || len(p.Spec.EphemeralContainers) != 0 || len(p.Spec.Containers) != 1 ||
		p.Spec.Containers[0].RestartPolicy != nil || len(p.Spec.Containers[0].RestartPolicyRules) != 0 || len(p.Status.ContainerStatuses) != 1 {
		return false
	}
	restarts := p.Status.ContainerStatuses[0].RestartCount
	return restarts != nil && *restarts == 0
}

func (p *pod) workerRunning(uid, name, ns, node, slot, cid, image string, matchesImage func(string) bool) bool {
	if p.Metadata.ResourceVersion == "" || p.Status.Phase != "Running" || !p.running(uid, name, ns, node, slot, cid, image) {
		return false
	}
	declared, running := 0, 0
	for _, entry := range p.Spec.Containers {
		if entry.Name == slot {
			declared++
		}
	}
	for _, status := range p.Status.ContainerStatuses {
		if status.Name == slot {
			if !matchesImage(status.ImageID) {
				return false
			}
			running++
		}
	}
	return declared == 1 && running == 1
}
