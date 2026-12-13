package tetragon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	kjson "sigs.k8s.io/json"
)

const (
	origin        = "https://127.0.0.1:6443"
	sensorImage   = "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
	workloadImage = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	tetraDigest   = "3e7023ae9dcb95ad7112058102eed3c2372ac60a8a9e944d7cedd61e1562dc0b"
)

type guest struct {
	e          Enrollment
	http       *http.Client
	token      func() ([]byte, error)
	bootID     func() (string, error)
	withdrawal bool
}

func newGuest(e Enrollment) (*guest, error) {
	host, err := os.Hostname()
	if e.Worker != nil {
		if err != nil || host != e.Worker.LocalHostname || os.Geteuid() != 0 {
			return nil, errors.New("wrong enrolled worker or privilege")
		}
		client, err := workerHTTPClient(*e.Worker)
		if err != nil {
			return nil, err
		}
		return &guest{e: e, http: client, token: func() ([]byte, error) { return readToken(workerTokenFile) }, bootID: localBootID}, nil
	}
	if err != nil || host != nodeName || os.Geteuid() != 0 || e.TetraSHA256 != tetraDigest {
		return nil, errors.New("wrong guest, privilege or tetra build")
	}
	ca, err := os.ReadFile("/var/lib/rancher/k3s/server/tls/server-ca.crt")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid guest API CA")
	}
	return &guest{e: e, http: guestHTTPClient(roots), token: func() ([]byte, error) { return readToken("/run/vm37/adapter.token") }, bootID: localBootID}, nil
}

// These clients belong to individual, bounded adapter operations. Do not
// leave an idle socket behind when that operation returns and drops its client.
func guestHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (g *guest) request(ctx context.Context, method, path string, body, out any, permit func() error) (int, error) {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return 0, err
		}
	}
	endpoint := origin
	if g.e.Worker != nil {
		endpoint = g.e.Worker.APIOrigin
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	token, err := g.token()
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == "POST" || method == "DELETE" {
		if err := mutationDeadline(ctx); err != nil {
			return 0, err
		}
		if permit == nil {
			return 0, errors.New("missing journal dispatch permit")
		}
		if err := permit(); err != nil {
			return 0, err
		}
		if err := mutationDeadline(ctx); err != nil {
			return 0, err
		}
	}
	res, err := g.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("guest API %s: %w", method, err)
	}
	defer res.Body.Close()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit {
		return 0, errors.New("incomplete or oversized guest API reply")
	}
	// Only a Kubernetes NotFound for the exact resource proves API absence.
	if res.StatusCode == 404 && method == "GET" && path == g.e.policyCollection()+"/"+g.e.PolicyName() {
		var s struct {
			Kind    string `json:"kind"`
			Reason  string `json:"reason"`
			Code    int    `json:"code"`
			Details struct {
				Name  string `json:"name"`
				Group string `json:"group"`
				Kind  string `json:"kind"`
			} `json:"details"`
		}
		if g.decodeResponse(raw, &s) == nil && s.Kind == "Status" && s.Code == 404 && s.Reason == "NotFound" && s.Details.Name == g.e.PolicyName() && s.Details.Group == "cilium.io" && s.Details.Kind == "tracingpoliciesnamespaced" {
			return 404, nil
		}
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("guest API %s %s returned %d", method, path, res.StatusCode)
	}
	if out != nil {
		err = g.decodeResponse(raw, out)
	}
	return res.StatusCode, err
}

func (g *guest) decodeResponse(raw []byte, out any) error {
	if g.e.Worker == nil {
		return json.Unmarshal(raw, out)
	}
	if problems, err := kjson.UnmarshalStrict(raw, out, kjson.DisallowDuplicateFields); err != nil || len(problems) != 0 {
		return errors.New("invalid or ambiguous worker API reply")
	}
	return nil
}

func mutationDeadline(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	now := time.Now()
	if !ok || !now.Before(deadline) || !now.UTC().Before(deadline.UTC()) {
		return context.DeadlineExceeded
	}
	return nil
}

func readToken(path string) ([]byte, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("untrusted guest credential directory")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("untrusted guest API token")
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 || len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("invalid guest API token")
	}
	return b, nil
}

func (g *guest) getPolicy(ctx context.Context) (*policy, error) {
	var p policy
	status, err := g.request(ctx, "GET", g.e.policyCollection()+"/"+g.e.PolicyName(), nil, &p, nil)
	if err != nil || status == 404 {
		return nil, err
	}
	return &p, nil
}

type pod struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   metadata `json:"metadata"`
	Spec       struct {
		NodeName            string            `json:"nodeName"`
		RestartPolicy       string            `json:"restartPolicy"`
		InitContainers      []json.RawMessage `json:"initContainers"`
		EphemeralContainers []json.RawMessage `json:"ephemeralContainers"`
		Containers          []struct {
			Name               string            `json:"name"`
			Image              string            `json:"image"`
			RestartPolicy      *string           `json:"restartPolicy"`
			RestartPolicyRules []json.RawMessage `json:"restartPolicyRules"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Name         string `json:"name"`
			ContainerID  string `json:"containerID"`
			ImageID      string `json:"imageID"`
			Ready        bool   `json:"ready"`
			RestartCount *int32 `json:"restartCount"`
			State        struct {
				Running *struct{} `json:"running"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (p *pod) running(uid, podName, ns, node, slot, cid, image string) bool {
	if p.Metadata.UID != uid || p.Metadata.Name != podName || p.Metadata.Namespace != ns || p.Metadata.DeletionTimestamp != nil || p.Spec.NodeName != node {
		return false
	}
	hasImage := false
	for _, s := range p.Spec.Containers {
		if s.Name == slot && s.Image == image {
			hasImage = true
		}
	}
	for _, s := range p.Status.ContainerStatuses {
		if s.Name == slot {
			return hasImage && s.Ready && s.State.Running != nil && s.ContainerID == cid
		}
	}
	return false
}

func localBootID() (string, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(boot)), err
}

func (g *guest) checkIdentity(ctx context.Context) error {
	boot, err := g.bootID()
	if err != nil || boot != g.e.BootID {
		return errors.New("guest boot differs from enrollment")
	}
	if g.e.Worker != nil {
		if g.withdrawal {
			return g.checkWorkerSensor(ctx)
		}
		return g.checkWorkerIdentity(ctx)
	}
	var node struct {
		Metadata metadata
		Status   struct{ NodeInfo struct{ BootID string } }
	}
	if _, err := g.request(ctx, "GET", "/api/v1/nodes/"+nodeName, nil, &node, nil); err != nil {
		return err
	}
	if node.Metadata.Name != nodeName || node.Metadata.UID != g.e.NodeUID || node.Metadata.DeletionTimestamp != nil || node.Status.NodeInfo.BootID != g.e.BootID || node.Metadata.Labels["kubernetes.io/hostname"] != nodeName {
		return errors.New("Kubernetes node differs from enrollment")
	}
	var list struct {
		Items    []pod
		Metadata struct{ Continue string }
	}
	if _, err := g.request(ctx, "GET", "/api/v1/namespaces/vm37/pods?labelSelector=vetomesh-observe%3Dvm37&limit=2", nil, &list, nil); err != nil {
		return err
	}
	if len(list.Items) != 1 || list.Metadata.Continue != "" || list.Items[0].Metadata.Labels["vetomesh-observe"] != "vm37" || len(list.Items[0].Spec.Containers) != 1 ||
		!list.Items[0].running(g.e.PodUID, workload, namespace, nodeName, workloadSlot, g.e.ContainerID, workloadImage) {
		return errors.New("selected workload differs from enrollment")
	}
	var sensor pod
	if _, err := g.request(ctx, "GET", "/api/v1/namespaces/kube-system/pods/"+g.e.SensorPodName, nil, &sensor, nil); err != nil {
		return err
	}
	if !sensor.running(g.e.SensorPodUID, g.e.SensorPodName, "kube-system", nodeName, sensorSlot, g.e.SensorContainerID, sensorImage) {
		return errors.New("Tetragon container differs from enrollment")
	}
	return nil
}
