package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

// ReadAuditTarget retains whether the original status object has a parent for
// JSON Patch. It uses the named Deployment reader rather than status privileges.
func (k *KubernetesIntent) ReadAuditTarget(ctx context.Context) (*api.MitigationDeployment, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	body, err := k.read(ctx, true, "")
	if err != nil {
		return nil, false, err
	}
	raw, err := readKubernetesJSON(body)
	if err != nil {
		return nil, false, err
	}
	d, err := k.deployment(raw)
	var wire struct{ Status json.RawMessage }
	if err != nil || json.Unmarshal(raw, &wire) != nil {
		return nil, false, errKubeProtocol
	}
	return d, len(wire.Status) > 0 && !bytes.Equal(bytes.TrimSpace(wire.Status), []byte("null")), nil
}

// PatchInitialAudit uses the separate status credential and one exact CAS.
func (k *KubernetesIntent) PatchInitialAudit(ctx context.Context, d *api.MitigationDeployment, hasStatus bool) error {
	if d == nil || d.Name != k.name || d.Namespace != k.namespace || d.UID == "" || !validVersion(d.ResourceVersion) ||
		d.Generation <= 0 || d.DeletionTimestamp != nil || d.Status.Phase != nil || d.Status.ObservedGeneration != 0 {
		return errors.New("Deployment does not have an initial Audit status predecessor")
	}
	type operation struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	patch := []operation{{"test", "/metadata/uid", d.UID}, {"test", "/metadata/resourceVersion", d.ResourceVersion}, {"test", "/metadata/generation", d.Generation}}
	if hasStatus {
		patch = append(patch, operation{"add", "/status/phase", domain.RolloutAudit}, operation{"add", "/status/observedGeneration", d.Generation})
	} else {
		phase := domain.RolloutAudit
		patch = append(patch, operation{"add", "/status", api.MitigationDeploymentStatus{Phase: &phase, ObservedGeneration: d.Generation}})
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	u := k.endpoint
	u.Path += "/" + k.name + "/status"
	req, err := k.request(ctx, http.MethodPatch, u, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json-patch+json")
	resp, err := k.client.Do(req)
	if err != nil {
		return errors.New("Audit status write outcome is uncertain")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("Audit status compare-and-swap was not accepted")
	}
	return nil
}
