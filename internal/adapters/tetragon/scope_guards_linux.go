package tetragon

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	admission "k8s.io/api/admissionregistration/v1"
)

type admissionReadback struct {
	APIVersion string                                    `json:"apiVersion"`
	Kind       string                                    `json:"kind"`
	Metadata   metadata                                  `json:"metadata"`
	Spec       json.RawMessage                           `json:"spec"`
	Status     admission.ValidatingAdmissionPolicyStatus `json:"status"`
}

func (g *guest) checkScopeGuards(ctx context.Context) error {
	now := time.Now()
	if !g.e.GuardsCover(now, now) {
		return errScopeGuards
	}
	pins := g.e.WorkerGuards
	policyUIDs := [2]string{pins.NodePolicyUID, pins.PodPolicyUID}
	bindingUIDs := [2]string{pins.NodeBindingUID, pins.PodBindingUID}
	for i, guard := range g.e.scopeGuards() {
		read, err := g.readGuard(ctx, "validatingadmissionpolicies", guard.policy.Kind, guard.policy.Name, policyUIDs[i], guard.policy.Spec)
		if err != nil {
			return err
		}
		if read.Status.ObservedGeneration != read.Metadata.Generation || read.Status.TypeChecking == nil ||
			len(read.Status.TypeChecking.ExpressionWarnings) != 0 {
			return errors.New("worker admission policy has not been type checked")
		}
		if _, err := g.readGuard(ctx, "validatingadmissionpolicybindings", guard.binding.Kind, guard.binding.Name, bindingUIDs[i], guard.binding.Spec); err != nil {
			return err
		}
	}
	now = time.Now()
	if !g.e.GuardsCover(now, now) {
		return errScopeGuards
	}
	return nil
}

func (g *guest) readGuard(ctx context.Context, resource, kind, name, uid string, spec any) (admissionReadback, error) {
	var read admissionReadback
	if _, err := g.request(ctx, "GET", "/apis/"+admissionAPI+"/"+resource+"/"+name, nil, &read, nil); err != nil {
		return admissionReadback{}, err
	}
	want, err := json.Marshal(spec)
	var expected, observed map[string]any
	if err != nil || read.APIVersion != admissionAPI || read.Kind != kind || read.Metadata.Name != name ||
		read.Metadata.Namespace != "" || read.Metadata.UID != uid || read.Metadata.Generation != 1 ||
		read.Metadata.ResourceVersion == "" || read.Metadata.DeletionTimestamp != nil ||
		json.Unmarshal(want, &expected) != nil || json.Unmarshal(read.Spec, &observed) != nil || !reflect.DeepEqual(expected, observed) {
		return admissionReadback{}, errors.New("worker admission guard differs from the enrolled object")
	}
	return read, nil
}
