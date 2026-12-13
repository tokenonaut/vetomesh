package operator

import (
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestPreviewPreparedObservation(t *testing.T) {
	release := testfixture.NewAudit(t, nil).Release
	digest := release.Reference().GetDigest()
	deployment := api.MitigationDeployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "MitigationDeployment"},
		ObjectMeta: metav1.ObjectMeta{Name: "audit", Namespace: "apps", UID: "policy-uid", ResourceVersion: "18", Generation: 3},
		Spec:       api.MitigationDeploymentSpec{TenantID: "team", OwnerMode: api.OwnerGitOps, Scenario: api.ScenarioReference{PinnedDigest: &digest}, Targets: api.TargetSelector{ClusterUIDs: []types.UID{"11111111-1111-4111-8111-111111111111"}, Namespaces: []string{"apps"}, Workloads: metav1.LabelSelector{MatchLabels: map[string]string{"app": "service"}}}, Security: api.SecurityRequirement{RequiredEffect: domain.Observe, AdaptationScope: domain.NodeRuntime, ProtectedOperation: "vetomesh.fixture.observe"}},
	}
	now := time.Now()
	view := PreparedView{TenantID: "team", DeploymentUID: "policy-uid", DeploymentGeneration: 3, DeploymentResourceVersion: "18", ClusterUID: "11111111-1111-4111-8111-111111111111", NodeUID: "22222222-2222-4222-8222-222222222222", BootID: "33333333-3333-4333-8333-333333333333", PodUID: "44444444-4444-4444-8444-444444444444", TargetScope: "POD", Namespace: "apps", Labels: map[string]string{"app": "service"}, Target: TargetObservation{ID: "11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444", Generation: 1, Readiness: Ready, ObservedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}, Ownership: Ownership{Policy: "apps/policy-uid", Complete: true, Claims: []Owner{{Mode: GitOps, UID: "policy-uid"}}}, Binding: BindingObservation{State: Absent, Policy: "apps/policy-uid", Target: "11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"}}
	const name = "design-only-file-observation"
	plan, err := Preview(deployment, view, name, release)
	if err != nil || plan.Action != PlanCreate || plan.Intent.Digest == digest {
		t.Fatalf("plan %+v, error %v", plan, err)
	}
	existing := BindingObservation{
		State: Present, Policy: plan.Intent.Policy, Target: plan.Intent.Target, Owner: plan.Intent.Owner,
		Generation: plan.Intent.Generation, TargetGeneration: plan.Intent.TargetGeneration, Digest: plan.Intent.Digest,
	}
	same := view
	same.Binding = existing
	if result, err := Preview(deployment, same, name, release); err != nil || result.Action != Unchanged {
		t.Fatalf("same pod and boot: %+v, %v", result, err)
	}
	for _, field := range []string{"pod", "boot", "node"} {
		next := same
		const replacement = "55555555-5555-4555-8555-555555555555"
		switch field {
		case "pod":
			next.PodUID = replacement
		case "boot":
			next.BootID = replacement
		case "node":
			next.NodeUID = replacement
		}
		next.Target.ID = string(next.ClusterUID) + "/" + string(next.NodeUID) + "/" + next.BootID + "/" + string(next.PodUID)
		if result, err := Preview(deployment, next, name, release); err == nil || result != (Decision{}) {
			t.Fatalf("reused old binding after %s identity changed: %+v", field, result)
		}
		next.Binding = BindingObservation{State: Absent, Policy: existing.Policy, Target: next.Target.ID}
		if result, err := Preview(deployment, next, name, release); err != nil || result.Action != PlanCreate {
			t.Fatalf("fresh target after %s changed: %+v, %v", field, result, err)
		}
	}
	appRelease := testfixture.NewAuditWithAdaptationScope(t, domain.ApplicationRuntime).Release
	appDigest := appRelease.Reference().GetDigest()
	app := deployment
	app.Spec.Scenario.PinnedDigest = &appDigest
	app.Spec.Security.AdaptationScope = domain.ApplicationRuntime
	if result, err := Preview(app, view, name, appRelease); err == nil || result != (Decision{}) {
		t.Fatalf("accepted signed matching APPLICATION_RUNTIME release: %+v", result)
	}
	for _, change := range []func(*api.MitigationDeployment, *PreparedView){
		func(d *api.MitigationDeployment, v *PreparedView) { v.ClusterUID = "other" },
		func(d *api.MitigationDeployment, v *PreparedView) { v.DeploymentGeneration++ },
		func(d *api.MitigationDeployment, v *PreparedView) { v.TenantID = "other" },
		func(d *api.MitigationDeployment, v *PreparedView) { v.Labels = nil },
		func(d *api.MitigationDeployment, v *PreparedView) { v.TargetScope = "CONTAINER" },
		func(d *api.MitigationDeployment, v *PreparedView) { v.PodUID = "" },
		func(d *api.MitigationDeployment, v *PreparedView) { v.BootID = "00000000-0000-0000-0000-000000000000" },
		func(d *api.MitigationDeployment, v *PreparedView) { d.Spec.Security.ProtectedOperation = "other" },
		func(d *api.MitigationDeployment, v *PreparedView) { d.Spec.Security.RequiredEffect = "DENY_OPERATION" },
		func(d *api.MitigationDeployment, v *PreparedView) {
			wrong := "sha256:bad"
			d.Spec.Scenario.PinnedDigest = &wrong
		},
	} {
		d, v := deployment, view
		change(&d, &v)
		if result, err := Preview(d, v, name, release); err == nil || result != (Decision{}) {
			t.Fatalf("accepted mismatch %+v", result)
		}
	}
	if _, err := Preview(deployment, view, "other", release); err == nil {
		t.Fatal("accepted wrong signed scenario")
	}
}
