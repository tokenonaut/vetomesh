package operator

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
)

// PreparedView is supplied independently by the cluster administrator. All
// observations in it share Target's observation interval.
type PreparedView struct {
	TenantID                  string             `json:"tenantID"`
	DeploymentUID             types.UID          `json:"deploymentUID"`
	DeploymentGeneration      int64              `json:"deploymentGeneration"`
	DeploymentResourceVersion string             `json:"deploymentResourceVersion"`
	ClusterUID                types.UID          `json:"clusterUID"`
	NodeUID                   types.UID          `json:"nodeUID"`
	BootID                    string             `json:"bootID"`
	PodUID                    types.UID          `json:"podUID"`
	TargetScope               string             `json:"targetScope"`
	Namespace                 string             `json:"namespace"`
	Pool                      string             `json:"pool"`
	Labels                    map[string]string  `json:"labels"`
	Target                    TargetObservation  `json:"target"`
	Ownership                 Ownership          `json:"ownership"`
	Binding                   BindingObservation `json:"binding"`
}

var bootUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (v PreparedView) podInstance() (string, error) {
	if v.TargetScope != "POD" {
		return "", errors.New("prepared view requires POD target scope")
	}
	for _, id := range []types.UID{v.ClusterUID, v.NodeUID, v.PodUID} {
		if !present(string(id)) || len(id) > 253 || strings.Contains(string(id), "/") {
			return "", errors.New("cluster, node and pod require bounded, nonempty scoped UID components")
		}
	}
	if !bootUUID.MatchString(v.BootID) || v.BootID == "00000000-0000-0000-0000-000000000000" {
		return "", errors.New("node boot ID requires a canonical nonzero UUID")
	}
	return strings.Join([]string{string(v.ClusterUID), string(v.NodeUID), v.BootID, string(v.PodUID)}, "/"), nil
}

// Preview computes binding intent from a pinned, verified observation release.
// It consumes prepared input and performs no Kubernetes or backend operations.
func Preview(d api.MitigationDeployment, v PreparedView, name string, bundle domain.VerifiedBundle, resolved ...channel.Resolution) (Decision, error) {
	desired, err := selectedIntent(d, v, name, bundle, resolved)
	if err != nil {
		return Decision{}, err
	}
	var decision Decision
	if !bundle.WithCurrent(func(now time.Time) {
		decision, err = ReconcileIntent(Input{Desired: desired, Ownership: v.Ownership, Target: v.Target, Binding: v.Binding, Now: now})
	}) {
		return Decision{}, errors.New("release verification has expired")
	}
	return decision, err
}

func selectedIntent(d api.MitigationDeployment, v PreparedView, name string, bundle domain.VerifiedBundle, resolved []channel.Resolution) (Intent, error) {
	if d.APIVersion != api.SchemeGroupVersion.String() || d.Kind != "MitigationDeployment" ||
		!present(d.Name) || !present(d.Namespace) || !present(string(d.UID)) ||
		d.DeletionTimestamp != nil || d.Generation <= 0 || !present(d.ResourceVersion) ||
		!present(d.Spec.TenantID) || d.Spec.OwnerMode.Validate() != nil {
		return Intent{}, errors.New("invalid or terminating MitigationDeployment")
	}
	if d.UID != v.DeploymentUID || d.Generation != v.DeploymentGeneration ||
		d.ResourceVersion != v.DeploymentResourceVersion || d.Spec.TenantID != v.TenantID {
		return Intent{}, errors.New("observations do not match deployment identity and revision")
	}
	selector := d.Spec.Targets
	instance, err := v.podInstance()
	if err != nil {
		return Intent{}, err
	}
	if v.Target.ID != instance {
		return Intent{}, errors.New("target observation refers to a different pod instance or boot")
	}
	workloads, err := metav1.LabelSelectorAsSelector(&selector.Workloads)
	if err != nil || !present(string(v.ClusterUID)) || !present(v.Namespace) ||
		!slices.Contains(selector.ClusterUIDs, v.ClusterUID) || !slices.Contains(selector.Namespaces, v.Namespace) ||
		(len(selector.Pools) > 0 && !slices.Contains(selector.Pools, v.Pool)) ||
		v.Labels == nil || !workloads.Matches(labels.Set(v.Labels)) {
		return Intent{}, errors.New("target does not match explicit cluster, namespace, pool and workload selection")
	}
	if !matchesRelease(d, name, bundle, resolved) {
		return Intent{}, errors.New("verified release does not match deployment digest")
	}
	if d.Spec.Scenario.SignedChannel != nil && v.Binding.State == Present &&
		v.Binding.Generation == uint64(d.Generation) && v.Binding.ScenarioDigest != bundle.Reference().GetDigest() {
		return Intent{}, ErrBindingUnknown
	}
	var signed struct {
		Metadata struct{ Name string }
		Spec     struct {
			Enabled, DesignOnly, RequiresRestart bool
			Mode                                 string
			AdaptationScope                      domain.AdaptationScope
			LogicalIR                            struct {
				Effect    domain.Effect
				Operation string
			}
		}
	}
	security := d.Spec.Security
	if json.Unmarshal(bundle.ScenarioJSON(), &signed) != nil || signed.Metadata.Name != name ||
		!signed.Spec.Enabled || signed.Spec.DesignOnly || signed.Spec.Mode != "AUDIT" || signed.Spec.RequiresRestart ||
		security.RequiredEffect != domain.Observe || signed.Spec.LogicalIR.Effect != security.RequiredEffect ||
		signed.Spec.LogicalIR.Operation != security.ProtectedOperation ||
		security.AdaptationScope != domain.NodeRuntime || signed.Spec.AdaptationScope != security.AdaptationScope {
		return Intent{}, errors.New("signed scenario does not match the requested observation intent")
	}
	spec, err := json.Marshal(d.Spec)
	if err != nil {
		return Intent{}, err
	}
	return Intent{
		Policy: d.Namespace + "/" + string(d.UID), Target: instance,
		Owner:      Owner{Mode: OwnerMode(d.Spec.OwnerMode), UID: string(d.UID)},
		Generation: uint64(d.Generation), TargetGeneration: v.Target.Generation,
		Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(spec)),
	}, nil
}

func matchesRelease(d api.MitigationDeployment, name string, bundle domain.VerifiedBundle, resolved []channel.Resolution) bool {
	digest := effectiveReleaseDigest(d, resolved)
	verified := bundle.Reference()
	if digest == "" || digest != verified.GetDigest() {
		return false
	}
	if d.Spec.Scenario.PinnedDigest != nil {
		return true
	}
	scope := resolved[0].Scope()
	repo, err := location.Parse(scope.Repository)
	return err == nil && verified.GetRegistry() == repo.Origin && verified.GetRepository() == repo.Path && scope.Scenario == name
}

func effectiveReleaseDigest(d api.MitigationDeployment, resolved []channel.Resolution) string {
	ref := d.Spec.Scenario
	if ref.Validate() != nil {
		return ""
	}
	if ref.PinnedDigest != nil {
		if len(resolved) == 0 {
			return *ref.PinnedDigest
		}
		return ""
	}
	if len(resolved) != 1 {
		return ""
	}
	selection := resolved[0]
	scope := selection.Scope()
	if scope.Tenant != d.Spec.TenantID || scope.Channel != ref.SignedChannel.ID ||
		scope.ReleasePolicy != ref.SignedChannel.SignerPolicyID || !time.Now().Before(selection.Expires()) {
		return ""
	}
	return selection.Digest()
}
