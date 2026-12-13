package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/roster"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"k8s.io/apimachinery/pkg/util/validation"
)

const cohortSignatureDomain = "vetomesh-observe-fleet-cohort-v1\x00"

func observeDigest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

type observePin struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

func (p observePin) read() ([]byte, error) {
	raw, err := observation.ReadAgentPresenceInput(p.Path)
	if err != nil || observeDigest(raw) != p.Digest {
		return nil, errors.New("protected OBSERVE input does not match enrollment pin")
	}
	return raw, nil
}

type observeEnrollment struct {
	Version         string `json:"version"`
	TenantID        string `json:"tenantID"`
	ClusterUID      string `json:"clusterUID"`
	DeploymentUID   string `json:"deploymentUID"`
	DeploymentName  string `json:"deploymentName"`
	Generation      int64  `json:"generation"`
	ControllerEpoch int64  `json:"controllerEpoch"`
	RecoveryEpoch   int64  `json:"recoveryEpoch"`
	IntentDigest    string `json:"intentDigest"`
	TrustRevision   uint64 `json:"trustRevision"`
	Namespace       string `json:"namespace"`
	KubeOrigin      string `json:"kubeOrigin"`
	Release         struct {
		Layout     string `json:"layout"`
		Repository string `json:"repository"`
		Digest     string `json:"digest"`
	} `json:"release"`
	TrustPolicy         observePin   `json:"trustPolicy"`
	Publisher           observePin   `json:"publisher"`
	Attestation         observePin   `json:"attestation"`
	KubeCA              observePin   `json:"kubeCA"`
	PodTokenPath        string       `json:"podTokenPath"`
	NodeTokenPath       string       `json:"nodeTokenPath"`
	DeploymentTokenPath string       `json:"deploymentTokenPath"`
	Cohort              observePin   `json:"cohort"`
	CohortAuthorityID   string       `json:"cohortAuthorityID"`
	CohortPublicKey     []byte       `json:"cohortPublicKey"`
	CohortSignature     []byte       `json:"cohortSignature"`
	TargetDigest        string       `json:"targetDigest"`
	Presence            []observePin `json:"presence"`
}

type observeCohort struct {
	AuthorityID     string          `json:"authorityID"`
	TenantID        string          `json:"tenantID"`
	ClusterUID      string          `json:"clusterUID"`
	DeploymentUID   string          `json:"deploymentUID"`
	Generation      int64           `json:"generation"`
	IntentDigest    string          `json:"intentDigest"`
	ReleaseDigest   string          `json:"releaseDigest"`
	CompatibilityID string          `json:"compatibilityID"`
	ObservedAt      time.Time       `json:"observedAt"`
	ValidUntil      time.Time       `json:"validUntil"`
	Targets         []observeTarget `json:"targets"`
}

type observeTarget struct {
	NodeUID            string `json:"nodeUID"`
	BootID             string `json:"bootID"`
	PodUID             string `json:"podUID"`
	Slot               string `json:"slot"`
	ContainerID        string `json:"containerID"`
	ApplicabilityProof string `json:"applicabilityProof"`
	PlanDigest         string `json:"planDigest"`
}

func indexObserveTargets(cluster string, targets []observeTarget) (map[roster.ExpectedKey]observeTarget, error) {
	keyed := make(map[roster.ExpectedKey]observeTarget, len(targets))
	for _, target := range targets {
		id := roster.ExpectedKey{ClusterUID: cluster, PodUID: target.PodUID, Slot: target.Slot}
		container, hasPrefix := strings.CutPrefix(target.ContainerID, "containerd://")
		if _, duplicate := keyed[id]; duplicate || target.NodeUID == "" || target.BootID == "" || target.PodUID == "" || target.Slot == "" ||
			!hasPrefix || !observeValidDigest("sha256:"+container) || !observeValidDigest(target.ApplicabilityProof) || !observeValidDigest(target.PlanDigest) {
			return nil, errors.New("invalid pinned OBSERVE workload identity or eligibility record")
		}
		keyed[id] = target
	}
	return keyed, nil
}

func observeValidDigest(value string) bool {
	return scenario.ValidateDefinition("Sha256Digest", value) == nil
}

func (e observeEnrollment) confirmDeployment(d *api.MitigationDeployment, bundle domain.VerifiedBundle) (string, error) {
	if d == nil || d.Status.Phase == nil || *d.Status.Phase != domain.RolloutAudit || d.Status.ObservedGeneration != d.Generation {
		return "", errors.New("named MitigationDeployment is not in Audit for this generation")
	}
	return e.confirmDeploymentIntent(d, bundle)
}

func (e observeEnrollment) confirmDeploymentIntent(d *api.MitigationDeployment, bundle domain.VerifiedBundle) (string, error) {
	var release struct {
		Spec struct {
			LogicalIR struct{ Operation string }
		}
	}
	bad := errors.New("named MitigationDeployment differs from the enrolled OBSERVE intent")
	if d == nil || d.Name != e.DeploymentName || d.Namespace != e.Namespace || string(d.UID) != e.DeploymentUID || d.Generation != e.Generation ||
		d.DeletionTimestamp != nil || d.Spec.TenantID != e.TenantID || d.Spec.OwnerMode.Validate() != nil ||
		d.Spec.Scenario.Validate() != nil || d.Spec.Scenario.PinnedDigest == nil || *d.Spec.Scenario.PinnedDigest != e.Release.Digest ||
		d.Spec.Security.RequiredEffect != domain.Observe || d.Spec.Security.AdaptationScope != domain.NodeRuntime ||
		json.Unmarshal(bundle.ScenarioJSON(), &release) != nil || release.Spec.LogicalIR.Operation == "" ||
		d.Spec.Security.ProtectedOperation != release.Spec.LogicalIR.Operation {
		return "", bad
	}
	scope := d.Spec.Targets
	if len(scope.ClusterUIDs) != 1 || string(scope.ClusterUIDs[0]) != e.ClusterUID || len(scope.Namespaces) != 1 || scope.Namespaces[0] != e.Namespace ||
		len(scope.Pools) != 0 || len(scope.Workloads.MatchExpressions) != 0 || len(scope.Workloads.MatchLabels) > 1 {
		return "", bad
	}
	label := scope.Workloads.MatchLabels["vetomesh-observe"]
	if len(scope.Workloads.MatchLabels) != 0 && (label == "" || len(validation.IsValidLabelValue(label)) != 0) {
		return "", bad
	}
	spec, err := json.Marshal(d.Spec)
	if err != nil || observeDigest(spec) != e.IntentDigest {
		return "", bad
	}
	return label, nil
}

func (e observeEnrollment) readCohort() (observeCohort, error) {
	var c observeCohort
	raw, err := e.Cohort.read()
	if err != nil {
		return c, err
	}
	if !signatures.ValidEd25519Key(e.CohortPublicKey) || len(e.CohortSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(e.CohortPublicKey, append([]byte(cohortSignatureDomain), raw...), e.CohortSignature) ||
		readJSON(bytes.NewReader(raw), &c) != nil || c.AuthorityID != e.CohortAuthorityID ||
		scenario.ValidateDefinition("Identifier", c.AuthorityID) != nil || c.TenantID != e.TenantID || c.ClusterUID != e.ClusterUID ||
		c.DeploymentUID != e.DeploymentUID || c.Generation != e.Generation || c.IntentDigest != e.IntentDigest || c.ReleaseDigest != e.Release.Digest ||
		scenario.ValidateDefinition("Identifier", c.CompatibilityID) != nil || len(c.Targets) == 0 || len(c.Targets) > 256 || c.ObservedAt.IsZero() {
		return observeCohort{}, errors.New("invalid independent OBSERVE cohort signature or scope")
	}
	now := time.Now()
	if c.ObservedAt.After(now) || !now.Before(c.ValidUntil) {
		return observeCohort{}, errors.New("OBSERVE cohort eligibility is not current")
	}
	return c, nil
}

func (e observeEnrollment) verifyRelease() (domain.VerifiedBundle, error) {
	var inputs [][]byte
	for _, pin := range []observePin{e.TrustPolicy, e.Publisher, e.Attestation} {
		data, err := pin.read()
		if err != nil {
			return domain.VerifiedBundle{}, err
		}
		inputs = append(inputs, data)
	}
	if e.Release.Layout == "" {
		return domain.VerifiedBundle{}, errors.New("OBSERVE fleet assessment requires a pinned local OCI layout")
	}
	bundle, err := trust.VerifyBundle(trust.BundleRef{Layout: e.Release.Layout, Repository: e.Release.Repository, Digest: e.Release.Digest},
		trust.TrustSnapshot{Now: time.Now, Policy: inputs[0], Publisher: inputs[1], Attestation: inputs[2]})
	if err != nil {
		return domain.VerifiedBundle{}, err
	}
	keyID := observeDigest(e.CohortPublicKey)
	if evidence := bundle.Evidence(); keyID == evidence.Publisher.KeyID || keyID == evidence.Validator.KeyID {
		return domain.VerifiedBundle{}, errors.New("cohort authority must use a separate key from release publisher and validator")
	}
	return bundle, nil
}

func observeCombination(bundle domain.VerifiedBundle, recordID string) (fleet.Combination, []string, error) {
	var doc struct {
		Spec struct {
			Enabled, DesignOnly, RequiresRestart bool
			Mode, LocalValidation                string
			AdaptationScope                      domain.AdaptationScope
			LogicalIR                            struct{ Effect domain.Effect }
			Applicability                        struct{ Status domain.ApplicabilityStatus }
			Compatibility                        []json.RawMessage
			Artifacts                            []struct{ ID, Role, Digest string }
			Variants                             []struct {
				ID    string
				Hooks []struct{ ID string }
			}
		}
	}
	bad := errors.New("release lacks the selected attested OBSERVE compatibility profile")
	if json.Unmarshal(bundle.ScenarioJSON(), &doc) != nil || !doc.Spec.Enabled || doc.Spec.DesignOnly || doc.Spec.RequiresRestart ||
		doc.Spec.Mode != "AUDIT" || doc.Spec.LocalValidation != "PASSED" || doc.Spec.LogicalIR.Effect != domain.Observe ||
		doc.Spec.AdaptationScope != domain.NodeRuntime || doc.Spec.Applicability.Status != domain.Affected {
		return fleet.Combination{}, nil, bad
	}
	for _, raw := range doc.Spec.Compatibility {
		var r struct {
			ID, VariantID, LocalValidation string
			AdaptationScope                domain.AdaptationScope
			TestedAt                       time.Time
			TestReportArtifactIDs          []string
			Tuple                          map[string]struct {
				State string
				Value json.RawMessage
			}
		}
		if json.Unmarshal(raw, &r) != nil || r.ID != recordID {
			continue
		}
		if r.LocalValidation != "PASSED" || r.AdaptationScope != domain.NodeRuntime || r.TestedAt.IsZero() || r.TestedAt.After(bundle.CheckedAt()) {
			return fleet.Combination{}, nil, bad
		}
		attested := false
		for _, a := range doc.Spec.Artifacts {
			attested = attested || (a.Role == "TEST_REPORT" && a.Digest == bundle.Evidence().EvidenceDigest && slices.Contains(r.TestReportArtifactIDs, a.ID))
		}
		if !attested {
			return fleet.Combination{}, nil, bad
		}
		fact := func(name string) string {
			v := r.Tuple[name]
			if v.State == "NOT_APPLICABLE" {
				return "NOT_APPLICABLE"
			}
			var value string
			if v.State == "KNOWN" && json.Unmarshal(v.Value, &value) == nil {
				return value
			}
			return ""
		}
		kernel, arch := fact("kernelRelease"), fact("architecture")
		runtime, runtimeVersion := fact("containerRuntimeName"), fact("containerRuntimeVersion")
		cni, cniVersion := fact("cniName"), fact("cniVersion")
		if kernel == "" || arch == "" || runtime == "" || runtimeVersion == "" || cni == "" || cniVersion == "" {
			return fleet.Combination{}, nil, bad
		}
		for _, variant := range doc.Spec.Variants {
			if variant.ID != r.VariantID || len(variant.Hooks) == 0 {
				continue
			}
			hooks := make([]string, 0, len(variant.Hooks))
			for _, hook := range variant.Hooks {
				hooks = append(hooks, hook.ID)
			}
			return fleet.Combination{ProfileDigest: observeDigest(raw), Kernel: kernel, Architecture: arch,
				Runtime: runtime + "@" + runtimeVersion, CNI: cni + "@" + cniVersion}, hooks, nil
		}
	}
	return fleet.Combination{}, nil, bad
}
