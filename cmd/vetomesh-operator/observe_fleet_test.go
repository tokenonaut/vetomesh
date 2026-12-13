package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestObserveFleetRejectsPreassembledJournalInput(t *testing.T) {
	input := filepath.Join(t.TempDir(), "enrollment.json")
	testfixture.WriteFile(t, input, []byte(`{"version":"v1alpha1","Roster":{"Complete":true},"AgentOnline":true,"Operations":[]}`))
	var out bytes.Buffer
	err := runContext(t.Context(), []string{"assess-observe-fleet", "--config", input, "--request-id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "--previous-revision", "0"}, &out)
	if err == nil || !strings.Contains(err.Error(), "invalid protected OBSERVE fleet enrollment") || out.Len() != 0 {
		t.Fatal("accepted prepared fleet evidence", err, out.String())
	}
}

func TestObserveFleetDeploymentBindsExactAuditIntent(t *testing.T) {
	fixture := testfixture.NewAudit(t, nil)
	releaseDigest := fixture.Layout.Ref.Digest
	var release struct {
		Spec struct{ LogicalIR struct{ Operation string } }
	}
	if err := json.Unmarshal(fixture.Release.ScenarioJSON(), &release); err != nil {
		t.Fatal(err)
	}
	phase := domain.RolloutAudit
	d := &api.MitigationDeployment{
		ObjectMeta: metav1.ObjectMeta{Name: "observe", Namespace: "lab", UID: "deployment", Generation: 1, ResourceVersion: "7"},
		Spec: api.MitigationDeploymentSpec{
			TenantID: "tenant", OwnerMode: api.OwnerAPI, Scenario: api.ScenarioReference{PinnedDigest: &releaseDigest},
			Targets: api.TargetSelector{ClusterUIDs: []types.UID{"cluster"}, Namespaces: []string{"lab"},
				Workloads: metav1.LabelSelector{MatchLabels: map[string]string{"vetomesh-observe": "cohort"}}},
			Security: api.SecurityRequirement{RequiredEffect: domain.Observe, AdaptationScope: domain.NodeRuntime, ProtectedOperation: release.Spec.LogicalIR.Operation},
		},
		Status: api.MitigationDeploymentStatus{Phase: &phase, ObservedGeneration: 1},
	}
	spec, err := json.Marshal(d.Spec)
	if err != nil {
		t.Fatal(err)
	}
	e := observeEnrollment{TenantID: "tenant", ClusterUID: "cluster", DeploymentName: "observe", DeploymentUID: "deployment", Generation: 1,
		Namespace: "lab", IntentDigest: testfixture.Digest(spec)}
	e.Release.Digest = releaseDigest
	if label, err := e.confirmDeployment(d, fixture.Release); err != nil || label != "cohort" {
		t.Fatal(label, err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*api.MitigationDeployment)
	}{
		{"replacement", func(d *api.MitigationDeployment) { d.UID = "another" }},
		{"new generation", func(d *api.MitigationDeployment) { d.Generation++ }},
		{"different release", func(d *api.MitigationDeployment) {
			digest := testfixture.Digest([]byte("wrong"))
			d.Spec.Scenario.PinnedDigest = &digest
		}},
		{"different selector", func(d *api.MitigationDeployment) { d.Spec.Targets.Workloads.MatchLabels["vetomesh-observe"] = "other" }},
		{"unsupported selector", func(d *api.MitigationDeployment) {
			d.Spec.Targets.Workloads.MatchLabels = map[string]string{"other": "cohort"}
		}},
		{"changed intent", func(d *api.MitigationDeployment) { d.Spec.Security.Constraints = []string{"different"} }},
		{"not audit", func(d *api.MitigationDeployment) { phase := domain.RolloutCanary; d.Status.Phase = &phase }},
		{"stale audit status", func(d *api.MitigationDeployment) { d.Status.ObservedGeneration = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := d.DeepCopy()
			test.mutate(changed)
			if _, err := e.confirmDeployment(changed, fixture.Release); err == nil {
				t.Fatal("accepted mismatched Deployment")
			}
		})
	}
}

func TestObserveFleetEligibilityRequiresIndependentSignatureAndAttestedRecord(t *testing.T) {
	fixture := testfixture.NewAudit(t, nil)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := observeCohort{AuthorityID: "fixture", TenantID: "tenant", ClusterUID: "cluster", DeploymentUID: "deployment",
		Generation: 1, IntentDigest: testfixture.Digest([]byte("intent")), ReleaseDigest: fixture.Layout.Ref.Digest,
		CompatibilityID: "exact-fixture", ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Second), Targets: []observeTarget{{Slot: "target"}}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cohort.json")
	testfixture.WriteFile(t, path, raw)
	e := observeEnrollment{TenantID: c.TenantID, ClusterUID: c.ClusterUID, DeploymentUID: c.DeploymentUID, Generation: c.Generation,
		IntentDigest: c.IntentDigest, Cohort: observePin{Path: path, Digest: observeDigest(raw)}, CohortAuthorityID: c.AuthorityID,
		CohortPublicKey: pub, CohortSignature: ed25519.Sign(private, append([]byte(cohortSignatureDomain), raw...))}
	e.Release.Digest = fixture.Layout.Ref.Digest
	if got, err := e.readCohort(); err != nil || len(got.Targets) != 1 {
		t.Fatal(got, err)
	}
	combo, hooks, err := observeCombination(fixture.Release, c.CompatibilityID)
	if err != nil || combo.Runtime != "fixture-runtime@build-a" || combo.CNI != "fixture-cni@build-b" || len(hooks) != 1 {
		t.Fatal(combo, hooks, err)
	}
	if _, _, err := observeCombination(fixture.Release, "another-profile"); err == nil {
		t.Fatal("accepted a compatibility record outside the signed release")
	}
	c.Targets[0].Slot = "replacement"
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	testfixture.WriteFile(t, path, raw)
	e.Cohort.Digest = observeDigest(raw)
	if _, err := e.readCohort(); err == nil {
		t.Fatal("updated pin replaced independent eligibility signature")
	}
}

func TestObserveAuditRejectsInvalidCohortsBeforeStatusWrites(t *testing.T) {
	fixture := testfixture.NewAudit(t, nil)
	profile, _, err := observeCombination(fixture.Release, "exact-fixture")
	if err != nil {
		t.Fatal(err)
	}
	signer := testfixture.NewKey(t)
	trust := fixture.Layout.Snapshot(t, time.Now())
	var requests atomic.Int32
	apiServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer apiServer.Close()
	for _, mode := range []string{"short container ID", "duplicate Pod slot"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			pin := func(name string, data []byte) observePin {
				path := filepath.Join(dir, name)
				testfixture.WriteFile(t, path, data)
				return observePin{Path: path, Digest: testfixture.Digest(data)}
			}
			proof := testfixture.Digest([]byte("proof"))
			target := observeTarget{PodUID: "pod", Slot: "target", NodeUID: "node", BootID: "boot", ContainerID: "containerd://" + strings.Repeat("a", 64),
				ApplicabilityProof: proof, PlanDigest: proof}
			targets := []observeTarget{target}
			if mode == "short container ID" {
				targets[0].ContainerID = "containerd://short"
			} else {
				target.ContainerID = "containerd://" + strings.Repeat("b", 64)
				targets = append(targets, target)
			}
			now := time.Now()
			cohort := observeCohort{AuthorityID: "fixture", TenantID: "tenant", ClusterUID: "cluster", DeploymentUID: "deployment",
				Generation: 1, IntentDigest: proof, ReleaseDigest: fixture.Layout.Ref.Digest, CompatibilityID: "exact-fixture",
				ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute), Targets: targets}
			raw, err := json.Marshal(cohort)
			if err != nil {
				t.Fatal(err)
			}
			e := observeEnrollment{Version: "v1alpha1", TenantID: cohort.TenantID, ClusterUID: cohort.ClusterUID, DeploymentUID: cohort.DeploymentUID,
				DeploymentName: "audit", Namespace: "lab", KubeOrigin: apiServer.URL, TrustRevision: 1,
				Generation: cohort.Generation, IntentDigest: proof, Cohort: pin("cohort.json", raw), CohortAuthorityID: cohort.AuthorityID,
				CohortPublicKey: signer.Public().(ed25519.PublicKey), CohortSignature: ed25519.Sign(signer, append([]byte(cohortSignatureDomain), raw...)),
				TrustPolicy: pin("trust.json", trust.Policy), Publisher: pin("publisher.json", trust.Publisher), Attestation: pin("attestation.json", trust.Attestation),
				KubeCA:       pin("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiServer.Certificate().Raw})),
				PodTokenPath: pin("pods.token", []byte("pods")).Path, NodeTokenPath: pin("nodes.token", []byte("nodes")).Path,
				DeploymentTokenPath: pin("deployment.token", []byte("deployment")).Path}
			e.Release.Layout, e.Release.Repository, e.Release.Digest = fixture.Layout.Ref.Layout, fixture.Layout.Ref.Repository, fixture.Layout.Ref.Digest
			// These keys produce a valid fleet target pin. The cohort schema must
			// reject the short ID or duplicate slot before using that pin.
			snapshot := inventory.SnapshotInput{SourceDigest: proof, IntentRevision: proof, Complete: true, Window: fleetWindow(cohort.ObservedAt, cohort.ValidUntil)}
			var assignments []fleet.Assignment
			for _, row := range targets {
				key := inventory.WorkloadKey(e.ClusterUID, row.NodeUID, row.BootID, row.PodUID, row.ContainerID)
				snapshot.Targets = append(snapshot.Targets, inventory.Target{Key: key})
				assignments = append(assignments, fleet.Assignment{Target: key, Combination: profile})
			}
			e.TargetDigest, err = fleet.TargetDigest(snapshot, assignments)
			if err != nil {
				t.Fatal(err)
			}
			config, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = runContext(t.Context(), []string{"publish-observe-audit", "--config", pin("enrollment.json", config).Path,
				"--decision-id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "--status-token", pin("status.token", []byte("writer")).Path}, &out)
			if err == nil || !strings.Contains(err.Error(), "invalid pinned OBSERVE workload identity") || out.Len() != 0 || requests.Load() != 0 {
				t.Fatal("malformed cohort reached Audit projection", err, out.String(), requests.Load())
			}
		})
	}
}
