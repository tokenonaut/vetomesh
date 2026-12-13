package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func testLiveObservations(t *testing.T, release catalog.Release, catalogURL, layout, deployment string, sidecars trust.TrustSnapshot, extra ...string) {
	const groupPath = "/apis/vetomesh.security.example/v1alpha1/namespaces/apps/"
	const enrollment = `{"clusterUID":"11111111-1111-4111-8111-111111111111","targetNamespace":"apps","targetNamespaceUID":"55555555-5555-4555-8555-555555555555","podName":"sample","tenantID":"qa","deploymentUID":"uid-1","ownerMode":"API"}`
	const cluster = `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system","uid":"11111111-1111-4111-8111-111111111111","resourceVersion":"cluster-rv"}}`
	const namespace = `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"apps","uid":"55555555-5555-4555-8555-555555555555","resourceVersion":"ns-rv"}}`
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"apps","name":"sample","uid":"44444444-4444-4444-8444-444444444444","resourceVersion":"pod-rv","labels":{"app":"sample"}},"spec":{"nodeName":"worker","containers":[{"name":"sample"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}`
	const node = `{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","uid":"22222222-2222-4222-8222-222222222222","resourceVersion":"node-rv"},"status":{"nodeInfo":{"bootID":"33333333-3333-4333-8333-333333333333"},"conditions":[{"type":"Ready","status":"True"}]}}`
	const target = "11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"
	makeLease := func(renew time.Time) string {
		return fmt.Sprintf(`{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker","namespace":"kube-node-lease","uid":"lease-uid","resourceVersion":"lease-rv","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker","uid":"22222222-2222-4222-8222-222222222222"}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":%q}}`, renew.UTC().Format("2006-01-02T15:04:05.000000Z"))
	}

	type readFixture struct {
		lease, node, secondNode string
		pages                   map[string]string
	}
	readWith := func(t *testing.T, enrolled, podResponse, bindingItems string, bindingStatus int, reboot bool, fixture readFixture) map[string]any {
		t.Helper()
		nodeResponse := fixture.node
		if nodeResponse == "" {
			nodeResponse = node
		}
		var nodeReads atomic.Int32
		kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer qa-token" {
				t.Errorf("unexpected Kubernetes method or credential for %s", r.URL.Path)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case groupPath + "mitigationdeployments":
				if r.URL.Query().Get("fieldSelector") != "metadata.name=audit" {
					t.Error("deployment read was outside the selected name")
				}
				if r.URL.Query().Get("watch") == "true" {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":"list-rv"},"items":[%s]}`, deployment)
			case groupPath + "mitigationdeployments/audit":
				fmt.Fprintln(w, deployment)
			case "/api/v1/namespaces/kube-system":
				fmt.Fprintln(w, cluster)
			case "/api/v1/namespaces/apps":
				fmt.Fprintln(w, namespace)
			case "/api/v1/namespaces/apps/pods/sample":
				fmt.Fprintln(w, podResponse)
			case "/api/v1/nodes/worker":
				if nodeReads.Add(1) > 1 {
					if reboot {
						fmt.Fprintln(w, strings.ReplaceAll(node, "33333333-3333-4333-8333-333333333333", "77777777-7777-4777-8777-777777777777"))
						return
					}
					if fixture.secondNode != "" {
						fmt.Fprintln(w, fixture.secondNode)
						return
					}
				}
				fmt.Fprintln(w, nodeResponse)
			case "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker":
				if fixture.lease == "" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				fmt.Fprintln(w, fixture.lease)
			case groupPath + "mitigationbindings":
				query := r.URL.Query()
				if query.Get("limit") != "1" || query.Has("resourceVersion") {
					t.Errorf("unexpected binding LIST query %v", query)
				}
				if fixture.pages != nil {
					if page, ok := fixture.pages[query.Get("continue")]; ok {
						fmt.Fprintln(w, page)
					} else {
						w.WriteHeader(http.StatusGone)
					}
					return
				}
				if bindingStatus != http.StatusOK {
					w.WriteHeader(bindingStatus)
					return
				}
				fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationBindingList","metadata":{"resourceVersion":"binding-list-rv"},"items":[%s]}`, bindingItems)
			default:
				t.Errorf("unexpected Kubernetes scope %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer kube.Close()
		dir := t.TempDir()
		args := []string{"reconcile", "--kube-api", kube.URL, "--namespace", "apps", "--name", "audit", "--catalog", catalogURL, "--scenario-id", release.ScenarioID, "--repository", release.Repository, "--layout", layout}
		args = append(args, extra...)
		for flag, data := range map[string][]byte{
			"kube-ca":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}),
			"kube-token": []byte("qa-token\n"), "enrollment": []byte(enrolled), "policy": sidecars.Policy,
			"publisher": sidecars.Publisher, "attestation": sidecars.Attestation,
		} {
			path := filepath.Join(dir, flag)
			testfixture.WriteFile(t, path, data)
			args = append(args, "--"+flag, path)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var report map[string]any
		if err := runContext(ctx, args, evidenceWriter(func(p []byte) (int, error) {
			var event map[string]any
			if err := json.Unmarshal(p, &event); err != nil {
				return 0, err
			}
			switch event["evidenceState"] {
			case "OBSERVATION_CANDIDATE", "PREVIEW_READY", "PREVIEW_REJECTED", "INTENT_UNAVAILABLE":
				report = event
				cancel()
			}
			return len(p), nil
		})); err != nil {
			t.Fatal(err)
		}
		if report == nil {
			t.Fatal("operator did not produce live observation evidence")
		}
		return report
	}
	read := func(t *testing.T, enrolled, podResponse, bindingItems string, bindingStatus int, reboot bool, leaseOverride ...string) map[string]any {
		t.Helper()
		lease := makeLease(time.Now().Add(-time.Second))
		if len(leaseOverride) != 0 {
			lease = leaseOverride[0]
		}
		return readWith(t, enrolled, podResponse, bindingItems, bindingStatus, reboot, readFixture{lease: lease})
	}
	created := read(t, enrollment, pod, "", http.StatusOK, false)
	if created["evidenceState"] != "OBSERVATION_CANDIDATE" || created["bootCorrelation"] != "UNKNOWN" ||
		created["candidateTarget"] != target || created["bindingAction"] != nil || created["target"] != nil || created["bindingObservation"] != "ABSENT" ||
		created["source"] != "KUBERNETES_OBSERVATIONS" || created["activationAuthorized"] != false ||
		created["podResourceVersion"] != "pod-rv" || created["nodeResourceVersion"] != "node-rv" ||
		created["nodeLeaseResourceVersion"] != "lease-rv" || created["bindingListResourceVersion"] != "binding-list-rv" {
		t.Fatalf("unexpected live preview %v", created)
	}
	t.Run("pre-existing stale Ready Pod and new Node heartbeat have unknown boot correlation", func(t *testing.T) {
		newNode := strings.ReplaceAll(node, "22222222-2222-4222-8222-222222222222", "77777777-7777-4777-8777-777777777777")
		newNode = strings.ReplaceAll(newNode, "33333333-3333-4333-8333-333333333333", "88888888-8888-4888-8888-888888888888")
		currentLease := strings.ReplaceAll(makeLease(time.Now().Add(-time.Second)), "22222222-2222-4222-8222-222222222222", "77777777-7777-4777-8777-777777777777")
		stalePod := strings.Replace(pod, `"status":"True"`, `"status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"`, 1)
		got := readWith(t, enrollment, stalePod, "", http.StatusOK, false, readFixture{lease: currentLease, node: newNode})
		const replacementCandidate = "11111111-1111-4111-8111-111111111111/77777777-7777-4777-8777-777777777777/88888888-8888-4888-8888-888888888888/44444444-4444-4444-8444-444444444444"
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bootCorrelation"] != "UNKNOWN" || got["bindingAction"] != nil ||
			got["target"] != nil || got["candidateTarget"] != replacementCandidate || got["nodeState"] != "UNKNOWN" {
			t.Fatalf("stale Ready Pod appeared boot-correlated: %v", got)
		}
	})
	t.Run("heartbeat expiry bounds preview evidence", func(t *testing.T) {
		renew := time.Now().Add(-34 * time.Second).Truncate(time.Microsecond)
		got := read(t, enrollment, pod, "", http.StatusOK, false, makeLease(renew))
		deadline := renew.Add(40 * time.Second)
		cutoff, _ := got["validUntil"].(string)
		until, err := time.Parse(time.RFC3339Nano, cutoff)
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || err != nil || until.After(deadline) || deadline.Sub(until) > 10*time.Millisecond {
			t.Fatalf("preview exceeds heartbeat freshness: %v", got)
		}
	})
	for name, lease := range map[string]string{
		"missing heartbeat":               "",
		"expired heartbeat":               makeLease(time.Now().Add(-time.Minute)),
		"future heartbeat":                makeLease(time.Now().Add(time.Minute)),
		"heartbeat from another Node UID": strings.Replace(makeLease(time.Now().Add(-time.Second)), "22222222-2222-4222-8222-222222222222", "77777777-7777-4777-8777-777777777777", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got := read(t, enrollment, pod, "", http.StatusOK, false, lease); got["evidenceState"] != "PREVIEW_REJECTED" || got["bindingAction"] != nil {
				t.Fatalf("unusable heartbeat supplied target readiness: %v", got)
			}
		})
	}
	binding := fmt.Sprintf(`{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationBinding",`+
		`"metadata":{"name":%q,"namespace":"apps","uid":"binding-uid","generation":7,"resourceVersion":"binding-rv",`+
		`"annotations":{"vetomesh.security.example/pod-uid":"44444444-4444-4444-8444-444444444444","vetomesh.security.example/deployment-generation":"1"},`+
		`"ownerReferences":[{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","name":"audit","uid":"uid-1","controller":true}]},`+
		`"spec":{"deploymentUID":"uid-1","node":{"cluster_uid":"11111111-1111-4111-8111-111111111111","node_uid":"22222222-2222-4222-8222-222222222222","boot_id":"33333333-3333-4333-8333-333333333333"},`+
		`"intentDigest":%q,"targetSnapshotDigest":%q,"scenarioDigest":%q,"requiredEffect":"OBSERVE","adaptationScope":"NODE_RUNTIME"}}`,
		created["bindingName"], created["intentDigest"], created["targetSnapshotDigest"], release.Digest)
	t.Run("correlated binding records CAS observations", func(t *testing.T) {
		got := read(t, enrollment, pod, binding, http.StatusOK, false)
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bindingObservation"] != "PRESENT" || got["bindingAction"] != nil ||
			got["bindingUID"] != "binding-uid" || got["bindingResourceVersion"] != "binding-rv" || got["bindingGeneration"] != float64(7) || got["bindingIntentDigest"] != created["intentDigest"] {
			t.Fatalf("unexpected correlated preview %v", got)
		}
	})
	t.Run("resource version churn between assessments preserves matching binding", func(t *testing.T) {
		newPod := strings.Replace(pod, "pod-rv", "pod-new-rv", 1)
		newNode := strings.Replace(node, "node-rv", "node-new-rv", 1)
		got := readWith(t, enrollment, newPod, binding, http.StatusOK, false, readFixture{lease: makeLease(time.Now().Add(-time.Second)), node: newNode})
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bindingObservation"] != "PRESENT" || got["bindingAction"] != nil ||
			got["targetSnapshotDigest"] != created["targetSnapshotDigest"] || got["podResourceVersion"] != "pod-new-rv" || got["nodeResourceVersion"] != "node-new-rv" {
			t.Fatalf("ordinary resource version churn changed the semantic snapshot: %v", got)
		}
	})
	t.Run("resource version change within an assessment invalidates candidate", func(t *testing.T) {
		newNode := strings.Replace(node, "node-rv", "node-new-rv", 1)
		got := readWith(t, enrollment, pod, binding, http.StatusOK, false, readFixture{lease: makeLease(time.Now().Add(-time.Second)), secondNode: newNode})
		if got["evidenceState"] != "PREVIEW_REJECTED" || got["reason"] != "live_observations_changed_during_verification" || got["bindingAction"] != nil {
			t.Fatalf("mixed resource versions supplied candidate evidence: %v", got)
		}
	})
	page := func(rv, continuation, item string) string {
		return fmt.Sprintf(`{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationBindingList","metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`, rv, continuation, item)
	}
	t.Run("pagination handles large unrelated statuses and finds the enrolled binding", func(t *testing.T) {
		large := strings.Repeat("q", 1100000)
		other := fmt.Sprintf(`{"metadata":{"name":"other"},"spec":{"deploymentUID":"other-uid"},"status":{"data":%q}}`, large)
		matching := strings.TrimSuffix(binding, "}") + fmt.Sprintf(`,"status":{"data":%q}}`, large)
		pages := map[string]string{"": page("binding-pages-rv", "next==", other), "next==": page("binding-pages-rv", "", matching)}
		got := readWith(t, enrollment, pod, "", http.StatusOK, false, readFixture{lease: makeLease(time.Now().Add(-time.Second)), pages: pages})
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bindingObservation"] != "PRESENT" || got["bindingListResourceVersion"] != "binding-pages-rv" || got["bindingAction"] != nil {
			t.Fatalf("complete paged collection did not find the matching binding: %v", got)
		}
	})
	tooMany := make(map[string]string)
	token := ""
	for i := 1; i <= 32; i++ {
		next := strconv.Itoa(i)
		tooMany[token] = page("rv", next, "")
		token = next
	}
	for name, pages := range map[string]map[string]string{
		"continuation expires after a matching page":      {"": page("rv", "next", binding)},
		"repeated continuation":                           {"": page("rv", "next", ""), "next": page("rv", "next", "")},
		"collection resource version changes":             {"": page("rv", "next", ""), "next": page("different", "", "")},
		"collection declares a partial final page":        {"": strings.Replace(page("rv", "", ""), `"continue":""`, `"continue":"","remainingItemCount":1`, 1)},
		"collection ends before the advertised remainder": {"": strings.Replace(page("rv", "next", ""), `"continue":"next"`, `"continue":"next","remainingItemCount":1`, 1), "next": page("rv", "", "")},
		"page budget exhausted":                           tooMany,
	} {
		t.Run(name, func(t *testing.T) {
			got := readWith(t, enrollment, pod, "", http.StatusOK, false, readFixture{lease: makeLease(time.Now().Add(-time.Second)), pages: pages})
			if got["evidenceState"] != "PREVIEW_REJECTED" || got["bindingObservation"] != nil || got["bindingAction"] != nil {
				t.Fatalf("incomplete collection supplied binding evidence: %v", got)
			}
		})
	}
	t.Run("binding diagnostics are outside preview evidence", func(t *testing.T) {
		withDiagnostics := strings.TrimSuffix(binding, "}") + `,"status":{"operation":{"unrecognizedFutureDiagnostic":true}}}`
		got := read(t, enrollment, pod, withDiagnostics, http.StatusOK, false)
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bindingObservation"] != "PRESENT" || got["bindingAction"] != nil || got["nodeState"] != "UNKNOWN" {
			t.Fatalf("preview interpreted runtime binding diagnostics: %v", got)
		}
	})
	t.Run("replacement Pod does not inherit the binding", func(t *testing.T) {
		replacementPod := strings.Replace(pod, "44444444-4444-4444-8444-444444444444", "77777777-7777-4777-8777-777777777777", 1)
		got := read(t, enrollment, replacementPod, binding, http.StatusOK, false)
		if got["evidenceState"] != "OBSERVATION_CANDIDATE" || got["bindingObservation"] != "ABSENT" || got["bindingAction"] != nil ||
			got["candidateTarget"] == target || got["bindingName"] == created["bindingName"] || got["bindingUID"] != nil {
			t.Fatalf("replacement did not resolve to an independent target: %v", got)
		}
	})
	for _, tc := range []struct {
		name, authority, pod, bindings string
		code                           int
		reboot                         bool
	}{
		{"wrong administrator scope", strings.Replace(enrollment, `"qa"`, `"other"`, 1), pod, "", http.StatusOK, false},
		{"pod not ready", enrollment, strings.Replace(pod, `"True"`, `"False"`, 1), "", http.StatusOK, false},
		{"node reboot during assessment", enrollment, pod, "", http.StatusOK, true},
		{"binding read forbidden", enrollment, pod, "", http.StatusForbidden, false},
		{"binding CRD unavailable", enrollment, pod, "", http.StatusNotFound, false},
		{"uncorrelatable binding", enrollment, pod, `{"metadata":{"name":"legacy"},"spec":{"deploymentUID":"uid-1"}}`, http.StatusOK, false},
		{"binding owner conflict", enrollment, pod, strings.Replace(binding, `"controller":true`, `"controller":false`, 1), http.StatusOK, false},
		{"binding snapshot mismatch", enrollment, pod, strings.Replace(binding, created["targetSnapshotDigest"].(string), "sha256:"+strings.Repeat("a", 64), 1), http.StatusOK, false},
		{"binding release mismatch", enrollment, pod, strings.Replace(binding, release.Digest, "sha256:"+strings.Repeat("b", 64), 1), http.StatusOK, false},
		{"binding reports a newer intent generation", enrollment, pod, strings.Replace(binding, `"vetomesh.security.example/deployment-generation":"1"`, `"vetomesh.security.example/deployment-generation":"2"`, 1), http.StatusOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := read(t, tc.authority, tc.pod, tc.bindings, tc.code, tc.reboot)
			if got["evidenceState"] != "PREVIEW_REJECTED" || got["bindingAction"] != nil {
				t.Fatalf("unsafe preview from uncertain data: %v", got)
			}
		})
	}
}
