package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestPreviewCLIWithCatalog(t *testing.T) {
	now := time.Now()
	layout := testfixture.NewAudit(t, nil).Layout
	const scenarioID = "design-only-file-observation"
	key := catalog.Release{ScenarioID: scenarioID, Repository: layout.Ref.Repository, Digest: layout.Ref.Digest}
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	index, err := catalog.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/release" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		index.ServeHTTP(w, r)
	}))
	defer server.Close()
	deployment := fmt.Sprintf(`{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","metadata":{"name":"audit","namespace":"apps","uid":"uid-1","resourceVersion":"123","generation":1},"spec":{"tenantID":"qa","ownerMode":"API","scenario":{"pinnedDigest":%q},"targets":{"clusterUIDs":["11111111-1111-4111-8111-111111111111"],"namespaces":["apps"],"workloads":{"matchLabels":{"app":"sample"}}},"security":{"requiredEffect":"OBSERVE","adaptationScope":"NODE_RUNTIME","protectedOperation":"vetomesh.fixture.observe"}}}`, key.Digest)
	view := fmt.Sprintf(`{"tenantID":"qa","deploymentUID":"uid-1","deploymentGeneration":1,"deploymentResourceVersion":"123","clusterUID":"11111111-1111-4111-8111-111111111111","nodeUID":"22222222-2222-4222-8222-222222222222","bootID":"33333333-3333-4333-8333-333333333333","podUID":"44444444-4444-4444-8444-444444444444","targetScope":"POD","namespace":"apps","labels":{"app":"sample"},"target":{"ID":"11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444","Generation":2,"Readiness":"READY","ObservedAt":%q,"ExpiresAt":%q},"ownership":{"Policy":"apps/uid-1","Complete":true,"Claims":[{"Mode":"API","UID":"uid-1"}]},"binding":{"State":"ABSENT","Policy":"apps/uid-1","Target":"11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"}}`, now.Add(-time.Minute).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	sidecars := layout.Snapshot(t, now)
	t.Run("PostgreSQL release evidence channel update", func(t *testing.T) {
		testPostgresReleaseEvidenceChannelUpdate(t, layout, deployment, view)
	})
	t.Run("signed channels", func(t *testing.T) {
		testSignedChannelPaths(t, key, layout.Ref.Layout, deployment, view, sidecars)
	})
	t.Run("acquire live observations", func(t *testing.T) {
		testLiveObservations(t, key, server.URL, layout.Ref.Layout, deployment, sidecars)
	})
	t.Run("write binding", func(t *testing.T) {
		testWriteBinding(t, key, server.URL, layout, deployment, sidecars)
	})
	t.Run("watch live intent", func(t *testing.T) {
		const listPath = "/apis/vetomesh.security.example/v1alpha1/namespaces/apps/mitigationdeployments"
		failure := fmt.Sprintf(`"failure":{"activeLease":{"duration_ms":60000,"renewal_grace_ms":1000,"clock":"NODE_LOCAL_MONOTONIC","renewal_authority":"NEW_AUTHORIZED_INTENT","on_expiry":"KEEP_LAST_VERIFIED_WITH_EXPIRED_STATUS"},"offlineBaseline":{"registry":"https://registry.example.org","repository":"security/scenarios","digest":%q,"media_type":"application/vnd.oci.image.manifest.v1+json","size_bytes":"42"},"recoveryProfileID":"qa-recovery"}`, key.Digest)
		deployment := strings.Replace(deployment, `"spec":{`, `"spec":{`+failure+`,`, 1)
		var watches, lists atomic.Int32
		var current atomic.Value
		current.Store(deployment)
		replacement := strings.ReplaceAll(strings.ReplaceAll(deployment, `"123"`, `"new-object-rv"`), `"uid-1"`, `"uid-2"`)
		deletion := strings.ReplaceAll(deployment, `"123"`, `"deleted-old-rv"`)
		newDeletion := strings.ReplaceAll(replacement, `"new-object-rv"`, `"deleted-new-rv"`)
		initialReady := make(chan struct{})
		resumeRejected := make(chan struct{})
		staleRejected := make(chan struct{})
		replacementReady := make(chan struct{})
		kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer qa-token" {
				t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == listPath+"/audit" {
				if got := current.Load().(string); got != "" {
					fmt.Fprintln(w, got)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
				return
			}
			q := r.URL.Query()
			if r.URL.Path != listPath || q.Get("fieldSelector") != "metadata.name=audit" {
				t.Errorf("unexpected Kubernetes scope %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if q.Get("watch") != "true" {
				if q.Has("resourceVersion") {
					t.Errorf("LIST used a resource version: %s", q.Get("resourceVersion"))
				}
				rv := "list-rv"
				switch lists.Add(1) {
				case 2:
					rv = "fresh-list-rv"
				case 3:
					rv = "recovered-rv"
				}
				fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":%q},"items":[%s]}`, rv, current.Load())
				return
			}
			flush := w.(http.Flusher)
			switch watches.Add(1) {
			case 1:
				if q.Get("resourceVersion") != "list-rv" {
					t.Errorf("initial WATCH cursor = %q", q.Get("resourceVersion"))
				}
				flush.Flush()
				select {
				case <-initialReady:
					fmt.Fprintf(w, "{\"type\":\"MODIFIED\",\"object\":%s}\n", deployment)
					current.Store(replacement)
					fmt.Fprintln(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"bookmark-rv"}}}`)
				case <-r.Context().Done():
				}
			case 2:
				if q.Get("resourceVersion") != "bookmark-rv" {
					t.Errorf("resumed WATCH cursor = %q", q.Get("resourceVersion"))
				}
				flush.Flush()
				select {
				case <-resumeRejected:
					fmt.Fprintln(w, `{"type":"ERROR","object":{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Expired","code":410}}`)
				case <-r.Context().Done():
				}
			case 3:
				if q.Get("resourceVersion") != "fresh-list-rv" {
					t.Errorf("relisted WATCH cursor = %q", q.Get("resourceVersion"))
				}
				flush.Flush()
				select {
				case <-staleRejected:
					fmt.Fprintf(w, "{\"type\":\"DELETED\",\"object\":%s}\n", deletion)
				case <-r.Context().Done():
				}
			case 4:
				if q.Get("resourceVersion") != "recovered-rv" {
					t.Errorf("recovery WATCH cursor = %q", q.Get("resourceVersion"))
				}
				flush.Flush()
				select {
				case <-replacementReady:
					current.Store("")
					fmt.Fprintf(w, "{\"type\":\"DELETED\",\"object\":%s}\n", newDeletion)
					flush.Flush()
				case <-r.Context().Done():
				}
				<-r.Context().Done()
			default:
				t.Error("unexpected WATCH request")
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer kube.Close()
		dir := t.TempDir()
		args := []string{"reconcile", "--kube-api", kube.URL, "--namespace", "apps", "--name", "audit", "--catalog", server.URL, "--scenario-id", scenarioID, "--repository", key.Repository, "--layout", layout.Ref.Layout}
		for _, f := range []struct {
			flag string
			data []byte
		}{{"kube-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})}, {"kube-token", []byte("qa-token\n")}, {"view", []byte(view)}, {"policy", sidecars.Policy}, {"publisher", sidecars.Publisher}, {"attestation", sidecars.Attestation}} {
			path := filepath.Join(dir, f.flag)
			testfixture.WriteFile(t, path, f.data)
			args = append(args, "--"+f.flag, path)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var reports []map[string]any
		initial, resumed, stale, restored := false, false, false, false
		err := runContext(ctx, args, evidenceWriter(func(p []byte) (int, error) {
			var report map[string]any
			if err := json.Unmarshal(p, &report); err != nil {
				return 0, err
			}
			reports = append(reports, report)
			if !initial && report["evidenceState"] == "PREVIEW_READY" && report["deploymentUID"] == "uid-1" {
				initial = true
				close(initialReady)
			}
			if !resumed && report["evidenceState"] == "INTENT_UNAVAILABLE" && report["reason"] == "intent_revision_unconfirmed" {
				resumed = true
				close(resumeRejected)
			}
			if !stale && report["evidenceState"] == "PREVIEW_REJECTED" && report["deploymentResourceVersion"] == "new-object-rv" {
				stale = true
				updatedView := strings.ReplaceAll(strings.ReplaceAll(view, `"123"`, `"new-object-rv"`), `uid-1`, `uid-2`)
				testfixture.WriteFile(t, filepath.Join(dir, "view"), []byte(updatedView))
				close(staleRejected)
			}
			if !restored && report["evidenceState"] == "PREVIEW_READY" && report["deploymentUID"] == "uid-2" {
				restored = true
				close(replacementReady)
			}
			if report["evidenceState"] == "INTENT_ABSENT" {
				cancel()
			}
			return len(p), nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		var ready, expired, contradicted, rejected, deleted bool
		for _, report := range reports {
			if report["kubernetesWrite"] != "NOT_ATTEMPTED" || report["nodeState"] != "UNKNOWN" || report["activationAuthorized"] != false {
				t.Fatalf("unsafe evidence: %v", report)
			}
			switch report["evidenceState"] {
			case "PREVIEW_READY":
				if report["bindingAction"] != "PLAN_CREATE" || report["validUntil"] == nil ||
					(report["deploymentUID"] == "uid-1" && (ready || report["deploymentResourceVersion"] != "123")) ||
					(report["deploymentUID"] == "uid-2" && (!contradicted || report["deploymentResourceVersion"] != "new-object-rv")) {
					t.Fatalf("unexpected plan: %v", report)
				}
				ready = true
			case "INTENT_UNAVAILABLE":
				expired = expired || report["reason"] == "resource_version_expired"
				contradicted = contradicted || report["reason"] == "intent_response_invalid"
			case "PREVIEW_REJECTED":
				rejected = rejected || report["deploymentResourceVersion"] == "new-object-rv"
			case "INTENT_ABSENT":
				deleted = restored && report["bindingAction"] == nil
			}
		}
		if !ready || !resumed || !expired || !rejected || !contradicted || !restored || !deleted {
			t.Fatalf("want initial preview, resume rejection, expiration, stale rejection, restoration and deletion; got %v", reports)
		}
	})
	for _, tc := range []struct {
		name, deployment, view string
		publisher              []byte
		wantSuccess            bool
	}{
		{"verified", deployment, view, sidecars.Publisher, true},
		{"different pin", strings.Replace(deployment, key.Digest, "sha256:"+strings.Repeat("a", 64), 1), view, sidecars.Publisher, false},
		{"invalid signature", deployment, view, sidecars.Attestation, false},
		{"different tenant", deployment, strings.Replace(view, `"qa"`, `"other"`, 1), sidecars.Publisher, false},
		{"owner conflict", deployment, strings.Replace(view, `"API"`, `"DIRECT_POLICY"`, 1), sidecars.Publisher, false},
		{"case alias", deployment, strings.Replace(view, `"tenantID"`, `"tenantId"`, 1), sidecars.Publisher, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"preview", "--catalog", server.URL, "--scenario-id", scenarioID, "--repository", key.Repository, "--layout", layout.Ref.Layout}
			for _, f := range []struct {
				flag string
				data []byte
			}{{"deployment", []byte(tc.deployment)}, {"view", []byte(tc.view)}, {"policy", sidecars.Policy}, {"publisher", tc.publisher}, {"attestation", sidecars.Attestation}} {
				path := filepath.Join(dir, f.flag+".json")
				testfixture.WriteFile(t, path, f.data)
				args = append(args, "--"+f.flag, path)
			}
			var out bytes.Buffer
			err := run(args, &out)
			if !tc.wantSuccess {
				if err == nil || out.Len() != 0 {
					t.Fatalf("expected rejection without a plan, got %v %s", err, &out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got["bindingAction"] != "PLAN_CREATE" || got["nodeState"] != "UNKNOWN" || got["kubernetesWrite"] != "NOT_ATTEMPTED" || got["activationAuthorized"] != false || got["releaseDigest"] != key.Digest || got["validUntil"] != nil {
				t.Fatalf("unexpected report %v", got)
			}
		})
	}
}

func TestWriteBindingRequiresIndependentAuthority(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"write-binding", "--catalog", "http://127.0.0.1:1", "--scenario-id", "sample", "--repository", "registry.example/qa/scenarios", "--policy", "policy.json", "--publisher", "publisher.json", "--attestation", "attestation.json", "--kube-api", "https://127.0.0.1:1", "--namespace", "apps", "--name", "sample", "--kube-ca", "ca.pem", "--kube-token", "token", "--enrollment", "enrollment.json"}, &out)
	if err == nil || !strings.Contains(err.Error(), "--write-authorities") || out.Len() != 0 {
		t.Fatalf("write-binding with only reader inputs: %v, %q", err, out.String())
	}
}

type evidenceWriter func([]byte) (int, error)

func (w evidenceWriter) Write(p []byte) (int, error) { return w(p) }

func TestCatalogCannotRedirectOrSubstitute(t *testing.T) {
	want := catalog.Release{ScenarioID: "scenario", Repository: "registry.example/qa", Digest: "sha256:" + strings.Repeat("a", 64)}
	for _, status := range []int{http.StatusOK, http.StatusTemporaryRedirect} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/release" {
				t.Error("followed redirect")
				return
			}
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(status)
			other := want
			other.Repository = "other.example/qa"
			_ = json.NewEncoder(w).Encode(other)
		}))
		if err := lookup(context.Background(), server.URL, want); err == nil {
			t.Error("accepted replacement")
		}
		server.Close()
	}
}
