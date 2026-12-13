package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestExpectedRosterCommandReportsStartupWithoutRuntime(t *testing.T) {
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"marker","namespace":"workloads","uid":"pod-a","resourceVersion":"pod-7"},"spec":{"nodeName":"worker","containers":[{"name":"target"}]}}`
	const node = `{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","uid":"node-a","resourceVersion":"node-9"},"status":{"nodeInfo":{"bootID":"boot-a"}}}`
	for _, mode := range []string{"current", "presence credentials unavailable", "canceled during transport", "watch denied", "reader changed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var kind, rv, item, credential string
				switch r.URL.Path {
				case "/api/v1/namespaces/workloads/pods":
					kind, rv, item, credential = "PodList", "pod-7", pod, "pod-reader"
				case "/api/v1/nodes":
					kind, rv, item, credential = "NodeList", "node-9", node, "node-reader"
				default:
					t.Errorf("unexpected Kubernetes resource %q", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+credential {
					t.Error("roster reader used the wrong method or credential")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Query().Get("watch") == "true" {
					if r.URL.Query().Get("resourceVersion") != rv {
						t.Errorf("watch did not use original %s resource version", kind)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if kind == "PodList" && mode == "watch denied" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if kind == "NodeList" && mode == "reader changed" {
						if err := os.WriteFile(filepath.Join(dir, "node-list-token"), []byte("replaced"), 0600); err != nil {
							t.Errorf("rotate the fixture reader credential: %v", err)
						}
					}
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":%q},"items":[%s]}`, kind, rv, item)
			}))
			defer kube.Close()
			enrollment := expectedRosterEnrollment{
				Origin: kube.URL, Namespace: "workloads", TenantID: "tenant-a", ClusterUID: "cluster-a",
				IntentRevision: 7, IntentDigest: "sha256:" + strings.Repeat("a", 64),
				TrustRevision: 3, ValidUntil: time.Now().Add(5 * time.Second).UTC(),
			}
			serialized, err := json.Marshal(enrollment)
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"expected-roster"}
			for option, contents := range map[string][]byte{
				"enrollment":     serialized,
				"kube-ca":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}),
				"pod-list-token": []byte("pod-reader"), "node-list-token": []byte("node-reader"),
			} {
				path := filepath.Join(dir, option)
				testfixture.WriteFile(t, path, contents)
				args = append(args, "--"+option, path)
			}
			if mode == "presence credentials unavailable" {
				args = append(args, "--presence", filepath.Join(dir, "missing-presence"))
			}
			var out bytes.Buffer
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sink io.Writer = &out
			if mode == "canceled during transport" {
				sink = evidenceWriter(func(p []byte) (int, error) {
					cancel()
					return out.Write(p)
				})
			}
			err = runContext(ctx, args, sink)
			if mode == "watch denied" || mode == "reader changed" {
				if err == nil || out.Len() != 0 {
					t.Fatalf("published after invalid evidence: err=%v report=%s", err, out.String())
				}
				if mode == "reader changed" && !strings.Contains(err.Error(), "administrator inputs changed") {
					t.Fatalf("expected reader-change refusal, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var report struct {
				EvidenceState        string
				PodResourceVersion   string
				NodeResourceVersion  string
				ObservedAt           time.Time
				PublishedAt          time.Time
				ValidUntil           time.Time
				AccountingReady      bool
				ActivationAuthorized bool
				AgentPresence        *presenceDiagnostic
				Members              []struct{ PodUID, Slot, Reason string }
			}
			err = json.Unmarshal(out.Bytes(), &report)
			if err != nil || report.EvidenceState != "EXPECTED_ROSTER" || report.AccountingReady ||
				report.ActivationAuthorized || report.PodResourceVersion != "pod-7" || report.NodeResourceVersion != "node-9" ||
				report.PublishedAt.Before(report.ObservedAt) || !report.PublishedAt.Before(report.ValidUntil) ||
				report.ValidUntil.IsZero() || report.ValidUntil.After(enrollment.ValidUntil) || len(report.Members) != 1 ||
				report.Members[0].PodUID != "pod-a" || report.Members[0].Slot != "target" ||
				report.Members[0].Reason != "MISSING_RUNTIME_EVIDENCE" {
				t.Fatalf("unexpected roster report: %s (%v)", out.String(), err)
			}
			if mode == "presence credentials unavailable" {
				if report.AgentPresence == nil || report.AgentPresence.State != "UNAVAILABLE" || report.AgentPresence.Presence != nil {
					t.Fatalf("missing credentials produced presence: %s", out.String())
				}
			} else if report.AgentPresence != nil {
				t.Fatalf("unrequested report included presence: %s", out.String())
			}
		})
	}
}
