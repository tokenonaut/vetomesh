package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/bindingauthority"
	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestBindingWriterRequiresLocalEvidence(t *testing.T) {
	var out bytes.Buffer
	opts := previewOptions{ref: trust.BundleRef{Layout: t.TempDir()}}
	err := writeBinding(context.Background(), &out, nil, opts, "", "", "", nil)
	if err == nil || !strings.Contains(err.Error(), "explicit local publisher and attestation") || out.Len() != 0 {
		t.Fatalf("write-binding without local evidence: output %q, error %v", out.String(), err)
	}
}

func guardedCredentialProjection(t *testing.T, dir string, files map[string][]byte) (map[string]string, func()) {
	t.Helper()
	root := filepath.Join(dir, "kube-projected")
	names := []string{"kube-ca", "kube-token", "pod-list-token", "node-list-token"}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	writeVersion := func(version string, rotate bool) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(root, version), 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			value := files[name]
			if rotate && name == "pod-list-token" {
				value = []byte("pod-reader-next")
			}
			testfixture.WriteFile(t, filepath.Join(root, version, name), value)
		}
	}
	writeVersion("..version1", false)
	if err := os.Symlink("..version1", filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	paths := make(map[string]string, len(names))
	for _, name := range names {
		path := filepath.Join(root, name)
		if err := os.Symlink(filepath.Join("..data", name), path); err != nil {
			t.Fatal(err)
		}
		paths[name] = path
	}
	return paths, func() {
		t.Helper()
		writeVersion("..version2", true)
		next := filepath.Join(root, "..data_tmp")
		if err := os.Symlink("..version2", next); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, filepath.Join(root, "..data")); err != nil {
			t.Fatal(err)
		}
	}
}

func testWriteBinding(t *testing.T, release catalog.Release, catalogURL string, first testfixture.SignedLayout, deployment string, sidecars trust.TrustSnapshot) {
	layout := first.Ref.Layout
	if runtime.GOOS != "linux" {
		t.Skip("binding writer requires Linux durable state")
	}
	const group = "vetomesh.security.example"
	const collection = "/apis/" + group + "/v1alpha1/namespaces/apps/mitigationbindings"
	const clusterUID = "11111111-1111-4111-8111-111111111111"
	const nsUID = "55555555-5555-4555-8555-555555555555"
	const podUID = "44444444-4444-4444-8444-444444444444"
	const nodeUID = "22222222-2222-4222-8222-222222222222"
	const bootID = "33333333-3333-4333-8333-333333333333"
	const targetID = clusterUID + "/" + nodeUID + "/" + bootID + "/" + podUID
	const enrollment = `{"clusterUID":"` + clusterUID + `","targetNamespace":"apps","targetNamespaceUID":"` + nsUID + `","podName":"sample","tenantID":"qa","deploymentUID":"uid-1","ownerMode":"API"}`
	const authorities = `{"approval":{"namespace":"approvals","name":"sample-grant","uid":"approve-uid"},"fence":{"namespace":"recovery","name":"current-fence","uid":"fence-uid"},"policyID":"qa-authority"}`
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const budgets = `{"max_programs":0,"max_links":0,"max_maps":0,"max_map_bytes":"0","max_pinned_bytes":"0","max_events_per_second":"0","max_event_bytes":4096,"max_queue_bytes":"0","max_plugin_memory_bytes":"0","max_plugin_cpu_milli":0,"max_decision_latency_micros":"0","on_exceeded":"REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS"}`
	const bindingUID = "derived-binding-uid"
	targetBytes := []byte(fmt.Sprintf(`{"Target":%q,"NamespaceUID":%q,"Labels":{"app":"sample"}}`, targetID, nsUID))
	snapshotDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(targetBytes))
	writeJSON := func(w http.ResponseWriter, value any) { _ = json.NewEncoder(w).Encode(value) }
	tested := []string{"create update and replay", "server committed before lost response", "late object after lost response", "continuous restart resolves uncertain attempt", "continuous recovers expired watch with new grant", "continuous signed success", "continuous signed rotation", "continuous signed durable checkpoint moves during local read", "continuous reconnect rejects stale intent", "continuous signed mismatched grant", "continuous signed withdrawal during final evidence", "continuous signed ledger revoked during final evidence", "continuous expiry while waiting", "continuous owner change", "continuous approval 503", "continuous approval absent", "continuous Pod transport failure", "continuous Pod absent", "continuous rejected create 409", "continuous rejected create 409 with concurrent match", "continuous rejected patch 422", "legacy receipt and unanswered reservation", "unconfirmed timeout", "deleted after acknowledgement", "replaced after acknowledgement", "recovery changes after first sample", "wrong target boot", "expired proof", "untrusted approval UID", "reader cannot write", "late binding replacement", "prior decision ID reuse", "expired just before dispatch",
		"final read changes policy", "final read changes write-authorities", "final read changes enrollment", "first lease expires before dispatch", "second lease expires before dispatch", "lease renewal regresses", "canceled during final read", "ledger preflight sees missing grant", "ledger revokes grant after reservation", "ledger read changes local policy", "pinned rejects channel grant", "ledger revoked during final local trust read", "explicit null channel is rejected"}
	tested = append(tested, "continuous guarded delayed grant", "continuous guarded missing grant", "continuous guarded absent approval", "continuous guarded revoked fence",
		"continuous guarded changed Pod", "continuous guarded stale heartbeat", "continuous guarded withdrawn runtime", "continuous guarded release change",
		"continuous guarded revoked grant", "continuous guarded runtime trust changed during grant", "continuous guarded projected token rotated",
		"continuous guarded lost acknowledgement",
		"continuous signed guarded checkpoint", "continuous signed guarded withdrawal during final evidence")
	for _, name := range tested {
		t.Run(name, func(t *testing.T) {
			var d api.MitigationDeployment
			document := deployment
			signed := strings.HasPrefix(name, "continuous signed")
			guarded := strings.Contains(name, " guarded ")
			if signed {
				document = strings.Replace(document, fmt.Sprintf(`"pinnedDigest":%q`, release.Digest), `"signedChannel":{"id":"stable","signerPolicyID":"approved"}`, 1)
			}
			if err := json.Unmarshal([]byte(document), &d); err != nil {
				t.Fatal(err)
			}
			createdAt := time.Now().UTC().Truncate(time.Second)
			notAfter := createdAt.Add(25 * time.Second)
			expireWaiting := name == "continuous expiry while waiting"
			changeOwner := name == "continuous owner change"
			if changeOwner {
				d.Spec.OwnerMode = api.OwnerGitOps
			}
			if name == "expired just before dispatch" || expireWaiting {
				notAfter = createdAt.Add(2 * time.Second)
			}
			proofExpires := createdAt.Add(40 * time.Second)
			proofObserved := createdAt.Add(-time.Second)
			if name == "expired proof" {
				proofObserved, proofExpires = createdAt.Add(-30*time.Second), createdAt.Add(-time.Second)
			}
			restart := name == "continuous restart resolves uncertain attempt"
			relist := name == "continuous recovers expired watch with new grant"
			withdraw := name == "continuous signed withdrawal during final evidence" || name == "continuous signed guarded withdrawal during final evidence"
			continuous := strings.HasPrefix(name, "continuous ")
			rejectedCreate := name == "continuous rejected create 409"
			concurrentMatch := name == "continuous rejected create 409 with concurrent match"
			rejectedPatch := name == "continuous rejected patch 422"
			var lists, watches atomic.Int32
			var active, tombstone, nextSigned []byte
			var moved atomic.Bool
			var nextEvidence catalog.ReleaseEvidence
			rotate := name == "continuous signed rotation"
			blockedLocal := name == "continuous signed durable checkpoint moves during local read"
			staleReconnect := name == "continuous reconnect rejects stale intent"
			approvedDigest, approvedEnvelope, approvedSequence := release.Digest, "", "1"
			if rotate {
				nextEvidence = bindingRotationEvidence(t, first, release)
			}
			var signer testChannelSigner
			if signed {
				signer = newTestChannelSigner(t, release.Repository, release.ScenarioID, createdAt)
				active = signer.sign(t, 1, release.Digest, createdAt.Add(time.Minute))
				tombstone = signer.sign(t, 2, "", createdAt.Add(time.Minute))
				approvedEnvelope = catalog.PolicyDigest(active)
				if rotate {
					nextSigned = signer.sign(t, 2, nextEvidence.Release.Digest, createdAt.Add(time.Minute))
				}
			}
			var binding map[string]any
			var offer *operator.BindingOffer
			var guardedFenceRevoked, guardedPodReplaced, guardedLeaseExpired bool
			var guardedReaderRotated atomic.Bool
			expected := `{"state":"ABSENT"}`
			expectedGeneration := "0"
			decision := "66666666-6666-4666-8666-666666666666"
			mutations, fenceReads, bindingReads, leaseReads := 0, 0, 0, 0
			failConfirmation, confirmationUnavailable := false, false
			var shortLeaseExpiry time.Time
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")
			if err := os.Mkdir(stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ledgerAvailable := name != "ledger preflight sees missing grant" && !relist && !expireWaiting && !staleReconnect
			ledgerChecks := 0
			var revokedDuringLocalRead, dispatchedWhileRevoked atomic.Bool
			var mu sync.Mutex
			approve := func() string {
				bytes, err := json.Marshal(d.Spec)
				if err != nil {
					t.Error(err)
				}
				boot := bootID
				if name == "wrong target boot" {
					boot = "99999999-9999-4999-8999-999999999999"
				}
				record := fmt.Sprintf(`{"tenantID":"qa","deploymentUID":"uid-1","deploymentGeneration":%d,"deploymentResourceVersion":%q,"ownerMode":"API","compatibilityID":"exact-fixture",`+
					`"target":{"clusterUID":%q,"namespaceUID":%q,"podUID":%q,"nodeUID":%q,"bootID":%q,"scope":"POD","evidenceDigest":%q,"observedAt":%q,"expiresAt":%q},`+
					`"expected":%s,"spec":{"deploymentUID":"uid-1","node":{"cluster_uid":%q,"node_uid":%q,"boot_id":%q},`+
					`"intentDigest":"sha256:%x","targetSnapshotDigest":%q,"scenarioDigest":%q,"variantID":"safe-fixture","adapterDigest":"sha256:%s",`+
					`"authorization":{"policy_id":"qa-authority","decision_id":%q,"decision_digest":%q,"expires_at":%q},`+
					`"adaptationScope":"NODE_RUNTIME","notAfter":%q,"fencingEpoch":"9","recoveryEpoch":"7","planDigest":%q,"expectedGeneration":%q,`+
					`"requiredEffect":"OBSERVE","restartAllowed":false,"budgets":%s,"dependencyBindingUIDs":null}}`,
					d.Generation, d.ResourceVersion, clusterUID, nsUID, podUID, nodeUID, boot, digest, proofObserved.Format(time.RFC3339), proofExpires.Format(time.RFC3339),
					expected, clusterUID, nodeUID, bootID, sha256.Sum256(bytes), snapshotDigest, approvedDigest, strings.Repeat("5", 64), decision, digest,
					createdAt.Add(40*time.Second).Format(time.RFC3339), notAfter.Format(time.RFC3339), digest, expectedGeneration, budgets)
				if name == "explicit null channel is rejected" {
					return strings.TrimSuffix(record, "}") + `,"channel":null}`
				}
				if offer != nil {
					var approved map[string]any
					if err := json.Unmarshal([]byte(record), &approved); err != nil {
						t.Error(err)
					}
					approved["target"], approved["expected"] = offer.Target, offer.Expected
					spec := approved["spec"].(map[string]any)
					spec["notAfter"], spec["intentDigest"], spec["targetSnapshotDigest"] = offer.MaxNotAfter, offer.IntentDigest, offer.TargetSnapshotDigest
					return string(channelTestJSON(t, approved))
				}
				return record
			}
			const approvalPath = "/api/v1/namespaces/approvals/configmaps/sample-grant"
			const fencePath = "/api/v1/namespaces/recovery/configmaps/current-fence"
			podJSON := func(uid string) string {
				return fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"apps","name":"sample","uid":%q,"resourceVersion":"pod-rv","labels":{"app":"sample"}},"spec":{"nodeName":"worker","containers":[{"name":"sample"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"sample","containerID":"containerd://guarded-fixture","state":{"running":{}}}]}}`, uid)
			}
			nodeJSON := fmt.Sprintf(`{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","uid":%q,"resourceVersion":"node-rv"},"status":{"nodeInfo":{"bootID":%q},"conditions":[{"type":"Ready","status":"True"}]}}`, nodeUID, bootID)
			kube := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if guarded && (r.URL.Path == "/api/v1/namespaces/apps/pods" || r.URL.Path == "/api/v1/nodes") {
					kind, credential, row := "NodeList", "node-reader", nodeJSON
					if r.URL.Path == "/api/v1/namespaces/apps/pods" {
						kind, credential, row = "PodList", "pod-reader", podJSON(podUID)
						if guardedReaderRotated.Load() {
							credential = "pod-reader-next"
						}
					}
					if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+credential {
						t.Error("unscoped guarded inventory read")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					if r.URL.Query().Get("watch") == "true" {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						return
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":"inventory-rv"},"items":[%s]}`, kind, row)
					return
				}
				if continuous && r.URL.Path == "/apis/"+group+"/v1alpha1/namespaces/apps/mitigationdeployments" {
					w.Header().Set("Content-Type", "application/json")
					if r.URL.Query().Get("fieldSelector") != "metadata.name=audit" || r.Header.Get("Authorization") != "Bearer writer-token" {
						t.Error("unscoped deployment stream")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					intent := d.DeepCopy()
					mu.Unlock()
					if r.URL.Query().Get("watch") == "true" {
						attempt := watches.Add(1)
						writeJSON(w, map[string]any{"type": "MODIFIED", "object": intent})
						w.(http.Flusher).Flush()
						if staleReconnect && attempt == 1 {
							return
						}
						if relist && attempt == 1 {
							writeJSON(w, map[string]any{"type": "ERROR", "object": map[string]any{"code": 410, "reason": "Expired"}})
							return
						}
						<-r.Context().Done()
					} else {
						lists.Add(1)
						writeJSON(w, map[string]any{
							"apiVersion": group + "/v1alpha1", "kind": "MitigationDeploymentList",
							"metadata": map[string]string{"resourceVersion": intent.ResourceVersion}, "items": []*api.MitigationDeployment{intent},
						})
					}
					return
				}
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				path := r.URL.Path
				if r.Header.Get("Authorization") != "Bearer writer-token" {
					t.Error("writer sent unexpected identity")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method != http.MethodGet {
					mutations++
					if rejectedCreate {
						w.WriteHeader(http.StatusConflict)
						return
					}
					if rejectedPatch && r.Method == http.MethodPatch {
						failConfirmation = true
						w.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					if revokedDuringLocalRead.Load() {
						dispatchedWhileRevoked.Store(true)
					}
					if name == "reader cannot write" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if name == "unconfirmed timeout" {
						w.WriteHeader(http.StatusGatewayTimeout)
						return
					}
					if r.URL.Query().Get("fieldValidation") != "Strict" {
						t.Error("mutation omitted strict field validation")
					}
					switch {
					case r.Method == http.MethodPost && path == collection:
						if binding != nil || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&binding) != nil {
							t.Error("invalid binding create")
							w.WriteHeader(http.StatusConflict)
							return
						}
						m := binding["metadata"].(map[string]any)
						m["uid"], m["resourceVersion"], m["generation"] = bindingUID, "bind-rv-1", float64(1)
						if _, ok := binding["status"]; ok {
							t.Error("create wrote status")
						}
						if concurrentMatch {
							// Model an independent writer winning the create with the exact approved content.
							w.WriteHeader(http.StatusConflict)
							return
						}
						if name == "server committed before lost response" || name == "late object after lost response" || restart || name == "continuous guarded lost acknowledgement" {
							conn, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
							} else {
								conn.Close()
							}
							return
						}
						w.WriteHeader(http.StatusCreated)
					case r.Method == http.MethodPatch && binding != nil && path == collection+"/"+binding["metadata"].(map[string]any)["name"].(string):
						var patch []struct {
							Op, Path string
							Value    any
						}
						if r.Header.Get("Content-Type") != "application/json-patch+json" || json.NewDecoder(r.Body).Decode(&patch) != nil || len(patch) != 6 {
							t.Error("invalid binding patch")
							w.WriteHeader(http.StatusUnprocessableEntity)
							return
						}
						m := binding["metadata"].(map[string]any)
						for i, key := range []string{"uid", "resourceVersion", "generation"} {
							if p := patch[i]; p.Op != "test" || p.Path != "/metadata/"+key || p.Value != m[key] {
								t.Errorf("mutation omitted exact %s CAS: %+v", key, p)
							}
						}
						if name == "late binding replacement" {
							m["uid"], m["resourceVersion"] = "foreign-replacement", "replacement-rv"
							w.WriteHeader(http.StatusUnprocessableEntity)
							return
						}
						m["resourceVersion"], m["generation"] = "bind-rv-2", float64(2)
						for _, p := range patch[3:] {
							switch {
							case p.Op == "replace" && p.Path == "/spec":
								binding["spec"] = p.Value
							case p.Op == "add" && strings.HasPrefix(p.Path, "/metadata/annotations/"+group+"~1"):
								key := strings.ReplaceAll(strings.TrimPrefix(p.Path, "/metadata/annotations/"), "~1", "/")
								m["annotations"].(map[string]any)[key] = p.Value
							default:
								t.Errorf("mutated unowned field: %+v", p)
							}
						}
					default:
						t.Errorf("unexpected Kubernetes mutation %s %s", r.Method, path)
						w.WriteHeader(http.StatusForbidden)
						return
					}
					writeJSON(w, binding)
					return
				}
				switch path {
				case strings.Replace(collection, "mitigationbindings", "mitigationdeployments/audit", 1):
					if staleReconnect && watches.Load() >= 2 {
						newer := d.DeepCopy()
						newer.ResourceVersion = "latest-deployment-rv"
						writeJSON(w, newer)
						return
					}
					writeJSON(w, d)
				case "/api/v1/namespaces/kube-system":
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system","uid":%q,"resourceVersion":"cluster-rv"}}`, clusterUID)
				case "/api/v1/namespaces/apps":
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"apps","uid":%q,"resourceVersion":"ns-rv"}}`, nsUID)
				case "/api/v1/namespaces/apps/pods/sample":
					if name == "continuous Pod absent" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if name == "continuous Pod transport failure" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
						} else {
							conn.Close()
						}
						return
					}
					uid := podUID
					if guardedPodReplaced {
						uid = "different-pod"
					}
					fmt.Fprint(w, podJSON(uid))
				case "/api/v1/nodes/worker":
					fmt.Fprint(w, nodeJSON)
				case "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker":
					leaseReads++
					renewed, duration := createdAt.Add(-time.Second), 40
					switch {
					case guardedLeaseExpired:
						renewed = createdAt.Add(-time.Minute)
					case name == "first lease expires before dispatch" && leaseReads == 1, name == "second lease expires before dispatch" && leaseReads == 2:
						renewed, duration = time.Now().UTC().Truncate(time.Microsecond), 2
						shortLeaseExpiry = renewed.Add(time.Duration(duration) * time.Second)
					case name == "first lease expires before dispatch" && leaseReads == 2:
						renewed = time.Now().UTC().Truncate(time.Microsecond)
					case name == "lease renewal regresses" && leaseReads == 2:
						renewed = renewed.Add(-time.Second)
					}
					fmt.Fprintf(w, `{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker","namespace":"kube-node-lease","uid":"lease-uid","resourceVersion":"lease-rv-%d","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker","uid":%q}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":%d,"renewTime":%q}}`, leaseReads, nodeUID, duration, renewed.Format("2006-01-02T15:04:05.000000Z"))
				case collection:
					items := []any{}
					if binding != nil {
						items = append(items, binding)
					}
					writeJSON(w, map[string]any{"apiVersion": group + "/v1alpha1", "kind": "MitigationBindingList", "metadata": map[string]any{"resourceVersion": "list-rv"}, "items": items})
				case approvalPath:
					switch name {
					case "continuous approval 503":
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					case "continuous approval absent", "continuous guarded absent approval":
						w.WriteHeader(http.StatusNotFound)
						return
					}
					uid := "approve-uid"
					if name == "untrusted approval UID" {
						uid = "replacement-approval"
					}
					record := approve()
					if signed {
						sequence := approvedSequence
						if name == "continuous signed mismatched grant" {
							sequence = "2"
						}
						record = strings.TrimSuffix(record, "}") + fmt.Sprintf(`,"channel":{"id":"stable","sequence":%q,"envelopeDigest":%q}}`, sequence, approvedEnvelope)
					}
					if name == "pinned rejects channel grant" {
						record = strings.TrimSuffix(record, "}") + fmt.Sprintf(`,"channel":{"id":"stable","sequence":"5","envelopeDigest":%q}}`, digest)
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"sample-grant","namespace":"approvals","uid":%q,"resourceVersion":"approval-rv"},"data":{"approval.json":%q}}`, uid, record)
				case fencePath:
					fenceReads++
					if fenceReads == 2 {
						if file, ok := strings.CutPrefix(name, "final read changes "); ok {
							updated := []byte(`{}`)
							if file == "policy" {
								var policy map[string]any
								if err := json.Unmarshal(sidecars.Policy, &policy); err != nil {
									t.Error(err)
									return
								}
								policy["revokedDigests"] = []string{release.Digest}
								var err error
								updated, err = json.Marshal(policy)
								if err != nil {
									t.Error(err)
									return
								}
							}
							if err := os.WriteFile(filepath.Join(dir, file), updated, 0600); err != nil {
								t.Error(err)
							}
						}
						switch name {
						case "expired just before dispatch":
							time.Sleep(time.Until(notAfter.Add(20 * time.Millisecond)))
						case "first lease expires before dispatch", "second lease expires before dispatch":
							if shortLeaseExpiry.IsZero() {
								t.Error("final authority sample came before the shorter lease read")
							}
							time.Sleep(time.Until(shortLeaseExpiry.Add(20 * time.Millisecond)))
						case "canceled during final read":
							cancel()
						}
					}
					revoked := guardedFenceRevoked || name == "recovery changes after first sample" && fenceReads > 1
					f := fmt.Sprintf(`{"tenantID":"qa","deploymentUID":"uid-1","fencingEpoch":"9","recoveryEpoch":"7","revoked":%t,"expiresAt":%q}`, revoked, createdAt.Add(40*time.Second).Format(time.RFC3339))
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"current-fence","namespace":"recovery","uid":"fence-uid","resourceVersion":"fence-rv-%t"},"data":{"fence.json":%q}}`, revoked, f)
				default:
					if !strings.HasPrefix(path, collection+"/") {
						t.Errorf("unexpected Kubernetes read %s", path)
					}
					bindingReads++
					if failConfirmation {
						failConfirmation, confirmationUnavailable = false, true
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					if binding == nil || ((name == "late object after lost response" || restart) && bindingReads == 2) {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeJSON(w, binding)
				}
			}))
			const runtimeURI = "spiffe://lab.test/runtime"
			var peer targetCertificate
			var ca []byte
			if guarded {
				var server targetCertificate
				ca, server, peer, _ = targetCertificates(t, runtimeURI)
				kube.TLS = &tls.Config{Certificates: []tls.Certificate{server.pair}}
				kube.StartTLS()
			} else {
				kube.StartTLS()
				ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
			}
			defer kube.Close()
			origin := catalogURL
			var evidenceRequests atomic.Int32
			var replayOld atomic.Bool
			flags := map[string][]byte{
				"kube-ca":    ca,
				"kube-token": []byte("writer-token"), "enrollment": []byte(enrollment), "write-authorities": []byte(authorities),
				"policy": sidecars.Policy, "publisher": sidecars.Publisher, "attestation": sidecars.Attestation,
			}
			if guarded {
				runtimeCA, server, issued, _ := targetCertificates(t, runtimeURI)
				peer = issued
				flags["runtime-ca"], flags["runtime-cert"], flags["runtime-key"] = runtimeCA, server.cert, server.key
				flags["pod-list-token"], flags["node-list-token"] = []byte("pod-reader"), []byte("node-reader")
				flags["runtime-enrollment"] = fmt.Appendf(nil, `{"sourceID":"kubelet-observer","tenantID":"qa",
					"clusterUID":%q,"nodeUID":%q,"bootID":%q,"sourceEpoch":7,"enrollmentID":"runtime-enrollment",
					"endpointID":"writer-intake","peerURI":%q,"leafDigest":"sha256:%x","trustRevision":2,"expiresAt":%q,"slot":"sample"}`,
					clusterUID, nodeUID, bootID, runtimeURI, sha256.Sum256(peer.pair.Certificate[0]), createdAt.Add(time.Minute).Format(time.RFC3339))
			}
			var channelArgs []string
			channelState := filepath.Join(dir, "channel-state")
			if signed {
				evidence := bindingEvidence(t, release, sidecars)
				catalog := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/v1/channel":
						if r.URL.Query().Get("channelId") != signer.scope.Channel {
							t.Error("channel selector changed")
						}
						if withdraw && evidenceRequests.Load() >= 2 && !replayOld.Load() {
							w.WriteHeader(http.StatusGone)
							w.Write(tombstone)
						} else if moved.Load() {
							w.Write(nextSigned)
						} else {
							w.Write(active)
						}
					case "/v1/release-evidence":
						evidenceRequests.Add(1)
						if rotate && r.URL.Query().Get("digest") == nextEvidence.Release.Digest {
							writeJSON(w, nextEvidence)
						} else {
							writeJSON(w, evidence)
						}
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer catalog.Close()
				origin = catalog.URL
				if err := os.Mkdir(channelState, 0700); err != nil {
					t.Fatal(err)
				}
				if err := run([]string{"init-channel-state", "--channel-state", channelState}, &bytes.Buffer{}); err != nil {
					t.Fatal(err)
				}
				flags["catalog-ca"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: catalog.Certificate().Raw})
				flags["channel-policy"] = signer.pins(t)
				delete(flags, "publisher")
				delete(flags, "attestation")
				channelArgs = []string{"--channel-state", channelState, "--channel-tenant", "qa"}
			}
			args := []string{"write-binding", "--kube-api", kube.URL, "--namespace", "apps", "--name", "audit", "--catalog", origin, "--scenario-id", release.ScenarioID, "--repository", release.Repository, "--layout", layout, "--write-state-dir", stateDir}
			var projected map[string]string
			var rotateProjection func()
			if guarded {
				projected, rotateProjection = guardedCredentialProjection(t, dir, flags)
			}
			for flag, data := range flags {
				path := projected[flag]
				if path == "" {
					path = filepath.Join(dir, flag)
					testfixture.WriteFile(t, path, data)
				}
				args = append(args, "--"+flag, path)
			}
			args = append(args, channelArgs...)
			if guarded {
				args[0] = "reconcile-bindings"
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(flags["runtime-ca"])
				var grants int
				check := func(ctx context.Context, a bindingauthority.Approval) error {
					grants++
					if offer == nil || a.Target.EvidenceDigest != offer.Target.EvidenceDigest || !a.Target.ExpiresAt.Equal(offer.Target.ExpiresAt) {
						t.Error("ledger checked approval outside the offered evidence window")
					}
					revoked := name == "continuous guarded revoked grant" && grants == 2
					if name == "continuous guarded delayed grant" && grants == 1 || name == "continuous guarded missing grant" || revoked {
						if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 0 {
							t.Fatalf("unadmitted proof reserved a decision: %v, %v", entries, err)
						}
						if revoked {
							return errors.New("binding authority is REVOKED")
						}
						return bindingauthority.ErrUnavailable
					}
					if name == "continuous signed guarded checkpoint" && grants == 2 {
						policy, err := signatures.ParseChannelPolicy(signer.pins(t))
						if err != nil {
							t.Fatal(err)
						}
						_, err = (channel.State{Path: channelState, Now: time.Now}).Accept(ctx, signer.scope, tombstone, policy, false)
						if !errors.Is(err, channel.ErrWithdrawn) {
							t.Fatalf("did not commit signed withdrawal: %v", err)
						}
					}
					if name == "continuous guarded runtime trust changed during grant" && grants == 2 {
						testfixture.WriteFile(t, filepath.Join(dir, "runtime-enrollment"), []byte(`{}`))
					}
					return nil
				}
				runGuarded := func(replay bool) bindingReport {
					t.Helper()
					attempt, cancel := context.WithTimeout(t.Context(), 12*time.Second)
					defer cancel()
					var got bindingReport
					var frame <-chan error
					err := runOperator(attempt, args, evidenceWriter(func(raw []byte) (int, error) {
						var header struct{ EvidenceState string }
						if err := json.Unmarshal(raw, &header); err != nil {
							return 0, err
						}
						if header.EvidenceState == "WAITING_FOR_RUNTIME" {
							var challenge operator.TargetChallenge
							if err := json.Unmarshal(raw, &challenge); err != nil {
								return 0, err
							}
							done := make(chan error, 1)
							frame = done
							go func() { done <- sendTargetFrame(attempt, "guarded writer", challenge, peer.pair, roots) }()
							return len(raw), nil
						}
						var report bindingReport
						if err := json.Unmarshal(raw, &report); err != nil {
							return 0, err
						}
						if report.Condition == "STOPPED" {
							return len(raw), nil
						}
						if report.Qualification != "ENROLLED_RUNTIME" || report.ActivationAuthorized {
							t.Fatalf("guarded path changed qualification or authorized activation: %+v", report)
						}
						if report.Condition != "WAITING_FOR_APPROVAL" {
							got = report
							cancel()
							return len(raw), nil
						}
						if replay || report.ApprovalInput == nil || report.ApprovalInput.Target.PodUID != podUID ||
							report.ApprovalInput.Target.EvidenceDigest == digest || report.ApprovalInput.Expected.State != bindingauthority.Absent {
							t.Fatalf("unexpected live approval offer: %+v", report.ApprovalInput)
						}
						mu.Lock()
						offer = report.ApprovalInput
						guardedFenceRevoked = name == "continuous guarded revoked fence"
						guardedPodReplaced = name == "continuous guarded changed Pod"
						guardedLeaseExpired = name == "continuous guarded stale heartbeat"
						mu.Unlock()
						if name == "continuous guarded withdrawn runtime" {
							testfixture.WriteFile(t, filepath.Join(dir, "runtime-enrollment"), []byte(`{}`))
						}
						if name == "continuous guarded release change" {
							testfixture.WriteFile(t, filepath.Join(dir, "policy"), []byte(`{}`))
						}
						if name == "continuous guarded projected token rotated" && !guardedReaderRotated.Swap(true) {
							rotateProjection()
						}
						return len(raw), nil
					}), func() (grantCheck, func(), error) { return check, func() {}, nil })
					if err != nil || got.Condition == "" || frame == nil {
						t.Fatalf("guarded controller did not reach a terminal condition: report=%+v err=%v", got, err)
					}
					if err := <-frame; err != nil {
						t.Fatal(err)
					}
					return got
				}
				result := runGuarded(false)
				if name == "continuous guarded delayed grant" || name == "continuous guarded lost acknowledgement" {
					want := "CREATED"
					if name == "continuous guarded lost acknowledgement" {
						want = "CONFIRMED"
					}
					if result.Condition != "RECORDED_DESIRED_INTENT" || result.Binding == nil || result.Binding.Outcome != want ||
						result.Binding.BindingUID != bindingUID || !result.Binding.NotAfter.Time.Equal(offer.MaxNotAfter) ||
						mutations != 1 || grants < 3 {
						t.Fatalf("expected one guarded %s with unchanged cutoff: %+v, mutations=%d grant reads=%d", want, result, mutations, grants)
					}
					if want == "CONFIRMED" {
						replay := runGuarded(true)
						if replay.Reason != "current_generation_already_observed" || mutations != 1 {
							t.Fatalf("restart dispatched again: %+v, mutations=%d", replay, mutations)
						}
					}
				} else {
					if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 0 || mutations != 0 || result.Binding != nil ||
						result.KubernetesWrite != "NOT_ATTEMPTED" || result.Condition != "WAITING_FOR_TRUSTED_INPUT" {
						t.Fatalf("inadmissible guarded controller reserved or transmitted: %+v, mutations=%d entries=%v err=%v", result, mutations, entries, err)
					}
					if name == "continuous guarded missing grant" && result.Reason != "binding_ledger_grant_unavailable_before_expiry" {
						t.Fatalf("missing ledger grant was not distinguished from missing ConfigMap: %+v", result)
					}
					if name == "continuous guarded absent approval" && (result.Reason != "binding_approval_window_expired" || grants != 0) {
						t.Fatalf("missing approval was treated as ledger grant: %+v, checks=%d", result, grants)
					}
					if (name == "continuous guarded withdrawn runtime" || name == "continuous guarded projected token rotated" ||
						name == "continuous guarded runtime trust changed during grant") && result.Reason != "runtime_enrollment_changed" {
						t.Fatalf("runtime installation retirement was not reported: %+v", result)
					}
					if name == "continuous guarded projected token rotated" {
						resumed := runGuarded(false)
						if resumed.Binding == nil || resumed.Binding.Outcome != "CREATED" || resumed.Binding.BindingUID != bindingUID || mutations != 1 {
							t.Fatalf("new installation could not use rotated projected token: %+v, mutations=%d", resumed, mutations)
						}
					}
				}
				return
			}
			invoke := func(want, wantErr string) operator.BindingWriteResult {
				t.Helper()
				var out bytes.Buffer
				err := runOperator(ctx, args, &out, func() (grantCheck, func(), error) {
					return func(_ context.Context, grant bindingauthority.Approval) error {
						ledgerChecks++
						if grant.DecisionID() != decision || grant.Scope().TenantID != "qa" || grant.Expected.State == "" {
							t.Errorf("projection checked a different grant: %+v", grant)
						}
						if !ledgerAvailable {
							return errors.New("binding authority is UNKNOWN")
						}
						switch name {
						case "ledger revokes grant after reservation":
							if ledgerChecks == 2 {
								return errors.New("binding authority is REVOKED")
							}
						case "ledger read changes local policy":
							if ledgerChecks == 2 {
								return os.WriteFile(filepath.Join(dir, "policy"), []byte(`{}`), 0600)
							}
						}
						return nil
					}, func() {}, nil
				})
				var result operator.BindingWriteResult
				if wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), wantErr) || out.Len() != 0 {
						t.Fatalf("expected %q, got %v, %q", wantErr, err, out.String())
					}
				} else if err != nil || json.Unmarshal(out.Bytes(), &result) != nil || result.Outcome != want || result.BindingUID != bindingUID || result.AuthorityConsistency != "PRE_WRITE_RECHECK" ||
					result.ActivationAuthorized || !result.NotAfter.Time.Equal(notAfter) {
					t.Fatalf("expected %s with unchanged cutoff, got %v, %q", want, err, out.String())
				}
				return result
			}
			if continuous {
				args[0] = "reconcile-bindings"
				check := func(ctx context.Context, grant bindingauthority.Approval) error {
					if !ledgerAvailable {
						return bindingauthority.ErrUnavailable
					}
					if name == "continuous signed ledger revoked during final evidence" && evidenceRequests.Load() >= 2 {
						return errors.New("binding authority is REVOKED")
					}
					if signed && (grant.Channel == nil || grant.Channel.EnvelopeDigest != approvedEnvelope) {
						t.Error("writer checked a different channel approval")
					}
					return nil
				}
				expect := func(condition, reason string) bindingReport {
					return runBindingControllerUntil(t, args, check, func(r bindingReport) bool {
						return r.Condition == condition && (reason == "" || r.Reason == reason)
					})
				}
				switch {
				case restart:
					expect("COMMIT_UNCERTAIN", "")
					result := expect("RECORDED_DESIRED_INTENT", "").Binding
					if result == nil || result.Outcome != "CONFIRMED" || result.BindingUID != bindingUID || !result.NotAfter.Time.Equal(notAfter) || mutations != 1 {
						t.Fatalf("want one attempt and confirmed UID with original deadline, got %+v and %d attempts", result, mutations)
					}
				case relist:
					var lost, unready bool
					got := runBindingControllerUntil(t, args, check, func(r bindingReport) bool {
						if r.Reason == "binding_admission_read_unavailable" {
							unready, ledgerAvailable = true, true
						}
						if r.Reason == "resource_version_expired" {
							lost = true
						}
						return r.Condition == "RECORDED_DESIRED_INTENT"
					})
					if !unready || !lost || lists.Load() < 2 || watches.Load() < 2 || got.Binding == nil || mutations != 1 {
						t.Fatalf("watch did not relist and converge once: reports=%t,%t lists=%d watches=%d mutations=%d, %v", unready, lost, lists.Load(), watches.Load(), mutations, got.Binding)
					}
				case withdraw:
					expect("WAITING_FOR_TRUSTED_INPUT", "release_changed_before_admission")
					replayOld.Store(true)
					expect("WAITING_FOR_TRUSTED_INPUT", "release_selection_unavailable")
					if mutations != 0 || evidenceRequests.Load() != 2 {
						t.Fatal("late withdrawal or restart rollback reached the writer")
					}
				case staleReconnect:
					var lost bool
					got := runBindingControllerUntil(t, args, check, func(r bindingReport) bool {
						if r.Reason == "intent_source_unavailable" {
							lost = true
							ledgerAvailable = true
						}
						return r.Reason == "intent_revision_unconfirmed" || r.Condition == "RECORDED_DESIRED_INTENT"
					})
					if !lost || got.Condition != "DEGRADED_READ" || got.Reason != "intent_revision_unconfirmed" || mutations != 0 {
						t.Fatalf("reopened watch admitted stale intent: lost=%t, condition=%+v, mutations=%d", lost, got, mutations)
					}
				case rotate:
					created := expect("RECORDED_DESIRED_INTENT", "")
					moved.Store(true)
					conflict := expect("CONFLICT", "binding_revision_or_authority_conflict")
					if mutations != 1 || conflict.Generation != 1 || conflict.ChannelSequence != "2" || conflict.ReleaseDigest != nextEvidence.Release.Digest {
						t.Fatalf("channel moved without required generation: %+v, mutations=%d", conflict, mutations)
					}
					mu.Lock()
					spec := binding["spec"].(map[string]any)
					spec["targetSnapshotDigest"] = digest
					mu.Unlock()
					expect("WAITING_FOR_TRUSTED_INPUT", "binding_admission_rejected")
					mu.Lock()
					spec["targetSnapshotDigest"] = snapshotDigest
					d.Generation, d.ResourceVersion = 2, "dep-rv-2"
					d.Spec.Targets.Namespaces = append(d.Spec.Targets.Namespaces, "other")
					decision = "77777777-7777-4777-8777-777777777777"
					expected = fmt.Sprintf(`{"state":"PRESENT","uid":%q,"resourceVersion":%q,"generation":%d}`, created.Binding.BindingUID, created.Binding.ResourceVersion, created.Binding.Generation)
					expectedGeneration = "1"
					approvedDigest, approvedEnvelope, approvedSequence = nextEvidence.Release.Digest, catalog.PolicyDigest(nextSigned), "2"
					mu.Unlock()
					updated := expect("RECORDED_DESIRED_INTENT", "")
					if mutations != 2 || updated.Generation != 2 || updated.ChannelSequence != "2" || updated.Binding.BindingUID != created.Binding.BindingUID ||
						updated.Binding.Outcome != "UPDATED" || !updated.Binding.NotAfter.Time.Equal(notAfter) {
						t.Fatalf("next exact generation did not converge: %+v, mutations=%d", updated, mutations)
					}
				case blockedLocal:
					opts := previewOptions{ref: first.Ref, origin: origin, policy: filepath.Join(dir, "policy"), scenarioID: release.ScenarioID,
						channels: channelOptions{policy: filepath.Join(dir, "channel-policy"), state: channelState, tenant: "qa", catalogCA: filepath.Join(dir, "catalog-ca")}}
					writer, err := operator.NewKubernetesIntent(kube.URL, "apps", "audit", filepath.Join(dir, "kube-ca"), filepath.Join(dir, "kube-token"))
					if err != nil {
						t.Fatal(err)
					}
					inputs, err := readBindingInputs(filepath.Join(dir, "enrollment"), filepath.Join(dir, "write-authorities"))
					if err != nil {
						t.Fatal(err)
					}
					testBindingChannelCheckpoint(t, writer, &d, opts, inputs, stateDir, check, signer, tombstone)
					if mutations != 0 {
						t.Fatal("late local channel withdrawal reached Kubernetes")
					}
				case name == "continuous approval 503" || name == "continuous Pod transport failure":
					got := expect("DEGRADED_READ", "binding_admission_read_unavailable")
					if mutations != 0 || got.KubernetesWrite != "NOT_ATTEMPTED" {
						t.Fatal("unavailable read reached the writer")
					}
				case name == "continuous approval absent" || name == "continuous Pod absent":
					expect("WAITING_FOR_TRUSTED_INPUT", "binding_admission_rejected")
					if mutations != 0 {
						t.Fatal("absent trusted input reached the writer")
					}
				case concurrentMatch:
					got := runBindingControllerUntil(t, args, check, func(r bindingReport) bool {
						return r.Reason == "binding_write_rejected" || r.Condition == "RECORDED_DESIRED_INTENT"
					})
					if got.Condition != "CONFLICT" || got.KubernetesWrite != "REJECTED" || got.Binding != nil || mutations != 1 {
						t.Fatalf("concurrent matching Binding concealed the request refusal: %+v, mutations=%d", got, mutations)
					}
					mu.Lock()
					metadata := binding["metadata"].(map[string]any)
					metadata["uid"], metadata["resourceVersion"] = "replacement-uid", "replacement-rv"
					mu.Unlock()
					expect("COMMIT_UNCERTAIN", "")
					mu.Lock()
					metadata["uid"], metadata["resourceVersion"] = bindingUID, "bind-rv-1"
					mu.Unlock()
					result := expect("RECORDED_DESIRED_INTENT", "").Binding
					if result == nil || result.Outcome != "CONFIRMED" || result.BindingUID != bindingUID || mutations != 1 {
						t.Fatalf("replay did not preserve the first observed UID without a resend: %+v, mutations=%d", result, mutations)
					}
				case rejectedCreate || rejectedPatch:
					if rejectedPatch {
						created := expect("RECORDED_DESIRED_INTENT", "").Binding
						mu.Lock()
						d.Generation, d.ResourceVersion = 2, "dep-rv-2"
						decision = "77777777-7777-4777-8777-777777777777"
						expected = fmt.Sprintf(`{"state":"PRESENT","uid":%q,"resourceVersion":%q,"generation":%d}`, created.BindingUID, created.ResourceVersion, created.Generation)
						expectedGeneration = "1"
						mu.Unlock()
					}
					got := expect("CONFLICT", "binding_write_rejected")
					before, want := mutations, 1
					if rejectedPatch {
						want = 2
					}
					if got.KubernetesWrite != "REJECTED" || before != want || (rejectedPatch && !confirmationUnavailable) {
						t.Fatalf("refused request did not report conflict: %+v, mutations=%d", got, mutations)
					}
					expect("COMMIT_UNCERTAIN", "")
					if mutations != before {
						t.Fatal("controller retransmitted a rejected mutation")
					}
				case expireWaiting:
					runBindingControllerUntil(t, args, check, func(r bindingReport) bool {
						if r.Reason == "binding_admission_read_unavailable" {
							ledgerAvailable = true
						}
						return r.Reason == "binding_admission_rejected"
					})
					if mutations != 0 || time.Now().Before(notAfter) {
						t.Fatal("late grant changed its original expiry")
					}
				case changeOwner:
					expect("CONFLICT", "intent_enrollment_mismatch")
					if mutations != 0 {
						t.Fatal("different owner reached the writer")
					}
				case name == "continuous signed ledger revoked during final evidence":
					expect("WAITING_FOR_TRUSTED_INPUT", "binding_admission_rejected")
					if mutations != 0 || evidenceRequests.Load() != 2 {
						t.Fatal("revocation during final signed evidence read reached the writer")
					}
				case name == "continuous signed mismatched grant":
					expect("CONFLICT", "")
					if mutations != 0 {
						t.Fatal("mismatched signed release grant reached the writer")
					}
				case signed:
					got := expect("RECORDED_DESIRED_INTENT", "")
					if mutations != 1 || got.Binding == nil || got.ActivationAuthorized || got.Binding.ActivationAuthorized ||
						got.ChannelSequence != "1" || got.ChannelEnvelopeDigest != catalog.PolicyDigest(active) ||
						got.ReleaseEvidenceID == "" || !got.Binding.NotAfter.Time.Equal(notAfter) {
						t.Fatalf("wrong signed projection: %+v and %d attempts", got, mutations)
					}
				}
				return
			}
			switch name {
			case "create update and replay", "late binding replacement", "prior decision ID reuse":
				created := invoke("CREATED", "")
				if name == "create update and replay" {
					invoke("REPLAYED", "")
				}
				mu.Lock()
				d.Generation, d.ResourceVersion = 2, "dep-rv-2"
				if name != "prior decision ID reuse" {
					decision = "77777777-7777-4777-8777-777777777777"
				}
				expected = fmt.Sprintf(`{"state":"PRESENT","uid":%q,"resourceVersion":%q,"generation":%d}`, created.BindingUID, created.ResourceVersion, created.Generation)
				expectedGeneration = "1"
				binding["status"] = map[string]any{"unrelatedDiagnostic": "read as opaque"}
				mu.Unlock()
				switch name {
				case "create update and replay":
					updated := invoke("UPDATED", "")
					invoke("REPLAYED", "")
					if updated.Generation != 2 || mutations != 2 || binding["status"] == nil {
						t.Fatalf("duplicate or unowned write: mutations=%d, binding=%+v", mutations, binding)
					}
				case "late binding replacement":
					invoke("", "HTTP 422")
				case "prior decision ID reuse":
					invoke("", operator.ErrGenerationConflict.Error())
					if mutations != 1 {
						t.Fatal("an existing decision authorized another generation")
					}
				}
			case "server committed before lost response", "late object after lost response":
				if name == "late object after lost response" {
					invoke("", operator.ErrBindingWriteUnknown.Error())
				}
				invoke("CONFIRMED", "")
				invoke("CONFIRMED", "")
				if mutations != 1 || bindingReads < 2 {
					t.Fatal("unknown write did not reconcile by authoritative GET")
				}
				mu.Lock()
				binding["metadata"].(map[string]any)["uid"] = "replacement-after-ambiguous-ack"
				binding["metadata"].(map[string]any)["resourceVersion"] = "replacement-rv"
				mu.Unlock()
				invoke("", operator.ErrBindingWriteUnknown.Error())
				if mutations != 1 {
					t.Fatal("a replacement binding triggered another mutation")
				}
			case "legacy receipt and unanswered reservation":
				invoke("CREATED", "")
				mu.Lock()
				marker := binding["metadata"].(map[string]any)["annotations"].(map[string]any)[group+"/binding-approval"].(string)
				mu.Unlock()
				entries, err := os.ReadDir(stateDir)
				if err != nil || len(entries) != 2 {
					t.Fatalf("expected one reservation and receipt: %v, %v", entries, err)
				}
				var receiptPath string
				for _, entry := range entries {
					path := filepath.Join(stateDir, entry.Name())
					if strings.HasSuffix(entry.Name(), ".uid") {
						receiptPath = path
						testfixture.WriteFile(t, path, []byte(bindingUID))
					} else {
						testfixture.WriteFile(t, path, []byte(marker))
					}
				}
				invoke("REPLAYED", "")
				if err := os.Remove(receiptPath); err != nil {
					t.Fatal(err)
				}
				invoke("", operator.ErrBindingWriteUnknown.Error())
				if mutations != 1 {
					t.Fatal("legacy decision was resubmitted")
				}
			case "unconfirmed timeout":
				invoke("", operator.ErrBindingWriteUnknown.Error())
				if mutations != 1 || bindingReads != 2 {
					t.Fatal("uncertain write was retried or skipped the authoritative GET")
				}
				invoke("", operator.ErrBindingWriteUnknown.Error())
				if mutations != 1 {
					t.Fatal("a later invocation re-submitted an unconfirmed decision")
				}
			case "deleted after acknowledgement", "replaced after acknowledgement":
				invoke("CREATED", "")
				mu.Lock()
				if name == "deleted after acknowledgement" {
					binding = nil
				} else {
					binding["metadata"].(map[string]any)["uid"] = "same-name-replacement"
					binding["metadata"].(map[string]any)["resourceVersion"] = "replacement-rv"
				}
				mu.Unlock()
				invoke("", operator.ErrBindingWriteUnknown.Error())
				if mutations != 1 {
					t.Fatal("a durable receipt was replayed against a missing or replaced binding")
				}
			case "reader cannot write":
				invoke("", "HTTP 403")
			case "ledger preflight sees missing grant":
				invoke("", "binding authority is UNKNOWN")
				if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 0 || mutations != 0 {
					t.Fatalf("missing grant preflight consumed a decision or attempted mutation: %v, %v", entries, err)
				}
				ledgerAvailable = true
				invoke("CREATED", "")
				if mutations != 1 {
					t.Fatal("the now-authorized decision did not dispatch exactly once")
				}
			case "explicit null channel is rejected":
				t.Run("administrative CLI", func(t *testing.T) {
					t.Setenv("VETOMESH_BINDING_AUTHORITY_DSN", "postgres://127.0.0.1:1/unused?sslmode=disable")
					request := filepath.Join(dir, "request.json")
					testfixture.WriteFile(t, request, []byte(fmt.Sprintf(
						`{"previousRevision":0,"issuedAt":%q,"approval":%s}`, createdAt.Format(time.RFC3339), approve())))
					var out bytes.Buffer
					if err := run([]string{"binding-authority", "authorize", "--request", request}, &out); err == nil || !strings.Contains(err.Error(), "complete approved spec") || out.Len() != 0 {
						t.Fatalf("CLI did not reject raw null channel: %v, %q", err, out.String())
					}
				})
				invoke("", "approved binding spec is incomplete")
				if mutations != 0 {
					t.Fatal("ConfigMap with a raw null channel authorized a mutation")
				}
			case "ledger revoked during final local trust read":
				writer, err := operator.NewKubernetesIntent(kube.URL, "apps", "audit", filepath.Join(dir, "kube-ca"), filepath.Join(dir, "kube-token"))
				if err != nil {
					t.Fatal(err)
				}
				var enrolled operator.Enrollment
				var pins operator.BindingAuthorities
				if json.Unmarshal([]byte(enrollment), &enrolled) != nil || json.Unmarshal([]byte(authorities), &pins) != nil {
					t.Fatal("invalid local writer fixture")
				}
				bundle, err := trust.VerifyBundle(trust.BundleRef{Layout: layout, Repository: release.Repository, Digest: release.Digest}, sidecars)
				if err != nil {
					t.Fatal(err)
				}
				entered, resume := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(resume) })
				t.Cleanup(unblock)
				localReads := 0
				checkLocal := func() error {
					localReads++
					policy, err := os.ReadFile(filepath.Join(dir, "policy"))
					if err != nil || !bytes.Equal(policy, sidecars.Policy) {
						return errors.New("test local policy changed")
					}
					if localReads == 2 {
						close(entered)
						select {
						case <-resume:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
					currentEnrollment, err := os.ReadFile(filepath.Join(dir, "enrollment"))
					if err != nil || !bytes.Equal(currentEnrollment, []byte(enrollment)) {
						return errors.New("test local enrollment changed")
					}
					return nil
				}
				checkLedger := func(context.Context, bindingauthority.Approval) error {
					ledgerChecks++
					if revokedDuringLocalRead.Load() {
						return errors.New("binding authority is REVOKED")
					}
					return nil
				}
				type outcome struct {
					result operator.BindingWriteResult
					err    error
				}
				done := make(chan outcome, 1)
				go func() {
					result, err := writer.WriteBinding(ctx, &d, enrolled, pins, stateDir, release.ScenarioID, bundle, operator.BindingChecks{ConfirmGrant: checkLedger, ConfirmLocal: func(context.Context) error { return checkLocal() }})
					done <- outcome{result, err}
				}()
				select {
				case <-entered:
				case got := <-done:
					t.Fatalf("projection ended before the final trust read: %+v", got)
				case <-time.After(5 * time.Second):
					t.Fatal("final trust read did not enter its barrier")
				}
				mu.Lock()
				beforeDispatch := mutations == 0
				mu.Unlock()
				if ledgerChecks != 2 || !beforeDispatch {
					t.Fatal("final trust read did not follow the two ledger checks and precede dispatch")
				}
				revokedDuringLocalRead.Store(true)
				unblock()
				got := <-done
				if got.err != nil || got.result.Outcome != "CREATED" || got.result.ActivationAuthorized || !dispatchedWhileRevoked.Load() {
					t.Fatalf("expected one inert projection after revocation, got %+v", got)
				}
				if _, err := writer.WriteBinding(ctx, &d, enrolled, pins, stateDir, release.ScenarioID, bundle, operator.BindingChecks{ConfirmGrant: checkLedger, ConfirmLocal: func(context.Context) error { return checkLocal() }}); err == nil || !strings.Contains(err.Error(), "REVOKED") {
					t.Fatalf("persisted projection passed the revoked authority check: %v", err)
				}
				mu.Lock()
				defer mu.Unlock()
				if mutations != 1 {
					t.Fatalf("expected one inert write, got %d", mutations)
				}
			default:
				want := map[string]string{"recovery changes after first sample": "fence changed", "wrong target boot": "qualified binding target", "expired proof": "qualified binding target", "untrusted approval UID": "binding authority identity", "expired just before dispatch": "expired before admission",
					"final read changes policy": "release trust inputs changed", "final read changes write-authorities": "enrollment or authority pins changed", "final read changes enrollment": "enrollment or authority pins changed",
					"first lease expires before dispatch": "expired before admission", "second lease expires before dispatch": "expired before admission", "lease renewal regresses": "heartbeat renewal regressed", "canceled during final read": "context canceled",
					"ledger revokes grant after reservation": "binding decision reserved but not dispatched: binding authority is REVOKED", "ledger read changes local policy": "release trust inputs changed",
					"pinned rejects channel grant": "pinned release cannot consume a channel-bound binding approval"}
				invoke("", want[name])
				if mutations != 0 {
					t.Fatal("writer attempted a mutation without current independent authority")
				}
				if strings.HasPrefix(name, "final read changes ") || strings.HasSuffix(name, "lease expires before dispatch") || name == "canceled during final read" {
					entries, err := os.ReadDir(stateDir)
					if err != nil || len(entries) != 1 || strings.HasSuffix(entries[0].Name(), ".uid") {
						t.Fatalf("expected reserved attempt without an acknowledged UID, got %v, %v", entries, err)
					}
				}
			}
		})
	}
}

func runBindingControllerUntil(t *testing.T, args []string, check grantCheck, accept func(bindingReport) bool) bindingReport {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	var last, result bindingReport
	found := false
	err := runOperator(ctx, args, evidenceWriter(func(line []byte) (int, error) {
		if err := json.Unmarshal(line, &last); err != nil {
			return 0, err
		}
		if !found && accept(last) {
			result, found = last, true
			stop()
		}
		return len(line), nil
	}), func() (grantCheck, func(), error) { return check, func() {}, nil })
	if err != nil || !found {
		t.Fatalf("controller did not reach expected condition: last=%+v error=%v", last, err)
	}
	return result
}

func bindingEvidence(t *testing.T, release catalog.Release, snapshot trust.TrustSnapshot) catalog.ReleaseEvidence {
	t.Helper()
	evidence := catalog.ReleaseEvidence{
		EvidenceInput: catalog.EvidenceInput{Version: "v1alpha1", Release: release, Publisher: snapshot.Publisher, Attestation: snapshot.Attestation},
		PolicyDigest:  catalog.PolicyDigest(snapshot.Policy),
	}
	evidence.EvidenceID = catalog.PolicyDigest(append([]byte("vetomesh-release-evidence-v1alpha1\n"), channelTestJSON(t, evidence)...))
	return evidence
}

func bindingRotationEvidence(t *testing.T, first testfixture.SignedLayout, release catalog.Release) catalog.ReleaseEvidence {
	t.Helper()
	other := testfixture.NewAudit(t, []byte(`{"fixture":"different release with an independent inert validation report"}`)).Layout
	other.PublisherKey, other.ValidatorKey, other.Policy = first.PublisherKey, first.ValidatorKey, first.Policy
	src, dst := filepath.Join(other.Ref.Layout, "blobs", "sha256"), filepath.Join(first.Ref.Layout, "blobs", "sha256")
	files, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Join(src, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		testfixture.WriteFile(t, filepath.Join(dst, file.Name()), raw)
	}
	if other.Ref.Digest == release.Digest {
		t.Fatal("rotation fixture reused the same release digest")
	}
	release.Digest = other.Ref.Digest
	return bindingEvidence(t, release, other.Snapshot(t, time.Now()))
}

func testBindingChannelCheckpoint(t *testing.T, writer *operator.KubernetesIntent, d *api.MitigationDeployment, opts previewOptions, inputs bindingInputs, stateDir string, check grantCheck, signer testChannelSigner, tombstone []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	selected, err := opts.resolve(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := opts.snapshot(ctx, selected)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := opts.verify(ctx, selected, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := signatures.ParseChannelPolicy(signer.pins(t))
	if err != nil {
		t.Fatal(err)
	}

	localReads := 0
	entered, resumed := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resumed) })
	defer unblock()
	done := make(chan error, 1)
	go func() {
		_, err := writer.WriteBinding(ctx, d, inputs.enrollment, inputs.authorities, stateDir, opts.scenarioID, bundle, operator.BindingChecks{
			ConfirmGrant:   check,
			RefreshRelease: func(ctx context.Context) error { return opts.revalidateChannel(ctx, d, selected) },
			ConfirmLocal: func(ctx context.Context) error {
				return confirmBindingInputs(ctx, opts, selected, snapshot, func() error {
					localReads++
					if localReads == 2 {
						close(entered)
						select {
						case <-resumed:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
					return inputs.confirm()
				})
			},
		}, selected.resolutions()...)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("writer ended before final local read: %v", err)
	case <-ctx.Done():
		t.Fatal("writer did not reach final local read")
	}
	if _, err := opts.channels.store().Accept(ctx, signer.scope, tombstone, pins, false); !errors.Is(err, channel.ErrWithdrawn) {
		t.Fatalf("could not advance durable checkpoint: %v", err)
	}
	unblock()
	if err := <-done; !errors.Is(err, channel.ErrSequence) {
		t.Fatalf("expected the durable sequence check to reject the parked request: %v", err)
	}
}
