package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestQualifyTargetRequiresAdministratorEnrollment(t *testing.T) {
	err := run([]string{"qualify-target"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "administrator enrollment") {
		t.Fatalf("qualification without enrollment: %v", err)
	}
}

func TestLivePublicationChecksChannelAfterRuntimeEnrollment(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("durable channel state requires Linux")
	}
	for _, mode := range []struct {
		name         string
		runtimeError error
	}{{"verified runtime", nil}, {"candidate fallback", errTargetEnrollmentChanged}} {
		t.Run(mode.name, func(t *testing.T) {
			now := time.Now()
			ctx := t.Context()
			dir := t.TempDir()
			signer := newTestChannelSigner(t, "registry.example/catalog", "scenario", now)
			channelPins := signer.pins(t)
			policy, err := signatures.ParseChannelPolicy(channelPins)
			if err != nil {
				t.Fatal(err)
			}
			const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			active := signer.sign(t, 1, digest, now.Add(time.Minute))
			withdrawal := signer.sign(t, 2, "", now.Add(time.Minute))
			opts := previewOptions{policy: filepath.Join(dir, "release-policy"),
				channels: channelOptions{policy: filepath.Join(dir, "channel-policy"), state: filepath.Join(dir, "state")}}
			releasePolicy := []byte("pinned release policy bytes")
			testfixture.WriteFile(t, opts.policy, releasePolicy)
			testfixture.WriteFile(t, opts.channels.policy, channelPins)
			if err := os.Mkdir(opts.channels.state, 0700); err != nil {
				t.Fatal(err)
			}
			if err := channel.Initialize(ctx, opts.channels.state, now); err != nil {
				t.Fatal(err)
			}
			state := opts.channels.store()
			observed, err := state.Accept(ctx, signer.scope, active, policy, true)
			if err != nil {
				t.Fatal(err)
			}
			selected := releaseSelection{channel: &channelRead{Resolution: observed, policyDigest: sha256.Sum256(channelPins)}}
			snapshot := releaseTrustSnapshot{TrustSnapshot: trust.TrustSnapshot{Policy: releasePolicy}}
			observeEnrollment := func() bool { return true }
			if _, err := confirmLivePublication(ctx, opts, selected, snapshot, nil, observeEnrollment); err != nil {
				t.Fatal("current signed selection was unavailable before withdrawal", err)
			}
			var withdrawn bool
			ready, err := confirmLivePublication(ctx, opts, selected, snapshot, func() error {
				// The separate publisher commits a signed withdrawal while
				// the consumer is reading the final runtime sidecars.
				_, err := state.Accept(ctx, signer.scope, withdrawal, policy, false)
				if !errors.Is(err, channel.ErrWithdrawn) {
					t.Fatal("could not commit test withdrawal", err)
				}
				withdrawn = true
				return mode.runtimeError
			}, observeEnrollment)
			if !withdrawn || ready || (!errors.Is(err, channel.ErrSequence) && !errors.Is(err, channel.ErrUnavailable)) {
				t.Fatalf("withdrawn selection was admitted after runtime read: proof=%t error=%v", ready, err)
			}
		})
	}
}

func TestQualifyTargetWithEnrolledRuntime(t *testing.T) {
	const tenant = "qa"
	const cluster = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	const boot = "33333333-3333-4333-8333-333333333333"
	const pod = "44444444-4444-4444-8444-444444444444"
	const namespace = "55555555-5555-4555-8555-555555555555"
	const deployment = "66666666-6666-4666-8666-666666666666"
	const container = "containerd://exact-container"
	const peerURI = "spiffe://lab.test/runtime"
	ca, runtimeServer, enrolledClient, otherClient := targetCertificates(t, peerURI)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	const scenarioID = "design-only-file-observation"
	ref := catalog.Release{ScenarioID: scenarioID, Digest: "sha256:" + strings.Repeat("a", 64)}
	var catalogArgs []string
	var releaseFiles map[string][]byte
	var remoteEvidence, releaseIndex []byte
	if runtime.GOOS == "linux" {
		layout := testfixture.NewAudit(t, nil).Layout
		sidecars := layout.Snapshot(t, time.Now())
		ref.Repository, ref.Digest = layout.Ref.Repository, layout.Ref.Digest
		raw, err := json.Marshal(ref)
		if err != nil {
			t.Fatal(err)
		}
		releaseIndex = raw
		remoteEvidence = channelTestJSON(t, bindingEvidence(t, ref, sidecars))
		catalogIndex, err := catalog.Load(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		catalogServer := httptest.NewServer(http.HandlerFunc(catalogIndex.ServeHTTP))
		defer catalogServer.Close()
		catalogArgs = []string{"--catalog", catalogServer.URL, "--scenario-id", scenarioID, "--repository", ref.Repository, "--layout", layout.Ref.Layout}
		releaseFiles = map[string][]byte{"policy": sidecars.Policy, "publisher": sidecars.Publisher, "attestation": sidecars.Attestation}
	}

	for _, mode := range []string{
		"verified", "other certificate", "wrong epoch", "old frame", "future frame", "different claimed container",
		"same-name Pod replaced", "container replaced", "node rebooted", "namespace replaced", "enrollment withdrawn",
		"watch closed", "no runtime", "unknown boot", "continuous preview", "continuous rejected peer", "continuous existing binding",
		"continuous binding created during final release read", "continuous binding replaced during final release read",
		"continuous target replaced during final release read", "continuous parent replaced during final release read",
	} {
		t.Run(mode, func(t *testing.T) {
			continuous := strings.HasPrefix(mode, "continuous ")
			if continuous && runtime.GOOS != "linux" {
				t.Skip("the local OCI verification fixture requires Linux")
			}
			now := time.Now().UTC()
			var changed atomic.Bool
			var lateChange atomic.Bool
			var evidenceReads atomic.Int32
			closeWatch := make(chan struct{})
			podJSON := fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"subject","namespace":"apps","uid":%q,"resourceVersion":"pod-7","labels":{"app":"qa"}},"spec":{"nodeName":"worker","containers":[{"name":"app"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","containerID":%q,"state":{"running":{}}}]}}`, pod, container)
			extraPod := `{"metadata":{"name":"unresolved","namespace":"apps","uid":"another-pod"},"spec":{"containers":[{"name":"sidecar"}]}}`
			nodeJSON := fmt.Sprintf(`{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","uid":%q,"resourceVersion":"node-7"},"status":{"nodeInfo":{"bootID":%q},"conditions":[{"type":"Ready","status":"True"}]}}`, node, boot)
			deploymentJSON := fmt.Sprintf(`{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","metadata":{"name":"audit","namespace":"policies","uid":%q,"resourceVersion":"intent-7","generation":3},"spec":{"tenantID":%q,"ownerMode":"API","scenario":{"pinnedDigest":%q},"targets":{"clusterUIDs":[%q],"namespaces":["apps"],"workloads":{"matchLabels":{"app":"qa"}}},"security":{"requiredEffect":"OBSERVE","adaptationScope":"NODE_RUNTIME","protectedOperation":"vetomesh.fixture.observe"}}}`, deployment, tenant, ref.Digest, cluster)
			var bindingJSON string
			lateRead := strings.HasSuffix(mode, "during final release read")
			lateCreate := mode == "continuous binding created during final release read"
			lateReplace := mode == "continuous binding replaced during final release read"
			if mode == "continuous existing binding" || lateCreate || lateReplace {
				bindingJSON = fmt.Sprintf(`{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationBinding",
					"metadata":{"name":"vm-fyp5foufg6cazwbuvtnk7pe2lcuhfnwn3ha3ethzs4hr3t4yfvxa","namespace":"policies","uid":"binding-uid","generation":7,"resourceVersion":"binding-rv",
					"annotations":{"vetomesh.security.example/pod-uid":%q,"vetomesh.security.example/deployment-generation":"2"},
					"ownerReferences":[{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","name":"audit","uid":%q,"controller":true}]},
					"spec":{"deploymentUID":%q,"node":{"cluster_uid":%q,"node_uid":%q,"boot_id":%q},
					"intentDigest":%q,"targetSnapshotDigest":"sha256:252e2a9b20c18d2820f2a77f037bb5deef6cc5ea6ab5932a41ff1f255661b18e",
					"scenarioDigest":%q,"requiredEffect":"OBSERVE","adaptationScope":"NODE_RUNTIME"}}`,
					pod, deployment, deployment, cluster, node, boot, "sha256:"+strings.Repeat("a", 64), ref.Digest)
			}
			kube := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token := "named-reader"
				path := r.URL.Path
				switch path {
				case "/api/v1/namespaces/apps/pods":
					token = "pods-reader"
				case "/api/v1/nodes":
					token = "nodes-reader"
				}
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected Kubernetes method or credential for %s", path)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch path {
				case "/apis/vetomesh.security.example/v1alpha1/namespaces/policies/mitigationdeployments/audit":
					item := deploymentJSON
					if lateChange.Load() && mode == "continuous parent replaced during final release read" {
						item = strings.ReplaceAll(item, deployment, "different-parent")
					}
					fmt.Fprint(w, item)
				case "/apis/vetomesh.security.example/v1alpha1/namespaces/policies/mitigationdeployments":
					if r.URL.Query().Get("watch") == "true" {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						return
					}
					fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":"deployments-7"},"items":[%s]}`, deploymentJSON)
				case "/apis/vetomesh.security.example/v1alpha1/namespaces/policies/mitigationbindings":
					bindings, version := bindingJSON, "bindings-7"
					if lateCreate {
						if lateChange.Load() {
							version = "bindings-8"
						} else {
							bindings = ""
						}
					}
					if lateReplace && lateChange.Load() {
						version = "bindings-8"
						bindings = strings.ReplaceAll(strings.ReplaceAll(bindings, "binding-uid", "replacement-uid"), "binding-rv", "replacement-rv")
					}
					fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationBindingList","metadata":{"resourceVersion":%q},"items":[%s]}`, version, bindings)
				case "/api/v1/namespaces/kube-system":
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system","uid":%q,"resourceVersion":"cluster-7"}}`, cluster)
				case "/api/v1/namespaces/apps":
					id := namespace
					if changed.Load() && mode == "namespace replaced" {
						id = "different-namespace"
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"apps","uid":%q,"resourceVersion":"namespace-7"}}`, id)
				case "/api/v1/namespaces/apps/pods/subject":
					item := podJSON
					if (changed.Load() && mode == "same-name Pod replaced") ||
						(lateChange.Load() && mode == "continuous target replaced during final release read") {
						item = strings.ReplaceAll(item, pod, "different-pod")
					}
					if changed.Load() && mode == "container replaced" {
						item = strings.ReplaceAll(item, container, "containerd://replacement")
					}
					fmt.Fprint(w, item)
				case "/api/v1/nodes/worker":
					item := nodeJSON
					if mode == "unknown boot" {
						item = strings.ReplaceAll(item, boot, "")
					}
					if changed.Load() && mode == "node rebooted" {
						item = strings.ReplaceAll(item, boot, "77777777-7777-4777-8777-777777777777")
					}
					fmt.Fprint(w, item)
				case "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker":
					fmt.Fprintf(w, `{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker","namespace":"kube-node-lease","uid":"lease-7","resourceVersion":"lease-7","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker","uid":%q}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":%q}}`, node, now.Add(-time.Second).Format("2006-01-02T15:04:05.000000Z"))
				case "/api/v1/namespaces/apps/pods", "/api/v1/nodes":
					kind, items, rv := "PodList", podJSON+","+extraPod, "pods-2"
					if path == "/api/v1/nodes" {
						kind, items, rv = "NodeList", nodeJSON, "nodes-3"
					}
					if q := r.URL.Query(); q.Get("watch") == "true" {
						if q.Get("resourceVersion") != rv {
							t.Errorf("WATCH %s started at %v", kind, q)
						}
						w.(http.Flusher).Flush()
						select {
						case <-closeWatch:
						case <-r.Context().Done():
						}
						return
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":%q},"items":[%s]}`, kind, rv, items)
				default:
					t.Errorf("unexpected Kubernetes scope %s", path)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			kube.TLS = &tls.Config{Certificates: []tls.Certificate{runtimeServer.pair}}
			kube.StartTLS()
			defer kube.Close()
			dir := t.TempDir()
			enrollment := fmt.Sprintf(`{"clusterUID":%q,"targetNamespace":"apps","targetNamespaceUID":%q,"podName":"subject","tenantID":%q,"deploymentUID":%q,"ownerMode":"API"}`, cluster, namespace, tenant, deployment)
			runtimeTrust := fmt.Sprintf(`{"sourceID":"kubelet-observer","tenantID":%q,"clusterUID":%q,"nodeUID":%q,"bootID":%q,"sourceEpoch":7,"enrollmentID":"runtime-enrollment","endpointID":"runtime-intake","peerURI":%q,"leafDigest":"sha256:%x","trustRevision":2,"expiresAt":%q,"slot":"app"}`,
				tenant, cluster, node, boot, peerURI, sha256.Sum256(enrolledClient.pair.Certificate[0]), now.Add(time.Minute).Format(time.RFC3339))
			args := []string{"qualify-target", "--kube-api", kube.URL, "--namespace", "policies", "--name", "audit", "--listen", "127.0.0.1:0"}
			files := map[string][]byte{
				"kube-ca": ca, "kube-token": []byte("named-reader"), "pod-list-token": []byte("pods-reader"), "node-list-token": []byte("nodes-reader"),
				"enrollment": []byte(enrollment), "runtime-enrollment": []byte(runtimeTrust), "runtime-ca": ca, "runtime-cert": runtimeServer.cert, "runtime-key": runtimeServer.key,
			}
			if continuous {
				args[0] = "reconcile"
				catalogAddress := len(args) + 1
				args = append(args, catalogArgs...)
				for name, raw := range releaseFiles {
					files[name] = raw
				}
				if lateRead {
					remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch r.URL.Path {
						case "/v1/release":
							w.Write(releaseIndex)
						case "/v1/release-evidence":
							if evidenceReads.Add(1) == 2 {
								lateChange.Store(true)
							}
							w.Write(remoteEvidence)
						default:
							t.Errorf("unexpected catalog path %s", r.URL.Path)
							w.WriteHeader(http.StatusBadRequest)
						}
					}))
					defer remote.Close()
					args[catalogAddress] = remote.URL
					delete(files, "publisher")
					delete(files, "attestation")
					files["catalog-ca"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: remote.Certificate().Raw})
				}
			}
			for flag, raw := range files {
				path := filepath.Join(dir, flag)
				testfixture.WriteFile(t, path, raw)
				args = append(args, "--"+flag, path)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			var challenged bool
			var state, correlation, reason, action, reportValidUntil, bindingUID string
			var report operator.TargetEvidence
			var published string
			err := runContext(ctx, args, evidenceWriter(func(raw []byte) (int, error) {
				var event struct {
					EvidenceState, BootCorrelation, Reason string
					ActivationAuthorized                   bool
					BindingAction, ValidUntil              string
					BindingUID                             string
					TargetEvidence                         operator.TargetEvidence
				}
				if err := json.Unmarshal(raw, &event); err != nil {
					return 0, err
				}
				if event.ActivationAuthorized {
					t.Error("central observation granted activation")
				}
				if event.EvidenceState == "STOPPED" {
					return len(raw), nil
				}
				state, correlation, reason, action, reportValidUntil = event.EvidenceState, event.BootCorrelation, event.Reason, event.BindingAction, event.ValidUntil
				bindingUID = event.BindingUID
				if state != "WAITING_FOR_RUNTIME" {
					published = string(raw)
					if continuous {
						report = event.TargetEvidence
						cancel()
						return len(raw), nil
					}
					return len(raw), json.Unmarshal(raw, &report)
				}
				challenged = true
				var challenge operator.TargetChallenge
				if err := json.Unmarshal(raw, &challenge); err != nil {
					return 0, err
				}
				if challenge.Target.PodUID != pod || challenge.Target.NamespaceUID != namespace ||
					challenge.Target.Slot != "app" || challenge.Target.ContainerID != container || challenge.IntentRevision != 3 {
					t.Fatalf("wrong runtime challenge: %+v", challenge)
				}
				changed.Store(true)
				switch mode {
				case "no runtime":
					cancel()
					done <- nil
					return len(raw), nil
				case "enrollment withdrawn":
					testfixture.WriteFile(t, filepath.Join(dir, "runtime-enrollment"), []byte(strings.Replace(runtimeTrust, `"sourceEpoch":7`, `"sourceEpoch":8`, 1)))
				case "watch closed":
					close(closeWatch)
				}
				client := enrolledClient.pair
				if mode == "other certificate" || mode == "continuous rejected peer" {
					client = otherClient.pair
				}
				go func() { done <- sendTargetFrame(ctx, mode, challenge, client, roots) }()
				return len(raw), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if challenged {
				if err := <-done; (mode == "verified" || continuous && mode != "continuous rejected peer") && err != nil {
					t.Fatal(err)
				}
			}
			if lateRead {
				wantState := "PREVIEW_REJECTED"
				if mode == "continuous parent replaced during final release read" {
					wantState = "INTENT_UNAVAILABLE"
				}
				if !challenged || !lateChange.Load() || evidenceReads.Load() != 2 || state != wantState || action != "" || report.EvidenceDigest != "" {
					t.Fatalf("changed scoped observation was admitted after final remote read: reads=%d report=%s", evidenceReads.Load(), published)
				}
				return
			}
			if mode != "verified" && mode != "continuous preview" && mode != "continuous existing binding" {
				if state != "OBSERVATION_CANDIDATE" || correlation != "UNKNOWN" || report.EvidenceDigest != "" || action != "" {
					t.Fatalf("unqualified observation reported current evidence: %q, %q, %+v", state, correlation, report)
				}
				if mode == "unknown boot" && challenged {
					t.Fatal("unknown boot opened the runtime listener")
				}
				if mode == "enrollment withdrawn" && reason != "administrator_inputs_changed" {
					t.Fatalf("withdrawal collapsed into %q", reason)
				}
				return
			}
			wantState := "TARGET_EVIDENCE_VERIFIED"
			if mode == "continuous preview" {
				wantState = "PREVIEW_READY"
				expiry, err := time.Parse(time.RFC3339Nano, reportValidUntil)
				if action != "PLAN_CREATE" || err != nil || expiry.After(report.ValidUntil) {
					t.Fatalf("continuous qualified plan action=%s validUntil=%s targetValidUntil=%s", action, reportValidUntil, report.ValidUntil)
				}
			}
			if mode == "continuous existing binding" && (action != "" || bindingUID != "binding-uid" || reason != "binding_preview_unavailable") {
				t.Fatalf("qualified proof inferred existing binding generation: action=%s uid=%s reason=%s", action, bindingUID, reason)
			}
			if state != wantState || correlation != "VERIFIED" || report.Target.NodeUID != node ||
				report.Target.BootID != boot || report.Target.PodUID != pod || report.Target.ContainerID != container ||
				report.DeploymentUID != deployment || report.DeploymentResourceVersion != "intent-7" ||
				!report.ValidUntil.After(report.ObservedAt) || !strings.HasPrefix(report.EvidenceDigest, "sha256:") ||
				report.RuntimeSource.Epoch != "7" || report.RuntimeSource.TrustRevision != 2 || report.RuntimeSource.Generation != 19 ||
				report.RuntimeSource.OriginalWindow.ObservedAt != report.ObservedAt || !strings.HasPrefix(report.RuntimeSource.ContentDigest, "sha256:") ||
				strings.Contains(published, "another-pod") || strings.Contains(published, "sidecar") ||
				strings.Contains(published, `"roster"`) || strings.Contains(published, `"rosterDigest"`) ||
				strings.Contains(published, `"sources"`) ||
				strings.Contains(published, `"accountingReady"`) || strings.Contains(published, "pods-2") || strings.Contains(published, "nodes-3") {
				t.Fatalf("wrong current exact target evidence: %s %s %s %+v", state, correlation, reason, report)
			}
		})
	}
}

func sendTargetFrame(ctx context.Context, mode string, challenge operator.TargetChallenge, client tls.Certificate, roots *x509.CertPool) error {
	delay := time.Until(challenge.NotBefore) + 2*time.Millisecond
	if mode == "watch closed" {
		delay += 100 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	start := time.Now().UTC().Truncate(time.Millisecond)
	epoch := uint64(7)
	target := challenge.Target
	switch mode {
	case "old frame":
		start = challenge.NotBefore.Add(-time.Second)
	case "future frame":
		start = start.Add(time.Minute)
	case "wrong epoch":
		epoch++
	case "different claimed container":
		target.ContainerID = "containerd://old"
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(challenge.IntentDigest, "sha256:"))
	if err != nil || len(digest) != 32 {
		return fmt.Errorf("invalid challenge digest")
	}
	be := binary.BigEndian
	body := be.AppendUint64(append([]byte("VMR2"), 1), epoch)
	body = append(be.AppendUint64(body, challenge.IntentRevision), digest...)
	body = be.AppendUint64(body, 19)
	window := time.Second
	if mode == "guarded writer" {
		window = 4 * time.Second
	}
	for _, timestamp := range []time.Time{start, start, start.Add(window)} {
		body = be.AppendUint64(body, uint64(timestamp.UnixMilli()))
	}
	for _, field := range []string{"kubelet-observer", target.TenantID, target.ClusterUID, target.NodeUID, target.BootID, target.PodUID, target.Slot, target.ContainerID} {
		body = append(be.AppendUint16(body, uint16(len(field))), field...)
	}
	dialer := tls.Dialer{Config: &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{client}}}
	conn, err := dialer.DialContext(ctx, "tcp", challenge.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(append(be.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

type targetCertificate struct {
	pair      tls.Certificate
	cert, key []byte
}

func targetCertificates(t *testing.T, peerURI string) ([]byte, targetCertificate, targetCertificate, targetCertificate) {
	t.Helper()
	now := time.Now()
	template := func(serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	}
	ca := template(1)
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	issuance := func(serial int64, usage x509.ExtKeyUsage, peer bool) targetCertificate {
		leaf := template(serial)
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if peer {
			u, err := url.Parse(peerURI)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = []*url.URL{u}
		} else {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
		privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		pair, err := tls.X509KeyPair(cert, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		return targetCertificate{pair, cert, privateKey}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		issuance(2, x509.ExtKeyUsageServerAuth, false), issuance(3, x509.ExtKeyUsageClientAuth, true), issuance(4, x509.ExtKeyUsageClientAuth, true)
}
