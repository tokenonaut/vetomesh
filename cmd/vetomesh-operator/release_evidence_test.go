package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestReleaseEvidenceCancellationPreservesCause(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("catalog sidecar file verification requires Linux")
	}
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "catalog-ca.pem")
	testfixture.WriteFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	opts := previewOptions{origin: server.URL, channels: channelOptions{catalogCA: caPath}}
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("stop retrieving release evidence")
	t.Cleanup(func() { cancel(cause) })
	done := make(chan error, 1)
	go func() {
		got, err := opts.readReleaseEvidence(ctx, catalog.Release{}, "")
		if got.EvidenceID != "" {
			err = errors.New("canceled evidence request returned an identity")
		}
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		cancel(cause)
		t.Fatal("catalog evidence read did not start")
	}
	cancel(cause)
	if err := <-done; !errors.Is(err, cause) {
		t.Fatalf("want original cancellation cause, got %v", err)
	}
}

func testPostgresReleaseEvidenceChannelUpdate(t *testing.T, first testfixture.SignedLayout, deployment, view string) {
	if runtime.GOOS != "linux" {
		t.Skip("offline OCI layout verification requires Linux")
	}
	dsn := os.Getenv("VETOMESH_RELEASE_EVIDENCE_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_RELEASE_EVIDENCE_TEST_DSN to an empty disposable PostgreSQL database")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, file := range []string{"postgres.sql", "channels.sql", "evidence.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "catalog", file))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	store, err := catalog.OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const scenarioID = "design-only-file-observation"
	second := testfixture.NewAudit(t, []byte(`{"fixture":"second inert verified test report"}`)).Layout
	rotatedSigning := second.Signing
	second.PublisherKey, second.ValidatorKey, second.Policy = first.PublisherKey, first.ValidatorKey, first.Policy
	if first.Ref.Digest == second.Ref.Digest || first.Ref.Repository != second.Ref.Repository {
		t.Fatal("fixture requires two independently verified OCI releases in the same repository")
	}
	objects, err := os.ReadDir(filepath.Join(second.Ref.Layout, "blobs", "sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range objects {
		raw, err := os.ReadFile(filepath.Join(second.Ref.Layout, "blobs", "sha256", file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		testfixture.WriteFile(t, filepath.Join(first.Ref.Layout, "blobs", "sha256", file.Name()), raw)
	}
	now := time.Now()
	signer := newTestChannelSigner(t, first.Ref.Repository, scenarioID, now)
	channelPolicy, err := signatures.ParseChannelPolicy(signer.pins(t))
	if err != nil {
		t.Fatal(err)
	}
	release := func(release testfixture.SignedLayout) catalog.Release {
		return catalog.Release{ScenarioID: scenarioID, Repository: release.Ref.Repository, Digest: release.Ref.Digest}
	}
	release1, release2 := release(first), release(second)
	index := append(channelTestJSON(t, release1), '\n')
	index = append(index, channelTestJSON(t, release2)...)
	if err := store.Publish(t.Context(), bytes.NewReader(index)); err != nil {
		t.Fatal(err)
	}
	snapshot1, snapshot2 := first.Snapshot(t, now), second.Snapshot(t, now)
	publishEvidence := func(location catalog.Release, publisher, attestation, policy []byte) error {
		t.Helper()
		body := channelTestJSON(t, catalog.EvidenceInput{
			Version: "v1alpha1", Release: location, Publisher: publisher, Attestation: attestation,
		})
		return store.PublishEvidence(t.Context(), bytes.NewReader(body), policy, first.Ref.Layout)
	}
	if err := publishEvidence(release1, snapshot1.Publisher, snapshot1.Attestation, snapshot1.Policy); err != nil {
		t.Fatal(err)
	}
	if err := publishEvidence(release1, snapshot1.Publisher, snapshot1.Attestation, snapshot1.Policy); err != nil {
		t.Fatalf("byte-for-byte publication not repeatable: %v", err)
	}
	if err := publishEvidence(release1, append([]byte(" "), snapshot1.Publisher...), snapshot1.Attestation, snapshot1.Policy); !errors.Is(err, catalog.ErrEvidenceConflict) {
		t.Fatalf("a distinct detached envelope rewrote immutable evidence: %v", err)
	}
	if err := publishEvidence(release2, snapshot2.Publisher, snapshot1.Attestation, snapshot1.Policy); err == nil {
		t.Fatal("accepted detached evidence substituted across OCI digests")
	}
	wrong := release2
	wrong.ScenarioID = "unrelated"
	if err := publishEvidence(wrong, snapshot2.Publisher, snapshot2.Attestation, snapshot1.Policy); err == nil {
		t.Fatal("accepted evidence under a different scenario")
	}
	publishChannel := func(seq uint64, digest string) {
		t.Helper()
		if err := store.PublishChannel(t.Context(), channelPolicy, bytes.NewReader(signer.sign(t, seq, digest, now.Add(30*time.Minute)))); err != nil {
			t.Fatal(err)
		}
	}
	publishChannel(1, release1.Digest)
	handler := store.WithEvidence(store.WithChannels(channelPolicy))
	var evidenceRequests atomic.Int32
	var responseOverride atomic.Pointer[http.HandlerFunc]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/release-evidence" {
			evidenceRequests.Add(1)
			if override := responseOverride.Load(); override != nil {
				(*override)(w, r)
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"init-channel-state", "--channel-state", state}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	pinnedDeployment := strings.Replace(deployment, release1.Digest, release2.Digest, 1)
	deployment = strings.Replace(deployment, fmt.Sprintf(`"pinnedDigest":%q`, release1.Digest),
		`"signedChannel":{"id":"stable","signerPolicyID":"approved"}`, 1)
	args := []string{"preview", "--catalog", server.URL, "--scenario-id", scenarioID, "--repository", first.Ref.Repository,
		"--layout", first.Ref.Layout, "--channel-state", state, "--channel-tenant", "qa"}
	for flag, data := range map[string][]byte{
		"deployment": []byte(deployment), "view": []byte(view), "policy": snapshot1.Policy, "channel-policy": signer.pins(t),
		"catalog-ca": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
	} {
		path := filepath.Join(dir, flag)
		testfixture.WriteFile(t, path, data)
		args = append(args, "--"+flag, path)
	}
	requireReady := func(want catalog.Release, seq string) planReport {
		t.Helper()
		var out bytes.Buffer
		err := runContext(t.Context(), args, &out)
		var report planReport
		if err == nil {
			err = json.Unmarshal(out.Bytes(), &report)
		}
		if err != nil || report.ReleaseDigest != want.Digest || report.ChannelSequence != seq ||
			report.ReleaseEvidenceID == "" || report.ActivationAuthorized {
			t.Fatalf("unexpected channel preview: %+v %v", report, err)
		}
		return report
	}
	reject := func() {
		t.Helper()
		var out bytes.Buffer
		if err := runContext(t.Context(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unverified release evidence produced a report: %v %s", err, out.Bytes())
		}
	}
	firstReport := requireReady(release1, "1")
	if evidenceRequests.Load() < 2 {
		t.Fatal("operator did not recheck release evidence at publication")
	}
	publishChannel(2, release2.Digest)
	reject()
	if err := publishEvidence(release2, snapshot2.Publisher, snapshot2.Attestation, snapshot1.Policy); err != nil {
		t.Fatal(err)
	}
	secondReport := requireReady(release2, "2")
	if firstReport.ReleaseEvidenceID == secondReport.ReleaseEvidenceID || firstReport.IntentDigest != secondReport.IntentDigest {
		t.Fatal("updated channel did not preserve original intent and independently identify evidence")
	}
	t.Run("authenticated server cannot substitute valid evidence from a different digest", func(t *testing.T) {
		var raw []byte
		err := db.QueryRowContext(t.Context(), `
			SELECT record FROM vetomesh_catalog.release_evidence WHERE evidence_id = $1`,
			secondReport.ReleaseEvidenceID).Scan(&raw)
		if err != nil {
			t.Fatal(err)
		}
		var forged catalog.ReleaseEvidence
		if err := json.Unmarshal(raw, &forged); err != nil {
			t.Fatal(err)
		}
		forged.Attestation = snapshot1.Attestation
		forged.EvidenceID = ""
		forged.EvidenceID = testfixture.Digest(append([]byte("vetomesh-release-evidence-v1alpha1\n"), channelTestJSON(t, forged)...))
		message := channelTestJSON(t, forged)
		serve := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(message)
		})
		responseOverride.Store(&serve)
		defer responseOverride.Store(nil)
		reject()
	})
	t.Run("cancel final evidence retrieval before emitting a preview", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(context.Canceled)
		started := make(chan struct{})
		var requests atomic.Int32
		serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				handler.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			close(started)
			<-r.Context().Done()
		})
		responseOverride.Store(&serve)
		defer responseOverride.Store(nil)
		done := make(chan error, 1)
		var out bytes.Buffer
		go func() { done <- runContext(ctx, args, &out) }()
		cause := errors.New("stop before preview emission")
		select {
		case <-started:
			cancel(cause)
		case <-time.After(5 * time.Second):
			cancel(cause)
			<-done
			t.Fatal("final evidence lookup did not start")
		}
		if err := <-done; !errors.Is(err, cause) || out.Len() != 0 {
			t.Fatalf("canceled final evidence lookup emitted %q and error %v", out.Bytes(), err)
		}
	})
	reissued := make(map[string]any)
	if err := json.Unmarshal(snapshot1.Policy, &reissued); err != nil {
		t.Fatal(err)
	}
	reissued["revokedDigests"] = []string{release2.Digest}
	revokedPolicy := channelTestJSON(t, reissued)
	policyPath := filepath.Join(dir, "policy")
	deploymentPath := filepath.Join(dir, "deployment")
	rejectDuringFinalLookup := func(name, intent string, reconcile bool, mutate func(context.Context) error, wantErr func(error) bool, wantReason string) {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) != 2 {
					handler.ServeHTTP(w, r)
					return
				}
				// Hold the already-read evidence until the change has committed.
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, r)
				if response.Code != http.StatusOK {
					t.Errorf("final evidence lookup returned HTTP %d", response.Code)
				}
				if err := mutate(r.Context()); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", response.Header().Get("Content-Type"))
				w.Header().Set("Cache-Control", response.Header().Get("Cache-Control"))
				w.WriteHeader(response.Code)
				_, _ = w.Write(response.Body.Bytes())
			})
			responseOverride.Store(&serve)
			defer responseOverride.Store(nil)
			if !reconcile {
				testfixture.WriteFile(t, deploymentPath, []byte(intent))
				defer testfixture.WriteFile(t, deploymentPath, []byte(deployment))
				var out bytes.Buffer
				err := runContext(t.Context(), args, &out)
				if requests.Load() != 2 || !wantErr(err) || out.Len() != 0 {
					t.Fatalf("preview admitted stale evidence: requests=%d error=%v output=%s", requests.Load(), err, out.Bytes())
				}
				return
			}
			const listPath = "/apis/vetomesh.security.example/v1alpha1/namespaces/apps/mitigationdeployments"
			kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == listPath+"/audit":
					_, _ = fmt.Fprint(w, intent)
				case r.URL.Path == listPath && r.URL.Query().Get("watch") == "true":
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				case r.URL.Path == listPath:
					_, _ = fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":"list-rv"},"items":[%s]}`, intent)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer kube.Close()
			ca := filepath.Join(dir, "kube-ca")
			token := filepath.Join(dir, "kube-token")
			testfixture.WriteFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}))
			testfixture.WriteFile(t, token, []byte("fixture-token\n"))
			reconcileArgs := []string{"reconcile", "--kube-api", kube.URL, "--namespace", "apps", "--name", "audit", "--kube-ca", ca, "--kube-token", token}
			for i := 1; i < len(args); i += 2 {
				if args[i] != "--deployment" {
					reconcileArgs = append(reconcileArgs, args[i:i+2]...)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var outcome liveReport
			err := runContext(ctx, reconcileArgs, evidenceWriter(func(data []byte) (int, error) {
				var report liveReport
				if err := json.Unmarshal(data, &report); err != nil {
					return 0, err
				}
				if report.EvidenceState == "PREVIEW_READY" || report.EvidenceState == "PREVIEW_REJECTED" {
					outcome = report
					cancel()
				}
				return len(data), nil
			}))
			if err != nil || outcome.EvidenceState != "PREVIEW_REJECTED" || outcome.Reason != wantReason || outcome.ReleaseDigest != "" ||
				outcome.ReleaseEvidenceID != "" || requests.Load() != 2 {
				t.Fatalf("reconcile admitted stale evidence: report=%+v requests=%d error=%v", outcome, requests.Load(), err)
			}
		})
	}
	for _, mode := range []struct {
		name       string
		deployment string
		reconcile  bool
	}{
		{name: "signed preview", deployment: deployment},
		{name: "pinned preview", deployment: pinnedDeployment},
		{name: "signed reconcile", deployment: deployment, reconcile: true},
		{name: "pinned reconcile", deployment: pinnedDeployment, reconcile: true},
	} {
		rejectDuringFinalLookup(mode.name+" rejects policy revoked during final HTTPS lookup", mode.deployment, mode.reconcile,
			func(context.Context) error { return os.WriteFile(policyPath, revokedPolicy, 0600) },
			func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "release trust policy changed")
			},
			"preview_no_longer_current")
		testfixture.WriteFile(t, policyPath, snapshot1.Policy)
	}
	for _, mode := range []struct {
		name      string
		reconcile bool
		withdraw  uint64
	}{
		{name: "preview", withdraw: 3},
		{name: "reconcile", reconcile: true, withdraw: 5},
	} {
		withdrawal := signer.sign(t, mode.withdraw, "", now.Add(30*time.Minute))
		rejectDuringFinalLookup(mode.name+" rejects signed withdrawal during final HTTPS lookup", deployment, mode.reconcile,
			func(ctx context.Context) error {
				return store.PublishChannel(ctx, channelPolicy, bytes.NewReader(withdrawal))
			},
			func(err error) bool { return errors.Is(err, channel.ErrWithdrawn) }, "channel_changed_during_verification")
		publishChannel(mode.withdraw+1, release2.Digest)
		requireReady(release2, strconv.FormatUint(mode.withdraw+1, 10))
	}
	indexWithoutRelease := channelTestJSON(t, release1)
	rejectDuringFinalLookup("preview rejects removal during final HTTPS lookup", deployment, false,
		func(ctx context.Context) error { return store.Publish(ctx, bytes.NewReader(indexWithoutRelease)) },
		func(err error) bool { return errors.Is(err, channel.ErrUnavailable) }, "")
	if err := store.Publish(t.Context(), bytes.NewReader(index)); err != nil {
		t.Fatal(err)
	}
	publishChannel(7, release2.Digest)
	requireReady(release2, "7")
	testfixture.WriteFile(t, policyPath, revokedPolicy)
	reject()

	rotated := rotatedSigning.Snapshot(t, now)
	if err := publishEvidence(release2, rotated.Publisher, rotated.Attestation, rotated.Policy); err != nil {
		t.Fatal(err)
	}
	testfixture.WriteFile(t, filepath.Join(dir, "policy"), rotated.Policy)
	rotatedReport := requireReady(release2, "7")
	if rotatedReport.ReleaseEvidenceID == secondReport.ReleaseEvidenceID {
		t.Fatal("fresh trust policy failed to select distinct rotated evidence")
	}

	expires := time.Now().Add(2500 * time.Millisecond).UTC().Truncate(time.Millisecond)
	rotatedSigning.Policy["revocationNextUpdate"] = expires.Format(time.RFC3339Nano)
	expiring := rotatedSigning.Snapshot(t, now)
	if err := publishEvidence(release2, expiring.Publisher, expiring.Attestation, expiring.Policy); err != nil {
		t.Fatal(err)
	}
	testfixture.WriteFile(t, filepath.Join(dir, "policy"), expiring.Policy)
	time.Sleep(time.Until(expires) + 10*time.Millisecond)
	reject()
}
