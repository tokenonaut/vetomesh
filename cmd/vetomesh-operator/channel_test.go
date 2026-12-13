package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/operator/channel"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

const signedChannelType = "application/vnd.vetomesh.release-channel.v1alpha1+json"

type testChannelSigner struct {
	pub   ed25519.PublicKey
	key   ed25519.PrivateKey
	scope channel.Scope
	now   time.Time
}

func newTestChannelSigner(t *testing.T, repo, scenario string, now time.Time) testChannelSigner {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testChannelSigner{pub: pub, key: key, now: now,
		scope: channel.Scope{Tenant: "qa", Channel: "stable", ReleasePolicy: "approved", Repository: repo, Scenario: scenario}}
}

func (s testChannelSigner) pins(t *testing.T) []byte {
	t.Helper()
	pin := map[string]any{
		"channelId": s.scope.Channel, "scenarioId": s.scope.Scenario, "repository": s.scope.Repository,
		"releasePolicyId": s.scope.ReleasePolicy, "notBefore": s.now.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
		"notAfter": s.now.Add(time.Hour).UTC().Format(time.RFC3339Nano),
		"signer":   map[string]string{"identity": "publisher", "issuer": "https://issuer.example", "publicKey": base64.StdEncoding.EncodeToString(s.pub)},
	}
	return channelTestJSON(t, map[string]any{"version": "v1alpha1", "channels": []any{pin}})
}

func (s testChannelSigner) sign(t *testing.T, seq uint64, digest string, expires time.Time) []byte {
	t.Helper()
	state := signatures.ChannelRelease
	if digest == "" {
		state = signatures.ChannelWithdrawal
	}
	payload := channelTestJSON(t, signatures.ChannelClaims{
		Version: "v1alpha1", ChannelID: s.scope.Channel, ScenarioID: s.scope.Scenario,
		Repository: s.scope.Repository, ReleasePolicyID: s.scope.ReleasePolicy, Digest: digest, State: state,
		Sequence: strconv.FormatUint(seq, 10), PublishedAt: s.now.Add(-time.Minute).UTC().Format(time.RFC3339Nano),
		ExpiresAt: expires.UTC().Format(time.RFC3339Nano), Identity: "publisher", Issuer: "https://issuer.example",
	})
	pae := append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(signedChannelType), signedChannelType, len(payload)), payload...)
	return channelTestJSON(t, map[string]any{
		"payloadType": signedChannelType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"keyid": fmt.Sprintf("sha256:%x", sha256.Sum256(s.pub)),
			"sig":   base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, pae)),
		}},
	})
}

func channelTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestChannelStatePersistsClockAndRejectsLateGone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("durable channel state requires Linux")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signer := newTestChannelSigner(t, "registry.example/catalog", "scenario", now)
	state := channel.State{Path: dir, Now: func() time.Time { return now }}
	if _, err := state.Begin(t.Context(), signer.scope); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("normal read initialized state: %v", err)
	}
	if err := channel.Initialize(t.Context(), dir, now); err != nil {
		t.Fatal(err)
	}
	if err := channel.Initialize(t.Context(), dir, now); err == nil {
		t.Fatal("initialization replaced existing state")
	}
	policy, err := signatures.ParseChannelPolicy(signer.pins(t))
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	expiry := now.Add(time.Minute)
	first, err := state.Accept(t.Context(), signer.scope, signer.sign(t, 1, digest, expiry), policy, true)
	if err != nil {
		t.Fatal(err)
	}
	inFlight, err := state.Begin(t.Context(), signer.scope)
	if err != nil || inFlight != 1 {
		t.Fatalf("start lookup: %d %v", inFlight, err)
	}
	newer, err := state.Accept(t.Context(), signer.scope, signer.sign(t, 2, digest, expiry), policy, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.MarkUnavailable(t.Context(), signer.scope, inFlight); err != nil {
		t.Fatal(err)
	}
	if err := state.Confirm(t.Context(), first); !errors.Is(err, channel.ErrSequence) {
		t.Fatalf("superseded selection was confirmed: %v", err)
	}
	if err := state.Confirm(t.Context(), newer); err != nil {
		t.Fatalf("late unsigned gone invalidated newer selection: %v", err)
	}
	now = expiry
	if err := state.Confirm(t.Context(), newer); !errors.Is(err, channel.ErrUnavailable) {
		t.Fatalf("expired selection was confirmed: %v", err)
	}
	regressed := channel.State{Path: dir, Now: func() time.Time { return now.Add(-time.Second) }}
	if _, err := regressed.Begin(t.Context(), signer.scope); !errors.Is(err, channel.ErrClock) {
		t.Fatalf("reopened consumer accepted a clock regression: %v", err)
	}
	testfixture.WriteFile(t, filepath.Join(dir, "channels.v1"), []byte("damaged"))
	if _, err := state.Begin(t.Context(), signer.scope); err == nil {
		t.Fatal("corrupt state was accepted")
	}
	if err := channel.Initialize(t.Context(), dir, now); err == nil {
		t.Fatal("initialization replaced damaged state")
	}
}

func TestPublicationValidityAfterCheckpoint(t *testing.T) {
	t.Run("cancelled after confirmation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		now := time.Now()
		validity := validityFrom(now, []time.Time{now.Add(time.Minute)})
		until, err := validity.admit(ctx, func() error { cancel(); return nil })
		if !errors.Is(err, context.Canceled) || until != "" {
			t.Fatalf("cancelled publication accepted: %q, %v", until, err)
		}
	})
	t.Run("expires while confirmation is in progress", func(t *testing.T) {
		now := time.Now()
		deadline := now.Add(25 * time.Millisecond)
		validity := validityFrom(now, []time.Time{now.Add(time.Minute), deadline})
		until, err := validity.admit(t.Context(), func() error {
			time.Sleep(time.Until(deadline) + time.Millisecond)
			return nil
		})
		if !errors.Is(err, errPublicationExpired) || until != "" {
			t.Fatalf("expired publication accepted: %q, %v", until, err)
		}
	})
	t.Run("earlier wall or elapsed horizon", func(t *testing.T) {
		now := time.Now()
		short, long := now.Add(time.Second), now.Add(time.Minute)
		for _, v := range []publicationValidity{{wall: short.UTC(), elapsed: long}, {wall: long.UTC(), elapsed: short}} {
			got, err := v.current(t.Context(), now)
			if err != nil || got != short.UTC().Format(time.RFC3339Nano) {
				t.Fatalf("wrong publication deadline: %q %v", got, err)
			}
		}
	})
}

func testSignedChannelPaths(t *testing.T, release catalog.Release, layout, deployment, view string, sidecars trust.TrustSnapshot) {
	if runtime.GOOS != "linux" {
		t.Skip("durable channel state requires Linux")
	}
	now := time.Now()
	signer := newTestChannelSigner(t, release.Repository, release.ScenarioID, now)
	expiry := now.Add(30 * time.Minute)
	deployment = strings.Replace(deployment, fmt.Sprintf(`"pinnedDigest":%q`, release.Digest),
		`"signedChannel":{"id":"stable","signerPolicyID":"approved"}`, 1)
	var spec api.MitigationDeployment
	if err := readJSON(strings.NewReader(deployment), &spec); err != nil {
		t.Fatal(err)
	}
	intentDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(channelTestJSON(t, spec.Spec)))
	var response atomic.Value
	fixed := func(status int, contentType string, raw []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = w.Write(raw)
		}
	}
	active := func(raw []byte) { response.Store(fixed(http.StatusOK, "application/json", raw)) }
	second := signer.sign(t, 2, release.Digest, expiry)
	active(second)
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/v1/channel" || req.URL.RawQuery != "channelId=stable" {
			t.Errorf("unexpected signed-channel fetch %s %s", req.Method, req.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response.Load().(http.HandlerFunc)(w, req)
	}))
	defer https.Close()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "channel-policy")
	caPath := filepath.Join(dir, "catalog-ca")
	testfixture.WriteFile(t, pinPath, signer.pins(t))
	testfixture.WriteFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw}))
	channelArgs := []string{"--channel-policy", pinPath, "--channel-state", state, "--channel-tenant", "qa", "--catalog-ca", caPath}
	args := append([]string{"preview", "--catalog", https.URL, "--scenario-id", release.ScenarioID, "--repository", release.Repository, "--layout", layout}, channelArgs...)
	for flag, data := range map[string][]byte{
		"deployment": []byte(deployment), "view": []byte(view), "policy": sidecars.Policy,
		"publisher": sidecars.Publisher, "attestation": sidecars.Attestation,
	} {
		path := filepath.Join(dir, flag)
		testfixture.WriteFile(t, path, data)
		args = append(args, "--"+flag, path)
	}
	preview := func() (planReport, error) {
		var out bytes.Buffer
		err := runContext(t.Context(), args, &out)
		var got planReport
		if err == nil {
			err = json.Unmarshal(out.Bytes(), &got)
		} else if out.Len() != 0 {
			t.Errorf("failed preview emitted a report: %s", out.Bytes())
		}
		return got, err
	}
	verified, err := trust.VerifyBundle(trust.BundleRef{Layout: layout, Repository: release.Repository, Digest: release.Digest}, sidecars)
	if err != nil {
		t.Fatal(err)
	}
	requireReady := func(seq string) {
		t.Helper()
		got, err := preview()
		until, validityErr := time.Parse(time.RFC3339Nano, got.ValidUntil)
		if err != nil || got.ReleaseDigest != release.Digest || got.ChannelSequence != seq || got.IntentDigest != intentDigest ||
			got.ActivationAuthorized || got.NodeState != "UNKNOWN" || validityErr != nil || until.After(verified.ValidUntil()) {
			t.Fatalf("signed preview: %+v %v", got, err)
		}
	}
	requireReject := func(want error) {
		t.Helper()
		if got, err := preview(); err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("unsafe preview: %+v %v", got, err)
		}
	}
	requireReject(os.ErrNotExist)
	if err := run([]string{"init-channel-state", "--channel-state", state}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	requireReady("2")
	t.Run("explicit trust changes during final HTTPS lookup", func(t *testing.T) {
		const listPath = "/apis/vetomesh.security.example/v1alpha1/namespaces/apps/mitigationdeployments"
		kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == listPath+"/audit":
				fmt.Fprint(w, deployment)
			case r.URL.Path == listPath && r.URL.Query().Get("watch") == "true":
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			case r.URL.Path == listPath:
				fmt.Fprintf(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":"list-rv"},"items":[%s]}`, deployment)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer kube.Close()
		ca, token := filepath.Join(dir, "kube-ca"), filepath.Join(dir, "kube-token")
		testfixture.WriteFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}))
		testfixture.WriteFile(t, token, []byte("fixture-token\n"))
		reconcileArgs := []string{"reconcile", "--kube-api", kube.URL, "--namespace", "apps", "--name", "audit", "--kube-ca", ca, "--kube-token", token}
		for i := 1; i < len(args); i += 2 {
			if args[i] != "--deployment" {
				reconcileArgs = append(reconcileArgs, args[i:i+2]...)
			}
		}
		for _, flag := range []struct {
			name string
			data []byte
		}{{"policy", sidecars.Policy}, {"publisher", sidecars.Publisher}, {"attestation", sidecars.Attestation}} {
			for _, mode := range []string{"preview", "reconcile"} {
				t.Run(mode+"/"+flag.name, func(t *testing.T) {
					var calls atomic.Int32
					path := filepath.Join(dir, flag.name)
					response.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if calls.Add(1) == 2 {
							if err := os.WriteFile(path, append(bytes.Clone(flag.data), '\n'), 0600); err != nil {
								t.Error(err)
								w.WriteHeader(http.StatusInternalServerError)
								return
							}
						}
						fixed(http.StatusOK, "application/json", second)(w, r)
					}))
					defer active(second)
					defer testfixture.WriteFile(t, path, flag.data)
					if mode == "preview" {
						var out bytes.Buffer
						err := runContext(t.Context(), args, &out)
						if err == nil || !strings.Contains(err.Error(), "release trust") || out.Len() != 0 || calls.Load() != 2 {
							t.Fatalf("preview admitted changed %s: requests=%d error=%v output=%s", flag.name, calls.Load(), err, out.Bytes())
						}
						return
					}
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					var outcome liveReport
					err := runContext(ctx, reconcileArgs, evidenceWriter(func(data []byte) (int, error) {
						var got liveReport
						if err := json.Unmarshal(data, &got); err != nil {
							return 0, err
						}
						if got.EvidenceState == "PREVIEW_READY" || got.EvidenceState == "PREVIEW_REJECTED" {
							outcome = got
							cancel()
						}
						return len(data), nil
					}))
					if err != nil || outcome.EvidenceState != "PREVIEW_REJECTED" || outcome.Reason != "preview_no_longer_current" || outcome.ReleaseDigest != "" || calls.Load() != 2 {
						t.Fatalf("reconcile admitted changed %s: report=%+v requests=%d error=%v", flag.name, outcome, calls.Load(), err)
					}
				})
			}
		}
	})
	t.Run("live candidate with signed intent", func(t *testing.T) {
		testLiveObservations(t, release, https.URL, layout, deployment, sidecars, channelArgs...)
	})
	t.Run("prepared target expires during final HTTPS lookup", func(t *testing.T) {
		var prepared operator.PreparedView
		if err := json.Unmarshal([]byte(view), &prepared); err != nil {
			t.Fatal(err)
		}
		viewPath := filepath.Join(dir, "view")
		expires := time.Now().Add(2 * time.Second)
		prepared.Target.ExpiresAt = expires
		testfixture.WriteFile(t, viewPath, channelTestJSON(t, prepared))
		defer testfixture.WriteFile(t, viewPath, []byte(view))
		var calls atomic.Int32
		response.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if calls.Add(1) == 2 {
				time.Sleep(time.Until(expires) + 10*time.Millisecond)
			}
			fixed(http.StatusOK, "application/json", second)(w, req)
		}))
		_, err := preview()
		if calls.Load() != 2 || !errors.Is(err, operator.ErrTargetNotReady) {
			t.Fatalf("final lookup crossed target expiry: calls=%d, error=%v", calls.Load(), err)
		}
	})
	foreign := signer
	foreign.scope.Channel = "foreign"
	for _, tt := range []struct {
		name  string
		media string
		body  []byte
	}{
		{"stale signed withdrawal", "application/json", signer.sign(t, 1, "", expiry)},
		{"conflicting equal-sequence withdrawal", "application/json", signer.sign(t, 2, "", expiry)},
		{"wrong-scope signed withdrawal", "application/json", foreign.sign(t, 3, "", expiry)},
		{"malformed signed response", "application/json", []byte(`{"payload":"bad"}`)},
		{"mislabeled signed response", "text/plain", foreign.sign(t, 3, "", expiry)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response.Store(fixed(http.StatusGone, tt.media, tt.body))
			if _, err := preview(); err == nil {
				t.Fatal("invalid withdrawal produced a ready preview")
			}
			active(second)
			if got, err := preview(); err != nil || got.ChannelSequence != "2" {
				t.Fatalf("invalid withdrawal poisoned the exact active retry: %+v %v", got, err)
			}
		})
	}
	active(signer.sign(t, 1, release.Digest, expiry))
	requireReject(channel.ErrSequence)
	active(append(append([]byte(nil), second...), '\n'))
	requireReject(channel.ErrSequence)
	response.Store(fixed(http.StatusGone, "text/plain", []byte("channel release was removed from the catalog\n")))
	requireReject(channel.ErrUnavailable)
	active(second)
	requireReject(channel.ErrSequence)

	third := signer.sign(t, 3, release.Digest, expiry)
	fourth := signer.sign(t, 4, release.Digest, expiry)
	firstArrived, resume := make(chan struct{}), make(chan struct{})
	var delayed atomic.Bool
	response.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if delayed.CompareAndSwap(false, true) {
			close(firstArrived)
			select {
			case <-resume:
			case <-req.Context().Done():
				return
			}
			fixed(http.StatusOK, "application/json", third)(w, req)
			return
		}
		fixed(http.StatusOK, "application/json", fourth)(w, req)
	}))
	old := make(chan error, 1)
	go func() { _, err := preview(); old <- err }()
	select {
	case <-firstArrived:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for delayed lookup")
	}
	requireReady("4")
	close(resume)
	if err := <-old; !errors.Is(err, channel.ErrSequence) {
		t.Fatalf("late signed response accepted after concurrent higher sequence: %v", err)
	}

	fifth := signer.sign(t, 5, release.Digest, expiry)
	withdrawn := signer.sign(t, 6, "", expiry)
	var count atomic.Int32
	response.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if count.Add(1) == 1 {
			fixed(http.StatusOK, "application/json", fifth)(w, req)
		} else {
			fixed(http.StatusGone, "application/json", withdrawn)(w, req)
		}
	}))
	requireReject(channel.ErrWithdrawn)
	active(fifth)
	requireReject(channel.ErrSequence)

	short := time.Now().Add(time.Second)
	seventh := signer.sign(t, 7, release.Digest, short)
	count.Store(0)
	response.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if count.Add(1) > 1 {
			time.Sleep(time.Until(short) + time.Millisecond)
		}
		fixed(http.StatusOK, "application/json", seventh)(w, req)
	}))
	requireReject(nil)
	otherDigest := "sha256:" + strings.Repeat("c", 64)
	active(signer.sign(t, 8, otherDigest, expiry))
	requireReject(nil)
	active(signer.sign(t, 9, release.Digest, expiry))
	requireReady("9")
	t.Run("signed report cannot outlive its target observation", func(t *testing.T) {
		var prepared operator.PreparedView
		if err := json.Unmarshal([]byte(view), &prepared); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "view")
		deadline := time.Now().Add(5 * time.Minute).UTC()
		prepared.Target.ExpiresAt = deadline
		testfixture.WriteFile(t, path, channelTestJSON(t, prepared))
		defer testfixture.WriteFile(t, path, []byte(view))
		got, err := preview()
		until, timeErr := time.Parse(time.RFC3339Nano, got.ValidUntil)
		if err != nil || timeErr != nil || until.After(deadline) || deadline.Sub(until) > 10*time.Millisecond {
			t.Fatalf("signed report did not use the target deadline: %+v %v", got, err)
		}
	})
	policy, err := signatures.ParseChannelPolicy(signer.pins(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("prepared preview precedes final checkpoint admission", func(t *testing.T) {
		local := t.TempDir()
		if err := os.Chmod(local, 0700); err != nil {
			t.Fatal(err)
		}
		if err := channel.Initialize(t.Context(), local, time.Now()); err != nil {
			t.Fatal(err)
		}
		opts := previewOptions{scenarioID: release.ScenarioID, channels: channelOptions{state: local, policy: pinPath}}
		first, err := opts.channels.store().Accept(t.Context(), signer.scope, second, policy, true)
		if err != nil {
			t.Fatal(err)
		}
		ref := trust.BundleRef{Layout: layout, Repository: release.Repository, Digest: release.Digest}
		selected := releaseSelection{ref: ref, channel: &channelRead{Resolution: first, policyDigest: sha256.Sum256(signer.pins(t))}}
		bundle, err := trust.VerifyBundle(ref, sidecars)
		if err != nil {
			t.Fatal(err)
		}
		var prepared operator.PreparedView
		if err := json.Unmarshal([]byte(view), &prepared); err != nil {
			t.Fatal(err)
		}
		if _, err := opts.channels.store().Accept(t.Context(), signer.scope, third, policy, true); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		expired := prepared
		expired.Target.ExpiresAt = time.Now().Add(-time.Second)
		if err := opts.publishPreparedPreview(t.Context(), &out, spec, expired, selected, bundle, releaseTrustSnapshot{TrustSnapshot: sidecars}); !errors.Is(err, operator.ErrTargetNotReady) || out.Len() != 0 {
			t.Fatalf("final checkpoint preceded prepare: %v %q", err, out.String())
		}
		if err := opts.publishPreparedPreview(t.Context(), &out, spec, prepared, selected, bundle, releaseTrustSnapshot{TrustSnapshot: sidecars}); !errors.Is(err, channel.ErrSequence) || out.Len() != 0 {
			t.Fatalf("superseded prepared preview was emitted: %v %q", err, out.String())
		}
	})
	t.Run("blocked stdout leaves the checkpoint available", func(t *testing.T) {
		channelExpiry := now.Add(10 * time.Minute)
		active(signer.sign(t, 10, release.Digest, channelExpiry))
		entered := make(chan []byte, 1)
		unblock := make(chan struct{})
		releaseWriter := sync.OnceFunc(func() { close(unblock) })
		defer releaseWriter()
		done := make(chan error, 1)
		go func() {
			done <- runContext(t.Context(), args, evidenceWriter(func(p []byte) (int, error) {
				entered <- bytes.Clone(p)
				<-unblock
				return len(p), nil
			}))
		}()
		var raw []byte
		select {
		case raw = <-entered:
		case err := <-done:
			t.Fatalf("preview exited before writing: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("preview did not reach stdout")
		}
		var got planReport
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		until, err := time.Parse(time.RFC3339Nano, got.ValidUntil)
		if err != nil || got.ChannelSequence != "10" || until.After(channelExpiry) || channelExpiry.Sub(until) > 10*time.Millisecond {
			t.Fatalf("preview must advertise the earliest channel deadline: %+v %v", got, err)
		}
		state := channel.State{Path: state, Now: time.Now}
		if _, err := state.Accept(t.Context(), signer.scope, signer.sign(t, 11, release.Digest, expiry), policy, true); err != nil {
			t.Fatalf("checkpoint could not advance during blocked stdout: %v", err)
		}
		releaseWriter()
		if err := <-done; err != nil {
			t.Fatalf("preview failed after releasing stdout: %v", err)
		}
	})
	rotated := newTestChannelSigner(t, release.Repository, release.ScenarioID, now)
	testfixture.WriteFile(t, pinPath, rotated.pins(t))
	requireReject(nil)
}
