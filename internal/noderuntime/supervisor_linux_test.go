package noderuntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

func TestBindingSupervisorPersistsExactGrantBeforeSubmissionAndRecoversLostReply(t *testing.T) {
	f := newAgentFixture(t)
	var busy atomic.Bool
	var review atomic.Int32
	var original atomic.Pointer[[]byte]
	var firstOffer []byte
	configured := supervisorFixture(t, f, nil, func(wire []byte) []byte {
		var offer BindingOffer
		if json.Unmarshal(wire, &offer) != nil || offer.BindingResourceVersion != "21" || offer.Selection.UID != fixtureBinding || offer.LocalPlanDigest == offer.Selection.Spec.PlanDigest {
			t.Error("invalid approval offer")
			return nil
		}
		if review.Add(1) == 1 {
			firstOffer = bytes.Clone(wire)
			return []byte("WAIT")
		}
		if !bytes.Equal(wire, firstOffer) {
			t.Error("approval offer changed while waiting")
			return nil
		}
		g := f.grant("activate")
		g.BindingSelectionDigest = offer.BindingSelectionDigest
		g.BindingResourceVersion = offer.BindingResourceVersion
		g.Operation.TransactionID = offer.TransactionID
		g.Operation.IdempotencyKey = offer.IdempotencyKey
		req := signed(t, g, f.primary)
		wire, err := json.Marshal(req)
		if err != nil {
			t.Error(err)
			return nil
		}
		wire = append(wire, '\n')
		original.Store(&wire)
		return wire
	})
	statePath := t.TempDir()
	state := newTestSupervisorState(t, statePath, f.a.cfg)
	defer state.Close()
	f.raw.prewrite = func() {
		if raw, err := os.ReadFile(filepath.Join(statePath, state.slot)); err != nil || !bytes.Equal(raw, *original.Load()) {
			t.Error("original signed bytes were not persisted before broker write", err)
		}
		busy.Store(true)
	}
	s := bindingSupervisor{agent: f.a, peers: configured, state: state}
	if got := s.step(t.Context()); got.Status != "WAITING_FOR_APPROVAL" || f.submissions.Load() != 0 {
		t.Fatal(got, f.submissions.Load())
	}
	f.dropResponse.Store(true)
	if got := s.step(t.Context()); got.Dispatch != "SUBMISSION_ATTEMPTED" || got.Status != "BROKER_OUTCOME_UNKNOWN" || f.submissions.Load() != 1 || !busy.Load() {
		t.Fatal(got, f.submissions.Load())
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.b.store.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := journal.OpenDurable(f.dir, fixtureBinding)
	if err != nil {
		t.Fatal(err)
	}
	f.b.store = d
	f.b.plan = nil
	f.mu.Lock()
	f.rv = "22"
	f.mu.Unlock()
	reopened := newTestSupervisorState(t, statePath, f.a.cfg)
	defer reopened.Close()
	s = bindingSupervisor{agent: f.a, peers: configured, state: reopened}
	if got := s.step(t.Context()); got.Dispatch != "READ_ONLY" || got.Handle != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" || f.submissions.Load() != 1 || review.Load() != 2 {
		t.Fatal(got, f.submissions.Load(), review.Load())
	}
	if b, e := reopened.read(); e != nil || !bytes.Equal(b, *original.Load()) {
		t.Fatal("original grant did not survive restart", e)
	}
	recovery := f.grant("suppress")
	recovery.NextEpoch = 1
	*recovery.Operation.ExpectedGeneration = 1
	if _, err := f.b.execute(t.Context(), signed(t, recovery, f.recovery), true, nil); err != nil {
		t.Fatal(err)
	}
	if got := s.step(t.Context()); got.Status != "RECOVERY_SUPPRESSED" || got.Dispatch != "READ_ONLY" || f.submissions.Load() != 1 || review.Load() != 2 {
		t.Fatal(got, f.submissions.Load(), review.Load())
	}
}

func TestBindingSupervisorWithholdsNegativeSourceAndStaleApproval(t *testing.T) {
	for _, negative := range []string{"source", "approval"} {
		t.Run(negative, func(t *testing.T) {
			f := newAgentFixture(t)
			var reviews atomic.Int32
			peers := supervisorFixture(t, f, func(kind string) bool { return negative != "source" || kind != "VMC1" }, func(wire []byte) []byte {
				reviews.Add(1)
				var offer BindingOffer
				if err := json.Unmarshal(wire, &offer); err != nil {
					t.Error(err)
					return nil
				}
				g := f.grant("activate")
				g.BindingSelectionDigest = offer.BindingSelectionDigest
				g.BindingResourceVersion = "20"
				g.Operation.TransactionID = offer.TransactionID
				g.Operation.IdempotencyKey = offer.IdempotencyKey
				b, err := json.Marshal(signed(t, g, f.primary))
				if err != nil {
					t.Error(err)
				}
				return b
			})
			state := newTestSupervisorState(t, t.TempDir(), f.a.cfg)
			defer state.Close()
			s := bindingSupervisor{agent: f.a, peers: peers, state: state}
			status, count := "SOURCE_UNAVAILABLE", int32(0)
			if negative == "approval" {
				status, count = "GRANT_REJECTED", 1
			}
			if got := s.step(t.Context()); got.Status != status || got.Dispatch != "WITHHELD" || f.submissions.Load() != 0 || reviews.Load() != count {
				t.Fatal(got, f.submissions.Load(), reviews.Load())
			}
			if raw, err := state.read(); err != nil || len(raw) != 0 {
				t.Fatal("withheld request persisted", err)
			}
		})
	}
}

func TestBindingSupervisorCancellationAndPeerAuthentication(t *testing.T) {
	received := make(chan struct{}, 1)
	path := listenAgentFixture(t, func(c *net.UnixConn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := packet(c); err == nil {
			received <- struct{}{}
			_, _ = packet(c)
		}
	})
	peer := localSupervisorPeer{path: path, uid: uint32(os.Getuid()) + 1}
	if _, err := peer.exchange(t.Context(), []byte("offer")); err == nil {
		t.Fatal("accepted wrong peer uid")
	}
	select {
	case <-received:
		t.Fatal("sent offer to wrong peer")
	default:
	}
	peer.uid--
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := peer.exchange(ctx, []byte("offer"))
		done <- err
	}()
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not receive offer")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected reply")
		}
	case <-time.After(time.Second):
		t.Fatal("approval socket did not stop on cancellation")
	}
}

func TestBindingSupervisorHoldsOnChangesDuringApproval(t *testing.T) {
	for _, change := range []string{"binding", "trust", "source"} {
		t.Run(change, func(t *testing.T) {
			f := newAgentFixture(t)
			var trusted atomic.Bool
			trusted.Store(true)
			f.a.current = trusted.Load
			var reviews atomic.Int32
			peers := supervisorFixture(t, f, nil, func(_ []byte) []byte {
				reviews.Add(1)
				return []byte("WAIT")
			})
			state := newTestSupervisorState(t, t.TempDir(), f.a.cfg)
			defer state.Close()
			s := bindingSupervisor{agent: f.a, peers: peers, state: state}
			if got := s.step(t.Context()); got.Status != "WAITING_FOR_APPROVAL" {
				t.Fatal(got)
			}
			switch change {
			case "binding":
				f.mu.Lock()
				f.uid = "11111111-2222-4333-8444-555555555555"
				f.mu.Unlock()
			case "trust":
				trusted.Store(false)
			case "source":
				f.b.mu.Lock()
				f.b.retirePlan()
				f.b.mu.Unlock()
			}
			if got := s.step(t.Context()); got.Status != "BINDING_OR_SOURCE_CHANGED" || got.Dispatch != "WITHHELD" || f.submissions.Load() != 0 || reviews.Load() != 1 {
				t.Fatal(got, f.submissions.Load(), reviews.Load())
			}
		})
	}
}

func TestBindingSupervisorLoopReportsWaitingAndStops(t *testing.T) {
	f := newAgentFixture(t)
	peers := supervisorFixture(t, f, nil, func(_ []byte) []byte { return []byte("WAIT") })
	state := newTestSupervisorState(t, t.TempDir(), f.a.cfg)
	defer state.Close()
	s := bindingSupervisor{agent: f.a, peers: peers, state: state}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, out := io.Pipe()
	defer r.Close()
	done := make(chan error, 1)
	go func() {
		defer out.Close()
		done <- s.run(ctx, out)
	}()
	var status BindingAgentResult
	if err := json.NewDecoder(r).Decode(&status); err != nil || status.Status != "WAITING_FOR_APPROVAL" || status.Offer != nil || status.Gap != nil {
		t.Fatal(status, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("supervisor did not interrupt retry timer on cancellation")
	}
}

func TestBindingSupervisorRoleAndStorageBoundaries(t *testing.T) {
	for _, raw := range []string{
		`{"Version":"v1alpha1","SupervisorUID":0,"BindingProducerUID":2,"CapabilityProducerUID":3,"ApprovalUID":4}`,
		`{"Version":"v1alpha1","SupervisorUID":1,"BindingProducerUID":2,"CapabilityProducerUID":2,"ApprovalUID":4}`,
		`{"Version":"v1alpha1","SupervisorUID":1,"BindingProducerUID":2,"CapabilityProducerUID":3}`,
		`{"Version":"v1alpha1","SupervisorUID":1,"BindingProducerUID":2,"CapabilityProducerUID":3,"ApprovalUID":4,"Socket":"other"}`,
	} {
		if _, err := decodeSupervisorConfig([]byte(raw)); err == nil {
			t.Fatal("accepted unsafe roles", raw)
		}
	}
	if _, err := decodeSupervisorConfig([]byte(`{"Version":"v1alpha1","SupervisorUID":1,"BindingProducerUID":2,"CapabilityProducerUID":3,"ApprovalUID":4}`)); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := BindingAgentConfig{BindingUID: fixtureBinding, DesiredGeneration: 1}
	s := newTestSupervisorState(t, dir, cfg)
	defer s.Close()
	if second, err := openSupervisorState(dir, cfg); err == nil {
		second.Close()
		t.Fatal("concurrent supervisor opened the same slot")
	}
	if err := os.WriteFile(filepath.Join(dir, s.slot+".pending"), []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := s.read(); err != nil || len(raw) != 0 {
		t.Fatal("an incomplete stage cannot authorize readback", err)
	}
	if err := s.save([]byte("signed request")); err != nil {
		t.Fatal(err)
	}
	if err := s.save([]byte("replacement")); err == nil {
		t.Fatal("replaced original grant")
	}
	if err := os.Remove(filepath.Join(dir, s.slot)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(); err == nil {
		t.Fatal("forgot already observed original grant")
	}
}

func TestBindingSupervisorExplicitReenrollmentPreservesOriginalSlot(t *testing.T) {
	f := newAgentFixture(t)
	g := f.offered(t)
	req := signed(t, g, f.primary)
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first := f.a.cfg
	state := newTestSupervisorState(t, dir, first)
	if err := state.save(raw); err != nil {
		t.Fatal(err)
	}
	s := bindingSupervisor{agent: f.a, state: state}
	if got := s.step(t.Context()); got.Status != "OWNED_OBSERVATION_PRESENT" || got.Dispatch != "SUBMISSION_ATTEMPTED" || f.submissions.Load() != 1 {
		t.Fatal(got, f.submissions.Load())
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	rotated := first
	rotated.Token = "rotated-read-credential"
	same := newTestSupervisorState(t, dir, rotated)
	if v, err := same.read(); err != nil || !bytes.Equal(v, raw) {
		t.Fatal("credential rotation changed the grant slot", err)
	}
	if err := same.Close(); err != nil {
		t.Fatal(err)
	}
	next := first
	next.BindingGeneration++
	next.DesiredGeneration++
	gen := domain.UInt64(1)
	next.JournalGeneration = &gen
	f.b.mu.Lock()
	f.mu.Lock()
	f.a.cfg, f.rv = next, "22"
	f.p.data.IntentRevision = next.DesiredGeneration
	f.p.data.IntentDigest = sum([]byte("new generation intent"))
	f.p.data.PlanDigest = sum([]byte("new generation local plan"))
	f.mu.Unlock()
	f.b.mu.Unlock()
	second := newTestSupervisorState(t, dir, next)
	defer second.Close()
	peers := supervisorFixture(t, f, nil, func(wire []byte) []byte {
		var offer BindingOffer
		if err := json.Unmarshal(wire, &offer); err != nil || offer.Selection.DesiredGeneration != next.DesiredGeneration || offer.TransactionID == g.Operation.TransactionID {
			t.Error("new independent offer does not match enrolled generation", err)
			return nil
		}
		return []byte("WAIT")
	})
	s = bindingSupervisor{agent: f.a, state: second, peers: peers}
	if got := s.step(t.Context()); got.Status != "WAITING_FOR_APPROVAL" || got.Dispatch != "WITHHELD" || f.submissions.Load() != 1 {
		t.Fatal(got, f.submissions.Load())
	}
	if second.slot == state.slot {
		t.Fatal("new enrollment reused prior generation's slot")
	}
	if v, err := os.ReadFile(filepath.Join(dir, state.slot)); err != nil || !bytes.Equal(v, raw) {
		t.Fatal("re-enrollment changed original signed bytes", err)
	}
}

func newTestSupervisorState(t *testing.T, path string, cfg BindingAgentConfig) *supervisorState {
	t.Helper()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := openSupervisorState(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func supervisorFixture(t *testing.T, f *agentFixture, publish func(string) bool, review func([]byte) []byte) supervisorPeers {
	t.Helper()
	uid := uint32(os.Getuid())
	producer := func(kind string) localSupervisorPeer {
		return localSupervisorPeer{uid: uid, path: listenAgentFixture(t, func(c *net.UnixConn) {
			serveProducerChallenge(t.Context(), c, uid, func() bool { return true }, func(_ context.Context, wire []byte) error {
				var ch observation.NodeChallenge
				if json.Unmarshal(wire, &ch) != nil || ch.Kind != kind || ch.IntentRevision != f.a.cfg.DesiredGeneration {
					t.Error("producer received wrong challenge")
					return errDenied
				}
				if publish != nil && !publish(kind) {
					return errDenied
				}
				return nil
			})
		})}
	}
	return supervisorPeers{binding: producer("VMR2"), capability: producer("VMC1"), approval: localSupervisorPeer{uid: uid, path: listenAgentFixture(t, func(c *net.UnixConn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if wire, err := packet(c); err == nil {
			if result := review(wire); len(result) != 0 {
				_, _ = c.Write(result)
			}
		}
	})}}
}
