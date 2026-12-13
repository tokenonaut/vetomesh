package telemetry_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

var stream = telemetry.Stream{TenantID: "team", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}

func source(seq uint64, payload string) telemetry.Observation {
	return telemetry.Observation{Stream: stream, Sequence: seq, Fact: telemetry.DenyReturned, Native: []byte(payload)}
}

func TestEventIdentityIsStableAndDistinctAcrossLifetimes(t *testing.T) {
	obs := source(1, "native")
	obs.Process = telemetry.Process{HostPID: 42, StartTimeNS: 100}
	a, err := telemetry.BuildEnvelope(obs)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := telemetry.BuildEnvelope(obs)
	if err != nil || a.ID() != copy.ID() || a.ProcessID() != copy.ProcessID() {
		t.Fatal("the same source did not retain its IDs")
	}
	if len(a.ID()) != 36 || len(a.ProcessID()) != 36 {
		t.Fatal("missing or malformed ID")
	}
	obs.Process.StartTimeNS++
	reuse, _ := telemetry.BuildEnvelope(obs)
	if a.ProcessID() == reuse.ProcessID() {
		t.Fatal("PID reuse must not inherit process identity")
	}
	if a.ID() != reuse.ID() || a.Digest() == reuse.Digest() {
		t.Fatal("same stream position with changed source data must be detectably conflicting")
	}
	obs.Stream.BootID = "another-boot"
	reboot, _ := telemetry.BuildEnvelope(obs)
	if a.ID() == reboot.ID() || reuse.ProcessID() == reboot.ProcessID() {
		t.Fatal("boot change must make identities distinct")
	}
	obs.Native[0] = 'X'
	untrusted := a.Source()
	untrusted.Native[0] = 'Y'
	if !bytes.Equal(a.Source().Native, []byte("native")) || a.Source().Fact != telemetry.DenyReturned {
		t.Fatal("source mutated after construction")
	}
}

func TestQueueReportsOverflowWithoutRemovingOldEvents(t *testing.T) {
	q, err := telemetry.NewQueue(1, telemetry.MaxNativeBytes)
	if err != nil {
		t.Fatal(err)
	}
	for i, seq := range []uint64{5, 6} {
		e, _ := telemetry.BuildEnvelope(source(seq, "native"))
		gap, err := q.Push(e)
		if i == 0 && (err != nil || gap != nil) {
			t.Fatalf("first push: %v %v", gap, err)
		}
		if i == 1 && (!errors.Is(err, telemetry.ErrQueueFull) || gap == nil || gap.Sequence != 6 || gap.Stream != stream || gap.Reason != telemetry.BufferOverflow) {
			t.Fatalf("missing precise loss: %v %v", gap, err)
		}
	}
	e, ok := q.Pop()
	if !ok || e.Source().Sequence != 5 {
		t.Fatal("overflow silently evicted a queued event")
	}
	if _, ok := q.Pop(); ok {
		t.Fatal("discarded event was not queued")
	}
}

type memoryContract struct {
	values  map[string][32]byte
	calls   int
	fail    bool
	invalid bool
}

func (s *memoryContract) Commit(_ context.Context, e telemetry.Envelope) (telemetry.CommitProof, error) {
	s.calls++
	if s.fail {
		return telemetry.CommitProof{}, errors.New("persistence unavailable")
	}
	if prev, ok := s.values[e.ID()]; ok && prev != e.Digest() {
		return telemetry.CommitProof{}, telemetry.ErrConflict
	}
	s.values[e.ID()] = e.Digest()
	p := telemetry.CommitProof{EventID: e.ID(), Digest: e.Digest(), Boundary: telemetry.LocalWALFsync, BoundaryID: "test-commit", AckID: "same-position", CommittedAt: time.Unix(1, 0).UTC()}
	if s.invalid {
		p.Boundary = telemetry.ReplicatedQuorumCommit
	}
	return p, nil
}

func TestCollectorAuthenticatesAndSeparatesCommitFromSourceFact(t *testing.T) {
	store := &memoryContract{values: map[string][32]byte{}}
	c, err := telemetry.NewCollector(store, telemetry.LocalWALFsync, "test-commit")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := telemetry.BuildEnvelope(source(1, "native"))
	changed, _ := telemetry.BuildEnvelope(source(1, "changed"))
	peer := telemetry.PeerBinding(stream)
	peer.TenantID = "other-team"
	if _, err := c.Ingest(context.Background(), peer, a); !errors.Is(err, telemetry.ErrUnauthenticated) || store.calls != 0 {
		t.Fatal("identity mismatch reached persistence")
	}
	peer = telemetry.PeerBinding(stream)
	store.fail = true
	if r, err := c.Ingest(context.Background(), peer, a); err == nil || r.Fact != "" {
		t.Fatal("failed persistence produced receipt")
	}
	store.fail = false
	store.invalid = true
	if r, err := c.Ingest(context.Background(), peer, a); !errors.Is(err, telemetry.ErrBadCommitProof) || r.Fact != "" {
		t.Fatal("wrong-boundary proof produced receipt")
	}
	store.invalid = false
	r, err := c.Ingest(context.Background(), peer, a)
	r2, err2 := c.Ingest(context.Background(), peer, a)
	if err != nil || err2 != nil || r != r2 || r.EventID != a.ID() || r.Fact != telemetry.ReceivedDurably {
		t.Fatalf("valid exact retry receipt: %v, %v, %v, %v", r, err, r2, err2)
	}
	if a.Source().Fact != telemetry.DenyReturned {
		t.Fatal("delivery acknowledgement changed source verdict")
	}
	if r, err := c.Ingest(context.Background(), peer, changed); !errors.Is(err, telemetry.ErrConflict) || r.Fact != "" {
		t.Fatal("conflicting payload got acknowledged")
	}
}

func TestUnboundedOrUnrecognizedNativeEvidenceIsRejected(t *testing.T) {
	for _, o := range []telemetry.Observation{
		source(1, strings.Repeat("x", telemetry.MaxNativeBytes+1)),
		{Stream: stream, Sequence: 1, Fact: telemetry.ObservedFact("RECEIVED_DURABLY"), Native: []byte("native")},
	} {
		if _, err := telemetry.BuildEnvelope(o); !errors.Is(err, telemetry.ErrInvalidObservation) {
			t.Fatal("expected invalid observation")
		}
	}
}
