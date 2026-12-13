package collector

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func compactFixture(t testing.TB, seq uint64, tenant string, data []byte) telemetry.Envelope {
	t.Helper()
	e, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream:   telemetry.Stream{TenantID: tenant, ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 7},
		Sequence: seq, Process: telemetry.Process{HostPID: 3, StartTimeNS: 99}, Fact: telemetry.DenyReturned, Native: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCompactBatchCommitsExactlyReplaysAndRejectsAtomicConflicts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const id = "compact-fixture"
	limits := CompactLimits{MaxRecords: 3, MaxBytes: 4 << 20}
	if _, err := OpenCompact(dir, id, limits); err == nil {
		t.Fatal("opening implicitly initialized")
	}
	if err := InitializeCompact(dir, id, limits); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, id); err == nil {
		t.Fatal("legacy store opened compact state")
	}
	s, err := OpenCompact(dir, id, limits)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte{0, 0xff, 1, 2}
	first := compactFixture(t, 1, "tenant-a", raw)
	second := compactFixture(t, 1, "tenant-b", raw)
	third := compactFixture(t, 2, "tenant-a", []byte("valid unrelated record"))
	conflict := compactFixture(t, 1, "tenant-a", []byte("changed bytes"))
	out, err := s.CommitBatch(t.Context(), []telemetry.Envelope{first, first, second})
	if err != nil || len(out) != 3 || out[0] != out[1] || out[0].EventID == out[2].EventID ||
		out[0].BoundaryID != id || out[0].Boundary != telemetry.FinalDestinationCommit {
		t.Fatalf("wrong exact proofs: %+v %v", out, err)
	}
	if p, err := s.CommitBatch(t.Context(), []telemetry.Envelope{third, conflict}); !errors.Is(err, telemetry.ErrConflict) || p != nil {
		t.Fatalf("partial success on conflict: %+v %v", p, err)
	}
	if _, _, err := s.Read(third.ID()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("conflicting group committed another member: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "collector.compact"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("incomplete record after the committed prefix")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenCompact(dir, id, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stored, recovered, err := s.Read(second.ID())
	if err != nil || recovered != out[2] || !bytes.Equal(stored.Source().Native, raw) ||
		stored.Source().Fact != telemetry.DenyReturned || stored.Source().Stream.TenantID != "tenant-b" {
		t.Fatalf("changed authoritative event/proof after reopen: %+v %+v %v", stored, recovered, err)
	}
	proofs, err := s.CommitBatch(t.Context(), []telemetry.Envelope{second, third})
	if err != nil || len(proofs) != 2 || proofs[0] != out[2] || proofs[1].EventID != third.ID() {
		t.Fatalf("duplicate/missing mixed commit did not converge: %+v %v", proofs, err)
	}
}

func openCompactFixture(t testing.TB, limits CompactLimits) (string, *CompactStore) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeCompact(dir, "compact-fixture", limits); err != nil {
		t.Fatal(err)
	}
	return dir, reopenCompactFixture(t, dir, limits)
}

func reopenCompactFixture(t testing.TB, dir string, limits CompactLimits) *CompactStore {
	t.Helper()
	s, err := OpenCompact(dir, "compact-fixture", limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestCompactCapacityPreservesReplayAndRejectsWholeGroup(t *testing.T) {
	cases := []struct {
		name   string
		limits CompactLimits
		size   int
	}{
		{"records", CompactLimits{MaxRecords: 2, MaxBytes: 4 << 20}, 1},
		{"bytes", CompactLimits{MaxRecords: 10, MaxBytes: 1 << 20}, 1 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, s := openCompactFixture(t, tc.limits)
			first := compactFixture(t, 1, "tenant", []byte("retained"))
			small := compactFixture(t, 2, "tenant", []byte("would fit alone"))
			large := compactFixture(t, 3, "tenant", make([]byte, tc.size))
			original, err := s.Commit(t.Context(), first)
			if err != nil {
				t.Fatal(err)
			}
			if p, err := s.CommitBatch(t.Context(), []telemetry.Envelope{small, first, large}); !errors.Is(err, ErrCompactCapacity) || p != nil {
				t.Fatalf("over-capacity group produced proofs: %+v %v", p, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = reopenCompactFixture(t, dir, tc.limits)
			for _, e := range []telemetry.Envelope{small, large} {
				if _, _, err := s.Read(e.ID()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("rejected event survived reopen: %v", err)
				}
			}
			if _, err := s.Commit(t.Context(), small); err != nil {
				t.Fatalf("smaller commit after rejection: %v", err)
			}
			if p, err := s.Commit(t.Context(), first); err != nil || p != original {
				t.Fatalf("changed proof after capacity rejection: %+v %v", p, err)
			}
		})
	}
}

func TestCompactFailedPublicationFencesAndRecoversCommittedPrefix(t *testing.T) {
	limits := CompactLimits{MaxRecords: 4, MaxBytes: 4 << 20}
	dir, s := openCompactFixture(t, limits)
	first := compactFixture(t, 1, "tenant", []byte("retained"))
	second := compactFixture(t, 2, "tenant", []byte("whole group"))
	third := compactFixture(t, 3, "tenant", []byte("whole group"))
	original, err := s.Commit(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pendingFile), []byte("interrupted staging"), 0600); err != nil {
		t.Fatal(err)
	}
	group := []telemetry.Envelope{second, third}
	if p, err := s.CommitBatch(t.Context(), group); !errors.Is(err, ErrCompactUncertain) || p != nil {
		t.Fatalf("failed publication produced proofs: %+v %v", p, err)
	}
	if p, err := s.Commit(t.Context(), first); !errors.Is(err, ErrCompactUncertain) || p != (telemetry.CommitProof{}) {
		t.Fatalf("fenced store accepted replay: %+v %v", p, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopenCompactFixture(t, dir, limits)
	if _, p, err := s.Read(first.ID()); err != nil || p != original {
		t.Fatalf("recovery altered the committed prefix: %+v %v", p, err)
	}
	for _, e := range group {
		if _, _, err := s.Read(e.ID()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unpublished group survived recovery: %v", err)
		}
	}
	if p, err := s.CommitBatch(t.Context(), group); err != nil || len(p) != 2 || p[0].EventID != second.ID() || p[1].EventID != third.ID() {
		t.Fatalf("recovery did not permit a complete retry: %+v %v", p, err)
	}
}

func TestCompactLostReplyReplaysCommittedGroup(t *testing.T) {
	limits := CompactLimits{MaxRecords: 2, MaxBytes: 4 << 20}
	dir, s := openCompactFixture(t, limits)
	first := compactFixture(t, 1, "tenant", []byte("first"))
	second := compactFixture(t, 2, "tenant", []byte("second"))
	group := []telemetry.Envelope{first, second}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.saveHook = func(state compactState) error {
		err := s.save(state)
		cancel()
		return err
	}
	if p, err := s.CommitBatch(ctx, group); !errors.Is(err, context.Canceled) || p != nil {
		t.Fatalf("lost reply exposed proofs: %+v %v", p, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopenCompactFixture(t, dir, limits)
	original := make([]telemetry.CommitProof, len(group))
	for i, e := range group {
		stored, p, err := s.Read(e.ID())
		if err != nil || stored.Digest() != e.Digest() || p.CommittedAt.IsZero() {
			t.Fatalf("unconfirmed event missing from the restored group: %+v %+v %v", stored, p, err)
		}
		original[i] = p
	}
	if p, err := s.CommitBatch(t.Context(), group); err != nil || len(p) != 2 || p[0] != original[0] || p[1] != original[1] {
		t.Fatalf("replay changed the original proofs: %+v %v", p, err)
	}
}

func TestCompactRejectsDamageToCommittedPrefix(t *testing.T) {
	limits := CompactLimits{MaxRecords: 2, MaxBytes: 4 << 20}
	dir, s := openCompactFixture(t, limits)
	e := compactFixture(t, 1, "tenant", []byte("retained"))
	if _, err := s.Commit(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, compactLogFile), 1); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenCompact(dir, "compact-fixture", limits); err == nil {
		reopened.Close()
		t.Fatal("reopened a store whose committed prefix is torn")
	}
}
