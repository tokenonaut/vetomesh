package collector_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestReceiptSurvivesReopenAndRejectsChangedSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const name = "lab-receiver-01"
	if err := collector.Initialize(dir, name); err != nil {
		t.Fatal(err)
	}
	stream := telemetry.Stream{TenantID: "lab", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "reader", Epoch: 1}
	payload := []byte("{ \"value\": \"fixture\" }\n")
	env, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: 1, Fact: telemetry.Matched, Native: payload})
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(e telemetry.Envelope) (telemetry.Receipt, error) {
		s, err := collector.Open(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		c, err := telemetry.NewCollector(s, telemetry.FinalDestinationCommit, name)
		if err != nil {
			t.Fatal(err)
		}
		return c.Ingest(t.Context(), telemetry.PeerBinding(stream), e)
	}
	first, err := deliver(env)
	if err != nil || first.Fact != "RECEIVED_DURABLY" || first.EventID != env.ID() || first.Digest != env.Digest() || first.BoundaryID != name || first.Boundary != telemetry.FinalDestinationCommit {
		t.Fatalf("first: %+v %v", first, err)
	}
	second, err := deliver(env)
	if err != nil || first != second {
		t.Fatalf("replay: %+v %v", second, err)
	}
	changed := env.Source()
	changed.Native = []byte("different")
	e, err := telemetry.BuildEnvelope(changed)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := deliver(e); !errors.Is(err, telemetry.ErrConflict) || receipt.Fact != "" {
		t.Fatalf("conflict: %+v %v", receipt, err)
	}
	s, err := collector.Open(dir, name)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stored, proof, err := s.Read(env.ID())
	if err != nil || proof != first.CommitProof || !bytes.Equal(stored.Source().Native, payload) {
		t.Fatalf("stored mismatch: %+v %v", proof, err)
	}
}

func TestStoreFailureWithholdsProofAndRestartRecovers(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(dir, "receiver"); err != nil {
		t.Fatal(err)
	}
	if s, err := collector.Open(dir, "other"); err == nil {
		s.Close()
		t.Fatal("opened wrong destination")
	}
	open := func() *collector.Store {
		t.Helper()
		s, err := collector.Open(dir, "receiver")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	defer s.Close()
	if other, err := collector.Open(dir, "receiver"); err == nil {
		other.Close()
		t.Fatal("accepted simultaneous writer")
	}
	stream := telemetry.Stream{TenantID: "lab", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "reader", Epoch: 1}
	e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: 1, Fact: telemetry.Matched, Native: []byte("original")})
	if err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, ".collector-pending")
	if err := os.WriteFile(pending, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Commit(t.Context(), e); err == nil || p != (telemetry.CommitProof{}) {
		t.Fatal("acknowledged failed publication")
	}
	if _, err := s.Commit(t.Context(), e); !errors.Is(err, os.ErrClosed) {
		t.Fatal("writer not fenced", err)
	}
	s = open()
	defer s.Close()
	p, err := s.Commit(t.Context(), e)
	if err != nil || p.EventID != e.ID() {
		t.Fatal("failed to retry after restart", err)
	}
	if err := os.WriteFile(filepath.Join(dir, e.ID()+".event"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Commit(t.Context(), e); err == nil || p != (telemetry.CommitProof{}) {
		t.Fatal("acknowledged damaged record")
	}
}
