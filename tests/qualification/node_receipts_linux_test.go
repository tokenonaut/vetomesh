package qualification_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

type commitFixture func(context.Context, telemetry.Envelope) (telemetry.CommitProof, error)

func (f commitFixture) Commit(ctx context.Context, e telemetry.Envelope) (telemetry.CommitProof, error) {
	return f(ctx, e)
}

func TestQualificationDurableEventsDoNotTransferOperationCoverage(t *testing.T) {
	ctx := t.Context()
	const destination = "fixture-destination"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(dir, destination); err != nil {
		t.Fatal(err)
	}
	store, err := collector.Open(dir, destination)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ingest := func(s telemetry.Store) *telemetry.Collector {
		t.Helper()
		c, err := telemetry.NewCollector(s, telemetry.FinalDestinationCommit, destination)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := ingest(store)
	oldPeer := telemetry.PeerBinding{
		TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "old-boot", AgentInstanceID: "producer", Epoch: 1,
	}
	observation := telemetry.Observation{
		Stream: telemetry.Stream(oldPeer), Process: telemetry.Process{HostPID: 24, StartTimeNS: 13},
		Native: []byte(`{"workloadName":"sentinel","podUID":"old-pod","containerID":"old-container"}`),
	}
	var denied telemetry.Envelope
	var commit telemetry.Receipt
	for i, fact := range []telemetry.ObservedFact{telemetry.Matched, telemetry.DenyReturned, telemetry.OperationDenied} {
		observation.Sequence, observation.Fact = uint64(i+1), fact
		e, err := telemetry.BuildEnvelope(observation)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := c.Ingest(ctx, oldPeer, e)
		if err != nil || receipt.Fact != telemetry.ReceivedDurably || receipt.EventID != e.ID() ||
			receipt.Boundary != telemetry.FinalDestinationCommit || receipt.BoundaryID != destination {
			t.Fatalf("ingest %s = %+v, %v", fact, receipt, err)
		}
		persisted, proof, err := store.Read(receipt.EventID)
		source := persisted.Source()
		if err != nil || proof != receipt.CommitProof || source.Fact != fact || source.Stream != observation.Stream || string(source.Native) != string(observation.Native) {
			t.Fatalf("stored %s = %+v, %+v, %v", fact, source, proof, err)
		}
		if fact == telemetry.OperationDenied {
			denied, commit = e, receipt
		}
	}
	observation.Fact = telemetry.ReceivedDurably
	if _, err := telemetry.BuildEnvelope(observation); !errors.Is(err, telemetry.ErrInvalidObservation) {
		t.Fatalf("delivery metadata admitted as a source fact: %v", err)
	}
	newBoot, otherNode := oldPeer, oldPeer
	newBoot.BootID, otherNode.NodeUID = "new-boot", "other-node"
	for _, peer := range []telemetry.PeerBinding{newBoot, otherNode} {
		if receipt, err := c.Ingest(ctx, peer, denied); !errors.Is(err, telemetry.ErrUnauthenticated) || receipt != (telemetry.Receipt{}) {
			t.Fatalf("old event replay from peer %+v = %+v, %v", peer, receipt, err)
		}
	}
	if receipt, err := c.Ingest(ctx, oldPeer, denied); err != nil || receipt != commit {
		t.Fatalf("exact replay = %+v, %v; want original receipt %+v", receipt, err, commit)
	}
	badProof := commit.CommitProof
	badProof.Digest = [32]byte{}
	mismatch := ingest(commitFixture(func(context.Context, telemetry.Envelope) (telemetry.CommitProof, error) {
		return badProof, nil
	}))
	if receipt, err := mismatch.Ingest(ctx, oldPeer, denied); !errors.Is(err, telemetry.ErrBadCommitProof) || receipt != (telemetry.Receipt{}) {
		t.Fatalf("mismatched persistence proof = %+v, %v", receipt, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if receipt, err := c.Ingest(ctx, oldPeer, denied); !errors.Is(err, os.ErrClosed) || receipt != (telemetry.Receipt{}) {
		t.Fatalf("unavailable persistence = %+v, %v", receipt, err)
	}

	// Prepared roster phases for the same display name, independent of delivery.
	old := inventory.WorkloadKey("cluster", "node", "old-boot", "old-pod", "old-container")
	replacement := inventory.WorkloadKey("cluster", "node", "old-boot", "new-pod", "new-container")
	rebooted := inventory.WorkloadKey("cluster", "node", "new-boot", "new-pod", "new-container")
	hooks := []string{"fixture-hook"}
	roster, in, oldStatus := nodeRoster(t, "initial", old, hooks)
	assertNodeCoverage(t, roster, in, old, 1, inventory.GapMissingOperation)
	in.Operations = []inventory.OperationStatus{oldStatus}
	assertNodeCoverage(t, roster, in, old, 1, "")

	roster, in, replacementStatus := nodeRoster(t, "replacement", replacement, hooks)
	in.Operations = []inventory.OperationStatus{oldStatus}
	assertNodeCoverage(t, roster, in, replacement, 1, inventory.GapMissingOperation)
	in.Operations = []inventory.OperationStatus{replacementStatus}
	assertNodeCoverage(t, roster, in, replacement, 1, "")

	roster, in, rebootedStatus := nodeRoster(t, "reboot", rebooted, hooks)
	in.Operations = []inventory.OperationStatus{replacementStatus}
	assertNodeCoverage(t, roster, in, rebooted, 1, inventory.GapMissingOperation)
	in.Operations = []inventory.OperationStatus{rebootedStatus}
	in.Now = leaseEnds - 1
	assertNodeCoverage(t, roster, in, rebooted, 1, "")
	in.Now = leaseEnds
	assertNodeCoverage(t, roster, in, rebooted, 1, inventory.GapInvalidOperation)
}
