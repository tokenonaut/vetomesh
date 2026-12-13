package telemetry_test

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
)

func healthyCorpus(t *testing.T, total int) (telemetry.Stream, []telemetry.Envelope) {
	t.Helper()
	raw, err := os.ReadFile("../exporters/testdata/native.json")
	if err != nil {
		t.Fatal(err)
	}
	var native pb.NativeEnvelope
	if err := plugin.UnmarshalJSON(raw, &native); err != nil {
		t.Fatal(err)
	}
	node := native.GetNode()
	stream := telemetry.Stream{TenantID: native.GetTenantId(), ClusterUID: node.GetClusterUid(), NodeUID: node.GetNodeUid(),
		BootID: node.GetBootId(), AgentInstanceID: native.GetAgentInstanceId(), Epoch: 1}
	native.Delivery.Gaps = nil
	*native.Delivery.LossCounters.SourceLossTotal = 0
	events := make([]telemetry.Envelope, total)
	for i := range events {
		source := telemetry.Observation{Stream: stream, Sequence: uint64(i + 1), Fact: telemetry.Matched, Native: []byte("identity")}
		id, err := telemetry.BuildEnvelope(source)
		if err != nil {
			t.Fatal(err)
		}
		eventID := id.ID()
		native.EventId, native.Sequence = &eventID, &source.Sequence
		source.Native, err = plugin.MarshalJSON(&native)
		if err != nil {
			t.Fatal(err)
		}
		for len(source.Native) < 1024 {
			source.Native = append(source.Native, ' ')
		}
		events[i], err = telemetry.BuildEnvelope(source)
		if err != nil {
			t.Fatal(err)
		}
		ref := exporters.Reference(source.Native, "json")
		if _, err := exporters.CollectorNative(events[i], "json", ref.Digest); err != nil {
			t.Fatal(err)
		}
	}
	return stream, events
}

// Run on a named filesystem. The fixture measures through the authenticated
// HTTP receiver and reopens its final store to compare every original digest.
func TestHealthyCompactDeliveryProfile(t *testing.T) {
	if os.Getenv("VETOMESH_MEASURE_HEALTHY_DELIVERY") != "1" {
		t.Skip("set VETOMESH_MEASURE_HEALTHY_DELIVERY=1 for the paced storage profile")
	}
	const total, group, perSecond = 10_000, 50, 500
	cfg := testSpoolConfig()
	stream, events := healthyCorpus(t, total)
	cfg.Stream = stream
	cfg.DestinationID, cfg.Boundary = "healthy-sink", telemetry.FinalDestinationCommit
	cfg.MaxRecords, cfg.MaxBytes = total, 4<<30
	spoolDir, sinkDir := privateSpoolDir(t), privateSpoolDir(t)
	if err := telemetry.InitializeSpool(spoolDir, cfg); err != nil {
		t.Fatal(err)
	}
	spool, err := telemetry.OpenSpool(spoolDir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	limits := collector.CompactLimits{MaxRecords: total, MaxBytes: 4 << 30}
	if err := collector.InitializeCompact(sinkDir, cfg.DestinationID, limits); err != nil {
		t.Fatal(err)
	}
	store, err := collector.OpenCompact(sinkDir, cfg.DestinationID, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	client, closeClient := benchmarkCollectorClient(t, store, cfg, true, nil)
	defer closeClient()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	started := time.Now()
	beforeAppend := make([]time.Time, total)
	afterReceipt := make([]time.Time, total)
	done := make(chan error, 1)
	go func() {
		var count int
		for count < total {
			result, err := spool.Deliver(ctx, client, telemetry.MaxSpoolBatch)
			now := time.Now()
			if err != nil {
				done <- err
				return
			}
			if result.Verified != result.Attempted || int(result.Checkpoint) != count+result.Verified {
				done <- fmt.Errorf("invalid receipt checkpoint %d after %d", result.Checkpoint, count)
				return
			}
			for i := count; i < int(result.Checkpoint); i++ {
				afterReceipt[i] = now
			}
			count = int(result.Checkpoint)
			if result.Verified == 0 {
				select {
				case <-ctx.Done():
					done <- ctx.Err()
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}
		done <- nil
	}()
	defer func() {
		// Stop the delivery goroutine before closing its spool or HTTP client.
		cancel()
		if done != nil {
			<-done
		}
	}()
	for i := 0; i < total; i += group {
		due := started.Add(time.Second * time.Duration(i+group) / perSecond)
		time.Sleep(time.Until(due))
		now := time.Now()
		for j := i; j < i+group; j++ {
			beforeAppend[j] = now
		}
		if _, err := spool.AppendBatch(events[i : i+group]); err != nil {
			t.Errorf("durable append stopped at sequence %d: %v", i+1, err)
			cancel()
			break
		}
	}
	appendElapsed := time.Since(started)
	err = <-done
	done = nil
	if err != nil {
		stats, statsErr := spool.Stats()
		if statsErr != nil {
			t.Fatalf("delivery failure: %v; durable state unavailable: %v", err, statsErr)
		}
		var late []int
		for i := 0; i < int(stats.Acknowledged); i++ {
			if afterReceipt[i].Sub(beforeAppend[i]) > 30*time.Second {
				late = append(late, i+1)
			}
		}
		// The source sequences in this corpus equal the contiguous WAL positions.
		t.Fatalf("delivery failure: %v; offered=%d durable=%d verified=%d unresolved=%d (after %d through %d), never admitted=%d, late verified sequences=%v",
			err, total, stats.Tail, stats.Acknowledged, stats.Tail-stats.Acknowledged,
			stats.Acknowledged, stats.Tail, total-int(stats.Tail), late)
	}
	elapsed := time.Since(started)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := collector.OpenCompact(sinkDir, cfg.DestinationID, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	latency := make([]time.Duration, total)
	var late []int
	for i, event := range events {
		actual, proof, err := reopened.Read(event.ID())
		if err != nil || actual.Digest() != event.Digest() || proof.Digest != event.Digest() {
			t.Fatalf("record %d failed sink verification: %v", i+1, err)
		}
		latency[i] = afterReceipt[i].Sub(beforeAppend[i])
		if latency[i] > 30*time.Second {
			late = append(late, i+1)
		}
	}
	slices.Sort(latency)
	t.Logf("%d accepted and verified, %d/s offered, append=%s drain-complete=%s, conservative append-start to receipt p50=%s p99=%s p99.9=%s max=%s late=%d",
		total, perSecond, appendElapsed, elapsed, latency[4999], latency[9899], latency[9989], latency[9999], len(late))
	if appendElapsed > (total+group)*time.Second/perSecond {
		t.Errorf("writer missed the offered workload by more than one group interval: %s", appendElapsed)
	}
	if len(late) != 0 {
		t.Logf("late verified sequences: %v", late)
	}
	if len(late) > total/1000 {
		t.Errorf("%d receipts took over 30 seconds", len(late))
	}
}
