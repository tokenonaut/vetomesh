package telemetry_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCompactBatchCapacityPreservesPendingEventsAcrossRestart(t *testing.T) {
	cfg := testSpoolConfig()
	cfg.Boundary = telemetry.FinalDestinationCommit
	spoolDir, sinkDir := privateSpoolDir(t), privateSpoolDir(t)
	limits := collector.CompactLimits{MaxRecords: 2, MaxBytes: 1 << 20}
	if err := telemetry.InitializeSpool(spoolDir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := collector.InitializeCompact(sinkDir, cfg.DestinationID, limits); err != nil {
		t.Fatal(err)
	}
	events := []telemetry.Envelope{
		envelope(t, cfg.Stream, 1, []byte("prior receipt")),
		envelope(t, cfg.Stream, 2, []byte{0, 3, 0xff}),
		envelope(t, cfg.Stream, 3, []byte("pending source bytes\n")),
	}
	leaf, cert, key := spoolClientTLS(t, 7)
	identity := testCollectorIdentity{leaf, cert, key}
	var receipts []telemetry.DeliveryReceipt
	readLog := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(sinkDir, "collector.compact"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	checkPrefix := func(spool *telemetry.Spool, store *collector.CompactStore, want telemetry.WALPosition) {
		t.Helper()
		stats, err := spool.Stats()
		if err != nil || stats.Acknowledged != want || stats.Tail != 3 || stats.Retained != 3 || stats.SequenceGaps != 0 {
			t.Fatalf("want checkpoint %d and all three records retained: %+v, %v", want, stats, err)
		}
		for i, event := range events {
			pos := telemetry.WALPosition(i + 1)
			replay, err := spool.Replay(pos)
			if err != nil || replay.ID() != event.ID() || replay.Digest() != event.Digest() ||
				!bytes.Equal(replay.Source().Native, event.Source().Native) {
				t.Fatalf("spool changed position %d: %v", pos, err)
			}
			stored, proof, err := store.Read(event.ID())
			if pos > want {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected collector result for pending position %d: %v", pos, err)
				}
				continue
			}
			receipt := receipts[i]
			if err != nil || stored.ID() != event.ID() || stored.Digest() != event.Digest() ||
				!bytes.Equal(stored.Source().Native, event.Source().Native) ||
				proof.AckID != receipt.AckID || !proof.CommittedAt.Equal(receipt.CommittedAt) {
				t.Fatalf("collector changed position %d or its original receipt: %+v, %v", pos, proof, err)
			}
		}
	}

	// Reopen both endpoints each time, using the same enrolled client.
	round := func(start, checkpoint telemetry.WALPosition, pending int) {
		t.Helper()
		spool, err := telemetry.OpenSpool(spoolDir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer spool.Close()
		store, err := collector.OpenCompact(sinkDir, cfg.DestinationID, limits)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		client, closeReceiver := enrolledCollectorTestClient(t, store, cfg, true, identity, nil)
		defer closeReceiver()
		if start == 0 {
			if _, err := spool.AppendBatch(events); err != nil {
				t.Fatal(err)
			}
		}

		checkPrefix(spool, store, start)
		if start < checkpoint {
			accepted, err := spool.Deliver(t.Context(), client, 1)
			if err != nil || accepted.Attempted != 1 || accepted.Verified != 1 || accepted.Checkpoint != checkpoint ||
				accepted.Receipt == nil || accepted.Receipt.EventID != events[checkpoint-1].ID() ||
				accepted.Receipt.Fact != telemetry.ReceivedDurably || accepted.Receipt.Boundary != cfg.Boundary ||
				accepted.Receipt.BoundaryID != cfg.DestinationID {
				t.Fatalf("expected one receipt at checkpoint %d: %+v, %v", checkpoint, accepted, err)
			}
			receipts = append(receipts, *accepted.Receipt)
		}
		before := readLog()
		refused, err := spool.Deliver(t.Context(), client, pending)
		if err == nil || !strings.Contains(err.Error(), "HTTP 503") || refused.Attempted != pending ||
			refused.Verified != 0 || refused.Checkpoint != checkpoint ||
			refused.Receipt == nil || *refused.Receipt != receipts[checkpoint-1] {
			t.Fatalf("expected HTTP 503 with unchanged checkpoint %d and receipt: %+v, %v", checkpoint, refused, err)
		}
		if stats, err := spool.Stats(); err != nil || stats.DeliveryFailures != uint64(pending) || stats.PressureRejected != 0 {
			t.Fatalf("incorrect delivery failure accounting: %+v, %v", stats, err)
		}
		if !bytes.Equal(before, readLog()) {
			t.Fatalf("refused batch changed the compact log at checkpoint %d", checkpoint)
		}
		checkPrefix(spool, store, checkpoint)
	}
	round(0, 1, 2) // One slot remains. Neither member of the pair may commit.
	round(1, 2, 1) // Retry just the second event. The third must stay pending.
	round(2, 2, 1) // At capacity, another retry must preserve the recovered receipt.
}
