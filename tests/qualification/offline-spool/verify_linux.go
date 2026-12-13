package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// verifySink reopens the stopped destination. The input report must come
// from the independent source run, before the collector was started.
func verifySink(dir, sourceReport, spoolDir string, out io.Writer) error {
	raw, err := os.ReadFile(sourceReport)
	if err != nil {
		return err
	}
	var source result
	if err := json.Unmarshal(raw, &source); err != nil {
		return err
	}
	if source.Records < 1 || source.Records > offered*3600 ||
		source.AfterRestart.Tail != telemetry.WALPosition(source.Records) ||
		source.AfterRestart.SequenceGaps != 0 || source.AfterRestart.PressureRejected != 0 {
		return fmt.Errorf("incomplete source run")
	}
	report := struct {
		Verified      int
		OrderedDigest string
		AfterDrain    *telemetry.SpoolStats      `json:",omitempty"`
		LastReceipt   *telemetry.DeliveryReceipt `json:",omitempty"`
	}{Verified: source.Records, OrderedDigest: source.OrderedDigest}
	if spoolDir != "" {
		report.AfterDrain, report.LastReceipt, err = reopenSender(spoolDir, source)
		if err != nil {
			return err
		}
	}
	sink, err := collector.OpenCompact(dir, source.Spool.DestinationID, collector.CompactLimits{
		MaxRecords: 2_000_000, MaxBytes: 8 << 30,
	})
	if err != nil {
		return err
	}
	defer sink.Close()
	hash := sha256.New()
	for seq := 1; seq <= source.Records; seq++ {
		key, err := telemetry.BuildEnvelope(telemetry.Observation{
			Stream: source.Spool.Stream, Sequence: uint64(seq), Fact: telemetry.Matched, Native: []byte("identity"),
		})
		if err != nil {
			return err
		}
		event, proof, err := sink.Read(key.ID())
		if err != nil {
			return fmt.Errorf("read sequence %d: %w", seq, err)
		}
		digest := event.Digest()
		if event.ID() != key.ID() || proof.EventID != key.ID() || proof.Digest != digest ||
			proof.Boundary != telemetry.FinalDestinationCommit || proof.BoundaryID != source.Spool.DestinationID ||
			proof.AckID == "" || proof.CommittedAt.IsZero() {
			return fmt.Errorf("wrong durable receipt at sequence %d", seq)
		}
		if seq == source.Records && report.LastReceipt != nil && !matchesReceipt(*report.LastReceipt, event, proof) {
			return fmt.Errorf("sender checkpoint differs from the original collector commit at sequence %d", seq)
		}
		hash.Write(digest[:])
	}
	if hex.EncodeToString(hash.Sum(nil)) != source.OrderedDigest {
		return fmt.Errorf("ordered collector digest differs from the original source")
	}
	return json.NewEncoder(out).Encode(report)
}

func reopenSender(dir string, source result) (*telemetry.SpoolStats, *telemetry.DeliveryReceipt, error) {
	tail := telemetry.WALPosition(source.Records)
	complete := func(stats telemetry.SpoolStats) bool {
		return stats.Tail == tail && stats.Retained == source.Records && stats.Retired == 0 &&
			stats.SequenceGaps == 0 && stats.PressureRejected == 0
	}
	// Pressure rejections are process-local. Only the original writer saw them.
	if !complete(source.BeforeRestart) || !complete(source.AfterRestart) ||
		source.BeforeRestart.Acknowledged != 0 || source.AfterRestart.Acknowledged != 0 {
		return nil, nil, fmt.Errorf("incomplete offline source spool")
	}
	spool, err := telemetry.OpenSpool(dir, source.Spool)
	if err != nil {
		return nil, nil, err
	}
	defer spool.Close()
	stats, err := spool.Stats()
	if err != nil {
		return nil, nil, err
	}
	last, err := spool.LastReceipt()
	if err != nil {
		return nil, nil, err
	}
	if !complete(stats) || stats.Acknowledged != tail || last == nil {
		return nil, nil, fmt.Errorf("incomplete sender checkpoint: expected %d records, got %+v", tail, stats)
	}
	if err := verifyReplay(spool, source.Records, source.OrderedDigest); err != nil {
		return nil, nil, err
	}
	return &stats, last, nil
}

func verifyReplay(reader *telemetry.Spool, total int, ordered string) error {
	replayed := sha256.New()
	for i := 1; i <= total; i++ {
		item, err := reader.Replay(telemetry.WALPosition(i))
		if err != nil {
			return err
		}
		if item.Source().Sequence != uint64(i) {
			return fmt.Errorf("unexpected source sequence at position %d", i)
		}
		d := item.Digest()
		replayed.Write(d[:])
	}
	if hex.EncodeToString(replayed.Sum(nil)) != ordered {
		return fmt.Errorf("recovered envelope digests differ from the source")
	}
	return nil
}

func matchesReceipt(receipt telemetry.DeliveryReceipt, event telemetry.Envelope, proof telemetry.CommitProof) bool {
	native := sha256.Sum256(event.Source().Native)
	return receipt.Fact == telemetry.ReceivedDurably && receipt.EventID == proof.EventID &&
		receipt.NativeSHA256 == hex.EncodeToString(native[:]) && receipt.Digest == hex.EncodeToString(proof.Digest[:]) &&
		receipt.Boundary == proof.Boundary && receipt.BoundaryID == proof.BoundaryID &&
		receipt.AckID == proof.AckID && receipt.CommittedAt.Equal(proof.CommittedAt)
}
