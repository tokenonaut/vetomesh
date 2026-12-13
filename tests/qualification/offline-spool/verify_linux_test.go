package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCommittedSinkDoesNotProveSenderCheckpoint(t *testing.T) {
	cfg := telemetry.SpoolConfig{
		ID: "source", DestinationID: "sink", Boundary: telemetry.FinalDestinationCommit,
		Stream: telemetry.Stream{TenantID: "test", ClusterUID: "cluster", NodeUID: "node",
			BootID: "boot", AgentInstanceID: "instance", Epoch: 1},
		MaxRecords: 2, MaxBytes: 4 << 20,
	}
	event, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream: cfg.Stream, Sequence: 1, Fact: telemetry.Matched, Native: []byte("native"),
	})
	if err != nil {
		t.Fatal(err)
	}
	sender, sink := t.TempDir(), t.TempDir()
	for _, dir := range []string{sender, sink} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := telemetry.InitializeSpool(sender, cfg); err != nil {
		t.Fatal(err)
	}
	spool, err := telemetry.OpenSpool(sender, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Append(event); err != nil {
		t.Fatal(err)
	}
	stats, err := spool.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	limits := collector.CompactLimits{MaxRecords: 2_000_000, MaxBytes: 8 << 30}
	if err := collector.InitializeCompact(sink, cfg.DestinationID, limits); err != nil {
		t.Fatal(err)
	}
	store, err := collector.OpenCompact(sink, cfg.DestinationID, limits)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := store.Commit(t.Context(), event)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	digest := event.Digest()
	ordered := fmt.Sprintf("%x", sha256.Sum256(digest[:]))
	source := result{Spool: cfg, Records: 1, BeforeRestart: stats, AfterRestart: stats, OrderedDigest: ordered}
	path := filepath.Join(t.TempDir(), "result.json")
	writeSource := func() {
		t.Helper()
		raw, err := json.Marshal(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSource()
	var out bytes.Buffer
	reopened, err := telemetry.OpenSpool(sender, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyReplay(reopened, 1, ordered); err != nil {
		t.Fatalf("rejected original sender data: %v", err)
	}
	if err := verifyReplay(reopened, 1, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted a different sender digest")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifySink(sink, path, "", &out); err != nil || out.String() != fmt.Sprintf("{\"Verified\":1,\"OrderedDigest\":\"%s\"}\n", ordered) {
		t.Fatalf("sink-only check: %v %s", err, out.String())
	}
	out.Reset()
	if err := verifySink(sink, path, sender, &out); err == nil || !strings.Contains(err.Error(), "checkpoint") || out.Len() != 0 {
		t.Fatalf("accepted a missing checkpoint: %v %s", err, out.String())
	}
	source.BeforeRestart.PressureRejected = 1
	writeSource()
	if err := verifySink(sink, path, sender, &out); err == nil || !strings.Contains(err.Error(), "source") || out.Len() != 0 {
		t.Fatalf("reopening masked writer pressure: %v %s", err, out.String())
	}
	receipt := telemetry.DeliveryReceipt{
		EventID: event.ID(), Fact: telemetry.ReceivedDurably, Boundary: cfg.Boundary, BoundaryID: cfg.DestinationID,
		AckID: proof.AckID, CommittedAt: proof.CommittedAt, NativeSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("native"))),
		Digest: hex.EncodeToString(digest[:]),
	}
	if !matchesReceipt(receipt, event, proof) {
		t.Fatal("rejected original receipt")
	}
	proof.CommittedAt = proof.CommittedAt.Add(time.Nanosecond)
	if matchesReceipt(receipt, event, proof) {
		t.Fatal("accepted a different commit of the same event")
	}
}
