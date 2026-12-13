package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/nodesource"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCommandRequiresEvidenceAndStartsAtExportEOF(t *testing.T) {
	dir := t.TempDir()
	const node = "22222222-2222-4222-8222-222222222221"
	const boot = "22222222-2222-4222-8222-222222222222"
	cfg := nodesource.Config{
		Enrollment: tetragon.Enrollment{Owner: strings.Repeat("a", 32), NodeUID: node, BootID: boot,
			PodUID: "22222222-2222-4222-8222-222222222223", ContainerID: "containerd://" + strings.Repeat("a", 64),
			SensorPodName: "tetragon-example", SensorPodUID: "22222222-2222-4222-8222-222222222224",
			SensorContainerID: "containerd://" + strings.Repeat("b", 64), TetraSHA256: strings.Repeat("c", 64)},
		PolicyUID: "22222222-2222-4222-8222-222222222225", RedactionProfile: nodesource.RedactionProfile,
		NotBefore: time.Now().UTC().Add(-time.Minute), ExportPath: filepath.Join(dir, "events.log"),
		SpoolDir: filepath.Join(dir, "spool"), CursorDir: filepath.Join(dir, "cursor"),
	}
	cfg.Spool = telemetry.SpoolConfig{ID: "node", DestinationID: "sink", Boundary: telemetry.FinalDestinationCommit, MaxBytes: 4 << 20, MaxRecords: 2,
		Stream: telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: node, BootID: boot, AgentInstanceID: "source", Epoch: 1}}
	cfg.Destination = telemetry.CollectorDestination{ID: cfg.Spool.DestinationID, Boundary: cfg.Spool.Boundary, Stream: cfg.Spool.Stream}
	for _, path := range []string{cfg.CursorDir, cfg.SpoolDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := telemetry.InitializeSpool(cfg.SpoolDir, cfg.Spool); err != nil {
		t.Fatal(err)
	}
	const historical = "{\"process_exec\":{}}\n"
	if err := os.WriteFile(cfg.ExportPath, []byte(historical), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "source.json")
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	missing := errors.New("fixture evidence unavailable")
	var evidenceErr error
	evidence := func(got nodesource.Config) (nodesource.Evidence, error) {
		if got.Enrollment != cfg.Enrollment || got.PolicyUID != cfg.PolicyUID || got.Spool != cfg.Spool {
			t.Fatalf("changed independent enrollment: %+v", got)
		}
		return nodesource.Evidence{VerifyCurrent: func(context.Context) error { return evidenceErr }}, nil
	}
	var output bytes.Buffer
	evidenceErr = missing
	if err := run(t.Context(), []string{"init", "--config", config}, &output, evidence); !errors.Is(err, missing) {
		t.Fatalf("missing evidence did not block provisioning: %v", err)
	}
	evidenceErr = nil
	if err := run(t.Context(), []string{"init", "--config", config}, &output, evidence); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"drain", "--config", config}, &output, nil); err != nil {
		t.Fatal(err)
	}
	var status nodesource.Status
	if err := json.Unmarshal(output.Bytes(), &status); err != nil ||
		status.Offset != int64(len(historical)) || status.Spool.Tail != 0 {
		t.Fatalf("unexpected provisioned status: %v %v", status, err)
	}
	proof, err := evidence(cfg)
	if err != nil {
		t.Fatal(err)
	}
	source, err := nodesource.Open(cfg, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.ExportPath); err != nil {
		t.Fatal(err)
	}
	if result, err := source.Step(t.Context()); err != nil || !result.Progress {
		t.Fatalf("source did not persist the missing observation: %+v %v", result, err)
	}
	output.Reset()
	if err := run(t.Context(), []string{"status", "--config", config}, &output, nil); err == nil || output.Len() != 0 {
		t.Fatalf("status read an exclusively locked source: %q %v", &output, err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"status", "--config", config}, &output, nil); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output.Bytes(), &status); err != nil || status.Stream != cfg.Spool.Stream ||
		!status.ExportMissing || status.Gaps.LastEpoch != 1 || len(status.Gaps.Entries) != 1 ||
		status.Gaps.Entries[0].Reason != nodesource.GapMissingExport ||
		strings.Contains(output.String(), cfg.ExportPath) || strings.Contains(output.String(), "process_exec") {
		t.Fatalf("wrong status output for the original enrolled export: %s %v", &output, err)
	}
}
