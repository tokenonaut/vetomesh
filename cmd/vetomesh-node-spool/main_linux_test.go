package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestNodeSpoolCommandInitializesAndRecoversItsEnrolledStream(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := telemetry.SpoolConfig{ID: "node-qa", DestinationID: "sink", Boundary: telemetry.FinalDestinationCommit, MaxBytes: 4 << 20, MaxRecords: 3,
		Stream: telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(command, input string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := run(t.Context(), []string{command, "--dir", dir, "--config", path}, strings.NewReader(input), &out)
		return out.String(), err
	}
	if _, err := invoke("enqueue", ""); err == nil {
		t.Fatal("command implicitly initialized a spool")
	}
	if _, err := invoke("init", ""); err != nil {
		t.Fatal(err)
	}
	record := `{"sequence":"1","hostPID":3,"startTimeNS":"8","fact":"MATCHED","native":"AAEC/w=="}`
	first, err := invoke("enqueue", record+"\n")
	if err != nil || !strings.Contains(first, `"Position":1`) {
		t.Fatalf("record did not receive a durable position: %s %v", first, err)
	}
	got, err := invoke("enqueue", record+"\n")
	if err != nil || got != first {
		t.Fatalf("restarted command reinterpreted the event: %q %v", got, err)
	}
	if _, err := invoke("enqueue", strings.Replace(record, `"sequence":"1"`, `"sequence":"2","Stream":{"TenantID":"other"}`, 1)); err == nil {
		t.Fatal("source input overrode administrator enrollment")
	}
	recovered, err := invoke("recover", "")
	var stats telemetry.SpoolStats
	if err != nil || json.Unmarshal([]byte(recovered), &stats) != nil || stats.Tail != 1 || stats.Acknowledged != 0 || stats.Retained != 1 {
		t.Fatalf("unexpected recovered spool: %s %v", recovered, err)
	}
	removed, err := invoke("prune", "")
	if err != nil || !strings.Contains(removed, `"RetiredRecords":0`) {
		t.Fatalf("unacknowledged event could be pruned: %s %v", removed, err)
	}
}

func TestIdleEnqueueReleasesSpoolOnSIGTERM(t *testing.T) {
	if len(os.Args) > 3 && os.Args[2] == "--" && os.Args[3] == "enqueue" {
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		os.Exit(0)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := telemetry.SpoolConfig{ID: "node-qa", DestinationID: "sink", Boundary: telemetry.FinalDestinationCommit, MaxBytes: 4 << 20,
		MaxRecords: telemetry.MaxSpoolBatch + 1,
		Stream:     telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIdleEnqueueReleasesSpoolOnSIGTERM$", "--", "enqueue", "--dir", dir, "--config", path)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()

	wrote := make(chan error, 1)
	go func() {
		for seq := 1; seq <= telemetry.MaxSpoolBatch+1; seq++ {
			// The last record triggers a durable group while leaving stdin open.
			if _, err := fmt.Fprintf(input, `{"sequence":%q,"fact":"MATCHED","native":"AQID"}`+"\n", fmt.Sprint(seq)); err != nil {
				wrote <- err
				return
			}
		}
		wrote <- nil
	}()
	scan := bufio.NewScanner(output)
	for count := 0; count < telemetry.MaxSpoolBatch; count++ {
		if !scan.Scan() {
			t.Fatalf("enqueue did not commit the first group: %v", scan.Err())
		}
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.OpenSpool(dir, cfg); !errors.Is(err, telemetry.ErrWALLocked) {
		t.Fatalf("enqueue did not hold the spool open: %v", err)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	err = cmd.Wait()
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Fatalf("idle enqueue did not terminate on SIGTERM: %v", err)
	}
	s, err := telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if stats, err := s.Stats(); err != nil || stats.Tail != telemetry.MaxSpoolBatch || stats.Retained != telemetry.MaxSpoolBatch {
		t.Fatalf("reopen did not preserve the accepted group: %+v %v", stats, err)
	}
}
