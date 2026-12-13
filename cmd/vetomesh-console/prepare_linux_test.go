package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/sbom"
)

const prepareCut = `{"apiVersion":"v1alpha1","tenantId":"team","sourceId":"approved","snapshotId":"s1","revision":1,"asOf":"2026-01-01T00:00:00.123456789Z","expiresAt":"2026-01-02T00:00:00Z","completeness":"PARTIAL","gaps":["offline"],"hosts":[{"id":"h","name":"linux","kind":"LINUX","status":"OFFLINE","entitiesState":"UNKNOWN","softwareState":"PARTIAL","usagesState":"UNKNOWN","gaps":["image only"]}],"systems":[]}`

func TestPrepareIsOfflineAndStable(t *testing.T) {
	t.Setenv("VETOMESH_CONSOLE_DSN", "invalid")
	base := t.TempDir()
	input, bom := filepath.Join(base, "cut.json"), filepath.Join(base, "image.cdx.json")
	if err := os.WriteFile(input, []byte(prepareCut+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","bom-ref":"lib","name":"lib","version":"1:2-r1"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	command := []string{"-prepare", "-tenant", "team", "-source", "approved", "-import"}
	var first []byte
	for _, path := range []string{"-", input} {
		args := append(command, path, "-sbom", bom, "-host", "h", "-root", "image")
		var output bytes.Buffer
		if err := run(t.Context(), args, strings.NewReader(prepareCut), &output); err != nil {
			t.Fatal(err)
		}
		var x model.Snapshot
		if err := json.Unmarshal(output.Bytes(), &x); err != nil {
			t.Fatal(err)
		}
		if x.Completeness != "PARTIAL" || x.AsOf.Nanosecond() != 123456789 || len(x.Hosts) != 1 || x.Hosts[0].Status != "OFFLINE" || len(x.Software) != 1 || x.Software[0].Kind != "IMAGE" || x.Software[0].Root != "image" || x.Usages != nil || x.Systems == nil {
			t.Fatal("preparation changed source facts")
		}
		if output.Bytes()[output.Len()-1] != '}' || first != nil && !bytes.Equal(first, output.Bytes()) {
			t.Fatal("unstable output")
		}
		first = bytes.Clone(output.Bytes())
	}
	var output bytes.Buffer
	if err := run(t.Context(), append(command, "-"), bytes.NewReader(first), &output); err != nil || !bytes.Equal(first, output.Bytes()) {
		t.Fatal("prepared cut did not round trip", err)
	}
	if err := run(t.Context(), append(command, "-"), strings.NewReader(prepareCut), shortOutput{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short output not reported", err)
	}
}

type shortOutput struct{}

func (shortOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestPrepareRejectsMixedModesWithoutWriting(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "forbidden")
	oversized := filepath.Join(base, "too-big")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte(" "), sbom.MaxBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-prepare", "-tenant", "team", "-source", "approved"}
	for _, extra := range [][]string{
		nil, {"-import", "-", "-sbom", oversized, "-host", "h", "-root", "image"},
		{"-import", "-", "-host", "h"}, {"-import", "-", "-sbom", ""},
		{"-import", "-", "-port", "8787"}, {"-import", "-", "-export"},
		{"-import", "-", "-dir", dir}, {"-import", "-", "-migrate-from", dir},
		{"-import", "-", "-source-key", strings.Repeat("01", 32)}, {"-import", "-", "-postgres"},
		{"-import", "-", "-propose-host"}, {"-import", "-", "-propose-system"},
	} {
		var output bytes.Buffer
		if err := run(t.Context(), append(args, extra...), strings.NewReader(prepareCut), &output); err == nil || output.Len() != 0 {
			t.Fatalf("accepted extra flags %v", extra)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected state directory", err)
	}
}

func TestPrepareValidationErrorsWriteNoBody(t *testing.T) {
	args := []string{"-prepare", "-tenant", "team", "-source", "approved", "-import", "-"}
	for _, report := range []string{
		prepareCut + "{}",
		strings.Replace(prepareCut, "approved", "other", 1),
		strings.Replace(prepareCut, "team", "other", 1),
		strings.ReplaceAll(prepareCut, "2026-", "9999-"),
		strings.Replace(prepareCut, `"revision":1`, `"revision":1,"revision":2`, 1),
		strings.Replace(prepareCut, "123456789Z", "1234567890Z", 1),
	} {
		var output bytes.Buffer
		if err := run(t.Context(), args, strings.NewReader(report), &output); err == nil || output.Len() != 0 {
			t.Fatal("invalid report produced output or succeeded")
		}
	}
}
