package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const noReports = `{"apiVersion":"vetomesh.console.linux-reports.v1","reports":[]}`

func offlineManifest(t *testing.T) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	manifest := fmt.Sprintf(`{"apiVersion":"vetomesh.console.linux-roster.v1","tenantId":"org","sourceId":"fleet","snapshotId":"approved","revision":7,
		"asOf":%q,"expiresAt":%q,"hosts":[],"systems":[],
		"offlineHosts":[{"id":"bare","name":"Standalone","kind":"LINUX","status":"OFFLINE","entitiesState":"UNKNOWN","softwareState":"UNKNOWN","usagesState":"UNKNOWN","gaps":["no heartbeat"]}]}`,
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	path := filepath.Join(t.TempDir(), "roster.json")
	if err := os.WriteFile(path, []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAssembleLinuxWithoutOpeningStore(t *testing.T) {
	t.Setenv("VETOMESH_CONSOLE_DSN", "invalid")
	roster := offlineManifest(t)
	args := []string{"-assemble-linux", roster, "-tenant", "org", "-source", "fleet", "-import", "-"}
	var result bytes.Buffer
	if err := run(t.Context(), args, strings.NewReader(noReports), &result); err != nil {
		t.Fatal(err)
	}
	var cut model.Snapshot
	if err := json.Unmarshal(result.Bytes(), &cut); err != nil || cut.Revision != 7 || cut.TenantID != "org" ||
		cut.SourceID != "fleet" || cut.Completeness != "COMPLETE" || len(cut.Hosts) != 1 || cut.Hosts[0].ID != "bare" ||
		cut.Hosts[0].BootID != "" || cut.Hosts[0].SoftwareState != "UNKNOWN" || cut.Assignments != nil {
		t.Fatal("expected the approved offline roster without invented observations", err)
	}
	if err := run(t.Context(), args, strings.NewReader(noReports), shortOutput{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "reports.json")
	if err := os.WriteFile(bundle, []byte(noReports), 0600); err != nil {
		t.Fatal(err)
	}
	var fromFile bytes.Buffer
	if err := run(t.Context(), []string{"--tenant=org", "-import=" + bundle, "--source=fleet", "--assemble-linux=" + roster}, nil, &fromFile); err != nil ||
		!bytes.Equal(result.Bytes(), fromFile.Bytes()) || bytes.HasSuffix(fromFile.Bytes(), []byte("\n")) {
		t.Fatal("expected identical compact snapshot for file and stdin", err)
	}
}

func TestAssembleLinuxRejectsInvalidInputsBeforeOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	roster := offlineManifest(t)
	args := []string{"-tenant", "org", "-source", "fleet", "-assemble-linux", roster, "-import", "-"}
	reject := func(command []string, input string) {
		t.Helper()
		var result bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		err := run(ctx, command, strings.NewReader(input), &result)
		if err == nil || result.Len() != 0 || ctx.Err() != nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("expected rejection without output, data exposure or startup")
		}
	}
	for _, extra := range [][]string{
		{"-tenant", "org"}, {"-source=fleet"}, {"-import=-"}, {"--assemble-linux=" + roster},
		{"-dir", "missing"}, {"-postgres=false"}, {"-prepare=false"}, {"-checkpoint"},
		{"-port", "0"}, {"-export"}, {"-propose-host"}, {"-sbom="}, {"-migrate-from="},
	} {
		reject(append(args, extra...), noReports)
	}
	reject(args[:6], noReports)
	reject(append(args[:4:4], "-dir", "--assemble-linux"), noReports)
	reject(append(args[:4:4], "-dir", "missing", "-assemble-linux="), noReports)
	reject(args, `{"private-fixture":true}`)
	reject(args, noReports+strings.Repeat(" ", 8<<20))
	if err := os.Symlink(roster, "link"); err != nil {
		t.Fatal(err)
	}
	reject(append(args[:5:5], "link", "-import", "-"), noReports)
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 1 || entries[0].Name() != "link" {
		t.Fatal("unexpected filesystem change", err)
	}
}
