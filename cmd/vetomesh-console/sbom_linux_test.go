package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
)

func TestImageMetadataImportIsAtomicAndDoesNotInventUsage(t *testing.T) {
	base := t.TempDir()
	input := filepath.Join(base, "image.json")
	if err := os.WriteFile(input, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","bom-ref":"lib","name":"lib","version":"1:2-r1"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "state")
	args := []string{"-dir", dir, "-tenant", "team", "-source", "approved", "-import", "-", "-sbom", input, "-root", "image", "-host", "missing"}
	const raw = `{"apiVersion":"v1alpha1","tenantId":"team","sourceId":"approved","snapshotId":"s1","revision":1,"asOf":"2026-01-01T00:00:00Z","expiresAt":"2026-01-02T00:00:00Z","completeness":"COMPLETE","hosts":[{"id":"h","name":"linux","kind":"LINUX","status":"OFFLINE","entitiesState":"UNKNOWN","softwareState":"PARTIAL","usagesState":"UNKNOWN","gaps":["image only"]}],"systems":[]}`
	if run(t.Context(), args, strings.NewReader(raw), io.Discard) == nil {
		t.Fatal("accepted missing host")
	}
	args[len(args)-1] = "h"
	if err := run(t.Context(), args, strings.NewReader(raw), io.Discard); err != nil {
		t.Fatal(err)
	}
	db, err := ledger.Open(dir, "team", "approved")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, err := db.State("", time.Now())
	if err != nil || len(state.History) != 1 || len(state.Snapshot.Software) != 1 || state.Snapshot.Software[0].Kind != "IMAGE" || state.Snapshot.Usages != nil {
		t.Fatalf("unexpected import: %+v %v", state, err)
	}
}
