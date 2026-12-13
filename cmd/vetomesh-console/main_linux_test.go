package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	args := []string{"-dir", dir, "-tenant", "team", "-source", "approved", "-import", "-"}
	const raw = `{"apiVersion":"v1alpha1","tenantId":"team","sourceId":"approved","snapshotId":"s1","revision":1,"asOf":"2026-01-01T00:00:00Z","expiresAt":"2026-01-02T00:00:00Z","completeness":"COMPLETE","hosts":[],"systems":[],"entities":[],"software":[],"usages":[]}`
	for range 2 {
		if err := run(t.Context(), args, strings.NewReader(raw), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{strings.Replace(raw, "approved", "other", 1), strings.Replace(raw, "s1", "s2", 1), raw + raw} {
		if run(t.Context(), args, strings.NewReader(bad), io.Discard) == nil {
			t.Fatal("accepted invalid import")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, append(args[:6], "-port", "0"), nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger.json")); err != nil {
		t.Fatal(err)
	}
}
