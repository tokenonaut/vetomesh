package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresRequiresExplicitModeAndEnrollment(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(pub)
	t.Setenv("VETOMESH_CONSOLE_DSN", "")
	dir := filepath.Join(t.TempDir(), "state")
	for _, flags := range [][]string{
		{"-postgres"},
		{"-postgres", "-source-key", pin},
		{"-postgres", "-dir", dir, "-source-key", pin},
		{"-postgres", "-source-key", pin, "-import", "-"},
		{"-dir", dir, "-source-key", pin, "-migrate-from", dir},
	} {
		args := append([]string{"-source", "source", "-tenant", "tenant", "-port", "0"}, flags...)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if run(ctx, args, strings.NewReader("{}"), io.Discard) == nil {
			t.Fatal("unexpected startup")
		}
	}
	const diagnostic = "synthetic-invalid-configuration"
	t.Setenv("VETOMESH_CONSOLE_DSN", "postgres://127.0.0.1:bad-port/"+diagnostic)
	err = run(t.Context(), []string{"-source", "source", "-tenant", "tenant", "-source-key", pin, "-postgres"}, nil, io.Discard)
	if err == nil || strings.Contains(err.Error(), diagnostic) {
		t.Fatal("unexpected or exposed database diagnostic")
	}
}
