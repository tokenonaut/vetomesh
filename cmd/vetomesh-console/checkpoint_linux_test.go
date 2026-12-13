package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func rejectCheckpoint(t *testing.T, args []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := run(ctx, args, nil, &out); err == nil || out.Len() != 0 || ctx.Err() != nil {
		t.Fatal("expected rejection before server startup or output", err)
	}
}

func TestCheckpointRecovery(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	create := func(name, raw string) []string {
		t.Helper()
		dir := filepath.Join(root, name)
		store, err := ledger.OpenSigned(dir, "team", "approved", pub)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, []byte("vetomesh.console.snapshot.v1\x00"+raw))
		if err := store.ImportSigned([]byte(raw), sig, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		return []string{"-tenant", "team", "-source", "approved", "-dir", dir, "-source-key", hex.EncodeToString(pub)}
	}
	args := create("archive", prepareCut)
	other := create("other", prepareCut+"\n")
	pending := filepath.Join(root, "archive", "ledger.pending")
	if err := os.WriteFile(pending, []byte("uncommitted"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), append(args, "-checkpoint"), nil, &out); err != nil {
		t.Fatal(err)
	}
	var cp model.Checkpoint
	if json.Unmarshal(out.Bytes(), &cp) != nil || cp.Revision != 1 || cp.CompleteRevision != 0 || cp.ReportCount != 1 {
		t.Fatal("expected a commitment to a partial stream")
	}
	canonical, err := json.Marshal(cp)
	if err != nil || !bytes.Equal(canonical, out.Bytes()) || strings.Contains(out.String(), "offline") {
		t.Fatal("checkpoint must be compact, without inventory or extra output")
	}
	if err := run(t.Context(), append(args, "-checkpoint"), nil, shortOutput{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	path := filepath.Join(root, "saved")
	save := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "{}", out.String() + "\n\n", out.String() + " ", strings.Repeat("x", 1025)} {
		save(bad)
		rejectCheckpoint(t, append(args, "-verify-checkpoint", path))
		rejectCheckpoint(t, append(args, "-require-checkpoint", path, "-port", "0"))
	}
	for _, suffix := range []string{"", "\n"} {
		save(out.String() + suffix)
		var verified bytes.Buffer
		if err := run(t.Context(), append(args, "-verify-checkpoint", path), nil, &verified); err != nil || verified.Len() != 0 {
			t.Fatal("verify must succeed silently", err)
		}
	}
	rejectCheckpoint(t, append(other, "-require-checkpoint", path, "-port", "0"))
	rejectCheckpoint(t, append(other, "-verify-checkpoint", path))
	for _, invalid := range [][]string{
		{"-checkpoint", "-prepare=false"}, {"-checkpoint", "-postgres=false"},
		{"-checkpoint", "-export=false"}, {"-verify-checkpoint", path, "-port", "0"},
		{"-require-checkpoint", path, "-migrate-from="}, {"-require-checkpoint", path, "-import="},
		{"-verify-checkpoint", path, "-verify-checkpoint", path},
	} {
		rejectCheckpoint(t, append(args, invalid...))
	}
	if b, err := os.ReadFile(pending); err != nil || string(b) != "uncommitted" {
		t.Fatal("verification modified pending state", err)
	}
	_, _, stop := startConsole(t, append(args, "-require-checkpoint", path, "-port", "0", "-export"))
	stop()
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("verified startup did not resume the archive", err)
	}
}

func TestCheckpointFlagsBeforeOpening(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	base := []string{"-tenant", "team", "-source", "approved", "-dir", dir}
	rejectCheckpoint(t, append(base, "-checkpoint"))
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	args := append(base, "-source-key", hex.EncodeToString(pub))
	for _, flags := range [][]string{
		{"-checkpoint"}, {"-checkpoint=false"}, {"-checkpoint", "-checkpoint"},
		{"-verify-checkpoint="}, {"-require-checkpoint="},
		{"-verify-checkpoint", dir, "-verify-checkpoint", dir},
		{"-require-checkpoint", dir, "-checkpoint"}, {"-require-checkpoint", dir, "-verify-checkpoint", dir},
		{"-checkpoint", "-export=false"}, {"-checkpoint", "-prepare=false"},
		{"-checkpoint", "-import="}, {"-checkpoint", "-port", "0"}, {"-checkpoint", "-migrate-from="},
		{"-verify-checkpoint", dir, "-propose-host"}, {"-require-checkpoint", dir, "-sbom="},
	} {
		rejectCheckpoint(t, append(args, flags...))
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("checkpoint modes must not create missing stores", err)
	}
}

func TestCheckpointFlagCannotBecomeAnArgument(t *testing.T) {
	t.Chdir(t.TempDir())
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"-tenant", "team", "-source", "approved", "-source-key", hex.EncodeToString(pub), "-port", "0"}
	for _, arg := range []string{"-checkpoint", "--checkpoint=false", "-verify-checkpoint=saved", "--require-checkpoint=saved"} {
		t.Run(arg, func(t *testing.T) {
			rejectCheckpoint(t, append(base, "-dir", arg))
		})
	}
	if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
		t.Fatal("consumed flag created a ledger", err)
	}
	// The equals form explicitly names a directory that starts with a dash.
	_, _, stop := startConsole(t, append(base, "-dir=-checkpoint"))
	stop()
}
