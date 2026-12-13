package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestPrepareInstalledPackages(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("VETOMESH_CONSOLE_DSN", "private-fixture")
	const raw = `{"apiVersion":"v1alpha1","tenantId":"org","sourceId":"node","snapshotId":"s1","revision":2,
 "asOf":"2026-01-01T00:00:00Z","expiresAt":"2026-01-01T00:10:00Z","completeness":"COMPLETE",
 "hosts":[{"id":"h","name":"worker","kind":"LINUX","status":"ONLINE","bootId":"boot","lastSeen":"2026-01-01T00:00:00Z",
 "entitiesState":"COMPLETE","softwareState":"PARTIAL","usagesState":"UNKNOWN","gaps":["missing language packages"]}],
 "systems":[],"entities":[],"software":[]}`
	const list = "libdemo\t1:2.0~rc1-4\tamd64\n"
	plan := func(data string, n int) string {
		return fmt.Sprintf(`{"apiVersion":"vetomesh.console.packages.v1","tenantId":"org","sourceId":"node","snapshotId":"s1","revision":2,
 "hostId":"h","bootId":"boot","root":"/","distribution":"debian-12","ecosystem":"DEB","count":%d,
 "snapshotDigest":"sha256:%x","listDigest":"sha256:%x"}`, n, sha256.Sum256([]byte(raw)), sha256.Sum256([]byte(data)))
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("snap", raw)
	write("plan", plan(list, 1))
	write("list", list)
	args := []string{"-prepare", "--tenant=org", "-source", "node", "-import", "-", "--package-plan=plan", "-package-list", "list"}
	var out bytes.Buffer
	if err := run(t.Context(), args, strings.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	if json.Unmarshal(out.Bytes(), &s) != nil || len(s.Software) != 1 || s.Software[0].Version != "1:2.0~rc1-4" || s.Software[0].Kind != "INSTALLED" || s.Hosts[0].SoftwareState != "PARTIAL" || s.Usages != nil || s.ExpiresAt.Year() != 2026 {
		t.Fatal("expected expired partial inventory with one installed package")
	}
	if err := run(t.Context(), args, strings.NewReader(raw), shortOutput{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	args[5] = "snap"
	var file bytes.Buffer
	if err := run(t.Context(), args, nil, &file); err != nil || !bytes.Equal(out.Bytes(), file.Bytes()) {
		t.Fatal("file and stdin disagree", err)
	}
	reject := func(command []string) {
		t.Helper()
		var output bytes.Buffer
		err := run(t.Context(), command, strings.NewReader(raw), &output)
		if err == nil || output.Len() != 0 || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("expected failure without output or argument disclosure")
		}
	}
	for _, extra := range [][]string{{"-prepare"}, {"-dir", "store"}, {"-postgres=false"}, {"-export=false"}, {"-tenant", "org"}, {"-package-plan", "plan"}, {"-package-list", "list"}, {"-sbom", "anything"}, {"--help"}, {"-port", "8787"}, {"-require-checkpoint", "private-fixture"}} {
		reject(append(args, extra...))
	}
	reject(args[1:])
	reject(args[:7])
	reject(append([]string{"-dir"}, args[6:]...))
	reject([]string{"-tenant", "org", "-source", "node", "-dir", "store", "-import", "-package-plan"})
	reject([]string{"-tenant", "org", "-source", "node", "-dir", "store", "-import", "-package-list"})
	if _, err := os.Stat("store"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected ledger")
	}
	for _, path := range []string{"list", "plan", "snap"} {
		if err := os.Rename(path, "private-fixture"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("private-fixture", path); err != nil {
			t.Fatal(err)
		}
		reject(args)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename("private-fixture", path); err != nil {
			t.Fatal(err)
		}
	}
	write("list", "")
	reject(args)
	write("plan", plan("", 0))
	out.Reset()
	if err := run(t.Context(), args, nil, &out); err != nil || !bytes.Contains(out.Bytes(), []byte(`"software":[]`)) {
		t.Fatal("approved empty list", err)
	}
}
