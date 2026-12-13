package ledger_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
)

func openStore(t *testing.T, dir string) *ledger.Store {
	t.Helper()
	s, err := ledger.Open(dir, "tenant", "source")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestExclusiveTenantAndSource(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	if other, err := ledger.Open(dir, "tenant", "source"); err == nil {
		other.Close()
		t.Fatal("second writer opened")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"other", "source"}, {"tenant", "other"}, {"", "source"}} {
		if other, err := ledger.Open(dir, pair[0], pair[1]); err == nil {
			other.Close()
			t.Fatal("opened ledger under a different identity")
		}
	}
	openStore(t, dir)
}

func TestRecoveryNeverPromotesPendingOrCorruptHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openStore(t, dir)
	importSnapshot(t, s, roster("first", 1))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(dir, "ledger.pending")
	if err := os.WriteFile(temp, []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	// An unrelated invocation must not remove the pending file.
	if other, err := ledger.Open(dir, "tenant", "other"); err == nil {
		other.Close()
		t.Fatal("identity mismatch accepted")
	}
	if _, err := os.Stat(temp); err != nil {
		t.Error(err)
	}
	s = openStore(t, dir)
	if got := state(t, s, ""); got.Snapshot.SnapshotID != "first" {
		t.Fatal(got)
	}
	importSnapshot(t, s, roster("second", 2))
	file := filepath.Join(dir, "ledger.json")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("second"), []byte("change"), 1)
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.State("", now); err == nil {
		t.Fatal("served corrupt history")
	}
	if err = s.Import(wire(t, roster("third", 3)), now); err == nil {
		t.Fatal("overwrote corrupt history")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := ledger.Open(dir, "tenant", "source"); err == nil {
		other.Close()
		t.Fatal("opened corrupt history")
	}
}

func TestDirectoryAndFileBoundaries(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	s := openStore(t, dir)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.State("", now); err == nil {
		t.Fatal("read after close")
	}
	reject := func(path string) {
		t.Helper()
		if other, err := ledger.Open(path, "tenant", "source"); err == nil {
			other.Close()
			t.Fatal("unsafe storage accepted")
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	reject(link)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	reject(dir)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "ledger.json")
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	reject(dir)
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	copy := filepath.Join(base, "other")
	if err := os.Rename(file, copy); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(copy, file); err != nil {
		t.Fatal(err)
	}
	reject(dir)
}

func TestOpenRejectsAmbiguousIdentity(t *testing.T) {
	for _, id := range []string{"", "a b", "a\nb", "value\x00"} {
		dir := filepath.Join(t.TempDir(), "state")
		if s, err := ledger.Open(dir, id, "source"); err == nil {
			s.Close()
			t.Errorf("accepted %q", id)
		}
	}
}
