package oci

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func TestRejectLinkedLayoutComponents(t *testing.T) {
	for _, part := range []string{"layout", "marker", "blobs", "sha256", "wrapper", "config", "layer"} {
		t.Run(part, func(t *testing.T) {
			f := newFixture(t)
			pin := f.pin(t)
			paths := map[string]string{
				"layout":  f.dir,
				"marker":  filepath.Join(f.dir, "oci-layout"),
				"blobs":   filepath.Join(f.dir, "blobs"),
				"sha256":  filepath.Join(f.dir, "blobs", "sha256"),
				"wrapper": blobPath(f.dir, pin),
				"config":  blobPath(f.dir, f.manifest["config"].(object)["digest"].(string)),
				"layer":   blobPath(f.dir, f.layer["digest"].(string)),
			}
			path := paths[part]
			outside := filepath.Join(t.TempDir(), "valid-target")
			if err := os.Rename(path, outside); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
			expectRejection(t, f.dir, pin, domain.CodeIntegrityFailed)
		})
	}
}

func TestRejectSpecialFile(t *testing.T) {
	for _, kind := range []string{"fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			pin := f.pin(t)
			path := blobPath(f.dir, f.layer["digest"].(string))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			case "directory":
				err = os.Mkdir(path, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			expectRejection(t, f.dir, pin, domain.CodeIntegrityFailed)
		})
	}
}

func TestReadSidecar(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "policy")
	write(t, valid, []byte("test"))
	if raw, err := ReadSidecar(valid, 4); err != nil || string(raw) != "test" {
		t.Fatalf("got %q,%v", raw, err)
	}
	if _, err := ReadSidecar(valid, 3); err == nil {
		t.Fatal("accepted oversized file")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, dir, ""} {
		if _, err := ReadSidecar(path, 4); err == nil {
			t.Fatal("accepted unsafe file")
		}
	}
}
