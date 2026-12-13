package capabilities

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLinuxHostFactsRequireKernelFilesystem(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boot_id")
	if err := os.WriteFile(path, []byte(fixtureBoot), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileOn(path, procMagic); !errors.Is(err, errFilesystem) {
		t.Fatalf("ordinary file reported as a kernel interface: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileOn(fifo, procMagic); !errors.Is(err, errMalformed) {
		t.Fatalf("FIFO returned as a readable interface: %v", err)
	}
}
