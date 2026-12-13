package nodeinstall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNodeConfigRejectsUnsafeComponents(t *testing.T) {
	temp := t.TempDir()
	dir, err := os.Open(temp)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	child := filepath.Join(temp, "config")
	if err := os.WriteFile(child, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(temp, "link")); err != nil {
		t.Fatal(err)
	}
	if f, err := openNodeComponent(dir, "link", false); err == nil {
		f.Close()
		t.Fatal("followed configuration symlink")
	}
	if err := os.Chmod(child, 0664); err != nil {
		t.Fatal(err)
	}
	if f, err := openNodeComponent(dir, "config", false); err == nil {
		f.Close()
		t.Fatal("accepted writable configuration")
	}
	if err := os.Chmod(child, 0640); err != nil {
		t.Fatal(err)
	}
	f, err := openNodeComponent(dir, "config", false)
	if f != nil {
		f.Close()
	}
	if (err == nil) != (os.Getuid() == 0) {
		t.Fatalf("file owner check: %v", err)
	}
}
