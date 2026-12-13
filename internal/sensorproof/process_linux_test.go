package sensorproof

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExecutableCacheRequiresExactDigestEvenOnTheSameInode(t *testing.T) {
	dir := t.TempDir()
	const binary = "/bin/true"
	if err := os.Symlink(binary, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	proc, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(proc)
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pidfd)
	body, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	var cache executable
	defer cache.close()
	p := process{proc, pidfd}
	if err := cache.match(t.Context(), p, want); err != nil {
		t.Fatal(err)
	}
	checked := cache.file
	if err := cache.match(t.Context(), p, want); err != nil || cache.file != checked {
		t.Fatalf("unchanged executable evidence was not retained: %v", err)
	}
	if err := cache.match(t.Context(), p, "sha256:"+strings.Repeat("0", 64)); err == nil || cache.file != checked {
		t.Fatalf("same file identity bypassed the requested digest: %v", err)
	}
}

func TestPIDFDRequiresAnActualLiveProcess(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if pid, err := pidfdPID(fd); err != nil || pid != os.Getpid() {
		t.Fatalf("pidfd did not identify original kernel peer: %d %v", pid, err)
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := pidfdPID(int(f.Fd())); err == nil {
		t.Fatal("an unrelated descriptor substituted for the process proof")
	}
	for _, raw := range []string{"NSpid:\t12", "Pid:\t-1", "Pid:\t12\nPid:\t12", "Pid:\t12 13", "Pid:\t+12", "Pid:\t0"} {
		if _, err := parsePID(raw); err == nil {
			t.Fatalf("invalid kernel peer information accepted: %q", raw)
		}
	}
}
