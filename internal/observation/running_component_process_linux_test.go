package observation

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestComponentPIDFDMatchesExactTaskInProcFS(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	root, err := os.Open("/proc")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err == unix.ENOSYS {
		t.Skip("kernel has no pidfd implementation")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pidfd)
	if !componentPidfdMatches(root, pidfd, int32(cmd.Process.Pid)) || componentPidfdMatches(root, pidfd, int32(os.Getpid())) {
		t.Fatal("held kernel pidfd must identify only the enrolled process in this procfs view")
	}
	foreign, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if componentPidfdMatches(foreign, pidfd, int32(cmd.Process.Pid)) {
		t.Fatal("accepted an fdinfo view outside procfs")
	}
}
