package observation

import (
	"crypto/sha256"

	"fmt"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/nodeinstall"
)

// The executing image remains the compiler for this process. Resolve the
// kernel's self/exe magic link through a verified procfs directory.
var executingCompiler = sync.OnceValues(func() (string, error) {
	fd, err := syscall.Open("/proc/self", syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	var fs syscall.Statfs_t
	if syscall.Fstatfs(fd, &fs) != nil || fs.Type != 0x9fa0 {
		return "", ErrNodeInstallation
	}
	exe, err := syscall.Openat(fd, "exe", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(exe), "running compiler")
	defer f.Close()
	info, err := f.Stat()
	const max = 512 << 20
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return "", ErrNodeInstallation
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil || n != info.Size() {
		return "", ErrNodeInstallation
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
})

func readLocalNodeHost() (capabilities.HostFacts, string, error) {
	compiler, err := executingCompiler()
	return capabilities.LocalHostFacts(), compiler, err
}

func readNodeConfig() ([]byte, error) { return nodeinstall.Read("node-plan.json") }
