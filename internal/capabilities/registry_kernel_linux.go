package capabilities

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LocalRegistryKernel measures fixed procfs and sysfs objects in this process's namespaces.
func LocalRegistryKernel() (build, config, cgroup HostFact[string]) {
	build = readHostFact(func(p string) (io.ReadCloser, error) { return openFileOn(p, sysMagic) }, "/sys/kernel/notes", readKernelBuildID)
	proc := func(p string) (io.ReadCloser, error) { return openFileOn(p, procMagic) }
	config = readHostFact(proc, "/proc/config.gz", readKernelConfig)
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/sys/fs/cgroup", &fs); err != nil {
		cgroup = measured("", err)
	} else {
		magic := int64(fs.Type)
		if magic == unix.TMPFS_MAGIC {
			// A v1 host commonly mounts its individual controllers below a tmpfs.
			mounts := readHostFact(proc, "/proc/self/mountinfo", legacyControllerMounts)
			if mounts.State != "OBSERVED" {
				return build, config, mounts
			}
			magic = unix.CGROUP_SUPER_MAGIC
		}
		cgroup = readHostFact(proc, "/proc/self/cgroup", func(r io.Reader) (string, error) { return readCgroupVersion(r, magic) })
	}
	return
}

func boundedKernelBytes(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(b)) > max {
		return nil, errOversized
	}
	return b, err
}

func readKernelBuildID(r io.Reader) (string, error) {
	b, err := boundedKernelBytes(r, 1<<20)
	if err != nil {
		return "", err
	}
	var id string
	for len(b) > 0 {
		if len(b) < 12 {
			return "", errMalformed
		}
		namesz, descsz, kind := uint64(binary.NativeEndian.Uint32(b)), uint64(binary.NativeEndian.Uint32(b[4:])), binary.NativeEndian.Uint32(b[8:])
		descAt := 12 + ((namesz + 3) &^ uint64(3))
		next := descAt + ((descsz + 3) &^ uint64(3))
		if next > uint64(len(b)) {
			return "", errMalformed
		}
		if kind == 3 && bytes.Equal(b[12:12+namesz], []byte("GNU\x00")) {
			if id != "" || descsz < 16 || descsz > 64 {
				return "", errMalformed
			}
			id = hex.EncodeToString(b[descAt : descAt+descsz])
		}
		b = b[next:]
	}
	if id == "" {
		return "", errFormat
	}
	return id, nil
}

var configAssignment = regexp.MustCompile("(?m)^CONFIG_[A-Za-z0-9_]+=.+$")

func readKernelConfig(r io.Reader) (string, error) {
	b, err := boundedKernelBytes(r, 2<<20)
	if err != nil {
		return "", err
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", errMalformed
	}
	defer z.Close()
	config, err := boundedKernelBytes(z, 8<<20)
	if err != nil {
		return "", err
	}
	if !configAssignment.Match(config) || bytes.IndexByte(config, 0) >= 0 {
		return "", errMalformed
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(config)), nil
}

// Report a version only when membership and the cgroup filesystem agree.
// Hybrid layouts remain unknown.
func readCgroupVersion(r io.Reader, magic int64) (string, error) {
	data, err := readLine(r, 64<<10)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(data, "0::/") && !strings.Contains(data, "\n") && magic == unix.CGROUP2_SUPER_MAGIC {
		return "v2", nil
	}
	if magic != unix.CGROUP_SUPER_MAGIC {
		return "", errFormat
	}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 || fields[1] == "" || !strings.HasPrefix(fields[2], "/") {
			return "", errMalformed
		}
		n, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil || n == 0 {
			return "", errFormat
		}
	}
	return "v1", nil
}

func legacyControllerMounts(r io.Reader) (string, error) {
	data, err := readLine(r, 1<<20)
	if err != nil {
		return "", err
	}
	observed := false
	for _, line := range strings.Split(data, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, fs := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 6 || len(fs) < 3 {
			return "", errMalformed
		}
		if !strings.HasPrefix(fields[4], "/sys/fs/cgroup/") {
			continue
		}
		if fs[0] == "cgroup2" {
			return "", errFormat
		}
		if fs[0] == "cgroup" {
			observed = true
		}
	}
	if !observed {
		return "", errFormat
	}
	return "v1", nil
}
