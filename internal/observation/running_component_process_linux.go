package observation

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type componentProcess struct {
	proc, exe *os.File
	pidfd     int
	exeID     unix.Stat_t
	pid       int32
	start     uint64
	cgroup    string
	groupID   unix.Stat_t
}

func openComponentProcess(e componentEnrollment) (_ *componentProcess, err error) {
	p := &componentProcess{pid: e.PID, start: e.StartTicks}
	p.pidfd, err = unix.PidfdOpen(int(e.PID), 0)
	if err != nil {
		return nil, errScope
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	root, err := os.OpenFile("/proc", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errScope
	}
	defer root.Close()
	fd, err := openComponentProc(root, strconv.FormatInt(int64(e.PID), 10), unix.O_DIRECTORY)
	if err != nil {
		return nil, errScope
	}
	p.proc = fd
	if !componentPidfdMatches(root, p.pidfd, p.pid) {
		return nil, errScope
	}
	data, err := p.readProc("cgroup")
	if err != nil {
		return nil, errScope
	}
	p.cgroup = strings.TrimSuffix(strings.TrimPrefix(data, "0::"), "\n")
	if data != "0::"+p.cgroup+"\n" || !componentCgroupMatches(p.cgroup, e.PodUID, strings.TrimPrefix(e.ContainerID, "containerd://")) {
		return nil, errScope
	}
	p.groupID, err = componentCgroupIdentity(p.cgroup)
	if err != nil || !p.identityCurrent() {
		return nil, errScope
	}
	// Follow the kernel's magic link relative to the held proc directory. The
	// installed package pathname is deliberately never opened.
	exe, err := unix.Openat(int(p.proc.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errScope
	}
	p.exe = os.NewFile(uintptr(exe), "running-executable")
	if unix.Fstat(exe, &p.exeID) != nil || p.exeID.Mode&unix.S_IFMT != unix.S_IFREG || p.exeID.Size < 4 || p.exeID.Size > 512<<20 || !p.current() {
		return nil, errScope
	}
	return p, nil
}

func componentFilesystem(file *os.File, want int64) bool {
	var fs unix.Statfs_t
	return file != nil && unix.Fstatfs(int(file.Fd()), &fs) == nil && int64(fs.Type) == want
}

func (p *componentProcess) close() {
	if p.exe != nil {
		p.exe.Close()
	}
	if p.proc != nil {
		p.proc.Close()
	}
	unix.Close(p.pidfd)
}

func (p *componentProcess) readProc(name string) (string, error) {
	return readComponentProc(p.proc, name)
}

func openComponentProc(parent *os.File, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW|flags, 0)
	if err != nil {
		return nil, errScope
	}
	file := os.NewFile(uintptr(fd), name)
	var from, to unix.Stat_t
	if !componentFilesystem(file, unix.PROC_SUPER_MAGIC) || !componentFilesystem(parent, unix.PROC_SUPER_MAGIC) ||
		unix.Fstat(int(parent.Fd()), &from) != nil || unix.Fstat(fd, &to) != nil || from.Dev != to.Dev {
		file.Close()
		return nil, errScope
	}
	return file, nil
}

func readComponentProc(parent *os.File, name string) (string, error) {
	file, err := openComponentProc(parent, name, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(data) > 8192 {
		return "", errScope
	}
	return string(data), nil
}

func componentPidfdMatches(proc *os.File, fd int, pid int32) bool {
	data, err := readComponentProc(proc, "self/fdinfo/"+strconv.Itoa(fd))
	if err != nil {
		return false
	}
	// These IDs are rendered in the procfs mount's PID namespace. pidfd_open
	// selected the task in the caller's namespace, which can differ.
	want := strconv.FormatInt(int64(pid), 10)
	var foundPID, foundNS bool
	for _, line := range strings.Split(data, "\n") {
		name, value, _ := strings.Cut(line, ":")
		if name != "Pid" && name != "NSpid" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 || fields[0] != want {
			return false
		}
		if name == "Pid" {
			if foundPID || len(fields) != 1 {
				return false
			}
			foundPID = true
			continue
		}
		if foundNS {
			return false
		}
		for _, field := range fields[1:] {
			value, err := strconv.ParseUint(field, 10, 31)
			if err != nil || value == 0 {
				return false
			}
		}
		foundNS = true
	}
	return foundPID && foundNS
}

func (p *componentProcess) identityCurrent() bool {
	stat, err := p.readProc("stat")
	if err != nil || !strings.HasPrefix(stat, strconv.FormatInt(int64(p.pid), 10)+" (") {
		return false
	}
	end := strings.LastIndex(stat, ") ")
	if end < 0 {
		return false
	}
	// The command name may contain spaces and closing parentheses. At index
	// 19 after the name is field 22, the boot-relative process start time.
	fields := strings.Fields(stat[end+2:])
	if len(fields) < 20 {
		return false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start != p.start {
		return false
	}
	cgroup, err := p.readProc("cgroup")
	if err != nil || cgroup != "0::"+p.cgroup+"\n" {
		return false
	}
	group, err := componentCgroupIdentity(p.cgroup)
	if err != nil || group.Dev != p.groupID.Dev || group.Ino != p.groupID.Ino {
		return false
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(p.pidfd), Events: unix.POLLIN}}, 0)
	return err == nil && n == 0
}

func (p *componentProcess) current() bool {
	var fd, current unix.Stat_t
	return p.identityCurrent() && unix.Fstat(int(p.exe.Fd()), &fd) == nil && unix.Fstatat(int(p.proc.Fd()), "exe", &current, 0) == nil &&
		sameBackingExecutable(p.exeID, fd) && sameBackingExecutable(p.exeID, current)
}

func sameBackingExecutable(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mode == b.Mode && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}

func (p *componentProcess) digest(ctx context.Context) (string, error) {
	var magic [4]byte
	if _, err := p.exe.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return "", errScope
	}
	h := sha256.New()
	for left := p.exeID.Size; left > 0; {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, err := io.CopyN(h, p.exe, min(left, 1<<20))
		if err != nil {
			return "", errScope
		}
		left -= n
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

func componentCgroupMatches(path, pod, container string) bool {
	escaped := strings.ReplaceAll(pod, "-", "_")
	for _, qos := range []string{"", "besteffort", "burstable"} {
		fs, systemd, prefix := "/kubepods/", "/kubepods.slice/", "kubepods-"
		if qos != "" {
			fs += qos + "/"
			systemd += prefix + qos + ".slice/"
			prefix += qos + "-"
		}
		if path == fs+"pod"+pod+"/"+container || path == systemd+prefix+"pod"+escaped+".slice/cri-containerd-"+container+".scope" {
			return true
		}
	}
	return false
}

func componentCgroupIdentity(path string) (unix.Stat_t, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var st unix.Stat_t
	fd, err := unix.Open("/sys/fs/cgroup", flags, 0)
	if err != nil {
		return st, errScope
	}
	defer func() { unix.Close(fd) }()
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return st, errScope
	}
	for _, name := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, err := unix.Openat(fd, name, flags, 0)
		if err != nil {
			return st, errScope
		}
		unix.Close(fd)
		fd = next
		if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return st, errScope
		}
	}
	return st, nil
}
