package sensorproof

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type process struct{ proc, pidfd int }

func openPeer(fd int, uid uint32) (process, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Uid != uid || cred.Pid <= 0 {
		return process{}, errProof
	}
	pidfd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		return process{}, errProof
	}
	p, err := openProcess(int(cred.Pid), pidfd)
	if err != nil {
		_ = unix.Close(pidfd)
	}
	return p, err
}

func openProcess(pid, pidfd int) (process, error) {
	proc, err := unix.Open(fmt.Sprintf("/proc/%d", pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return process{}, errProof
	}
	p := process{proc, pidfd}
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || !p.alive() {
		_ = unix.Close(proc)
		return process{}, errProof
	}
	return p, nil
}

func pidfdPID(fd int) (int, error) {
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || (fs.Type != unix.ANON_INODE_FS_MAGIC && fs.Type != unix.PID_FS_MAGIC) || !pidfdAlive(fd) {
		return 0, errProof
	}
	info, err := unix.Open(fmt.Sprintf("/proc/self/fdinfo/%d", fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, errProof
	}
	if unix.Fstatfs(info, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		_ = unix.Close(info)
		return 0, errProof
	}
	return parsePID(readProc(info))
}

func parsePID(raw string) (int, error) {
	pid := 0
	for _, line := range strings.Split(raw, "\n") {
		value, ok := strings.CutPrefix(line, "Pid:")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		parsed, err := strconv.ParseInt(value, 10, 32)
		if pid != 0 || err != nil || parsed <= 0 || strconv.FormatInt(parsed, 10) != value {
			return 0, errProof
		}
		pid = int(parsed)
	}
	if pid == 0 {
		return 0, errProof
	}
	return pid, nil
}

func connPeer(conn *net.UnixConn, uid uint32) (process, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return process{}, err
	}
	var peer process
	opened := false
	if controlErr := raw.Control(func(fd uintptr) {
		peer, err = openPeer(int(fd), uid)
		opened = err == nil
	}); controlErr != nil {
		if opened {
			peer.close()
		}
		return process{}, controlErr
	}
	return peer, err
}

func (p process) close() {
	_ = unix.Close(p.proc)
	_ = unix.Close(p.pidfd)
}

func (p process) alive() bool {
	return pidfdAlive(p.pidfd)
}

func pidfdAlive(fd int) bool {
	ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	return err == nil && ready == 0
}

func (p process) cgroup() string {
	if !p.alive() {
		return ""
	}
	raw := p.procFile("cgroup")
	for _, line := range strings.Split(raw, "\n") {
		path, ok := strings.CutPrefix(line, "0::/")
		if ok && path != "" {
			return "/" + path
		}
	}
	return ""
}

func (p process) rootUID() bool {
	for _, line := range strings.Split(p.procFile("status"), "\n") {
		if value, ok := strings.CutPrefix(line, "Uid:"); ok {
			return strings.Join(strings.Fields(value), " ") == "0 0 0 0"
		}
	}
	return false
}

func (p process) procFile(name string) string {
	fd, err := unix.Openat(p.proc, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	raw := readProc(fd)
	if !p.alive() {
		return ""
	}
	return raw
}

func readProc(fd int) string {
	f := os.NewFile(uintptr(fd), "peer-proc-file")
	defer f.Close()
	const limit = 8 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return ""
	}
	return string(raw)
}

func (p process) inContainer(id string) bool {
	id = strings.TrimPrefix(id, "containerd://")
	name := filepath.Base(p.cgroup())
	return name == id || name == "cri-containerd-"+id+".scope"
}

type imageIdentity struct {
	device, inode uint64
	size          int64
	mode, uid     uint32
	changed, mod  unix.Timespec
}

func fileIdentity(st unix.Stat_t) imageIdentity {
	return imageIdentity{st.Dev, st.Ino, st.Size, st.Mode, st.Uid, st.Ctim, st.Mtim}
}

type executable struct {
	file   *os.File
	id     imageIdentity
	digest string
}

func (e *executable) close() {
	if e.file != nil {
		_ = e.file.Close()
	}
}

func (e *executable) match(ctx context.Context, p process, expected string) error {
	fd, err := unix.Openat(p.proc, "exe", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return errProof
	}
	f := os.NewFile(uintptr(fd), "peer-executable")
	defer func() {
		if e.file != f {
			f.Close()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 ||
		st.Uid != 0 || st.Size <= 0 || st.Size > 512<<20 {
		return errProof
	}
	id := fileIdentity(st)
	// Retain the checked inode to rule out inode reuse. A change to the
	// inode or its metadata requires a fresh digest of the pinned bytes.
	cached := e.file != nil && e.id == id && e.digest == expected
	if !cached {
		h := sha256.New()
		for left := st.Size; left > 0; {
			if ctx.Err() != nil {
				return errProof
			}
			n, err := io.CopyN(h, f, min(left, 1<<20))
			if err != nil {
				return errProof
			}
			left -= n
		}
		if fmt.Sprintf("sha256:%x", h.Sum(nil)) != expected || unix.Fstat(fd, &st) != nil || fileIdentity(st) != id {
			return errProof
		}
	}
	if unix.Fstatat(p.proc, "exe", &st, 0) != nil || fileIdentity(st) != id || !p.alive() || ctx.Err() != nil {
		return errProof
	}
	if !cached {
		e.close()
		e.file, e.id, e.digest = f, id, expected
	}
	return nil
}
