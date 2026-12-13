package nodesource

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"
)

const (
	// RedactionProfile identifies the allowed, upstream field-filtered export.
	RedactionProfile = "tetragon-1.8-vm37-fields-v1"
	maxLine          = 4096
)

var errInput = errors.New("unsafe or unavailable enrolled export input")

// Vetting all components prevents substituting an export using a symlink.
func openTrusted(path string, directory bool) (*os.File, error) {
	return openPath(path, directory, false)
}

// Projected inputs originate outside the source UID's write authority.
// Check the open descriptor of every path component, including the root.
func openProjectedInput(path string) (*os.File, error) {
	return openPath(path, false, true)
}

func openPath(path string, directory, independent bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errInput
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "/")
	if independent {
		var root unix.Stat_t
		if unix.Fstat(fd, &root) != nil || root.Uid != 0 || root.Mode&0022 != 0 {
			dir.Close()
			return nil, errInput
		}
	}
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		ancestor := i < len(parts)-1
		wantDir := ancestor || directory
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if wantDir {
			flags |= unix.O_DIRECTORY
		}
		if ancestor && independent {
			// A producer may only have search permission on an ancestor.
			flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		fd, err := unix.Openat(int(dir.Fd()), part, flags, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = os.NewFile(uintptr(fd), part)
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		owner := st.Uid == 0 || !independent && st.Uid == uint32(os.Geteuid())
		stickyAncestor := !independent && ancestor && st.Uid == 0 && st.Mode&unix.S_ISVTX != 0
		regular := st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1
		if err != nil || !owner || st.Mode&0022 != 0 && !stickyAncestor ||
			wantDir && st.Mode&unix.S_IFMT != unix.S_IFDIR || !wantDir && !regular {
			dir.Close()
			return nil, errInput
		}
	}
	return dir, nil
}

type fileID struct {
	Inode, Device uint64
	BirthSecond   int64
	BirthNano     uint32
}

func (id fileID) birth() time.Time {
	return time.Unix(id.BirthSecond, int64(id.BirthNano))
}

func exportIdentity(f *os.File) (fileID, int64, error) {
	var s unix.Statx_t
	flags := unix.STATX_BTIME | unix.STATX_INO | unix.STATX_SIZE
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, flags, &s); err != nil ||
		s.Mask&uint32(flags) != uint32(flags) || s.Size > uint64(^uint64(0)>>1) || s.Ino == 0 || s.Btime.Sec <= 0 {
		return fileID{}, 0, errInput
	}
	return fileID{s.Ino, unix.Mkdev(s.Dev_major, s.Dev_minor), s.Btime.Sec, s.Btime.Nsec}, int64(s.Size), nil
}

// anchor verifies the bytes ending at a previously committed source offset.
func (s *Source) anchor(f *os.File, offset int64) ([32]byte, error) {
	var buf [maxLine + 1]byte
	width := maxLine
	if s.cfg.RedactionProfile == ProjectedMarkerRedactionProfile {
		// Include the entire bounded raw record and the LF separator.
		width++
	}
	length := min(int64(width), offset)
	if _, err := f.ReadAt(buf[:length], offset-length); err != nil && length != 0 {
		return [32]byte{}, err
	}
	return sha256.Sum256(buf[:length]), nil
}

type eventPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Container struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"container"`
}

type traceRecord struct {
	Node  string    `json:"node_name"`
	Time  time.Time `json:"time"`
	Trace struct {
		Policy  string `json:"policy_name"`
		Subsys  string `json:"subsys"`
		Event   string `json:"event"`
		Action  string `json:"action"`
		Process struct {
			Pod eventPod `json:"pod"`
		} `json:"process"`
	} `json:"process_tracepoint"`
}

func decode(raw []byte, target any) bool {
	strict, err := kjson.UnmarshalStrict(raw, target)
	return err == nil && len(strict) == 0
}

func nameMatch(raw []byte, cfg Config, now time.Time) (time.Time, bool) {
	var r traceRecord
	if !decode(raw, &r) {
		return time.Time{}, false
	}
	w := r.Trace.Process.Pod
	return r.Time, r.Node == "vm37-node" && !r.Time.Before(cfg.NotBefore) && !r.Time.After(now) &&
		r.Trace.Policy == cfg.Enrollment.PolicyName() && r.Trace.Subsys == "syscalls" &&
		r.Trace.Event == "sys_enter_getpid" && r.Trace.Action == "KPROBE_ACTION_POST" &&
		w.Namespace == "vm37" && w.Name == "vm37-observer" && w.UID == cfg.Enrollment.PodUID &&
		w.Container.Name == "target" && w.Container.ID == cfg.Enrollment.ContainerID
}

// ReadConfig reads the independently provisioned configuration on a trusted
// local path. Export lines never control credentials, paths or identities.
func ReadConfig(path string) (Config, error) {
	var cfg Config
	f, err := openTrusted(path, false)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (16<<10)+1))
	if err != nil || len(raw) > 16<<10 || !decode(raw, &cfg) {
		return cfg, errors.New("invalid enrolled source configuration")
	}
	return cfg, cfg.validate()
}
