package observation

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type componentMountLease struct {
	file *os.File
	path string
	id   unix.Stat_t
}

func openComponentMountLease(fd int, path string) (*componentMountLease, error) {
	if fd < 3 || !scopedSocketParents(path, true) {
		return nil, errMountWitness
	}
	file := os.NewFile(uintptr(fd), "inherited-mount-lease")
	if file == nil {
		return nil, errMountWitness
	}
	unix.CloseOnExec(fd)
	l := &componentMountLease{file: file, path: path}
	if unix.Fstat(fd, &l.id) != nil || !l.current() {
		file.Close()
		return nil, errMountWitness
	}
	return l, nil
}

func (l *componentMountLease) current() bool {
	var held, path unix.Stat_t
	fd := int(l.file.Fd())
	if !scopedSocketParents(l.path, true) ||
		unix.Fstat(fd, &held) != nil || !l.matches(held) ||
		unix.Lstat(l.path, &path) != nil || !l.matches(path) {
		return false
	}
	return activeComponentLease(fd, held)
}

func activeComponentLease(fd int, held unix.Stat_t) bool {
	proc, err := os.OpenFile("/proc", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer proc.Close()
	info, err := readComponentProc(proc, "self/fdinfo/"+strconv.Itoa(fd))
	if err != nil {
		return false
	}
	// Linux prints flock state on the original open file description, and
	// omits it from fdinfo for an independently opened copy of this inode.
	// Inspect it without acquiring a new lock or converting the original.
	var found bool
	for line := range strings.SplitSeq(info, "\n") {
		if !strings.HasPrefix(line, "lock:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "lock:"))
		if found || len(fields) != 8 || fields[1] != "FLOCK" || fields[2] != "ADVISORY" || fields[3] != "WRITE" ||
			fields[6] != "0" || fields[7] != "EOF" || !matchingLeaseLock(fields[5], held) {
			return false
		}
		found = true
	}
	return found
}

func (l *componentMountLease) matches(st unix.Stat_t) bool {
	return st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && st.Uid == 0 &&
		st.Dev == l.id.Dev && st.Ino == l.id.Ino && st.Ctim == l.id.Ctim
}

func matchingLeaseLock(object string, st unix.Stat_t) bool {
	major, rest, split := strings.Cut(object, ":")
	minor, inode, splitMinor := strings.Cut(rest, ":")
	if !split || !splitMinor {
		return false
	}
	dev, ino, ok := mappingObject(major+":"+minor, inode)
	return ok && dev == st.Dev && ino == st.Ino
}
