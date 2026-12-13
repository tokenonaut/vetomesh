package collector

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"golang.org/x/sys/unix"
)

const compactLookupTimeout = 2 * time.Second

const compactSocketName = ".compact-reexport.sock"

// Resolve the socket relative to the already verified private directory.
// Procfs keeps this pathname bounded even for long configured volume paths.
func compactLookupAddress(dir *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), compactSocketName)
}

func compactLookupKey(dir, log *os.File, id string) ([sha256.Size]byte, error) {
	var d, l unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &d); err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := unix.Fstat(int(log.Fd()), &l); err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%d:%d:%s", d.Dev, d.Ino, l.Dev, l.Ino, id))), nil
}

func checkCompactSocket(dir *os.File, requirePrivate bool) error {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), compactSocketName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || requirePrivate && st.Mode&0777 != 0600 {
		return errCorrupt
	}
	return nil
}

func removeCompactSocket(dir *os.File) error {
	if err := checkCompactSocket(dir, false); err != nil {
		return err
	}
	// A crash leaves a socket inode with no listening process.
	conn, err := net.DialTimeout("unix", compactLookupAddress(dir), compactLookupTimeout)
	if err == nil {
		conn.Close()
		return errCorrupt
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	return unix.Unlinkat(int(dir.Fd()), compactSocketName, 0)
}

func verifyLookupPeer(c *net.UnixConn, uid uint32) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { peer, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if credErr != nil || peer == nil || peer.Uid != uid {
		return os.ErrPermission
	}
	return nil
}

type compactLookup struct {
	listener *net.UnixListener
	key      [sha256.Size]byte
	done     chan struct{}
}

// EnableReexport enables local ID lookups against the recovered writer's
// committed index. Start it explicitly on each serving process.
func (s *CompactStore) EnableReexport() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	if s.lookup != nil {
		return nil
	}
	key, err := compactLookupKey(s.base.dir, s.log, s.base.id)
	if err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: compactLookupAddress(s.base.dir), Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(compactLookupAddress(s.base.dir), 0600); err != nil {
		listener.Close()
		return err
	}
	lookup := &compactLookup{listener: listener, key: key, done: make(chan struct{})}
	s.lookup = lookup
	go lookup.serve(s)
	return nil
}

func (l *compactLookup) serve(s *CompactStore) {
	defer close(l.done)
	var active sync.WaitGroup
	defer active.Wait()
	slots := make(chan struct{}, 16)
	for {
		conn, err := l.listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { <-slots }()
				defer conn.Close()
				if conn.SetDeadline(time.Now().Add(compactLookupTimeout)) != nil || verifyLookupPeer(conn, uint32(os.Geteuid())) != nil {
					return
				}
				var request [sha256.Size + 36]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil || [sha256.Size]byte(request[:sha256.Size]) != l.key || !eventID.Match(request[sha256.Size:]) {
					return
				}
				s.published.RLock()
				offset, found := s.index[string(request[sha256.Size:])]
				end := s.state.End
				s.published.RUnlock()
				if !found {
					return
				}
				var response [16]byte
				binary.BigEndian.PutUint64(response[:], uint64(offset))
				binary.BigEndian.PutUint64(response[8:], uint64(end))
				_, _ = conn.Write(response[:])
			}()
		default:
			conn.Close()
		}
	}
}

func readCompactCommitted(dir, id, event string) (telemetry.Envelope, telemetry.CommitProof, error) {
	var empty telemetry.Envelope
	var none telemetry.CommitProof
	if !eventID.MatchString(event) {
		return empty, none, telemetry.ErrInvalidObservation
	}
	base, err := openStoreDirectory(dir, id)
	if err != nil {
		return empty, none, err
	}
	defer base.Close()
	log, err := openCompactLog(base.dir, syscall.O_RDONLY)
	if err != nil {
		return empty, none, err
	}
	defer log.Close()
	key, err := compactLookupKey(base.dir, log, id)
	if err != nil {
		return empty, none, err
	}
	if err := checkCompactSocket(base.dir, true); err != nil {
		return empty, none, err
	}
	c, err := net.DialTimeout("unix", compactLookupAddress(base.dir), compactLookupTimeout)
	if err != nil {
		return empty, none, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(compactLookupTimeout)); err != nil {
		return empty, none, err
	}
	if err := verifyLookupPeer(c.(*net.UnixConn), uint32(os.Geteuid())); err != nil {
		return empty, none, err
	}
	if _, err := c.Write(append(key[:], event...)); err != nil {
		return empty, none, err
	}
	var raw [16]byte
	if _, err := io.ReadFull(c, raw[:]); err != nil {
		return empty, none, err
	}
	offset, end := int64(binary.BigEndian.Uint64(raw[:])), int64(binary.BigEndian.Uint64(raw[8:]))
	if offset < 0 || end <= offset || end > 32<<30 {
		return empty, none, errCorrupt
	}
	e, p, _, err := readCompactRecord(base, log, offset, end)
	if err != nil {
		return empty, none, err
	}
	if e.ID() != event {
		return empty, none, errors.New("compact index does not identify the requested record")
	}
	return e, p, nil
}
