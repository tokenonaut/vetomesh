// Package collector implements a collector-side final file destination on Linux.
package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"golang.org/x/sys/unix"
)

const (
	identityFile = "destination.v1"
	pendingFile  = ".collector-pending"
	maxRecord    = 2 * telemetry.MaxNativeBytes
	maxIdentity  = 256
	readableMode = "committed-links-v1\n"
)

var (
	eventID    = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	errCorrupt = errors.New("invalid collector destination record")
)

// Store binds one administrator-provisioned directory to its durable identity.
type Store struct {
	mu       sync.Mutex
	dir      *os.File
	id       string
	readable bool
}

func openStoreDirectory(dir, id string) (*Store, error) {
	s := &Store{id: id}
	if _, err := telemetry.NewCollector(s, telemetry.FinalDestinationCommit, id); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	s.dir = os.NewFile(uintptr(fd), dir)
	st, err := s.dir.Stat()
	if err == nil && (st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = os.ErrPermission
	}
	if err != nil {
		s.dir.Close()
		return nil, err
	}
	return s, nil
}

func lock(dir, id string) (*Store, error) {
	s, err := openStoreDirectory(dir, id)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(s.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		s.dir.Close()
		return nil, err
	}
	return s, nil
}

// Initialize provisions an existing private, empty directory. Open never creates it.
func Initialize(dir, id string) error {
	s, err := lock(dir, id)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err = s.dir.Readdirnames(1); err != io.EOF {
		if err == nil {
			return os.ErrExist
		}
		return err
	}
	return persist(s.dir, identityFile, []byte(id+"\n"))
}

func Open(dir, id string) (*Store, error) {
	s, err := lock(dir, id)
	if err != nil {
		return nil, err
	}
	err = s.readIdentity()
	if err == nil {
		if s.readable {
			err = s.recoverUnsealed()
		} else {
			err = discardPending(s.dir, nil)
		}
	}
	if err == nil {
		err = s.dir.Sync()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) readIdentity() error {
	b, err := readFile(s.dir, identityFile, maxIdentity)
	if err != nil {
		return err
	}
	switch string(b) {
	case s.id + "\n":
	case s.id + "\n" + readableMode:
		s.readable = true
	default:
		return errors.New("collector destination identity mismatch")
	}
	return nil
}

// EnableReexport upgrades an offline store after recovering and syncing its directory.
func EnableReexport(dir, id string) error {
	s, err := Open(dir, id)
	if err != nil {
		return err
	}
	defer s.Close()
	if s.readable {
		return nil
	}
	return persist(s.dir, identityFile, []byte(id+"\n"+readableMode))
}

func readCommitted(dir, storeID, event string) (telemetry.Envelope, telemetry.CommitProof, error) {
	s, err := openStoreDirectory(dir, storeID)
	if err != nil {
		return telemetry.Envelope{}, telemetry.CommitProof{}, err
	}
	defer s.Close()
	if err := s.readIdentity(); err != nil {
		return telemetry.Envelope{}, telemetry.CommitProof{}, err
	}
	if !s.readable {
		return telemetry.Envelope{}, telemetry.CommitProof{}, errors.New("collector store requires enable-reexport")
	}
	return s.read(event)
}

func (s *Store) recoverUnsealed() error {
	// Make any surviving event link durable before removing its staging link.
	if err := s.dir.Sync(); err != nil {
		return err
	}
	return discardPending(s.dir, func(st syscall.Stat_t) error {
		data, err := readFileWithLinks(s.dir, pendingFile, maxRecord, 2)
		if err != nil {
			return err
		}
		e, _, err := s.decodeRecord(data)
		if err != nil {
			return err
		}
		var link unix.Stat_t
		if err := unix.Fstatat(int(s.dir.Fd()), e.ID()+".event", &link, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if uint64(link.Dev) != uint64(st.Dev) || uint64(link.Ino) != uint64(st.Ino) || link.Nlink != 2 {
			return errCorrupt
		}
		return nil
	})
}

func discardPending(dir *os.File, checkLinked func(syscall.Stat_t) error) error {
	const oPath = 0x200000 // Linux O_PATH opens metadata even for mode 000.
	dirfd := int(dir.Fd())
	fd, err := syscall.Openat(dirfd, pendingFile, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&07777&^0600 != 0 ||
		st.Uid != uint32(os.Geteuid()) || st.Size > maxRecord {
		return errCorrupt
	}
	if st.Nlink != 1 {
		if st.Nlink != 2 || checkLinked == nil {
			return errCorrupt
		}
		if err := checkLinked(st); err != nil {
			return err
		}
	}
	return syscall.Unlinkat(dirfd, pendingFile)
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == nil {
		return nil
	}
	err := s.dir.Close()
	s.dir = nil
	return err
}

func readFile(dir *os.File, name string, limit int64) ([]byte, error) {
	return readFileWithLinks(dir, name, limit, 1)
}

func readFileWithLinks(dir *os.File, name string, limit int64, links uint64) ([]byte, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		uint64(st.Sys().(*syscall.Stat_t).Nlink) != links || st.Size() < 1 || st.Size() > limit {
		return nil, errCorrupt
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != st.Size() {
		return nil, errCorrupt
	}
	return data, nil
}

func persist(dir *os.File, name string, data []byte) error {
	if err := stage(dir, data); err != nil {
		return err
	}
	fd := int(dir.Fd())
	if err := syscall.Renameat(fd, pendingFile, fd, name); err != nil {
		return err
	}
	return dir.Sync()
}

func stage(dir *os.File, data []byte) error {
	fd := int(dir.Fd())
	staged, err := syscall.Openat(fd, pendingFile, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(staged), pendingFile)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (s *Store) persistReadable(name string, data []byte) error {
	if err := stage(s.dir, data); err != nil {
		return err
	}
	// Make the staging name crash-durable before exposing the new event name.
	if err := s.dir.Sync(); err != nil {
		return err
	}
	fd := int(s.dir.Fd())
	if err := unix.Linkat(fd, pendingFile, fd, name, 0); err != nil {
		return err
	}
	// Readers reject two-link records. Removing the staging link only after
	// syncing the event link keeps the read path independent of the writer.
	if err := s.dir.Sync(); err != nil {
		return err
	}
	if err := syscall.Unlinkat(fd, pendingFile); err != nil {
		return err
	}
	return s.dir.Sync()
}

type record struct {
	Destination string
	CommitTime  time.Time
	Observation telemetry.Observation
}

func (s *Store) proof(e telemetry.Envelope, t time.Time) telemetry.CommitProof {
	return telemetry.CommitProof{EventID: e.ID(), Digest: e.Digest(), Boundary: telemetry.FinalDestinationCommit, BoundaryID: s.id,
		AckID: "event-" + e.ID(), CommittedAt: t}
}

func (s *Store) read(id string) (telemetry.Envelope, telemetry.CommitProof, error) {
	var empty telemetry.Envelope
	var noProof telemetry.CommitProof
	if !eventID.MatchString(id) {
		return empty, noProof, telemetry.ErrInvalidObservation
	}
	data, err := readFile(s.dir, id+".event", maxRecord)
	if err != nil {
		return empty, noProof, err
	}
	e, proof, err := s.decodeRecord(data)
	if err == nil && e.ID() != id {
		return empty, noProof, errCorrupt
	}
	return e, proof, err
}

func (s *Store) decodeRecord(data []byte) (telemetry.Envelope, telemetry.CommitProof, error) {
	var empty telemetry.Envelope
	var noProof telemetry.CommitProof
	if len(data) <= sha256.Size {
		return empty, noProof, errCorrupt
	}
	body := data[:len(data)-sha256.Size]
	hash := sha256.Sum256(body)
	var rec record
	if !bytes.Equal(hash[:], data[len(body):]) || json.Unmarshal(body, &rec) != nil || rec.Destination != s.id || rec.CommitTime.IsZero() {
		return empty, noProof, errCorrupt
	}
	e, err := telemetry.BuildEnvelope(rec.Observation)
	if err != nil {
		return empty, noProof, errCorrupt
	}
	return e, s.proof(e, rec.CommitTime), nil
}

// Read verifies the original bytes and the persisted commit identity.
func (s *Store) Read(id string) (telemetry.Envelope, telemetry.CommitProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == nil {
		return telemetry.Envelope{}, telemetry.CommitProof{}, os.ErrClosed
	}
	return s.read(id)
}

// Commit publishes a complete file before acknowledging. A write or sync
// failure fences the writer; reopen the destination to resolve the outcome.
func (s *Store) Commit(ctx context.Context, e telemetry.Envelope) (telemetry.CommitProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var none telemetry.CommitProof
	if s.dir == nil {
		return none, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	prior, p, err := s.read(e.ID())
	if err == nil {
		if prior.Digest() != e.Digest() {
			return none, telemetry.ErrConflict
		}
		return p, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return none, err
	}
	t := time.Now().UTC()
	body, err := json.Marshal(record{Destination: s.id, CommitTime: t, Observation: e.Source()})
	if err != nil {
		return none, err
	}
	hash := sha256.Sum256(body)
	name, data := e.ID()+".event", append(body, hash[:]...)
	if s.readable {
		err = s.persistReadable(name, data)
	} else {
		err = persist(s.dir, name, data)
	}
	if err != nil {
		s.dir.Close()
		s.dir = nil
		return none, err
	}
	if err = ctx.Err(); err != nil {
		return none, err
	}
	return s.proof(e, t), nil
}
