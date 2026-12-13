// Package ledger stores bounded, source-reported console history on local Linux filesystems.
package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	kjson "sigs.k8s.io/json"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const (
	MaxImportBytes = 4 << 20
	maxBytes       = 32 << 20
	slot           = "ledger.json"
	stage          = "ledger.pending"
	format         = "console.v1alpha1"
	signedFormat   = "console.signed.v1"
)

type document struct {
	Format      string           `json:"format"`
	Tenant      string           `json:"tenantId"`
	Source      string           `json:"sourceId"`
	SourceKeyID string           `json:"sourceKeyId,omitempty"`
	Signed      []signedReport   `json:"signed,omitempty"`
	Snapshots   []model.Snapshot `json:"snapshots"`
	Proposals   []model.Preview  `json:"proposals"`
	Checksum    string           `json:"checksum,omitempty"`
}

// Store serializes readers and writers. The directory lock survives file replacement.
type Store struct {
	mu       sync.Mutex
	dir      *os.File
	checksum string
	key      ed25519.PublicKey
}

func Open(dir, tenant, source string) (*Store, error) {
	return open(dir, tenant, source, nil)
}

func checkIdentity(tenant, source string) error {
	for _, id := range []string{tenant, source} {
		if id == "" || len(id) > 256 || !utf8.ValidString(id) ||
			strings.IndexFunc(id, unicode.IsControl) >= 0 || strings.IndexFunc(id, unicode.IsSpace) >= 0 {
			return errors.New("invalid console identity")
		}
	}
	return nil
}

func open(dir, tenant, source string, key ed25519.PublicKey) (*Store, error) {
	if err := checkIdentity(tenant, source); err != nil {
		return nil, err
	}
	if dir == "" {
		return nil, errors.New("missing console directory")
	}
	dir = filepath.Clean(dir)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	s, err := lockDirectory(dir, key)
	if err != nil {
		return nil, err
	}
	if err = s.initialize(tenant, source); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func lockDirectory(dir string, key ed25519.PublicKey) (*Store, error) {
	fd, err := unix.Open(filepath.Clean(dir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: os.NewFile(uintptr(fd), dir), key: key}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return nil, errors.Join(errors.New("console directory must be owned by the current user with mode 0700"), s.Close())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("lock console directory: %w", err), s.Close())
	}
	return s, nil
}

func (s *Store) initialize(tenant, source string) error {
	d, err := s.read()
	if errors.Is(err, unix.ENOENT) {
		if _, err = s.dir.Readdirnames(1); !errors.Is(err, io.EOF) {
			return errors.New("nonempty directory lacks console history")
		}
		if err = s.write(document{Format: s.format(), Tenant: tenant, Source: source, SourceKeyID: s.SourceKeyID()}); err != nil {
			return err
		}
		parent, err := os.Open(filepath.Dir(s.dir.Name()))
		if err != nil {
			return err
		}
		return errors.Join(parent.Sync(), parent.Close())
	}
	if err != nil {
		return err
	}
	if d.Tenant != tenant || d.Source != source {
		return errors.New("console identity mismatch")
	}
	return s.discardPending()
}

// A pending file never represents a committed import. Only its owner
// may discard it, after checking the committed file and source pair.
func (s *Store) discardPending() error {
	if err := unix.Unlinkat(int(s.dir.Fd()), stage, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return s.dir.Sync()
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

func strict(raw []byte, v any) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	if issues, err := kjson.UnmarshalStrict(raw, v); err != nil || len(issues) != 0 {
		return errors.New("invalid, duplicate or unknown JSON field")
	}
	return nil
}

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

// read checks the exact file on every operation. This also isolates returned slices
// from later reads without sharing mutable state with callers.
func (s *Store) read() (document, error) {
	var d document
	if s.dir == nil {
		return d, os.ErrClosed
	}
	fd, err := unix.Openat(int(s.dir.Fd()), slot, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return d, err
	}
	f := os.NewFile(uintptr(fd), slot)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&(unix.S_IFMT|0777) != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size < 1 || st.Size > maxBytes {
		return d, errors.New("unsafe console history file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) != st.Size || strict(raw, &d) != nil || d.Format != s.format() ||
		d.SourceKeyID != s.SourceKeyID() || s.key == nil && d.Signed != nil || s.key != nil && d.Snapshots != nil {
		return d, errors.New("invalid console history")
	}
	encoded, err := d.encode()
	sum := digest(raw)
	if err != nil || !bytes.Equal(encoded, raw) || s.checksum != "" && s.checksum != sum {
		return d, errors.New("console history checksum mismatch")
	}
	if s.key != nil {
		if err := d.restore(s.key, s.checksum == ""); err != nil {
			return document{}, err
		}
	}
	s.checksum = sum
	return d, nil
}

func (d document) encode() ([]byte, error) {
	if d.Format == signedFormat {
		// In signed mode only the original bytes are authoritative on disk.
		d.Snapshots = nil
	}
	d.Checksum = ""
	body, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	d.Checksum = digest(body)
	return json.Marshal(d)
}

func (s *Store) write(d document) error {
	raw, err := d.encode()
	if err != nil {
		return err
	}
	if len(raw) > maxBytes {
		return errors.New("console history full")
	}
	dir := int(s.dir.Fd())
	fd, err := unix.Openat(dir, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), stage)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, unix.Unlinkat(dir, stage, 0))
	}
	if err = unix.Renameat(dir, stage, dir, slot); err != nil {
		return errors.Join(err, unix.Unlinkat(dir, stage, 0))
	}
	if err = s.dir.Sync(); err != nil {
		// Ambiguous commit. Require reopening the directory before any retry.
		err = errors.Join(err, s.dir.Close())
		s.dir = nil
		return err
	}
	s.checksum = digest(raw)
	return nil
}
