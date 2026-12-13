package ledger

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/inventory"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

var (
	// ErrSignature indicates that an incoming report failed authentication.
	ErrSignature = errors.New("invalid console source signature")
	// ErrRejected indicates an invalid or conflicting report, distinct from a storage failure.
	ErrRejected = errors.New("console snapshot rejected")
)

type signedReport struct {
	Body      []byte `json:"body"`
	Signature []byte `json:"signature"`
}

func (r signedReport) valid(key ed25519.PublicKey) bool {
	return len(r.Body) <= MaxImportBytes && len(r.Signature) == ed25519.SignatureSize &&
		ed25519.Verify(key, append([]byte("vetomesh.console.snapshot.v1\x00"), r.Body...), r.Signature)
}

// OpenSigned binds the ledger to an independently enrolled source key.
// Manual and signed ledgers cannot share a directory.
func OpenSigned(dir, tenant, source string, key ed25519.PublicKey) (*Store, error) {
	if !signatures.ValidEd25519Key(key) {
		return nil, errors.New("invalid console source key")
	}
	return open(dir, tenant, source, bytes.Clone(key))
}

// SourceKeyID is empty for a manual ledger.
func (s *Store) SourceKeyID() string {
	if s.key == nil {
		return ""
	}
	return digest(s.key)
}

func (s *Store) format() string {
	if s.key == nil {
		return format
	}
	return signedFormat
}

// ImportSigned verifies the exact report before decoding any of its fields.
func (s *Store) ImportSigned(raw, signature []byte, now time.Time) error {
	if s.key == nil {
		return ErrSignature
	}
	if len(raw) > MaxImportBytes {
		return ErrRejected
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrSignature
	}
	// Keep the verified bytes private while waiting for the ledger lock.
	report := signedReport{Body: bytes.Clone(raw), Signature: bytes.Clone(signature)}
	if !report.valid(s.key) {
		return ErrSignature
	}
	return s.importSnapshot(report.Body, nil, &report, now)
}

// Recheck signatures and continuity on every open. Subsequent reads in this
// session require the exact digest of the previously verified or committed file.
func (d *document) restore(key ed25519.PublicKey, verify bool) error {
	seen := make(map[string]bool)
	for i, r := range d.Signed {
		if verify && !r.valid(key) {
			return errors.New("invalid stored console report")
		}
		x, err := decodeSnapshot(r.Body)
		if err != nil {
			return err
		}
		if verify {
			if x.TenantID != d.Tenant || x.SourceID != d.Source || inventory.Validate(x) != nil || seen[x.SnapshotID] ||
				i > 0 && !follows(d.Snapshots[i-1], x) {
				return errors.New("inconsistent signed console history")
			}
			if _, err := snapshotDigest(x); err != nil {
				return err
			}
			seen[x.SnapshotID] = true
		}
		d.Snapshots = append(d.Snapshots, x)
	}
	if verify {
		_, err := events(d.Snapshots)
		return err
	}
	return nil
}

func follows(previous, next model.Snapshot) bool {
	return previous.Revision < next.Revision && !previous.AsOf.After(next.AsOf)
}
