// Package seal mints verification receipts. Only packages under internal/trust
// can import this constructor. Callers outside that boundary use the type alias.
package seal

import (
	"bytes"
	"errors"
	"sync"
	"time"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"google.golang.org/protobuf/proto"
)

// Signer is a signing identity bound to a public key by the local trust policy.
type Signer struct {
	Identity  string `json:"identity"`
	Issuer    string `json:"issuer"`
	PolicyRef string `json:"policyRef"`
	KeyID     string `json:"keyId"`
}

// Evidence describes the inputs and the offline snapshot used for verification.
type Evidence struct {
	Publisher            Signer    `json:"publisher"`
	Validator            Signer    `json:"validator"`
	PolicyDigest         string    `json:"policyDigest"`
	PublicationDigest    string    `json:"publicationPayloadDigest"`
	AttestationDigest    string    `json:"attestationStatementDigest"`
	EvidenceDigest       string    `json:"evidenceDigest"`
	RevocationCheckedAt  time.Time `json:"revocationCheckedAt"`
	RevocationNextUpdate time.Time `json:"revocationNextUpdate"`
}

// Bundle is an immutable receipt for the bytes checked at a specific time.
type Bundle struct {
	// layer reads from the already verified in-memory OCI bundle and returns a copy.
	layer      func(string) ([]byte, bool)
	reference  *pb.BundleReference
	scenario   []byte
	evidence   Evidence
	validUntil time.Time
	checkedAt  time.Time
	startedAt  time.Time
	clock      *receiptClock
}

type receiptClock struct {
	mu        sync.Mutex
	highWater time.Time
}

func New(ref *pb.BundleReference, scenario []byte, layer func(string) ([]byte, bool), evidence Evidence, checkedAt, completedAt, validUntil, startedAt time.Time) Bundle {
	return Bundle{reference: proto.Clone(ref).(*pb.BundleReference), scenario: bytes.Clone(scenario), layer: layer, evidence: evidence, validUntil: validUntil, checkedAt: checkedAt, startedAt: startedAt, clock: &receiptClock{highWater: completedAt}}
}

func (b Bundle) Reference() *pb.BundleReference {
	if b.reference == nil {
		return nil
	}
	return proto.Clone(b.reference).(*pb.BundleReference)
}

// Layer returns a copy of a verified artifact without reopening files or URLs.
func (b Bundle) Layer(digest string) ([]byte, bool) {
	if b.layer == nil {
		return nil, false
	}
	return b.layer(digest)
}

// AllowedIdentities preserves the T01 interface for runtime plugin identities.
// Offline release verification grants no plugin permissions.
func (Bundle) AllowedIdentities() []*pb.Identity { return nil }
func (b Bundle) ScenarioJSON() []byte            { return bytes.Clone(b.scenario) }
func (b Bundle) Evidence() Evidence              { return b.evidence }
func (b Bundle) ValidUntil() time.Time           { return b.validUntil }

// ElapsedDeadline is the exclusive process-local cutoff pinned when verification
// began. Keep its monotonic component when guarding a subsequent local commit.
func (b Bundle) ElapsedDeadline() time.Time {
	if b.clock == nil {
		return time.Time{}
	}
	return b.startedAt.Add(b.validUntil.Sub(b.checkedAt))
}

// CheckedAt is the trusted wall time sampled at the beginning of verification.
func (b Bundle) CheckedAt() time.Time { return b.checkedAt }

// CurrentAt checks the trusted wall clock and the original elapsed-time budget.
// A wall-clock correction cannot lengthen the in-process receipt's lifetime.
func (b Bundle) CurrentAt(now time.Time) bool {
	if b.clock == nil || now.IsZero() {
		return false
	}
	b.clock.mu.Lock()
	defer b.clock.mu.Unlock()
	return b.currentLocked(now, time.Now())
}

// WithCurrent holds the receipt clock through one short local callback. The
// callback receives process time with its monotonic component. It must not
// block, do I/O, or reenter this receipt.
func (b Bundle) WithCurrent(use func(time.Time)) bool {
	if b.clock == nil || use == nil {
		return false
	}
	b.clock.mu.Lock()
	return b.useLocked(use)
}

// TryWithCurrent declines a busy receipt so a preceding external sample
// cannot wait behind another consumer before admission.
func (b Bundle) TryWithCurrent(use func(time.Time)) bool {
	if b.clock == nil || use == nil || !b.clock.mu.TryLock() {
		return false
	}
	return b.useLocked(use)
}

func (b Bundle) useLocked(use func(time.Time)) bool {
	defer b.clock.mu.Unlock()
	now := time.Now()
	if !b.currentLocked(now.UTC(), now) {
		return false
	}
	use(now)
	return true
}

func (b Bundle) currentLocked(now, local time.Time) bool {
	if now.Before(b.clock.highWater) {
		return false
	}
	b.clock.highWater = now
	return now.Before(b.validUntil) && local.Before(b.ElapsedDeadline())
}

func (Bundle) MarshalJSON() ([]byte, error) {
	return nil, errors.New("VerifiedBundle is not a serializable assertion")
}
func (*Bundle) UnmarshalJSON([]byte) error {
	return errors.New("VerifiedBundle requires independent trust verification")
}
