package telemetry

import (
	"context"
	"errors"
	"reflect"
	"time"
)

var (
	ErrUnauthenticated           = errors.New("authenticated peer binding does not match the source stream")
	ErrBadCommitProof            = errors.New("missing or mismatched persistence proof")
	ErrConflict                  = errors.New("different content at an existing event identity")
	ErrInvalidCollector          = errors.New("invalid collector configuration")
	ErrCollectorBatchUnsupported = errors.New("collector destination does not accept batches")
	ErrCollectorBatch            = errors.New("invalid collector event batch")
)

type Boundary string

const (
	LocalWALFsync          Boundary = "LOCAL_WAL_FSYNC"
	ReplicatedQuorumCommit Boundary = "REPLICATED_QUORUM_COMMIT"
	FinalDestinationCommit Boundary = "FINAL_DESTINATION_COMMIT"
	ReceivedDurably                 = "RECEIVED_DURABLY"
)

// PeerBinding must come from the trusted caller's independent authentication
// and enrollment path. It must not be constructed from the event or request.
type PeerBinding Stream

// CommitProof is returned only after successful persistence by the configured
// trusted store. A Collector cannot verify that an implementation really uses
// fsync or quorum commit; qualifying a real backend is a separate task.
type CommitProof struct {
	EventID           string
	Digest            [32]byte
	Boundary          Boundary
	BoundaryID, AckID string
	CommittedAt       time.Time
}

// Store atomically persists the original envelope or looks up its existing
// proof. It must return the same proof for exact retries and ErrConflict for
// another payload at that event ID, even across concurrent calls and restarts.
// It must preserve deduplication past downstream export windows; if it cannot
// determine the replay state, it must return an error instead of committing.
type Store interface {
	Commit(context.Context, Envelope) (CommitProof, error)
}

// Receipt is delivery metadata and never modifies or certifies source evidence.
type Receipt struct {
	Fact string
	CommitProof
}

type Collector struct {
	store      Store
	boundary   Boundary
	boundaryID string
}

func NewCollector(store Store, boundary Boundary, boundaryID string) (*Collector, error) {
	if nilStore(store) || !identityPart.MatchString(boundaryID) {
		return nil, ErrInvalidCollector
	}
	switch boundary {
	case LocalWALFsync, ReplicatedQuorumCommit, FinalDestinationCommit:
	default:
		return nil, ErrInvalidCollector
	}
	return &Collector{store: store, boundary: boundary, boundaryID: boundaryID}, nil
}

func nilStore(store Store) bool {
	// An interface containing a typed nil is itself non-nil.
	v := reflect.ValueOf(store)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func (c *Collector) Ingest(ctx context.Context, peer PeerBinding, e Envelope) (Receipt, error) {
	if e.id == "" {
		return Receipt{}, ErrInvalidObservation
	}
	if !Stream(peer).valid() || Stream(peer) != e.source.Stream {
		return Receipt{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	p, err := c.store.Commit(ctx, e)
	if err != nil {
		return Receipt{}, err
	}
	return c.receipt(e, p)
}

func (c *Collector) receipt(e Envelope, p CommitProof) (Receipt, error) {
	if p.EventID != e.id || p.Digest != e.digest || p.Boundary != c.boundary || p.BoundaryID != c.boundaryID ||
		!identityPart.MatchString(p.AckID) || p.CommittedAt.IsZero() {
		return Receipt{}, ErrBadCommitProof
	}
	return Receipt{Fact: ReceivedDurably, CommitProof: p}, nil
}
