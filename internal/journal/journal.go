// Package journal tracks one binding's local transaction state.
package journal

import (
	"errors"
	"math"
	"regexp"
	"sync"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

var (
	ErrInvalid            = errors.New("invalid offline journal input")
	ErrConflict           = errors.New("transaction ID or scoped idempotency key reused with different request")
	ErrGenerationConflict = errors.New("expected binding generation does not match")
	ErrStaleFence         = errors.New("controller fence does not match current epoch")
	ErrStaleRecovery      = errors.New("recovery epoch does not match")
	ErrExpired            = errors.New("transaction deadline expired")
	ErrClock              = errors.New("journal requires nondecreasing trusted local time")
	ErrNotFound           = errors.New("transaction not recorded")
	ErrLimit              = errors.New("journal capacity or generation limit reached")
	ErrReconcile          = errors.New("recovered pending intent requires independent reconciliation")

	uuid  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	token = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

const maxRecords = 4096

type State string

const (
	Pending State = "PENDING"
	// Recorded means a local journal commit. Backend state requires independent observation.
	Recorded State = "RECORDED"
	// Abandoned is a terminal observation create that never reached dispatch.
	Abandoned State = "ABANDONED"
)

type CreateDispatch string

const (
	NotDispatched      CreateDispatch = "NOT_DISPATCHED"
	PossiblyDispatched CreateDispatch = "POSSIBLY_DISPATCHED"
)

type Record struct {
	TransactionID domain.UUID
	State         State
	Generation    domain.UInt64
	Deadline      time.Time
	// An omitted value is unknown for legacy observation creates.
	CreateDispatch CreateDispatch `json:",omitempty"`
}

type scopedKey struct {
	peer   domain.Identifier
	method domain.Method
	key    domain.Token
}

// request is a value copy; pointer fields in OperationContext are never retained.
type request struct {
	id                             domain.UUID
	digest, intent, plan, snapshot domain.Digest
	generation, fence, recovery    domain.UInt64
	requested, notAfter            domain.UtcTimestamp
	durationMS                     uint32
}

type entry struct {
	scope    scopedKey
	request  request
	record   Record
	notAfter time.Time // Portable UTC bound, independent of Record.Deadline.
}

type Journal struct {
	mu                          sync.Mutex
	binding                     domain.UUID
	generation, fence, recovery domain.UInt64
	observed                    time.Time
	byKey                       map[scopedKey]*entry
	byID                        map[domain.UUID]*entry
}

// New models a fixed, independently identified binding using epochs from a
// trusted coordinator. A new process must not seed this state from an unverified caller.
func New(binding domain.UUID, generation, fence, recovery domain.UInt64) (*Journal, error) {
	if !uuid.MatchString(binding) || fence == 0 {
		return nil, ErrInvalid
	}
	return &Journal{binding: binding, generation: generation, fence: fence, recovery: recovery,
		byKey: make(map[scopedKey]*entry), byID: make(map[domain.UUID]*entry)}, nil
}

func mutationMethod(method domain.Method) bool {
	switch method {
	case domain.MethodStage, domain.MethodValidate, domain.MethodActivate, domain.MethodRollback, domain.MethodUnload:
		return true
	default:
		return false
	}
}

// Begin records a bounded intent; retries return the same record without
// moving its deadline. The caller must authenticate peer and validate the
// canonical security-envelope digest before invoking this offline model.
func (j *Journal) Begin(peer domain.Identifier, method domain.Method, c domain.OperationContext, now time.Time) (Record, error) {
	return j.begin(peer, method, c, func() time.Time { return now }, true)
}

func admission(peer domain.Identifier, method domain.Method, c domain.OperationContext) (scopedKey, request, error) {
	if !token.MatchString(peer) || !mutationMethod(method) || c.Validate(method) != nil {
		return scopedKey{}, request{}, ErrInvalid
	}
	key := scopedKey{peer: peer, method: method, key: c.IdempotencyKey}
	r := request{id: c.TransactionID, digest: c.RequestDigest, intent: *c.IntentDigest, plan: *c.PlanDigest,
		snapshot: *c.TargetSnapshotDigest, generation: *c.ExpectedGeneration, fence: c.FencingEpoch, recovery: c.RecoveryEpoch,
		requested: c.RequestedAt, notAfter: c.NotAfter, durationMS: c.MaxExecutionMS}
	return key, r, nil
}

func (j *Journal) begin(peer domain.Identifier, method domain.Method, c domain.OperationContext, clock func() time.Time, allowNew bool) (Record, error) {
	key, r, err := admission(peer, method, c)
	if err != nil {
		return Record{}, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if saved := j.byKey[key]; saved != nil {
		if saved.request != r {
			return Record{}, ErrConflict
		}
		return saved.record, nil
	}
	if j.byID[r.id] != nil {
		return Record{}, ErrConflict
	}
	if j.binding == "" {
		return Record{}, ErrInvalid
	}
	if err := j.check(r); err != nil {
		return Record{}, err
	}
	if !allowNew {
		return Record{}, ErrReconcile
	}
	now := clock()
	if err := j.observe(now); err != nil {
		return Record{}, err
	}
	notAfter, _ := time.Parse(time.RFC3339Nano, string(r.notAfter))
	requested, _ := time.Parse(time.RFC3339Nano, string(r.requested))
	if now.Before(requested) {
		return Record{}, ErrClock
	}
	if !now.Before(notAfter) {
		return Record{}, ErrExpired
	}
	if len(j.byID) >= maxRecords {
		return Record{}, ErrLimit
	}

	deadline := now.Add(min(notAfter.Sub(now), time.Duration(r.durationMS)*time.Millisecond))
	saved := &entry{scope: key, request: r, notAfter: notAfter, record: Record{TransactionID: r.id, State: Pending,
		Generation: j.generation, Deadline: deadline}}
	j.byKey[key] = saved
	j.byID[r.id] = saved
	return saved.record, nil
}

// Status returns only a saved local observation, not backend status or an
// authorization to retry. Its caller owns access control to the journal.
func (j *Journal) Status(id domain.UUID) (Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	saved := j.byID[id]
	if saved == nil {
		return Record{}, ErrNotFound
	}
	return saved.record, nil
}

// Commit atomically records one model transition under the original CAS and
// epochs. Stage and Validate do not advance the binding generation. Activate,
// Rollback, and Unload create a new generation. No backend action occurs.
func (j *Journal) Commit(id domain.UUID, now time.Time) (Record, error) {
	return j.commit(id, func() time.Time { return now })
}

func (j *Journal) commit(id domain.UUID, clock func() time.Time) (Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	saved := j.byID[id]
	if saved == nil {
		return Record{}, ErrNotFound
	}
	if saved.record.State == Recorded {
		return saved.record, nil
	}
	if err := j.check(saved.request); err != nil {
		return Record{}, err
	}
	if err := j.checkDeadline(saved, clock()); err != nil {
		return Record{}, err
	}
	switch saved.scope.method {
	case domain.MethodActivate, domain.MethodRollback, domain.MethodUnload:
		if j.generation == math.MaxUint64 {
			return Record{}, ErrLimit
		}
		j.generation++
	}
	saved.record.Generation = j.generation
	saved.record.State = Recorded
	return saved.record, nil
}

// AdvanceFence accepts a strictly newer controller epoch from a trusted source.
// It neither changes the recovery epoch nor rewrites old records.
func (j *Journal) AdvanceFence(epoch domain.UInt64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.binding == "" || epoch <= j.fence {
		return ErrStaleFence
	}
	j.fence = epoch
	return nil
}

func (j *Journal) check(r request) error {
	switch {
	case r.fence != j.fence:
		return ErrStaleFence
	case r.recovery != j.recovery:
		return ErrStaleRecovery
	case r.generation != j.generation:
		return ErrGenerationConflict
	default:
		return nil
	}
}

func (j *Journal) observe(now time.Time) error {
	// A monotonic reading can move forward while UTC rolls back. Pin both
	// comparisons because portable grants have only a wall-clock expiry.
	if now.IsZero() || now.Before(j.observed) || now.Round(0).Before(j.observed.Round(0)) {
		return ErrClock
	}
	j.observed = now
	return nil
}

func (j *Journal) checkDeadline(saved *entry, now time.Time) error {
	if err := j.observe(now); err != nil {
		return err
	}
	// A forward UTC correction can pass the authorization limit before
	// the local monotonic budget is exhausted. Both limits are exclusive.
	if !now.Before(saved.record.Deadline) || !now.Round(0).Before(saved.notAfter) {
		return ErrExpired
	}
	return nil
}
