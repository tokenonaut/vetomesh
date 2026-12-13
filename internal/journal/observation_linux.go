package journal

import (
	"context"
	"encoding/hex"
	"math"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

// ObservationBackend is a trusted adapter for one enrolled target and fixed OBSERVE policy.
// Inspect returns its enabled policy UID, or "" only for verified absence. A foreign
// object, changed target, incomplete load or unavailable backend must return an error.
// Create and Remove must synchronously call permit once, after their final
// admission checks and immediately before sending the write. A permit error
// prevents the write.
type ObservationBackend interface {
	SnapshotDigest() domain.Digest
	Inspect(context.Context) (string, error)
	Create(ctx context.Context, permit func() error) (string, error)
	Remove(ctx context.Context, uid string, permit func() error) error
}

// ObservationLease binds the original UTC and Linux boot-clock expiry to the
// approved release and host. It is persisted before external dispatch.
type ObservationLease struct {
	ReleaseDigest, BootID string
	Until                 time.Time
	BootUntilNS           int64
}

func (l ObservationLease) valid() bool {
	return validObservationDigest(l.ReleaseDigest) && uuid.MatchString(l.BootID) && !l.Until.IsZero() && l.BootUntilNS > 0
}

func validObservationDigest(value string) bool {
	raw, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(raw) == 32 && value == "sha256:"+hex.EncodeToString(raw)
}

type observationWitness struct {
	Lease     *ObservationLease `json:",omitempty"`
	PolicyUID string            // The UID from a successful create response. Unload inherits this UID.
}

// Observe accepts only a trusted, authorized caller and adapter. It serializes
// the journal and the single owned policy. Replays inspect but never mutate.
func (d *Durable) Observe(ctx context.Context, backend ObservationBackend, peer domain.Identifier, method domain.Method, c domain.OperationContext) (Record, error) {
	return d.observe(ctx, backend, peer, method, c, nil, false)
}

// ObserveLeased persists the portable lease with its exact activation.
func (d *Durable) ObserveLeased(ctx context.Context, backend ObservationBackend, peer domain.Identifier, method domain.Method, c domain.OperationContext, lease ObservationLease) (Record, error) {
	if !lease.valid() {
		return Record{}, ErrInvalid
	}
	return d.observe(ctx, backend, peer, method, c, &lease, false)
}

// ReconcileObservation checks the original authorized request and persisted
// creation witness without admitting a new operation.
func (d *Durable) ReconcileObservation(ctx context.Context, backend ObservationBackend, peer domain.Identifier, method domain.Method, c domain.OperationContext, lease ObservationLease) (Record, error) {
	if !lease.valid() {
		return Record{}, ErrInvalid
	}
	return d.observe(ctx, backend, peer, method, c, &lease, true)
}

func (d *Durable) observe(ctx context.Context, backend ObservationBackend, peer domain.Identifier, method domain.Method, c domain.OperationContext, lease *ObservationLease, readOnly bool) (Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return Record{}, err
	}
	if backend == nil || method != domain.MethodActivate && method != domain.MethodUnload ||
		len(c.RequestedAt) > maxTimestampBytes || len(c.NotAfter) > maxTimestampBytes {
		return Record{}, ErrInvalid
	}
	key, req, err := admission(peer, method, c)
	if err != nil {
		return Record{}, err
	}
	if req.snapshot != backend.SnapshotDigest() {
		return Record{}, ErrReconcile
	}
	j := d.model
	if saved := j.byID[req.id]; saved != nil {
		if saved.scope != key || saved.request != req || d.observations[req.id] == nil {
			return Record{}, ErrConflict
		}
		original := d.observations[req.id].Lease
		if (original == nil) != (lease == nil) || original != nil && *original != *lease {
			return Record{}, ErrConflict
		}
		if saved.record.CreateDispatch == NotDispatched {
			if err := ctx.Err(); err != nil {
				return Record{}, err
			}
			r := saved.record
			r.Deadline = r.Deadline.UTC()
			if r.State == Pending {
				return r, ErrReconcile
			}
			return r, nil
		}
		if method == domain.MethodActivate && d.suppressed() {
			return Record{}, ErrStaleRecovery
		}
		return d.confirmObservation(ctx, backend, saved)
	}
	if method == domain.MethodActivate && d.suppressed() {
		return Record{}, ErrStaleRecovery
	}
	if readOnly {
		return Record{}, ErrNotFound
	}
	if j.byKey[key] != nil {
		return Record{}, ErrConflict
	}
	if err := j.check(req); err != nil {
		return Record{}, err
	}
	if j.generation == math.MaxUint64 {
		return Record{}, ErrLimit
	}
	// A second pending request could otherwise win generation CAS after an external side effect.
	for _, e := range j.byID {
		if e.record.State == Pending {
			return Record{}, ErrReconcile
		}
	}
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	previousUID, err := d.expectedObservationBefore(method, req.snapshot)
	if err != nil {
		return Record{}, err
	}
	before, err := backend.Inspect(ctx)
	if err != nil {
		return Record{}, err
	}
	if before != previousUID {
		return Record{}, ErrReconcile
	}
	w := &observationWitness{Lease: lease, PolicyUID: previousUID}
	observed := j.observed
	_, err = j.begin(peer, method, c, d.localNow, true)
	if err != nil {
		if j.observed != observed {
			if saveErr := d.save(); saveErr != nil {
				return Record{}, saveErr
			}
		}
		return Record{}, err
	}
	d.observations[req.id] = w
	d.reconcile = true
	saved := j.byID[req.id]
	if method == domain.MethodActivate {
		saved.record.CreateDispatch = NotDispatched
	}
	// The admitted cutoff is the earlier of NotAfter and the execution budget.
	// Keep its UTC bound independent of elapsed time through final confirmation.
	saved.notAfter = saved.record.Deadline.UTC()
	if err := d.save(); err != nil {
		return Record{}, err
	}
	observed = j.observed
	if err := d.dispatchObservation(ctx, backend, saved, w); err != nil {
		if d.uncertain {
			return Record{}, err
		}
		if observed != j.observed && !d.checkpointTime.Equal(j.observed) {
			if saveErr := d.save(); saveErr != nil {
				return Record{}, saveErr
			}
		}
		r := saved.record
		r.Deadline = r.Deadline.UTC()
		return r, err
	}
	if method == domain.MethodActivate {
		if saveErr := d.save(); saveErr != nil {
			return Record{}, saveErr
		}
	}
	return d.confirmObservation(ctx, backend, saved)
}

func (d *Durable) dispatchObservation(ctx context.Context, backend ObservationBackend, saved *entry, w *observationWitness) error {
	// Retain the original elapsed deadline set at admission. Deriving a fresh
	// relative budget here would move its end if the process was suspended.
	mutation, cancel := context.WithDeadline(ctx, saved.record.Deadline)
	defer cancel()
	permit := func() error {
		now := d.localNow()
		if err := d.model.checkDeadline(saved, now); err != nil {
			return err
		}
		return mutation.Err()
	}
	if err := permit(); err != nil {
		return err
	}
	if saved.scope.method == domain.MethodUnload {
		return backend.Remove(mutation, w.PolicyUID, permit)
	}
	uid, err := backend.Create(mutation, func() error {
		if saved.record.CreateDispatch != NotDispatched {
			return ErrReconcile
		}
		if err := permit(); err != nil {
			return err
		}
		saved.record.CreateDispatch = PossiblyDispatched
		if err := d.save(); err != nil {
			return err
		}
		return permit()
	})
	if err != nil {
		return err
	}
	if saved.record.CreateDispatch != PossiblyDispatched || !uuid.MatchString(uid) {
		return ErrReconcile
	}
	w.PolicyUID = uid
	return nil
}

// CreateReference identifies the exact original grant and journal entry.
type CreateReference struct {
	TransactionID domain.UUID
	RequestDigest domain.Digest
}

// AbandonObservationCreate retires one proven never-dispatched create. An
// independent caller authenticates the recovery grant and its current scope.
func (d *Durable) AbandonObservationCreate(ctx context.Context, backend ObservationBackend, original CreateReference, peer domain.Identifier, recovery domain.OperationContext, next domain.UInt64, permit func() error) (Record, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return Record{}, false, err
	}
	if recovery.Validate(domain.MethodUnload) != nil || backend == nil || permit == nil ||
		!uuid.MatchString(original.TransactionID) || !validObservationDigest(original.RequestDigest) ||
		recovery.TransactionID == original.TransactionID {
		return Record{}, false, ErrInvalid
	}
	start := d.localNow()
	requested, _ := time.Parse(time.RFC3339Nano, string(recovery.RequestedAt))
	end, _ := time.Parse(time.RFC3339Nano, string(recovery.NotAfter))
	if start.Before(requested) || start.UTC().Before(d.model.observed) {
		return Record{}, false, ErrClock
	}
	if !start.Before(end) {
		return Record{}, false, ErrExpired
	}
	deadline := start.Add(min(end.Sub(start), time.Duration(recovery.MaxExecutionMS)*time.Millisecond))
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	current := func() error {
		if err := permit(); err != nil {
			return err
		}
		now := d.localNow()
		if now.Before(start) || now.UTC().Before(start.UTC()) {
			return ErrClock
		}
		if !now.Before(deadline) || !now.UTC().Before(deadline.UTC()) {
			return ErrExpired
		}
		return ctx.Err()
	}
	step := recoveryStep{Previous: recovery.RecoveryEpoch, Next: next, Generation: *recovery.ExpectedGeneration, Fence: recovery.FencingEpoch,
		Suppress: d.suppressed(), AbandonedCreate: original.TransactionID, CreateRecoveryDigest: recovery.RequestDigest}
	advanced := d.model.recovery == step.Previous
	err := d.recoverLocked(step, func() error {
		e := d.model.byID[original.TransactionID]
		if e == nil {
			return ErrNotFound
		}
		if e.scope.peer != peer || e.scope.method != domain.MethodActivate || e.request.digest != original.RequestDigest ||
			e.request.snapshot != *recovery.TargetSnapshotDigest {
			return ErrConflict
		}
		w := d.observations[original.TransactionID]
		if e.record.CreateDispatch != NotDispatched || e.record.Generation != step.Generation ||
			w == nil || w.PolicyUID != "" || (e.record.State != Pending && e.record.State != Abandoned) {
			return ErrReconcile
		}
		if e.record.State == Abandoned {
			if len(d.recoveries) == 0 || d.recoveries[len(d.recoveries)-1] != step {
				return ErrConflict
			}
			return current()
		}
		for id, other := range d.model.byID {
			if id != original.TransactionID && other.record.State == Pending {
				return ErrReconcile
			}
		}
		// Abandoning an unsent create leaves any recorded owner in place.
		if _, err := d.recordedObservationHead(); err != nil {
			return err
		}
		return inspectRecovery(ctx, backend, e.request.snapshot, "", current)
	})
	if err != nil {
		return Record{}, false, err
	}
	r := d.model.byID[original.TransactionID].record
	r.Deadline = r.Deadline.UTC()
	return r, advanced, nil
}

// RestoreInitialAbsence accepts a distinctly authorized restoration for a
// journal suppressed before its first intent. The suppression and the two
// sides of the absence inspection must all identify the signed enrollment.
func (d *Durable) RestoreInitialAbsence(ctx context.Context, backend ObservationBackend, snapshot domain.Digest, fence, generation, previous, next domain.UInt64, permit func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	step := recoveryStep{Previous: previous, Next: next, Generation: generation, Fence: fence, InitialSnapshot: snapshot}
	return d.recoverLocked(step, func() error {
		if backend == nil || permit == nil || !validObservationDigest(snapshot) {
			return ErrInvalid
		}
		if !d.pristine(generation) || len(d.recoveries) == 0 || d.recoveries[len(d.recoveries)-1].InitialSnapshot != snapshot {
			return ErrReconcile
		}
		return inspectRecovery(ctx, backend, snapshot, "", permit)
	})
}

// RestoreObservation clears a suppression only after the backend corroborates
// the exact enrollment and last journaled generation. At the initial
// generation, abandoned creates for one snapshot can establish absence.
func (d *Durable) RestoreObservation(ctx context.Context, backend ObservationBackend, fence, generation, previous, next domain.UInt64, permit func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.recoverLocked(recoveryStep{Previous: previous, Next: next, Generation: generation, Fence: fence}, func() error {
		if backend == nil || permit == nil {
			return ErrInvalid
		}
		head, err := d.recordedObservationHead()
		if err != nil {
			return err
		}
		expected, snapshot := "", ""
		for id, e := range d.model.byID {
			if e.record.State == Pending {
				return ErrReconcile
			}
			if head == nil {
				w := d.observations[id]
				if e.record.State != Abandoned || e.record.CreateDispatch != NotDispatched || w == nil || w.PolicyUID != "" ||
					snapshot != "" && snapshot != e.request.snapshot {
					return ErrReconcile
				}
				snapshot = e.request.snapshot
			}
		}
		if head != nil {
			snapshot = head.request.snapshot
			if head.scope.method == domain.MethodActivate {
				expected = d.observations[head.request.id].PolicyUID
			}
		}
		if snapshot == "" {
			return ErrReconcile
		}
		return inspectRecovery(ctx, backend, snapshot, expected, permit)
	})
}

func inspectRecovery(ctx context.Context, backend ObservationBackend, snapshot domain.Digest, expected string, permit func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if backend.SnapshotDigest() != snapshot {
		return ErrReconcile
	}
	if err := permit(); err != nil {
		return err
	}
	uid, err := backend.Inspect(ctx)
	if err != nil {
		return err
	}
	if uid != expected || backend.SnapshotDigest() != snapshot {
		return ErrReconcile
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return permit()
}

// A later unload cannot account for earlier overlapping or unwitnessed owners.
func (d *Durable) recordedObservationHead() (*entry, error) {
	// Durable generation transitions are unique and contiguous.
	history := make([]*entry, d.model.generation-d.initial)
	for _, e := range d.model.byID {
		if e.record.State == Recorded && e.record.Generation > e.request.generation {
			history[e.record.Generation-d.initial-1] = e
		}
	}
	var head *entry
	for _, e := range history {
		w := d.observations[e.request.id]
		if w == nil || w.PolicyUID == "" {
			return nil, ErrReconcile
		}
		active := head != nil && head.scope.method == domain.MethodActivate
		switch e.scope.method {
		case domain.MethodActivate:
			if active {
				return nil, ErrReconcile
			}
		case domain.MethodUnload:
			if !active || head.request.snapshot != e.request.snapshot || d.observations[head.request.id].PolicyUID != w.PolicyUID {
				return nil, ErrReconcile
			}
		default:
			return nil, ErrReconcile
		}
		head = e
	}
	return head, nil
}

func (d *Durable) expectedObservationBefore(method domain.Method, snapshot domain.Digest) (string, error) {
	head, err := d.recordedObservationHead()
	if err != nil {
		return "", err
	}
	active := head != nil && head.scope.method == domain.MethodActivate
	if method == domain.MethodActivate && !active {
		return "", nil
	}
	if method == domain.MethodUnload && active && head.request.snapshot == snapshot {
		return d.observations[head.request.id].PolicyUID, nil
	}
	return "", ErrReconcile
}

func (d *Durable) confirmObservation(ctx context.Context, backend ObservationBackend, e *entry) (Record, error) {
	r := e.record
	r.Deadline = r.Deadline.UTC()
	if err := ctx.Err(); err != nil {
		return r, err
	}
	want := d.observations[r.TransactionID].PolicyUID
	if r.State == Recorded {
		if d.model.generation != r.Generation {
			return r, ErrGenerationConflict
		}
		if d.model.fence != e.request.fence {
			return r, ErrStaleFence
		}
		if d.model.recovery != e.request.recovery {
			return r, ErrStaleRecovery
		}
		head, err := d.recordedObservationHead()
		if err != nil {
			return r, err
		}
		if head != e {
			return r, ErrReconcile
		}
		if e.scope.method == domain.MethodActivate {
			// A legacy pending create may already own a second policy.
			for _, other := range d.model.byID {
				if other.scope.method == domain.MethodActivate && other.record.State == Pending && other.record.CreateDispatch != NotDispatched {
					return r, ErrReconcile
				}
			}
		}
	} else {
		if err := d.model.check(e.request); err != nil {
			return r, err
		}
		previousUID, err := d.expectedObservationBefore(e.scope.method, e.request.snapshot)
		if err != nil {
			return r, err
		}
		if e.scope.method == domain.MethodUnload && want != previousUID {
			return r, ErrReconcile
		}
	}
	uid, err := backend.Inspect(ctx)
	if err != nil {
		return r, err
	}
	if want == "" || (e.scope.method == domain.MethodUnload && uid != "") ||
		(e.scope.method == domain.MethodActivate && uid != want) {
		return r, ErrReconcile
	}
	if r.State == Recorded {
		return r, nil
	}
	next, err := d.model.commit(r.TransactionID, d.localNow)
	if saveErr := d.save(); saveErr != nil {
		return Record{}, saveErr
	}
	if err != nil {
		return r, err
	}
	d.reconcile = false
	next.Deadline = next.Deadline.UTC()
	return next, nil
}
