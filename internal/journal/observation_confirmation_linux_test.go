package journal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

type confirmationBackend struct {
	target   domain.Digest
	uid      string
	preRead  func()
	postRead func() error
	preWrite func() error
}

func readLegacyObservationSnapshot(t *testing.T) snapshot {
	t.Helper()
	archive, err := os.ReadFile("testdata/overlapping-owner-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var state snapshot
	if err := json.Unmarshal(archive, &state); err != nil {
		t.Fatal(err)
	}
	return state
}

func openObservationSnapshot(t *testing.T, state snapshot) (*Durable, string) {
	t.Helper()
	body, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, snapshotName), append(body, sum[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDurable(dir, state.Binding)
	if err != nil {
		t.Fatal(err)
	}
	return d, dir
}

func TestExistingObservationCannotConfirmAConflictingLegacyOwner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries int
		pending bool
	}{
		{"recorded create", 2, false},
		{"recorded unload", 3, false},
		{"pending create with response UID", 2, true},
		{"pending unload", 3, true},
		{"never dispatched create", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use the predecessor's recorded rows and change only the
			// persistence boundary at which the journal was interrupted.
			state := readLegacyObservationSnapshot(t)
			state.Entries = state.Entries[:tc.entries]
			last := &state.Entries[tc.entries-1]
			if tc.pending {
				last.Record.State = Pending
				last.Record.Generation = *last.Context.ExpectedGeneration
			}
			if tc.name == "never dispatched create" {
				last.Record.CreateDispatch = NotDispatched
				last.Observation.PolicyUID = ""
			}
			state.Generation = last.Record.Generation
			d, _ := openObservationSnapshot(t, state)
			defer d.Close()
			FreezeTestClock(d, state.Observed)
			reads := 0
			backend := &confirmationBackend{target: *last.Context.TargetSnapshotDigest, preRead: func() { reads++ }}
			if last.Method == domain.MethodActivate {
				backend.uid = last.Observation.PolicyUID
			}
			if got, err := d.Observe(t.Context(), backend, last.Peer, last.Method, last.Context); !errors.Is(err, ErrReconcile) || got != last.Record || reads != 0 {
				t.Fatalf("legacy transaction revalidated conflicting ownership: %+v, %v, %d backend reads", got, err, reads)
			}
			stored, err := d.Status(last.Record.TransactionID)
			if err != nil || stored != last.Record {
				t.Fatalf("historical record changed: %+v, %v", stored, err)
			}
			scope, err := d.ObservationScope()
			if err != nil || scope.Generation != state.Generation || scope.Pending != tc.pending {
				t.Fatalf("historical transaction changed the binding: %+v, %v", scope, err)
			}
		})
	}
}

func TestRecordedObservationWithLegacyPendingSibling(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dispatch CreateDispatch
		method   domain.Method
		wantErr  error
	}{
		{"possibly dispatched create", PossiblyDispatched, domain.MethodActivate, ErrReconcile},
		{"create without legacy dispatch evidence", "", domain.MethodActivate, ErrReconcile},
		{"never dispatched create", NotDispatched, domain.MethodActivate, nil},
		{"pending unload", "", domain.MethodUnload, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := readLegacyObservationSnapshot(t)
			owner := state.Entries[0]
			pending := state.Entries[1]
			if tc.method == domain.MethodUnload {
				pending = state.Entries[2]
				pending.Context.ExpectedGeneration = &owner.Record.Generation
				pending.Context.TargetSnapshotDigest = owner.Context.TargetSnapshotDigest
			} else {
				pending.Observation.PolicyUID = ""
			}
			pending.Record.State = Pending
			pending.Record.Generation = owner.Record.Generation
			pending.Record.CreateDispatch = tc.dispatch
			state.Entries = diskEntries{owner, pending}
			state.Generation = owner.Record.Generation
			d, _ := openObservationSnapshot(t, state)
			defer d.Close()
			reads := 0
			b := &confirmationBackend{target: *owner.Context.TargetSnapshotDigest, uid: owner.Observation.PolicyUID, preRead: func() { reads++ }}
			wantReads := 1
			if tc.wantErr != nil {
				wantReads = 0
			}
			if got, err := d.Observe(t.Context(), b, owner.Peer, owner.Method, owner.Context); !errors.Is(err, tc.wantErr) || got != owner.Record || reads != wantReads {
				t.Fatalf("recorded owner replay: %+v, %v, %d backend reads", got, err, reads)
			}
			if got, err := d.Status(pending.Record.TransactionID); err != nil || got != pending.Record {
				t.Fatalf("pending history changed: %+v, %v", got, err)
			}
		})
	}
}

func TestAbandonLegacyUndispatchedCreatePreservesRecordedOwner(t *testing.T) {
	for _, name := range []string{"active", "suppressed", "overlapping", "unwitnessed", "possibly dispatched", "legacy dispatch unknown"} {
		t.Run(name, func(t *testing.T) {
			state := readLegacyObservationSnapshot(t)
			if name == "overlapping" {
				// Earlier versions could leave a third create pending while two owners were recorded.
				state.Entries[2].Method = domain.MethodActivate
				target := domain.Digest("sha256:3333333333333333333333333333333333333333333333333333333333333333")
				state.Entries[2].Context.TargetSnapshotDigest = &target
			} else {
				state.Entries = state.Entries[:2]
			}
			owner, pending := &state.Entries[0], &state.Entries[len(state.Entries)-1]
			state.Generation = *pending.Context.ExpectedGeneration
			pending.Record.State = Pending
			pending.Record.Generation = state.Generation
			pending.Record.CreateDispatch = NotDispatched
			pending.Observation.PolicyUID = ""
			uid := owner.Observation.PolicyUID
			switch name {
			case "unwitnessed":
				owner.Observation = nil
				owner.Record.CreateDispatch = ""
			case "possibly dispatched":
				pending.Record.CreateDispatch = PossiblyDispatched
			case "legacy dispatch unknown":
				pending.Record.CreateDispatch = ""
			}
			d, dir := openObservationSnapshot(t, state)
			defer func() { _ = d.Close() }()
			start := time.Now()
			FreezeTestClock(d, start)
			a := &confirmationBackend{target: *owner.Context.TargetSnapshotDigest, uid: uid}
			b := &confirmationBackend{target: *pending.Context.TargetSnapshotDigest}
			epoch := state.Recovery
			if name == "suppressed" {
				if err := d.SuppressObservation(a.target, state.Fence, state.Generation, epoch, epoch+1); err != nil {
					t.Fatal(err)
				}
				epoch++
			}
			create := CreateReference{pending.Context.TransactionID, pending.Context.RequestDigest}
			recovery := testIntent("00000000-0000-0000-0000-000000000003", state.Generation, state.Fence, start)
			recovery.TargetSnapshotDigest = &b.target
			recovery.RecoveryEpoch = epoch
			permit := func() error { return nil }
			abandon := func() (Record, bool, error) {
				return d.AbandonObservationCreate(t.Context(), b, create, pending.Peer, recovery, epoch+1, permit)
			}
			if name != "active" && name != "suppressed" {
				if got, advanced, err := abandon(); !errors.Is(err, ErrReconcile) || advanced {
					t.Fatalf("abandoned an ambiguous history: %+v, %t, %v", got, advanced, err)
				}
				if scope, err := d.ObservationScope(); err != nil || scope.Recovery != epoch || !scope.Pending {
					t.Fatalf("failed recovery changed the binding: %+v, %v", scope, err)
				}
				return
			}
			b.uid = uid
			if got, advanced, err := abandon(); !errors.Is(err, ErrReconcile) || advanced {
				t.Fatalf("abandoned without verifying absence on the replacement: %+v, %t, %v", got, advanced, err)
			}
			b.uid = ""
			abandoned := pending.Record
			abandoned.State = Abandoned
			if got, advanced, err := abandon(); err != nil || !advanced || got != abandoned {
				t.Fatalf("proven never-dispatched create did not recover: %+v, %t, %v", got, advanced, err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			d, err = OpenDurable(dir, state.Binding)
			if err != nil {
				t.Fatal(err)
			}
			FreezeTestClock(d, start)
			b.preRead = func() { t.Error("abandonment replay inspected the backend") }
			if got, advanced, err := abandon(); err != nil || advanced || got != abandoned {
				t.Fatalf("abandonment did not replay after reopening: %+v, %t, %v", got, advanced, err)
			}
			b.preRead = nil
			epoch++
			if scope, err := d.ObservationScope(); err != nil || scope.Generation != state.Generation || scope.Pending ||
				scope.Recovery != epoch || scope.Suppressed != (name == "suppressed") || a.uid != uid || b.uid != "" {
				t.Fatalf("abandonment changed the owner or the binding scope: %+v, %v", scope, err)
			}
			if got, err := d.Status(owner.Record.TransactionID); err != nil || got != owner.Record {
				t.Fatalf("owner history changed: %+v, %v", got, err)
			}
			if name == "suppressed" {
				if err := d.RestoreObservation(t.Context(), b, state.Fence, state.Generation, epoch, epoch+1, permit); !errors.Is(err, ErrReconcile) {
					t.Fatalf("absence on the replacement cleared suppression: %v", err)
				}
				if err := d.RestoreObservation(t.Context(), a, state.Fence, state.Generation, epoch, epoch+1, permit); err != nil {
					t.Fatalf("exact recorded owner could not clear suppression: %v", err)
				}
				epoch++
			}
			unload := testIntent("00000000-0000-0000-0000-000000000004", state.Generation, state.Fence, start)
			unload.RecoveryEpoch = epoch
			unload.TargetSnapshotDigest = &b.target
			b.uid = uid
			if got, err := d.Observe(t.Context(), b, owner.Peer, domain.MethodUnload, unload); !errors.Is(err, ErrReconcile) || got.TransactionID != "" || b.uid != uid {
				t.Fatalf("replacement enrollment inherited unload authority: %+v, %v", got, err)
			}
			b.uid = ""
			fresh := testIntent("00000000-0000-0000-0000-000000000005", state.Generation, state.Fence, start)
			fresh.RecoveryEpoch = epoch
			fresh.TargetSnapshotDigest = &b.target
			if got, err := d.Observe(t.Context(), b, owner.Peer, domain.MethodActivate, fresh); !errors.Is(err, ErrReconcile) || got.TransactionID != "" || b.uid != "" {
				t.Fatalf("replacement enrollment bypassed the recorded owner: %+v, %v", got, err)
			}
			unload.TargetSnapshotDigest = &a.target
			if got, err := d.Observe(t.Context(), a, owner.Peer, domain.MethodUnload, unload); err != nil || got.Generation != state.Generation+1 || got.State != Recorded || a.uid != "" {
				t.Fatalf("exact original owner could not unload: %+v, %v", got, err)
			}
			*fresh.ExpectedGeneration = state.Generation + 1
			if got, err := d.Observe(t.Context(), b, owner.Peer, domain.MethodActivate, fresh); err != nil || got.Generation != state.Generation+2 || got.State != Recorded || b.uid == "" {
				t.Fatalf("original unload did not release ownership: %+v, %v", got, err)
			}
		})
	}
}

func (b *confirmationBackend) SnapshotDigest() domain.Digest { return b.target }
func (b *confirmationBackend) Inspect(ctx context.Context) (string, error) {
	if b.preRead != nil {
		b.preRead()
	}
	if b.uid != "" && b.postRead != nil {
		if err := b.postRead(); err != nil {
			return "", err
		}
	}
	return b.uid, ctx.Err()
}

func TestAbandonmentCannotExceedSignedExecutionBudget(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := CreateDurable(dir, binding, 0, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	start := time.Now()
	FreezeTestClock(d, start)
	intent := testIntent("00000000-0000-0000-0000-000000000002", 0, 3, start)
	stopped := errors.New("create stopped before dispatch")
	b := &confirmationBackend{target: *intent.TargetSnapshotDigest, preWrite: func() error { return stopped }}
	if _, err := d.Observe(t.Context(), b, "admin", domain.MethodActivate, intent); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	recovery := testIntent("00000000-0000-0000-0000-000000000003", 0, 3, start)
	b.preRead = func() { FreezeTestClock(d, start.Add(time.Duration(recovery.MaxExecutionMS)*time.Millisecond)) }
	if _, _, err := d.AbandonObservationCreate(t.Context(), b, CreateReference{intent.TransactionID, intent.RequestDigest}, "admin", recovery, 2, func() error { return nil }); !errors.Is(err, ErrExpired) {
		t.Fatalf("recovery read exhausted the signed execution budget: %v", err)
	}
	scope, err := d.ObservationScope()
	if err != nil || !scope.Pending || scope.Recovery != 1 || scope.Generation != 0 {
		t.Fatal(scope, err)
	}
}
func (b *confirmationBackend) Create(_ context.Context, permit func() error) (string, error) {
	if b.preWrite != nil {
		if err := b.preWrite(); err != nil {
			return "", err
		}
	}
	if err := permit(); err != nil {
		return "", err
	}
	b.uid = "4f0e002c-a230-412e-a6cd-35fa16293e4e"
	return b.uid, nil
}

func TestCreateDispatchBoundarySurvivesDiskFailure(t *testing.T) {
	for _, mode := range []string{"file sync", "directory sync", "deadline", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			const binding = "00000000-0000-0000-0000-000000000001"
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			start := time.Now()
			FreezeTestClock(d, start)
			intent := testIntent("00000000-0000-0000-0000-000000000002", 5, 3, start)
			intent.MaxExecutionMS = 10_000
			backend := &confirmationBackend{target: *intent.TargetSnapshotDigest}
			failure := errors.New("test dispatch interrupted")
			syncs := 0
			inject := func(f *os.File) error {
				syncs++
				if syncs == 2 {
					if mode != "deadline" {
						return failure
					}
					FreezeTestClock(d, start.Add(10*time.Second))
				}
				return f.Sync()
			}
			wantDispatch, wantError := PossiblyDispatched, failure
			switch mode {
			case "file sync":
				d.syncFile = inject
				wantDispatch = NotDispatched
			case "directory sync":
				d.syncDir = inject
			case "deadline":
				d.syncDir = inject
				wantError = ErrExpired
			case "legacy":
				backend.preWrite = func() error { return failure }
				wantDispatch = ""
			}
			if _, err := d.Observe(t.Context(), backend, "admin", domain.MethodActivate, intent); !errors.Is(err, wantError) || backend.uid != "" {
				t.Fatalf("failed dispatch boundary allowed a write: %v, UID %q", err, backend.uid)
			}
			if mode == "legacy" {
				// Write the canonical snapshot an older broker would have saved.
				d.model.byID[intent.TransactionID].record.CreateDispatch = ""
				if err := d.save(); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := d.Status(intent.TransactionID)
			if err != nil || rec.State != Pending || rec.CreateDispatch != wantDispatch {
				t.Fatalf("unexpected dispatch evidence on reopen: %+v, %v", rec, err)
			}
			recovery := testIntent("00000000-0000-0000-0000-000000000003", 5, 3, start.Add(11*time.Second))
			FreezeTestClock(d, start.Add(11*time.Second))
			original := CreateReference{TransactionID: intent.TransactionID, RequestDigest: intent.RequestDigest}
			got, advanced, err := d.AbandonObservationCreate(t.Context(), backend, original, "admin", recovery, 2, func() error { return nil })
			if wantDispatch == NotDispatched {
				if err != nil || !advanced || got.State != Abandoned || got.Deadline != rec.Deadline {
					t.Fatalf("proven never-dispatched create did not recover: %+v, %v, %v", got, advanced, err)
				}
			} else if !errors.Is(err, ErrReconcile) || advanced {
				t.Fatalf("uncertain create was eligible for abandonment: %+v, %v, %v", got, advanced, err)
			}
		})
	}
}

func TestAbandonmentAndRecoveryEpochCommitTogether(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		name := "before rename"
		if afterRename {
			name = "after rename"
		}
		t.Run(name, func(t *testing.T) {
			const binding = "00000000-0000-0000-0000-000000000001"
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := CreateDurable(dir, binding, 0, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			start := time.Now()
			FreezeTestClock(d, start)
			intent := testIntent("00000000-0000-0000-0000-000000000002", 0, 3, start)
			stopped := errors.New("create stopped before dispatch")
			b := &confirmationBackend{target: *intent.TargetSnapshotDigest, preWrite: func() error { return stopped }}
			pending, err := d.Observe(t.Context(), b, "admin", domain.MethodActivate, intent)
			if !errors.Is(err, stopped) || pending.CreateDispatch != NotDispatched {
				t.Fatal(pending, err)
			}
			if err := d.SuppressObservation(b.target, 3, 0, 1, 2); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("recovery sync failed")
			inject := func(*os.File) error { return failure }
			if afterRename {
				d.syncDir = inject
			} else {
				d.syncFile = inject
			}
			recovery := testIntent("00000000-0000-0000-0000-000000000003", 0, 3, start)
			recovery.RecoveryEpoch = 2
			permit := func() error { return nil }
			abandon := func() (Record, bool, error) {
				return d.AbandonObservationCreate(t.Context(), b, CreateReference{intent.TransactionID, intent.RequestDigest}, "admin", recovery, 3, permit)
			}
			if got, advanced, err := abandon(); got.TransactionID != "" || advanced || !errors.Is(err, failure) {
				t.Fatal(got, advanced, err)
			}
			if _, err := d.ObservationScope(); !errors.Is(err, ErrUncertain) {
				t.Fatal("sync failure did not fence the handle", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := d.Status(intent.TransactionID)
			if err != nil {
				t.Fatal(err)
			}
			scope, err := d.ObservationScope()
			if err != nil || scope.Generation != 0 || !scope.Suppressed ||
				afterRename && (scope.Pending || scope.Recovery != 3 || rec.State != Abandoned) ||
				!afterRename && (!scope.Pending || scope.Recovery != 2 || rec.State != Pending) {
				t.Fatalf("reopened an inconsistent recovery: %+v %+v %v", rec, scope, err)
			}
			if got, advanced, err := abandon(); got.State != Abandoned || advanced == afterRename || err != nil || b.uid != "" {
				t.Fatal(got, advanced, err, b.uid)
			}
			if err := d.RestoreObservation(t.Context(), b, 3, 0, 3, 4, permit); err != nil {
				t.Fatal(err)
			}
			scope, err = d.ObservationScope()
			if err != nil || scope.Pending || scope.Suppressed || scope.Recovery != 4 {
				t.Fatal(scope, err)
			}
			fresh := testIntent("00000000-0000-0000-0000-000000000004", 0, 3, start)
			fresh.RecoveryEpoch = 4
			newBackend := &confirmationBackend{target: "sha256:2222222222222222222222222222222222222222222222222222222222222222"}
			fresh.TargetSnapshotDigest = &newBackend.target
			if got, err := d.Observe(t.Context(), newBackend, "admin", domain.MethodActivate, fresh); err != nil || got.Generation != 1 || got.State != Recorded {
				t.Fatalf("abandoned history blocked a freshly enrolled create: %+v, %v", got, err)
			}
		})
	}
}
func (b *confirmationBackend) Remove(_ context.Context, uid string, permit func() error) error {
	if uid == "" || uid != b.uid {
		return ErrInvalid
	}
	if err := permit(); err != nil {
		return err
	}
	b.uid = ""
	return nil
}

func TestPendingObservationRechecksAbsoluteExecutionDeadlineAfterRead(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	for _, name := range []string{"fresh", "reopened"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			start := time.Now()
			FreezeTestClock(d, start)
			c := testIntent("00000000-0000-0000-0000-000000000002", 5, 3, start)
			// The work budget is shorter than the signed UTC validity window.
			c.MaxExecutionMS = 10_000
			utcEnd := start.Add(10 * time.Second)
			b := &confirmationBackend{target: *c.TargetSnapshotDigest}
			apply := func() (Record, error) { return d.Observe(t.Context(), b, "admin", domain.MethodActivate, c) }
			if name == "reopened" {
				b.postRead = func() error { return os.ErrDeadlineExceeded }
				if got, err := apply(); !errors.Is(err, os.ErrDeadlineExceeded) || got.State != Pending {
					t.Fatalf("expected pending: %+v %v", got, err)
				}
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				d, err = OpenDurable(dir, binding)
				if err != nil {
					t.Fatal(err)
				}
				FreezeTestClock(d, start)
			}
			b.postRead = func() error {
				// Separate the two clock boundaries deterministically. The elapsed
				// deadline still has time left when UTC reaches the admitted cutoff.
				d.model.byID[c.TransactionID].record.Deadline = utcEnd.Add(5 * time.Second)
				FreezeTestClock(d, utcEnd)
				return nil
			}
			got, err := apply()
			if !errors.Is(err, ErrExpired) || got.State != Pending || got.Generation != 5 {
				t.Fatalf("expired confirmation: %+v %v", got, err)
			}
			if !d.model.observed.Equal(utcEnd) {
				t.Fatalf("lost clock watermark: %s", d.model.observed)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			b.postRead = nil
			FreezeTestClock(d, start)
			if got, err := apply(); !errors.Is(err, ErrClock) || got.State != Pending {
				t.Fatalf("rollback across reopen: %+v %v", got, err)
			}
		})
	}
}
