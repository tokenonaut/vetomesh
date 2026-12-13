package journal_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

const policyUID = "4f0e002c-a230-412e-a6cd-35fa16293e4e"

type backend struct {
	uid                                 string
	target                              domain.Digest
	unreachable, lostCreate, lostRemove bool
	creates, removes                    int
	beforeWrite                         func()
}

func (b *backend) SnapshotDigest() domain.Digest { return b.target }
func (b *backend) Inspect(context.Context) (string, error) {
	if b.unreachable {
		return "", os.ErrDeadlineExceeded
	}
	return b.uid, nil
}
func (b *backend) Create(_ context.Context, permit func() error) (string, error) {
	if b.beforeWrite != nil {
		b.beforeWrite()
	}
	if err := permit(); err != nil {
		return "", err
	}
	b.creates++
	b.uid = policyUID
	if b.lostCreate {
		return "", os.ErrDeadlineExceeded
	}
	return b.uid, nil
}
func (b *backend) Remove(_ context.Context, uid string, permit func() error) error {
	if uid != b.uid || uid == "" {
		return os.ErrInvalid
	}
	if b.beforeWrite != nil {
		b.beforeWrite()
	}
	if err := permit(); err != nil {
		return err
	}
	b.removes++
	b.uid = ""
	if b.lostRemove {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func observationRequest(i int, start time.Time) domain.OperationContext {
	c := request(i)
	c.RequestedAt = domain.UtcTimestamp(start.UTC().Format(time.RFC3339Nano))
	c.NotAfter = domain.UtcTimestamp(start.UTC().Add(time.Hour).Format(time.RFC3339Nano))
	c.MaxExecutionMS = uint32(time.Hour.Milliseconds())
	return c
}

func TestExpiredObservationDoesNotDispatchAfterInspection(t *testing.T) {
	for _, method := range []domain.Method{domain.MethodActivate, domain.MethodUnload} {
		t.Run(string(method), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			start := time.Now()
			journal.FreezeTestClock(j, start)
			b := &backend{target: digest1}
			c := observationRequest(1, start)
			if method == domain.MethodUnload {
				if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); err != nil {
					t.Fatal(err)
				}
				c.TransactionID = request(2).TransactionID
				c.IdempotencyKey = "unload"
				*c.ExpectedGeneration = 6
			}
			preUID := b.uid
			b.beforeWrite = func() { journal.FreezeTestClock(j, start.UTC().Add(time.Hour)) }
			r, err := j.Observe(t.Context(), b, "admin", method, c)
			if !errors.Is(err, journal.ErrExpired) || r.State != journal.Pending || b.uid != preUID {
				t.Fatalf("expired mutation: %+v %v, UID before %q after %q", r, err, preUID, b.uid)
			}
		})
	}
}

func TestObservationUsesDurableWitnessAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	start := time.Now()
	journal.FreezeTestClock(j, start)
	b := &backend{target: digest1}
	c := observationRequest(1, start)
	activate := func() (journal.Record, error) { return j.Observe(t.Context(), b, "admin", domain.MethodActivate, c) }
	first, err := activate()
	if err != nil || first.State != journal.Recorded || first.Generation != 6 {
		t.Fatalf("activate: %+v %v", first, err)
	}
	if got, err := activate(); err != nil || got != first || b.creates != 1 {
		t.Fatalf("exact retry: %+v %v, creates %d", got, err, b.creates)
	}
	stale := observationRequest(2, start)
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodUnload, stale); !errors.Is(err, journal.ErrGenerationConflict) {
		t.Fatalf("stale: %v", err)
	}
	*stale.ExpectedGeneration = 6
	b.lostRemove = true
	unload := func() (journal.Record, error) { return j.Observe(t.Context(), b, "admin", domain.MethodUnload, stale) }
	if _, err := unload(); err == nil {
		t.Fatal("lost response reported success")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, start)
	b.unreachable = true
	if _, err := unload(); err == nil {
		t.Fatal("unreachable backend resolved pending removal")
	}
	b.unreachable = false
	if got, err := unload(); err != nil || got.State != journal.Recorded || got.Generation != 7 || b.removes != 1 {
		t.Fatalf("restart: %+v %v, removes %d", got, err, b.removes)
	}
}

func TestObservationNeverAdoptsAReadOnlyWitness(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	journal.FreezeTestClock(j, start)
	c := observationRequest(1, start)
	b := &backend{target: digest1, lostCreate: true}
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); err == nil {
		t.Fatal("lost create response was accepted")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	journal.FreezeTestClock(j, start)
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("adopted status after lost UID: %v", err)
	}
	if _, err := j.Commit(c.TransactionID); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("local commit bypass: %v", err)
	}
	if got, err := j.Status(c.TransactionID); err != nil || got.State != journal.Pending || b.creates != 1 {
		t.Fatalf("changed ambiguous intent: %+v %v", got, err)
	}
}

func TestObservationRefusesReplacementAndChangedEnrollment(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	start := time.Now()
	journal.FreezeTestClock(j, start)
	c := observationRequest(1, start)
	b := &backend{target: digest1}
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); err != nil {
		t.Fatal(err)
	}
	b.target = digest2
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("wrong enrollment: %v", err)
	}
	b.target = digest1
	b.uid = "4f0e002c-a230-412e-a6cd-35fa16293e4f"
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, c); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("old result reported current: %v", err)
	}
	c = observationRequest(2, start)
	*c.ExpectedGeneration = 6
	if _, err := j.Observe(t.Context(), b, "admin", domain.MethodUnload, c); !errors.Is(err, journal.ErrReconcile) || b.removes != 0 {
		t.Fatalf("attempted foreign delete: %v", err)
	}
}

func TestObservationOwnerSurvivesEnrollmentChangeUntilVerifiedUnload(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	start := time.Now()
	journal.FreezeTestClock(j, start)
	original := &backend{target: digest1}
	create := observationRequest(1, start)
	if rec, err := j.Observe(t.Context(), original, "admin", domain.MethodActivate, create); err != nil || rec.Generation != 6 {
		t.Fatal(rec, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, start)
	replacement := &backend{target: digest2}
	fresh := observationRequest(2, start)
	*fresh.ExpectedGeneration = 6
	fresh.TargetSnapshotDigest = &replacement.target
	if rec, err := j.Observe(t.Context(), replacement, "admin", domain.MethodActivate, fresh); !errors.Is(err, journal.ErrReconcile) || rec.TransactionID != "" || replacement.creates != 0 {
		t.Fatalf("a new snapshot bypassed the recorded owner: %+v, %v, %d creates", rec, err, replacement.creates)
	}
	if _, err := j.Status(fresh.TransactionID); !errors.Is(err, journal.ErrNotFound) {
		t.Fatal("rejected activation consumed a journal entry", err)
	}
	withdraw := observationRequest(3, start)
	*withdraw.ExpectedGeneration = 6
	withdraw.TargetSnapshotDigest = &replacement.target
	replacement.uid = policyUID
	if _, err := j.Observe(t.Context(), replacement, "admin", domain.MethodUnload, withdraw); !errors.Is(err, journal.ErrReconcile) || replacement.removes != 0 {
		t.Fatalf("matching UID on a different snapshot authorized deletion: %v, %d deletes", err, replacement.removes)
	}
	withdraw.TargetSnapshotDigest = &original.target
	if rec, err := j.Observe(t.Context(), original, "admin", domain.MethodUnload, withdraw); err != nil || rec.Generation != 7 || original.removes != 1 {
		t.Fatalf("exact original could not withdraw: %+v, %v, %d deletes", rec, err, original.removes)
	}
	replacement.uid = ""
	if _, err := j.Observe(t.Context(), replacement, "admin", domain.MethodActivate, fresh); !errors.Is(err, journal.ErrGenerationConflict) {
		t.Fatal("old generation was revived after unload", err)
	}
	next := observationRequest(4, start)
	*next.ExpectedGeneration = 7
	next.TargetSnapshotDigest = &replacement.target
	if rec, err := j.Observe(t.Context(), replacement, "admin", domain.MethodActivate, next); err != nil || rec.Generation != 8 || replacement.creates != 1 {
		t.Fatalf("verified unload kept a fresh enrollment blocked: %+v, %v, %d creates", rec, err, replacement.creates)
	}
}

func TestLegacyGenerationWithoutObservationWitnessDoesNotAuthorizeBackendWrite(t *testing.T) {
	for _, method := range []domain.Method{domain.MethodActivate, domain.MethodUnload, domain.MethodRollback} {
		t.Run(string(method), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = j.Close() }()
			start := time.Now()
			journal.FreezeTestClock(j, start)
			legacy := observationRequest(1, start)
			if _, err := j.Begin("admin", method, legacy); err != nil {
				t.Fatal(err)
			}
			if rec, err := j.Commit(legacy.TransactionID); err != nil || rec.Generation != 6 {
				t.Fatal(rec, err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			j, err = journal.OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			journal.FreezeTestClock(j, start)
			next := observationRequest(2, start)
			*next.ExpectedGeneration = 6
			b := &backend{target: digest1}
			if _, err := j.Observe(t.Context(), b, "admin", domain.MethodActivate, next); !errors.Is(err, journal.ErrReconcile) || b.creates != 0 {
				t.Fatalf("legacy generation authorized a backend write: %v, %d creates", err, b.creates)
			}
			b.uid = policyUID
			if _, err := j.Observe(t.Context(), b, "admin", domain.MethodUnload, next); !errors.Is(err, journal.ErrReconcile) || b.removes != 0 {
				t.Fatalf("legacy generation authorized deletion: %v, %d deletes", err, b.removes)
			}
		})
	}
}

func TestPreFixOverlappingOwnerRemainsUnresolvedAfterLatestUnload(t *testing.T) {
	// Revision 07f0e78 recorded create A, create B, and unload B, while
	// the backend for A still held its UID. Reopen its original v1 bytes.
	archive, err := os.ReadFile("testdata/overlapping-owner-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "journal.v1"), append(archive, sum[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	j, err := journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for i := 1; i <= 3; i++ {
		if rec, err := j.Status(request(i).TransactionID); err != nil || rec.State != journal.Recorded || rec.Generation != domain.UInt64(5+i) {
			t.Fatalf("upgrade changed recorded transaction %d: %+v, %v", i, rec, err)
		}
	}
	start := time.Now()
	journal.FreezeTestClock(j, start)
	fresh := observationRequest(4, start)
	*fresh.ExpectedGeneration = 8
	c := &backend{target: "sha256:3333333333333333333333333333333333333333333333333333333333333333"}
	fresh.TargetSnapshotDigest = &c.target
	if next, err := j.Observe(t.Context(), c, "admin", domain.MethodActivate, fresh); !errors.Is(err, journal.ErrReconcile) || next.TransactionID != "" || c.creates != 0 {
		t.Fatalf("legacy overlap authorized a third owner: %+v, %v, %d creates", next, err, c.creates)
	}
	b := &backend{target: digest2}
	if err := j.SuppressObservation(b.target, 3, 8, 1, 2); err != nil {
		t.Fatal(err)
	}
	if err := j.RestoreObservation(t.Context(), b, 3, 8, 2, 3, func() error { return nil }); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("absence on the last snapshot cleared an unresolved owner: %v", err)
	}
}
