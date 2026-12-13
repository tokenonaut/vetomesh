package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

// FreezeTestClock is visible to black-box tests only in the test build.
func FreezeTestClock(d *Durable, now time.Time) {
	d.clock = func() time.Time { return now }
}

func testIntent(id string, gen, fence domain.UInt64, start time.Time) domain.OperationContext {
	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	return domain.OperationContext{TransactionID: id, IdempotencyKey: id, RequestDigest: digest, IntentDigest: &digest,
		PlanDigest: &digest, TargetSnapshotDigest: &digest, ExpectedGeneration: &gen, FencingEpoch: fence,
		RecoveryEpoch: 1, RequestedAt: domain.UtcTimestamp(start.UTC().Format(time.RFC3339Nano)),
		NotAfter: domain.UtcTimestamp(start.Add(time.Minute).UTC().Format(time.RFC3339Nano)), MaxExecutionMS: 1000}
}

func TestDurableQueuedValidationObservesExpiry(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := CreateDurable(dir, "00000000-0000-0000-0000-000000000001", 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	start := time.Now()
	req := testIntent("00000000-0000-0000-0000-000000000002", 5, 3, start)
	pending, err := d.Begin("peer", domain.MethodActivate, req)
	if err != nil {
		t.Fatal(err)
	}
	internalDeadline := d.model.byID[req.TransactionID].record.Deadline
	if internalDeadline == internalDeadline.Round(0) {
		t.Fatal("the production clock lost its monotonic reading")
	}
	evaluationStart := d.model.observed
	var expired atomic.Bool
	d.clock = func() time.Time {
		// If sampled before entering the transition, a caller queued behind
		// fsync would cache a timestamp outside the validation critical section.
		if d.model.mu.TryLock() {
			d.model.mu.Unlock()
			t.Error("sampled outside the model transition")
		}
		if expired.Load() {
			return internalDeadline.Add(time.Second)
		}
		return evaluationStart
	}
	inSync, release := make(chan struct{}), make(chan struct{})
	var gate sync.Once
	d.syncFile = func(f *os.File) error { gate.Do(func() { close(inSync); <-release }); return f.Sync() }
	first := make(chan error, 1)
	go func() {
		c := testIntent("00000000-0000-0000-0000-000000000003", 5, 3, start)
		_, err := d.Begin("peer", domain.MethodStage, c)
		first <- err
	}()
	<-inSync
	queued := testIntent("00000000-0000-0000-0000-000000000004", 5, 3, start)
	queued.NotAfter = domain.UtcTimestamp(internalDeadline.UTC().Format(time.RFC3339Nano))
	var called sync.WaitGroup
	called.Add(2)
	beginResult, commitResult := make(chan error, 1), make(chan error, 1)
	go func() { called.Done(); _, err := d.Begin("peer", domain.MethodActivate, queued); beginResult <- err }()
	go func() { called.Done(); _, err := d.Commit(req.TransactionID); commitResult <- err }()
	called.Wait()
	expired.Store(true)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-beginResult; !errors.Is(err, ErrExpired) {
		t.Fatalf("queued begin: %v", err)
	}
	if err := <-commitResult; !errors.Is(err, ErrExpired) {
		t.Fatalf("queued commit: %v", err)
	}
	if _, err := d.Status(queued.TransactionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired request was admitted: %v", err)
	}
	if got, err := d.Status(req.TransactionID); got != pending || err != nil {
		t.Fatalf("expired commit changed generation: %+v %v", got, err)
	}
}

func TestDurableRecoveryChecksFenceAndDeadlineHistory(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	// The second committed generation sorts first by transaction ID.
	const first = "00000000-0000-0000-0000-000000000005"
	const second = "00000000-0000-0000-0000-000000000002"
	for _, kind := range []string{"equal", "increasing", "regressing", "early deadline"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := CreateDurable(dir, binding, 7, 11, 1)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			FreezeTestClock(d, start)
			begin := func(method domain.Method, c domain.OperationContext) {
				t.Helper()
				if _, err := d.Begin("peer", method, c); err != nil {
					t.Fatal(err)
				}
			}
			commit := func(id string) {
				t.Helper()
				if _, err := d.Commit(id); err != nil {
					t.Fatal(err)
				}
			}
			begin(domain.MethodRollback, testIntent("00000000-0000-0000-0000-000000000006", 7, 11, start))
			begin(domain.MethodActivate, testIntent(first, 7, 11, start))
			commit(first)
			fence := domain.UInt64(11)
			if kind != "equal" {
				fence = 15
				if err := d.AdvanceFence(fence); err != nil {
					t.Fatal(err)
				}
			}
			stage := testIntent("00000000-0000-0000-0000-000000000004", 8, fence, start)
			stage.NotAfter = domain.UtcTimestamp(start.Add(time.Millisecond).UTC().Format(time.RFC3339Nano))
			begin(domain.MethodStage, stage)
			commit(stage.TransactionID)
			begin(domain.MethodRollback, testIntent(second, 8, fence, start))
			commit(second)
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if kind == "regressing" || kind == "early deadline" {
				path := filepath.Join(dir, snapshotName)
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var s snapshot
				if err := json.Unmarshal(raw[:len(raw)-sha256.Size], &s); err != nil {
					t.Fatal(err)
				}
				for i := range s.Entries {
					if kind == "early deadline" {
						if s.Entries[i].Record.TransactionID == first {
							s.Entries[i].Record.Deadline = start.Add(time.Millisecond).UTC()
						}
						continue
					}
					switch s.Entries[i].Record.TransactionID {
					case first:
						s.Entries[i].Context.FencingEpoch = 15
					case second:
						s.Entries[i].Context.FencingEpoch = 11
					}
				}
				body, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(body)
				if err := os.WriteFile(path, append(body, sum[:]...), 0600); err != nil {
					t.Fatal(err)
				}
			}
			d, err = OpenDurable(dir, binding)
			if d != nil {
				defer d.Close()
			}
			if kind == "regressing" || kind == "early deadline" {
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("restored impossible history: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.Status(second)
			if err != nil || got.State != Recorded || got.Generation != 9 {
				t.Fatalf("lost journal history: %+v %v", got, err)
			}
		})
	}
}

func TestDurableSyncErrorsRequireReopenBeforeAnyResult(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	for _, step := range []string{"before rename", "after rename"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			j, err := CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			failure := errors.New("injected sync failure")
			inject := func(*os.File) error { return failure }
			if step == "before rename" {
				j.syncFile = inject
			} else {
				j.syncDir = inject
			}
			if err := j.AdvanceFence(7); !errors.Is(err, failure) {
				t.Fatalf("reported success before durable fence %v", err)
			}
			if err := j.AdvanceFence(8); !errors.Is(err, ErrUncertain) {
				t.Fatalf("retry on uncertain state %v", err)
			}
			if _, err := j.Status(binding); !errors.Is(err, ErrUncertain) {
				t.Fatalf("read uncertain state %v", err)
			}
			if _, err := j.Begin("peer", domain.MethodActivate, domain.OperationContext{}); !errors.Is(err, ErrUncertain) {
				t.Fatalf("admission on uncertain state %v", err)
			}
			if _, err := j.Commit(binding); !errors.Is(err, ErrUncertain) {
				t.Fatalf("commit on uncertain state %v", err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			j, err = OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			err = j.AdvanceFence(6)
			if step == "before rename" && err != nil || step == "after rename" && !errors.Is(err, ErrStaleFence) {
				t.Fatalf("wrong recovered fence %v", err)
			}
		})
	}
}

func TestDurableInterruptedCommit(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	const tx = "00000000-0000-0000-0000-000000000002"
	const childArg = "journal-commit-worker"
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if os.Args[len(os.Args)-1] == childArg {
		dir := os.Getenv("VETOMESH_TEST_JOURNAL_DIR")
		d, err := CreateDurable(dir, binding, 5, 3, 1)
		if err != nil {
			t.Fatal(err)
		}
		FreezeTestClock(d, now)
		c := testIntent(tx, 5, 3, now)
		if _, err := d.Begin("peer", domain.MethodActivate, c); err != nil {
			t.Fatal(err)
		}
		switch os.Getenv("VETOMESH_TEST_JOURNAL_STEP") {
		case "torn stage":
			d.syncFile = func(f *os.File) error {
				if err := f.Truncate(3); err != nil {
					t.Fatal(err)
				}
				if err := f.Sync(); err != nil {
					t.Fatal(err)
				}
				os.Exit(72)
				return nil
			}
		case "renamed":
			d.syncDir = func(*os.File) error { os.Exit(72); return nil }
		}
		_, _ = d.Commit(tx)
		t.Fatal("commit worker returned")
	}
	for _, step := range []string{"torn stage", "renamed"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestDurableInterruptedCommit$", "--", childArg)
			cmd.Env = append(os.Environ(), "VETOMESH_TEST_JOURNAL_DIR="+dir, "VETOMESH_TEST_JOURNAL_STEP="+step)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 72 {
				t.Fatalf("worker: %v %s", err, out)
			}
			d, err := OpenDurable(dir, binding)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			rec, err := d.Status(tx)
			if err != nil {
				t.Fatal(err)
			}
			if step == "torn stage" {
				if rec.State != Pending || rec.Generation != 5 {
					t.Fatalf("partial commit recovered: %+v", rec)
				}
				if _, err := d.Commit(tx); !errors.Is(err, ErrReconcile) {
					t.Fatalf("re-executed ambiguous intent: %v", err)
				}
			} else {
				if rec.State != Recorded || rec.Generation != 6 {
					t.Fatalf("whole rename lost: %+v", rec)
				}
				if got, err := d.Commit(tx); got != rec || err != nil {
					t.Fatalf("duplicate commit: %+v %v", got, err)
				}
			}
		})
	}
}

func TestDurableRejectsInconsistentChecksummedState(t *testing.T) {
	const binding = "00000000-0000-0000-0000-000000000001"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, snapshotName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Replace(data[:len(data)-sha256.Size], []byte(`"Generation":"5"`), []byte(`"Generation":"6"`), 1)
	sum := sha256.Sum256(body)
	if err := os.WriteFile(path, append(body, sum[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenDurable(dir, binding); !errors.Is(err, ErrCorrupt) {
		if opened != nil {
			opened.Close()
		}
		t.Fatalf("accepted generation without transaction %v", err)
	}
}
