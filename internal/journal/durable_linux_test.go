package journal_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

func TestDurableLostResponseThenRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, now)
	req := request(1)
	if _, err := j.Begin("peer", domain.MethodActivate, req); err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, now.Add(time.Second))
	saved, err := j.Commit(req.TransactionID)
	if err != nil || saved.Generation != 6 {
		t.Fatalf("commit %+v %v", saved, err)
	}
	if err := j.AdvanceFence(7); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	journal.FreezeTestClock(j, now.Add(time.Hour))
	if got, err := j.Status(req.TransactionID); got != saved || err != nil {
		t.Fatalf("status %+v %v", got, err)
	}
	if got, err := j.Begin("peer", domain.MethodActivate, req); got != saved || err != nil {
		t.Fatalf("retry %+v %v", got, err)
	}
	req.RequestDigest = digest2
	if _, err := j.Begin("peer", domain.MethodActivate, req); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("conflict %v", err)
	}
	journal.FreezeTestClock(j, now)
	next := request(2)
	if _, err := j.Begin("peer", domain.MethodActivate, next); !errors.Is(err, journal.ErrStaleFence) {
		t.Fatalf("stale fence %v", err)
	}
	next.FencingEpoch = 7
	next.RecoveryEpoch = 0
	if _, err := j.Begin("peer", domain.MethodActivate, next); !errors.Is(err, journal.ErrStaleRecovery) {
		t.Fatalf("stale recovery %v", err)
	}
	next.RecoveryEpoch = 1
	if _, err := j.Begin("peer", domain.MethodActivate, next); !errors.Is(err, journal.ErrGenerationConflict) {
		t.Fatalf("stale generation %v", err)
	}
	*next.ExpectedGeneration = 6
	if _, err := j.Begin("peer", domain.MethodActivate, next); !errors.Is(err, journal.ErrClock) {
		t.Fatalf("clock rollback %v", err)
	}
	journal.FreezeTestClock(j, now.Add(time.Second))
	if _, err := j.Begin("peer", domain.MethodActivate, next); err != nil {
		t.Fatal(err)
	}
}

func TestDurablePendingRequiresReconciliationAfterWorkerExit(t *testing.T) {
	const child = "VETOMESH_TEST_JOURNAL_CHILD"
	if dir := os.Getenv(child); dir != "" {
		j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
		if err != nil {
			t.Fatal(err)
		}
		journal.FreezeTestClock(j, now)
		if _, err := j.Begin("peer", domain.MethodActivate, request(1)); err != nil {
			t.Fatal(err)
		}
		os.Exit(71)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDurablePendingRequiresReconciliationAfterWorkerExit$")
	cmd.Env = append(os.Environ(), child+"="+dir)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 71 {
		t.Fatalf("worker: %v %s", err, out)
	}
	j, err := journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	journal.FreezeTestClock(j, now)
	req := request(1)
	old, err := j.Status(req.TransactionID)
	if err != nil || old.State != journal.Pending || old.Generation != 5 || old.Deadline != now.Add(2*time.Second) {
		t.Fatalf("pending %+v %v", old, err)
	}
	for _, clock := range []time.Time{now, now.Add(time.Hour)} {
		journal.FreezeTestClock(j, clock)
		if got, err := j.Begin("peer", domain.MethodActivate, req); got != old || !errors.Is(err, journal.ErrReconcile) {
			t.Fatalf("replayed pending %+v %v", got, err)
		}
		if got, err := j.Commit(req.TransactionID); got != (journal.Record{}) || !errors.Is(err, journal.ErrReconcile) {
			t.Fatalf("renewed pending %+v %v", got, err)
		}
	}
	req.MaxExecutionMS++
	if _, err := j.Begin("peer", domain.MethodActivate, req); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("conflicting retry %v", err)
	}
	if _, err := j.Begin("peer", domain.MethodActivate, request(2)); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("new key bypassed reconciliation %v", err)
	}
	if _, err := j.Status(request(2).TransactionID); !errors.Is(err, journal.ErrNotFound) {
		t.Fatalf("blocked request persisted %v", err)
	}
	if err := j.AdvanceFence(7); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Commit(old.TransactionID); !errors.Is(err, journal.ErrStaleFence) {
		t.Fatalf("stale commit %v", err)
	}
	req = request(3)
	req.FencingEpoch = 7
	if _, err := j.Begin("peer", domain.MethodActivate, req); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("fence cleared pending %v", err)
	}
}

func TestDurableExpiryAndClockWatermark(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	req := request(1)
	journal.FreezeTestClock(j, now.Add(time.Hour))
	if _, err := j.Begin("peer", domain.MethodStage, req); !errors.Is(err, journal.ErrExpired) {
		t.Fatalf("expired admission %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	journal.FreezeTestClock(j, now)
	if _, err := j.Begin("peer", domain.MethodStage, req); !errors.Is(err, journal.ErrClock) {
		t.Fatalf("rolled-back clock revived expired request %v", err)
	}
	late := now.Add(time.Hour)
	req.RequestedAt = domain.UtcTimestamp(late.Format(time.RFC3339))
	req.NotAfter = domain.UtcTimestamp(late.Add(time.Minute).Format(time.RFC3339))
	journal.FreezeTestClock(j, late)
	pending, err := j.Begin("peer", domain.MethodStage, req)
	if err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, pending.Deadline)
	if _, err := j.Commit(req.TransactionID); !errors.Is(err, journal.ErrExpired) {
		t.Fatalf("commit at deadline %v", err)
	}
	if got, err := j.Status(req.TransactionID); got != pending || err != nil {
		t.Fatalf("expired intent changed generation %+v %v", got, err)
	}
}

func TestDurableCreateOpenAndGenerationCAS(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if j, err := journal.OpenDurable(dir, binding); err == nil {
		j.Close()
		t.Fatal("missing snapshot opened")
	}
	j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	journal.FreezeTestClock(j, now)
	if second, err := journal.OpenDurable(dir, binding); !errors.Is(err, journal.ErrLocked) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("writer lock %v", err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := j.Begin("peer", domain.MethodActivate, request(i)); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 1; i <= 2; i++ {
		wg.Go(func() { _, err := j.Commit(request(i).TransactionID); errs <- err })
	}
	wg.Wait()
	close(errs)
	n, stale := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			n++
		case errors.Is(err, journal.ErrGenerationConflict):
			stale++
		default:
			t.Fatal(err)
		}
	}
	if n != 1 || stale != 1 {
		t.Fatalf("committed %d, stale %d", n, stale)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := journal.CreateDurable(dir, binding, 0, 1, 0); err == nil {
		other.Close()
		t.Fatal("creation reset journal")
	}
	if other, err := journal.OpenDurable(dir, request(7).TransactionID); err == nil {
		other.Close()
		t.Fatal("opened wrong binding")
	}
}

func TestDurableRejectsCorruptOrUnownedFiles(t *testing.T) {
	for _, kind := range []string{"checksum", "hard link", "foreign", "symlink", "oversize", "loose mode"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			j, err := journal.CreateDurable(dir, binding, 5, 3, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatal(err, len(files))
			}
			state := filepath.Join(dir, files[0].Name())
			pending := filepath.Join(dir, ".journal.pending")
			if err := os.WriteFile(pending, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "checksum":
				err = os.WriteFile(state, []byte("damaged"), 0600)
			case "hard link":
				err = os.Link(pending, filepath.Join(t.TempDir(), "other"))
			case "foreign":
				err = os.WriteFile(filepath.Join(dir, "foreign"), []byte("leave"), 0600)
			case "symlink":
				outside := filepath.Join(t.TempDir(), "outside")
				if err = os.Rename(pending, outside); err == nil {
					err = os.Symlink(outside, pending)
				}
			case "oversize":
				err = os.Truncate(state, 17<<20)
			case "loose mode":
				err = os.Chmod(state, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if j, err := journal.OpenDurable(dir, binding); err == nil {
				j.Close()
				t.Fatal("accepted invalid storage")
			}
			if b, err := os.ReadFile(pending); err != nil || string(b) != "original" {
				t.Fatalf("failure removed existing staging %v", err)
			}
		})
	}
}
