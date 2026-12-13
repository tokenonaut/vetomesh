package journal_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

func TestSuppressionSurvivesRestartAndFencesActivation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{target: digest1}
	initial := observationRequest(1, time.Now().Add(-time.Second))
	if _, err := d.Observe(context.Background(), b, "adapter", domain.MethodActivate, initial); err != nil {
		t.Fatal(err)
	}
	if err := d.SuppressScope(3, 6, 1, 2); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.SuppressScope(3, 6, 1, 2); err != nil {
		t.Fatal("lost recovery response", err)
	}
	if err := d.RestoreObservation(t.Context(), b, 3, 6, 1, 2, func() error { return nil }); !errors.Is(err, journal.ErrStaleRecovery) {
		t.Fatalf("changed duplicate: %v", err)
	}
	if _, err := d.Observe(context.Background(), b, "adapter", domain.MethodActivate, initial); !errors.Is(err, journal.ErrStaleRecovery) {
		t.Fatalf("stale activation: %v", err)
	}
	deactivate := observationRequest(2, time.Now().Add(-time.Second))
	*deactivate.ExpectedGeneration = 6
	deactivate.RecoveryEpoch = 2
	if _, err := d.Observe(context.Background(), b, "recovery", domain.MethodUnload, deactivate); err != nil {
		t.Fatalf("owned withdrawal: %v", err)
	}
	if b.removes != 1 || b.creates != 1 {
		t.Fatal("unexpected backend mutations")
	}
	fresh := observationRequest(3, time.Now().Add(-time.Second))
	*fresh.ExpectedGeneration = 7
	fresh.RecoveryEpoch = 2
	if _, err := d.Observe(context.Background(), b, "adapter", domain.MethodActivate, fresh); !errors.Is(err, journal.ErrStaleRecovery) {
		t.Fatalf("suppressed target admitted: %v", err)
	}
	if err := d.RestoreObservation(t.Context(), b, 3, 7, 2, 3, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	fresh.RecoveryEpoch = 3
	if _, err := d.Observe(context.Background(), b, "adapter", domain.MethodActivate, fresh); err != nil {
		t.Fatal(err)
	}
}

func TestInitialAbsenceNeedsEnrolledSuppressionAndZeroHistory(t *testing.T) {
	for _, initial := range []domain.UInt64{0, 5} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		d, err := journal.CreateDurable(dir, binding, initial, 3, 1)
		if err != nil {
			t.Fatal(err)
		}
		b := &backend{target: digest1}
		permit := func() error { return nil }
		if err := d.SuppressScope(3, initial, 1, 2); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		d, err = journal.OpenDurable(dir, binding)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		if err := d.SuppressObservation(digest1, 3, initial, 1, 2); err != nil {
			t.Fatal("legacy suppression replay", err)
		}
		if err := d.RestoreInitialAbsence(t.Context(), b, digest1, 3, initial, 2, 3, permit); !errors.Is(err, journal.ErrReconcile) {
			t.Fatal("suppression replay retroactively enrolled target", err)
		}
		if err := d.SuppressObservation(digest1, 3, initial, 2, 3); err != nil {
			t.Fatal("new suppression", err)
		}
		b.unreachable = true
		if err := d.RestoreInitialAbsence(t.Context(), b, digest1, 3, initial, 3, 4, permit); err == nil {
			t.Fatal("unreachable backend treated as empty")
		}
		b.unreachable = false
		err = d.RestoreInitialAbsence(t.Context(), b, digest1, 3, initial, 3, 4, permit)
		if initial == 0 && err != nil || initial != 0 && !errors.Is(err, journal.ErrReconcile) {
			t.Fatalf("restore at initial generation %d: %v", initial, err)
		}
	}
}

func TestExpiredGrantWatermarkSurvivesEarlierUncheckpointedSample(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := journal.CreateDurable(dir, binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	journal.FreezeTestClock(d, now.Add(10*time.Second))
	if err := d.CheckAuthorizationTime(now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckAuthorizationTime(now, now.Add(time.Second)); !errors.Is(err, journal.ErrExpired) {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	journal.FreezeTestClock(d, now.Add(time.Millisecond))
	if err := d.CheckAuthorizationTime(now, now.Add(time.Second)); !errors.Is(err, journal.ErrClock) {
		t.Fatal("expired grant revived", err)
	}
}
