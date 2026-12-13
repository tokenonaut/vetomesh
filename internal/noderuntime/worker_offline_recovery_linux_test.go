package noderuntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"github.com/tokenonaut/vetomesh/internal/journal"
	"golang.org/x/sys/unix"
)

func TestWorkerOfflineRecoveryAuthenticatesBeforeJournalAccess(t *testing.T) {
	f := newFixture(t)
	f.b.cfg.Enrollment.Worker = &tetragon.WorkerProfile{}
	recovery := f.grant("suppress")
	recovery.NextEpoch = 1
	request := signed(t, recovery, f.recovery)
	snapshot := filepath.Join(f.dir, "journal.v1")
	staging := filepath.Join(f.dir, ".journal.pending")
	original, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	interrupted := []byte("unfinished durable write")
	if err := os.WriteFile(staging, interrupted, 0600); err != nil {
		t.Fatal(err)
	}
	assertUnchanged := func() {
		t.Helper()
		committed, err := os.ReadFile(snapshot)
		pending, pendingErr := os.ReadFile(staging)
		if err != nil || pendingErr != nil || !bytes.Equal(committed, original) || !bytes.Equal(pending, interrupted) {
			t.Fatalf("refusal changed the committed or staging file: %v, %v", err, pendingErr)
		}
	}
	if err := f.b.openWorkerRecoveryJournal(t.Context(), request, f.dir); !errors.Is(err, journal.ErrLocked) {
		t.Fatalf("recovery acquired an already held journal: %v", err)
	}
	assertUnchanged()
	if err := f.b.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.b.openWorkerRecoveryJournal(t.Context(), signed(t, recovery, f.primary), f.dir); !errors.Is(err, errDenied) {
		t.Fatalf("wrong signer accessed the unlocked journal: %v", err)
	}
	assertUnchanged()
	if err := f.b.openWorkerRecoveryJournal(t.Context(), request, f.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorized journal reopen did not recover staging: %v", err)
	}
}

func TestWorkerOfflineRecoveryPreservesSignedEpochs(t *testing.T) {
	f := newFixture(t)
	suppress := f.grant("suppress")
	suppress.NextEpoch = 1
	request := signed(t, suppress, f.recovery)
	if _, err := runWorkerRecovery(t.Context(), f.b, request); !errors.Is(err, errDenied) {
		t.Fatalf("legacy enrollment reached worker recovery: %v", err)
	}
	f.b.cfg.Enrollment.Worker = &tetragon.WorkerProfile{}

	wrong := signed(t, suppress, f.primary)
	status := request
	status.Command = "status"
	for _, r := range []Request{wrong, status, {Command: "prepare"}} {
		if _, err := runWorkerRecovery(t.Context(), f.b, r); !errors.Is(err, errDenied) {
			t.Fatalf("worker recovery accepted wrong command or signer: %v", err)
		}
	}
	assertScope := func(epoch uint64, suppressed bool) {
		t.Helper()
		scope, err := f.b.store.ObservationScope()
		if err != nil || uint64(scope.Recovery) != epoch || scope.Suppressed != suppressed ||
			scope.Generation != 0 || scope.Fence != 1 || scope.Pending || f.raw.writes != 0 {
			t.Fatalf("unexpected durable recovery scope: %+v, %v; backend writes %d", scope, err, f.raw.writes)
		}
	}
	assertScope(0, false)
	for i := 0; i < 2; i++ {
		if got, err := runWorkerRecovery(t.Context(), f.b, request); err != nil || got != "RECOVERY_EPOCH_RECORDED" {
			t.Fatalf("suppress or exact retry refused: %s %v", got, err)
		}
		assertScope(1, true)
	}
	if f.raw.reads != 0 {
		t.Fatal("offline suppression read the backend")
	}
	restore := f.grant("restore-initial-absence")
	restore.Operation.RecoveryEpoch, restore.NextEpoch = 1, 2
	if got, err := runWorkerRecovery(t.Context(), f.b, signed(t, restore, f.recovery)); err != nil || got != "RECOVERY_EPOCH_RECORDED" {
		t.Fatalf("restore refused: %s %v", got, err)
	}
	assertScope(2, false)
	if f.raw.reads != 1 {
		t.Fatalf("restore did not inspect the enrolled backend: %d reads", f.raw.reads)
	}
}

func TestWorkerOfflineRecoveryCancellationWithholdsSuccess(t *testing.T) {
	f := newFixture(t)
	f.b.cfg.Enrollment.Worker = &tetragon.WorkerProfile{}
	g := f.grant("suppress")
	g.NextEpoch = 1
	r := signed(t, g, f.recovery)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := runWorkerRecovery(ctx, f.b, r); got != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled operation reported success: %q, %v", got, err)
	}
	scope, err := f.b.store.ObservationScope()
	if err != nil || scope.Recovery != 0 || scope.Suppressed {
		t.Fatalf("cancellation changed the journal: %+v, %v", scope, err)
	}
}

func TestWorkerOfflineRecoveryReadsOnlyProtectedRegularInput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture files")
	}
	for _, mode := range []string{"protected", "public directory", "public file", "directory symlink", "file symlink", "fifo", "hardlink", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			run := t.TempDir()
			dir := filepath.Join(run, "vetomesh-recovery")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, "request.json")
			raw := []byte(`{"command":"execute"}`)
			if mode == "oversized" {
				raw = append(raw, strings.Repeat(" ", maxPacket)...)
			}
			if err := os.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
			makeUnsafe := func() error {
				switch mode {
				case "public directory":
					return os.Chmod(dir, 0755)
				case "public file":
					return os.Chmod(name, 0644)
				case "directory symlink":
					moved := filepath.Join(run, "other")
					if err := os.Rename(dir, moved); err != nil {
						return err
					}
					return os.Symlink(moved, dir)
				case "file symlink", "fifo":
					moved := filepath.Join(dir, "other")
					if err := os.Rename(name, moved); err != nil {
						return err
					}
					if mode == "fifo" {
						return unix.Mkfifo(name, 0600)
					}
					return os.Symlink(moved, name)
				case "hardlink":
					return os.Link(name, filepath.Join(dir, "other"))
				}
				return nil
			}
			if err := makeUnsafe(); err != nil {
				t.Fatal(err)
			}
			req, err := readWorkerRecoveryRequest(run)
			if mode == "protected" {
				if err != nil || req.Command != "execute" {
					t.Fatalf("protected input rejected: %+v %v", req, err)
				}
			} else if err == nil {
				t.Fatalf("unsafe input accepted: %+v", req)
			}
		})
	}
}
