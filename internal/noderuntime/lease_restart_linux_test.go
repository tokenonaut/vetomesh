package noderuntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

type thirtyMinuteObservation struct{ *fixturePlan }

func (thirtyMinuteObservation) MaxLease() time.Duration { return 30 * time.Minute }

type afterInspection struct {
	*fixtureBackend
	after func()
}

func (b afterInspection) Inspect(ctx context.Context) (string, error) {
	uid, err := b.fixtureBackend.Inspect(ctx)
	b.after()
	return uid, err
}

func reopenObservationJournal(t *testing.T, f *fixture) {
	t.Helper()
	if err := f.b.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := journal.OpenDurable(f.dir, fixtureBinding)
	if err != nil {
		t.Fatal(err)
	}
	f.b.store = store
	f.b.plan = nil
}

func TestOriginalObservationLeaseAcrossStatusReadAndRestart(t *testing.T) {
	for _, clock := range []string{"boot", "utc"} {
		t.Run(clock, func(t *testing.T) {
			f := newFixture(t)
			f.b.plan = thirtyMinuteObservation{f.p}
			g := f.grant("activate")
			start := f.now
			g.Operation.RequestedAt = domain.UtcTimestamp(start.Format(time.RFC3339Nano))
			g.BootFromNS = f.elapsed
			g.BootLeaseUntilNS = f.elapsed + int64(30*time.Minute)
			g.LeaseUntil = start.Add(30 * time.Minute)
			request := signed(t, g, f.primary)
			uid := uint32(os.Getuid())
			original := roundtrip(t, f.b, request, false, uid)
			if original.Status != "OWNED_OBSERVATION_PRESENT" || original.Record == nil || original.Record.Generation != 1 {
				t.Fatal(original)
			}
			request.Command = "status"
			f.b.plan = nil // The controller is unavailable across the remaining lease.
			f.elapsed = g.BootLeaseUntilNS - 1
			if got := roundtrip(t, f.b, request, false, uid); got.Status != "HANDLE_VERIFIED_HEARTBEAT_UNKNOWN" || got.Record == nil || *got.Record != *original.Record {
				t.Fatal("lost original generation immediately before the cutoff", got)
			}

			// Only the final status guard sees expiry. A later journal sample
			// cannot reconstruct the UTC observation after the wall clock rolls back.
			f.b.backend = afterInspection{f.raw, func() {
				if clock == "boot" {
					f.elapsed = g.BootLeaseUntilNS
				} else {
					f.now = g.LeaseUntil
				}
			}}
			expired := roundtrip(t, f.b, request, false, uid)
			if expired.Status != "ENFORCEMENT_EXPIRED" || expired.Record == nil || *expired.Record != *original.Record {
				t.Fatal("expected expired lease and unchanged historical record", expired)
			}
			reopenObservationJournal(t, f)
			f.b.backend = f.raw
			f.now = start.Add(time.Second)
			for _, command := range []string{"status", "execute"} {
				request.Command = command
				got := roundtrip(t, f.b, request, false, uid)
				if got.Status != "ENFORCEMENT_EXPIRED" && got.Status != "CLOCK_UNTRUSTED" {
					t.Errorf("%s revived the expired lease after restart and UTC rollback: %s", command, got.Status)
				}
			}
			if f.raw.writes != 1 || f.raw.uid != fixtureUID {
				t.Fatal("reading or replaying lease status changed the retained handle")
			}
		})
	}
}

func TestRecoveryGrantExpiryDuringInspectionSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	uid := uint32(os.Getuid())
	suppression := f.grant("suppress")
	suppression.NextEpoch = 1
	if got := roundtrip(t, f.b, signed(t, suppression, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	restore := f.grant("restore-initial-absence")
	restore.Operation.RecoveryEpoch, restore.NextEpoch = 1, 2
	req := signed(t, restore, f.recovery)
	start := f.now
	cutoff, err := time.Parse(time.RFC3339Nano, string(restore.Operation.NotAfter))
	if err != nil {
		t.Fatal(err)
	}
	f.b.backend = afterInspection{f.raw, func() { f.now = cutoff }}
	if got := roundtrip(t, f.b, req, true, uid); got.Status != "ENFORCEMENT_EXPIRED" {
		t.Fatal("recovery grant reached the cutoff during independent inspection", got)
	}
	reopenObservationJournal(t, f)
	f.now, f.b.backend = start.Add(time.Second), f.raw
	got := roundtrip(t, f.b, req, true, uid)
	if got.Status != "ENFORCEMENT_EXPIRED" && got.Status != "CLOCK_UNTRUSTED" {
		t.Fatal("stale recovery authorization cleared the suppression after restart", got)
	}
	if f.raw.writes != 0 || f.raw.uid != "" {
		t.Fatal("initial-absence recovery changed the backend")
	}
}

func TestLateExpiryCheckpointFailureWithholdsWireReceipt(t *testing.T) {
	f := newFixture(t)
	uid := uint32(os.Getuid())
	g := f.grant("activate")
	req := signed(t, g, f.primary)
	owned := roundtrip(t, f.b, req, false, uid)
	if owned.Status != "OWNED_OBSERVATION_PRESENT" || owned.Record == nil || owned.Record.Generation != 1 {
		t.Fatal(owned)
	}
	start := f.now
	var stageErr error
	f.b.backend = afterInspection{f.raw, func() {
		// Once the last handle read completes, fail the subsequent exclusive
		// creation of the temporary journal snapshot. The committed file survives.
		stageErr = os.WriteFile(filepath.Join(f.dir, ".journal.pending"), []byte("interrupted"), 0600)
		f.now = g.LeaseUntil
	}}
	req.Command = "status"
	got := roundtrip(t, f.b, req, false, uid)
	if stageErr != nil || got.Status != "UNAVAILABLE" || got.Record != nil {
		t.Fatal("wire response claimed an outcome after failed persistence", got, stageErr)
	}
	f.b.backend = f.raw
	reads := f.raw.reads
	for _, action := range []string{"status", "execute"} {
		req.Command = action
		if got := roundtrip(t, f.b, req, false, uid); got.Status != "UNAVAILABLE" || got.Record != nil || f.raw.reads != reads {
			t.Fatal("uncertain journal served a receipt or consulted the backend", got)
		}
	}
	if _, err := f.b.store.Status(g.Operation.TransactionID); !errors.Is(err, journal.ErrUncertain) {
		t.Fatal("journal remained usable after checkpoint failure", err)
	}
	reopenObservationJournal(t, f)
	if recovered, err := f.b.store.Status(g.Operation.TransactionID); err != nil || recovered != *owned.Record {
		t.Fatal("original committed generation changed", recovered, err)
	}
	// A fresh clock observation of the original cutoff succeeds after reopen.
	// Only this confirmed checkpoint can survive the following rollback.
	req.Command = "status"
	if got := roundtrip(t, f.b, req, false, uid); got.Status != "ENFORCEMENT_EXPIRED" {
		t.Fatal("fresh observation failed to establish expiry", got)
	}
	reopenObservationJournal(t, f)
	f.now = start.Add(time.Second)
	if got := roundtrip(t, f.b, req, false, uid); got.Status != "CLOCK_UNTRUSTED" && got.Status != "ENFORCEMENT_EXPIRED" {
		t.Fatal("recovered checkpoint permitted an expired handle", got)
	}
	if f.raw.writes != 1 || f.raw.uid != fixtureUID {
		t.Fatal("expiry recovery changed the retained handle")
	}
}

func TestRetainedObservationRequiresCurrentFenceAndRecoveryOnWithdrawal(t *testing.T) {
	f := newFixture(t)
	uid := uint32(os.Getuid())
	original := roundtrip(t, f.b, signed(t, f.grant("activate"), f.primary), false, uid)
	if original.Record == nil || original.Record.Generation != 1 || original.Status != "OWNED_OBSERVATION_PRESENT" {
		t.Fatal(original)
	}
	recover := f.grant("suppress")
	*recover.Operation.ExpectedGeneration = 1
	recover.NextEpoch = 1
	if got := roundtrip(t, f.b, signed(t, recover, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	recover.Action, recover.Operation.RecoveryEpoch, recover.NextEpoch = "restore", 1, 2
	if got := roundtrip(t, f.b, signed(t, recover, f.recovery), true, uid); got.Status != "RECOVERY_EPOCH_RECORDED" {
		t.Fatal(got)
	}
	fence := f.grant("advance-fence")
	*fence.Operation.ExpectedGeneration = 1
	fence.Operation.RecoveryEpoch, fence.NextEpoch = 2, 2
	if got := roundtrip(t, f.b, signed(t, fence, f.primary), false, uid); got.Status != "FENCE_RECORDED" {
		t.Fatal(got)
	}
	reopenObservationJournal(t, f)

	withdraw := f.grant("withdraw")
	withdraw.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
	withdraw.Operation.IdempotencyKey = "withdraw"
	*withdraw.Operation.ExpectedGeneration = 1
	reads := f.raw.reads
	for _, stale := range []struct {
		fence, recovery domain.UInt64
		want            string
	}{{1, 2, "STALE_FENCE"}, {2, 1, "RECOVERY_SUPPRESSED"}} {
		withdraw.Operation.FencingEpoch, withdraw.Operation.RecoveryEpoch = stale.fence, stale.recovery
		got := roundtrip(t, f.b, signed(t, withdraw, f.recovery), true, uid)
		if got.Status != stale.want || f.raw.uid != fixtureUID || f.raw.writes != 1 || f.raw.reads != reads {
			t.Fatal("stale signed withdrawal reached the retained backend", got)
		}
	}
	withdraw.Operation.FencingEpoch, withdraw.Operation.RecoveryEpoch = 2, 2
	req := signed(t, withdraw, f.recovery)
	f.raw.uid = fixtureBinding // Same name, independently replaced API object.
	if got := roundtrip(t, f.b, req, true, uid); got.Status != "RECONCILIATION_REQUIRED" || f.raw.writes != 1 || f.raw.uid != fixtureBinding {
		t.Fatal("withdrew the replacement", got)
	}
	f.raw.uid = fixtureUID
	got := roundtrip(t, f.b, req, true, uid)
	if got.Status != "OWNED_OBSERVATION_ABSENT" || got.Record == nil || got.Record.Generation != 2 || f.raw.writes != 2 || f.raw.uid != "" {
		t.Fatal("current signed withdrawal did not remove the original handle exactly once", got)
	}
}
