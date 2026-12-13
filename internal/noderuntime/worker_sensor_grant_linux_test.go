package noderuntime

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/journal"
)

func TestWorkerSignedGrantCannotCrossSensorEnrollment(t *testing.T) {
	for _, change := range []string{"device", "socket", "executable"} {
		t.Run(change, func(t *testing.T) {
			f, guard := newWorkerBrokerFixture(t, time.Minute)
			owner := &fixtureWorkerWithdrawal{fixtureBackend: f.raw, withdrawal: &fixtureExactWithdrawal{fixtureBackend: f.raw}}
			f.b.backend = owner
			activate := signed(t, f.grant("activate"), f.primary)
			if _, err := f.b.execute(t.Context(), activate, false, nil); err != nil {
				t.Fatal(err)
			}
			g := f.grant("withdraw")
			g.Operation.TransactionID = "cccccccc-2222-4333-8444-555555555555"
			g.Operation.IdempotencyKey = "withdraw-pinned-sensor"
			*g.Operation.ExpectedGeneration = 1
			withdraw := signed(t, g, f.recovery)
			if _, err := f.b.grant(withdraw, true); err != nil {
				t.Fatalf("original exact grant was invalid: %v", err)
			}
			e := &f.b.cfg.Enrollment
			switch change {
			case "device":
				e.WorkerSensor.SocketDevice++
			case "socket":
				e.WorkerSensor.SocketInode++
			case "executable":
				e.WorkerSensor.ExecutableDigest = sum([]byte("replacement daemon"))
			}
			wire, err := e.ScopeGuardStatement()
			if err != nil {
				t.Fatal(err)
			}
			e.WorkerGuards.Signature = ed25519.Sign(guard, wire)
			if err := e.Validate(); err != nil {
				t.Fatal(err)
			}
			f.b.cfg.SensorIdentity.SocketDevice = e.WorkerSensor.SocketDevice
			f.b.cfg.SensorIdentity.SocketInode = e.WorkerSensor.SocketInode
			f.b.cfg.SensorIdentity.ExecutableDigest = e.WorkerSensor.ExecutableDigest
			f.raw.snapshot = e.SnapshotDigest()
			reads, writes := f.raw.reads, f.raw.writes
			if _, err := f.b.execute(t.Context(), activate, false, nil); !errors.Is(err, errDenied) {
				t.Fatalf("old activation survived sensor replacement: %v", err)
			}
			if _, err := f.b.execute(t.Context(), withdraw, true, nil); !errors.Is(err, errDenied) || f.raw.reads != reads || f.raw.writes != writes {
				t.Fatalf("old recovery reached a newly enrolled backend: %v", err)
			}
			g.Operation.TargetSnapshotDigest = &f.raw.snapshot
			if _, err := f.b.execute(t.Context(), signed(t, g, f.recovery), true, nil); !errors.Is(err, journal.ErrReconcile) ||
				f.raw.reads != reads || f.raw.writes != writes || owner.withdrawal.removedUID != "" || f.raw.uid != fixtureUID {
				t.Fatalf("new sensor enrollment inherited the old owner's delete authority: %v", err)
			}
		})
	}
}
