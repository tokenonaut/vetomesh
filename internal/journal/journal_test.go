package journal_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

const binding = "00000000-0000-0000-0000-000000000001"
const digest1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
const digest2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

var now = time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)

func journalFor(t *testing.T) *journal.Journal {
	t.Helper()
	j, err := journal.New(binding, 5, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func request(i int) domain.OperationContext {
	digest := digest1
	gen := domain.UInt64(5)
	return domain.OperationContext{
		TransactionID:  fmt.Sprintf("00000000-0000-0000-0001-%012d", i),
		IdempotencyKey: fmt.Sprintf("key-%d", i), RequestDigest: digest1,
		IntentDigest: &digest, PlanDigest: &digest, ExpectedGeneration: &gen, TargetSnapshotDigest: &digest,
		FencingEpoch: 3, RecoveryEpoch: 1,
		RequestedAt:    domain.UtcTimestamp(now.Add(-time.Second).Format(time.RFC3339)),
		NotAfter:       domain.UtcTimestamp(now.Add(time.Minute).Format(time.RFC3339)),
		MaxExecutionMS: 2_000,
	}
}

func TestExactReplayPreservesResultAndDeadline(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	first, err := j.Begin("adapter", domain.MethodActivate, req, now)
	if err != nil || first.State != journal.Pending || !first.Deadline.Equal(now.Add(2*time.Second)) {
		t.Fatalf("first: %+v %v", first, err)
	}
	saved, err := j.Commit(req.TransactionID, now.Add(time.Second))
	if err != nil || saved.State != journal.Recorded || saved.Generation != 6 {
		t.Fatalf("commit: %+v %v", saved, err)
	}
	for _, stamp := range []time.Time{now.Add(time.Second), now.Add(time.Hour)} {
		replay, err := j.Begin("adapter", domain.MethodActivate, req, stamp)
		if err != nil || replay != saved {
			t.Fatalf("replayed: %+v %v", replay, err)
		}
	}
	status, err := j.Status(req.TransactionID)
	if err != nil || status != saved {
		t.Fatalf("status: %+v %v", status, err)
	}
}

func TestChangedRequestDigestConflicts(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); err != nil {
		t.Fatal(err)
	}
	req.RequestDigest = digest2
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("digest conflict: %v", err)
	}
	req.RequestDigest = digest1
	req.MaxExecutionMS++
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("changed deadline binding: %v", err)
	}
	req.MaxExecutionMS--
	req.TransactionID = request(2).TransactionID
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("changed transaction binding: %v", err)
	}
	req = request(1)
	req.IdempotencyKey = "different-key"
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("transaction ID alias: %v", err)
	}
}

func TestScopedKeysAndCopiedAdmission(t *testing.T) {
	j := journalFor(t)
	a, b, c := request(1), request(2), request(3)
	b.IdempotencyKey = a.IdempotencyKey
	c.IdempotencyKey = a.IdempotencyKey
	if _, err := j.Begin("adapter-a", domain.MethodStage, a, now); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin("adapter-b", domain.MethodStage, b, now); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin("adapter-a", domain.MethodValidate, c, now); err != nil {
		t.Fatal(err)
	}
	*a.ExpectedGeneration = 6
	*a.PlanDigest = digest2
	saved, err := j.Commit(a.TransactionID, now)
	if err != nil || saved.Generation != 5 {
		t.Fatalf("caller changed record or staging advanced generation: %+v %v", saved, err)
	}
}

func TestGenerationCASAllowsOneConcurrentCommit(t *testing.T) {
	j := journalFor(t)
	a, b := request(1), request(2)
	if _, err := j.Begin("adapter", domain.MethodActivate, a, now); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin("adapter", domain.MethodRollback, b, now); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, req := range []domain.OperationContext{a, b} {
		wg.Go(func() {
			result, err := j.Commit(req.TransactionID, now)
			if err == nil && result.Generation != 6 {
				t.Errorf("wrong committed generation: %+v", result)
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	commit, conflict := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			commit++
		case errors.Is(err, journal.ErrGenerationConflict):
			conflict++
		default:
			t.Fatalf("unexpected commit result: %v", err)
		}
	}
	if commit != 1 || conflict != 1 {
		t.Fatalf("committed %d; generation conflicts %d", commit, conflict)
	}
}

func TestCommitRejectsStaleFenceAndRecoveryCannotBeBypassed(t *testing.T) {
	j := journalFor(t)
	first := request(1)
	if _, err := j.Begin("adapter", domain.MethodActivate, first, now); err != nil {
		t.Fatal(err)
	}
	if err := j.AdvanceFence(4); err != nil {
		t.Fatal(err)
	}
	if err := j.AdvanceFence(3); !errors.Is(err, journal.ErrStaleFence) {
		t.Fatalf("fence rollback: %v", err)
	}
	if _, err := j.Commit(first.TransactionID, now); !errors.Is(err, journal.ErrStaleFence) {
		t.Fatalf("old fence committed: %v", err)
	}
	next := request(2)
	next.FencingEpoch = 4
	next.RecoveryEpoch = 0
	if _, err := j.Begin("adapter", domain.MethodActivate, next, now); !errors.Is(err, journal.ErrStaleRecovery) {
		t.Fatalf("old recovery bypassed: %v", err)
	}
	next.RecoveryEpoch = 1
	if _, err := j.Begin("adapter", domain.MethodActivate, next, now); err != nil {
		t.Fatal(err)
	}
	if rec, err := j.Commit(next.TransactionID, now); err != nil || rec.Generation != 6 {
		t.Fatalf("invalid fenced commit: %+v %v", rec, err)
	}
}

func TestRetryCannotExtendExpiredAdmission(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	first, err := j.Begin("adapter", domain.MethodActivate, req, now)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := j.Begin("adapter", domain.MethodActivate, req, now.Add(time.Hour)); err != nil || first != replay {
		t.Fatalf("read-only replay changed admission: %+v %v", replay, err)
	}
	if _, err := j.Commit(req.TransactionID, first.Deadline); !errors.Is(err, journal.ErrExpired) {
		t.Fatalf("expired commit: %v", err)
	}
	if _, err := j.Commit(req.TransactionID, now); !errors.Is(err, journal.ErrClock) {
		t.Fatalf("clock rollback admitted: %v", err)
	}
	if _, err := j.Status(request(2).TransactionID); !errors.Is(err, journal.ErrNotFound) {
		t.Fatalf("missing status: %v", err)
	}
}

func TestBrokerRejectsUnknownOperationsAndUnboundGrants(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); err != nil {
		t.Fatal(err)
	}
	call := journal.BrokerCall{Peer: "adapter", TransactionID: req.TransactionID, RequestDigest: req.RequestDigest,
		Handle: "verified-handle", Operation: journal.ReconcileOwnedHandle}
	grant := journal.BrokerGrant{Binding: binding, Call: call, FencingEpoch: 3, RecoveryEpoch: 1, ExpiresAt: now.Add(time.Second)}
	if err := j.AuthorizeBrokerCall(call, grant, now); err != nil {
		t.Fatalf("matching declaration: %v", err)
	}

	mismatches := map[string]func(*journal.BrokerCall, *journal.BrokerGrant){
		"operation": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			call.Operation = journal.BrokerOperation("unknown")
			grant.Call.Operation = call.Operation
		},
		"handle": func(call *journal.BrokerCall, grant *journal.BrokerGrant) { call.Handle = "another" },
		"peer": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			call.Peer = "external"
			grant.Call.Peer = call.Peer
		},
		"transaction": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			call.TransactionID = request(2).TransactionID
			grant.Call.TransactionID = call.TransactionID
		},
		"digest": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			call.RequestDigest = digest2
			grant.Call.RequestDigest = digest2
		},
		"path": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			call.Handle = "/absolute/path"
			grant.Call.Handle = call.Handle
		},
		"binding": func(call *journal.BrokerCall, grant *journal.BrokerGrant) {
			grant.Binding = "00000000-0000-0000-0002-000000000001"
		},
		"stale fence":    func(call *journal.BrokerCall, grant *journal.BrokerGrant) { grant.FencingEpoch = 2 },
		"stale recovery": func(call *journal.BrokerCall, grant *journal.BrokerGrant) { grant.RecoveryEpoch = 0 },
		"expiry":         func(call *journal.BrokerCall, grant *journal.BrokerGrant) { grant.ExpiresAt = now },
	}
	for name, mutate := range mismatches {
		t.Run(name, func(t *testing.T) {
			x, g := call, grant
			mutate(&x, &g)
			if err := j.AuthorizeBrokerCall(x, g, now); !errors.Is(err, journal.ErrBrokerDenied) {
				t.Fatalf("accepted invalid grant: %v", err)
			}
		})
	}
	if _, err := j.Commit(req.TransactionID, now); err != nil {
		t.Fatal(err)
	}
	if err := j.AuthorizeBrokerCall(call, grant, now); !errors.Is(err, journal.ErrBrokerDenied) {
		t.Fatalf("recorded intent authorized again: %v", err)
	}
}

func TestBrokerReconcileRequiresMutatingMethod(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	if _, err := j.Begin("adapter", domain.MethodValidate, req, now); err != nil {
		t.Fatal(err)
	}
	call := journal.BrokerCall{Peer: "adapter", TransactionID: req.TransactionID, RequestDigest: req.RequestDigest,
		Handle: "verified-handle", Operation: journal.ReconcileOwnedHandle}
	grant := journal.BrokerGrant{Binding: binding, Call: call, FencingEpoch: 3, RecoveryEpoch: 1, ExpiresAt: now.Add(time.Second)}
	if err := j.AuthorizeBrokerCall(call, grant, now); !errors.Is(err, journal.ErrBrokerDenied) {
		t.Fatalf("validation widened into reconcile: %v", err)
	}
	call.Operation = journal.InspectOwnedHandle
	grant.Call = call
	if err := j.AuthorizeBrokerCall(call, grant, now); err != nil {
		t.Fatalf("owned inspection denied: %v", err)
	}
}

func TestExpiredGrantCannotReviveAfterClockRollback(t *testing.T) {
	j := journalFor(t)
	req := request(1)
	if _, err := j.Begin("adapter", domain.MethodActivate, req, now); err != nil {
		t.Fatal(err)
	}
	call := journal.BrokerCall{Peer: "adapter", TransactionID: req.TransactionID,
		RequestDigest: req.RequestDigest, Handle: "verified-handle", Operation: journal.ReconcileOwnedHandle}
	grant := journal.BrokerGrant{Binding: binding, Call: call, FencingEpoch: 3,
		RecoveryEpoch: 1, ExpiresAt: now.Add(time.Second)}
	if err := j.AuthorizeBrokerCall(call, grant, grant.ExpiresAt); !errors.Is(err, journal.ErrBrokerDenied) {
		t.Fatalf("grant expiry was not exclusive: %v", err)
	}
	if err := j.AuthorizeBrokerCall(call, grant, now.Add(500*time.Millisecond)); !errors.Is(err, journal.ErrBrokerDenied) {
		t.Fatalf("clock rollback revived an expired grant: %v", err)
	}
}
