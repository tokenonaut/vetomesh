package journal

import (
	"errors"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func TestCommitRejectsPortableExpiryBeforeElapsedDeadline(t *testing.T) {
	// Keep the elapsed clock in its budget while moving the independent UTC
	// authorization boundary to the evaluation instant. No host clock changes.
	start := time.Now()
	portable := start.Round(0).Add(time.Second)
	j, err := New("00000000-0000-0000-0000-000000000001", 0, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	generation := domain.UInt64(0)
	req := domain.OperationContext{
		TransactionID: "00000000-0000-0000-0000-000000000002", IdempotencyKey: "key", RequestDigest: digest,
		IntentDigest: &digest, PlanDigest: &digest, ExpectedGeneration: &generation, FencingEpoch: 1,
		TargetSnapshotDigest: &digest, RequestedAt: domain.UtcTimestamp(start.UTC().Format(time.RFC3339Nano)),
		NotAfter: domain.UtcTimestamp(portable.UTC().Format(time.RFC3339Nano)), MaxExecutionMS: 2_000,
	}
	if _, err := j.Begin("adapter", domain.MethodActivate, req, start); err != nil {
		t.Fatal(err)
	}
	j.byID[req.TransactionID].record.Deadline = start.Add(2 * time.Second)
	if _, err := j.Commit(req.TransactionID, start.Add(time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("portable expiry did not stop the in-memory commit: %v", err)
	}
	if saved, err := j.Status(req.TransactionID); err != nil || saved.State != Pending || saved.Generation != 0 {
		t.Fatalf("expired request changed the generation: %+v %v", saved, err)
	}
}
