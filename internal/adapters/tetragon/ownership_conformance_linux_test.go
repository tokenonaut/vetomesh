package tetragon

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/journal"
)

func TestP019JournalDoesNotAdoptACompetingPolicy(t *testing.T) {
	const binding = "30000000-0000-4000-8000-000000000003"
	const ownedUID = "51000000-0000-4000-8000-000000000001"
	const foreignUID = "51000000-0000-4000-8000-000000000002"
	enrolled := sampleEnrollment()
	foreign := manifest(enrolled)
	foreign.Metadata.UID = foreignUID
	foreign.Metadata.ResourceVersion = "17"
	foreign.Metadata.Generation = 1
	foreign.Metadata.Annotations[ownerAnnotation] = "direct-policy-owner"
	current := foreign
	writes := 0
	adapter := &Observation{enrollment: enrolled,
		checkIdentity: func(context.Context) error { return nil },
		getPolicy:     func(context.Context) (*policy, error) { return current, nil },
		readSensor:    func(context.Context, *policy) error { return nil },
		request: func(_ context.Context, method, path string, body, out any, permit func() error) (int, error) {
			if method != "POST" || path != policies || current != nil {
				t.Fatalf("unexpected backend mutation: %s %s, existing policy %+v", method, path, current)
			}
			if err := permit(); err != nil {
				return 0, err
			}
			writes++
			p := body.(*policy)
			p.Metadata.UID, p.Metadata.ResourceVersion, p.Metadata.Generation = ownedUID, "18", 1
			*out.(*policy) = *p
			current = p
			return 201, nil
		},
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	log, err := journal.CreateDurable(dir, binding, 0, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if log != nil {
			log.Close()
		}
	}()
	now := time.Now().UTC()
	snapshot := adapter.SnapshotDigest()
	generation := domain.UInt64(0)
	request := domain.OperationContext{
		TransactionID: "40000000-0000-4000-8000-000000000001", IdempotencyKey: "create", RequestDigest: snapshot,
		IntentDigest: &snapshot, PlanDigest: &snapshot, TargetSnapshotDigest: &snapshot, ExpectedGeneration: &generation, FencingEpoch: 1,
		RequestedAt: domain.UtcTimestamp(now.Add(-time.Second).Format(time.RFC3339Nano)), NotAfter: domain.UtcTimestamp(now.Add(time.Minute).Format(time.RFC3339Nano)), MaxExecutionMS: 30000,
	}
	lease := journal.ObservationLease{ReleaseDigest: snapshot, BootID: enrolled.BootID, Until: now.Add(time.Minute), BootUntilNS: int64(time.Minute)}
	activate := func() (journal.Record, error) {
		return log.ObserveLeased(t.Context(), adapter, "node-primary", domain.MethodActivate, request, lease)
	}
	if _, err := activate(); err == nil || writes != 0 || current != foreign || current.Metadata.UID != foreignUID ||
		current.Metadata.Annotations[ownerAnnotation] != "direct-policy-owner" || current.Metadata.ResourceVersion != "17" {
		t.Fatalf("overwrote a policy with a direct owner: writes=%d error=%v", writes, err)
	}
	if _, err := log.Status(request.TransactionID); !errors.Is(err, journal.ErrNotFound) {
		t.Fatalf("journal admitted a conflicting create: %v", err)
	}
	current = nil
	record, err := activate()
	if err != nil || record.State != journal.Recorded || record.Generation != 1 || writes != 1 || current.Metadata.UID != ownedUID {
		t.Fatalf("unowned positive control: record=%+v writes=%d err=%v", record, writes, err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	log, err = journal.OpenDurable(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	current = foreign
	if _, err := log.ReconcileObservation(t.Context(), adapter, "node-primary", domain.MethodActivate, request, lease); err == nil {
		t.Fatal("historical check accepted a different owner")
	}
	// Even a same-name replacement with the enrolled owner tag has a different API UID.
	foreign.Metadata.Annotations[ownerAnnotation] = enrolled.Owner
	if _, err := log.ReconcileObservation(t.Context(), adapter, "node-primary", domain.MethodActivate, request, lease); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("replacement UID reconciled a historical create: %v", err)
	}
	unload := request
	next := domain.UInt64(1)
	unload.TransactionID, unload.IdempotencyKey, unload.ExpectedGeneration = "40000000-0000-4000-8000-000000000002", "unload", &next
	if _, err := log.ObserveLeased(t.Context(), adapter, "node-primary", domain.MethodUnload, unload, lease); !errors.Is(err, journal.ErrReconcile) {
		t.Fatalf("wrong withdrawal result: %v", err)
	}
	if _, err := log.Status(unload.TransactionID); !errors.Is(err, journal.ErrNotFound) {
		t.Fatalf("journal admitted a conflicting withdrawal: %v", err)
	}
	if saved, err := log.Status(request.TransactionID); err != nil || saved != record || writes != 1 || current.Metadata.UID != foreignUID {
		t.Fatalf("changed original receipt or replacement: %+v writes=%d err=%v", saved, writes, err)
	}
}
