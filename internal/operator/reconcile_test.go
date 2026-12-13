package operator_test

import (
	"errors"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/operator"
)

func input() operator.Input {
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	owner := operator.Owner{Mode: operator.GitOps, UID: "deployment-uid"}
	return operator.Input{
		Desired: operator.Intent{
			Policy: "cluster-1/policy-1", Target: "instance-1", Owner: owner,
			Generation: 3, TargetGeneration: 7, Digest: "intent-3",
		},
		Ownership: operator.Ownership{
			Policy: "cluster-1/policy-1", Complete: true, Claims: []operator.Owner{owner},
		},
		Target: operator.TargetObservation{
			ID: "instance-1", Generation: 7, Readiness: operator.Ready,
			ObservedAt: at.Add(-time.Second), ExpiresAt: at.Add(time.Second),
		},
		Binding: operator.BindingObservation{State: operator.Absent, Policy: "cluster-1/policy-1", Target: "instance-1"},
		Now:     at,
	}
}

func existing(in operator.Input) operator.BindingObservation {
	intent := in.Desired
	return operator.BindingObservation{
		State: operator.Present, Policy: intent.Policy, Target: intent.Target, Owner: intent.Owner,
		Generation: intent.Generation, TargetGeneration: intent.TargetGeneration, Digest: intent.Digest,
	}
}

func TestReconcileIntentProposesCreateUpdateAndNoChange(t *testing.T) {
	in := input()
	assertDecision := func(want operator.Action) {
		t.Helper()
		got, err := operator.ReconcileIntent(in)
		if err != nil || got.Action != want || got.Intent != in.Desired || got.ObservedGeneration != in.Binding.Generation {
			t.Fatalf("got %+v (%v), want %s and a copy of the exact desired intent", got, err, want)
		}
	}
	assertDecision(operator.PlanCreate)
	in.Binding = existing(in)
	in.Binding.Generation--
	in.Binding.TargetGeneration--
	in.Binding.Digest = "older-intent"
	assertDecision(operator.PlanUpdate)
	in.Binding = existing(in)
	assertDecision(operator.Unchanged)
	// A repeated call proposes the same action; it has no storage side effects.
	assertDecision(operator.Unchanged)
}

func TestExactlyOnePolicyOwner(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*operator.Input)
		want   error
	}{
		{"second managed owner", func(in *operator.Input) {
			in.Ownership.Claims = append(in.Ownership.Claims, operator.Owner{Mode: operator.API, UID: "other"})
		}, operator.ErrOwnerConflict},
		{"direct policy owner", func(in *operator.Input) {
			in.Ownership.Claims = append(in.Ownership.Claims, operator.Owner{Mode: operator.DirectPolicy, UID: "direct"})
		}, operator.ErrOwnerConflict},
		{"duplicate claim", func(in *operator.Input) {
			in.Ownership.Claims = append(in.Ownership.Claims, in.Desired.Owner)
		}, operator.ErrOwnerConflict},
		{"unassigned owner", func(in *operator.Input) { in.Ownership.Claims = nil }, operator.ErrOwnerUnknown},
		{"incomplete ownership", func(in *operator.Input) { in.Ownership.Complete = false }, operator.ErrOwnerUnknown},
		{"wrong policy context", func(in *operator.Input) { in.Ownership.Policy = "cluster-2/policy-1" }, operator.ErrOwnerUnknown},
		{"different owner UID in same mode", func(in *operator.Input) { in.Ownership.Claims[0].UID = "other" }, operator.ErrOwnerConflict},
		{"observed binding owner mismatch", func(in *operator.Input) {
			in.Binding = existing(*in)
			in.Binding.Owner.UID = "other"
		}, operator.ErrOwnerConflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := input()
			tt.mutate(&in)
			reject(t, in, tt.want)
		})
	}
}

func TestStaleTargetOrUnknownReadinessNeverPlans(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*operator.Input)
		want   error
	}{
		{"newer observation", func(in *operator.Input) { in.Target.Generation++ }, operator.ErrStaleTarget},
		{"older observation", func(in *operator.Input) { in.Target.Generation-- }, operator.ErrStaleTarget},
		{"replacement instance", func(in *operator.Input) { in.Target.ID = "instance-2" }, operator.ErrStaleTarget},
		{"missing readiness", func(in *operator.Input) { in.Target.Readiness = "" }, operator.ErrTargetNotReady},
		{"known not ready", func(in *operator.Input) { in.Target.Readiness = operator.NotReady }, operator.ErrTargetNotReady},
		{"invalid readiness", func(in *operator.Input) { in.Target.Readiness = "maybe" }, operator.ErrTargetNotReady},
		{"exact expiry", func(in *operator.Input) { in.Now = in.Target.ExpiresAt }, operator.ErrTargetNotReady},
		{"future observation", func(in *operator.Input) { in.Target.ObservedAt = in.Now.Add(time.Millisecond) }, operator.ErrTargetNotReady},
		{"no trusted clock", func(in *operator.Input) { in.Now = time.Time{} }, operator.ErrTargetNotReady},
		{"binding not known", func(in *operator.Input) { in.Binding.State = "" }, operator.ErrBindingUnknown},
		{"absence for a different scope", func(in *operator.Input) { in.Binding.Policy = "cluster-2/policy-1" }, operator.ErrBindingUnknown},
		{"absent binding with contradictory metadata", func(in *operator.Input) {
			in.Binding = existing(*in)
			in.Binding.State = operator.Absent
		}, operator.ErrBindingUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := input()
			tt.mutate(&in)
			reject(t, in, tt.want)
		})
	}
}

func TestExistingBindingCannotBeRewoundOrReinterpreted(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*operator.BindingObservation)
		want   error
	}{
		{"future intent generation", func(b *operator.BindingObservation) { b.Generation++ }, operator.ErrGenerationConflict},
		{"future target generation", func(b *operator.BindingObservation) { b.TargetGeneration++ }, operator.ErrGenerationConflict},
		{"changed intent for same generation", func(b *operator.BindingObservation) { b.Digest = "other" }, operator.ErrGenerationConflict},
		{"changed target generation for same intent", func(b *operator.BindingObservation) { b.TargetGeneration-- }, operator.ErrGenerationConflict},
		{"different target", func(b *operator.BindingObservation) { b.Target = "instance-2" }, operator.ErrBindingUnknown},
		{"missing digest", func(b *operator.BindingObservation) { b.Digest = "" }, operator.ErrBindingUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := input()
			in.Binding = existing(in)
			tt.mutate(&in.Binding)
			reject(t, in, tt.want)
		})
	}
}

func reject(t *testing.T, in operator.Input, want error) {
	t.Helper()
	got, err := operator.ReconcileIntent(in)
	if got != (operator.Decision{}) || !errors.Is(err, want) {
		t.Fatalf("got %+v (%v), want no decision and %v", got, err, want)
	}
}
