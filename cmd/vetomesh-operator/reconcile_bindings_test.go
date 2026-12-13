package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tokenonaut/vetomesh/internal/operator"
)

// delayedDeadline models a deadline whose timer has yet to notify its context.
type delayedDeadline struct {
	context.Context
	at time.Time
}

func (d delayedDeadline) Deadline() (time.Time, bool) { return d.at, true }

func TestBindingGrantWaitDiscardsChecksAtDeadline(t *testing.T) {
	approvalPending := operator.ErrGuardedBindingPending
	grantPending := errors.Join(approvalPending, operator.ErrGuardedBindingGrantPending)
	for _, tc := range []struct {
		name       string
		before     []error
		atDeadline error
		grantSeen  bool
	}{
		{
			name:       "unavailable ledger remains reported",
			before:     []error{grantPending},
			atDeadline: approvalPending,
			grantSeen:  true,
		},
		{
			name:       "absent approval stays distinct",
			before:     []error{approvalPending},
			atDeadline: approvalPending,
		},
		{
			name:   "approval withdrawn before expiry",
			before: []error{grantPending, approvalPending},
		},
		{
			name:   "successful read at expiry is rejected",
			before: []error{approvalPending},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				deadline := time.Now().Add(time.Second)
				ctx := delayedDeadline{Context: t.Context(), at: deadline}
				checks := 0
				err := waitForBindingGrant(ctx, func(context.Context) error {
					checks++
					if checks <= len(tc.before) {
						return tc.before[checks-1]
					}
					if checks == len(tc.before)+1 {
						time.Sleep(time.Until(deadline))
						return tc.atDeadline
					}
					t.Error("authority checked again after the approval deadline")
					return nil
				})
				if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, operator.ErrGuardedBindingGrantPending) != tc.grantSeen {
					t.Fatalf("expiry outcome = %v; want deadline exceeded with previously observed ledger pending %t", err, tc.grantSeen)
				}
			})
		})
	}
}
