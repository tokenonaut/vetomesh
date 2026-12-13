package journal

import (
	"errors"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

var ErrBrokerDenied = errors.New("broker declaration denied")

type BrokerOperation string

const (
	InspectOwnedHandle   BrokerOperation = "INSPECT_OWNED_HANDLE"
	ReconcileOwnedHandle BrokerOperation = "RECONCILE_OWNED_HANDLE"
)

// BrokerCall has no shell, path, arbitrary parameters, or dispatch mechanism.
type BrokerCall struct {
	Peer          domain.Identifier
	TransactionID domain.UUID
	RequestDigest domain.Digest
	Handle        domain.Token
	Operation     BrokerOperation
}

// BrokerGrant must come from the trusted owner/authorization boundary, never
// from the plugin. This offline model does not verify how it was issued.
type BrokerGrant struct {
	Binding                     domain.UUID
	Call                        BrokerCall
	FencingEpoch, RecoveryEpoch domain.UInt64
	ExpiresAt                   time.Time
}

// AuthorizeBrokerCall evaluates only an offline declaration. Success is not
// a signed authorization, a durable decision, or permission to dispatch an
// operation. A runtime broker still needs authenticated peers, ownership and
// dependency checks, and fencing and authorization at the actual side effect.
func (j *Journal) AuthorizeBrokerCall(call BrokerCall, grant BrokerGrant, now time.Time) error {
	if call != grant.Call || !token.MatchString(call.Handle) || call.Handle == "." || call.Handle == ".." ||
		(call.Operation != InspectOwnedHandle && call.Operation != ReconcileOwnedHandle) {
		return ErrBrokerDenied
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	saved := j.byID[call.TransactionID]
	if saved == nil || saved.record.State != Pending || call.Peer != saved.scope.peer ||
		call.RequestDigest != saved.request.digest || grant.Binding != j.binding ||
		grant.FencingEpoch != j.fence || grant.RecoveryEpoch != j.recovery || j.check(saved.request) != nil {
		return ErrBrokerDenied
	}
	if call.Operation == ReconcileOwnedHandle {
		switch saved.scope.method {
		case domain.MethodActivate, domain.MethodRollback, domain.MethodUnload:
		default:
			return ErrBrokerDenied
		}
	}
	// For an exact bound call, retain the trusted time even on expiry so a
	// later wall-clock rollback cannot revive the shorter-lived grant.
	if j.checkDeadline(saved, now) != nil || !now.Round(0).Before(grant.ExpiresAt.Round(0)) {
		return ErrBrokerDenied
	}
	return nil
}
