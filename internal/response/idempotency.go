// Package response stores tenant-scoped reservations for approved response requests.
package response

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"regexp"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

var canonicalUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// ResponseKey identifies the originating operation and its exact response plan.
// The tenant comes from the authenticated database login.
type ResponseKey struct {
	OriginatingTransactionID domain.UUID
	BindingID                domain.UUID
	Action                   pb.ResponseActionKind_Value
	PlanDigest               domain.Digest
}

// Reservation is the durable mapping. It makes no claim about execution.
type Reservation struct {
	ResponseID              domain.UUID
	LifecycleTransactionID  domain.UUID
	LifecycleIdempotencyKey domain.Token
}

type Store struct {
	db     *sql.DB
	tenant domain.Identifier
}

// Open binds the caller-owned database pool to its administrator-enrolled login.
func Open(ctx context.Context, db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, &domain.Error{Code: domain.CodeInvalidArgument, Message: "provide the tenant database pool"}
	}
	var tenant sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT vetomesh_response.authorized_tenant()`).Scan(&tenant); err != nil {
		return nil, unavailable("could not read the response login enrollment")
	}
	if !tenant.Valid || scenario.ValidateDefinition("Identifier", tenant.String) != nil {
		return nil, &domain.Error{Code: domain.CodePermissionDenied, Message: "response login has no tenant enrollment"}
	}
	return &Store{db: db, tenant: tenant.String}, nil
}

// ReserveResponse accepts a canonical originating request digest verified by
// the trusted caller. Exact repeats return the original persisted mapping.
func (s *Store) ReserveResponse(ctx context.Context, key ResponseKey, requestDigest domain.Digest) (Reservation, error) {
	var result Reservation
	if !key.valid() || scenario.ValidateDefinition("Sha256Digest", requestDigest) != nil {
		return result, &domain.Error{Code: domain.CodeInvalidArgument, Message: "invalid response key or request digest"}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return result, unavailable("could not start the response reservation")
	}
	defer tx.Rollback()

	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(vetomesh_response.authorized_tenant() = $1, false)`, s.tenant).Scan(&enrolled); err != nil {
		return result, unavailable("could not verify the response login enrollment")
	}
	if !enrolled {
		return result, &domain.Error{Code: domain.CodePermissionDenied, Message: "response login tenant enrollment changed"}
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return result, unavailable("could not configure the reservation commit")
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO vetomesh_response.reservations
		    (tenant_id, originating_transaction_id, binding_id, action, request_digest, plan_digest)
		VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6)
		ON CONFLICT DO NOTHING
		RETURNING response_id::text, lifecycle_transaction_id::text, lifecycle_idempotency_key`,
		s.tenant, key.OriginatingTransactionID, key.BindingID, key.Action, requestDigest, key.PlanDigest).
		Scan(&result.ResponseID, &result.LifecycleTransactionID, &result.LifecycleIdempotencyKey)
	if errors.Is(err, sql.ErrNoRows) {
		// An identical request can conflict on either the origin or the derived child key.
		// Read by the enrolled origin and verify every request field before replaying.
		return s.replay(ctx, tx, key, requestDigest)
	}
	if err != nil {
		return Reservation{}, unavailable("could not write the response reservation")
	}
	if result.LifecycleIdempotencyKey != s.lifecycleKey(key) {
		return Reservation{}, unavailable("response reservation child key failed validation")
	}
	if err := tx.Commit(); err != nil {
		return Reservation{}, unavailable("response reservation commit unconfirmed; retry the identical request")
	}
	return result, nil
}

func (s *Store) replay(ctx context.Context, tx *sql.Tx, key ResponseKey, requestDigest domain.Digest) (Reservation, error) {
	var stored ResponseKey
	var digest domain.Digest
	var result Reservation
	stored.OriginatingTransactionID = key.OriginatingTransactionID
	err := tx.QueryRowContext(ctx, `
		SELECT binding_id::text, action, request_digest, plan_digest,
		       response_id::text, lifecycle_transaction_id::text, lifecycle_idempotency_key
		FROM vetomesh_response.reservations
		WHERE tenant_id = $1 AND originating_transaction_id = $2::uuid`, s.tenant, key.OriginatingTransactionID).
		Scan(&stored.BindingID, &stored.Action, &digest, &stored.PlanDigest,
			&result.ResponseID, &result.LifecycleTransactionID, &result.LifecycleIdempotencyKey)
	if err != nil {
		return Reservation{}, unavailable("could not read the prior response reservation")
	}
	if stored != key || digest != requestDigest {
		return Reservation{}, &domain.Error{Code: domain.CodeConflict, Message: "originating transaction already has a different response reservation"}
	}
	if result.LifecycleIdempotencyKey != s.lifecycleKey(stored) {
		return Reservation{}, unavailable("prior response reservation child key failed validation")
	}
	return result, nil
}

func (k ResponseKey) valid() bool {
	if !canonicalUUID.MatchString(k.OriginatingTransactionID) || !canonicalUUID.MatchString(k.BindingID) ||
		scenario.ValidateDefinition("Sha256Digest", k.PlanDigest) != nil {
		return false
	}
	switch k.Action {
	case pb.ResponseActionKind_APPLY_APPROVED_PLAN, pb.ResponseActionKind_ROLLBACK_APPROVED_PLAN, pb.ResponseActionKind_UNLOAD_OWNED_PLAN:
		return true
	default:
		return false
	}
}

func (s *Store) lifecycleKey(key ResponseKey) domain.Token {
	// All tuple fields have fixed formats without newline characters.
	scope := fmt.Appendf(nil, "vetomesh-response-child-v1\n%s\n%s\n%d\n%s",
		s.tenant, key.OriginatingTransactionID, key.Action, key.BindingID)
	return fmt.Sprintf("response-%x", sha256.Sum256(scope))
}

func unavailable(message string) error {
	return &domain.Error{Code: domain.CodeUnavailable, Message: message, Retryable: true}
}
