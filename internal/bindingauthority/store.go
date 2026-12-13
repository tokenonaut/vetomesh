package bindingauthority

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lib/pq"
)

var (
	ErrDenied          = errors.New("binding authority access denied")
	ErrConflict        = errors.New("binding authority revision, epochs or validity changed")
	ErrUnavailable     = errors.New("binding authority unavailable")
	ErrCommitUncertain = errors.New("binding authority commit unconfirmed; retry the identical request")
)

type Store struct{ db *sql.DB }

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

func (s *Store) Authorize(ctx context.Context, req Request) (Record, error) {
	if req.PreviousRevision == nil || *req.PreviousRevision < 0 || req.IssuedAt.IsZero() || req.IssuedAt.Nanosecond()%1000 != 0 {
		return Record{}, errors.New("binding authorization requires an exact previous revision and microsecond UTC issuance time")
	}
	var err error
	req.Approval, err = req.Approval.normalized()
	if err != nil {
		return Record{}, err
	}
	req.IssuedAt = req.IssuedAt.UTC()
	input, err := json.Marshal(req)
	if err != nil {
		return Record{}, err
	}
	approval, spec, err := req.Approval.encoded()
	if err != nil {
		return Record{}, err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()
	scope := req.Approval.Scope()
	record, err := loadRecord(ctx, tx.QueryRowContext(ctx, `SELECT vetomesh_binding.authorize($1,$2,$3,$4,$5,$6)`,
		scope.TenantID, scope.ClusterUID, scope.DeploymentUID, input, approval, spec), scope, req.Approval.DecisionID())
	if err != nil {
		return Record{}, err
	}
	if record.Revision == 0 || record.ApprovalDigest != typedDigest("vetomesh-binding-approval-v1", approval) ||
		record.SpecDigest != typedDigest("vetomesh-binding-spec-v1", spec) {
		return Record{}, ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return Record{}, ErrCommitUncertain
	}
	return record, nil
}

func (s *Store) Inspect(ctx context.Context, scope Scope, decisionID string) (Record, error) {
	if !scope.valid() || !uuid(decisionID) {
		return Record{}, errors.New("invalid binding authority scope or decision ID")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return Record{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	return loadRecord(ctx, tx.QueryRowContext(ctx, `SELECT vetomesh_binding.inspect($1,$2,$3,$4)`,
		scope.TenantID, scope.ClusterUID, scope.DeploymentUID, decisionID), scope, decisionID)
}

// CheckApproval admits only the exact current grant from a read-only projector login.
func (s *Store) CheckApproval(ctx context.Context, a Approval) error {
	approval, spec, err := a.encoded()
	if err != nil {
		return err
	}
	record, err := s.Inspect(ctx, a.Scope(), a.DecisionID())
	if err != nil {
		return err
	}
	if record.State != Authorized {
		return fmt.Errorf("binding authority is %s", record.State)
	}
	if record.ApprovalDigest != typedDigest("vetomesh-binding-approval-v1", approval) ||
		record.SpecDigest != typedDigest("vetomesh-binding-spec-v1", spec) ||
		!record.OriginalExpiry.Equal(a.Spec.NotAfter.Time) {
		return errors.New("current binding authority disagrees with the exact approval, spec or original deadline")
	}
	return nil
}

func loadRecord(ctx context.Context, row *sql.Row, scope Scope, decisionID string) (Record, error) {
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		return Record{}, dbError(ctx, err)
	}
	var out Record
	if len(raw) > 65536 || json.Unmarshal(raw, &out) != nil {
		return Record{}, ErrUnavailable
	}
	if out.State == Unknown && out.Revision == 0 && out.Approval == nil {
		return out, nil
	}
	if (out.State != Authorized && out.State != Revoked && out.State != Expired && out.State != Unknown) ||
		out.Approval == nil || out.Revision <= 0 || out.OriginalExpiry == nil || out.RecordedAt == nil ||
		out.Approval.Scope() != scope || out.Approval.DecisionID() != decisionID ||
		!out.OriginalExpiry.Equal(out.Approval.Spec.NotAfter.Time) || !out.OriginalExpiry.After(*out.RecordedAt) {
		return Record{}, ErrUnavailable
	}
	approval, spec, err := out.Approval.encoded()
	if err != nil || typedDigest("vetomesh-binding-approval-v1", approval) != out.ApprovalDigest ||
		typedDigest("vetomesh-binding-spec-v1", spec) != out.SpecDigest {
		return Record{}, ErrUnavailable
	}
	return out, nil
}

func (s *Store) Enroll(ctx context.Context, req Enrollment) error {
	if !req.Scope.valid() || req.OwnerMode.Validate() != nil || req.RecoveryLogin == "" || req.ProjectorLogin == "" {
		return errors.New("invalid binding authority enrollment")
	}
	_, err := s.db.ExecContext(ctx, `SELECT vetomesh_binding.enroll($1,$2,$3,$4,$5,$6)`,
		req.TenantID, req.ClusterUID, req.DeploymentUID, string(req.OwnerMode), req.RecoveryLogin, req.ProjectorLogin)
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}

func (s *Store) Revoke(ctx context.Context, req Recovery) (int64, error) {
	if !req.Scope.valid() || req.PreviousRecoveryEpoch == nil || *req.PreviousRecoveryEpoch < 0 || req.RecoveryEpoch <= *req.PreviousRecoveryEpoch {
		return 0, errors.New("recovery authority requires the previous and a higher recovery epoch")
	}
	return s.changeEpoch(ctx, `SELECT vetomesh_binding.revoke($1,$2,$3,$4,$5)`,
		req.TenantID, req.ClusterUID, req.DeploymentUID, *req.PreviousRecoveryEpoch, req.RecoveryEpoch)
}

func (s *Store) Failover(ctx context.Context, req Failover) (int64, error) {
	if !req.Scope.valid() || req.PreviousControllerEpoch <= 0 || req.ControllerEpoch <= req.PreviousControllerEpoch || req.ControllerLogin == "" {
		return 0, errors.New("failover requires the previous and a higher controller epoch and a replacement login")
	}
	return s.changeEpoch(ctx, `SELECT vetomesh_binding.failover($1,$2,$3,$4,$5,$6)`,
		req.TenantID, req.ClusterUID, req.DeploymentUID, req.PreviousControllerEpoch, req.ControllerEpoch, req.ControllerLogin)
}

func (s *Store) changeEpoch(ctx context.Context, query string, args ...any) (int64, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var epoch int64
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&epoch); err != nil {
		return 0, dbError(ctx, err)
	}
	if err := tx.Commit(); err != nil {
		return 0, ErrCommitUncertain
	}
	return epoch, nil
}

func (s *Store) beginWrite(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, dbError(ctx, err)
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit=on`); err != nil {
		tx.Rollback()
		return nil, dbError(ctx, err)
	}
	return tx, nil
}

func dbError(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	var db *pq.Error
	if errors.As(err, &db) {
		switch db.Code {
		case "42501":
			return ErrDenied
		case "40001", "23505":
			return ErrConflict
		case "22023", "22P02", "22003", "22007", "22008", "23514":
			return errors.New("invalid binding authority record")
		}
	}
	return ErrUnavailable
}
