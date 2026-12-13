package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
)

var canonicalUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

var errObserveRecordingCutoff = errors.New("OBSERVE evidence crossed its recording cutoff")

type Store struct {
	db     *sql.DB
	tenant string
}

type Record struct {
	DeploymentUID, RequestID string
	RecordedAt               time.Time
	Decision                 Decision
	Replayed                 bool `json:"-"`
}

func invalid(s string) error  { return &domain.Error{Code: domain.CodeInvalidArgument, Message: s} }
func conflict(s string) error { return &domain.Error{Code: domain.CodeConflict, Message: s} }
func denied(s string) error   { return &domain.Error{Code: domain.CodePermissionDenied, Message: s} }
func unavailable(s string) error {
	return &domain.Error{Code: domain.CodeUnavailable, Message: s, Retryable: true}
}
func timeAt(ms inventory.Timestamp) time.Time { return time.UnixMilli(int64(ms)) }

func Open(ctx context.Context, db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, invalid("provide a fleet database pool")
	}
	var tenant sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT vetomesh_fleet.authorized_tenant()`).Scan(&tenant); err != nil {
		return nil, unavailable("could not read fleet login enrollment")
	}
	if !tenant.Valid || !identifier(tenant.String) {
		return nil, denied("fleet login has no tenant enrollment")
	}
	return &Store{db: db, tenant: tenant.String}, nil
}

func (s *Store) transaction(ctx context.Context, readOnly bool) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: readOnly})
	if err != nil {
		return nil, unavailable("could not start fleet transaction")
	}
	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(vetomesh_fleet.authorized_tenant() COLLATE "C" = $1, false)`, s.tenant).Scan(&enrolled); err != nil || !enrolled {
		_ = tx.Rollback()
		if err != nil {
			return nil, unavailable("could not verify fleet login enrollment")
		}
		return nil, denied("fleet login tenant enrollment changed")
	}
	return tx, nil
}

// Advance commits one assessed transition. A committed request replays even if
// its evidence has since expired. Scoped OBSERVE supplies a source guard and
// a local-only original-reader freshness guard, in that order.
func (s *Store) Advance(ctx context.Context, req Request, bundle domain.VerifiedBundle, check ...func() error) (Record, error) {
	if (req.Assessment == nil && len(check) > 1) || (req.Assessment != nil && (len(check) != 2 || check[0] == nil || check[1] == nil)) {
		return Record{}, invalid("scoped OBSERVE assessment requires source and reader guards")
	}
	var current, readerCurrent func() error
	if len(check) >= 1 {
		current = check[0]
	}
	if len(check) == 2 {
		readerCurrent = check[1]
	}
	for i := 0; i < 3; i++ {
		record, err := s.advance(ctx, req, bundle, current, readerCurrent)
		if !errors.Is(err, errObserveRecordingCutoff) || ctx.Err() != nil {
			return record, err
		}
	}
	return Record{}, conflict("OBSERVE evidence changed before recording")
}

func (s *Store) advance(ctx context.Context, req Request, bundle domain.VerifiedBundle, check, readerCurrent func() error) (Record, error) {
	if !canonicalUUID.MatchString(req.RequestID) || !canonicalUUID.MatchString(req.DeploymentUID) ||
		req.Generation <= 0 || req.PreviousRevision < 0 || req.PreviousRevision == math.MaxInt64 || req.ControllerEpoch <= 0 || req.RecoveryEpoch < 0 {
		return Record{}, invalid("invalid fleet request identity, revision or epochs")
	}
	input, err := json.Marshal(req)
	if err != nil || len(input) > 2<<20 {
		return Record{}, invalid("invalid or oversized fleet assessment")
	}
	requestDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(input))
	tx, err := s.transaction(ctx, false)
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return Record{}, unavailable("could not set fleet commit mode")
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('vetomesh-fleet:' || $1 || ':' || $2::uuid::text, 0))`, s.tenant, req.DeploymentUID); err != nil {
		return Record{}, unavailable("could not acquire fleet deployment lock")
	}
	var record Record
	var stored []byte
	record.RequestID, record.DeploymentUID = req.RequestID, req.DeploymentUID
	if req.Assessment != nil {
		if replay, found, err := s.replayObserve(ctx, tx, req); err != nil || found {
			return replay, err
		}
	} else {
		var priorDigest string
		var sameSnapshot bool
		err = tx.QueryRowContext(ctx, `SELECT request_digest, recorded_at, decision, snapshot = $4::jsonb FROM vetomesh_fleet.decisions
			WHERE tenant_id = $1 AND deployment_uid = $2 AND request_id = $3`, s.tenant, req.DeploymentUID, req.RequestID, string(input)).
			Scan(&priorDigest, &record.RecordedAt, &stored, &sameSnapshot)
		if err == nil {
			if priorDigest != requestDigest {
				return Record{}, conflict("request ID already records a different fleet assessment")
			}
			if !sameSnapshot || json.Unmarshal(stored, &record.Decision) != nil || record.Decision.Revision != req.PreviousRevision+1 ||
				record.Decision.Generation != req.Generation || record.Decision.ControllerEpoch != req.ControllerEpoch || record.Decision.RecoveryEpoch != req.RecoveryEpoch {
				return Record{}, unavailable("could not decode the prior fleet decision")
			}
			return record, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Record{}, unavailable("could not read prior fleet request")
		}
	}

	var last *Decision
	var revision int64
	var lastRecordedAt time.Time
	err = tx.QueryRowContext(ctx, `SELECT revision, recorded_at, decision FROM vetomesh_fleet.decisions WHERE tenant_id = $1 AND deployment_uid = $2
		ORDER BY revision DESC LIMIT 1`, s.tenant, req.DeploymentUID).Scan(&revision, &lastRecordedAt, &stored)
	if err == nil {
		if json.Unmarshal(stored, &last) != nil || last == nil || last.Revision != revision {
			return Record{}, unavailable("could not decode the fleet head")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Record{}, unavailable("could not read the fleet head")
	}
	if revision != req.PreviousRevision {
		return Record{}, conflict("fleet previous revision changed")
	}
	if check != nil {
		if err := check(); err != nil {
			return Record{}, err
		}
	}
	ms, err := fleetMillis(ctx, tx)
	if err != nil {
		return Record{}, err
	}
	if readerCurrent != nil {
		if err := readerCurrent(); err != nil {
			return Record{}, err
		}
	}
	if last != nil && timeAt(inventory.Timestamp(ms)).Before(lastRecordedAt) {
		return Record{}, conflict("fleet evaluation clock precedes the last recorded decision")
	}
	record.Decision, err = assess(last, req, bundle, inventory.Timestamp(ms))
	if err != nil {
		return Record{}, err
	}
	encoded, err := json.Marshal(record.Decision)
	if err != nil || len(encoded) > 2<<20 {
		return Record{}, invalid("decision exceeds the journal record limit")
	}
	var validUntil int64
	if req.Assessment != nil || record.Decision.Outcome == "ADVANCE" || record.Decision.Complete {
		validUntil = int64(record.Decision.FreshThrough)
		if req.Assessment != nil {
			validUntil = int64(record.Decision.CoverageValidUntil)
			if validUntil <= ms {
				return Record{}, conflict("OBSERVE evidence is no longer current")
			}
		}
	}
	if last == nil || last.Generation != req.Generation {
		// Even a first HOLD pins the release and roster, so the write must occur
		// while their original evidence is still current.
		initialUntil := int64(min(req.Roster.Window.ExpiresAt, inventory.Timestamp(bundle.ValidUntil().UnixMilli()), inventory.Timestamp(bundle.ElapsedDeadline().UnixMilli())))
		if validUntil == 0 || initialUntil < validUntil {
			validUntil = initialUntil
		}
	}
	err = tx.QueryRowContext(ctx, `SELECT vetomesh_fleet.append_decision($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		s.tenant, req.DeploymentUID, req.RequestID, req.PreviousRevision, req.Generation, req.ControllerEpoch, req.RecoveryEpoch,
		requestDigest, string(input), string(encoded), validUntil).Scan(&record.RecordedAt)
	if err != nil {
		var dbErr *pq.Error
		if errors.As(err, &dbErr) {
			switch dbErr.Code {
			case "42501":
				return Record{}, denied("fleet writer or deployment is not enrolled")
			case "40001", "23505":
				if req.Assessment != nil && dbErr.Code == "40001" && dbErr.Message == "fleet evidence expired before recording" {
					return Record{}, errObserveRecordingCutoff
				}
				return Record{}, conflict("fleet revision, generation, epoch or evidence changed")
			}
		}
		return Record{}, unavailable("could not append fleet decision")
	}
	if check != nil {
		if err := check(); err != nil {
			return Record{}, err
		}
	}
	if req.Assessment != nil {
		// The last source check can block after SQL recorded its candidate.
		// Keep the row staged until a fresh DB time confirms the same cutoff.
		finalMS, err := fleetMillis(ctx, tx)
		if err != nil {
			return Record{}, err
		}
		if err := readerCurrent(); err != nil {
			return Record{}, err
		}
		if finalMS < record.RecordedAt.UnixMilli() {
			return Record{}, conflict("fleet clock precedes the staged recording")
		}
		if finalMS >= validUntil {
			return Record{}, errObserveRecordingCutoff
		}
	}
	if err := tx.Commit(); err != nil {
		return Record{}, unavailable("fleet commit unconfirmed; retry the identical request")
	}
	return record, nil
}

func fleetMillis(ctx context.Context, tx *sql.Tx) (int64, error) {
	var ms int64
	if err := tx.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint`).Scan(&ms); err != nil || ms <= 0 {
		return 0, unavailable("could not obtain fleet database time")
	}
	return ms, nil
}

// ReplayObserve reads an existing assessment for the exact stable enrollment
// and request coordinates. It performs no acquisition or mutation.
func (s *Store) ReplayObserve(ctx context.Context, tenant string, req Request) (Record, bool, error) {
	if s.tenant != tenant || !canonicalUUID.MatchString(req.RequestID) || !canonicalUUID.MatchString(req.DeploymentUID) ||
		req.Generation <= 0 || req.PreviousRevision < 0 || req.PreviousRevision == math.MaxInt64 || req.ControllerEpoch <= 0 || req.RecoveryEpoch < 0 ||
		req.Assessment == nil || !validDigest(req.Assessment.EnrollmentDigest) {
		return Record{}, false, denied("invalid enrolled OBSERVE request coordinates")
	}
	tx, err := s.transaction(ctx, true)
	if err != nil {
		return Record{}, false, err
	}
	defer tx.Rollback()
	return s.replayObserve(ctx, tx, req)
}

func (s *Store) replayObserve(ctx context.Context, tx *sql.Tx, req Request) (Record, bool, error) {
	var raw, decision []byte
	var requestDigest string
	var record Record
	record.RequestID, record.DeploymentUID = req.RequestID, req.DeploymentUID
	err := tx.QueryRowContext(ctx, `SELECT request_digest, snapshot, decision, recorded_at FROM vetomesh_fleet.decisions
		WHERE tenant_id = $1 AND deployment_uid = $2 AND request_id = $3`, s.tenant, req.DeploymentUID, req.RequestID).
		Scan(&requestDigest, &raw, &decision, &record.RecordedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, false, nil
	}
	var saved Request
	if err != nil || json.Unmarshal(raw, &saved) != nil || json.Unmarshal(decision, &record.Decision) != nil {
		return Record{}, false, unavailable("could not read archived OBSERVE decision")
	}
	if saved.RequestID != req.RequestID || saved.DeploymentUID != req.DeploymentUID || saved.Assessment == nil ||
		saved.Assessment.EnrollmentDigest != req.Assessment.EnrollmentDigest || saved.PreviousRevision != req.PreviousRevision ||
		saved.Generation != req.Generation || saved.ControllerEpoch != req.ControllerEpoch || saved.RecoveryEpoch != req.RecoveryEpoch {
		return Record{}, false, conflict("request ID already records a different fleet assessment")
	}
	computed, digestErr := digest(saved)
	if digestErr != nil || computed != requestDigest || record.Decision.Effect != domain.Observe ||
		record.Decision.Revision != req.PreviousRevision+1 || record.Decision.Generation != req.Generation ||
		record.Decision.ControllerEpoch != req.ControllerEpoch || record.Decision.RecoveryEpoch != req.RecoveryEpoch {
		return Record{}, false, unavailable("could not validate archived OBSERVE decision")
	}
	record.Replayed = true
	return record, true, nil
}

// History reads a bounded page in journal revision order within the login tenant.
func (s *Store) History(ctx context.Context, deploymentUID string, after int64, limit int) ([]Record, error) {
	if !canonicalUUID.MatchString(deploymentUID) || after < 0 || limit < 1 || limit > 32 {
		return nil, invalid("invalid fleet history page")
	}
	tx, err := s.transaction(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT request_id::text, revision, recorded_at, decision FROM vetomesh_fleet.decisions
		WHERE tenant_id = $1 AND deployment_uid = $2 AND revision > $3 ORDER BY revision LIMIT $4`, s.tenant, deploymentUID, after, limit)
	if err != nil {
		return nil, unavailable("could not read fleet history")
	}
	defer rows.Close()
	result := make([]Record, 0, limit)
	for rows.Next() {
		r := Record{DeploymentUID: deploymentUID}
		var revision int64
		var data []byte
		if err := rows.Scan(&r.RequestID, &revision, &r.RecordedAt, &data); err != nil || json.Unmarshal(data, &r.Decision) != nil || r.Decision.Revision != revision {
			return nil, unavailable("could not decode fleet history")
		}
		result = append(result, r)
	}
	if rows.Err() != nil {
		return nil, unavailable("fleet history read was interrupted")
	}
	return result, nil
}
