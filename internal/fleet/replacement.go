package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/replacement"
)

type ReplacementRecord struct {
	DeploymentUID, TransitionUID, ScopeDigest  string
	Phase                                      replacement.Kind
	Generation, ControllerEpoch, RecoveryEpoch int64
	RecordedAt, DurableAt                      time.Time
	Measurement                                json.RawMessage
	Terminal                                   json.RawMessage `json:",omitempty"`
	Census                                     replacement.Census
	Publication                                json.RawMessage
	Replayed                                   bool `json:"-"`
}

const replacementSelect = "SELECT deployment_uid, transition_uid, scope_digest, phase, desired_generation, controller_epoch, recovery_epoch, recorded_at, sample, terminal, census, publication FROM vetomesh_fleet.published_replacements WHERE tenant_id=$1 AND deployment_uid=$2 AND transition_uid=$3"

func scanReplacement(row interface{ Scan(...any) error }) (ReplacementRecord, error) {
	var r ReplacementRecord
	var sample, terminal, census, proof []byte
	err := row.Scan(&r.DeploymentUID, &r.TransitionUID, &r.ScopeDigest, &r.Phase, &r.Generation, &r.ControllerEpoch, &r.RecoveryEpoch,
		&r.RecordedAt, &sample, &terminal, &census, &proof)
	if err != nil {
		return r, err
	}
	if err = json.Unmarshal(census, &r.Census); err != nil || !json.Valid(sample) || (terminal != nil && !json.Valid(terminal)) || !json.Valid(proof) {
		return ReplacementRecord{}, replacement.ErrAuthentication
	}
	canonical, err := json.Marshal(r.Census)
	if err != nil || !bytes.Equal(canonical, census) {
		return ReplacementRecord{}, replacement.ErrAuthentication
	}
	r.Measurement, r.Terminal, r.Publication = sample, terminal, proof
	r.RecordedAt = r.RecordedAt.UTC()
	return r, nil
}

// ReplacementHistory independently checks the source and census signatures
// from protected administrator pins. Stored values do not bootstrap trust.
func (s *Store) ReplacementHistory(ctx context.Context, scope replacement.Scope) ([]ReplacementRecord, error) {
	pin, err := scope.Digest()
	if err != nil {
		return nil, err
	}
	records := make([]ReplacementRecord, 0, 2)
	if scope.TenantID != s.tenant {
		return records, nil
	}
	tx, err := s.transaction(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, replacementSelect+" ORDER BY CASE phase WHEN 'ORIGINAL' THEN 0 ELSE 1 END",
		s.tenant, scope.DeploymentUID, scope.TransitionID)
	if err != nil {
		return nil, replacementStoreError(err)
	}
	defer rows.Close()
	var original replacement.Verified
	for rows.Next() {
		r, err := scanReplacement(rows)
		if err != nil {
			return nil, err
		}
		if r.ScopeDigest != pin || r.Generation != scope.Generation || r.ControllerEpoch != scope.ControllerEpoch ||
			r.RecoveryEpoch != scope.RecoveryEpoch || r.DeploymentUID != scope.DeploymentUID || r.TransitionUID != scope.TransitionID {
			return nil, replacement.ErrAuthentication
		}
		sample, err := replacement.Open(r.Measurement, scope, r.Phase)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(sample.Raw(), r.Measurement) {
			return nil, replacement.ErrAuthentication
		}
		var terminal replacement.Verified
		var originalDigest string
		switch r.Phase {
		case replacement.Original:
			if len(records) != 0 || r.Census.PreviousReplicaSet != nil || r.Terminal != nil {
				return nil, replacement.ErrScope
			}
			original = sample
		case replacement.Successor:
			if len(records) != 1 || r.Census.PreviousReplicaSet == nil || r.Census.PreviousReplicaSet.UID != records[0].Census.ReplicaSet.UID ||
				r.Census.ReplicaSet.UID == records[0].Census.ReplicaSet.UID || r.RecordedAt.Before(records[0].DurableAt) {
				return nil, replacement.ErrScope
			}
			terminal, err = replacement.Open(r.Terminal, scope, replacement.Terminal)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(terminal.Raw(), r.Terminal) {
				return nil, replacement.ErrAuthentication
			}
			if err = replacement.VerifyTransition(original, terminal, sample); err != nil {
				return nil, err
			}
			originalDigest = original.Digest()
		default:
			return nil, replacement.ErrScope
		}
		censusRaw, err := json.Marshal(r.Census)
		if err != nil {
			return nil, replacement.ErrCensus
		}
		admission, err := replacement.NewAdmission(scope, sample, terminal, r.Census, censusRaw, originalDigest)
		if err != nil {
			return nil, err
		}
		proof, err := replacement.OpenPublication(r.Publication, scope, admission, r.RecordedAt)
		if err != nil {
			return nil, err
		}
		r.DurableAt = time.UnixMicro(proof.DurableUS).UTC()
		records = append(records, r)
	}
	if rows.Err() != nil {
		return nil, replacementStoreError(rows.Err())
	}
	if err := tx.Commit(); err != nil {
		return nil, replacementStoreError(err)
	}
	return records, nil
}

// ReplayReplacement returns an exact record even when all live sources are gone.
func (s *Store) ReplayReplacement(ctx context.Context, scope replacement.Scope, sample, exit replacement.Verified) (ReplacementRecord, bool, error) {
	if scope.TenantID != s.tenant {
		return ReplacementRecord{}, false, denied("replacement tenant or enrollment does not match")
	}
	rows, err := s.ReplacementHistory(ctx, scope)
	if err != nil {
		return ReplacementRecord{}, false, err
	}
	for _, r := range rows {
		if r.Phase != sample.Evidence().Kind {
			continue
		}
		if !bytes.Equal(r.Measurement, sample.Raw()) || !bytes.Equal(r.Terminal, exit.Raw()) {
			return ReplacementRecord{}, false, conflict("replacement phase already has a different observation")
		}
		r.Replayed = true
		return r, true, nil
	}
	return ReplacementRecord{}, false, nil
}

// RecordReplacement makes a private synchronous commit before the original
// window closes. Only a separate, signed post-commit observation publishes it.
func (s *Store) RecordReplacement(ctx context.Context, scope replacement.Scope, sample, exit replacement.Verified, census replacement.Census,
	secret []byte, signer ed25519.PrivateKey, guard func() error) (ReplacementRecord, error) {
	pin, err := scope.Digest()
	e := sample.Evidence()
	if err != nil || scope.TenantID != s.tenant {
		return ReplacementRecord{}, denied("replacement tenant or enrollment does not match")
	}
	if e.ScopeDigest != pin || (e.Kind != replacement.Original && e.Kind != replacement.Successor) ||
		!census.Matches(scope, sample) || guard == nil || len(secret) != 32 ||
		len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer.Public().(ed25519.PublicKey), scope.CensusKey) {
		return ReplacementRecord{}, invalid("replacement verifier or census does not match enrollment")
	}
	if previous, found, err := s.ReplayReplacement(ctx, scope, sample, exit); err != nil || found {
		return previous, err
	}
	var originalDigest string
	if e.Kind == replacement.Successor {
		history, err := s.ReplacementHistory(ctx, scope)
		if err != nil {
			return ReplacementRecord{}, err
		}
		if len(history) == 0 {
			return ReplacementRecord{}, conflict("replacement lacks an archived original")
		}
		prior := history[0]
		original, err := replacement.Open(prior.Measurement, scope, replacement.Original)
		if err != nil || census.PreviousReplicaSet == nil || census.PreviousReplicaSet.UID != prior.Census.ReplicaSet.UID ||
			census.ReplicaSet.UID == prior.Census.ReplicaSet.UID {
			return ReplacementRecord{}, invalid("replacement original or controlling ReplicaSet does not match")
		}
		if err = replacement.VerifyTransition(original, exit, sample); err != nil {
			return ReplacementRecord{}, err
		}
		originalDigest = original.Digest()
	}
	censusRaw, err := json.Marshal(census)
	if err != nil {
		return ReplacementRecord{}, replacement.ErrCensus
	}
	admission, err := replacement.NewAdmission(scope, sample, exit, census, censusRaw, originalDigest)
	if err != nil {
		return ReplacementRecord{}, err
	}
	rawAdmission, err := json.Marshal(admission)
	if err != nil {
		return ReplacementRecord{}, replacement.ErrScope
	}
	sampled := time.Now()
	localDeadline := func(a replacement.Admission) time.Time {
		return sampled.Add(time.UnixMicro(a.ExpiresUS).Sub(sampled.UTC()))
	}
	current := func(a replacement.Admission) bool {
		now := time.Now()
		return now.UnixMicro() >= a.NotBeforeUS && now.UnixMicro() < a.ExpiresUS && now.Before(localDeadline(a))
	}
	if !current(admission) {
		return ReplacementRecord{}, replacement.ErrStale
	}
	stageCtx, cancelStage := context.WithDeadline(ctx, localDeadline(admission))
	defer cancelStage()
	// Observe the database clock on the same connection after the stage commit.
	// A separate pool checkout can reach another database clock.
	conn, err := s.db.Conn(stageCtx)
	if err != nil {
		return ReplacementRecord{}, replacementStoreError(err)
	}
	defer conn.Close()
	if scope.ClockSkewMillis > 0 {
		// The operator may have reached the source lower bound before the
		// database. Wait on the recording clock before acquiring any fence.
		if err := waitReplacementClock(stageCtx, conn, time.UnixMicro(admission.NotBeforeUS)); err != nil {
			if stageCtx.Err() != nil {
				return ReplacementRecord{}, replacement.ErrStale
			}
			return ReplacementRecord{}, replacementStoreError(err)
		}
	}
	tx, err := conn.BeginTx(stageCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ReplacementRecord{}, replacementStoreError(err)
	}
	defer tx.Rollback()
	checkSource := func(a replacement.Admission) error {
		if !current(a) {
			return replacement.ErrStale
		}
		if err := guard(); err != nil {
			return err
		}
		if !current(a) {
			return replacement.ErrStale
		}
		return nil
	}
	if err := checkSource(admission); err != nil {
		return ReplacementRecord{}, err
	}
	var stamp time.Time
	var previousAdmission, previousCensus []byte
	var terminal any
	if raw := exit.Raw(); raw != nil {
		terminal = raw
	}
	err = tx.QueryRowContext(stageCtx, "SELECT recorded,retained_admission,retained_census FROM vetomesh_fleet.record_replacement($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
		s.tenant, scope.DeploymentUID, scope.TransitionID, e.Kind, pin, scope.Generation, scope.ControllerEpoch, scope.RecoveryEpoch,
		sample.Raw(), terminal, censusRaw, rawAdmission, replacement.StorageMAC(secret, "record", rawAdmission)).Scan(&stamp, &previousAdmission, &previousCensus)
	if err != nil {
		return ReplacementRecord{}, replacementStoreError(err)
	}
	var retained replacement.Census
	if err = json.Unmarshal(previousCensus, &retained); err != nil || retained.IdentityDigest != census.IdentityDigest {
		return ReplacementRecord{}, replacement.ErrCensus
	}
	existing, err := replacement.NewAdmission(scope, sample, exit, retained, previousCensus, originalDigest)
	if err != nil {
		return ReplacementRecord{}, err
	}
	exact, err := json.Marshal(existing)
	if err != nil || !bytes.Equal(exact, previousAdmission) {
		return ReplacementRecord{}, replacement.ErrAuthentication
	}
	// Check the independently acquired current cut while SQL still holds the
	// writer, transition and authority fences.
	if err := checkSource(existing); err != nil {
		return ReplacementRecord{}, err
	}
	cutCtx, cancelCut := context.WithDeadline(stageCtx, localDeadline(existing))
	defer cancelCut()
	skew := time.Duration(scope.ClockSkewMillis) * time.Millisecond
	readClock := func(query func(context.Context, string, ...any) *sql.Row, earliest time.Time) (time.Time, error) {
		started := time.Now()
		var dbTime time.Time
		if err := query(cutCtx, "SELECT clock_timestamp()").Scan(&dbTime); err != nil {
			if !current(existing) {
				return time.Time{}, replacement.ErrStale
			}
			return time.Time{}, replacementStoreError(err)
		}
		finished := time.Now()
		if !current(existing) || !replacementClockWithinCut(existing, earliest, dbTime, started, finished, skew) {
			return time.Time{}, replacement.ErrStale
		}
		return dbTime, nil
	}
	dbBeforeCommit, err := readClock(tx.QueryRowContext, stamp)
	if err != nil {
		return ReplacementRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		if !current(existing) {
			return ReplacementRecord{}, replacement.ErrStale
		}
		return ReplacementRecord{}, replacementStoreError(err)
	}
	durable, err := readClock(conn.QueryRowContext, dbBeforeCommit)
	if err != nil {
		return ReplacementRecord{}, err
	}
	proof, err := replacement.SealPublication(replacement.Publication{Admission: existing, RecordedUS: stamp.UnixMicro(), DurableUS: durable.UnixMicro()}, scope, signer)
	if err != nil {
		return ReplacementRecord{}, err
	}
	// A crash between commits can leave a private stage. Only this signed
	// timely post-COMMIT fact publishes the sample. Old stages cannot be replayed as current.
	var published []byte
	err = conn.QueryRowContext(ctx, "SELECT vetomesh_fleet.publish_replacement($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
		s.tenant, scope.DeploymentUID, scope.TransitionID, e.Kind, pin, scope.Generation, scope.ControllerEpoch, scope.RecoveryEpoch,
		proof, replacement.StorageMAC(secret, "publish", proof)).Scan(&published)
	if err != nil {
		return ReplacementRecord{}, replacementStoreError(err)
	}
	confirmation, err := replacement.OpenPublication(published, scope, existing, stamp)
	if err != nil {
		return ReplacementRecord{}, err
	}
	return ReplacementRecord{DeploymentUID: scope.DeploymentUID, TransitionUID: scope.TransitionID, ScopeDigest: pin, Phase: e.Kind,
		Generation: scope.Generation, ControllerEpoch: scope.ControllerEpoch, RecoveryEpoch: scope.RecoveryEpoch,
		RecordedAt: stamp.UTC(), DurableAt: time.UnixMicro(confirmation.DurableUS).UTC(), Measurement: sample.Raw(), Terminal: exit.Raw(),
		Census: retained, Publication: published, Replayed: !bytes.Equal(published, proof)}, nil
}

func waitReplacementClock(ctx context.Context, conn *sql.Conn, lower time.Time) error {
	_, err := conn.ExecContext(ctx, "SELECT pg_catalog.pg_sleep_until($1::timestamptz)", lower)
	return err
}

func replacementClockWithinCut(a replacement.Admission, earliest, dbTime, started, finished time.Time, skew time.Duration) bool {
	us := dbTime.UnixMicro()
	return us >= earliest.UnixMicro() && us >= a.NotBeforeUS && us < a.ExpiresUS &&
		us >= started.Add(-skew).UnixMicro() && us <= finished.Add(skew).UnixMicro()
}

func replacementStoreError(err error) error {
	var pg *pq.Error
	if errors.As(err, &pg) {
		switch pg.Code {
		case "42501":
			return denied("replacement database scope or permissions unavailable")
		case "23505", "40001":
			return conflict("replacement phase, enrollment generation or epoch changed")
		case "22023":
			return replacement.ErrStale
		}
	}
	return unavailable("replacement database read or write failed")
}
