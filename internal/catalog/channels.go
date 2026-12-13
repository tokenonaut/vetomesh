package catalog

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

var (
	ErrChannelSequence = errors.New("channel sequence is stale or conflicts with the current publication")
	ErrChannelRelease  = errors.New("channel release is absent from the current catalog snapshot")
)

// PublishChannel verifies and publishes one signed envelope. Withdrawal and
// expiration never remove the sequence high-water mark.
func (c *Postgres) PublishChannel(ctx context.Context, policy *signatures.ChannelPolicy, source io.Reader) error {
	if policy == nil || source == nil {
		return errors.New("channel publication requires an envelope and local policy")
	}
	raw, err := io.ReadAll(io.LimitReader(source, signatures.MaxDocumentBytes+1))
	if err != nil {
		return err
	}
	claims, err := policy.Verify(raw, time.Now())
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return errors.New("could not begin publication of the signed channel")
	}
	defer tx.Rollback()
	// Release index replacement takes the exclusive lock on the same pair.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1::integer, $2::integer)`, catalogLockNamespace, catalogSnapshotLock); err != nil {
		return errors.New("could not lock the release snapshot for channel publication")
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, $2))`, claims.ChannelID, catalogLockNamespace); err != nil {
		return errors.New("could not lock the signed channel for publication")
	}
	var dbNow time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		return errors.New("could not determine channel publication time")
	}
	if _, err := policy.Verify(raw, dbNow); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return errors.New("could not configure the signed channel commit")
	}
	active := claims.State == signatures.ChannelRelease
	if active {
		var found bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM vetomesh_catalog.releases WHERE scenario_id = $1 AND repository = $2 AND digest = $3)`,
			claims.ScenarioID, claims.Repository, claims.Digest).Scan(&found)
		if err != nil {
			return errors.New("could not resolve channel release against the current catalog")
		}
		if !found {
			return ErrChannelRelease
		}
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO vetomesh_catalog.channels AS current
		    (channel_id, scenario_id, repository, release_policy_id, sequence, digest, release_present, envelope)
		VALUES ($1, $2, $3, $4, $5::numeric, $6, $7, $8)
		ON CONFLICT (channel_id) DO UPDATE SET
		    sequence = EXCLUDED.sequence, digest = EXCLUDED.digest, release_present = EXCLUDED.release_present, envelope = EXCLUDED.envelope
		WHERE current.sequence < EXCLUDED.sequence
		    AND current.scenario_id = EXCLUDED.scenario_id AND current.repository = EXCLUDED.repository
		    AND current.release_policy_id = EXCLUDED.release_policy_id`,
		claims.ChannelID, claims.ScenarioID, claims.Repository, claims.ReleasePolicyID, claims.Sequence, claims.Digest, active, raw)
	if err != nil {
		return errors.New("could not write the signed channel")
	}
	n, err := result.RowsAffected()
	if err != nil {
		return errors.New("could not determine signed channel write outcome")
	}
	if n == 0 {
		var persisted []byte
		var wasActive bool
		err := tx.QueryRowContext(ctx, `SELECT envelope, release_present FROM vetomesh_catalog.channels WHERE channel_id = $1`, claims.ChannelID).
			Scan(&persisted, &wasActive)
		if err != nil {
			return errors.New("could not read the previous signed channel")
		}
		if !bytes.Equal(raw, persisted) || active != wasActive {
			return ErrChannelSequence
		}
		return nil
	}
	if err := tx.Commit(); err != nil {
		return errors.New("could not confirm signed channel publication")
	}
	return nil
}

// WithChannels adds read-only signed-channel lookup to the PostgreSQL catalog.
func (c *Postgres) WithChannels(policy *signatures.ChannelPolicy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/channel" {
			c.ServeHTTP(w, r)
			return
		}
		c.serveChannel(policy, w, r)
	})
}

func (c *Postgres) serveChannel(policy *signatures.ChannelPolicy, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	if len(r.URL.RawQuery) > 1024 {
		http.Error(w, "query too long", http.StatusBadRequest)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	id := query.Get("channelId")
	if err != nil || !validQuery(query, "channelId") || scenario.ValidateDefinition("Identifier", id) != nil {
		http.Error(w, "invalid channel lookup", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var raw []byte
	var scenarioID, repository, policyID, seq, digest string
	var linked bool
	var dbNow time.Time
	err = c.db.QueryRowContext(ctx, `
		SELECT ch.envelope, ch.scenario_id, ch.repository, ch.release_policy_id, ch.sequence::text, ch.digest,
		       ch.release_present AND EXISTS (
		           SELECT 1 FROM vetomesh_catalog.releases r
		           WHERE r.scenario_id = ch.scenario_id AND r.repository = ch.repository AND r.digest = ch.digest),
		       clock_timestamp()
		FROM vetomesh_catalog.channels ch
		WHERE ch.channel_id = $1`, id).
		Scan(&raw, &scenarioID, &repository, &policyID, &seq, &digest, &linked, &dbNow)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil || policy == nil {
		http.Error(w, "channel unavailable", http.StatusServiceUnavailable)
		return
	}
	claims, err := policy.Verify(raw, time.Now())
	var contractErr *domain.Error
	if errors.As(err, &contractErr) && contractErr.Code == domain.CodeExpired {
		http.Error(w, "channel expired", http.StatusGone)
		return
	}
	if err != nil || claims.ChannelID != id || claims.ScenarioID != scenarioID || claims.Repository != repository ||
		claims.ReleasePolicyID != policyID || claims.Sequence != seq || claims.Digest != digest || dbNow.Before(claims.Published) {
		http.Error(w, "channel unavailable", http.StatusServiceUnavailable)
		return
	}
	if !dbNow.Before(claims.Expires) {
		http.Error(w, "channel expired", http.StatusGone)
		return
	}
	if claims.State == signatures.ChannelRelease && !linked {
		http.Error(w, "channel release was removed from the catalog", http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if claims.State == signatures.ChannelWithdrawal {
		w.WriteHeader(http.StatusGone)
	}
	_, _ = w.Write(raw)
}
