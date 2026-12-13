package bindingauthority

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"k8s.io/apimachinery/pkg/types"
)

const cluster types.UID = "10000000-0000-4000-8000-000000000001"

func TestPostgresBindingAuthority(t *testing.T) {
	dsn := os.Getenv("VETOMESH_BINDING_AUTHORITY_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_BINDING_AUTHORITY_TEST_DSN to an empty disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	admin := database(t, dsn)
	manager := database(t, dsn)
	for _, path := range []string{"../fleet/postgres.sql", "postgres.sql", "audit_status.sql"} {
		script, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		execSQL(t, ctx, admin, string(script))
	}
	login := func(t *testing.T, name, tenant string, functions ...string) *sql.DB {
		t.Helper()
		execSQL(t, ctx, admin, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD %s`, pq.QuoteIdentifier(name), pq.QuoteLiteral("binding-authority-test-only")))
		execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.tenant_logins VALUES ($1::regrole,$2)`, name, tenant)
		execSQL(t, ctx, admin, `GRANT USAGE ON SCHEMA vetomesh_binding TO `+pq.QuoteIdentifier(name))
		for _, function := range functions {
			execSQL(t, ctx, admin, `GRANT EXECUTE ON FUNCTION vetomesh_binding.`+function+` TO `+pq.QuoteIdentifier(name))
		}
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("test database requires a PostgreSQL URL")
		}
		u.User = url.UserPassword(name, "binding-authority-test-only")
		return database(t, u.String())
	}
	const authorizeSQL = "authorize(text,uuid,uuid,bytea,bytea,bytea)"
	const inspectSQL = "inspect(text,uuid,uuid,uuid)"
	writerDB := login(t, "binding_writer_a", "tenant-a", authorizeSQL, "authorize_audit(text,uuid,uuid,uuid,jsonb)")
	writer := NewStore(writerDB)
	nextDB := login(t, "binding_next_a", "tenant-a", authorizeSQL)
	next := NewStore(nextDB)
	recoveryDB := login(t, "binding_recovery_a", "tenant-a", "revoke(text,uuid,uuid,bigint,bigint)")
	recovery := NewStore(recoveryDB)
	projectorDB := login(t, "binding_projector_a", "tenant-a", inspectSQL, "current_audit(text,uuid,uuid,uuid)")
	projector := NewStore(projectorDB)
	other := NewStore(login(t, "binding_projector_b", "tenant-b", inspectSQL))
	owner := NewStore(admin)
	setup := func(t *testing.T, number int) Scope {
		t.Helper()
		s := Scope{"tenant-a", cluster, types.UID(fmt.Sprintf("20000000-0000-4000-8000-%012d", number))}
		execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.enrollments VALUES ($1,$2,'binding_writer_a'::regrole,3,7,0)`, s.TenantID, s.DeploymentUID)
		if err := owner.Enroll(ctx, Enrollment{s, "API", "binding_recovery_a", "binding_projector_a"}); err != nil {
			t.Fatal("enrollment", err)
		}
		return s
	}
	request := func(t *testing.T, s Scope, previous, epoch, floor int64, id, pod int) Request {
		t.Helper()
		return fixtureRequest(t, dbNow(t, ctx, admin), s, previous, epoch, floor, id, pod)
	}
	inspect := func(t *testing.T, r Request, want State) Record {
		t.Helper()
		got, err := projector.Inspect(ctx, r.Approval.Scope(), r.Approval.DecisionID())
		if err != nil || got.State != want {
			t.Fatalf("inspect got %+v %v, want %s", got, err, want)
		}
		return got
	}
	const revokeQuery = `SELECT vetomesh_binding.revoke($1,$2,$3,0,1)`
	const failoverQuery = `SELECT vetomesh_binding.failover($1,$2,$3,7,8,'binding_next_a')`

	t.Run("Audit commits synchronously and inspects with read-only read committed", func(t *testing.T) {
		s := setup(t, 920)
		digest := "sha256:" + strings.Repeat("a", 64)
		grant := AuditApproval{Scope: s, DecisionID: "93000000-0000-4000-8000-000000000001", Namespace: "lab", Name: "audit",
			OwnerMode: "API", ResourceVersion: "1", Generation: 3, ControllerEpoch: 7, IntentDigest: digest,
			ReleaseDigest: digest, CohortDigest: digest, EnrollmentDigest: digest, ExpiresAt: dbNow(t, ctx, admin).UTC().Truncate(time.Microsecond).Add(30 * time.Second)}
		raw, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		writerTx := transaction(t, ctx, writerDB)
		defer writerTx.Rollback()
		if _, err := writerTx.ExecContext(ctx, `SET LOCAL synchronous_commit=off`); err != nil {
			t.Fatal(err)
		}
		if _, err := writerTx.ExecContext(ctx, `SELECT vetomesh_binding.authorize_audit($1,$2,$3,$4,$5::jsonb)`, s.TenantID, s.ClusterUID, s.DeploymentUID, grant.DecisionID, string(raw)); err != nil {
			t.Fatal(err)
		}
		var durable string
		if err := writerTx.QueryRowContext(ctx, `SHOW synchronous_commit`).Scan(&durable); err != nil || durable != "on" {
			t.Fatal("direct SQL authorization failed to force synchronous commit", durable, err)
		}
		if err := writerTx.Commit(); err != nil {
			t.Fatal(err)
		}
		if got, err := projector.CurrentAudit(ctx, s, grant.DecisionID); err != nil || got != grant {
			t.Fatal("read-only projector refused the exact Audit grant", got, err)
		}
		frozen, err := projectorDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer frozen.Rollback()
		var stale []byte
		err = frozen.QueryRowContext(ctx, `SELECT vetomesh_binding.current_audit($1,$2,$3,$4)`, s.TenantID, s.ClusterUID, s.DeploymentUID, grant.DecisionID).Scan(&stale)
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Code != "25000" {
			t.Fatal("Audit inspection accepted a frozen snapshot", err)
		}
		zero := int64(0)
		if _, err := recovery.Revoke(ctx, Recovery{s, &zero, 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := projector.CurrentAudit(ctx, s, grant.DecisionID); !errors.Is(err, ErrConflict) {
			t.Fatal("revoked Audit grant stayed current", err)
		}
	})

	t.Run("target heads and exact replay", func(t *testing.T) {
		s := setup(t, 1)
		a := request(t, s, 0, 7, 0, 11, 1)
		inspect(t, a, Unknown)
		one, err := writer.Authorize(ctx, a)
		if err != nil || one.Revision != 1 || one.Replay || one.State != Authorized {
			t.Fatalf("authorize %+v %v", one, err)
		}
		b := request(t, s, 1, 7, 0, 12, 2)
		if got, err := writer.Authorize(ctx, b); err != nil || got.Revision != 2 {
			t.Fatalf("second target %+v %v", got, err)
		}
		inspect(t, a, Authorized)
		inspect(t, b, Authorized)
		changed := a.Approval
		changed.Spec.PlanDigest = "sha256:" + strings.Repeat("d", 64)
		if err := projector.CheckApproval(ctx, changed); err == nil {
			t.Fatal("projector accepted a different spec with the same decision ID")
		}
		if err := projector.CheckApproval(ctx, a.Approval); err != nil {
			t.Fatal("projector refused current approval", err)
		}
		bad := a
		bad.Approval = changed
		if _, err := writer.Authorize(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed reauthorization: %v", err)
		}
		c := request(t, s, 2, 7, 0, 13, 1)
		if _, err := writer.Authorize(ctx, c); err != nil {
			t.Fatal(err)
		}
		inspect(t, a, Revoked)
		inspect(t, b, Authorized)
		inspect(t, c, Authorized)
		replay, err := writer.Authorize(ctx, a)
		if err != nil || !replay.Replay || replay.Revision != one.Revision || replay.State != Revoked ||
			!replay.OriginalExpiry.Equal(*one.OriginalExpiry) || !replay.RecordedAt.Equal(*one.RecordedAt) {
			t.Fatalf("replay changed provenance or became live: %+v %v", replay, err)
		}
		for _, db := range []*Store{projector, recovery} {
			if _, err := db.Authorize(ctx, a); !errors.Is(err, ErrDenied) {
				t.Fatalf("nonwriter reached authorize: %v", err)
			}
		}
		if _, err := other.Inspect(ctx, s, a.Approval.DecisionID()); !errors.Is(err, ErrDenied) {
			t.Fatalf("cross-tenant inspection: %v", err)
		}
		if _, err := writerDB.ExecContext(ctx, `UPDATE vetomesh_binding.decisions SET expires_at=clock_timestamp()`); dbError(ctx, err) != ErrDenied {
			t.Fatalf("writer has uncontrolled SQL update: %v", err)
		}
	})
	t.Run("predecessor and trusted clock", func(t *testing.T) {
		s := setup(t, 6)
		r := request(t, s, 0, 7, 0, 61, 1)
		r.Approval.Expected = Predecessor{State: Present, UID: "80000000-0000-4000-8000-000000000001", ResourceVersion: "bind-rv-2", Generation: 2}
		r.Approval.Spec.ExpectedGeneration = 2
		r.Approval.Spec.NotAfter.Time = dbNow(t, ctx, admin).Truncate(time.Second).Add(3 * time.Second)
		original, err := writer.Authorize(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		changed := r.Approval
		changed.Expected.ResourceVersion = "replacement-rv"
		if err := projector.CheckApproval(ctx, changed); err == nil {
			t.Fatal("an inexact predecessor inherited authority")
		}
		backdated := request(t, s, 1, 7, 0, 62, 1)
		backdated.IssuedAt = original.RecordedAt.Add(-time.Millisecond).UTC()
		if _, err := writer.Authorize(ctx, backdated); !errors.Is(err, ErrConflict) {
			t.Fatalf("backdated issuance: %v", err)
		}
		if wait := time.Until(*original.OriginalExpiry); wait > 0 {
			time.Sleep(wait + 10*time.Millisecond)
		}
		inspect(t, r, Expired)
		replay, err := writer.Authorize(ctx, r)
		if err != nil || replay.State != Expired || !replay.Replay || !replay.OriginalExpiry.Equal(*original.OriginalExpiry) {
			t.Fatalf("expired exact replay changed authority: %+v %v", replay, err)
		}
		execSQL(t, ctx, admin, `UPDATE vetomesh_binding.enrollments SET clock_floor=clock_timestamp()+interval '10 seconds' WHERE deployment_uid=$1`, s.DeploymentUID)
		stale := request(t, s, 1, 7, 0, 63, 1)
		if _, err := writer.Authorize(ctx, stale); !errors.Is(err, ErrConflict) {
			t.Fatalf("clock rollback authorized a decision: %v", err)
		}
		zero := int64(0)
		if _, err := recovery.Revoke(ctx, Recovery{s, &zero, 1}); err != nil {
			t.Fatalf("clock rollback prevented independent revocation: %v", err)
		}
		inspect(t, r, Revoked)
		for _, q := range []string{
			`SET recovery_epoch=0`, `SET desired_generation=2`,
			`SET controller_login='binding_next_a'::regrole`,
			`SET controller_login='binding_recovery_a'::regrole, controller_epoch=8`,
		} {
			if _, err := admin.ExecContext(ctx, `UPDATE vetomesh_fleet.enrollments `+q+` WHERE deployment_uid=$1`, s.DeploymentUID); dbError(ctx, err) != ErrConflict {
				t.Fatalf("fleet enrollment bypassed binding authority constraints: %s %v", q, err)
			}
		}
		inspect(t, r, Revoked)
	})
	t.Run("expiry while blocked on enrollment", func(t *testing.T) {
		s := setup(t, 8)
		r := request(t, s, 0, 7, 0, 81, 1)
		r.Approval.Spec.NotAfter.Time = r.IssuedAt.Truncate(time.Second).Add(3 * time.Second)
		pid := backendPID(t, ctx, writerDB)
		blocker := transaction(t, ctx, manager)
		if _, err := blocker.ExecContext(ctx, `SELECT 1 FROM vetomesh_fleet.enrollments WHERE deployment_uid=$1 FOR UPDATE`, s.DeploymentUID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := writer.Authorize(ctx, r); done <- err }()
		waitBlocked(t, ctx, admin, pid)
		if wait := time.Until(r.Approval.Spec.NotAfter.Time); wait > 0 {
			time.Sleep(wait + 10*time.Millisecond)
		}
		if err := blocker.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrConflict) {
			t.Fatalf("request outlived its original deadline while waiting on the enrollment: %v", err)
		}
		inspect(t, r, Unknown)
	})
	t.Run("lost PostgreSQL commit response", func(t *testing.T) {
		s := setup(t, 7)
		r := request(t, s, 0, 7, 0, 71, 1)
		proxyDNS, commit := dropCommitAcknowledgment(t, dsn, "binding_writer_a")
		if _, err := NewStore(database(t, proxyDNS)).Authorize(ctx, r); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("lost COMMIT response was not ambiguous: %v", err)
		}
		select {
		case <-commit:
		default:
			t.Fatal("test proxy did not see PostgreSQL accept COMMIT")
		}
		one := inspect(t, r, Authorized)
		got, err := writer.Authorize(ctx, r)
		if err != nil || got.Revision != 1 || !got.Replay || !got.RecordedAt.Equal(*one.RecordedAt) || !got.OriginalExpiry.Equal(*one.OriginalExpiry) {
			t.Fatalf("ambiguous attempt did not replay the one actual commit: %+v %v", got, err)
		}
	})
	t.Run("cut-off hot standby cannot grant projection", func(t *testing.T) {
		replicaDSN := os.Getenv("VETOMESH_BINDING_AUTHORITY_STANDBY_TEST_DSN")
		if replicaDSN == "" {
			t.Skip("standby DSN is supplied by the two-server disposable PostgreSQL harness")
		}
		s := setup(t, 9)
		r := request(t, s, 0, 7, 0, 91, 1)
		if _, err := writer.Authorize(ctx, r); err != nil {
			t.Fatal(err)
		}
		inspect(t, r, Authorized)

		replica := database(t, replicaDSN)
		var lsn string
		if err := admin.QueryRowContext(ctx, `SELECT pg_current_wal_lsn()`).Scan(&lsn); err != nil {
			t.Fatal(err)
		}
		waitStandby(t, ctx, replica, `SELECT pg_is_in_recovery() AND coalesce(pg_last_wal_replay_lsn() >= $1::pg_lsn, false)`, lsn)
		execSQL(t, ctx, replica, `SELECT pg_wal_replay_pause()`)
		defer execSQL(t, ctx, replica, `SELECT pg_wal_replay_resume()`)
		waitStandby(t, ctx, replica, `SELECT pg_get_wal_replay_pause_state() = 'paused'`)
		zero := int64(0)
		if _, err := recovery.Revoke(ctx, Recovery{s, &zero, 1}); err != nil {
			t.Fatal(err)
		}
		inspect(t, r, Revoked)
		var floor, revision int64
		if err := replica.QueryRowContext(ctx, `SELECT f.recovery_epoch,d.revision
			FROM vetomesh_fleet.enrollments f JOIN vetomesh_binding.decisions d USING(tenant_id,deployment_uid)
			WHERE f.tenant_id=$1 AND f.deployment_uid=$2 AND d.decision_id=$3`, s.TenantID, s.DeploymentUID, r.Approval.DecisionID()).Scan(&floor, &revision); err != nil || floor != 0 || revision != 1 {
			t.Fatalf("standby did not retain the old authorized tuple: floor %d, revision %d, error %v", floor, revision, err)
		}
		u, err := url.Parse(replicaDSN)
		if err != nil {
			t.Fatal("test standby requires a PostgreSQL URL")
		}
		u.User = url.UserPassword("binding_projector_a", "binding-authority-test-only")
		stale := NewStore(database(t, u.String()))
		if got, err := stale.Inspect(ctx, s, r.Approval.DecisionID()); !errors.Is(err, ErrUnavailable) || got.State == Authorized {
			t.Fatalf("standby yielded authority: state %s, error %v", got.State, err)
		}
		if err := stale.CheckApproval(ctx, r.Approval); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("standby projected an old grant: %v", err)
		}
	})
	t.Run("signed channel provenance is exact and canonical", func(t *testing.T) {
		s := setup(t, 10)
		r := request(t, s, 0, 7, 0, 101, 1)
		envelope := "sha256:" + strings.Repeat("d", 64)
		r.Approval.Channel = &ChannelApproval{ID: "stable", Sequence: domain.UInt64(^uint64(0)), EnvelopeDigest: envelope}
		if got, err := writer.Authorize(ctx, r); err != nil || got.Revision != 1 || got.State != Authorized ||
			got.Approval.Channel == nil || *got.Approval.Channel != *r.Approval.Channel {
			t.Fatalf("channel grant did not round-trip: %+v %v", got, err)
		}
		if err := projector.CheckApproval(ctx, r.Approval); err != nil {
			t.Fatal(err)
		}
		for _, c := range []*ChannelApproval{
			nil, {ID: "other", Sequence: r.Approval.Channel.Sequence, EnvelopeDigest: envelope},
			{ID: "stable", Sequence: r.Approval.Channel.Sequence - 1, EnvelopeDigest: envelope},
			{ID: "stable", Sequence: r.Approval.Channel.Sequence, EnvelopeDigest: "sha256:" + strings.Repeat("e", 64)},
		} {
			changed := r.Approval
			changed.Channel = c
			if err := projector.CheckApproval(ctx, changed); err == nil {
				t.Fatalf("projector accepted mismatched channel %+v", c)
			}
		}
		next := request(t, s, 1, 7, 0, 102, 1)
		approval, spec, err := next.Approval.encoded()
		if err != nil {
			t.Fatal(err)
		}
		channelJSON := func(id, seq string) string {
			return fmt.Sprintf(`{"id":%s,"sequence":%s,"envelopeDigest":%q}`, id, seq, envelope)
		}
		for _, channel := range []string{
			`null`, channelJSON(`"stable"`, `1`), channelJSON(`"stable"`, `"01"`), channelJSON(`"stable"`, `"0"`),
			channelJSON(`"stable"`, `"18446744073709551616"`), channelJSON(`true`, `"1"`), channelJSON(`"bad id"`, `"1"`),
			`{"id":"stable","sequence":"1","envelopeDigest":"bad digest"}`,
		} {
			badApproval := append(append([]byte(nil), approval[:len(approval)-1]...), []byte(`,"channel":`+channel+`}`)...)
			input, err := json.Marshal(struct {
				PreviousRevision int64           `json:"previousRevision"`
				IssuedAt         time.Time       `json:"issuedAt"`
				Approval         json.RawMessage `json:"approval"`
			}{1, next.IssuedAt, badApproval})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writerDB.ExecContext(ctx, `SELECT vetomesh_binding.authorize($1,$2,$3,$4,$5,$6)`,
				s.TenantID, s.ClusterUID, s.DeploymentUID, input, badApproval, spec); err == nil {
				t.Fatalf("SQL accepted malformed channel %s", channel)
			} else if dbErr, ok := err.(*pq.Error); !ok || dbErr.Code != "22023" {
				t.Fatalf("expected SQL channel validation error for %s: %v", channel, err)
			}
			if CompleteSpec(badApproval) {
				t.Fatalf("Go accepted malformed channel %s", channel)
			}
		}
		inspect(t, next, Unknown)
	})
	t.Run("current authority rejects stale transaction snapshots", func(t *testing.T) {
		s := setup(t, 11)
		r := request(t, s, 0, 7, 0, 111, 1)
		if _, err := writer.Authorize(ctx, r); err != nil {
			t.Fatal(err)
		}
		const sqlInspect = `SELECT vetomesh_binding.inspect($1,$2,$3,$4)`
		projector.db.SetMaxOpenConns(2)
		rc, err := projector.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Rollback()
		read := func(tx *sql.Tx) (Record, error) {
			return loadRecord(ctx, tx.QueryRowContext(ctx, sqlInspect, s.TenantID, s.ClusterUID, s.DeploymentUID, r.Approval.DecisionID()), s, r.Approval.DecisionID())
		}
		if got, err := read(rc); err != nil || got.State != Authorized {
			t.Fatalf("fresh projector: state %s, error %v", got.State, err)
		}
		rr, err := projector.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer rr.Rollback()
		var snapshot string
		if err := rr.QueryRowContext(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := rc.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		blocker := transaction(t, ctx, manager)
		if _, err := blocker.ExecContext(ctx, `SELECT pg_advisory_xact_lock(80111)`); err != nil {
			t.Fatal(err)
		}
		blockedRead := make(chan error, 1)
		go func() {
			var state State
			err := rc.QueryRowContext(ctx, `
				WITH gate AS MATERIALIZED (SELECT $4::uuid AS decision_id, pg_advisory_xact_lock(80111))
				SELECT vetomesh_binding.inspect($1,$2,$3,gate.decision_id)->>'state' FROM gate
			`, s.TenantID, s.ClusterUID, s.DeploymentUID, r.Approval.DecisionID()).Scan(&state)
			if err == nil && state != Revoked {
				err = fmt.Errorf("inspection reused the outer statement snapshot: %s", state)
			}
			blockedRead <- err
		}()
		waitBlocked(t, ctx, admin, pid)
		zero := int64(0)
		if _, err := recovery.Revoke(ctx, Recovery{s, &zero, 1}); err != nil {
			t.Fatal(err)
		}
		if err := blocker.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-blockedRead; err != nil {
			t.Error(err)
		}
		var raw []byte
		err = rr.QueryRowContext(ctx, sqlInspect, s.TenantID, s.ClusterUID, s.DeploymentUID, r.Approval.DecisionID()).Scan(&raw)
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Code != "25000" {
			t.Errorf("projector accepted pinned repeatable-read snapshot %s: output %s, error %v", snapshot, raw, err)
		}
		if got, err := read(rc); err != nil || got.State != Revoked {
			t.Fatalf("read-committed projector did not see committed revocation: state %s, error %v", got.State, err)
		}
		rr.Rollback()
		rc.Rollback()
		execSQL(t, ctx, admin, `ALTER ROLE binding_projector_a SET default_transaction_isolation = 'repeatable read'`)
		defer execSQL(t, ctx, admin, `ALTER ROLE binding_projector_a RESET default_transaction_isolation`)
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("test database requires a PostgreSQL URL")
		}
		u.User = url.UserPassword("binding_projector_a", "binding-authority-test-only")
		defaultDB := database(t, u.String())
		var defaultIsolation string
		if err := defaultDB.QueryRowContext(ctx, `SHOW default_transaction_isolation`).Scan(&defaultIsolation); err != nil || defaultIsolation != "repeatable read" {
			t.Fatalf("fixture connection default isolation: %q, error %v", defaultIsolation, err)
		}
		if got, err := NewStore(defaultDB).Inspect(ctx, s, r.Approval.DecisionID()); err != nil || got.State != Revoked {
			t.Fatalf("store did not override the hostile isolation default: state %s, error %v", got.State, err)
		}
	})

	for _, tc := range []struct {
		name  string
		n     int
		query string
		db    *sql.DB
		want  error
	}{
		{"recovery", 2, revokeQuery, recoveryDB, ErrConflict},
		{"failover", 4, failoverQuery, manager, ErrDenied},
	} {
		t.Run(tc.name+" wins lock", func(t *testing.T) {
			s := setup(t, tc.n)
			r := request(t, s, 0, 7, 0, tc.n*10, 1)
			writerPID := backendPID(t, ctx, writerDB)
			control := transaction(t, ctx, tc.db)
			if _, err := control.ExecContext(ctx, tc.query, s.TenantID, s.ClusterUID, s.DeploymentUID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := writer.Authorize(ctx, r); done <- err }()
			waitBlocked(t, ctx, admin, writerPID)
			if err := control.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, tc.want) {
				t.Fatalf("stale writer reached authorization after %s: %v", tc.name, err)
			}
			inspect(t, r, Unknown)
		})
		t.Run("authorization before "+tc.name, func(t *testing.T) {
			s := setup(t, tc.n+1)
			r := request(t, s, 0, 7, 0, (tc.n+1)*10, 1)
			otherPID := backendPID(t, ctx, tc.db)
			write := transaction(t, ctx, writerDB)
			pending := beginDecision(t, ctx, write, r)
			if pending.State != Authorized {
				t.Fatalf("pending transaction was not authorized: %+v", pending)
			}
			done := make(chan error, 1)
			go func() {
				_, err := tc.db.ExecContext(ctx, tc.query, s.TenantID, s.ClusterUID, s.DeploymentUID)
				done <- err
			}()
			waitBlocked(t, ctx, admin, otherPID)
			if err := write.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			inspect(t, r, Revoked)
			currentWriter := writer
			if tc.name == "failover" {
				currentWriter = next
			}
			got, err := currentWriter.Authorize(ctx, r)
			if err != nil || got.State != Revoked || !got.Replay || got.Revision != pending.Revision || !got.OriginalExpiry.Equal(*pending.OriginalExpiry) {
				t.Fatalf("historical replay changed committed evidence: %+v %v", got, err)
			}
		})
	}
}

func database(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("could not configure test PostgreSQL")
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func waitStandby(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	until, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var ready bool
		if err := db.QueryRowContext(until, query, args...).Scan(&ready); err != nil {
			t.Fatal(err)
		}
		if ready {
			return
		}
		select {
		case <-until.Done():
			t.Fatal("standby did not reach expected replay state")
		case <-ticker.C:
		}
	}
}

func execSQL(t *testing.T, ctx context.Context, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

func transaction(t *testing.T, ctx context.Context, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

func dbNow(t *testing.T, ctx context.Context, db *sql.DB) time.Time {
	t.Helper()
	var now time.Time
	if err := db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now.UTC()
}

func backendPID(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	db.SetMaxOpenConns(1)
	var pid int
	if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

func waitBlocked(t *testing.T, ctx context.Context, admin *sql.DB, pid int) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := admin.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("authority barrier did not block the competing transaction")
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func beginDecision(t *testing.T, ctx context.Context, tx *sql.Tx, req Request) Record {
	t.Helper()
	approval, spec, err := req.Approval.encoded()
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	s := req.Approval.Scope()
	row := tx.QueryRowContext(ctx, `SELECT vetomesh_binding.authorize($1,$2,$3,$4,$5,$6)`, s.TenantID, s.ClusterUID, s.DeploymentUID, input, approval, spec)
	got, err := loadRecord(ctx, row, s, req.Approval.DecisionID())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func fixtureRequest(t *testing.T, now time.Time, s Scope, previous, epoch, floor int64, id, pod int) Request {
	t.Helper()
	const h = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const node = "30000000-0000-4000-8000-000000000001"
	const boot = "40000000-0000-4000-8000-000000000001"
	const ns = "50000000-0000-4000-8000-000000000001"
	podUID := fmt.Sprintf("60000000-0000-4000-8000-%012d", pod)
	decision := fmt.Sprintf("70000000-0000-4000-8000-%012d", id)
	observed := now.Add(-time.Second)
	lease := now.Add(30 * time.Second).Truncate(time.Second).Format(time.RFC3339)
	var r Request
	data := fmt.Sprintf(`{"previousRevision":%d,"issuedAt":%q,"approval":{"tenantID":%q,"deploymentUID":%q,"deploymentGeneration":3,"deploymentResourceVersion":"rv-3","ownerMode":"API","compatibilityID":"exact-fixture",`+
		`"target":{"clusterUID":%q,"namespaceUID":%q,"podUID":%q,"nodeUID":%q,"bootID":%q,"scope":"POD","evidenceDigest":%q,"observedAt":%q,"expiresAt":%q},`+
		`"expected":{"state":"ABSENT"},"spec":{"deploymentUID":%q,"node":{"cluster_uid":%q,"node_uid":%q,"boot_id":%q},"intentDigest":%q,"targetSnapshotDigest":%q,"scenarioDigest":%q,"variantID":"safe-fixture","adapterDigest":%q,`+
		`"authorization":{"policy_id":"qa-authority","decision_id":%q,"decision_digest":%q,"expires_at":%q},"adaptationScope":"NODE_RUNTIME","notAfter":%q,"fencingEpoch":"%d","recoveryEpoch":"%d","planDigest":%q,"expectedGeneration":"0","requiredEffect":"OBSERVE","restartAllowed":false,`+
		`"budgets":{"max_programs":0,"max_links":0,"max_maps":0,"max_map_bytes":"0","max_pinned_bytes":"0","max_events_per_second":"0","max_event_bytes":4096,"max_queue_bytes":"0","max_plugin_memory_bytes":"0","max_plugin_cpu_milli":0,"max_decision_latency_micros":"0","on_exceeded":"REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS"},"dependencyBindingUIDs":null}}}`,
		previous, now.Format(time.RFC3339Nano), s.TenantID, s.DeploymentUID, s.ClusterUID, ns, podUID, node, boot, h, observed.Format(time.RFC3339Nano), lease,
		s.DeploymentUID, s.ClusterUID, node, boot, h, h, h, h, decision, h, lease, lease, epoch, floor, h)
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		t.Fatal(err)
	}
	return r
}
