package fleet_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/fleet"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestPostgresRolloutJournal(t *testing.T) {
	adminDSN := os.Getenv("VETOMESH_FLEET_TEST_DSN")
	if adminDSN == "" {
		t.Skip("set VETOMESH_FLEET_TEST_DSN to an empty disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	admin := database(t, adminDSN)
	schema, err := os.ReadFile("postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, ctx, admin, string(schema))
	t.Run("observed replacement", func(t *testing.T) {
		runPostgresReplacement(t, ctx, admin, adminDSN)
	})
	aDSN := login(t, ctx, admin, adminDSN, "tenant-a", true)
	aDB := database(t, aDSN)
	a := open(t, ctx, aDB)
	b := open(t, ctx, database(t, login(t, ctx, admin, adminDSN, "tenant-b", false)))
	const deployment = "70000000-0000-4000-8000-000000000001"
	aURL, err := url.Parse(aDSN)
	if err != nil {
		t.Fatal("invalid enrolled writer test URL")
	}
	execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.enrollments
		SELECT 'tenant-a',$1::uuid,oid::regrole,1,7,3 FROM pg_catalog.pg_roles WHERE rolname=$2`, deployment, aURL.User.Username())
	fixture := testfixture.NewAudit(t, nil)
	now := inventory.Timestamp(time.Now().UnixMilli())
	window := inventory.Window{ObservedAt: now - 1000, ExpiresAt: now + 20000}
	target := inventory.HostKey("fixture-cluster", "fixture-node", "fixture-boot")
	combo := fleet.Combination{ProfileDigest: testfixture.Digest([]byte("fixture exact tuple")), Kernel: "fixture-kernel", Architecture: "amd64", Runtime: "fixture-runtime", CNI: "fixture-cni"}
	source := testfixture.Digest([]byte("fixture observation"))
	pin := fixture.Layout.Ref.Digest
	req := fleet.Request{DeploymentUID: deployment, RequestID: "70000000-0000-4000-8000-000000000002", Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 3,
		Policy:      fleet.Policy{Combinations: []fleet.Combination{combo}, Waves: []int{25, 100}, AuditMS: 1, CanaryMS: 1, WaveMS: 1},
		Roster:      inventory.SnapshotInput{SourceDigest: source, IntentRevision: "1", Window: window, Complete: true, Targets: []inventory.Target{{Key: target, AgentOnline: true}}},
		Assignments: []fleet.Assignment{{Target: target, Combination: combo}},
		Coverage: inventory.CoverageInput{ScenarioDigest: pin, Effect: domain.Observe, Applicability: []inventory.ApplicabilityEvidence{{Target: target, SourceDigest: source, ScenarioDigest: pin, State: domain.Affected, Window: window, ProofReference: source}},
			Capabilities: []inventory.CapabilityEvidence{{Target: target, SourceDigest: source, ScenarioDigest: pin, Effect: domain.Observe, Scope: domain.NodeRuntime, Window: window, Verified: true}},
			Expectations: []inventory.OperationExpectation{{Target: target, ScenarioDigest: pin, IntentRevision: "1", Effect: domain.Observe, Scope: domain.NodeRuntime, Generation: 4, RecoveryEpoch: 3}}},
		Health: []fleet.Health{{Target: target, Generation: 1, ControllerEpoch: 7, RecoveryEpoch: 3, SourceDigest: source, ProfileDigest: combo.ProfileDigest, ProofReference: source, Window: window, Outcome: "HEALTHY"}}}
	req.PinnedTargetDigest, err = fleet.TargetDigest(req.Roster, req.Assignments)
	if err != nil {
		t.Fatal(err)
	}
	stale := req
	stale.Roster.Window = inventory.Window{ObservedAt: now - 2000, ExpiresAt: now - 1000}
	stale.Coverage.ScenarioDigest = testfixture.Digest([]byte("unverified release"))
	stale.Policy.Waves = []int{100}
	_, err = a.Advance(ctx, stale, domain.VerifiedBundle{})
	requireCode(t, err, domain.CodeInvalidArgument)
	bad := req
	bad.Roster.Complete = false
	_, err = a.Advance(ctx, bad, fixture.Release)
	requireCode(t, err, domain.CodeInvalidArgument)
	bad = req
	bad.Roster.Targets = append(append([]inventory.Target(nil), req.Roster.Targets...), req.Roster.Targets[0])
	_, err = a.Advance(ctx, bad, fixture.Release)
	requireCode(t, err, domain.CodeInvalidArgument)
	bad = req
	bad.ControllerEpoch = 8
	_, err = a.Advance(ctx, bad, fixture.Release)
	requireCode(t, err, domain.CodeConflict)
	_, err = b.Advance(ctx, req, fixture.Release)
	requireCode(t, err, domain.CodePermissionDenied)
	if _, err := aDB.ExecContext(ctx, `DELETE FROM vetomesh_fleet.decisions`); err == nil {
		t.Fatal("writer could delete fleet history")
	}
	t.Run("mid-transaction tenant remap", func(t *testing.T) {
		const remappedDeployment = "70000000-0000-4000-8000-000000000005"
		execSQL(t, ctx, admin, `INSERT INTO vetomesh_fleet.enrollments
			SELECT x.tenant,$1::uuid,r.oid::regrole,1,7,3 FROM pg_catalog.pg_roles AS r
			CROSS JOIN (VALUES ('tenant-a'),('tenant-b')) AS x(tenant) WHERE r.rolname=$2`, remappedDeployment, aURL.User.Username())
		blocker, err := admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('vetomesh-fleet:tenant-a:' || $1, 0))`, remappedDeployment); err != nil {
			t.Fatal(err)
		}
		aDB.SetMaxOpenConns(1)
		defer aDB.SetMaxOpenConns(0)
		var pid int
		if err := aDB.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		candidate := req
		candidate.DeploymentUID = remappedDeployment
		finished := make(chan error, 1)
		go func() { _, err := a.Advance(ctx, candidate, fixture.Release); finished <- err }()
		limit := time.Now().Add(5 * time.Second)
		for {
			var waiting bool
			if err := admin.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
				WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(limit) {
				t.Fatal("writer never reached the advisory lock after checking its tenant")
			}
			select {
			case err := <-finished:
				t.Fatalf("writer returned before the tenant could be remapped: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.tenant_logins SET tenant_id='tenant-b' WHERE login_role=$1::regrole`, aURL.User.Username())
		defer execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.tenant_logins SET tenant_id='tenant-a' WHERE login_role=$1::regrole`, aURL.User.Username())
		if err := blocker.Commit(); err != nil {
			t.Fatal(err)
		}
		requireCode(t, <-finished, domain.CodePermissionDenied)
		if rows, err := b.History(ctx, remappedDeployment, 0, 10); err != nil || len(rows) != 0 {
			t.Fatalf("tenant B received a remapped tenant A transition: %+v %v", rows, err)
		}
	})

	first, err := a.Advance(ctx, req, fixture.Release)
	if err != nil || first.Decision.Revision != 1 || first.Decision.Phase != domain.RolloutAudit || first.Decision.Reason != "AUDIT_ONLY_RELEASE" ||
		len(first.Decision.Members) != 1 || first.Decision.Members[0].State != "HEALTHY" {
		t.Fatalf("wrong first rollout decision: %+v %v", first, err)
	}
	var waves string
	var percentages []int
	if err := aDB.QueryRowContext(ctx, `SELECT snapshot->'Policy'->'Waves' FROM vetomesh_fleet.decisions
		WHERE deployment_uid = $1 AND revision = 1`, deployment).Scan(&waves); err != nil || json.Unmarshal([]byte(waves), &percentages) != nil ||
		len(percentages) != 2 || percentages[0] != 25 || percentages[1] != 100 {
		t.Fatalf("persisted policy did not have numeric wave percentages: %q %v", waves, err)
	}
	restarted := open(t, ctx, database(t, aDSN))
	repeated, err := restarted.Advance(ctx, req, domain.VerifiedBundle{})
	if err != nil || !sameRecord(first, repeated) {
		t.Fatalf("committed decision changed on replay: %+v %v", repeated, err)
	}
	bad = req
	bad.Retire = true
	_, err = restarted.Advance(ctx, bad, fixture.Release)
	requireCode(t, err, domain.CodeConflict)
	if rows, err := b.History(ctx, deployment, 0, 10); err != nil || len(rows) != 0 {
		t.Fatalf("cross-tenant history: %+v %v", rows, err)
	}

	execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.enrollments SET controller_epoch=8 WHERE tenant_id='tenant-a' AND deployment_uid=$1`, deployment)
	contested := req
	contested.PreviousRevision, contested.ControllerEpoch = 1, 8
	contested.Health = nil
	contested.RequestID = "70000000-0000-4000-8000-000000000003"
	alternate := contested
	alternate.RequestID = "70000000-0000-4000-8000-000000000004"
	bad = contested
	bad.ControllerEpoch = 7
	_, err = restarted.Advance(ctx, bad, fixture.Release)
	requireCode(t, err, domain.CodeConflict)
	sameTenantOtherWriter := open(t, ctx, database(t, login(t, ctx, admin, adminDSN, "tenant-a", true)))
	_, err = sameTenantOtherWriter.Advance(ctx, contested, fixture.Release)
	requireCode(t, err, domain.CodePermissionDenied)
	var wg sync.WaitGroup
	start := make(chan struct{})
	var outcomes [2]error
	for i, candidate := range []fleet.Request{contested, alternate} {
		wg.Go(func() { <-start; _, outcomes[i] = restarted.Advance(ctx, candidate, fixture.Release) })
	}
	close(start)
	wg.Wait()
	if outcomes[0] != nil {
		requireCode(t, outcomes[0], domain.CodeConflict)
		if outcomes[1] != nil {
			t.Fatal(outcomes)
		}
	} else {
		requireCode(t, outcomes[1], domain.CodeConflict)
	}
	rows, err := restarted.History(ctx, deployment, 1, 10)
	if err != nil || len(rows) != 1 || rows[0].Decision.Revision != 2 || rows[0].Decision.ControllerEpoch != 8 || rows[0].Decision.Members[0].State != "UNKNOWN" {
		t.Fatalf("fleet head hid missing health or had multiple writers: %+v %v", rows, err)
	}
	readerDSN := login(t, ctx, admin, adminDSN, "tenant-a", false)
	goTool := os.Getenv("VETOMESH_TEST_GO")
	if goTool == "" {
		goTool = "go"
	}
	cli := exec.CommandContext(ctx, goTool, "run", "-mod=readonly", "../../cmd/vetomesh-operator", "rollout-history", "--deployment-uid", deployment, "--after", "1", "--limit", "1")
	cli.Env = append(os.Environ(), "VETOMESH_FLEET_DSN="+readerDSN)
	output, err := cli.Output()
	var page []fleet.Record
	if err != nil || json.Unmarshal(output, &page) != nil || len(page) != 1 || !sameRecord(rows[0], page[0]) {
		t.Fatalf("operator history command could not retrieve the scoped journal: %s %v", output, err)
	}
	t.Run("coverage CLI", func(t *testing.T) {
		testCoverageCLI(t, ctx, admin, adminDSN, aDB, a, aURL.User.Username(), readerDSN, goTool, req, fixture.Release)
	})
	const appendNext = `SELECT vetomesh_fleet.append_decision($1,$2,$3,2,1,8,3,$4,'{}',$5,$6)`
	const recordTime = `UPDATE vetomesh_fleet.decisions SET recorded_at=$1
		WHERE tenant_id='tenant-a' AND deployment_uid=$2 AND revision=2`
	tryAppend := func(t *testing.T, decision fleet.Decision, until int64) error {
		t.Helper()
		raw, err := json.Marshal(decision)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := aDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, appendNext, "tenant-a", deployment, "70000000-0000-4000-8000-000000000008", source, string(raw), until)
		return err
	}
	t.Run("recorded timestamp is a full precision lower bound", func(t *testing.T) {
		previous := rows[0]
		// The integer-millisecond evaluation matches the previous evaluation but
		// predates the prior recording by a fraction of a millisecond.
		fraction := time.UnixMilli(int64(previous.Decision.EvaluatedAt)).Add(500 * time.Microsecond)
		execSQL(t, ctx, admin, recordTime, fraction, deployment)
		defer execSQL(t, ctx, admin, recordTime, previous.RecordedAt, deployment)
		proposed := previous.Decision
		proposed.Revision = 3
		var clockErr *pq.Error
		if err := tryAppend(t, proposed, 0); !errors.As(err, &clockErr) || clockErr.Code != "40001" {
			t.Fatalf("submillisecond recording order was ignored: %v", err)
		}
	})
	t.Run("complete hold requires current freshness at append", func(t *testing.T) {
		proposed := rows[0].Decision
		proposed.Revision, proposed.EvaluatedAt = 3, inventory.Timestamp(time.Now().UnixMilli())
		proposed.Phase, proposed.Reason, proposed.Complete = domain.RolloutEnforcing, "ROLLOUT_COMPLETE", true
		proposed.FreshThrough = proposed.EvaluatedAt - 1
		var dbErr *pq.Error
		if err := tryAppend(t, proposed, 0); !errors.As(err, &dbErr) || dbErr.Code != "22023" {
			t.Fatalf("complete hold had no required freshness deadline: %v", err)
		}
		if err := tryAppend(t, proposed, int64(proposed.FreshThrough)); !errors.As(err, &dbErr) || dbErr.Code != "40001" {
			t.Fatalf("expired complete hold was recorded: %v", err)
		}
	})
	t.Run("rollback past recording blocks new assessments and allows replay", func(t *testing.T) {
		historical := rows[0]
		futureRecording := historical.RecordedAt.Add(time.Hour)
		execSQL(t, ctx, admin, recordTime, futureRecording, deployment)
		defer execSQL(t, ctx, admin, recordTime, historical.RecordedAt, deployment)
		attempt := req
		attempt.RequestID, attempt.PreviousRevision, attempt.ControllerEpoch, attempt.Retire = "70000000-0000-4000-8000-000000000009", 2, 8, true
		_, err := restarted.Advance(ctx, attempt, fixture.Release)
		requireCode(t, err, domain.CodeConflict)
		winner := contested
		if outcomes[0] != nil {
			winner = alternate
		}
		got, err := restarted.Advance(ctx, winner, domain.VerifiedBundle{})
		historical.RecordedAt = futureRecording
		if err != nil || !sameRecord(got, historical) {
			t.Fatalf("recording rollback blocked the original replay: %+v %v", got, err)
		}
		if more, err := restarted.History(ctx, deployment, 2, 10); err != nil || len(more) != 0 {
			t.Fatalf("recording rollback added history: %+v %v", more, err)
		}
	})
	t.Run("clock rollback blocks new assessments across generations", func(t *testing.T) {
		// A future head models a previously trusted assessment followed by clock rollback.
		future := time.Now().Add(time.Hour).UnixMilli()
		execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.decisions SET decision=jsonb_set(decision,'{EvaluatedAt}', to_jsonb($1::bigint))
			WHERE tenant_id='tenant-a' AND deployment_uid=$2 AND revision=2`, future, deployment)
		retire := req
		retire.RequestID, retire.PreviousRevision, retire.ControllerEpoch, retire.Retire = "70000000-0000-4000-8000-000000000006", 2, 8, true
		_, err := restarted.Advance(ctx, retire, fixture.Release)
		requireCode(t, err, domain.CodeConflict)
		execSQL(t, ctx, admin, `UPDATE vetomesh_fleet.enrollments SET desired_generation=2 WHERE tenant_id='tenant-a' AND deployment_uid=$1`, deployment)
		retire.Generation, retire.Roster.IntentRevision = 2, "2"
		retire.Coverage.Expectations = nil
		_, err = restarted.Advance(ctx, retire, fixture.Release)
		requireCode(t, err, domain.CodeConflict)
		direct := rows[0].Decision
		direct.Revision, direct.Generation = 3, 2
		direct.EvaluatedAt = inventory.Timestamp(time.Now().UnixMilli())
		decisionJSON, err := json.Marshal(direct)
		if err != nil {
			t.Fatal(err)
		}
		_, err = aDB.ExecContext(ctx, `SELECT vetomesh_fleet.append_decision($1,$2,$3,2,2,8,3,$4,'{}',$5,$6)`,
			"tenant-a", deployment, retire.RequestID, source, string(decisionJSON), time.Now().Add(time.Second).UnixMilli())
		var clockErr *pq.Error
		if !errors.As(err, &clockErr) || clockErr.Code != "40001" {
			t.Fatalf("append boundary admitted evaluation before the head: %v", err)
		}
		winner := contested
		if outcomes[0] != nil {
			winner = alternate
		}
		got, err := restarted.Advance(ctx, winner, domain.VerifiedBundle{})
		historical := rows[0]
		historical.Decision.EvaluatedAt = inventory.Timestamp(future)
		if err != nil || !sameRecord(got, historical) {
			t.Fatalf("clock rollback blocked historical replay: %+v %v", got, err)
		}
		if more, err := restarted.History(ctx, deployment, 2, 10); err != nil || len(more) != 0 {
			t.Fatalf("clock rollback added journal history: %+v %v", more, err)
		}
	})
}

func sameRecord(a, b fleet.Record) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
func execSQL(t *testing.T, ctx context.Context, db *sql.DB, text string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, text, args...); err != nil {
		t.Fatal(err)
	}
}
func database(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
func open(t *testing.T, ctx context.Context, db *sql.DB) *fleet.Store {
	t.Helper()
	out, err := fleet.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func requireCode(t *testing.T, err error, want domain.ErrorCode) {
	t.Helper()
	var detail *domain.Error
	if !errors.As(err, &detail) || detail.Code != want {
		t.Fatalf("want %s, got %v", want, err)
	}
}
func login(t *testing.T, ctx context.Context, db *sql.DB, dsn, tenant string, writer bool) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Hostname() == "" {
		t.Fatal("invalid administrator test database URL")
	}
	name, password := "fleet_"+strings.ToLower(rand.Text()), rand.Text()
	role := pq.QuoteIdentifier(name)
	execSQL(t, ctx, db, `CREATE ROLE `+role+` LOGIN PASSWORD `+pq.QuoteLiteral(password))
	execSQL(t, ctx, db, `GRANT USAGE ON SCHEMA vetomesh_fleet TO `+role)
	execSQL(t, ctx, db, `GRANT EXECUTE ON FUNCTION vetomesh_fleet.authorized_tenant() TO `+role)
	execSQL(t, ctx, db, `GRANT SELECT ON vetomesh_fleet.decisions TO `+role)
	if writer {
		execSQL(t, ctx, db, `GRANT EXECUTE ON FUNCTION vetomesh_fleet.append_decision(text,uuid,uuid,bigint,bigint,bigint,bigint,text,jsonb,jsonb,bigint) TO `+role)
	}
	execSQL(t, ctx, db, `INSERT INTO vetomesh_fleet.tenant_logins SELECT oid,$1 FROM pg_catalog.pg_roles WHERE rolname=$2`, tenant, name)
	u.User = url.UserPassword(name, password)
	return u.String()
}
