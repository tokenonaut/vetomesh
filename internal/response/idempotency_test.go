package response_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/response"
)

const (
	requestDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	planDigest    = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	changedDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	firstChildKey = "response-d4b570fb584b947241e71bb31ba8cc4d68cae4ef89906794d5d1b2f316c47970"
)

func TestPostgresResponseReservations(t *testing.T) {
	rawDSN := os.Getenv("VETOMESH_RESPONSE_TEST_DSN")
	if rawDSN == "" {
		t.Skip("set VETOMESH_RESPONSE_TEST_DSN to an empty disposable PostgreSQL database URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin := openDB(t, rawDSN)
	schema, err := os.ReadFile("postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, string(schema)); err != nil {
		t.Fatal(err)
	}
	aDSN := createLogin(t, ctx, admin, rawDSN, "tenant-a")
	bDSN := createLogin(t, ctx, admin, rawDSN, "tenant-b")
	unknown := createLogin(t, ctx, admin, rawDSN, "")
	aDB := openDB(t, aDSN)
	a := openStore(t, ctx, aDB)
	b := openStore(t, ctx, openDB(t, bDSN))
	_, err = response.Open(ctx, openDB(t, unknown))
	requireCode(t, err, domain.CodePermissionDenied)

	key := response.ResponseKey{
		OriginatingTransactionID: "10000000-0000-4000-8000-000000000001",
		BindingID:                "20000000-0000-4000-8000-000000000002",
		Action:                   pb.ResponseActionKind_APPLY_APPROVED_PLAN,
		PlanDigest:               planDigest,
	}
	const workers = 12
	type attempt struct {
		result response.Reservation
		err    error
	}
	var wg sync.WaitGroup
	begin := make(chan struct{})
	results := make(chan attempt, workers)
	for range workers {
		wg.Go(func() {
			<-begin
			got, err := a.ReserveResponse(ctx, key, requestDigest)
			results <- attempt{got, err}
		})
	}
	close(begin)
	wg.Wait()
	close(results)
	var first response.Reservation
	for item := range results {
		if item.err != nil {
			t.Fatal(item.err)
		}
		if first == (response.Reservation{}) {
			first = item.result
		}
		if first != item.result || item.result.ResponseID == "" || item.result.LifecycleTransactionID == "" ||
			item.result.ResponseID == item.result.LifecycleTransactionID || item.result.LifecycleIdempotencyKey != firstChildKey {
			t.Fatalf("concurrent repeat produced a different or incomplete reservation: %+v", item.result)
		}
	}
	suppliedKey := "response-" + strings.Repeat("d", 64)
	var maySupplyKey bool
	if err := aDB.QueryRowContext(ctx, `SELECT pg_catalog.has_column_privilege(
		'vetomesh_response.reservations', 'lifecycle_idempotency_key', 'INSERT')`).Scan(&maySupplyKey); err != nil || maySupplyKey {
		t.Fatalf("tenant writer has INSERT on the child key: granted=%t, error=%v", maySupplyKey, err)
	}
	_, err = aDB.ExecContext(ctx, `
		INSERT INTO vetomesh_response.reservations
		    (tenant_id, originating_transaction_id, binding_id, action, request_digest, plan_digest, lifecycle_idempotency_key)
		VALUES ('tenant-a', '10000000-0000-4000-8000-000000000005', $1::uuid, $2, $3, $4, $5)`,
		key.BindingID, int32(key.Action), requestDigest, planDigest, suppliedKey)
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "428C9" {
		t.Fatalf("tenant writer could supply its own child idempotency key: %v", err)
	}
	t.Run("contested origin", func(t *testing.T) {
		contested := key
		contested.OriginatingTransactionID = "10000000-0000-4000-8000-000000000006"
		alternative := contested
		alternative.BindingID = "20000000-0000-4000-8000-000000000003"
		alternative.Action = pb.ResponseActionKind_UNLOAD_OWNED_PLAN
		alternative.PlanDigest = changedDigest
		keys := [...]response.ResponseKey{contested, alternative}
		digests := [...]domain.Digest{requestDigest, changedDigest}
		start := make(chan struct{})
		var simultaneous sync.WaitGroup
		var outcomes [2]attempt
		for i := range keys {
			simultaneous.Go(func() {
				<-start
				mapping, err := a.ReserveResponse(ctx, keys[i], digests[i])
				outcomes[i] = attempt{mapping, err}
			})
		}
		close(start)
		simultaneous.Wait()
		winner := 0
		if outcomes[0].err != nil {
			winner = 1
		}
		loser := 1 - winner
		stored := outcomes[winner]
		if stored.err != nil || stored.result == (response.Reservation{}) {
			t.Fatalf("contested origin produced no winner: %+v", outcomes)
		}
		requireCode(t, outcomes[loser].err, domain.CodeConflict)
		if outcomes[loser].result != (response.Reservation{}) {
			t.Fatal("conflicting request received the winning mapping")
		}
		if got, err := a.ReserveResponse(ctx, keys[winner], digests[winner]); err != nil || got != stored.result {
			t.Fatalf("winner did not replay identically: %+v %v", got, err)
		}
		for range 3 {
			got, err := a.ReserveResponse(ctx, keys[loser], digests[loser])
			requireCode(t, err, domain.CodeConflict)
			if got != (response.Reservation{}) {
				t.Fatal("conflicting retry received the winning mapping")
			}
		}
	})

	_, err = a.ReserveResponse(ctx, key, changedDigest)
	requireCode(t, err, domain.CodeConflict)
	changedKey := key
	changedKey.PlanDigest = changedDigest
	_, err = a.ReserveResponse(ctx, changedKey, requestDigest)
	requireCode(t, err, domain.CodeConflict)
	changedKey = key
	changedKey.Action = pb.ResponseActionKind_UNLOAD_OWNED_PLAN
	_, err = a.ReserveResponse(ctx, changedKey, requestDigest)
	requireCode(t, err, domain.CodeConflict)
	changedKey = key
	changedKey.BindingID = "20000000-0000-4000-8000-000000000003"
	_, err = a.ReserveResponse(ctx, changedKey, requestDigest)
	requireCode(t, err, domain.CodeConflict)
	changedKey.Action = pb.ResponseActionKind_UNSPECIFIED
	_, err = a.ReserveResponse(ctx, changedKey, requestDigest)
	requireCode(t, err, domain.CodeInvalidArgument)
	changedKey = key
	changedKey.OriginatingTransactionID = "10000000-0000-4000-8000-00000000000A"
	_, err = a.ReserveResponse(ctx, changedKey, requestDigest)
	requireCode(t, err, domain.CodeInvalidArgument)
	_, err = a.ReserveResponse(ctx, key, strings.ToUpper(requestDigest))
	requireCode(t, err, domain.CodeInvalidArgument)

	other, err := b.ReserveResponse(ctx, key, changedDigest)
	if err != nil || other.ResponseID == first.ResponseID || other.LifecycleTransactionID == first.LifecycleTransactionID ||
		other.LifecycleIdempotencyKey == first.LifecycleIdempotencyKey {
		t.Fatalf("another tenant could not independently reserve an identical origin: %+v %v", other, err)
	}
	var visible int
	if err := aDB.QueryRowContext(ctx, `SELECT count(*) FROM vetomesh_response.reservations WHERE tenant_id = 'tenant-b'`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("tenant A could read tenant B's rows: count=%d, error=%v", visible, err)
	}
	_, err = aDB.ExecContext(ctx, `
		INSERT INTO vetomesh_response.reservations
		    (tenant_id, originating_transaction_id, binding_id, action, request_digest, plan_digest)
		VALUES ('tenant-b', $1::uuid, $2::uuid, $3, $4, $5)`,
		key.OriginatingTransactionID, key.BindingID, int32(key.Action), requestDigest, planDigest)
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("cross-tenant SQL write did not hit the access policy: %v", err)
	}
	if _, err := aDB.ExecContext(ctx, `DELETE FROM vetomesh_response.reservations`); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("tenant writer could erase immutable reservations: %v", err)
	}
	if _, err := aDB.ExecContext(ctx, `UPDATE vetomesh_response.reservations SET action = 2`); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("tenant writer could update immutable reservations: %v", err)
	}
	if _, err := aDB.ExecContext(ctx, `SELECT tenant_id FROM vetomesh_response.tenant_logins`); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("tenant writer could inspect the administrator's enrollment table: %v", err)
	}
	loginURL, err := url.Parse(aDSN)
	if err != nil {
		t.Fatal(err)
	}
	changeEnrollment := func(tenant string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, `
			UPDATE vetomesh_response.tenant_logins AS t SET tenant_id = $1
			FROM pg_catalog.pg_roles AS r WHERE t.login_role = r.oid AND r.rolname = $2`,
			tenant, loginURL.User.Username()); err != nil {
			t.Fatal(err)
		}
	}
	changeEnrollment("tenant-b")
	_, err = a.ReserveResponse(ctx, key, changedDigest)
	requireCode(t, err, domain.CodePermissionDenied)
	changeEnrollment("tenant-a")
	if err := aDB.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, ctx, openDB(t, aDSN))
	if got, err := reopened.ReserveResponse(ctx, key, requestDigest); err != nil || got != first {
		t.Fatalf("reopened store did not replay the reservation: %+v %v", got, err)
	}

	connector, err := pq.NewConnector(aDSN)
	if err != nil {
		t.Fatal(err)
	}
	failure := &lostCommitConnector{Connector: connector}
	lost := sql.OpenDB(failure)
	t.Cleanup(func() { _ = lost.Close() })
	reserver := openStore(t, ctx, lost)
	key.OriginatingTransactionID = "10000000-0000-4000-8000-000000000004"
	got, err := reserver.ReserveResponse(ctx, key, requestDigest)
	requireCode(t, err, domain.CodeUnavailable)
	if got != (response.Reservation{}) || !failure.committed {
		t.Fatal("the test must lose an acknowledgement after a real commit and return no success")
	}
	_, err = reopened.ReserveResponse(ctx, key, changedDigest)
	requireCode(t, err, domain.CodeConflict)
	recovered, err := reopened.ReserveResponse(ctx, key, requestDigest)
	if err != nil || recovered.ResponseID == "" {
		t.Fatalf("same request did not recover the committed reservation: %+v %v", recovered, err)
	}
	if got, err := reopened.ReserveResponse(ctx, key, requestDigest); err != nil || got != recovered {
		t.Fatalf("reservation changed on repeated recovery: %+v %v", got, err)
	}

	t.Run("legacy upgrade", func(t *testing.T) {
		migration, err := os.ReadFile("upgrade-generated-key.sql")
		if err != nil {
			t.Fatal(err)
		}
		const original = "10000000-0000-4000-8000-000000000001"
		const setKey = `UPDATE vetomesh_response.reservations SET lifecycle_idempotency_key = $1
			WHERE tenant_id = 'tenant-a' AND originating_transaction_id = $2::uuid`
		// Recreate the legacy writable column without losing the persisted mappings.
		if _, err := admin.ExecContext(ctx, `ALTER TABLE vetomesh_response.reservations
			ALTER COLUMN lifecycle_idempotency_key DROP EXPRESSION`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.ExecContext(ctx, setKey, suppliedKey, original); err != nil {
			t.Fatal(err)
		}
		// Allow ON CONFLICT to reach replay while simulating a restored writable column.
		if _, err := admin.ExecContext(ctx, `ALTER TABLE vetomesh_response.reservations
			ALTER COLUMN lifecycle_idempotency_key SET DEFAULT `+pq.QuoteLiteral(firstChildKey)); err != nil {
			t.Fatal(err)
		}
		originalKey := key
		originalKey.OriginatingTransactionID = original
		if got, err := reopened.ReserveResponse(ctx, originalKey, requestDigest); got != (response.Reservation{}) {
			t.Fatalf("replay returned the corrupt stored mapping: %+v %v", got, err)
		} else {
			requireCode(t, err, domain.CodeUnavailable)
			if !strings.Contains(err.Error(), "prior response reservation child key failed validation") {
				t.Fatalf("replay did not check the stored child key: %v", err)
			}
		}
		conn, err := admin.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, err = conn.ExecContext(ctx, string(migration))
		if _, rollbackErr := conn.ExecContext(ctx, `ROLLBACK`); rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("legacy upgrade did not refuse a mismatched child key: %v", err)
		}
		var persisted string
		if err := conn.QueryRowContext(ctx, `SELECT lifecycle_idempotency_key FROM vetomesh_response.reservations
			WHERE tenant_id = 'tenant-a' AND originating_transaction_id = $1::uuid`, original).Scan(&persisted); err != nil || persisted != suppliedKey {
			t.Fatalf("failed migration rewrote the prior key: %q %v", persisted, err)
		}
		if _, err := conn.ExecContext(ctx, setKey, firstChildKey, original); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
		if got, err := reopened.ReserveResponse(ctx, originalKey, requestDigest); err != nil || got != first {
			t.Fatalf("migration changed tenant A's reservation: %+v %v", got, err)
		}
		if got, err := b.ReserveResponse(ctx, originalKey, changedDigest); err != nil || got != other {
			t.Fatalf("migration changed tenant B's reservation: %+v %v", got, err)
		}
		newKey := originalKey
		newKey.OriginatingTransactionID = "10000000-0000-4000-8000-000000000007"
		if got, err := reopened.ReserveResponse(ctx, newKey, requestDigest); err != nil || got.LifecycleIdempotencyKey == "" {
			t.Fatalf("migrated table did not generate a key for a new reservation: %+v %v", got, err)
		}
	})
}

func openDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("invalid PostgreSQL test configuration")
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func openStore(t *testing.T, ctx context.Context, db *sql.DB) *response.Store {
	t.Helper()
	store, err := response.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func createLogin(t *testing.T, ctx context.Context, db *sql.DB, dsn, tenant string) string {
	t.Helper()
	credentials, err := url.Parse(dsn)
	if err != nil || credentials.Scheme != "postgres" || credentials.Hostname() == "" {
		t.Fatal("test DSN must be a PostgreSQL connection URL")
	}
	role := "vm_response_" + strings.ToLower(rand.Text())
	if tenant == "tenant-a" {
		role = "VmResponse_" + strings.ToLower(rand.Text())
	}
	password := rand.Text()
	name := pq.QuoteIdentifier(role)
	statements := []string{
		`CREATE ROLE ` + name + ` LOGIN PASSWORD ` + pq.QuoteLiteral(password),
		`GRANT USAGE ON SCHEMA vetomesh_response TO ` + name,
		`GRANT EXECUTE ON FUNCTION vetomesh_response.authorized_tenant() TO ` + name,
		`GRANT SELECT ON vetomesh_response.reservations TO ` + name,
		`GRANT INSERT (tenant_id, originating_transaction_id, binding_id, action, request_digest, plan_digest)
		  ON vetomesh_response.reservations TO ` + name,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if tenant != "" {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO vetomesh_response.tenant_logins (login_role, tenant_id)
			SELECT oid, $2 FROM pg_catalog.pg_roles WHERE rolname = $1`, role, tenant); err != nil {
			t.Fatal(err)
		}
	}
	credentials.User = url.UserPassword(role, password)
	return credentials.String()
}

func requireCode(t *testing.T, err error, code domain.ErrorCode) {
	t.Helper()
	var contractErr *domain.Error
	if !errors.As(err, &contractErr) || contractErr.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

type lostCommitConnector struct {
	driver.Connector
	committed bool
}

func (c *lostCommitConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return lostCommitConn{Conn: conn, record: &c.committed}, nil
}

type lostCommitConn struct {
	driver.Conn
	record *bool
}

func (c lostCommitConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return lostCommitTx{Tx: tx, record: c.record}, nil
}

type lostCommitTx struct {
	driver.Tx
	record *bool
}

func (tx lostCommitTx) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	*tx.record = true
	return driver.ErrBadConn
}
