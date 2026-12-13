package ledger

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestPostgresConsoleStream(t *testing.T) {
	dsn := os.Getenv("VETOMESH_CONSOLE_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_CONSOLE_TEST_DSN to an empty disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	database := func(dsn string) *sql.DB {
		t.Helper()
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal("invalid console test database")
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := database(dsn)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("console test fixture failed (%T)", err)
		}
	}
	schema, err := os.ReadFile("postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(schema))
	enroll := func(tenant, source string) pgStream {
		t.Helper()
		u, err := url.Parse(dsn)
		if err != nil || u.Hostname() == "" {
			t.Fatal("expected PostgreSQL test URL")
		}
		name, pw := "console_"+strings.ToLower(rand.Text()), rand.Text()
		role := pq.QuoteIdentifier(name)
		exec("CREATE ROLE " + role + " LOGIN PASSWORD " + pq.QuoteLiteral(pw))
		exec("GRANT USAGE ON SCHEMA vetomesh_console TO " + role)
		exec("GRANT SELECT ON vetomesh_console.reports,vetomesh_console.drafts TO " + role)
		exec("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA vetomesh_console TO " + role)
		key := digest([]byte("test pin"))
		exec("INSERT INTO vetomesh_console.streams(tenant_id,source_id,key_id,login_role) VALUES($1,$2,$3,$4::regrole)", tenant, source, key, name)
		u.User = url.UserPassword(name, pw)
		return pgStream{db: database(u.String()), tenant: tenant, source: source, keyID: key}
	}
	a := enroll("a", "source")
	b := enroll("b", "source")
	sibling := enroll("a", "other")
	first := pgRow{Revision: 1, ID: "first", Complete: true, Body: []byte("original\x00bytes"), Signature: make([]byte, 64), Digest: digest([]byte("first")), Chain: digest([]byte("head"))}
	transact := func(s pgStream, write bool, fn func(*pgTx) error) {
		t.Helper()
		if err := s.transaction(ctx, write, fn); err != nil {
			t.Fatal(err)
		}
	}
	transact(a, true, func(tx *pgTx) error {
		if tx.head != (pgHead{}) {
			t.Fatal("unexpected initial head")
		}
		return tx.append(first)
	})
	transact(a, false, func(tx *pgTx) error {
		if tx.head != (pgHead{Revision: 1, Complete: 1, Chain: first.Chain}) {
			t.Fatal(tx.head)
		}
		got, err := tx.get(first.ID)
		if err != nil || !reflect.DeepEqual(got, first) {
			t.Fatal("report changed", err)
		}
		return nil
	})
	for _, other := range []pgStream{b, sibling} {
		transact(other, false, func(tx *pgTx) error {
			if _, err := tx.get(first.ID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("foreign report visible", err)
			}
			return nil
		})
		var count int
		if err := other.db.QueryRowContext(ctx, "SELECT count(*) FROM vetomesh_console.reports").Scan(&count); err != nil || count != 0 {
			t.Fatal("report RLS", err)
		}
	}
	// Force one consistent session and exercise the read-only transaction
	// guard on a writable test cluster. This is not a physical replica test.
	b.db.SetMaxOpenConns(1)
	if _, err := b.db.ExecContext(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	if b.transaction(ctx, false, func(*pgTx) error {
		t.Fatal("read-only session served current inventory")
		return nil
	}) == nil {
		t.Fatal("read-only session accepted")
	}
	for _, bad := range []pgStream{{a.db, "b", "source", a.keyID}, {a.db, "a", "other", a.keyID}, {a.db, "a", "source", first.Digest}, {admin, "a", "source", a.keyID}} {
		if bad.transaction(ctx, false, func(*pgTx) error { t.Fatal("wrong session reached callback"); return nil }) == nil {
			t.Fatal("enrollment mismatch accepted")
		}
	}
	if _, err := a.db.ExecContext(ctx, "DELETE FROM vetomesh_console.reports"); err == nil {
		t.Fatal("ledger login can delete reports")
	}

	draft := model.Preview{Request: model.Request{SnapshotDigest: first.Digest, TargetID: "host1", TargetKind: "HOST", PolicyID: "watch"}, Allowed: true, Effect: "OBSERVE", CreatedAt: time.Now().UTC()}
	transact(a, true, func(tx *pgTx) error {
		if err := tx.save(draft, time.Now().Add(time.Hour)); err != nil {
			return err
		}
		return tx.save(draft, time.Now().Add(time.Hour))
	})
	transact(a, false, func(tx *pgTx) error {
		got, err := tx.drafts()
		if err != nil || !reflect.DeepEqual(got, []model.Preview{draft}) {
			t.Fatal("draft replay", err)
		}
		return nil
	})

	for _, other := range []pgStream{b, sibling} {
		var count int
		if err := other.db.QueryRowContext(ctx, "SELECT count(*) FROM vetomesh_console.drafts").Scan(&count); err != nil || count != 0 {
			t.Fatal("draft RLS", err)
		}
	}
	reject := func(fn func(*pgTx) error) {
		t.Helper()
		if err := a.transaction(ctx, true, fn); err == nil {
			t.Fatal("expected transaction rejection")
		}
	}
	reject(func(tx *pgTx) error { return tx.save(draft, time.Now().Add(-time.Minute)) })
	invalid := draft
	invalid.ActivationAuthorized = true
	reject(func(tx *pgTx) error { return tx.restoreDraft(invalid) })
	invalid = draft
	invalid.SnapshotDigest = digest([]byte("absent"))
	reject(func(tx *pgTx) error { return tx.restoreDraft(invalid) })
	report := func(i int64) pgRow {
		r := first
		r.ID = fmt.Sprintf("report-%d", i)
		r.Revision = i
		r.Complete = false
		r.Digest = digest([]byte(r.ID))
		r.Chain = digest([]byte("chain-" + r.ID))
		return r
	}
	reject(func(tx *pgTx) error {
		r := report(2)
		r.ID = first.ID
		return tx.append(r)
	})
	reject(func(tx *pgTx) error {
		tx.head.Chain = digest([]byte("obsolete"))
		return tx.append(report(2))
	})
	rollback := errors.New("abort batch")
	err = a.transaction(ctx, true, func(tx *pgTx) error {
		if err := tx.append(report(2)); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal("lost caller error", err)
	}
	transact(a, true, func(tx *pgTx) error {
		if tx.head.Revision != 1 {
			t.Fatal("rollback advanced head")
		}
		// Revision jumps are legal. A later partial cannot become the last complete report.
		for i := int64(3); i <= 15; i += 2 {
			if err := tx.append(report(i)); err != nil {
				return err
			}
		}
		return nil
	})
	reject(func(tx *pgTx) error { return tx.save(draft, time.Now().Add(time.Hour)) })
	reject(func(tx *pgTx) error {
		p := draft
		p.SnapshotDigest = report(15).Digest
		return tx.restoreDraft(p)
	})
	transact(a, true, func(tx *pgTx) error {
		p := draft
		p.PolicyID = "historical"
		return tx.restoreDraft(p)
	})
	transact(a, false, func(tx *pgTx) error {
		if tx.head != (pgHead{Revision: 15, Complete: 1, Chain: report(15).Chain}) {
			t.Fatal(tx.head)
		}
		if tx.append(report(16)) == nil {
			t.Fatal("read callback appended")
		}
		var revisions []int64
		err := tx.after(1, func(row pgRow) error {
			revisions = append(revisions, row.Revision)
			// A delayed event can look up an early origin during streamed replay.
			got, err := tx.get("first")
			if err != nil || !reflect.DeepEqual(got, first) {
				t.Fatal("origin unavailable during replay", err)
			}
			return nil
		})
		if err != nil || !reflect.DeepEqual(revisions, []int64{3, 5, 7, 9, 11, 13, 15}) {
			t.Fatal("ordered replay", revisions, err)
		}
		return nil
	})
	exec("UPDATE vetomesh_console.streams SET login_role=NULL WHERE tenant_id='a' AND source_id='source'")
	if a.transaction(ctx, false, func(*pgTx) error { t.Fatal("revoked session reached callback"); return nil }) == nil {
		t.Fatal("read after revocation")
	}
	reject(func(tx *pgTx) error { return tx.append(report(16)) })
}
