package ledger_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/tokenonaut/vetomesh/internal/console/ledger"
	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

// The administrator DSN must name an empty, disposable database.
func TestPostgresSignedHistory(t *testing.T) {
	dsn := os.Getenv("VETOMESH_CONSOLE_SEMANTIC_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_CONSOLE_SEMANTIC_DSN for a disposable database")
	}
	ctx := t.Context()
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("admin configuration")
	}
	defer admin.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("fixture operation failed (%T)", err)
		}
	}
	schema, err := os.ReadFile("postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(schema))
	pub, priv := sourceKey(t)
	role := "inventory_" + fmt.Sprintf("%x", sha256.Sum256(pub))[:12]
	password := rand.Text()
	exec("CREATE ROLE " + role + " LOGIN PASSWORD " + pq.QuoteLiteral(password))
	exec("GRANT USAGE ON SCHEMA vetomesh_console TO " + role + "; GRANT SELECT ON vetomesh_console.reports,vetomesh_console.drafts TO " + role + "; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA vetomesh_console TO " + role)
	exec("INSERT INTO vetomesh_console.streams(tenant_id,source_id,key_id,login_role) VALUES('tenant','source',$1,$2::regrole)", fmt.Sprintf("sha256:%x", sha256.Sum256(pub)), role)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("fixture URL")
	}
	u.User = url.UserPassword(role, password)
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal("writer configuration")
	}
	defer db.Close()
	open := func() *ledger.Postgres {
		t.Helper()
		s, err := ledger.OpenPostgres(ctx, db, "tenant", "source", pub)
		if err != nil {
			t.Fatal("open enrolled stream", err)
		}
		return s
	}
	s := open()
	if _, err := ledger.OpenPostgres(ctx, db, "tenant", "other", pub); err == nil {
		t.Fatal("wrong source opened")
	}
	foreign, _ := sourceKey(t)
	if _, err := ledger.OpenPostgres(ctx, db, "tenant", "source", foreign); err == nil {
		t.Fatal("wrong pin opened")
	}
	dir := filepath.Join(t.TempDir(), "file")
	file := signedStore(t, dir, pub)
	first := observed("first", 1)
	raw := wire(t, first)
	if err := file.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	initial := state(t, file, "")
	initial.CanProposeHost = true
	draft := plan.Calculate(initial, model.Request{SnapshotDigest: initial.SnapshotDigest, TargetKind: "HOST", TargetID: "host", PolicyID: "policy"}, now)
	if err := file.Save(draft); err != nil {
		t.Fatal(err)
	}
	want := state(t, file, "")
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	// A draft failure must roll back both the data and the cached projection.
	exec("ALTER TABLE vetomesh_console.drafts ADD CONSTRAINT stop_fixture CHECK (false)")
	if s.Migrate(ctx, dir) == nil {
		t.Fatal("migration acknowledged a rejected draft")
	}
	if got, err := s.State("", now); err != nil || len(got.History) != 0 || got.Snapshot != nil {
		t.Fatal("failed migration advanced the stream")
	}
	exec("ALTER TABLE vetomesh_console.drafts DROP CONSTRAINT stop_fixture")
	for range 2 {
		if err := s.Migrate(ctx, dir); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.State("", now); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("migration changed state: %v", err)
	}
	if err := s.Save(draft); err != nil {
		t.Fatal(err)
	}
	other := open()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, writer := range []*ledger.Postgres{s, other} {
		body := wire(t, roster(fmt.Sprintf("proposal-%d", i), 2))
		wg.Go(func() { results <- writer.ImportSigned(body, sign(priv, body), now) })
	}
	wg.Wait()
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ledger.ErrRejected) {
		t.Fatalf("expected one commit and one conflict, got %v %v", a, b)
	}
	if s.Save(draft) == nil {
		t.Fatal("stale draft accepted")
	}
	publish := func(x model.Snapshot, n int) {
		t.Helper()
		data := append(wire(t, x), bytes.Repeat([]byte(" "), n)...)
		if err := s.ImportSigned(data, sign(priv, data), now); err != nil {
			t.Fatal(err)
		}
	}
	for i := 3; i <= 14; i++ {
		publish(roster(fmt.Sprintf("report-%d", i), int64(i)), 3<<20)
	}
	// Older revisions, their identity bindings and late receipts must survive past the file cap.
	if err := other.ImportSigned(raw, sign(priv, raw), now); err != nil {
		t.Fatal(err)
	}
	bad := observed("bad", 15)
	bad.Entities[0].PID++
	invalid := wire(t, bad)
	if !errors.Is(s.ImportSigned(invalid, sign(priv, invalid), now), ledger.ErrRejected) {
		t.Fatal("reused execution identity accepted")
	}
	// Give the next history query a zero-body read budget. A rejected
	// report must not force a full archive replay within a request timeout.
	exec("REVOKE SELECT ON vetomesh_console.reports FROM " + role)
	exec("GRANT SELECT (stream_id,revision,chain) ON vetomesh_console.reports TO " + role)
	if page, err := s.History(0, 1); err != nil || len(page.History) != 1 || page.History[0].Revision != 14 {
		t.Fatal("conflict discarded the confirmed history", err)
	}
	exec("GRANT SELECT ON vetomesh_console.reports TO " + role)
	late := observed("late", 15)
	late.Hosts = nil
	late.Systems = nil
	late.Entities = nil
	late.Policies = nil
	late.Completeness = "PARTIAL"
	late.Gaps = []string{"watch interrupted"}
	proof := &late.Alerts[0]
	proof.Evidence = append(proof.Evidence, "RECEIVED_DURABLY")
	proof.ReceiptAt = now.Format(time.RFC3339)
	proof.Boundary = "local"
	event := *proof
	event.EventID = "delayed"
	event.OriginSnapshotID = "first"
	late.Alerts = append(late.Alerts, event)
	publish(late, 0)
	restored := open()
	got, err := restored.State("", now)
	if err != nil || got.Freshness != "PARTIAL" || len(got.History) != 15 || got.Snapshot.Revision != 14 || len(got.Alerts) != 2 || got.Alerts[0].ReceiptAt == "" || got.Alerts[1].SnapshotID != "first" || len(got.Proposals) != 1 {
		t.Fatalf("replayed state mismatch: %v", err)
	}
	historical, err := restored.State("first", now)
	if err != nil || historical.SnapshotDigest != initial.SnapshotDigest || historical.Snapshot.Alerts[0].ReceiptAt != "" {
		t.Fatal("historical report changed")
	}
	window, err := restored.StateWindow("first", now, 2)
	if err != nil || len(window.History) != 2 || window.History[0].Revision != 14 {
		t.Fatal("wrong summary window")
	}
	historical.History = historical.History[13:]
	if !reflect.DeepEqual(window, historical) {
		t.Fatal("summary window changed historical context")
	}
	exec("UPDATE vetomesh_console.streams SET login_role=NULL")
	if _, err := s.State("", now); err == nil {
		t.Fatal("cached read after enrollment revoked")
	}
	if err := restored.ImportSigned(raw, sign(priv, raw), now); err == nil {
		t.Fatal("replay acknowledged after revocation")
	}
	exec("UPDATE vetomesh_console.streams SET login_role=$1::regrole", role)
	// An unrelated recovery must not move this process behind a verified head.
	exec("UPDATE vetomesh_console.streams SET revision=14,chain=(SELECT chain FROM vetomesh_console.reports WHERE revision=14)")
	if _, err := restored.State("", now); err == nil {
		t.Fatal("accepted a head behind the process checkpoint")
	}
	if _, err := ledger.OpenPostgres(ctx, db, "tenant", "source", pub); err == nil {
		t.Fatal("reopened a stream with a report beyond its committed head")
	}
	exec("UPDATE vetomesh_console.streams SET revision=15,chain=(SELECT chain FROM vetomesh_console.reports WHERE revision=15)")
	if err := db.Close(); err != nil {
		t.Fatal("closing pool")
	}
	if _, err := restored.State("", now); err == nil {
		t.Fatal("cached read without database")
	}
	if err := s.ImportSigned(raw, sign(priv, raw), now); err == nil {
		t.Fatal("replay acknowledged without database")
	}
	db, err = sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal("reopening pool")
	}
	defer db.Close()
	exec("UPDATE vetomesh_console.reports SET body=body||decode('20','hex') WHERE revision=1")
	if _, err := ledger.OpenPostgres(ctx, db, "tenant", "source", pub); err == nil {
		t.Fatal("changed signed archive opened")
	}
}
