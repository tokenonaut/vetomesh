package catalog_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
)

func TestPostgresPublicationAndPagination(t *testing.T) {
	dsn := os.Getenv("VETOMESH_CATALOG_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_CATALOG_TEST_DSN to an empty disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	t.Cleanup(func() { _ = db.Close() })
	schema, err := os.ReadFile("postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(schema)); err != nil {
		t.Fatal(err)
	}
	store, err := catalog.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if w := get(store, "/v1/releases"); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"releases":[]}` {
		t.Fatalf("unpublished catalog: %d %s", w.Code, w.Body)
	}
	source := releaseLine("observer", digestB) + releaseLine("other", digestC) + releaseLine("observer", digestA)
	if err := store.Publish(ctx, strings.NewReader(source)); err != nil {
		t.Fatal(err)
	}
	pageURL := "/v1/releases?scenarioId=observer&limit=1"
	first := get(store, pageURL)
	var page catalog.Page
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &page) != nil || len(page.Releases) != 1 || page.Releases[0].Digest != digestA || page.NextCursor == "" {
		t.Fatalf("first page: %d %s", first.Code, first.Body)
	}
	next := pageURL + "&cursor=" + url.QueryEscape(page.NextCursor)
	rejected := []string{
		source + releaseLine("other", digestA),
		source + releaseLine("observer", digestA),
		source + releaseLine("observer", "latest"),
	}
	for _, invalid := range rejected {
		if err := store.Publish(ctx, strings.NewReader(invalid)); err == nil {
			t.Fatal("publication accepted invalid data")
		}
	}
	if err := store.Publish(ctx, strings.NewReader(source)); err != nil {
		t.Fatal(err)
	}
	// A second service instance can resume the cursor from persisted state.
	reopened, err := catalog.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	final := get(reopened, next)
	var last catalog.Page
	if final.Code != http.StatusOK || json.Unmarshal(final.Body.Bytes(), &last) != nil || len(last.Releases) != 1 || last.Releases[0].Digest != digestB || last.NextCursor != "" {
		t.Fatalf("final page: %d %s", final.Code, final.Body)
	}
	q := url.Values{"scenarioId": {"observer"}, "repository": {repo}, "digest": {digestB}}
	exact := "/v1/release?" + q.Encode()
	if w := get(reopened, exact); w.Code != http.StatusOK {
		t.Fatalf("exact match: %d %s", w.Code, w.Body)
	}

	// Block a replacement after it has removed the previous rows in its transaction.
	_, err = db.ExecContext(ctx, `
		CREATE FUNCTION vetomesh_catalog.reject_test_publication() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(46009);
			RAISE EXCEPTION 'test publication rejected';
		END;
		$$;
		CREATE TRIGGER reject_test_publication BEFORE INSERT ON vetomesh_catalog.releases
		FOR EACH ROW WHEN (NEW.scenario_id = 'rejected')
		EXECUTE FUNCTION vetomesh_catalog.reject_test_publication()`)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_lock(46009)`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = gate.ExecContext(context.Background(), `SELECT pg_advisory_unlock(46009)`) }()
	failed := make(chan error, 1)
	go func() { failed <- store.Publish(ctx, strings.NewReader(releaseLine("rejected", digestC))) }()
	waitForPublication(t, ctx, db)
	if w := get(reopened, next); w.Code != http.StatusOK || w.Body.String() != final.Body.String() {
		t.Fatalf("page during publication: %d %s", w.Code, w.Body)
	}
	if w := get(reopened, exact); w.Code != http.StatusOK {
		t.Fatalf("exact match during publication: %d %s", w.Code, w.Body)
	}
	if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_unlock(46009)`); err != nil {
		t.Fatal(err)
	}
	if err := <-failed; err == nil {
		t.Fatal("publication succeeded despite database rejection")
	}
	if w := get(reopened, next); w.Code != http.StatusOK || w.Body.String() != final.Body.String() {
		t.Fatalf("page after failed publication: %d %s", w.Code, w.Body)
	}
	if err := store.Publish(ctx, strings.NewReader(releaseLine("observer", digestC))); err != nil {
		t.Fatal(err)
	}
	if w := get(reopened, next); w.Code != http.StatusBadRequest {
		t.Fatalf("stale cursor: %d %s", w.Code, w.Body)
	}
	if w := get(reopened, exact); w.Code != http.StatusNotFound {
		t.Fatalf("replacement exact lookup: %d %s", w.Code, w.Body)
	}
	w := httptest.NewRecorder()
	reopened.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/releases", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HTTP publication: %d %s", w.Code, w.Body)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	w = get(reopened, pageURL)
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "catalog unavailable" {
		t.Fatalf("database unavailable: %d %s", w.Code, w.Body)
	}
}

func waitForPublication(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
			  AND classid = 0 AND objid = 46009 AND NOT granted AND database =
			      (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("publication did not reach the database gate")
		case <-ticker.C:
		}
	}
}
