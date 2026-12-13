//go:build linux

package main

import (
	"bytes"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/catalog"
	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

func TestPostgresReleaseEvidenceCLI(t *testing.T) {
	dsn := os.Getenv("VETOMESH_RELEASE_EVIDENCE_CLI_TEST_DSN")
	if dsn == "" {
		t.Skip("set VETOMESH_RELEASE_EVIDENCE_CLI_TEST_DSN to an empty disposable PostgreSQL database")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, file := range []string{"postgres.sql", "evidence.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "catalog", file))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	audit := testfixture.NewAudit(t, nil)
	fixture := audit.Layout
	snapshot := fixture.Snapshot(t, time.Now())
	release := catalog.Release{ScenarioID: "design-only-file-observation", Repository: fixture.Ref.Repository, Digest: fixture.Ref.Digest}
	input := catalog.EvidenceInput{Version: "v1alpha1", Release: release, Publisher: snapshot.Publisher, Attestation: snapshot.Attestation}
	dir := t.TempDir()
	path, policy := filepath.Join(dir, "evidence.json"), filepath.Join(dir, "policy.json")
	testfixture.WriteFile(t, path, jsonBytes(t, input))
	testfixture.WriteFile(t, policy, snapshot.Policy)
	publish := func() ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCatalogChannelProcess$", "--",
			"-publish-evidence", path, "-evidence-policy", policy, "-evidence-layout", fixture.Ref.Layout)
		cmd.Env = append(os.Environ(), "VETOMESH_CATALOG_CHANNEL_TEST_CHILD=1", "VETOMESH_CATALOG_DSN="+dsn)
		return cmd.CombinedOutput()
	}
	if out, err := publish(); err != nil {
		t.Fatalf("catalog CLI could not publish evidence: %v %s", err, out)
	}
	if out, err := publish(); err != nil {
		t.Fatalf("catalog CLI rejected the exact retry: %v %s", err, out)
	}
	store, err := catalog.OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policyDigest := catalog.PolicyDigest(snapshot.Policy)
	q := url.Values{"scenarioId": {release.ScenarioID}, "repository": {release.Repository}, "digest": {release.Digest}, "policyDigest": {policyDigest}}
	w := httptest.NewRecorder()
	store.WithEvidence(store).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/release-evidence?"+q.Encode(), nil))
	got, err := catalog.ParseReleaseEvidence(w.Body.Bytes(), release, policyDigest)
	if w.Code != http.StatusOK || err != nil || !bytes.Equal(got.Publisher, input.Publisher) || !bytes.Equal(got.Attestation, input.Attestation) ||
		got.Metadata.LocalValidation != "PASSED" || got.Metadata.ReportDigest == "" || len(got.Metadata.Sources) == 0 {
		t.Fatalf("CLI publication lost verified evidence or provenance: status %d, error %v", w.Code, err)
	}
}
