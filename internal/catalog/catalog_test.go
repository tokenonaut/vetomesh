package catalog_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/catalog"
)

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
const repo = "registry.example/catalog/observation"

func releaseLine(scenario, digest string) string {
	return `{"scenarioId":"` + scenario + `","repository":"` + repo + `","digest":"` + digest + `"}` + "\n"
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestDiscoverPinnedReleaseAcrossPages(t *testing.T) {
	h, err := catalog.Load(strings.NewReader(releaseLine("observer", digestB) + releaseLine("other", digestC) + releaseLine("observer", digestA)))
	if err != nil {
		t.Fatal(err)
	}
	pageURL := "/v1/releases?scenarioId=observer&limit=1"
	first := get(h, pageURL)
	var page catalog.Page
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &page) != nil || len(page.Releases) != 1 || page.Releases[0].Digest != digestA || page.NextCursor == "" {
		t.Fatalf("first page %d: %s", first.Code, first.Body)
	}
	next := get(h, pageURL+"&cursor="+url.QueryEscape(page.NextCursor))
	var final catalog.Page
	if next.Code != http.StatusOK || json.Unmarshal(next.Body.Bytes(), &final) != nil || len(final.Releases) != 1 || final.Releases[0].Digest != digestB || final.NextCursor != "" {
		t.Fatalf("final page %d: %s", next.Code, next.Body)
	}
	q := url.Values{"scenarioId": {"observer"}, "repository": {repo}, "digest": {digestB}}
	result := get(h, "/v1/release?"+q.Encode())
	var found catalog.Release
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &found) != nil || found != final.Releases[0] {
		t.Fatalf("exact match %d: %s", result.Code, result.Body)
	}
}

func TestIndexRefusesMalformedOrRepeatedRelease(t *testing.T) {
	line := releaseLine("observer", digestA)
	for _, invalid := range []string{
		line + line, strings.Replace(line, "observer", "UPPER", 1), strings.Replace(line, digestA, "latest", 1),
		strings.Replace(line, repo, "https://"+repo, 1), strings.Replace(line, "digest", "Digest", 1),
		strings.Replace(line, `"digest":`, `"digest":"first","digest":`, 1),
		strings.Replace(line, `"digest":`, `"trusted":"true","digest":`, 1), strings.Repeat("x", 8192), "{}",
	} {
		if _, err := catalog.Load(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted invalid index of length %d", len(invalid))
		}
	}
}

func TestIndexBindsManifestDigestToOneScenarioAcrossRepositories(t *testing.T) {
	lines := releaseLine("observer", digestA) + releaseLine("observer", digestB)
	mirror := strings.Replace(releaseLine("observer", digestA), repo, "mirror.example/catalog/observation", 1)
	if _, err := catalog.Load(strings.NewReader(lines + mirror)); err != nil {
		t.Fatalf("load mirrored and versioned releases: %v", err)
	}
	conflict := strings.Replace(mirror, "observer", "unrelated", 1)
	if _, err := catalog.Load(strings.NewReader(lines + conflict)); err == nil {
		t.Fatal("accepted a mirrored digest with a conflicting scenario ID")
	}
}

func TestCursorIsScopedToSnapshotAndFilter(t *testing.T) {
	lines := releaseLine("alpha", digestA) + releaseLine("beta", digestB)
	old, err := catalog.Load(strings.NewReader(lines))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := catalog.Load(strings.NewReader(lines + releaseLine("gamma", digestC)))
	if err != nil {
		t.Fatal(err)
	}
	first := get(old, "/v1/releases?limit=1")
	var page catalog.Page
	if err := json.Unmarshal(first.Body.Bytes(), &page); err != nil || page.NextCursor == "" {
		t.Fatal(first.Body)
	}
	q := "/v1/releases?cursor=" + url.QueryEscape(page.NextCursor)
	if get(updated, q).Code != http.StatusBadRequest || get(old, q+"&scenarioId=beta").Code != http.StatusBadRequest {
		t.Fatal("cursor reused outside its original collection")
	}
	for _, query := range []string{"limit=0", "limit=101", "limit=1&limit=2", "scenarioId=", "cursor=bogus", "unknown=x", "limit=2;ignored=1"} {
		if w := get(old, "/v1/releases?"+query); w.Code != http.StatusBadRequest {
			t.Errorf("query %s: %d", query, w.Code)
		}
	}
	if w := get(old, "/v1/releases?scenarioId=none"); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"releases":[]}` {
		t.Fatal(w.Body)
	}
	missing := url.Values{"scenarioId": {"alpha"}, "repository": {repo}, "digest": {digestB}}
	if w := get(old, "/v1/release?"+missing.Encode()); w.Code != http.StatusNotFound {
		t.Fatalf("missing release: %d", w.Code)
	}
	w := httptest.NewRecorder()
	old.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/releases", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("write: %d", w.Code)
	}
}
