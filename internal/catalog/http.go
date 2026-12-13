package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/scenario"
)

type Page struct {
	Releases   []Release `json:"releases"`
	NextCursor string    `json:"nextCursor,omitempty"`
}

var errInvalidCursor = errors.New("invalid or stale cursor")

type reader interface {
	lookup(context.Context, Release) (Release, bool, error)
	page(context.Context, string, int, string) (Page, error)
}

func (c *Index) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveHTTP(c, w, r)
}

func serveHTTP(c reader, w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/releases" && r.URL.Path != "/v1/release" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	if len(r.URL.RawQuery) > 2048 {
		http.Error(w, "query too long", http.StatusBadRequest)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid query", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/v1/release" {
		key := Release{ScenarioID: query.Get("scenarioId"), Repository: query.Get("repository"), Digest: query.Get("digest")}
		if !validQuery(query, "scenarioId", "repository", "digest") || !key.valid() {
			http.Error(w, "invalid release location", http.StatusBadRequest)
			return
		}
		found, ok, err := c.lookup(r.Context(), key)
		if err != nil {
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, found)
		return
	}
	target, limit, cursor, ok := parsePage(query)
	if !ok {
		http.Error(w, "invalid page or stale cursor", http.StatusBadRequest)
		return
	}
	page, err := c.page(r.Context(), target, limit, cursor)
	if errors.Is(err, errInvalidCursor) {
		http.Error(w, "invalid page or stale cursor", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, page)
}

func validQuery(q url.Values, keys ...string) bool {
	for key, values := range q {
		if !slices.Contains(keys, key) || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(value)
}

func parsePage(q url.Values) (string, int, string, bool) {
	if !validQuery(q, "scenarioId", "limit", "cursor") {
		return "", 0, "", false
	}
	target := q.Get("scenarioId")
	if target != "" && scenario.ValidateDefinition("Identifier", target) != nil {
		return "", 0, "", false
	}
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 || raw != strconv.Itoa(limit) {
			return "", 0, "", false
		}
	}
	return target, limit, q.Get("cursor"), true
}

func cursorPrefix(snapshot [sha256.Size]byte, target string) string {
	h := sha256.Sum256(append(snapshot[:sha256.Size:sha256.Size], target...))
	return hex.EncodeToString(h[:]) + "."
}

func cursorPosition(cursor, prefix string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	position, ok := strings.CutPrefix(cursor, prefix)
	offset, err := strconv.Atoi(position)
	if !ok || err != nil || offset <= 0 || offset >= maxRows || position != strconv.Itoa(offset) {
		return 0, errInvalidCursor
	}
	return offset, nil
}

func (c *Index) lookup(_ context.Context, key Release) (Release, bool, error) {
	idx, ok := slices.BinarySearchFunc(c.releases, key, compare)
	if !ok {
		return Release{}, false, nil
	}
	return c.releases[idx], true, nil
}

func (c *Index) page(_ context.Context, target string, limit int, cursor string) (Page, error) {
	rows := c.releases
	if target != "" {
		start := sort.Search(len(rows), func(i int) bool { return rows[i].ScenarioID >= target })
		end := sort.Search(len(rows), func(i int) bool { return rows[i].ScenarioID > target })
		rows = rows[start:end]
	}
	prefix := cursorPrefix(c.snapshot, target)
	offset, err := cursorPosition(cursor, prefix)
	if err != nil || (offset > 0 && offset >= len(rows)) {
		return Page{}, errInvalidCursor
	}
	end := min(offset+limit, len(rows))
	page := Page{Releases: rows[offset:end]}
	if page.Releases == nil {
		page.Releases = []Release{}
	}
	if end < len(rows) {
		page.NextCursor = prefix + strconv.Itoa(end)
	}
	return page, nil
}
