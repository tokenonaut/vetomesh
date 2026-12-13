// Package console serves the embedded local inventory viewer and proposal API.
package console

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	kjson "sigs.k8s.io/json"

	"github.com/tokenonaut/vetomesh/internal/console/model"
	"github.com/tokenonaut/vetomesh/internal/console/plan"
)

//go:embed web/index.html web/app.css web/app.js
var assets embed.FS

type Ledger interface {
	State(snapshotID string, now time.Time) (model.State, error)
	Save(model.Preview) error
}

// Grants are fixed for the lifetime of a single tenant and source session.
type Grants struct{ Export, Host, System bool }

func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func reject(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func decode(r *http.Request, dst any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	const limit = 8192
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit || !utf8.Valid(raw) {
		return false
	}
	problems, err := kjson.UnmarshalStrict(raw, dst, kjson.DisallowDuplicateFields, kjson.DisallowUnknownFields)
	return err == nil && len(problems) == 0
}

// Handler accepts the exact bound loopback authority. An in-memory bearer is
// used instead of cookies, which browsers share between ports on one host.
func Handler(db Ledger, address, token string, grants Grants) http.Handler {
	return handler(db, address, token, grants, nil)
}

func handler(db Ledger, address, token string, grants Grants, submit http.Handler) http.Handler {
	mux := http.NewServeMux()
	for path, name := range map[string]string{"/{$}": "index.html", "/app.css": "app.css", "/app.js": "app.js"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			content, _ := assets.ReadFile("web/" + name)
			w.Header().Set("Content-Type", mime.TypeByExtension(name[strings.LastIndexByte(name, '.'):]))
			_, _ = w.Write(content)
		})
	}
	mux.HandleFunc("POST /ui/v1/login", func(w http.ResponseWriter, r *http.Request) {
		var credentials struct {
			Token string `json:"token"`
		}
		if !decode(r, &credentials) || subtle.ConstantTimeCompare([]byte(credentials.Token), []byte(token)) != 1 {
			reject(w, 401, "Invalid session token")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, path := range []string{
		"GET /ui/v1/state", "GET /ui/v1/history", statusRoute, checkpointRoute,
		"GET /ui/v1/export", "POST /ui/v1/preview", "POST /ui/v1/proposals",
	} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				reject(w, 401, "Sign in to this session")
				return
			}
			if path == statusRoute || path == checkpointRoute {
				if r.URL.RawQuery != "" || r.URL.ForceQuery {
					reject(w, 400, "Unexpected query")
					return
				}
				if path == statusRoute {
					status(w, db)
				} else {
					checkpoint(w, db)
				}
				return
			}
			query, err := url.ParseQuery(r.URL.RawQuery)
			export := path == "GET /ui/v1/export"
			if err != nil {
				reject(w, 400, "Invalid query")
				return
			}
			if path == "GET /ui/v1/history" {
				history(w, db, query)
				return
			}
			for key, values := range query {
				if len(values) != 1 || r.Method != "GET" || key != "snapshotId" && !(export && key == "q") || !utf8.ValidString(values[0]) || len(values[0]) > model.MaxIDBytes {
					reject(w, 400, "Unexpected query parameter")
					return
				}
			}
			id := query.Get("snapshotId")
			if export && !grants.Export {
				reject(w, 403, "Export not permitted")
				return
			}
			if export && id == "" {
				reject(w, 400, "Select a snapshot")
				return
			}
			var req model.Request
			if r.Method == "POST" && (!decode(r, &req) || req.PolicyID == "" || req.TargetID == "" ||
				req.SnapshotDigest == "" || req.TargetKind != "HOST" && req.TargetKind != "SYSTEM") {
				reject(w, 400, "Invalid proposal")
				return
			}
			now := time.Now().UTC()
			limit, err := historyLimit(r)
			if err != nil {
				reject(w, 400, "Invalid history limit")
				return
			}
			var state model.State
			if reader, ok := db.(windowReader); ok && limit > 0 {
				// One extra summary determines whether another page exists.
				state, err = reader.StateWindow(id, now, limit+1)
			} else {
				state, err = db.State(id, now)
			}
			if err != nil {
				reject(w, 409, "Snapshot unavailable. Check the ledger and refresh.")
				return
			}
			state.CanExport, state.CanProposeHost, state.CanProposeSystem = grants.Export, grants.Host, grants.System
			switch path {
			case "GET /ui/v1/state":
				replyState(w, limit, state)
			case "GET /ui/v1/export":
				if state.Snapshot == nil || state.Snapshot.SnapshotID != id {
					reject(w, 409, "Snapshot changed")
					return
				}
				w.Header().Set("Content-Disposition", `attachment; filename="inventory.json"`)
				reply(w, 200, search(state, query.Get("q")))
			default:
				p := plan.Calculate(state, req, now)
				if path == "POST /ui/v1/proposals" {
					if req.TargetKind == "HOST" && !grants.Host || req.TargetKind == "SYSTEM" && !grants.System {
						reject(w, 403, "Proposal not permitted")
						return
					}
					if !p.Allowed {
						reject(w, 409, "Scope blocked. Preview again.")
						return
					}
					if err := db.Save(p); err != nil {
						reject(w, 409, "Draft unavailable. Refresh before retrying.")
						return
					}
				}
				reply(w, 200, p)
			}
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("Cross-Origin-Resource-Policy", "same-origin")
		origin := r.Header.Get("Origin")
		if token == "" || r.Host != address {
			reject(w, 403, "Local session required")
			return
		}
		if submit != nil && r.Method == "POST" && r.URL.Path == "/ingest/v1/snapshots" {
			submit.ServeHTTP(w, r)
			return
		}
		if (origin != "" && origin != "http://"+address) || len(r.Header.Values("Origin")) > 1 || (r.Method == "POST" && origin == "") {
			reject(w, 403, "Local session required")
			return
		}
		mux.ServeHTTP(w, r)
	})
}
