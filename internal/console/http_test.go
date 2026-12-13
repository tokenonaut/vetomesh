package console_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type memory struct {
	state model.State
	saved []model.Preview
}

func (m *memory) State(id string, now time.Time) (model.State, error) { return m.state, nil }
func (m *memory) Save(p model.Preview) error                          { m.saved = append(m.saved, p); return nil }

const address = "127.0.0.1:8085"
const token = "test-local-session"

func request(h http.Handler, path, body string, auth bool) *httptest.ResponseRecorder {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "http://"+address+"/ui/v1/"+path, strings.NewReader(body))
	if auth {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Origin", "http://"+address)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestLocalViewAndProposalBoundary(t *testing.T) {
	db := &memory{state: model.State{Freshness: "FRESH", SnapshotDigest: "d", Snapshot: &model.Snapshot{
		SnapshotID: "x", Completeness: "COMPLETE", ExpiresAt: time.Now().Add(time.Hour),
		Assignments: []model.Assignment{},
		Hosts:       []model.Host{{ID: "host", BootID: "b", Status: "ONLINE", EntitiesState: "COMPLETE"}},
		Policies:    []model.Policy{{ID: "p", Owner: "API", Effect: "OBSERVE", Version: "7"}},
	}}}
	h := console.Handler(db, address, token, console.Grants{})
	const proposal = `{"snapshotDigest":"d","policyId":"p","targetKind":"HOST","targetId":"host"}`
	for _, tc := range []struct {
		path, body string
		auth       bool
		code       int
	}{
		{"state", "", false, 401}, {"login", `{"token":"wrong"}`, false, 401}, {"login", `{"token":"test-local-session"}`, false, 204}, {"state", "", true, 200},
		{"state?tenantId=other", "", true, 400}, {"state?snapshotId=a&snapshotId=b", "", true, 400},
		{"preview", proposal, true, 200}, {"proposals", proposal, true, 403}, {"export?snapshotId=x", "", true, 403},
		{"proposals", `{"policyId":"p","policyId":"q"}`, true, 400},
	} {
		w := request(h, tc.path, tc.body, tc.auth)
		if w.Code != tc.code || strings.Contains(w.Body.String(), token) || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
	}
	if len(db.saved) != 0 {
		t.Fatal("preview mutated ledger")
	}
	h = console.Handler(db, address, token, console.Grants{Host: true})
	w := request(h, "proposals", proposal, true)
	if w.Code != 200 || len(db.saved) != 1 || db.saved[0].ActivationAuthorized {
		t.Fatalf("draft: %d %s", w.Code, w.Body)
	}
	db.state.SnapshotDigest = "changed"
	if w = request(h, "proposals", proposal, true); w.Code != 409 || len(db.saved) != 1 {
		t.Fatal("accepted obsolete preview")
	}
	for _, origin := range []string{"http://127.0.0.1:9999", "https://invalid.example"} {
		r := httptest.NewRequest("GET", "http://"+address+"/ui/v1/state", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != 403 {
			t.Fatalf("foreign origin: %d", out.Code)
		}
	}
}

func TestExportReferencesExactConsumers(t *testing.T) {
	db := &memory{state: model.State{SnapshotDigest: "d", Snapshot: &model.Snapshot{
		SnapshotID: "s1", Hosts: []model.Host{{ID: "h", Name: "linux"}},
		Entities: []model.Entity{{ID: "e", Name: "parser"}, {ID: "f", Name: "runner"}},
		Software: []model.Software{{ID: "a", HostID: "h", Name: "lib", Version: "1:2-3"}, {ID: "b", HostID: "h", Name: "other"}},
		Usages:   []model.Usage{{EntityID: "e", SoftwareID: "a", Kind: "LOADED", Version: "1:1-1"}, {EntityID: "f", SoftwareID: "a", Kind: "LOADED", Version: "1:2-3"}},
	}}}
	h := console.Handler(db, address, token, console.Grants{Export: true})
	for _, q := range []string{"version:mismatch", "PARSER", "1:1-1"} {
		w := request(h, "export?snapshotId=s1&q="+q, "", true)
		var got struct {
			Results []struct {
				Software  model.Software
				Consumers []struct {
					Usage  model.Usage
					Entity model.Entity
				}
			}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Results) != 1 || got.Results[0].Software.ID != "a" || len(got.Results[0].Consumers) != 2 || got.Results[0].Consumers[0].Entity.Name != "parser" {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body)
		}
	}
}

func TestExportIncludesUnknownHostsAndKnownEmptyConsumers(t *testing.T) {
	id := strings.Repeat("x", 512)
	db := &memory{state: model.State{Snapshot: &model.Snapshot{
		SnapshotID: id,
		Hosts:      []model.Host{{ID: "a", SoftwareState: "COMPLETE", UsagesState: "COMPLETE"}, {ID: "b", SoftwareState: "DENIED", Gaps: []string{"inventory permission"}}},
		Software:   []model.Software{{ID: "known", HostID: "a"}}, Usages: []model.Usage{},
	}}}
	h := console.Handler(db, address, token, console.Grants{Export: true})
	for _, q := range []string{"", "inventory", "denied"} {
		w := request(h, "export?snapshotId="+id+"&q="+q, "", true)
		var got struct {
			Hosts   []model.Host
			Results []struct{ Consumers []any }
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Hosts) == 0 || got.Hosts[len(got.Hosts)-1].SoftwareState != "DENIED" {
			t.Errorf("missing unknown host for %q", q)
		}
		if q == "" && (len(got.Results) != 1 || got.Results[0].Consumers == nil) {
			t.Error("confirmed empty consumers lost")
		}
	}
	if request(h, "export?snapshotId="+id+"x", "", true).Code != 400 {
		t.Fatal("oversize query")
	}
}
