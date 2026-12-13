package console_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestHistoryCursorSurvivesNewReports(t *testing.T) {
	db := &memory{}
	for _, rev := range []int64{1, 5, 11, 22} {
		db.state.History = append(db.state.History, model.Summary{Revision: rev})
	}
	h := console.Handler(db, address, token, console.Grants{})
	if request(h, "history", "", false).Code != 401 {
		t.Fatal("missing viewer check")
	}
	for _, q := range []string{"limit=0", "limit=101", "before=9007199254740992", "before=0", "limit=3&limit=1", "q=test", "before=-1"} {
		if request(h, "history?"+q, "", true).Code != 400 {
			t.Errorf("accepted %q", q)
		}
	}
	check := func(path string, first, last, next int64) {
		t.Helper()
		w := request(h, path, "", true)
		var page struct {
			History    []model.Summary
			NextBefore int64
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.History) != 2 || page.History[0].Revision != first || page.History[1].Revision != last || page.NextBefore != next {
			t.Errorf("%s returned %d %s", path, w.Code, w.Body)
		}
	}
	check("history?limit=2", 22, 11, 11)
	db.state.History = append(db.state.History, model.Summary{Revision: 30})
	check("history?limit=2&before=11", 5, 1, 0)
	r := httptest.NewRequest("GET", "http://"+address+"/ui/v1/state", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-VetoMesh-History-Limit", "2")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var state struct {
		History    []model.Summary
		NextBefore int64
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil || len(state.History) != 2 || state.NextBefore != 22 || state.History[1].Revision != 30 {
		t.Fatal(w.Body)
	}
}
