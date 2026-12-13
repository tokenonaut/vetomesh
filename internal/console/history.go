package console

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type historyPager interface {
	History(before int64, limit int) (model.HistoryPage, error)
}

func positive(value string, max int64) (int64, error) {
	n, err := strconv.ParseUint(value, 10, 53)
	if err != nil || n == 0 || n > uint64(max) {
		return 0, errors.New("invalid page parameter")
	}
	return int64(n), nil
}

func history(w http.ResponseWriter, db Ledger, query url.Values) {
	var before int64
	limit := int64(50)
	var err error
	for k, v := range query {
		if len(v) != 1 {
			reject(w, 400, "Duplicate page parameter")
			return
		}
		switch k {
		case "before":
			before, err = positive(v[0], 1<<53-1)
		case "limit":
			limit, err = positive(v[0], 100)
		default:
			reject(w, 400, "Unknown page parameter")
			return
		}
		if err != nil {
			reject(w, 400, "Invalid page parameter")
			return
		}
	}
	var page model.HistoryPage
	if pager, ok := db.(historyPager); ok {
		page, err = pager.History(before, int(limit))
	} else {
		var state model.State
		state, err = db.State("", time.Now().UTC())
		if err == nil {
			page = model.Page(state.History, before, int(limit))
		}
	}
	if err != nil {
		reject(w, 503, "History unavailable")
		return
	}
	reply(w, 200, page)
}

// The original API returns all summaries. The viewer opts into a bounded
// initial page while keeping the selected snapshot and the latest gap visible.
func historyLimit(r *http.Request) (int, error) {
	values := r.Header.Values("X-VetoMesh-History-Limit")
	if len(values) == 0 {
		return 0, nil
	}
	limit, err := positive(values[0], 100)
	if err != nil || len(values) != 1 {
		return 0, errors.New("invalid history limit")
	}
	return int(limit), nil
}

type windowReader interface {
	StateWindow(id string, now time.Time, limit int) (model.State, error)
}

func replyState(w http.ResponseWriter, limit int, state model.State) {
	if limit == 0 {
		reply(w, 200, state)
		return
	}
	var cursor int64
	if len(state.History) > limit {
		state.History = state.History[len(state.History)-limit:]
		cursor = state.History[0].Revision
	}
	reply(w, 200, struct {
		model.State
		NextBefore int64 `json:"nextBefore"`
	}{state, cursor})
}
