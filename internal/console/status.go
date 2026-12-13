package console

import (
	"net/http"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

const (
	statusRoute     = "GET /ui/v1/status"
	checkpointRoute = "GET /ui/v1/checkpoint"
)

type statusReader interface {
	Status() (model.StreamStatus, error)
}

type checkpointReader interface {
	SourceKeyID() string
	Checkpoint() (model.Checkpoint, error)
}

func status(w http.ResponseWriter, db Ledger) {
	if reader, ok := db.(statusReader); ok {
		if result, err := reader.Status(); err == nil {
			reply(w, 200, result)
			return
		}
	}
	reject(w, 503, "Stream status unavailable")
}

func checkpoint(w http.ResponseWriter, db Ledger) {
	if reader, ok := db.(checkpointReader); ok {
		if reader.SourceKeyID() == "" {
			reject(w, 409, "Checkpoint requires a signed ledger")
			return
		}
		if result, err := reader.Checkpoint(); err == nil {
			reply(w, 200, result)
			return
		}
	}
	reject(w, 503, "Checkpoint unavailable")
}
