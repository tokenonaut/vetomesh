package console

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/ledger"
)

// SourceLedger binds the viewer and the authenticated writer to one history.
type SourceLedger interface {
	Ledger
	SourceKeyID() string
	ImportSigned(raw, signature []byte, now time.Time) error
}

// SourceHandler enables publication only when the ledger pins a producer.
// One report at a time bounds memory while the ledger serializes writes.
func SourceHandler(db SourceLedger, address, token string, grants Grants) http.Handler {
	if db.SourceKeyID() == "" {
		return Handler(db, address, token, grants)
	}
	busy := make(chan struct{}, 1)
	return handler(db, address, token, grants, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			reject(w, 403, "Only the inventory producer may publish")
			return
		}
		if r.RequestURI != "/ingest/v1/snapshots" {
			reject(w, 400, "Unexpected publication URL")
			return
		}
		media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(params) != 0 || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
			reject(w, 415, "Expected unencoded application/json")
			return
		}
		values := r.Header.Values("X-VetoMesh-Signature")
		if len(values) != 1 || len(values[0]) != 2*ed25519.SignatureSize {
			reject(w, 401, "Invalid source signature")
			return
		}
		sig, err := hex.DecodeString(values[0])
		if err != nil {
			reject(w, 401, "Invalid source signature")
			return
		}
		if r.ContentLength > ledger.MaxImportBytes {
			reject(w, 413, "Snapshot too large")
			return
		}
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			reject(w, 429, "Source busy. Retry this report.")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, ledger.MaxImportBytes+1))
		if len(raw) > ledger.MaxImportBytes {
			reject(w, 413, "Snapshot too large")
			return
		}
		if err != nil || len(r.Trailer) != 0 {
			reject(w, 400, "Invalid report body")
			return
		}
		err = db.ImportSigned(raw, sig, time.Now().UTC())
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ledger.ErrSignature):
			reject(w, 401, "Invalid source signature")
		case errors.Is(err, ledger.ErrRejected):
			reject(w, 409, "Report rejected by the source ledger")
		default:
			reject(w, 503, "Commit unconfirmed. Check storage before retrying.")
		}
	}))
}
