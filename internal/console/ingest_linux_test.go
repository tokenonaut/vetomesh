package console_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console"
	"github.com/tokenonaut/vetomesh/internal/console/ledger"
)

type pendingCommit struct {
	memory
	pin     string
	entered chan struct{}
	release chan struct{}
}

func (p *pendingCommit) SourceKeyID() string { return p.pin }
func (p *pendingCommit) ImportSigned([]byte, []byte, time.Time) error {
	close(p.entered)
	<-p.release
	return errors.New("private storage diagnostic")
}

func publish(h http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/ingest/v1/snapshots", strings.NewReader(body))
	r.Host = address
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-VetoMesh-Signature", strings.Repeat("12", 64))
	r.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPublicationIsBoundedAndNeverAcknowledgesStorageFailure(t *testing.T) {
	db := &pendingCommit{entered: make(chan struct{}), release: make(chan struct{})}
	h := console.SourceHandler(db, address, token, console.Grants{})
	if w := publish(h, "{}"); w.Code != 403 {
		t.Fatalf("unconfigured listener: %d", w.Code)
	}
	db.pin = "configured"
	h = console.SourceHandler(db, address, token, console.Grants{})
	if w := publish(h, strings.Repeat(" ", ledger.MaxImportBytes+1)); w.Code != 413 {
		t.Fatalf("streamed body: %d", w.Code)
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- publish(h, "{}") }()
	select {
	case <-db.entered:
	case <-time.After(5 * time.Second):
		close(db.release)
		t.Fatal("commit did not start")
	}
	if w := publish(h, "{}"); w.Code != 429 {
		t.Errorf("concurrent publication: %d", w.Code)
	}
	close(db.release)
	w := <-first
	if w.Code != 503 || strings.Contains(w.Body.String(), "private storage diagnostic") {
		t.Errorf("storage failure exposed or acknowledged: %d %s", w.Code, w.Body)
	}
}
