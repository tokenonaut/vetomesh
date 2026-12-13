package console_test

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/console"
	"github.com/tokenonaut/vetomesh/internal/console/model"
)

type streamLedger struct {
	memory
	key string
	err error
}

func (s *streamLedger) Status() (model.StreamStatus, error) {
	return model.StreamStatus{Storage: "FILE", Signed: s.key != "", Revision: 7, CompleteRevision: 3,
		Freshness: "PARTIAL", CompleteFreshness: "STALE"}, s.err
}

func (s *streamLedger) SourceKeyID() string { return s.key }

func (s *streamLedger) Checkpoint() (model.Checkpoint, error) {
	return model.Checkpoint{Version: "vetomesh.console.checkpoint.v1", ScopeDigest: "scope", SourceKeyID: s.key,
		ReportCount: 2, Revision: 7, CompleteRevision: 3, ChainDigest: "chain", DraftCount: 1, DraftDigest: "draft"}, s.err
}

func TestViewerStreamMetadata(t *testing.T) {
	db := &streamLedger{key: "key"}
	db.state.Snapshot = &model.Snapshot{TenantID: "private-tenant", SnapshotID: "private-row"}
	h := console.Handler(db, address, token, console.Grants{})
	for path, want := range map[string]string{
		"status":     `{"storage":"FILE","signed":true,"revision":7,"completeRevision":3,"freshness":"PARTIAL","completeFreshness":"STALE"}`,
		"checkpoint": `{"version":"vetomesh.console.checkpoint.v1","scopeDigest":"scope","sourceKeyId":"key","reportCount":2,"revision":7,"completeRevision":3,"chainDigest":"chain","draftCount":1,"draftDigest":"draft"}`,
	} {
		w := request(h, path, "", true)
		if w.Code != 200 || strings.TrimSuffix(w.Body.String(), "\n") != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		if request(h, path, "", false).Code != 401 {
			t.Errorf("%s: missing viewer check", path)
		}
		if request(h, path, "{}", true).Code != 405 {
			t.Errorf("%s: accepted POST", path)
		}
		for _, query := range []string{"?", "?&", "?snapshotId=older", "?tenantId=other", "?%"} {
			if request(h, path+query, "", true).Code != 400 {
				t.Errorf("%s: accepted %s", path, query)
			}
		}
		for _, header := range []string{"Host", "Origin", "Authorization"} {
			r := httptest.NewRequest("GET", "http://"+address+"/ui/v1/"+path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			code := 403
			switch header {
			case "Host":
				r.Host = "other.example"
			case "Origin":
				r.Header.Set("Origin", "http://other.example")
			case "Authorization":
				r.Header.Add("Authorization", "Bearer "+token)
				code = 401
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if out.Code != code {
				t.Errorf("%s: invalid %s returned %d", path, header, out.Code)
			}
		}
	}
}

func TestStreamMetadataUnavailable(t *testing.T) {
	for _, db := range []console.Ledger{&memory{}, &streamLedger{key: "key", err: errors.New("private")}} {
		h := console.Handler(db, address, token, console.Grants{})
		for _, path := range []string{"status", "checkpoint"} {
			w := request(h, path, "", true)
			if w.Code != 503 || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "revision") {
				t.Errorf("%s: %d %s", path, w.Code, w.Body)
			}
		}
	}
	manual := console.Handler(&streamLedger{}, address, token, console.Grants{})
	if request(manual, "checkpoint", "", true).Code != 409 || request(manual, "status", "", true).Code != 200 {
		t.Fatal("manual ledger must provide status only")
	}
}
