package operator

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchRolloverAndLoss(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lifetime   time.Duration
		failReopen bool
		wantLoss   bool
	}{
		{name: "requested rollover", lifetime: time.Second},
		{name: "unexpected EOF", wantLoss: true},
		{name: "reconnect unavailable", lifetime: time.Second, failReopen: true, wantLoss: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var watches atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") != "true" {
					fmt.Fprintln(w, `{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeploymentList","metadata":{"resourceVersion":"listed"},"items":[{"apiVersion":"vetomesh.security.example/v1alpha1","kind":"MitigationDeployment","metadata":{"name":"audit","namespace":"apps","uid":"uid-1","resourceVersion":"listed","generation":1},"spec":{"ownerMode":"API"}}]}`)
					return
				}
				q := r.URL.Query()
				if q.Get("timeoutSeconds") != "1" {
					t.Errorf("unexpected timeout: %s", q.Get("timeoutSeconds"))
				}
				if watches.Add(1) == 1 {
					fmt.Fprintln(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"bookmarked"}}}`)
					w.(http.Flusher).Flush()
					select {
					case <-time.After(tc.lifetime):
					case <-r.Context().Done():
					}
					return
				}
				if q.Get("resourceVersion") != "bookmarked" {
					t.Errorf("reconnected with %q", q.Get("resourceVersion"))
				}
				if tc.failReopen {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer server.Close()
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca")
			token := filepath.Join(dir, "token")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(token, []byte("qa-token"), 0600); err != nil {
				t.Fatal(err)
			}
			client, err := NewKubernetesIntent(server.URL, "apps", "audit", ca, token)
			if err != nil {
				t.Fatal(err)
			}
			client.watchSeconds = 1
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var samples int
			var lost bool
			if err := client.Run(ctx, func(ctx context.Context, read IntentRead) error {
				if read.Deployment != nil {
					samples++
					if samples == 2 {
						cancel()
					}
				} else if read.Reason == "intent_source_unavailable" {
					lost = true
					if tc.failReopen && watches.Load() >= 2 {
						cancel()
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			wantSamples := 2
			if tc.failReopen {
				wantSamples = 1
			}
			if lost != tc.wantLoss || watches.Load() != 2 || samples != wantSamples {
				t.Fatalf("loss=%t, watches=%d, samples=%d", lost, watches.Load(), samples)
			}
		})
	}
}
