package collector_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestOTLPBacklogAllowsIngestAndFairRetryAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(dir, "collector"); err != nil {
		t.Fatal(err)
	}
	store, err := collector.Open(dir, "collector")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	makeEvent := func(tenant string, seq uint64) telemetry.Envelope {
		t.Helper()
		event, err := telemetry.BuildEnvelope(telemetry.Observation{
			Stream:   telemetry.Stream{TenantID: tenant, ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1},
			Sequence: seq, Fact: telemetry.Matched, Native: []byte("synthetic event"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	commit := func(event telemetry.Envelope) {
		t.Helper()
		if _, err := store.Commit(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}

	a := makeEvent("allowed", 1)
	b := makeEvent("allowed", 2)
	live := makeEvent("allowed", 3)
	widen := makeEvent("widen", 1)
	excluded := makeEvent("private", 1)
	commit(a)
	commit(b)
	commit(excluded)
	commit(widen)
	for seq := uint64(2); seq <= 70; seq++ {
		commit(makeEvent("private", seq))
	}

	clientCert, leaf := clientKey(t)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(leaf)
	var mu sync.Mutex
	throttled := ""
	attempts := map[string]int{}
	firstThrottle := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := exportedEventID(r)
		mu.Lock()
		defer mu.Unlock()
		attempts[id]++
		w.Header().Set("Content-Type", "application/json")
		switch id {
		case a.ID(), b.ID():
			if throttled == "" {
				throttled = id
				firstThrottle <- id
			}
			if id == throttled {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
			}
		case live.ID(), widen.ID():
		default:
			t.Errorf("unexpected export for tenant outside the allowlist: %s", id)
			w.WriteHeader(http.StatusBadRequest)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	start := func(tenants ...string) func() {
		t.Helper()
		c, err := exporters.NewOTLPClient(server.URL+"/v1/logs", serverRoots, clientCert)
		if err != nil {
			t.Fatal(err)
		}
		worker, err := collector.NewOTLPDelivery(store, c, tenants)
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx, func(error) {}) }()
		stop := sync.OnceFunc(func() {
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("delivery stopped unexpectedly: %v", err)
			}
			_ = worker.Close()
		})
		t.Cleanup(stop)
		return stop
	}
	stop := start("allowed")
	var limited string
	select {
	case limited = <-firstThrottle:
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not deliver an eligible event")
	}
	accepted := a.ID()
	if limited == accepted {
		accepted = b.ID()
	}
	// A new commit can proceed during export of the retained backlog.
	commit(live)
	assertExportStatus(t, dir, limited, "retry")
	assertExportStatus(t, dir, accepted, "accepted")
	assertExportStatus(t, dir, live.ID(), "accepted")
	assertExportStatus(t, dir, widen.ID(), "excluded")
	assertExportStatus(t, dir, excluded.ID(), "excluded")
	assertExportStatus(t, dir, makeEvent("private", 70).ID(), "excluded")
	mu.Lock()
	if attempts[widen.ID()] != 0 {
		t.Error("record was exported before the administrator widened the allowlist")
	}
	mu.Unlock()
	stop()

	// Polling must not load a known excluded event again after restart.
	if err := os.Chmod(filepath.Join(dir, excluded.ID()+".event"), 0000); err != nil {
		t.Fatal(err)
	}
	stop = start("allowed", "widen")
	assertExportStatus(t, dir, widen.ID(), "accepted")
	// Let the worker revisit the persistent backoff through another scan.
	time.Sleep(2 * time.Second)
	stop()
	mu.Lock()
	defer mu.Unlock()
	if attempts[limited] != 1 || attempts[accepted] != 1 || attempts[live.ID()] != 1 || attempts[widen.ID()] != 1 {
		t.Fatalf("unexpected request totals after restart and allowlist change: %v", attempts)
	}
}

func exportedEventID(r *http.Request) string {
	var request struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					Attributes []struct {
						Key   string
						Value struct{ StringValue string }
					}
				}
			}
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.ResourceLogs) != 1 {
		return ""
	}
	for _, scope := range request.ResourceLogs[0].ScopeLogs {
		for _, record := range scope.LogRecords {
			for _, attribute := range record.Attributes {
				if attribute.Key == "vetomesh.event_id" {
					return attribute.Value.StringValue
				}
			}
		}
	}
	return ""
}

func assertExportStatus(t *testing.T, dir, eventID, status string) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		matches, err := filepath.Glob(filepath.Join(dir, ".otlp-*", eventID+".result"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range matches {
			data, err := os.ReadFile(path)
			if err == nil && strings.HasPrefix(string(data), status+" ") {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("event %s did not reach delivery state %s", eventID, status)
}
