package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func testVectorDelivery(t *testing.T, dir, storeID, eventID string, want []byte, run func(string) ([]byte, error)) {
	t.Helper()
	identity := newTestClientCertificate(t)
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	var requests, status atomic.Int32
	var invalidBody atomic.Bool
	status.Store(202)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, want) || r.Method != "POST" || r.URL.Path != "/v1/events" ||
			r.Header.Get("Content-Type") != "application/json" || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, leaf.Raw) {
			t.Error("Vector received a different request, mapped event or client identity")
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(int(status.Load()))
		if invalidBody.Load() {
			_, _ = io.WriteString(w, "unconfirmed")
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	ca, _ := saveTLSFiles(t, dir, "vector-server", server.TLS.Certificates[0])
	cert, key := saveTLSFiles(t, dir, "vector-client", identity)
	config := vectorDestination{StoreID: storeID, TenantID: "tenant-a", ProfileID: "qa-ecs", Endpoint: server.URL + "/v1/events", CAFile: ca, CertFile: cert, KeyFile: key}
	attempt := func(d vectorDestination, ok bool) {
		t.Helper()
		path := filepath.Join(dir, "vector.json")
		data, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := run(path)
		if !ok {
			if err == nil || len(out) != 0 {
				t.Fatal("unconfirmed delivery returned a favorable result")
			}
			return
		}
		var report map[string]string
		if err != nil || json.Unmarshal(out, &report) != nil || len(report) != 3 || report["stage"] != "VECTOR_ACCEPTED" ||
			report["eventID"] != eventID || report["profileID"] != d.ProfileID {
			t.Fatalf("unexpected Vector acceptance %q: %v", out, err)
		}
	}
	foreign := config
	foreign.TenantID = "tenant-b"
	attempt(foreign, false)
	if requests.Load() != 0 {
		t.Fatal("sent a record to a destination enrolled for another tenant")
	}
	attempt(config, true)
	for _, code := range []int32{200, 307, 503} {
		status.Store(code)
		attempt(config, false)
	}
	status.Store(202)
	invalidBody.Store(true)
	attempt(config, false)
	if requests.Load() != 5 {
		t.Fatal("redirect or unexpected network retry")
	}
	var disclosed atomic.Bool
	oneWay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		disclosed.Store(true)
		w.WriteHeader(202)
	}))
	defer oneWay.Close()
	config.Endpoint = oneWay.URL + "/v1/events"
	config.CAFile, _ = saveTLSFiles(t, dir, "one-way-server", oneWay.TLS.Certificates[0])
	attempt(config, false)
	if disclosed.Load() {
		t.Fatal("sent event to a server that did not request the enrolled client certificate")
	}
}
