package collector_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestReceiptReaderServesOnlyExactPublishedCommit(t *testing.T) {
	for _, format := range []string{"files", "compact"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			const id = "receiver"
			limits := collector.CompactLimits{MaxRecords: 4, MaxBytes: 4 << 20}
			type ledger interface {
				telemetry.Store
				collector.ReceiptLookup
				Close() error
			}
			open := func() ledger {
				t.Helper()
				var store ledger
				var err error
				if format == "compact" {
					store, err = collector.OpenCompact(dir, id, limits)
				} else {
					store, err = collector.Open(dir, id)
				}
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			initialize := func() error {
				if format == "compact" {
					return collector.InitializeCompact(dir, id, limits)
				}
				return collector.Initialize(dir, id)
			}
			if err := initialize(); err != nil {
				t.Fatal(err)
			}
			publisher, producerLeaf := clientKey(t)
			reader, readerLeaf := clientKey(t)
			foreign, foreignLeaf := clientKey(t)
			cas := x509.NewCertPool()
			for _, cert := range []*x509.Certificate{producerLeaf, readerLeaf, foreignLeaf} {
				cas.AddCert(cert)
			}
			stream := telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}
			producers := []collector.Enrollment{{LeafSHA256: fmt.Sprintf("%x", sha256.Sum256(producerLeaf.Raw)), Stream: stream}}
			readers := []collector.ReceiptEnrollment{{LeafSHA256: fmt.Sprintf("%x", sha256.Sum256(readerLeaf.Raw)), DestinationID: id, Stream: stream}}
			listen := func(store ledger) *httptest.Server {
				t.Helper()
				c, err := telemetry.NewCollector(store, telemetry.FinalDestinationCommit, id)
				if err != nil {
					t.Fatal(err)
				}
				handler, err := collector.NewReceiverWithReadback(c, producers, store, id, readers)
				if err != nil {
					t.Fatal(err)
				}
				server := httptest.NewUnstartedServer(handler)
				server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas, MinVersion: tls.VersionTLS13}
				server.StartTLS()
				t.Cleanup(server.Close)
				return server
			}
			store := open()
			t.Cleanup(func() { _ = store.Close() })
			server := listen(store)
			request := func(client tls.Certificate, method, path string, body []byte, want int) []byte {
				t.Helper()
				transport := server.Client().Transport.(*http.Transport).Clone()
				transport.TLSClientConfig.Certificates = []tls.Certificate{client}
				defer transport.CloseIdleConnections()
				req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if method == http.MethodPost {
					req.Header.Set("Content-Type", "application/octet-stream")
					req.Header.Set("X-VetoMesh-Fact", "MATCHED")
				}
				res, err := (&http.Client{Transport: transport}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				raw, err := io.ReadAll(res.Body)
				if err != nil || res.StatusCode != want {
					t.Fatalf("%s %s: got HTTP %d (%v); want %d", method, path, res.StatusCode, err, want)
				}
				if res.StatusCode != http.StatusOK && len(raw) != 0 {
					t.Fatalf("unsuccessful request leaked %d bytes", len(raw))
				}
				if strings.HasPrefix(path, "/v1/receipts/") && res.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("lookup response can be cached")
				}
				return raw
			}
			const parts = "tenant/cluster/node/boot/agent/1/"
			ingest := "/v1/events/" + parts
			lookup := "/v1/receipts/" + parts
			payload := []byte{0, 0xff, 10, 'x'}
			request(reader, "GET", lookup+"1", nil, http.StatusNotFound)
			request(reader, "POST", ingest+"1", payload, http.StatusForbidden)
			request(reader, "POST", lookup+"1", payload, http.StatusMethodNotAllowed)
			request(publisher, "GET", lookup+"1", nil, http.StatusForbidden)
			request(foreign, "GET", lookup+"1", nil, http.StatusForbidden)
			request(reader, "GET", "/v1/receipts/other/cluster/node/boot/agent/1/1", nil, http.StatusForbidden)
			request(reader, "GET", lookup+"01", nil, http.StatusBadRequest)
			request(reader, "GET", lookup+"1?limit=1", nil, http.StatusBadRequest)
			request(reader, "GET", lookup+"1", []byte("body"), http.StatusBadRequest)
			request(reader, "GET", lookup+"%31", nil, http.StatusBadRequest)

			original := request(publisher, "POST", ingest+"1", payload, http.StatusOK)
			var receipt telemetry.DeliveryReceipt
			if err := json.Unmarshal(original, &receipt); err != nil || receipt.NativeSHA256 != fmt.Sprintf("%x", sha256.Sum256(payload)) {
				t.Fatalf("unexpected original receipt: %+v %v", receipt, err)
			}
			snapshot := directoryBytes(t, dir)
			if readback := request(reader, "GET", lookup+"1", nil, http.StatusOK); !bytes.Equal(readback, original) {
				t.Fatal("lookup changed the exact published receipt or returned extra fields")
			}
			request(reader, "GET", lookup+"2", nil, http.StatusNotFound)
			if !reflect.DeepEqual(snapshot, directoryBytes(t, dir)) {
				t.Fatal("readback changed persisted records or storage metadata")
			}
			record := receipt.EventID + ".event"
			if format == "compact" {
				record = "collector.compact"
			}
			corrupt := bytes.Clone(snapshot[record])
			corrupt[len(corrupt)-1] ^= 0xff
			path := filepath.Join(dir, record)
			if err := os.WriteFile(path, corrupt, 0600); err != nil {
				t.Fatal(err)
			}
			request(reader, "GET", lookup+"1", nil, http.StatusServiceUnavailable)
			if err := os.WriteFile(path, snapshot[record], 0600); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(dir, ".collector-pending"), []byte("interrupted"), 0600); err != nil {
				t.Fatal(err)
			}
			request(publisher, "POST", ingest+"2", payload, http.StatusServiceUnavailable)
			for _, sequence := range []string{"1", "2"} {
				request(reader, "GET", lookup+sequence, nil, http.StatusServiceUnavailable)
			}
			server.Close()
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store = open()
			server = listen(store)
			if readback := request(reader, "GET", lookup+"1", nil, http.StatusOK); !bytes.Equal(readback, original) {
				t.Fatal("recovered readback changed original receipt")
			}
			request(reader, "GET", lookup+"2", nil, http.StatusNotFound)
		})
	}
}

func directoryBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	data := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		data[name], err = os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
	}
	return data
}
