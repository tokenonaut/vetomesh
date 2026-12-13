package telemetry_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// BenchmarkCollectorDurablePaths measures real local storage and authenticated
// HTTP separately. Run with a fixed iteration count on an isolated filesystem.
func BenchmarkCollectorDurablePaths(b *testing.B) {
	for _, mode := range []string{"plain", "readable"} {
		for _, path := range []string{"commit", "HTTPS"} {
			b.Run(mode+"/"+path, func(b *testing.B) {
				destination := privateSpoolDir(b)
				const sinkID = "benchmark-sink"
				if err := collector.Initialize(destination, sinkID); err != nil {
					b.Fatal(err)
				}
				if mode == "readable" {
					if err := collector.EnableReexport(destination, sinkID); err != nil {
						b.Fatal(err)
					}
				}
				store, err := collector.Open(destination, sinkID)
				if err != nil {
					b.Fatal(err)
				}
				defer store.Close()
				cfg := testSpoolConfig()
				cfg.DestinationID, cfg.Boundary, cfg.MaxRecords, cfg.MaxBytes = sinkID, telemetry.FinalDestinationCommit, b.N, 4<<30
				events := make([]telemetry.Envelope, b.N)
				body := bytes.Repeat([]byte{0xaa}, 1024)
				for i := range events {
					events[i] = envelope(b, cfg.Stream, uint64(i+1), body)
				}
				if path == "commit" {
					b.ResetTimer()
					start := time.Now()
					for _, e := range events {
						proof, err := store.Commit(b.Context(), e)
						if err != nil || proof.EventID != e.ID() || proof.Digest != e.Digest() {
							b.Fatalf("unverified commit: %v", err)
						}
					}
					b.StopTimer()
					b.ReportMetric(float64(b.N)/time.Since(start).Seconds(), "events/s")
					return
				}
				spoolDir := privateSpoolDir(b)
				if err := telemetry.InitializeSpool(spoolDir, cfg); err != nil {
					b.Fatal(err)
				}
				spool, err := telemetry.OpenSpool(spoolDir, cfg)
				if err != nil {
					b.Fatal(err)
				}
				defer spool.Close()
				for start := 0; start < len(events); start += telemetry.MaxSpoolBatch {
					end := min(start+telemetry.MaxSpoolBatch, len(events))
					if _, err := spool.AppendBatch(events[start:end]); err != nil {
						b.Fatal(err)
					}
				}
				client, closeClient := benchmarkCollectorClient(b, store, cfg, false, nil)
				defer closeClient()
				start := time.Now()
				b.ResetTimer()
				for verified := 0; verified < b.N; {
					res, err := spool.Deliver(b.Context(), client, 128)
					if err != nil || res.Verified == 0 || int(res.Checkpoint) != verified+res.Verified {
						b.Fatalf("unexpected receipt: %+v %v", res, err)
					}
					verified += res.Verified
				}
				b.StopTimer()
				b.ReportMetric(float64(b.N)/time.Since(start).Seconds(), "events/s")
				for _, e := range events {
					got, proof, err := store.Read(e.ID())
					if err != nil || got.Digest() != e.Digest() || proof.EventID != e.ID() {
						b.Fatalf("missing accepted source: %s %v", e.ID(), err)
					}
				}
			})
		}
	}
}

type testCollectorIdentity struct {
	leaf              *x509.Certificate
	certFile, keyFile string
}

func benchmarkCollectorClient(t testing.TB, store telemetry.Store, cfg telemetry.SpoolConfig, batch bool, wrap func(http.Handler) http.Handler) (*telemetry.CollectorClient, func()) {
	t.Helper()
	leaf, cert, key := spoolClientTLS(t, 6)
	return enrolledCollectorTestClient(t, store, cfg, batch, testCollectorIdentity{leaf, cert, key}, wrap)
}

func enrolledCollectorTestClient(t testing.TB, store telemetry.Store, cfg telemetry.SpoolConfig, batch bool, identity testCollectorIdentity, wrap func(http.Handler) http.Handler) (*telemetry.CollectorClient, func()) {
	t.Helper()
	c, err := telemetry.NewCollector(store, cfg.Boundary, cfg.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(identity.leaf.Raw)
	handler, err := collector.NewReceiver(c, []collector.Enrollment{{LeafSHA256: hex.EncodeToString(hash[:]), Stream: cfg.Stream}})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(identity.leaf)
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	ca := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		server.Close()
		t.Fatal(err)
	}
	client, err := telemetry.NewCollectorClient(telemetry.CollectorDestination{ID: cfg.DestinationID, Stream: cfg.Stream,
		Boundary: cfg.Boundary, Origin: server.URL, CAFile: ca, CertFile: identity.certFile, KeyFile: identity.keyFile, Batch: batch})
	if err != nil {
		server.Close()
		t.Fatal(fmt.Errorf("open collector client: %w", err))
	}
	return client, func() {
		client.Close()
		server.Close()
	}
}
