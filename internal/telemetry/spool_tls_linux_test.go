package telemetry_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestEnrolledSpoolDeliversToRealCollector(t *testing.T) {
	cfg := testSpoolConfig()
	cfg.Boundary = telemetry.FinalDestinationCommit
	dir := privateSpoolDir(t)
	if err := telemetry.InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	first := envelope(t, cfg.Stream, 1, []byte{0xff, 0, 'a'})
	second := envelope(t, cfg.Stream, 2, []byte(" native source record\n"))
	if _, err := s.AppendBatch([]telemetry.Envelope{first, second}); err != nil {
		t.Fatal(err)
	}
	sinkDir := privateSpoolDir(t)
	if err := collector.Initialize(sinkDir, cfg.DestinationID); err != nil {
		t.Fatal(err)
	}
	store, err := collector.Open(sinkDir, cfg.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sink, err := telemetry.NewCollector(store, cfg.Boundary, cfg.DestinationID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, cert, key := spoolClientTLS(t, 1)
	otherLeaf, otherCert, otherKey := spoolClientTLS(t, 2)
	other := cfg.Stream
	other.TenantID = "elsewhere"
	sha, otherSHA := sha256.Sum256(leaf.Raw), sha256.Sum256(otherLeaf.Raw)
	handler, err := collector.NewReceiver(sink, []collector.Enrollment{
		{LeafSHA256: hex.EncodeToString(sha[:]), Stream: cfg.Stream},
		{LeafSHA256: hex.EncodeToString(otherSHA[:]), Stream: other},
	})
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	var mode atomic.Value
	mode.Store("lost")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		current := mode.Load().(string)
		if current == "" || !strings.HasSuffix(r.URL.Path, "/2") {
			handler.ServeHTTP(w, r)
			return
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		if response.Code != http.StatusOK {
			w.WriteHeader(response.Code)
			return
		}
		if current == "lost" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
			} else {
				conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if current == "duplicate" {
			_, _ = w.Write(bytes.Replace(response.Body.Bytes(), []byte(`"fact":`), []byte(`"fact":"RECEIVED_DURABLY","fact":`), 1))
			return
		}
		var fields map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fields[current] = "incorrect value"
		_ = json.NewEncoder(w).Encode(fields)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	pool.AddCert(otherLeaf)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	dest := telemetry.CollectorDestination{ID: cfg.DestinationID, Stream: cfg.Stream, Boundary: cfg.Boundary,
		Origin: server.URL, CAFile: ca, CertFile: cert, KeyFile: key}
	client, err := telemetry.NewCollectorClient(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, change := range []func(*telemetry.CollectorDestination){
		func(d *telemetry.CollectorDestination) { d.Stream = other },
		func(d *telemetry.CollectorDestination) { d.ID = "other-sink" },
		func(d *telemetry.CollectorDestination) { d.Boundary = telemetry.LocalWALFsync },
	} {
		wrong := dest
		change(&wrong)
		c, err := telemetry.NewCollectorClient(wrong)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Deliver(t.Context(), c, 2)
		c.Close()
		if !errors.Is(err, telemetry.ErrSpoolDestination) || requests.Load() != 0 {
			t.Fatalf("mismatched destination reached the wire: %v", err)
		}
	}
	wrong := dest
	wrong.CertFile, wrong.KeyFile = otherCert, otherKey
	foreign, err := telemetry.NewCollectorClient(wrong)
	if err != nil {
		t.Fatal(err)
	}
	mode.Store("")
	result, err := s.Deliver(t.Context(), foreign, 2)
	foreign.Close()
	if err == nil || result.Verified != 0 || result.Checkpoint != 0 || requests.Load() != 1 {
		t.Fatalf("client enrolled for another tenant received a receipt: %+v %v", result, err)
	}

	mode.Store("lost")
	result, err = s.Deliver(t.Context(), client, 2)
	if err == nil || result.Attempted != 2 || result.Verified != 1 || result.Checkpoint != 1 ||
		result.Receipt == nil || result.Receipt.EventID != first.ID() {
		t.Fatalf("unanswered request advanced the verified prefix: %+v %v", result, err)
	}
	_, lostProof, err := store.Read(second.ID())
	if err != nil || lostProof.AckID == "" {
		t.Fatalf("receiver did not commit the unanswered record: %v", err)
	}
	if pruned, err := s.PruneAcknowledged(); err != nil || pruned != 0 {
		t.Fatalf("unacknowledged segment could be pruned: %d %v", pruned, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	last, err := s.LastReceipt()
	if err != nil || last == nil || result.Receipt == nil || *last != *result.Receipt {
		t.Fatalf("reopened checkpoint lost its receipt: %+v %v", last, err)
	}
	last.AckID = "changed"
	if again, err := s.LastReceipt(); err != nil || again == nil || again.AckID != result.Receipt.AckID {
		t.Fatalf("caller changed the stored receipt: %+v %v", again, err)
	}
	for _, field := range []string{"eventID", "digest", "nativeSHA256", "fact", "boundary", "boundaryID", "ackID", "committedAt", "duplicate"} {
		mode.Store(field)
		// The receipt ID assertion below also checks that the original commit was retained.
		result, err = s.Deliver(t.Context(), client, 2)
		if !errors.Is(err, telemetry.ErrBadCommitProof) || result.Checkpoint != 1 || result.Verified != 0 ||
			result.Receipt == nil || result.Receipt.EventID != first.ID() {
			t.Fatalf("%s advanced the prior checkpoint: %+v %v", field, result, err)
		}
	}
	mode.Store("")
	result, err = s.Deliver(t.Context(), client, 2)
	loaded, proof, readErr := store.Read(second.ID())
	if err != nil || readErr != nil || result.Attempted != 1 || result.Verified != 1 || result.Checkpoint != 2 ||
		result.Receipt == nil || result.Receipt.EventID != second.ID() || result.Receipt.AckID != proof.AckID || proof.AckID != lostProof.AckID || !proof.CommittedAt.Equal(lostProof.CommittedAt) ||
		!bytes.Equal(loaded.Source().Native, second.Source().Native) || loaded.ProcessID() != second.ProcessID() ||
		loaded.Source().Fact != telemetry.DenyReturned {
		t.Fatalf("retry changed source, receipt, or checkpoint: %+v %v %v", result, err, readErr)
	}
	if stats, err := s.Stats(); err != nil || stats.Retained != 2 {
		t.Fatalf("checkpoint implicitly pruned records: %+v %v", stats, err)
	}
	if pruned, err := s.PruneAcknowledged(); err != nil || pruned != 2 {
		t.Fatalf("administrator retention operation did not reclaim the segment: %d %v", pruned, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(second); !errors.Is(err, telemetry.ErrSpoolRetired) {
		t.Fatalf("retired source replay was re-admitted: %v", err)
	}
	if _, err := s.Replay(1); !errors.Is(err, telemetry.ErrSpoolRetired) {
		t.Fatalf("retired log position remained readable: %v", err)
	}
	if p, err := s.Append(envelope(t, cfg.Stream, 3, []byte("after retention"))); err != nil || p != 3 {
		t.Fatalf("retention reused a position: %d %v", p, err)
	}
}

func TestSpoolRejectsTrustedServerWithoutClientCertificateRequest(t *testing.T) {
	cfg := testSpoolConfig()
	dir := privateSpoolDir(t)
	if err := telemetry.InitializeSpool(dir, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := telemetry.OpenSpool(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	item := envelope(t, cfg.Stream, 1, []byte("undelivered private fixture"))
	if _, err := s.Append(item); err != nil {
		t.Fatal(err)
	}
	digest, native := item.Digest(), sha256.Sum256(item.Source().Native)
	receipt := telemetry.DeliveryReceipt{EventID: item.ID(), Fact: telemetry.ReceivedDurably, Boundary: cfg.Boundary,
		BoundaryID: cfg.DestinationID, AckID: "apparent-receipt", CommittedAt: time.Now().UTC(),
		NativeSHA256: hex.EncodeToString(native[:]), Digest: hex.EncodeToString(digest[:])}
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	_, cert, key := spoolClientTLS(t, 3)
	client, err := telemetry.NewCollectorClient(telemetry.CollectorDestination{ID: cfg.DestinationID, Stream: cfg.Stream,
		Boundary: cfg.Boundary, Origin: server.URL, CAFile: ca, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for range 2 {
		res, err := s.Deliver(t.Context(), client, 1)
		if err == nil || res.Checkpoint != 0 || res.Verified != 0 || requests.Load() != 0 {
			t.Fatalf("one-way TLS carried private HTTP bytes: %+v, requests=%d, error=%v", res, requests.Load(), err)
		}
	}
	stats, err := s.Stats()
	if err != nil || stats.Acknowledged != 0 || stats.Retained != 1 {
		t.Fatalf("one-way TLS modified the spool checkpoint: %+v %v", stats, err)
	}
}

func spoolClientTLS(t testing.TB, serial int64) (*x509.Certificate, string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	for path, pemBlock := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: raw},
		keyPath:  {Type: "PRIVATE KEY", Bytes: private},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(pemBlock), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return leaf, certPath, keyPath
}
