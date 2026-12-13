package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestCollectorProcess(t *testing.T) {
	if os.Getenv("VETOMESH_COLLECTOR_TEST_CHILD") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append(os.Args[:1:1], os.Args[i+1:]...)
				break
			}
		}
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCLIOTLPDeliveryResumesAfterCrash(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "collector")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(state, "receiver"); err != nil {
		t.Fatal(err)
	}
	store, err := collector.Open(state, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	allowed := telemetry.Stream{TenantID: "allowed", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1}
	other := allowed
	other.TenantID = "private"
	raw := append([]byte(`{"tenantId":"private","eventId":"forged"}`+"\n"), byte(0xff))
	observation := func(stream telemetry.Stream, sequence uint64) telemetry.Envelope {
		t.Helper()
		e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: sequence, Fact: telemetry.DenyReturned, Native: raw})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	commit := func(e telemetry.Envelope) {
		t.Helper()
		if _, err := store.Commit(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	replayed := observation(allowed, 1)
	rejected := observation(allowed, 2)
	probe := observation(allowed, 4)
	commit(replayed)
	commit(rejected)
	commit(observation(other, 3))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	clientCert := newTestClientCertificate(t)
	clientLeaf, err := x509.ParseCertificate(clientCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(clientLeaf)
	var attempts, rejections, probes atomic.Int32
	firstRequest := make(chan []byte, 1)
	complete := make(chan []byte, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" || r.Method != "POST" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, clientLeaf.Raw) {
			t.Error("unexpected OTLP request or client identity")
			w.WriteHeader(400)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		id := checkMappedObservation(t, data, raw)
		w.Header().Set("Content-Type", "application/json")
		switch id {
		case replayed.ID():
			switch attempts.Add(1) {
			case 1:
				firstRequest <- data
				<-r.Context().Done()
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{}`))
			case 3:
				_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"0","errorMessage":"warning"}}`))
				complete <- data
			default:
				t.Error("accepted event exported again")
			}
		case rejected.ID():
			if rejections.Add(1) != 1 {
				t.Error("permanently rejected record automatically retried")
			}
			_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"rejected"}}`))
		case probe.ID():
			if probes.Add(1) != 1 {
				t.Error("later event exported again")
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Error("exported unknown or unapproved event")
			w.WriteHeader(400)
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	sCert, sKey := saveTLSFiles(t, dir, "server", server.TLS.Certificates[0])
	cCert, cKey := saveTLSFiles(t, dir, "client", clientCert)
	fingerprint := sha256.Sum256(clientLeaf.Raw)
	enrollment, err := json.Marshal([]collector.Enrollment{{LeafSHA256: hex.EncodeToString(fingerprint[:]), Stream: allowed}})
	if err != nil {
		t.Fatal(err)
	}
	enrollments := filepath.Join(dir, "enrollments.json")
	if err := os.WriteFile(enrollments, enrollment, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=^TestCollectorProcess$", "--", "-dir", state, "-id", "receiver",
		"-listen", "127.0.0.1:0", "-cert", sCert, "-key", sKey, "-client-ca", cCert, "-enrollments", enrollments,
		"-otlp-endpoint", server.URL + "/v1/logs", "-otlp-ca", sCert, "-otlp-cert", cCert, "-otlp-key", cKey, "-otlp-tenant", "allowed"}

	start := func() func() {
		t.Helper()
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "VETOMESH_COLLECTOR_TEST_CHILD=1")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var stopped atomic.Bool
		stop := func() {
			if !stopped.Swap(true) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}
		t.Cleanup(stop)
		return stop
	}
	waitRequest := func(request <-chan []byte) []byte {
		t.Helper()
		select {
		case data := <-request:
			return data
		case <-time.After(8 * time.Second):
			t.Fatal("collector did not send the expected OTLP request")
			return nil
		}
	}
	stop := start()
	original := waitRequest(firstRequest)
	stop()
	stop = start()
	if replay := waitRequest(complete); !bytes.Equal(original, replay) {
		t.Fatal("request bytes changed after crash and transient HTTP failure")
	}
	resultPath := assertResult(t, state, replayed.ID(), "accepted")
	assertResult(t, state, rejected.ID(), "unconfirmed")
	stop()
	store, err = collector.Open(state, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	commit(probe)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// Complete checkpoints let the worker skip reopening immutable source files.
	for _, id := range []string{replayed.ID(), rejected.ID()} {
		if err := os.Chmod(filepath.Join(state, id+".event"), 0000); err != nil {
			t.Fatal(err)
		}
	}
	stop = start()
	assertResult(t, state, probe.ID(), "accepted")
	time.Sleep(1200 * time.Millisecond)
	stop()
	if attempts.Load() != 3 || rejections.Load() != 1 || probes.Load() != 1 {
		t.Fatalf("unexpected downstream request totals: success path %d, rejection path %d, later record %d", attempts.Load(), rejections.Load(), probes.Load())
	}

	result, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	result[len(result)-1] ^= 0x01
	if err := os.WriteFile(resultPath, result, 0600); err != nil {
		t.Fatal(err)
	}
	store, err = collector.Open(state, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	client, err := exporters.NewOTLPClient(server.URL+"/v1/logs", serverRoots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	delivery, err := collector.NewOTLPDelivery(store, client, []string{"allowed"})
	if err != nil {
		t.Fatal(err)
	}
	defer delivery.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = delivery.Run(ctx, func(err error) { t.Error(err) })
	if err == nil || !strings.Contains(err.Error(), "invalid OTLP checkpoint for event "+replayed.ID()) {
		t.Fatalf("corrupt checkpoint outcome: %v", err)
	}
}

func assertResult(t *testing.T, dir, id, status string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		matches, err := filepath.Glob(filepath.Join(dir, ".otlp-*", id+".result"))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) == 1 {
			data, err := os.ReadFile(matches[0])
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(string(data), status+" ") {
				return matches[0]
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("event %s did not reach delivery state %s", id, status)
	return ""
}

func checkMappedObservation(t *testing.T, data, raw []byte) string {
	t.Helper()
	var pb struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				Scope      struct{ Version string }
				LogRecords []struct {
					Body       struct{ BytesValue []byte }
					Attributes []struct {
						Key   string
						Value struct{ StringValue string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(data, &pb); err != nil || len(pb.ResourceLogs) != 1 || len(pb.ResourceLogs[0].ScopeLogs) != 1 {
		t.Errorf("invalid OTLP envelope: %v", err)
		return ""
	}
	scope := pb.ResourceLogs[0].ScopeLogs[0]
	if scope.Scope.Version != "otlp-collector-observation-v1" || len(scope.LogRecords) != 1 {
		t.Error("unexpected OTLP mapping profile")
		return ""
	}
	row := scope.LogRecords[0]
	attrs := make(map[string]string)
	for _, attribute := range row.Attributes {
		attrs[attribute.Key] = attribute.Value.StringValue
	}
	if !bytes.Equal(raw, row.Body.BytesValue) || attrs["vetomesh.stream.tenant_id"] != "allowed" ||
		attrs["vetomesh.evidence.observed_fact"] != "DENY_RETURNED" || attrs["vetomesh.source.encoding"] != "opaque" {
		t.Error("exported observation lost its enrolled identity, fact or exact bytes")
	}
	return attrs["vetomesh.event_id"]
}

func newTestClientCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

func saveTLSFiles(t *testing.T, dir, name string, cert tls.Certificate) (string, string) {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(fmt.Errorf("write test TLS files: %w", err))
		}
	}
	return certPath, keyPath
}
