package collector_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/collector"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func clientKey(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, leaf
}

func TestTLSIngestPersistsExactBytesForEnrolledStream(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := collector.Initialize(dir, "receiver"); err != nil {
		t.Fatal(err)
	}
	s, err := collector.Open(dir, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := telemetry.NewCollector(s, telemetry.FinalDestinationCommit, "receiver")
	if err != nil {
		t.Fatal(err)
	}
	client, leaf := clientKey(t)
	peer := telemetry.Stream{TenantID: "lab", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "reader", Epoch: 1}
	hash := sha256.Sum256(leaf.Raw)
	handler, err := collector.NewReceiver(c, []collector.Enrollment{{LeafSHA256: hex.EncodeToString(hash[:]), Stream: peer}})
	if err != nil {
		t.Fatal(err)
	}
	ca := x509.NewCertPool()
	ca.AddCert(leaf)
	unenrolled, otherLeaf := clientKey(t)
	ca.AddCert(otherLeaf)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	tp := server.Client().Transport.(*http.Transport).Clone()
	tp.TLSClientConfig.Certificates = []tls.Certificate{client}
	defer tp.CloseIdleConnections()
	httpClient := http.Client{Transport: tp}
	raw := []byte("{ \"value\": \"fixture\" }\n")
	post := func(path string, data []byte, want int) []byte {
		t.Helper()
		r, err := http.NewRequest("POST", server.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("X-VetoMesh-Fact", "MATCHED")
		response, err := httpClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want {
			t.Fatalf("%s: HTTP %d: %s (%v)", path, response.StatusCode, body, err)
		}
		return body
	}
	path := "/v1/events/lab/cluster/node/boot/reader/1/1"
	otherTransport := tp.Clone()
	otherTransport.TLSClientConfig.Certificates = []tls.Certificate{unenrolled}
	httpClient.Transport = otherTransport
	post(path, raw, 403)
	otherTransport.CloseIdleConnections()
	httpClient.Transport = tp
	post("/v1/events/other/cluster/node/boot/reader/1/1", raw, 403)
	post("/v1/events/lab/cluster/other/boot/reader/1/1", raw, 403)
	post("/v1/events/lab/cluster/node/other/reader/1/1", raw, 403)
	post(path, make([]byte, telemetry.MaxNativeBytes+1), 413)
	body := post(path, raw, 200)
	if retry := post(path, raw, 200); !bytes.Equal(body, retry) {
		t.Fatal("receipt changed on retry")
	}
	post(path, []byte("altered"), 409)
	var receipt struct{ EventID, Fact, NativeSHA256 string }
	if err := json.Unmarshal(body, &receipt); err != nil {
		t.Fatal(err)
	}
	nativeHash := sha256.Sum256(raw)
	if receipt.Fact != "RECEIVED_DURABLY" || receipt.NativeSHA256 != hex.EncodeToString(nativeHash[:]) {
		t.Fatalf("incorrect receipt: %s", body)
	}
	e, _, err := s.Read(receipt.EventID)
	if err != nil || !bytes.Equal(e.Source().Native, raw) {
		t.Fatal("independent read failed", err)
	}
}
