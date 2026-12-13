package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fakeToken = "synthetic.lab.token"
const podPath = "/api/v1/namespaces/lab/pods"
const nodePath = "/api/v1/nodes"

func makeIdentity(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
}

func tlsServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, []byte) {
	t.Helper()
	ca, cert := makeIdentity(t)
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, ca
}

func file(t *testing.T, basename string, contents []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), basename)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func arguments(t *testing.T, endpoint string, root []byte) []string {
	t.Helper()
	return []string{
		"-endpoint", endpoint, "-namespace", "lab",
		"-ca-file", file(t, "ca.pem", root),
		"-token-file", file(t, "token", []byte(fakeToken+"\n")),
	}
}

func authorized(t *testing.T, r *http.Request) bool {
	t.Helper()
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+fakeToken ||
		r.Header.Get("Accept") != "application/json" {
		t.Error("invalid outgoing request method, authorization, or content negotiation")
		return false
	}
	return true
}

func listBody(kind, rv, cursor, rows string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","kind":%q,"metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`,
		kind, rv, cursor, rows)
}

func row(name, uid string, pod bool) string {
	scope := ""
	if pod {
		scope = `,"namespace":"lab"`
	}
	return fmt.Sprintf(`{"metadata":{"name":%q,"uid":%q%s}}`, name, uid, scope)
}

func decodedReport(t *testing.T, raw []byte) report {
	t.Helper()
	var result report
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal("missing or invalid report")
	}
	if result.FleetCoverageEvaluated || result.P0AcceptanceEvaluated || result.Mode != "read_only_inventory_smoke" {
		t.Fatalf("report overstates smoke scope: %+v", result)
	}
	return result
}

func TestSmokeHTTPSReplayAndBoundedScopes(t *testing.T) {
	var podLists, nodeLists atomic.Int32
	server, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !authorized(t, r) {
			w.WriteHeader(401)
			return
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case podPath:
			if q.Get("watch") == "true" {
				if len(q) != 4 || q.Get("resourceVersion") != "new-revision" {
					t.Error("wrong WATCH revision")
				}
				fmt.Fprintln(w, `{"type":"ADDED","object":`+row("synthetic-second-pod", "synthetic-second-uid", true)+"}")
				return
			}
			if q.Get("limit") != "128" {
				t.Error("wrong page size")
			}
			switch podLists.Add(1) {
			case 1:
				fmt.Fprint(w, listBody("PodList", "old-revision", "cursor",
					row("must-not-publish", "discarded-uid", true)))
			case 2:
				if q.Get("continue") != "cursor" {
					t.Error("wrong LIST continuation")
				}
				w.WriteHeader(http.StatusGone)
				fmt.Fprint(w, `{"metadata":{"continue":"must-ignore"}}`)
			case 3:
				if q.Get("continue") != "" {
					t.Error("reused expired cursor")
				}
				fmt.Fprint(w, listBody("PodList", "new-revision", "", row("synthetic-first-pod", "synthetic-first-uid", true)))
			default:
				t.Error("unexpected Pod LIST")
				w.WriteHeader(500)
			}
		case nodePath:
			if q.Get("watch") == "true" {
				if q.Get("resourceVersion") != "node-revision" {
					t.Error("wrong Node WATCH revision")
				}
				return
			}
			nodeLists.Add(1)
			fmt.Fprint(w, listBody("NodeList", "node-revision", "", row("synthetic-node", "synthetic-node-uid", false)))
		default:
			t.Error("unexpected API resource")
			w.WriteHeader(500)
		}
	})
	// The command must not use environment-provided server/credential config.
	t.Setenv("KUBECONFIG", "/nonexistent/not-used")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	var stdout, stderr bytes.Buffer
	rc := run(context.Background(), arguments(t, server.URL, ca), &stdout, &stderr)
	if rc != 0 || stderr.Len() != 0 {
		t.Fatalf("smoke exit %d: %s", rc, stderr.String())
	}
	result := decodedReport(t, stdout.Bytes())
	if result.Pods != (resourceReport{Published: true, Rows: 2, Result: "complete"}) ||
		result.Nodes != (resourceReport{Published: true, Rows: 1, Result: "complete"}) ||
		podLists.Load() != 3 || nodeLists.Load() != 1 {
		t.Fatalf("wrong replay summary: %+v", result)
	}
	for _, secret := range []string{fakeToken, server.URL, "synthetic-", "revision", "cursor"} {
		if strings.Contains(stdout.String(), secret) {
			t.Error("diagnostics include source data")
		}
	}
}

func TestOptionAndFileValidationDoNotRevealInputs(t *testing.T) {
	invalidCases := [][]string{
		nil,
		{"-endpoint", "http://" + fakeToken},
		{"-endpoint", "https://user:" + fakeToken + "@localhost"},
		{"-namespace", "../lab"},
		{"-timeout", fakeToken},
		{"-unknown-" + fakeToken},
	}
	for _, args := range invalidCases {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 ||
			strings.Contains(stderr.String(), fakeToken) {
			t.Fatal("invalid configuration was not safely rejected")
		}
	}
	ca, _ := makeIdentity(t)
	args := arguments(t, "https://localhost", ca)
	args[len(args)-1] = file(t, "bad-token", []byte(fakeToken+"\r\nX-Injected: yes"))
	var out, stderr bytes.Buffer
	if code := run(context.Background(), args, &out, &stderr); code != 2 || out.Len() != 0 ||
		!strings.Contains(stderr.String(), "bearer token") || strings.Contains(stderr.String(), fakeToken) {
		t.Fatal("invalid token file was not safely rejected")
	}
	args[5] = file(t, "bad-ca", bytes.Repeat([]byte{0}, maxCABytes+1))
	out.Reset()
	stderr.Reset()
	if code := run(context.Background(), args, &out, &stderr); code != 2 || out.Len() != 0 ||
		!strings.Contains(stderr.String(), "pinned CA") {
		t.Fatal("oversized CA file was not rejected before transport")
	}
}

func TestCancellationStopsBothRequestsWithoutClaims(t *testing.T) {
	started := make(chan struct{}, 2)
	server, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !authorized(t, r) {
			w.WriteHeader(401)
			return
		}
		started <- struct{}{}
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	args := arguments(t, server.URL, ca)
	var stdout, stderr bytes.Buffer
	exit := make(chan int, 1)
	go func() { exit <- run(ctx, args, &stdout, &stderr) }()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range 2 {
		select {
		case <-started:
		case <-timer.C:
			t.Fatal("requests did not start")
		}
	}
	cancel()
	select {
	case rc := <-exit:
		if rc != 1 || stderr.Len() != 0 {
			t.Fatalf("cancel exit %d", rc)
		}
	case <-timer.C:
		t.Fatal("cancellation did not stop the command")
	}
	result := decodedReport(t, stdout.Bytes())
	if result.Pods != (resourceReport{Result: "cancelled"}) ||
		result.Nodes != (resourceReport{Result: "cancelled"}) {
		t.Fatalf("wrong cancellation result %+v", result)
	}
}

func TestRejectsUnpinnedCertificateBeforeHTTP(t *testing.T) {
	var requests atomic.Int32
	server, _ := tlsServer(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	wrongCA, _ := makeIdentity(t)
	var out, stderr bytes.Buffer
	if code := run(context.Background(), arguments(t, server.URL, wrongCA), &out, &stderr); code != 1 {
		t.Fatalf("wrong trust root exit %d", code)
	}
	result := decodedReport(t, out.Bytes())
	if stderr.Len() != 0 || requests.Load() != 0 ||
		result.Pods.Result != "transport" || result.Nodes.Result != "transport" {
		t.Fatal("unpinned connection sent a request or exposed raw TLS errors")
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var leaked atomic.Int32
	server, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != podPath && r.URL.Path != nodePath {
			leaked.Add(1)
			return
		}
		if !authorized(t, r) {
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, "/api/v1/secrets", http.StatusTemporaryRedirect)
	})
	var out, stderr bytes.Buffer
	if code := run(context.Background(), arguments(t, server.URL, ca), &out, &stderr); code != 1 {
		t.Fatalf("redirect exit %d", code)
	}
	result := decodedReport(t, out.Bytes())
	if leaked.Load() != 0 || result.Pods.Result != "api_status" || result.Nodes.Result != "api_status" {
		t.Fatal("redirect was not rejected")
	}
}
