package conformance_test

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/tests/testfixture"
)

// The child CLI uses its normal transport. Only this test process's loopback
// registry and proxy receive connections. The proxy allows one authority.
func setChildProxy(t *testing.T, proxyURL string) {
	t.Helper()
	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
}

func checkRegistryCLI(t *testing.T, cli string) {
	t.Helper()
	const host = "registry.example.com" // The Go httptest certificate covers *.example.com.
	const repoPath = "qa/scenarios"
	f := trustFixtureWithWindow(t, host+"/"+repoPath, -2*time.Hour, time.Hour)
	s := f.snapshot(t)
	origin := httptest.NewTLSServer(registryFixtureHandler(t, f, repoPath))
	t.Cleanup(origin.Close)
	if err := origin.Certificate().VerifyHostname(host); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "test-ca.pem")
	testfixture.WriteFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}))
	t.Setenv("SSL_CERT_FILE", ca)
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(fixedTunnel(host+":443", originURL.Host))
	t.Cleanup(proxy.Close)
	setChildProxy(t, proxy.URL)
	// Give the CLI only the policy and detached signatures. It must fetch every blob.
	f.ref.Layout = t.TempDir()
	checkTrustCLI(t, cli, f, s, 0, "", "--registry")
}

func registryFixtureHandler(t *testing.T, f *trustFixture, repository string) http.Handler {
	t.Helper()
	type response struct {
		mediaType string
		content   []byte
	}
	blobs := filepath.Join(f.ref.Layout, "blobs", "sha256")
	entries, err := os.ReadDir(blobs)
	if err != nil {
		t.Fatal(err)
	}
	responses := make(map[string]response)
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(blobs, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		digest := "sha256:" + entry.Name()
		path, mediaType := "/blobs/", "application/octet-stream"
		if digest == f.ref.Digest {
			path, mediaType = "/manifests/", wrapperMedia
		}
		responses["/v2/"+repository+path+digest] = response{mediaType, content}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		obj, ok := responses[r.URL.Path]
		if r.Method != http.MethodGet || !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", obj.mediaType)
		_, _ = w.Write(obj.content)
	})
}

// The fixed loopback upstream has no relationship to the client-supplied Host.
func fixedTunnel(authority, loopback string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != authority {
			http.Error(w, "unexpected CONNECT authority", http.StatusForbidden)
			return
		}
		upstream, err := net.DialTimeout("tcp", loopback, 3*time.Second)
		if err != nil {
			http.Error(w, "loopback unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(upstream, buffered.Reader)
			_ = upstream.(*net.TCPConn).CloseWrite()
		}()
		_, _ = io.Copy(client, upstream)
	})
}
