package oci

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

func testRegistry(t *testing.T, handler http.Handler) *http.Transport {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "registry.example.com:443" {
			return nil, fmt.Errorf("unexpected registry address %s", address)
		}
		var dial net.Dialer
		return dial.DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func TestPullPinnedRelease(t *testing.T) {
	f := newFixture(t)
	pin := f.pin(t)
	paths := make(chan string, 4)
	transport := testRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Host != "registry.example.com" || r.TLS == nil {
			t.Errorf("unexpected registry request %s %s", r.Method, r.Host)
		}
		paths <- r.URL.Path
		digest := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if digest == pin {
			w.Header().Set("Content-Type", wrapperType)
		}
		w.Header().Set("Docker-Content-Digest", digest)
		raw, err := os.ReadFile(blobPath(f.dir, digest))
		if err != nil {
			t.Error(err)
			http.NotFound(w, r)
			return
		}
		w.Write(raw)
	}))
	result, err := pull(context.Background(), "registry.example.com/team/scenarios", pin, transport)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{
		"/v2/team/scenarios/manifests/" + pin,
		"/v2/team/scenarios/blobs/" + f.manifest["config"].(object)["digest"].(string),
		"/v2/team/scenarios/blobs/" + f.layer["digest"].(string),
	}
	var received []string
	for len(paths) > 0 {
		received = append(received, <-paths)
	}
	if !slices.Equal(received, expected) || result.ManifestSize <= 0 {
		t.Fatalf("unexpected retrieval %v", received)
	}
}

func TestPullRejectsInvalidReleaseOrResponse(t *testing.T) {
	f := newFixture(t)
	pin := f.pin(t)
	layerPin := f.layer["digest"].(string)
	cases := []struct {
		name     string
		on       string
		response func(http.ResponseWriter, *http.Request)
		want     domain.ErrorCode
	}{
		{"missing config", f.manifest["config"].(object)["digest"].(string), http.NotFound, domain.CodeIntegrityFailed},
		{"changed layer", layerPin, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("changed report")) }, domain.CodeIntegrityFailed},
		{"short chunked layer", layerPin, func(w http.ResponseWriter, r *http.Request) { w.(http.Flusher).Flush(); w.Write([]byte("short")) }, domain.CodeIntegrityFailed},
		{"extra chunked layer byte", layerPin, func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			w.Write([]byte("example report!"))
		}, domain.CodeIntegrityFailed},
		{"digest header", pin, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Docker-Content-Digest", layerPin) }, domain.CodeIntegrityFailed},
		{"manifest media type", pin, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type", "application/json") }, domain.CodeInvalidArgument},
		{"content encoding", pin, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Encoding", "gzip") }, domain.CodeInvalidArgument},
		{"redirect", pin, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/redirect-target", http.StatusTemporaryRedirect)
		}, domain.CodeUnavailable},
		{"authentication challenge", pin, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://example.invalid/auth"`)
			w.WriteHeader(http.StatusUnauthorized)
		}, domain.CodePermissionDenied},
		{"partial content", pin, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusPartialContent) }, domain.CodeUnavailable},
		{"oversized length", pin, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Length", "1048577") }, domain.CodeInvalidArgument},
		{"oversized chunked wrapper", pin, func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			w.Write(make([]byte, (1<<20)+1))
		}, domain.CodeInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := testRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirect-target" {
					t.Error("followed redirect")
					return
				}
				digest := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
				if digest == pin {
					w.Header().Set("Content-Type", wrapperType)
				}
				if digest == tc.on {
					tc.response(w, r)
					return
				}
				raw, err := os.ReadFile(blobPath(f.dir, digest))
				if err != nil {
					t.Error(err)
					return
				}
				w.Write(raw)
			}))
			b, err := pull(context.Background(), "registry.example.com/team/scenarios", pin, tr)
			var rejection *domain.Error
			if b.ManifestSize != 0 || !errors.As(err, &rejection) || rejection.Code != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestPullRequiresTrustedTLSAndImmutableRepository(t *testing.T) {
	var requests atomic.Int32
	tr := testRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	tr.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	pin := "sha256:" + strings.Repeat("0", 64)
	for _, repo := range []string{"registry.example.com/team/scenarios:latest", "http://registry.example.com/repo", "registry.example.com/team/../target", "name@registry.example.com/repo", "registry.example.com:443/repo"} {
		_, err := pull(context.Background(), repo, pin, tr)
		var rejection *domain.Error
		if !errors.As(err, &rejection) || rejection.Code != domain.CodeInvalidArgument {
			t.Fatalf("repository %q gave %v", repo, err)
		}
	}
	if _, err := pull(context.Background(), "registry.example.com/team/scenarios", pin, tr); err == nil {
		t.Fatal("accepted untrusted TLS certificate")
	}
	if requests.Load() != 0 {
		t.Fatal("untrusted endpoint received HTTP request")
	}
}

func TestPullStopsOnCancellation(t *testing.T) {
	started := make(chan struct{})
	tr := testRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := pull(ctx, "registry.example.com/team/scenarios", "sha256:"+strings.Repeat("a", 64), tr)
		done <- err
	}()
	select {
	case <-started:
		cancel()
	case <-ctx.Done():
		t.Fatal("registry did not receive request")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pull ignored canceled context")
	}
}

type cancelManifestTransport struct {
	cancel context.CancelCauseFunc
	cause  error
}

func (t cancelManifestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.cancel(t.cause)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestPullPrefersManifestCancellationCause(t *testing.T) {
	cause := errors.New("caller stopped the release check")
	ctx, cancel := context.WithCancelCause(t.Context())
	bundle, err := pull(ctx, "registry.example.com/team/scenarios", "sha256:"+strings.Repeat("a", 64),
		cancelManifestTransport{cancel: cancel, cause: cause})
	var rejection *domain.Error
	if bundle.ManifestSize != 0 || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) ||
		!errors.As(err, &rejection) || rejection.Code != domain.CodeUnavailable {
		t.Fatalf("want preserved cancellation before media-type validation: %v", err)
	}
}
