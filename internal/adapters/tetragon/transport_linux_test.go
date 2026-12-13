package tetragon

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEphemeralInspectReleasesGuestConnections(t *testing.T) {
	closed := make(chan struct{}, 8)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for range 4 {
		// Each broker inspect opens its own adapter and does two bracketing
		// policy reads against the same API host.
		client := guestHTTPClient(roots)
		o := Observation{checkIdentity: func(context.Context) error { return nil }, readSensor: func(context.Context, *policy) error { return nil },
			getPolicy: func(ctx context.Context) (*policy, error) {
				req, err := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
				if err != nil {
					return nil, err
				}
				res, err := client.Do(req)
				if err != nil {
					return nil, err
				}
				defer res.Body.Close()
				_, err = io.Copy(io.Discard, res.Body)
				return nil, err
			}}
		if _, err := o.Inspect(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("discarded transport retained a connection")
			}
		}
	}
}
