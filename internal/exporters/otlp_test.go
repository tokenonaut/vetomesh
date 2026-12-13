package exporters_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/exporters"
	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestOTLPResponseAcceptance(t *testing.T) {
	e, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream:   telemetry.Stream{TenantID: "test", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "agent", Epoch: 1},
		Sequence: 1, Fact: telemetry.Matched, Native: []byte("synthetic event"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		status   int
		body     string
		retry    bool
		accepted bool
	}{
		{"accepted", 200, `{}`, false, true},
		{"warning", 200, `{"partialSuccess":{"rejectedLogRecords":"0","errorMessage":"warning"}}`, false, true},
		{"partial", 200, `{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"rejected"}}`, false, false},
		{"null partial", 200, `{"partialSuccess":null}`, false, true},
		{"null count", 200, `{"partialSuccess":{"rejectedLogRecords":null}}`, false, true},
		{"decimal count", 200, `{"partialSuccess":{"rejectedLogRecords":0.0}}`, false, true},
		{"quoted exponent count", 200, `{"partialSuccess":{"rejectedLogRecords":"1e-1"}}`, false, false},
		{"exponent count", 200, `{"partialSuccess":{"rejectedLogRecords":0e+4}}`, false, true},
		{"quoted exponent integer", 200, `{"partialSuccess":{"rejectedLogRecords":"0.00e+2"}}`, false, true},
		{"extreme nonzero fraction", 200, `{"partialSuccess":{"rejectedLogRecords":1e-1000}}`, false, false},
		{"nonintegral count", 200, `{"partialSuccess":{"rejectedLogRecords":0.000000000000000001}}`, false, false},
		{"out of range count", 200, `{"partialSuccess":{"rejectedLogRecords":"9223372036854775808"}}`, false, false},
		{"overflow exponent", 200, `{"partialSuccess":{"rejectedLogRecords":1e99999999}}`, false, false},
		{"nonfinite count", 200, `{"partialSuccess":{"rejectedLogRecords":"Infinity"}}`, false, false},
		{"duplicate outcome", 200, `{"partialSuccess":{"rejectedLogRecords":"1","rejectedLogRecords":"0"}}`, false, false},
		{"arbitrary JSON", 200, `{"ok":true}`, false, false},
		{"redirect", 307, `{}`, false, false},
		{"unauthorized", 401, `{}`, false, false},
		{"request timeout", 408, `{}`, true, false},
		{"backpressure", 429, `{}`, true, false},
		{"unavailable", 503, `{}`, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/logs" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("unexpected OTLP request: %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			c, err := exporters.NewOTLPClient(server.URL+"/v1/logs", roots, server.TLS.Certificates[0])
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			receipt, err := c.Export(context.Background(), e, time.Unix(1, 0).UTC())
			if receipt.Accepted != tt.accepted || receipt.Retry != tt.retry || (err == nil) != tt.accepted {
				t.Fatalf("outcome %+v, error %v", receipt, err)
			}
		})
	}
}
