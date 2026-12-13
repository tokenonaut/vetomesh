// vetomesh-inventory-smoke checks bounded, read-only Kubernetes inventory in
// one explicitly approved lab. Its report does not establish fleet coverage.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

const (
	maxCABytes    = 128 << 10
	maxTokenBytes = 16 << 10
	maxDuration   = 65 * time.Second
)

var (
	errArguments = errors.New("invalid or missing explicit lab arguments")
	errCAFile    = errors.New("cannot load a pinned CA from the specified regular file")
	errTokenFile = errors.New("cannot load a bearer token from the specified regular file")
	errScope     = errors.New("HTTP request outside the permitted inventory scope")
)

const usage = `Usage: vetomesh-inventory-smoke -endpoint HTTPS_ORIGIN -ca-file FILE -namespace NAMESPACE -token-file FILE [-timeout 65s]

Use only an explicitly approved non-production lab and a service account
granted list/watch on Pods in the designated namespace and on Nodes.
The CA file supplies the only trust anchors. This command never discovers
a kubeconfig, follows redirects, queries Secrets, or changes resources.
The JSON output is a diagnostic sample, not fleet coverage or P0 acceptance.
`

type config struct {
	endpoint  string
	namespace string
	caFile    string
	tokenFile string
	timeout   time.Duration
}

func parseArgs(args []string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("vetomesh-inventory-smoke", flag.ContinueOnError)
	// flag may embed arbitrary caller input in errors; do not print it.
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.endpoint, "endpoint", "", "explicit HTTPS lab origin")
	fs.StringVar(&cfg.namespace, "namespace", "", "explicit workload namespace")
	fs.StringVar(&cfg.caFile, "ca-file", "", "pinned CA PEM file")
	fs.StringVar(&cfg.tokenFile, "token-file", "", "file containing the lab bearer token")
	fs.DurationVar(&cfg.timeout, "timeout", maxDuration, "overall per-run deadline (at most 65s)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, flag.ErrHelp
		}
		return cfg, errArguments
	}
	if fs.NArg() != 0 || !validEndpoint(cfg.endpoint) || !validNamespace(cfg.namespace) ||
		cfg.caFile == "" || cfg.tokenFile == "" || cfg.timeout <= 0 || cfg.timeout > maxDuration {
		return cfg, errArguments
	}
	return cfg, nil
}

func validEndpoint(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(u.Path == "" || u.Path == "/") && u.RawPath == "" && u.RawQuery == "" &&
		!u.ForceQuery && !strings.Contains(value, "#") && u.Fragment == "" && u.Opaque == ""
}

func validNamespace(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	// Read only explicitly named local regular files. The preliminary Stat
	// avoids ordinary device/pipe paths; recheck the descriptor before reading.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, os.ErrInvalid
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(content)) > limit {
		return nil, os.ErrInvalid
	}
	return content, nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	content, err := readRegularFile(path, maxCABytes)
	if err != nil {
		return nil, errCAFile
	}
	roots := x509.NewCertPool()
	count := 0
	for content = bytes.TrimSpace(content); len(content) != 0; content = bytes.TrimSpace(content) {
		if !bytes.HasPrefix(content, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errCAFile
		}
		var block *pem.Block
		block, content = pem.Decode(content)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errCAFile
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, errCAFile
		}
		roots.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errCAFile
	}
	return roots, nil
}

func loadToken(path string) (string, error) {
	tokenBytes, err := readRegularFile(path, maxTokenBytes)
	if err != nil {
		return "", errTokenFile
	}
	defer clear(tokenBytes)
	token := string(bytes.TrimSpace(tokenBytes))
	// Accept the bearer-token grammar (RFC 6750), including Kubernetes JWTs.
	// Refuse control characters, embedded whitespace, and misplaced padding.
	payload := strings.TrimRight(token, "=")
	if payload == "" {
		return "", errTokenFile
	}
	for _, c := range payload {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("-._~+/", c)) {
			return "", errTokenFile
		}
	}
	return token, nil
}

type scopeTransport struct {
	transport http.RoundTripper
	host      string
	podsPath  string
	token     string
}

func (s scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || (req.Body != nil && req.Body != http.NoBody) ||
		req.URL.Scheme != "https" || req.URL.Host != s.host ||
		(req.Host != "" && req.Host != s.host) || req.URL.User != nil || req.URL.RawPath != "" ||
		(req.URL.Path != s.podsPath && req.URL.Path != "/api/v1/nodes") {
		return nil, errScope
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return nil, errScope
	}
	if q.Get("watch") == "true" {
		if one(q, "watch", "true") && one(q, "allowWatchBookmarks", "true") &&
			one(q, "timeoutSeconds", "15") && len(q["resourceVersion"]) == 1 &&
			q.Get("resourceVersion") != "" && len(q) == 4 {
			return s.send(req)
		}
		return nil, errScope
	}
	if !one(q, "limit", "128") || len(q) < 1 || len(q) > 2 ||
		(len(q) == 2 && (len(q["continue"]) != 1 || q.Get("continue") == "")) {
		return nil, errScope
	}
	return s.send(req)
}

func one(q url.Values, key, value string) bool { return len(q[key]) == 1 && q.Get(key) == value }

func (s scopeTransport) send(req *http.Request) (*http.Response, error) {
	// Never add a credential until exact origin, method, and resource are pinned.
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+s.token)
	return s.transport.RoundTrip(clone)
}

func newLabClient(cfg config) (*http.Client, func(), error) {
	roots, err := loadRoots(cfg.caFile)
	if err != nil {
		return nil, nil, err
	}
	token, err := loadToken(cfg.tokenFile)
	if err != nil {
		return nil, nil, err
	}
	endpoint, _ := url.Parse(cfg.endpoint) // Validated before opening any file.
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxConnsPerHost:        2,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        10 * time.Second,
		DisableCompression:     true,
	}
	client := &http.Client{
		Transport: scopeTransport{transport: transport, host: endpoint.Host,
			podsPath: "/api/v1/namespaces/" + cfg.namespace + "/pods", token: token},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, transport.CloseIdleConnections, nil
}

type resourceReport struct {
	Published bool   `json:"published"`
	Rows      int    `json:"rows"`
	Result    string `json:"result"`
}
type report struct {
	Mode                   string         `json:"mode"`
	Pods                   resourceReport `json:"pods"`
	Nodes                  resourceReport `json:"nodes"`
	FleetCoverageEvaluated bool           `json:"fleet_coverage_evaluated"`
	P0AcceptanceEvaluated  bool           `json:"p0_acceptance_evaluated"`
}

func collect(ctx context.Context, collector *kubeinventory.Collector) resourceReport {
	err := collector.RunOnce(ctx)
	snapshot, published := collector.Latest()
	result := resourceReport{Published: published, Rows: len(snapshot.Rows)}
	switch {
	case errors.Is(err, context.Canceled):
		result.Result = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		result.Result = "deadline"
	case errors.Is(err, kubeinventory.ErrWatchClosed) && published:
		result.Result = "complete"
	case errors.Is(err, kubeinventory.ErrExpired):
		result.Result = "resource_version_expired"
	case errors.Is(err, kubeinventory.ErrLimit):
		result.Result = "limit"
	case errors.Is(err, kubeinventory.ErrProtocol):
		result.Result = "protocol"
	default:
		var status *kubeinventory.StatusError
		if errors.As(err, &status) {
			switch status.Code {
			case http.StatusUnauthorized, http.StatusForbidden:
				result.Result = "access_denied"
			default:
				result.Result = "api_status"
			}
		} else {
			result.Result = "transport"
		}
	}
	return result
}

func run(parent context.Context, args []string, out, stderr io.Writer) int {
	cfg, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(out, usage)
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, errArguments)
		return 2
	}
	if parent.Err() != nil {
		return 1
	}

	client, closeIdle, err := newLabClient(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	defer closeIdle()

	pods, err := kubeinventory.NewPods(client, cfg.endpoint, cfg.namespace)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, errArguments)
		return 2
	}
	nodes, err := kubeinventory.NewNodes(client, cfg.endpoint)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, errArguments)
		return 2
	}

	ctx, cancel := context.WithTimeout(parent, cfg.timeout)
	defer cancel()

	podReport := make(chan resourceReport, 1)
	go func() { podReport <- collect(ctx, pods) }()
	nodeResult := collect(ctx, nodes)
	result := report{Mode: "read_only_inventory_smoke", Pods: <-podReport, Nodes: nodeResult}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return 1
	}
	if result.Pods.Result != "complete" || result.Nodes.Result != "complete" {
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
