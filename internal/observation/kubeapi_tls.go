package observation

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

var errKubeAPIEnrollment = errors.New("invalid enrolled Kubernetes API reader")
var errKubeAPIScope = errors.New("request outside enrolled Kubernetes read scope")

// kubeAPIEnrollment is process-owned configuration, not a request DTO. A
// separate enrollment authority must establish the origin, CA and each
// reader's permissions. This seam does not establish those permissions.
type kubeAPIEnrollment struct {
	origin, namespace string
	caPEM             []byte
	serverKeyDigest   string
	pod, node         kubeReaderEnrollment
}

// Trusted process policy installs each credential with the source, intent,
// and revision it can represent. Only the transport retains the bearer token.
type kubeReaderEnrollment struct {
	source        binding
	intent        intent
	trustRevision uint64
	token         string
}

func (r kubeReaderEnrollment) permits(b binding, i intent, revision uint64) bool {
	return r.source == b && r.intent == i && r.trustRevision == revision
}

// newKubeAPICollectors builds disconnected read-only API clients. Their
// snapshots remain diagnostic and cannot mint a trusted roster or source vector.
func newKubeAPICollectors(e kubeAPIEnrollment) (pod, node *kubeinventory.Collector, err error) {
	origin, err := enrolledHTTPSOrigin(e.origin)
	if err != nil || !namespace(e.namespace) || !readerBearerToken(e.pod.token) ||
		!readerBearerToken(e.node.token) || e.pod.token == e.node.token {
		return nil, nil, errKubeAPIEnrollment
	}
	roots, err := enrolledAPIRoots(e.caPEM)
	if err != nil {
		return nil, nil, err
	}
	podClient := newKubeReader(origin, "/api/v1/namespaces/"+e.namespace+"/pods", e.pod.token, roots)
	nodeClient := newKubeReader(origin, "/api/v1/nodes", e.node.token, roots)
	if e.serverKeyDigest != "" {
		pinKubeReader(podClient, e.serverKeyDigest)
		pinKubeReader(nodeClient, e.serverKeyDigest)
		return kubeinventory.NewWorkerObservation(podClient, nodeClient, e.origin, e.namespace)
	}
	pod, err = kubeinventory.NewPods(podClient, e.origin, e.namespace)
	if err != nil {
		return nil, nil, errKubeAPIEnrollment
	}
	node, err = kubeinventory.NewNodes(nodeClient, e.origin)
	if err != nil {
		return nil, nil, errKubeAPIEnrollment
	}
	return pod, node, nil
}

func pinKubeReader(client *http.Client, pin string) {
	transport := client.Transport.(*kubeReaderTransport).transport
	transport.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
			fmt.Sprintf("sha256:%x", sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)) != pin {
			return errKubeAPIEnrollment
		}
		return nil
	}
}

func enrolledHTTPSOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || raw != "https://"+u.Host ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Hostname(), "%") {
		return nil, errKubeAPIEnrollment
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errKubeAPIEnrollment
		}
	}
	return u, nil
}

func enrolledAPIRoots(raw []byte) (*x509.CertPool, error) {
	if len(raw) == 0 || len(raw) > 256<<10 {
		return nil, errKubeAPIEnrollment
	}
	roots := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(raw); len(rest) != 0; rest = bytes.TrimSpace(rest) {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errKubeAPIEnrollment
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || count == 32 {
			return nil, errKubeAPIEnrollment
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, errKubeAPIEnrollment
		}
		roots.AddCert(cert)
		count++
		rest = remaining
	}
	if count == 0 {
		return nil, errKubeAPIEnrollment
	}
	return roots, nil
}

func readerBearerToken(s string) bool {
	if len(s) == 0 || len(s) > 16<<10 {
		return false
	}
	base := strings.TrimRight(s, "=")
	return base != "" && strings.IndexFunc(base, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' ||
			strings.ContainsRune("-._~+/", r))
	}) < 0
}

type kubeReaderTransport struct {
	transport         *http.Transport
	host, path, token string
}

func newKubeReader(origin *url.URL, path, token string, roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	// A new literal transport never consults proxy environment or system roots.
	// Use a fresh TLS connection for each request so certificate checks recur.
	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: origin.Hostname(),
		},
	}
	return &http.Client{
		Transport: &kubeReaderTransport{transport: transport, host: origin.Host, path: path, token: token},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (t *kubeReaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u == nil || req.Method != http.MethodGet || req.Body != nil ||
		u.Scheme != "https" || u.Host != t.host || u.Path != t.path ||
		u.RawPath != "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		(req.Host != "" && req.Host != t.host) {
		return nil, errKubeAPIScope
	}
	scoped := req.Clone(req.Context())
	scoped.Header = make(http.Header, 2)
	scoped.Header.Set("Accept", "application/json")
	scoped.Header.Set("Authorization", "Bearer "+t.token)
	return t.transport.RoundTrip(scoped)
}
