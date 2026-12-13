package telemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"
)

const maxDeliveryReceipt = 8 << 10

// CollectorDestination supplies the independent enrollment for one spool and
// HTTPS receiver. ID is the receiver's named durable boundary.
type CollectorDestination struct {
	ID                                string
	Stream                            Stream
	Boundary                          Boundary
	Origin, CAFile, CertFile, KeyFile string
	Batch                             bool
}

type CollectorClient struct {
	client   *http.Client
	endpoint url.URL
	dest     CollectorDestination
}

// DeliveryReceipt records the exact collector acknowledgment for a source
// event. Receipt fields do not change the source verdict.
type DeliveryReceipt struct {
	EventID      string    `json:"eventID"`
	Fact         string    `json:"fact"`
	NativeSHA256 string    `json:"nativeSHA256"`
	Digest       string    `json:"digest"`
	Boundary     Boundary  `json:"boundary"`
	BoundaryID   string    `json:"boundaryID"`
	AckID        string    `json:"ackID"`
	CommittedAt  time.Time `json:"committedAt"`
}

func validBoundary(b Boundary) bool {
	return b == LocalWALFsync || b == ReplicatedQuorumCommit || b == FinalDestinationCommit
}

func (r DeliveryReceipt) valid(id string, b Boundary) bool {
	digest := func(v string) bool {
		raw, err := hex.DecodeString(v)
		return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == v
	}
	return r.Fact == ReceivedDurably && r.BoundaryID == id && r.Boundary == b &&
		identityPart.MatchString(r.EventID) && identityPart.MatchString(r.AckID) && !r.CommittedAt.IsZero() &&
		digest(r.Digest) && digest(r.NativeSHA256)
}

func (r DeliveryReceipt) matches(e Envelope) bool {
	native := sha256.Sum256(e.source.Native)
	return r.EventID == e.id && r.Digest == hex.EncodeToString(e.digest[:]) &&
		r.NativeSHA256 == hex.EncodeToString(native[:])
}

func NewCollectorClient(dest CollectorDestination) (*CollectorClient, error) {
	u, err := url.Parse(dest.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!dest.Stream.valid() || !identityPart.MatchString(dest.ID) || !validBoundary(dest.Boundary) {
		return nil, errors.New("invalid enrolled collector destination")
	}
	ca, err := readDeliveryCredential(dest.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid collector CA")
	}
	certPEM, err := readDeliveryCredential(dest.CertFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readDeliveryCredential(dest.KeyFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("invalid collector client credentials")
	}
	httpClient := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialTLSContext:         collectorDialTLS(roots, cert),
			MaxResponseHeaderBytes: 16 << 10, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second,
			DisableCompression: true,
		},
	}
	stream := dest.Stream
	u.Path = "/v1/events/" + strings.Join([]string{stream.TenantID, stream.ClusterUID, stream.NodeUID, stream.BootID,
		stream.AgentInstanceID, strconv.FormatUint(stream.Epoch, 10)}, "/")
	return &CollectorClient{client: httpClient, endpoint: *u, dest: dest}, nil
}

// Require presentation of the enrolled client certificate during each new
// connection's handshake before handing the connection to HTTP.
func collectorDialTLS(roots *x509.CertPool, identity tls.Certificate) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		presented := false
		dialer := tls.Dialer{
			NetDialer: &net.Dialer{KeepAlive: 30 * time.Second},
			Config: &tls.Config{
				RootCAs: roots, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
				GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if err := request.SupportsCertificate(&identity); err != nil {
						return nil, err
					}
					presented = true
					return &identity, nil
				},
			},
		}
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if !presented || conn.(*tls.Conn).ConnectionState().DidResume {
			conn.Close()
			return nil, errors.New("collector did not request the enrolled client certificate on a fresh handshake")
		}
		return conn, nil
	}
}

func readDeliveryCredential(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("collector credential is unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("collector credential is unavailable")
	}
	defer f.Close()
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || len(b) > limit {
		return nil, errors.New("invalid collector credential length")
	}
	return b, nil
}

func (c *CollectorClient) Close() { c.client.CloseIdleConnections() }

func (c *CollectorClient) send(ctx context.Context, e Envelope) (DeliveryReceipt, error) {
	if e.source.Stream != c.dest.Stream || e.id == "" {
		return DeliveryReceipt{}, ErrUnauthenticated
	}
	u := c.endpoint
	u.Path += "/" + strconv.FormatUint(e.source.Sequence, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(e.source.Native))
	if err != nil {
		return DeliveryReceipt{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-VetoMesh-Fact", string(e.source.Fact))
	if e.source.Process.HostPID != 0 {
		req.Header.Set("X-VetoMesh-Host-PID", strconv.FormatUint(uint64(e.source.Process.HostPID), 10))
		req.Header.Set("X-VetoMesh-Start-Time-NS", strconv.FormatUint(e.source.Process.StartTimeNS, 10))
	}
	raw, err := c.readResponse(req, maxDeliveryReceipt)
	if err != nil {
		return DeliveryReceipt{}, err
	}
	var receipt DeliveryReceipt
	problems, err := kjson.UnmarshalStrict(raw, &receipt)
	if err != nil || len(problems) != 0 || !receipt.valid(c.dest.ID, c.dest.Boundary) || !receipt.matches(e) {
		return DeliveryReceipt{}, ErrBadCommitProof
	}
	return receipt, nil
}

func (c *CollectorClient) sendBatch(ctx context.Context, events []Envelope) ([]DeliveryReceipt, error) {
	if err := ValidateCollectorBatch(events); err != nil {
		return nil, err
	}
	input := make([]BatchEvent, len(events))
	for i, e := range events {
		o := e.source
		if o.Stream != c.dest.Stream {
			return nil, ErrUnauthenticated
		}
		input[i] = BatchEvent{Sequence: strconv.FormatUint(o.Sequence, 10), HostPID: o.Process.HostPID, Fact: o.Fact, Native: o.Native}
		if o.Process.StartTimeNS != 0 {
			input[i].StartTimeNS = strconv.FormatUint(o.Process.StartTimeNS, 10)
		}
	}
	body, err := json.Marshal(input)
	if err != nil || len(body) > MaxCollectorBatchWireBytes {
		return nil, ErrCollectorBatch
	}
	u := c.endpoint
	u.Path += "/batch"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	const maxBatchReceiptBytes = 256 << 10
	raw, err := c.readResponse(req, maxBatchReceiptBytes)
	if err != nil {
		return nil, err
	}
	var receipts []DeliveryReceipt
	problems, err := kjson.UnmarshalStrict(raw, &receipts)
	if err != nil || len(problems) != 0 || len(receipts) != len(events) {
		return nil, ErrBadCommitProof
	}
	for i, receipt := range receipts {
		if !receipt.valid(c.dest.ID, c.dest.Boundary) || !receipt.matches(events[i]) {
			return nil, ErrBadCommitProof
		}
	}
	return receipts, nil
}

func (c *CollectorClient) readResponse(req *http.Request, maxBytes int64) ([]byte, error) {
	res, err := c.client.Do(req)
	if err != nil {
		return nil, errors.Join(errors.New("collector request failed"), req.Context().Err())
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("collector returned HTTP %d", res.StatusCode)
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(res.Header.Values("Content-Type")) != 1 ||
		len(res.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrBadCommitProof
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, ErrBadCommitProof
	}
	return raw, nil
}
