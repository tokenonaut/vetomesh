package exporters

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
	"strconv"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/wrapperspb"
	kjson "sigs.k8s.io/json"
)

const collectorOTLPProfile = "otlp-collector-observation-v1"

type OTLPClient struct {
	endpoint string
	http     *http.Client
}

func NewOTLPClient(endpoint string, roots *x509.CertPool, identity tls.Certificate) (*OTLPClient, error) {
	url, err := url.Parse(endpoint)
	if err != nil || url.Scheme != "https" || url.Hostname() == "" || url.User != nil ||
		url.EscapedPath() != "/v1/logs" || url.ForceQuery || url.RawQuery != "" || url.Fragment != "" ||
		roots == nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, errors.New("OTLP requires an HTTPS /v1/logs endpoint, a trusted CA and a client certificate")
	}
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS13},
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    5 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
	}
	return &OTLPClient{endpoint: url.String(), http: &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func (c *OTLPClient) Close() {
	c.http.CloseIdleConnections()
}

// DestinationKey isolates checkpoints by destination URL and mapping profile.
func (c *OTLPClient) DestinationKey() string {
	digest := sha256.Sum256([]byte(collectorOTLPProfile + "\n" + c.endpoint))
	return hex.EncodeToString(digest[:])
}

type OTLPOutcome struct {
	Accepted   bool
	Warning    bool
	Retry      bool
	RetryAfter time.Duration
}

// Export sends one immutable collector observation. A downstream acceptance
// does not attest to the source fact or establish a downstream durable commit.
func (c *OTLPClient) Export(ctx context.Context, e telemetry.Envelope, committedAt time.Time) (OTLPOutcome, error) {
	payload, err := mapCollectorObservation(e, committedAt)
	if err != nil {
		return OTLPOutcome{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return OTLPOutcome{}, errors.New("could not create OTLP request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return OTLPOutcome{Retry: true}, errors.New("OTLP transport failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		outcome := OTLPOutcome{}
		switch res.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			outcome.Retry = true
			outcome.RetryAfter = retryAfter(res.Header.Get("Retry-After"), time.Now())
		}
		return outcome, fmt.Errorf("OTLP receiver returned HTTP %d", res.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return OTLPOutcome{}, errors.New("invalid OTLP response format")
	}
	const maxResponse = 16 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return OTLPOutcome{Retry: true}, errors.New("could not read OTLP response")
	}
	if len(body) > maxResponse {
		return OTLPOutcome{}, errors.New("OTLP response exceeds size limit")
	}
	return readOTLPOutcome(body)
}

func retryAfter(value string, now time.Time) time.Duration {
	const maxDelay = 24 * time.Hour
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		return time.Duration(min(seconds, uint64(maxDelay/time.Second))) * time.Second
	}
	if timestamp, err := http.ParseTime(value); err == nil {
		return min(max(timestamp.Sub(now), 0), maxDelay)
	}
	return 0
}

func readOTLPOutcome(body []byte) (OTLPOutcome, error) {
	var response struct {
		Partial json.RawMessage `json:"partialSuccess"`
	}
	invalid := errors.New("invalid OTLP acknowledgement")
	if !decodeObject(body, &response) {
		return OTLPOutcome{}, invalid
	}
	if len(response.Partial) == 0 || bytes.Equal(response.Partial, []byte("null")) {
		return OTLPOutcome{Accepted: true}, nil
	}
	var partial struct {
		Rejected json.RawMessage `json:"rejectedLogRecords"`
		Message  string          `json:"errorMessage"`
	}
	if !decodeObject(response.Partial, &partial) {
		return OTLPOutcome{}, invalid
	}
	var count wrapperspb.Int64Value
	if len(partial.Rejected) != 0 && !bytes.Equal(partial.Rejected, []byte("null")) {
		if err := protojson.Unmarshal(partial.Rejected, &count); err != nil {
			return OTLPOutcome{}, invalid
		}
	}
	switch count.Value {
	case 0:
		return OTLPOutcome{Accepted: true, Warning: partial.Message != ""}, nil
	case 1:
		return OTLPOutcome{}, errors.New("OTLP receiver rejected the observation")
	default:
		return OTLPOutcome{}, invalid
	}
}

func decodeObject(data []byte, target any) bool {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return false
	}
	problems, err := kjson.UnmarshalStrict(data, target)
	return err == nil && len(problems) == 0
}

func mapCollectorObservation(e telemetry.Envelope, committedAt time.Time) ([]byte, error) {
	if e.ID() == "" || committedAt.UnixNano() <= 0 {
		return nil, errors.New("missing committed collector identity or timestamp")
	}
	source := e.Source()
	r := record{ObservedTimeUnixNano: strconv.FormatInt(committedAt.UnixNano(), 10)}
	r.Body.Native = source.Native
	digest := e.Digest()
	native := sha256.Sum256(source.Native)
	r.add("event_id", e.ID())
	r.add("envelope.sha256", "sha256:"+hex.EncodeToString(digest[:]))
	r.add("source.sha256", "sha256:"+hex.EncodeToString(native[:]))
	r.add("source.encoding", "opaque")
	r.add("stream.tenant_id", source.Stream.TenantID)
	r.add("stream.cluster_uid", source.Stream.ClusterUID)
	r.add("stream.node_uid", source.Stream.NodeUID)
	r.add("stream.boot_id", source.Stream.BootID)
	r.add("stream.agent_instance_id", source.Stream.AgentInstanceID)
	r.add("stream.epoch", strconv.FormatUint(source.Stream.Epoch, 10))
	r.add("sequence", strconv.FormatUint(source.Sequence, 10))
	r.add("evidence.observed_fact", string(source.Fact))
	if e.ProcessID() != "" {
		r.add("process.entity_id", e.ProcessID())
		r.add("process.host_pid", strconv.FormatUint(uint64(source.Process.HostPID), 10))
		r.add("process.start_time_ns", strconv.FormatUint(source.Process.StartTimeNS, 10))
	}
	return marshalOTLPLog(r, collectorOTLPProfile)
}
