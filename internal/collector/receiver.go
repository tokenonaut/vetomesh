package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// Enrollment binds a TLS leaf fingerprint to one independently provisioned stream.
type Enrollment struct {
	LeafSHA256 string           `json:"leafSHA256"`
	Stream     telemetry.Stream `json:"stream"`
}

var part = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func streamPath(s telemetry.Stream) (string, error) {
	parts := []string{s.TenantID, s.ClusterUID, s.NodeUID, s.BootID, s.AgentInstanceID}
	for _, v := range parts {
		if !part.MatchString(v) {
			return "", errors.New("invalid enrolled stream")
		}
	}
	if s.Epoch == 0 {
		return "", errors.New("invalid enrolled epoch")
	}
	return "/v1/events/" + strings.Join(parts, "/") + "/" + strconv.FormatUint(s.Epoch, 10), nil
}

type endpoint struct {
	collector  *telemetry.Collector
	peers      map[[32]byte]peer
	slots      chan struct{}
	batchSlots chan struct{}
}
type peer struct {
	path   string
	stream telemetry.Stream
}

func NewReceiver(c *telemetry.Collector, enrollments []Enrollment) (http.Handler, error) {
	if c == nil || len(enrollments) == 0 || len(enrollments) > 4096 {
		return nil, errors.New("invalid receiver configuration")
	}
	h := &endpoint{collector: c, peers: make(map[[32]byte]peer), slots: make(chan struct{}, 16), batchSlots: make(chan struct{}, 2)}
	for _, e := range enrollments {
		key, ok := enrollmentFingerprint(e.LeafSHA256)
		if !ok {
			return nil, errors.New("invalid enrollment fingerprint")
		}
		if _, exists := h.peers[key]; exists {
			return nil, errors.New("duplicate enrollment fingerprint")
		}
		path, err := streamPath(e.Stream)
		if err != nil {
			return nil, err
		}
		h.peers[key] = peer{path: path, stream: e.Stream}
	}
	return h, nil
}

func enrollmentFingerprint(raw string) ([sha256.Size]byte, bool) {
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != raw {
		return [sha256.Size]byte{}, false
	}
	return [sha256.Size]byte(b), true
}

func authenticate(r *http.Request, peers map[[sha256.Size]byte]peer) (peer, bool) {
	if r.TLS == nil || !r.TLS.HandshakeComplete || len(r.TLS.PeerCertificates) == 0 {
		return peer{}, false
	}
	leaf := r.TLS.PeerCertificates[0]
	p, enrolled := peers[sha256.Sum256(leaf.Raw)]
	if !enrolled {
		return peer{}, false
	}
	now := time.Now()
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 || !bytes.Equal(chain[0].Raw, leaf.Raw) {
			continue
		}
		valid := true
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			return p, true
		}
	}
	return peer{}, false
}

func positive(raw string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(raw, 10, bits)
	return n, err == nil && n != 0 && strconv.FormatUint(n, 10) == raw
}

func process(headers http.Header) (telemetry.Process, bool) {
	pids, starts := headers.Values("X-VetoMesh-Host-PID"), headers.Values("X-VetoMesh-Start-Time-NS")
	if len(pids) == 0 && len(starts) == 0 {
		return telemetry.Process{}, true
	}
	if len(pids) != 1 || len(starts) != 1 {
		return telemetry.Process{}, false
	}
	p, pok := positive(pids[0], 32)
	s, sok := positive(starts[0], 64)
	return telemetry.Process{HostPID: uint32(p), StartTimeNS: s}, pok && sok
}

func (h *endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	p, ok := authenticate(r, h.peers)
	if !ok {
		w.WriteHeader(403)
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(400)
		return
	}
	i := strings.LastIndexByte(r.URL.Path, '/')
	if i < 0 || r.URL.Path[:i] != p.path {
		w.WriteHeader(403)
		return
	}
	if r.URL.Path[i+1:] == "batch" {
		h.ingestBatch(w, r, p)
		return
	}
	seq, ok := positive(r.URL.Path[i+1:], 64)
	proc, valid := process(r.Header)
	facts := r.Header.Values("X-VetoMesh-Fact")
	if !ok || !valid || len(facts) != 1 {
		w.WriteHeader(400)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(415)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(503)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, telemetry.MaxNativeBytes)
	native, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(413)
		} else {
			w.WriteHeader(400)
		}
		return
	}
	e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: p.stream, Sequence: seq, Fact: telemetry.ObservedFact(facts[0]), Process: proc, Native: native})
	if err != nil {
		w.WriteHeader(400)
		return
	}
	receipt, err := h.collector.Ingest(r.Context(), telemetry.PeerBinding(p.stream), e)
	if err != nil {
		writeIngestError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(deliveryReceipt(receipt, native))
}

func (h *endpoint) ingestBatch(w http.ResponseWriter, r *http.Request, p peer) {
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > telemetry.MaxCollectorBatchWireBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.batchSlots <- struct{}{}:
		defer func() { <-h.batchSlots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, telemetry.MaxCollectorBatchWireBytes)
	events, natives, err := decodeBatch(r.Body, p.stream)
	if err != nil {
		writeIngestError(w, err)
		return
	}
	receipts, err := h.collector.IngestBatch(r.Context(), telemetry.PeerBinding(p.stream), events)
	if err != nil {
		writeIngestError(w, err)
		return
	}
	out := make([]telemetry.DeliveryReceipt, len(receipts))
	for i, receipt := range receipts {
		out[i] = deliveryReceipt(receipt, natives[i])
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func decodeBatch(body io.Reader, stream telemetry.Stream) ([]telemetry.Envelope, [][]byte, error) {
	dec := json.NewDecoder(body)
	first, err := dec.Token()
	if err != nil {
		return nil, nil, malformedBatch(err)
	}
	if first != json.Delim('[') {
		return nil, nil, telemetry.ErrCollectorBatch
	}
	var events []telemetry.Envelope
	var natives [][]byte
	var total int
	for dec.More() {
		if len(events) == telemetry.MaxCollectorBatchRecords {
			return nil, nil, telemetry.ErrCollectorBatch
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, nil, malformedBatch(err)
		}
		if len(raw) > 2*telemetry.MaxNativeBytes {
			return nil, nil, &http.MaxBytesError{Limit: 2 * telemetry.MaxNativeBytes}
		}
		var item telemetry.BatchEvent
		problems, err := kjson.UnmarshalStrict(raw, &item)
		seq, ok := positive(item.Sequence, 64)
		if len(problems) != 0 || err != nil || !ok {
			return nil, nil, telemetry.ErrCollectorBatch
		}
		process := telemetry.Process{HostPID: item.HostPID}
		if item.StartTimeNS != "" {
			process.StartTimeNS, ok = positive(item.StartTimeNS, 64)
			if !ok {
				return nil, nil, telemetry.ErrCollectorBatch
			}
		}
		total += len(item.Native)
		if total > telemetry.MaxCollectorBatchNativeBytes || len(item.Native) > telemetry.MaxNativeBytes {
			return nil, nil, &http.MaxBytesError{Limit: telemetry.MaxCollectorBatchNativeBytes}
		}
		e, err := telemetry.BuildEnvelope(telemetry.Observation{Stream: stream, Sequence: seq, Process: process, Fact: item.Fact, Native: item.Native})
		if err != nil {
			return nil, nil, err
		}
		events, natives = append(events, e), append(natives, item.Native)
	}
	last, err := dec.Token()
	if err != nil {
		return nil, nil, malformedBatch(err)
	}
	if last != json.Delim(']') {
		return nil, nil, telemetry.ErrCollectorBatch
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, nil, malformedBatch(err)
	}
	return events, natives, nil
}

func malformedBatch(err error) error {
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		return err
	}
	return telemetry.ErrCollectorBatch
}

func writeIngestError(w http.ResponseWriter, err error) {
	var size *http.MaxBytesError
	switch {
	case errors.As(err, &size):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	case errors.Is(err, telemetry.ErrCollectorBatch), errors.Is(err, telemetry.ErrInvalidObservation):
		w.WriteHeader(http.StatusBadRequest)
	case errors.Is(err, telemetry.ErrConflict):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, telemetry.ErrCollectorBatchUnsupported):
		w.WriteHeader(http.StatusNotImplemented)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func deliveryReceipt(receipt telemetry.Receipt, native []byte) telemetry.DeliveryReceipt {
	rawHash := sha256.Sum256(native)
	return telemetry.DeliveryReceipt{
		EventID: receipt.EventID, Fact: receipt.Fact, NativeSHA256: hex.EncodeToString(rawHash[:]), Digest: hex.EncodeToString(receipt.Digest[:]),
		Boundary: receipt.Boundary, BoundaryID: receipt.BoundaryID, AckID: receipt.AckID, CommittedAt: receipt.CommittedAt,
	}
}
