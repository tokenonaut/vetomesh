package collector

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

const (
	receiptPrefix    = "/v1/receipts/"
	receiptReadLimit = 4
)

// ReceiptEnrollment authorizes one independent reader for one destination and stream.
type ReceiptEnrollment struct {
	LeafSHA256    string           `json:"leafSHA256"`
	DestinationID string           `json:"destinationID"`
	Stream        telemetry.Stream `json:"stream"`
}

// ReceiptLookup reads published records from the serving destination.
// os.ErrNotExist means an exact miss on a usable store.
type ReceiptLookup interface {
	Read(id string) (telemetry.Envelope, telemetry.CommitProof, error)
}

type receiptEndpoint struct {
	store       ReceiptLookup
	destination string
	peers       map[[sha256.Size]byte]peer
	slots       chan struct{}
}

// NewReceiverWithReadback adds a receipt-only route alongside ordinary ingestion.
func NewReceiverWithReadback(c *telemetry.Collector, producers []Enrollment, store ReceiptLookup, destination string, readers []ReceiptEnrollment) (http.Handler, error) {
	ingest, err := NewReceiver(c, producers)
	if err != nil {
		return nil, err
	}
	if store == nil || !part.MatchString(destination) || len(readers) == 0 || len(readers) > 4096 {
		return nil, errors.New("invalid receipt reader configuration")
	}
	producerLeaves := make(map[string]bool, len(producers))
	for _, entry := range producers {
		producerLeaves[entry.LeafSHA256] = true
	}
	readback := &receiptEndpoint{store: store, destination: destination, peers: make(map[[sha256.Size]byte]peer, len(readers)),
		slots: make(chan struct{}, receiptReadLimit)}
	for _, entry := range readers {
		key, valid := enrollmentFingerprint(entry.LeafSHA256)
		if !valid || producerLeaves[entry.LeafSHA256] || entry.DestinationID != destination {
			return nil, errors.New("invalid or overlapping receipt reader enrollment")
		}
		if _, exists := readback.peers[key]; exists {
			return nil, errors.New("duplicate receipt reader fingerprint")
		}
		path, err := streamPath(entry.Stream)
		if err != nil {
			return nil, err
		}
		readback.peers[key] = peer{path: receiptPrefix + strings.TrimPrefix(path, "/v1/events/"), stream: entry.Stream}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, receiptPrefix) {
			readback.ServeHTTP(w, r)
			return
		}
		ingest.ServeHTTP(w, r)
	}), nil
}

func (h *receiptEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, ok := authenticate(r, h.peers)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	i := strings.LastIndexByte(r.URL.Path, '/')
	if r.URL.Path[:i] != p.path {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	sequence, ok := positive(r.URL.Path[i+1:], 64)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// Event identity depends only on stream and sequence, never the payload.
	identity, err := telemetry.BuildEnvelope(telemetry.Observation{
		Stream: p.stream, Sequence: sequence, Fact: telemetry.Matched, Native: []byte("identity"),
	})
	if err != nil || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	e, proof, err := h.store.Read(identity.ID())
	switch {
	case r.Context().Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case errors.Is(err, os.ErrNotExist):
		w.WriteHeader(http.StatusNotFound)
		return
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	source := e.Source()
	if source.Stream != p.stream || source.Sequence != sequence || e.ID() != identity.ID() ||
		proof.EventID != e.ID() || proof.Digest != e.Digest() || proof.Boundary != telemetry.FinalDestinationCommit ||
		proof.BoundaryID != h.destination || !part.MatchString(proof.AckID) || proof.CommittedAt.IsZero() ||
		proof.CommittedAt.Location() != time.UTC {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(deliveryReceipt(telemetry.Receipt{Fact: telemetry.ReceivedDurably, CommitProof: proof}, source.Native))
}
