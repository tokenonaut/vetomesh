package telemetry

import "context"

const (
	MaxCollectorBatchRecords     = 256
	MaxCollectorBatchNativeBytes = 8 << 20
	MaxCollectorBatchWireBytes   = 16 << 20
)

// BatchEvent carries the pledged source position and facts. The receiver
// supplies the stream from its independent TLS enrollment.
type BatchEvent struct {
	Sequence    string       `json:"sequence"`
	HostPID     uint32       `json:"hostPID,omitempty"`
	StartTimeNS string       `json:"startTimeNS,omitempty"`
	Fact        ObservedFact `json:"fact"`
	Native      []byte       `json:"native"`
}

type BatchStore interface {
	Store
	CommitBatch(context.Context, []Envelope) ([]CommitProof, error)
}

// ValidateCollectorBatch bounds a collected group before encoding or persistence.
func ValidateCollectorBatch(events []Envelope) error {
	if len(events) == 0 || len(events) > MaxCollectorBatchRecords {
		return ErrCollectorBatch
	}
	var total int
	for _, e := range events {
		if e.id == "" {
			return ErrInvalidObservation
		}
		total += len(e.source.Native)
		if total > MaxCollectorBatchNativeBytes {
			return ErrCollectorBatch
		}
	}
	return nil
}

// IngestBatch authenticates the complete group before persistence and returns
// only a complete, validated array of receipts in input order.
func (c *Collector) IngestBatch(ctx context.Context, peer PeerBinding, events []Envelope) ([]Receipt, error) {
	if err := ValidateCollectorBatch(events); err != nil {
		return nil, err
	}
	if !Stream(peer).valid() {
		return nil, ErrUnauthenticated
	}
	for _, event := range events {
		if event.source.Stream != Stream(peer) {
			return nil, ErrUnauthenticated
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, ok := c.store.(BatchStore)
	if !ok {
		return nil, ErrCollectorBatchUnsupported
	}
	proofs, err := store.CommitBatch(ctx, events)
	if err != nil {
		return nil, err
	}
	if len(proofs) != len(events) {
		return nil, ErrBadCommitProof
	}
	out := make([]Receipt, len(events))
	for i, p := range proofs {
		out[i], err = c.receipt(events[i], p)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
