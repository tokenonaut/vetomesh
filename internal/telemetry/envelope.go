// Package telemetry defines an offline event, queue, and persistence contract.
// It does not act on events or authenticate network peers.
package telemetry

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"regexp"
)

const MaxNativeBytes = 1 << 20

var (
	ErrInvalidObservation = errors.New("invalid source observation")
	identityPart          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

type ObservedFact string

const (
	Matched         ObservedFact = "MATCHED"
	DenyReturned    ObservedFact = "DENY_RETURNED"
	OperationDenied ObservedFact = "OPERATION_DENIED"
)

// Stream is the stable source identity. An agent restart must use a new agent
// instance or advance a source-owned epoch before its sequence can restart.
type Stream struct {
	TenantID, ClusterUID, NodeUID, BootID, AgentInstanceID string
	Epoch                                                  uint64
}

func (s Stream) valid() bool {
	for _, part := range []string{s.TenantID, s.ClusterUID, s.NodeUID, s.BootID, s.AgentInstanceID} {
		if !identityPart.MatchString(part) {
			return false
		}
	}
	return s.Epoch != 0
}

// Process identifies an observed host process, or is zero when attribution is
// unknown. StartTimeNS is monotonic within the named boot.
type Process struct {
	HostPID     uint32
	StartTimeNS uint64
}

// Observation is supplied by the source. Fact is preserved, not certified;
// only a trusted runtime adapter can establish an OPERATION_DENIED boundary.
// Native must already have been authorized and appropriately redacted.
type Observation struct {
	Stream   Stream
	Sequence uint64
	Process  Process
	Fact     ObservedFact
	Native   []byte
}

// Envelope is the immutable local representation. It deliberately does not
// claim conformity with the complete versioned native wire schema.
type Envelope struct {
	source        Observation
	id, processID string
	digest        [32]byte
}

func (e Envelope) ID() string        { return e.id }
func (e Envelope) ProcessID() string { return e.processID }
func (e Envelope) Digest() [32]byte  { return e.digest }

// Source returns a copy. Queueing, retries and delivery receipts do not modify it.
func (e Envelope) Source() Observation {
	o := e.source
	o.Native = append([]byte(nil), o.Native...)
	return o
}

func BuildEnvelope(o Observation) (Envelope, error) {
	if !o.Stream.valid() || o.Sequence == 0 || len(o.Native) == 0 || len(o.Native) > MaxNativeBytes ||
		(o.Process.HostPID == 0) != (o.Process.StartTimeNS == 0) {
		return Envelope{}, ErrInvalidObservation
	}
	switch o.Fact {
	case Matched, DenyReturned, OperationDenied:
	default:
		return Envelope{}, ErrInvalidObservation
	}
	o.Native = append([]byte(nil), o.Native...)
	e := Envelope{source: o}
	s := o.Stream
	position := sha256.New()
	for _, part := range []string{"vetomesh-event-id-v1", s.TenantID, s.ClusterUID, s.NodeUID, s.BootID, s.AgentInstanceID} {
		field(position, []byte(part))
	}
	number(position, s.Epoch)
	number(position, o.Sequence)
	e.id = uuid(position)
	if o.Process.HostPID != 0 {
		p := sha256.New()
		for _, part := range []string{"vetomesh-process-id-v1", s.TenantID, s.ClusterUID, s.NodeUID, s.BootID} {
			field(p, []byte(part))
		}
		number(p, uint64(o.Process.HostPID))
		number(p, o.Process.StartTimeNS)
		e.processID = uuid(p)
	}
	digest := sha256.New()
	for _, part := range []string{"vetomesh-event-digest-v1", e.id, e.processID, string(o.Fact)} {
		field(digest, []byte(part))
	}
	field(digest, o.Native)
	copy(e.digest[:], digest.Sum(nil))
	return e, nil
}

func number(h hash.Hash, n uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	h.Write(b[:])
}

func field(h hash.Hash, value []byte) {
	number(h, uint64(len(value)))
	h.Write(value)
}

func uuid(h hash.Hash) string {
	x := h.Sum(nil)
	x[6] = (x[6] & 0x0f) | 0x80 // UUIDv8 with a project-specific hash.
	x[8] = (x[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", x[:4], x[4:6], x[6:8], x[8:10], x[10:16])
}
