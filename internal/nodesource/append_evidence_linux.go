package nodesource

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

// AppendEvidence identifies the exact admitted envelope and brackets its
// fresh local durable append. It carries no native payload or sink claim.
type AppendEvidence struct {
	Stream       telemetry.Stream `json:"stream"`
	Sequence     uint64           `json:"sequence"`
	EventID      string           `json:"eventID"`
	Digest       string           `json:"digest"`
	NativeSHA256 string           `json:"nativeSHA256"`
	StartedAt    time.Time        `json:"startedAt"`
	CompletedAt  time.Time        `json:"completedAt"`
	ElapsedNS    int64            `json:"elapsedNs"`
}

// EnableAppendEvidence opts in before Step or Run. It has no durable state.
func (s *Source) EnableAppendEvidence() {
	s.appendClock = time.Now
}

func measureAppend(e telemetry.Envelope, start, end time.Time) *AppendEvidence {
	if start.IsZero() || end.IsZero() {
		return nil
	}
	// Sub uses the producer's monotonic clock before conversion to wall UTC.
	elapsed := end.Sub(start)
	start, end = start.UTC(), end.UTC()
	if elapsed <= 0 || end.Before(start) {
		return nil
	}
	admitted := e.Source()
	digest, native := e.Digest(), sha256.Sum256(admitted.Native)
	return &AppendEvidence{
		Stream: admitted.Stream, Sequence: admitted.Sequence, EventID: e.ID(),
		Digest: hex.EncodeToString(digest[:]), NativeSHA256: hex.EncodeToString(native[:]),
		StartedAt: start, CompletedAt: end, ElapsedNS: elapsed.Nanoseconds(),
	}
}
