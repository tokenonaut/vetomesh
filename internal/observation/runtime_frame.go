package observation

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	runtimeFrameMaxBytes = 4096
	runtimeFrameTimeout  = 2 * time.Second
	runtimeFrameMagic    = "VMR2"
)

var errRuntimeFrame = errors.New("invalid or incomplete runtime binding frame")

type runtimeWorkload struct {
	podUID, containerSlot, containerID string
}

type runtimeFrameClaim struct {
	scope    runtimePeerScope
	intent   intent
	workload runtimeWorkload
}

// This is a channel-bound input for future corroboration, not an issued
// observation or an assertion of residency, freshness, or protection.
type runtimeBoundFrame struct {
	claim          runtimeFrameClaim
	trustRevision  uint64
	generation     uint64
	window         window
	owner          *runtimeEnrollmentOwner
	validUntil     time.Time
	localStartedAt time.Time
	original       string
	digest         digest
}

// readBindingFrame consumes one frame from this session's exact bound TLS
// connection. Trusted wiring must exclusively own the connection, supply the
// current independently derived expected tuple, and close the connection
// after this one-shot attempt. No enrollment lock is held during the read.
// No decoder path publishes or issues authority.
func (s *runtimePeerSession) readBindingFrame(expected runtimeFrameClaim) (runtimeBoundFrame, error) {
	body, deadline, err := s.readBody(expected, runtimeBindingEvidence, runtimeFrameMaxBytes)
	if err != nil {
		return runtimeBoundFrame{}, err
	}
	frame, ok := decodeRuntimeBindingFrame(body)
	if !ok {
		return runtimeBoundFrame{}, errRuntimeFrame
	}
	if err := s.accept(&frame, body, expected, deadline, nil); err != nil {
		return runtimeBoundFrame{}, err
	}
	return frame, nil
}

func (s *runtimePeerSession) readBody(expected runtimeFrameClaim, kind runtimeEvidenceKind, limit uint32) ([]byte, time.Time, error) {
	if s == nil {
		return nil, time.Time{}, errRuntimePeer
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.invalid || s.conn == nil || s.owner == nil {
		return nil, time.Time{}, errRuntimePeer
	}
	defer func() { s.invalid = true }()

	if !expected.validFor(kind) || expected.scope != s.owner.enrolled.scope {
		return nil, time.Time{}, errRuntimePeer
	}
	var deadline time.Time
	err := s.owner.whileCurrent(func(now time.Time) error {
		local := s.owner.lastLocal
		if !now.Before(s.validUntil) || !local.Before(s.localUntil) {
			return errRuntimePeer
		}
		deadline = local.Add(min(runtimeFrameTimeout, s.validUntil.Sub(now), s.localUntil.Sub(local)))
		return nil
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return nil, time.Time{}, errRuntimeFrame
	}
	var size [4]byte
	if _, err := io.ReadFull(s.conn, size[:]); err != nil {
		return nil, time.Time{}, errRuntimeFrame
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit {
		return nil, time.Time{}, errRuntimeFrame
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(s.conn, body); err != nil {
		return nil, time.Time{}, errRuntimeFrame
	}
	return body, deadline, nil
}

// accept serializes the final enrollment check and stream update. An admitted
// replacement for this slot supersedes prior evidence even on a mismatch.
func (s *runtimePeerSession) accept(frame *runtimeBoundFrame, body []byte, expected runtimeFrameClaim, deadline time.Time, admit func(time.Time) error) error {
	if frame.claim.scope != expected.scope || frame.claim.intent != expected.intent ||
		frame.claim.workload.podUID != expected.workload.podUID ||
		frame.claim.workload.containerSlot != expected.workload.containerSlot {
		return errRuntimeFrame
	}
	frame.validUntil = s.validUntil
	frame.original = string(body)
	frame.digest = digest(sha256.Sum256(body))
	return s.owner.whileCurrent(func(now time.Time) error {
		if !s.owner.lastLocal.Before(deadline) || !now.Before(s.validUntil) {
			return errRuntimePeer
		}
		if frame.generation != 0 && (frame.window.observedAt.After(now) || !now.Before(frame.window.expiresAt)) {
			return errTime
		}
		if frame.generation != 0 {
			if err := s.owner.advance(*frame, s.localUntil); err != nil {
				return err
			}
			frame.localStartedAt = s.owner.tipLocalStart
			if !s.owner.lastLocal.Before(s.owner.tipLocalUntil) {
				return errTime
			}
		}
		if frame.claim != expected {
			return errRuntimeFrame
		}
		frame.owner = s.owner
		frame.trustRevision = s.owner.enrolled.trustRevision
		if admit != nil {
			return admit(now)
		}
		return nil
	})
}

// A later acquisition must start and finish after both conflicting reports.
func (o *runtimeEnrollmentOwner) fenceConflict(f runtimeBoundFrame) error {
	o.tipGeneration = f.generation
	if f.window.startedAt.After(o.tipWindow.startedAt) {
		o.tipWindow.startedAt = f.window.startedAt
	}
	if f.window.observedAt.After(o.tipWindow.observedAt) {
		o.tipWindow.observedAt = f.window.observedAt
	}
	o.conflict = true
	return errConflict
}

// advance records a complete timed frame while holding the enrollment lock.
// An equivocation fences both variants until a strictly newer acquisition.
func (o *runtimeEnrollmentOwner) advance(f runtimeBoundFrame, localUntil time.Time) error {
	localStart := o.lastLocal.Add(f.window.startedAt.Sub(o.lastUTC))
	if expiry := o.lastLocal.Add(f.window.expiresAt.Sub(o.lastUTC)); expiry.Before(localUntil) {
		localUntil = expiry
	}
	switch {
	case f.generation < o.tipGeneration:
		return errStale
	case f.generation == o.tipGeneration:
		if o.tipDigest != f.digest {
			return o.fenceConflict(f)
		}
		if o.conflict {
			return errConflict
		}
		// Exact replay cannot extend the prior certificate bound.
		if f.validUntil.Before(o.tipDeadline) {
			o.tipDeadline = f.validUntil
		}
		if localUntil.Before(o.tipLocalUntil) {
			o.tipLocalUntil = localUntil
		}
		return nil
	case o.tipGeneration != 0:
		newWindow := f.window.startedAt.After(o.tipWindow.startedAt) && f.window.observedAt.After(o.tipWindow.observedAt)
		if !newWindow {
			// A slot cannot acquire a replacement and reacquire its old
			// instance from the same observation. Fence that whole window.
			if f.claim.scope.kind == runtimeCapabilityEvidence || f.claim != o.tipClaim || o.conflict {
				return o.fenceConflict(f)
			}
			return errStale
		}
	}
	o.tipDeadline = f.validUntil
	o.tipLocalStart, o.tipLocalUntil = localStart, localUntil
	o.tipClaim = f.claim
	o.tipGeneration, o.tipDigest, o.tipWindow, o.conflict = f.generation, f.digest, f.window, false
	return nil
}

// Both cutoffs are exclusive. The elapsed cutoff is pinned at intake and
// cannot be reconstructed from current UTC after a partial clock correction.
type peerValidity struct{ utc, elapsed time.Time }

// Holds the same enrollment lock used by revoke through the local CAS.
// VMR1 has no source window or generation and cannot enter publication.
func (f runtimeBoundFrame) withCurrentEnrollment(commit func(peerValidity) error) error {
	if f.generation == 0 || commit == nil {
		return errRuntimeFrame
	}
	return f.owner.whileCurrent(func(now time.Time) error {
		if f.owner.conflict || f.owner.tipGeneration != f.generation || f.owner.tipDigest != f.digest ||
			f.localStartedAt.IsZero() || f.localStartedAt != f.owner.tipLocalStart {
			return errStale
		}
		if !now.Before(f.owner.tipDeadline) || !now.Before(f.owner.tipWindow.expiresAt) || !f.owner.lastLocal.Before(f.owner.tipLocalUntil) {
			return errTime
		}
		return commit(peerValidity{f.owner.tipDeadline, f.owner.tipLocalUntil})
	})
}

func (c runtimeFrameClaim) valid() bool {
	return c.validFor(runtimeBindingEvidence)
}

func (c runtimeFrameClaim) validFor(kind runtimeEvidenceKind) bool {
	if c.scope.kind != kind || c.scope.sourceEpoch == 0 ||
		c.intent.revision == 0 || c.intent.digest == (digest{}) || !namespace(c.workload.containerSlot) {
		return false
	}
	for _, v := range []string{c.scope.source, c.scope.tenant, c.scope.clusterUID, c.scope.nodeUID, c.scope.bootID,
		c.workload.podUID, c.workload.containerID} {
		if !bounded(v, 256, false) {
			return false
		}
	}
	return true
}

// VMR2 adds source generation and three unsigned UTC Unix millisecond
// timestamps before the identity strings of VMR1. The producer's original
// window is part of the authenticated bytes. Receiving a frame cannot renew it.
func decodeRuntimeBindingFrame(b []byte) (runtimeBoundFrame, bool) {
	if len(b) > runtimeFrameMaxBytes {
		return runtimeBoundFrame{}, false
	}
	frame, rest, ok := decodeRuntimeHeader(b, runtimeBindingEvidence)
	if !ok || len(rest) != 0 {
		return runtimeBoundFrame{}, false
	}
	return frame, true
}

func decodeRuntimeHeader(b []byte, kind runtimeEvidenceKind) (runtimeBoundFrame, []byte, bool) {
	const prefix = 4 + 1 + 8 + 8 + 32
	var f runtimeBoundFrame
	if len(b) < prefix {
		return f, nil, false
	}
	version := string(b[:4])
	switch kind {
	case runtimeBindingEvidence:
		if version != "VMR1" && version != runtimeFrameMagic {
			return f, nil, false
		}
	case runtimeCapabilityEvidence:
		if version != "VMC1" {
			return f, nil, false
		}
	default:
		return f, nil, false
	}
	c := &f.claim
	c.scope.kind = runtimeEvidenceKind(b[4])
	c.scope.sourceEpoch = binary.BigEndian.Uint64(b[5:13])
	c.intent.revision = binary.BigEndian.Uint64(b[13:21])
	copy(c.intent.digest[:], b[21:prefix])
	b = b[prefix:]
	if version != "VMR1" {
		if len(b) < 32 {
			return runtimeBoundFrame{}, nil, false
		}
		f.generation = binary.BigEndian.Uint64(b)
		b = b[8:]
		for _, dst := range []*time.Time{&f.window.startedAt, &f.window.observedAt, &f.window.expiresAt} {
			ms := binary.BigEndian.Uint64(b)
			if ms == 0 || ms > 253402300799999 {
				return runtimeBoundFrame{}, nil, false
			}
			*dst = time.UnixMilli(int64(ms)).UTC()
			b = b[8:]
		}
		if f.generation == 0 || f.window.observedAt.Before(f.window.startedAt) || !f.window.observedAt.Before(f.window.expiresAt) {
			return runtimeBoundFrame{}, nil, false
		}
	}
	for _, dst := range []*string{&c.scope.source, &c.scope.tenant, &c.scope.clusterUID, &c.scope.nodeUID, &c.scope.bootID,
		&c.workload.podUID, &c.workload.containerSlot, &c.workload.containerID} {
		if len(b) < 2 {
			return runtimeBoundFrame{}, nil, false
		}
		n := int(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
		if n == 0 || n > 256 || len(b) < n {
			return runtimeBoundFrame{}, nil, false
		}
		*dst = string(b[:n])
		b = b[n:]
	}
	if !c.validFor(kind) {
		return runtimeBoundFrame{}, nil, false
	}
	return f, b, true
}
