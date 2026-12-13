package observation

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

const capabilityFrameMaxBytes = 64 << 10

var (
	capabilityDigest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	capabilityID     = regexp.MustCompile("^[a-z][a-z0-9]*([._-][a-z0-9]+)*$")
)

// These are references reported by the runtime. Only T02 verifies a release.
type capabilityRelease struct {
	Digest, VariantID, CompatibilityID, ReportDigest string
}

func (r capabilityRelease) valid() bool {
	return capabilityDigest.MatchString(r.Digest) && capabilityDigest.MatchString(r.ReportDigest) &&
		len(r.VariantID) <= 128 && capabilityID.MatchString(r.VariantID) &&
		len(r.CompatibilityID) <= 128 && capabilityID.MatchString(r.CompatibilityID)
}

type runtimeCapabilityPayload struct {
	Profile    *transferredProfile `json:",omitempty"`
	Effect     domain.Effect
	Scope      domain.AdaptationScope
	Release    capabilityRelease
	Build      capabilities.BuildFingerprint
	Dimensions capabilities.CompatibilityDimensions
	Facts      []capabilities.CapabilityFact
}

// Source configuration is installed once by trusted process wiring. Neither
// the connection nor its reported data selects a policy, target or clock.
type runtimeCapabilitySource struct {
	peer    *runtimeEnrollmentOwner
	target  runtimeFrameClaim
	build   capabilities.BuildFingerprint
	release capabilityRelease
	maxAge  time.Duration

	// Protected by peer.mu, including the comparison to its current stream tip.
	verifyProfile func(runtimeBoundFrame, runtimeCapabilityPayload, time.Time) bool
	current       *runtimeCapabilityReceipt
	latest        runtimeCapabilityObservation
}

// Only the pointer issued by its source identifies the current acquisition.
type runtimeCapabilityReceipt struct{ source *runtimeCapabilitySource }

type runtimeCapabilityObservation struct {
	claim         runtimeFrameClaim
	trustRevision uint64
	generation    uint64
	window        window
	digest        digest
	original      string
	validUntil    time.Time
	payload       runtimeCapabilityPayload
}

func newRuntimeCapabilitySource(peer *runtimeEnrollmentOwner, target runtimeFrameClaim, build capabilities.BuildFingerprint, release capabilityRelease, maxAge time.Duration) (*runtimeCapabilitySource, error) {
	if peer == nil || !target.validFor(runtimeCapabilityEvidence) || target.scope != peer.enrolled.scope ||
		!qualifiedContainerID(target.workload.containerID) || !exactBuild(build) || !release.valid() || maxAge <= 0 {
		return nil, errScope
	}
	return &runtimeCapabilitySource{peer: peer, target: target, build: build, release: release, maxAge: maxAge}, nil
}

// read consumes one observation on an exclusively owned, handshaken server
// connection. The transport owner closes it after this one-shot acquisition.
func (s *runtimeCapabilitySource) read(conn *tls.Conn) (*runtimeCapabilityReceipt, error) {
	if s == nil {
		return nil, errRuntimePeer
	}
	session, err := bindRuntimePeer(conn, s.peer)
	if err != nil {
		return nil, err
	}
	body, deadline, err := session.readBody(s.target, runtimeCapabilityEvidence, capabilityFrameMaxBytes)
	if err != nil {
		return nil, err
	}
	frame, data, ok := decodeRuntimeHeader(body, runtimeCapabilityEvidence)
	if !ok || !qualifiedContainerID(frame.claim.workload.containerID) {
		return nil, errRuntimeFrame
	}
	payload, ok := decodeRuntimeCapabilityPayload(frame, data)
	if !ok {
		if gap, valid := decodeNegative(data, frame, s.release); valid && frame.claim == s.target {
			err := session.accept(&frame, body, s.target, deadline, func(now time.Time) error {
				if !now.Before(s.validUntil(frame.window)) || !s.peer.lastLocal.Before(s.peer.tipLocalStart.Add(s.maxAge)) {
					return errTime
				}
				s.current = nil
				return nil
			})
			if err != nil {
				return nil, err
			}
			return nil, gap
		}
		if frame.claim != s.target {
			return nil, errRuntimeFrame
		}
		return nil, session.rejectCapabilityFrame(frame, body, deadline, s.maxAge)
	}
	var receipt *runtimeCapabilityReceipt
	err = session.accept(&frame, body, s.target, deadline, func(now time.Time) error {
		if (payload.Profile != nil) != (s.verifyProfile != nil) || (s.verifyProfile != nil && !s.verifyProfile(frame, payload, now)) {
			return errRuntimePeer
		}
		if payload.Build != s.build {
			return ErrNodeBuild
		}
		if payload.Release != s.release {
			return errScope
		}
		until := s.validUntil(frame.window)
		// Pin the first profile's limits on the shared generation. Even a
		// separately configured reader of the same stream cannot renew it.
		s.peer.tipDeadline = until
		if absoluteLimit := s.peer.lastLocal.Add(until.Sub(now)); absoluteLimit.Before(s.peer.tipLocalUntil) {
			s.peer.tipLocalUntil = absoluteLimit
		}
		if ageLimit := s.peer.tipLocalStart.Add(s.maxAge); ageLimit.Before(s.peer.tipLocalUntil) {
			s.peer.tipLocalUntil = ageLimit
		}
		if !now.Before(until) || !s.peer.lastLocal.Before(s.peer.tipLocalUntil) {
			return errTime
		}
		if s.current == nil || s.latest.digest != frame.digest {
			s.current = &runtimeCapabilityReceipt{s}
			s.latest = runtimeCapabilityObservation{claim: frame.claim, trustRevision: frame.trustRevision,
				generation: frame.generation, window: frame.window, digest: frame.digest, original: frame.original,
				validUntil: until, payload: payload}
		}
		receipt = s.current
		return nil
	})
	return receipt, err
}

// An invalid payload cannot advance the stream. A current, authenticated
// header can still establish that the issuer sent two different byte strings
// for the same workload and generation, even when only one payload is valid.
func (s *runtimePeerSession) rejectCapabilityFrame(f runtimeBoundFrame, body []byte, deadline time.Time, maxAge time.Duration) error {
	o := s.owner
	content := digest(sha256.Sum256(body))
	return o.whileCurrent(func(now time.Time) error {
		if !o.lastLocal.Before(deadline) || !now.Before(s.validUntil) {
			return errRuntimePeer
		}
		if f.window.observedAt.After(now) || !now.Before(f.window.expiresAt) || !now.Before(f.window.startedAt.Add(maxAge)) {
			return errTime
		}
		if f.claim == o.tipClaim && f.generation == o.tipGeneration && content != o.tipDigest {
			return o.fenceConflict(f)
		}
		return errRuntimeFrame
	})
}

func (s *runtimeCapabilitySource) validUntil(w window) time.Time {
	until := w.startedAt.Add(s.maxAge)
	if w.expiresAt.Before(until) {
		until = w.expiresAt
	}
	if s.peer.tipDeadline.Before(until) {
		until = s.peer.tipDeadline
	}
	return until
}

// withCurrent holds the enrollment stable through short local work. Lock it
// after the independent workload binding guard. Do not reenter either owner.
func (s *runtimeCapabilitySource) withCurrent(receipt *runtimeCapabilityReceipt, use func(runtimeCapabilityObservation) error) error {
	if s == nil || receipt == nil || receipt.source != s || use == nil {
		return errScope
	}
	return s.peer.whileCurrent(func(now time.Time) error {
		o := s.latest
		if s.current != receipt || s.peer.conflict || s.peer.tipGeneration != o.generation || s.peer.tipDigest != o.digest {
			return errStale
		}
		o.validUntil = s.validUntil(o.window)
		if elapsedCutoff := now.Add(s.peer.tipLocalUntil.Sub(s.peer.lastLocal)); elapsedCutoff.Before(o.validUntil) {
			o.validUntil = elapsedCutoff
		}
		if !now.Before(o.validUntil) {
			return errTime
		}
		o.payload.Facts = slices.Clone(o.payload.Facts)
		o.payload.Dimensions.ActiveLSMChain = slices.Clone(o.payload.Dimensions.ActiveLSMChain)
		o.payload.Dimensions.PersistentPolicyCapabilities = slices.Clone(o.payload.Dimensions.PersistentPolicyCapabilities)
		return use(o)
	})
}

// VMC1 uses the timed identity header and one closed compact JSON object.
// The only admitted spelling is Go's json.Marshal of the concrete payload.
// This rejects duplicate, absent, unknown or case-folded keys, alternate
// ordering or escapes, invalid UTF-8, and trailing data before acceptance.
func decodeRuntimeCapabilityPayload(f runtimeBoundFrame, data []byte) (runtimeCapabilityPayload, bool) {
	var p runtimeCapabilityPayload
	if json.Unmarshal(data, &p) != nil || !p.valid(f) {
		return runtimeCapabilityPayload{}, false
	}
	exact, err := json.Marshal(p)
	if err != nil || !bytes.Equal(data, exact) {
		return runtimeCapabilityPayload{}, false
	}
	return p, true
}

func exactToken(value string) bool {
	return bounded(value, 256, false) && !strings.ContainsAny(value, "*?")
}

func exactBuild(b capabilities.BuildFingerprint) bool {
	if !b.Valid() {
		return false
	}
	for _, v := range []string{b.Provider, b.ProviderMode, b.Architecture, b.KernelRelease, b.KernelBuildID,
		b.RuntimeBuild, b.CgroupMode, b.CNIBuild, b.CNIMode} {
		if !exactToken(v) {
			return false
		}
	}
	for _, combined := range []string{b.RuntimeBuild, b.CNIBuild} {
		name, version, ok := strings.Cut(combined, "@")
		if !ok || name == "" || version == "" || strings.Contains(version, "@") {
			return false
		}
	}
	return true
}

func boundedDimensions(list []string) bool {
	if len(list) == 0 || len(list) > 64 {
		return false
	}
	seen := make(map[string]bool, len(list))
	for _, v := range list {
		if !exactToken(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func (p runtimeCapabilityPayload) valid(f runtimeBoundFrame) bool {
	d := p.Dimensions
	if p.Effect != domain.Observe || p.Scope != domain.NodeRuntime || !p.Release.valid() || !exactBuild(p.Build) ||
		!capabilityDigest.MatchString(d.WorkloadImageDigest) || !boundedDimensions(d.ActiveLSMChain) ||
		!boundedDimensions(d.PersistentPolicyCapabilities) || len(p.Facts) == 0 || len(p.Facts) > 128 ||
		!d.MatchesListFacts(p.Facts) {
		return false
	}
	for _, v := range []string{d.KubernetesVersion, d.BackendName, d.BackendVersion, d.AdapterVersion, d.ApplicationBuildID, d.StartupGate} {
		if !exactToken(v) {
			return false
		}
	}
	for i, fact := range p.Facts {
		id := fact.ID
		if !exactToken(id.Name) || id.Kind == capabilities.Runtime && strings.HasPrefix(id.Name, "signed-tuple.") {
			return false
		}
		if i > 0 {
			prev := p.Facts[i-1].ID
			if prev.Kind > id.Kind || prev.Kind == id.Kind && prev.Name >= id.Name {
				return false
			}
		}
	}
	scope := f.claim.scope
	snapshot := capabilities.CapabilitySnapshot{
		Target: capabilities.NodeIdentity{ClusterUID: scope.clusterUID, NodeUID: scope.nodeUID, BootID: scope.bootID},
		Build:  p.Build, IssuedAt: f.window.observedAt, ExpiresAt: f.window.expiresAt,
		Profiles: []capabilities.ProfileEvidence{{Scope: p.Scope, Effect: p.Effect, Facts: p.Facts}},
	}
	return snapshot.Valid()
}
