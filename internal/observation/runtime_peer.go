package observation

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

var errRuntimePeer = errors.New("runtime peer not enrolled for this scope")

type runtimeEvidenceKind uint8

const (
	runtimeBindingEvidence runtimeEvidenceKind = iota + 1
	runtimeCapabilityEvidence
)

type runtimePeerScope struct {
	source, tenant, clusterUID, nodeUID, bootID string
	sourceEpoch                                 uint64
	kind                                        runtimeEvidenceKind
}

// Enrollment comes from independent process policy, never a request. The
// certificate pin is SHA-256 of the entire enrolled leaf certificate DER.
type runtimePeerEnrollment struct {
	scope                    runtimePeerScope
	peerURI                  string
	enrollmentID, endpointID string
	leafSHA256               digest
	trustRevision            uint64
	expiresAt                time.Time
}

// A registration is immutable. Revocation and local publication serialize on
// the same lock. Re-enrollment gets a distinct owner, even for the same peer.
type runtimeEnrollmentOwner struct {
	mu                                       sync.Mutex
	enrolled                                 runtimePeerEnrollment
	revoked                                  bool
	clock                                    func() (time.Time, time.Time)
	lastUTC, lastLocal, localEnrollmentUntil time.Time
	// One ordered stream per enrolled source epoch and evidence kind.
	tipDeadline                  time.Time
	tipLocalStart, tipLocalUntil time.Time
	tipGeneration                uint64
	verifiedSPKI                 digest
	tipDigest                    digest
	tipClaim                     runtimeFrameClaim
	tipWindow                    window
	conflict                     bool
}

func newRuntimeEnrollmentOwner(e runtimePeerEnrollment) (*runtimeEnrollmentOwner, error) {
	now, local := processTimeSample()
	if !e.valid(now) {
		return nil, errRuntimePeer
	}
	return &runtimeEnrollmentOwner{enrolled: e, clock: processTimeSample, lastUTC: now, lastLocal: local,
		localEnrollmentUntil: local.Add(wall(e.expiresAt).Sub(now))}, nil
}

// Both readings come from the same instant. Keep the monotonic component
// for local deadlines, and use UTC for comparisons with transported facts.
func processTimeSample() (time.Time, time.Time) {
	now := time.Now()
	return wall(now), now
}

func (o *runtimeEnrollmentOwner) revoke() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.revoked = true
}

// do is a short local operation. It must not perform I/O or reenter the owner.
func (o *runtimeEnrollmentOwner) whileCurrent(do func(time.Time) error) error {
	if o == nil || o.clock == nil || do == nil {
		return errRuntimePeer
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now, local := o.clock()
	if o.revoked || now.IsZero() || local.IsZero() || local.Before(o.lastLocal) || now.Before(o.lastUTC) ||
		!local.Before(o.localEnrollmentUntil) || !o.enrolled.valid(now) {
		o.revoked = true
		return errRuntimePeer
	}
	o.lastUTC, o.lastLocal = now, local
	return do(now)
}

type runtimePeerSession struct {
	mu         sync.Mutex
	conn       *tls.Conn
	owner      *runtimeEnrollmentOwner
	validUntil time.Time
	localUntil time.Time
	invalid    bool
}

// Process wiring supplies the server-side connection after verified mTLS.
func bindRuntimePeer(conn *tls.Conn, owner *runtimeEnrollmentOwner) (*runtimePeerSession, error) {
	if conn == nil {
		return nil, errRuntimePeer
	}
	state := conn.ConnectionState()
	s := &runtimePeerSession{conn: conn, owner: owner}
	err := owner.whileCurrent(func(now time.Time) error {
		s.validUntil = runtimeTLSUntil(state, owner.enrolled, now)
		if s.validUntil.IsZero() {
			return errRuntimePeer
		}
		// The verified leaf is pinned by its DER for the lifetime of this owner.
		owner.verifiedSPKI = sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		s.localUntil = owner.lastLocal.Add(s.validUntil.Sub(now))
		if owner.localEnrollmentUntil.Before(s.localUntil) {
			s.localUntil = owner.localEnrollmentUntil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (e runtimePeerEnrollment) valid(now time.Time) bool {
	s := e.scope
	if e.trustRevision == 0 || !wall(now).Before(wall(e.expiresAt)) || e.leafSHA256 == (digest{}) ||
		!validRuntimePeerURI(e.peerURI) || s.sourceEpoch == 0 ||
		(s.kind != runtimeBindingEvidence && s.kind != runtimeCapabilityEvidence) {
		return false
	}
	for _, id := range []string{e.enrollmentID, e.endpointID, s.source, s.tenant, s.clusterUID, s.nodeUID, s.bootID} {
		if !bounded(id, 256, false) {
			return false
		}
	}
	return true
}

func runtimeTLSUntil(state tls.ConnectionState, e runtimePeerEnrollment, now time.Time) time.Time {
	if !state.HandshakeComplete || state.DidResume || state.Version < tls.VersionTLS12 ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return time.Time{}
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || len(leaf.Raw) == 0 || leaf.IsCA ||
		digest(sha256.Sum256(leaf.Raw)) != e.leafSHA256 ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != e.peerURI {
		return time.Time{}
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		clientAuth = clientAuth || usage == x509.ExtKeyUsageClientAuth
	}
	if !clientAuth {
		return time.Time{}
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(leaf) {
			continue
		}
		until := e.expiresAt
		current := true
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				current = false
				break
			}
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
		if current {
			return wall(until)
		}
	}
	return time.Time{}
}

// Use an exact SPIFFE URI SAN. Disallow ambiguous paths, URI adornments,
// noncanonical escaping, and wildcard identities.
func validRuntimePeerURI(id string) bool {
	if !bounded(id, 1024, false) {
		return false
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "spiffe" || u.Opaque != "" || u.User != nil ||
		u.Host == "" || u.Host != u.Hostname() || len(u.Host) > 255 || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != id ||
		!strings.HasPrefix(u.Path, "/") || u.Path == "/" || path.Clean(u.Path) != u.Path {
		return false
	}
	for _, c := range u.Host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	for _, c := range u.Path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("/._-", c)) {
			return false
		}
	}
	return true
}
