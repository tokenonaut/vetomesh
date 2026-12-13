package observation

import (
	"strings"
	"sync"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
)

// ReleasePin is the selection installed separately from a verification request.
type ReleasePin struct {
	Registry, Repository, Manifest, Policy, Attestation, Report, Variant, Record string
	TrustRevision                                                                uint64
}

// The supervisor retains this owner across release and enrollment changes.
// The zero value has no selection. Replacement retires every earlier handle.
type diagnosticPolicy struct {
	mu            sync.Mutex
	revision      uint64
	trustRevision uint64
	policyDigest  string
	current       *diagnosticInstallation
}

type diagnosticInstallation struct {
	policy   *diagnosticPolicy
	bindings *bindingPublisher
	caps     *runtimeCapabilitySource
	pin      ReleasePin
	claimed  bool
}

// DiagnosticSources has no public issuer. Install and revocation belong to
// the same process supervisor as the authenticated readers.
type DiagnosticSources struct{ installed *diagnosticInstallation }

func (p *diagnosticPolicy) install(revision uint64, b *bindingPublisher, c *runtimeCapabilitySource, pin ReleasePin) (DiagnosticSources, error) {
	if p == nil || b == nil || c == nil || c.peer == nil || c.peer == b.peer {
		return DiagnosticSources{}, errScope
	}
	repo, err := location.Parse(strings.TrimPrefix(pin.Registry, "https://") + "/" + pin.Repository)
	if err != nil || repo.Origin != pin.Registry || repo.Path != pin.Repository ||
		!capabilityDigest.MatchString(pin.Policy) || !capabilityDigest.MatchString(pin.Attestation) ||
		c.release != (capabilityRelease{pin.Manifest, pin.Variant, pin.Record, pin.Report}) ||
		pin.TrustRevision != b.config.trustRevision || pin.TrustRevision != c.peer.enrolled.trustRevision {
		return DiagnosticSources{}, errScope
	}
	a, z := b.expected, c.target
	if a.intent != z.intent || a.workload != z.workload || a.scope.tenant != z.scope.tenant ||
		a.scope.clusterUID != z.scope.clusterUID || a.scope.nodeUID != z.scope.nodeUID || a.scope.bootID != z.scope.bootID ||
		c.peer.enrolled.peerURI == b.peer.enrolled.peerURI || c.peer.enrolled.leafSHA256 == b.peer.enrolled.leafSHA256 {
		return DiagnosticSources{}, errScope
	}
	for _, source := range b.config.sources {
		if source.enrollment == c.peer.enrolled.enrollmentID || source.source == z.scope.source {
			return DiagnosticSources{}, errScope
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if revision <= p.revision || pin.TrustRevision < p.trustRevision {
		return DiagnosticSources{}, errStale
	}
	if pin.TrustRevision == p.trustRevision {
		if p.current == nil {
			return DiagnosticSources{}, errStale
		}
		if pin.Policy != p.policyDigest {
			return DiagnosticSources{}, errConflict
		}
	}
	p.revision = revision
	p.trustRevision, p.policyDigest = pin.TrustRevision, pin.Policy
	p.current = &diagnosticInstallation{policy: p, bindings: b, caps: c, pin: pin}
	return DiagnosticSources{p.current}, nil
}

func (p *diagnosticPolicy) revoke() { p.mu.Lock(); defer p.mu.Unlock(); p.current = nil }

// Claim reserves this installed selection for one local diagnostic publisher.
func (s DiagnosticSources) Claim() bool {
	i := s.installed
	if i == nil {
		return false
	}
	i.policy.mu.Lock()
	defer i.policy.mu.Unlock()
	if i.policy.current != i || i.claimed {
		return false
	}
	i.claimed = true
	return true
}

// DiagnosticView is the identity of one set of immutable inputs. Its
// fields cannot be assembled from the diagnostic data exposed below.
type DiagnosticView struct {
	owner      *diagnosticInstallation
	roster     RosterView
	capability *runtimeCapabilityReceipt
}

func (s DiagnosticSources) Snapshot() (DiagnosticView, error) {
	i := s.installed
	if i == nil {
		return DiagnosticView{}, errScope
	}
	p := i.bindings
	r, err := p.rosterView(p.store.history())
	if err != nil {
		return DiagnosticView{}, err
	}
	c := i.caps
	c.peer.mu.Lock()
	receipt := c.current
	c.peer.mu.Unlock()
	v := DiagnosticView{i, r, receipt}
	if err := v.WithCurrent(func(DiagnosticMeasurement) error { return nil }); err != nil {
		return DiagnosticView{}, err
	}
	return v, nil
}

func (v DiagnosticView) Roster() RosterView { return v.roster }

// DiagnosticMeasurement contains copies. UTCUntil and LocalUntil are
// exclusive cutoffs on their respective clocks. Retain both through CAS.
type DiagnosticMeasurement struct {
	PolicyRevision, CapabilityGeneration      uint64
	CapabilityDigest                          [32]byte
	Pin                                       ReleasePin
	Target                                    inventory.TargetKey
	Slot                                      string
	Dimensions                                capabilities.CompatibilityDimensions
	Snapshot                                  capabilities.CapabilitySnapshot
	ObservedAt, LocalAt, UTCUntil, LocalUntil time.Time
}

// WithCurrent holds Pod, Node, binding enrollment, store, capability
// enrollment, and installed policy, in that order. The callback must only
// perform bounded local work and must not reenter any of these owners.
func (v DiagnosticView) WithCurrent(use func(DiagnosticMeasurement) error) error {
	i := v.owner
	if i == nil || use == nil || v.roster.guard == nil || v.roster.guard.publisher != i.bindings {
		return errScope
	}
	c, st := i.caps, i.bindings.store
	return v.roster.withPublication(func(p publication, _, rosterUntil time.Time) error {
		return c.withCurrent(v.capability, func(o runtimeCapabilityObservation) error {
			i.policy.mu.Lock()
			defer i.policy.mu.Unlock()
			if i.policy.current != i || !i.claimed {
				return errStale
			}
			// Both enrollment locks are held. Separate certificate identities
			// must also have proven possession of different private keys.
			if c.peer.verifiedSPKI == (digest{}) || i.bindings.peer.verifiedSPKI == (digest{}) ||
				c.peer.verifiedSPKI == i.bindings.peer.verifiedSPKI {
				return errRuntimePeer
			}
			// Collectors, both stream tips and the installed selection are now stable.
			now, err := st.sampleTime()
			if err != nil {
				return err
			}
			local := st.lastElapsed
			until := earlier(rosterUntil, earlier(o.validUntil, o.window.startedAt.Add(st.maxAge)))
			localUntil := earlier(st.currentUntil, earlier(c.peer.tipLocalUntil, c.peer.tipLocalStart.Add(st.maxAge)))
			if now.Before(c.peer.lastUTC) || local.Before(c.peer.lastLocal) || !now.Before(until) || !local.Before(localUntil) {
				return errTime
			}
			first, last := o.window.startedAt, o.window.observedAt
			localFirst := c.peer.tipLocalStart
			localLast := localFirst.Add(last.Sub(first))
			for j, vec := range p.vectors {
				first = earlier(first, vec.window.startedAt)
				if vec.window.observedAt.After(last) {
					last = vec.window.observedAt
				}
				win := st.tipElapsed[j]
				localFirst = earlier(localFirst, win.startedAt)
				if win.observedAt.After(localLast) {
					localLast = win.observedAt
				}
			}
			if last.Sub(first) > st.maxSkew || localLast.Sub(localFirst) > st.maxSkew {
				return errTime
			}
			scope, w := o.claim.scope, o.claim.workload
			return use(DiagnosticMeasurement{
				PolicyRevision: i.policy.revision, CapabilityGeneration: o.generation, CapabilityDigest: o.digest,
				Pin: i.pin, Target: inventory.WorkloadKey(scope.clusterUID, scope.nodeUID, scope.bootID, w.podUID, w.containerID),
				Slot: w.containerSlot, Dimensions: o.payload.Dimensions,
				Snapshot: capabilities.CapabilitySnapshot{Target: capabilities.NodeIdentity{ClusterUID: scope.clusterUID, NodeUID: scope.nodeUID, BootID: scope.bootID},
					Build: o.payload.Build, IssuedAt: o.window.observedAt, ExpiresAt: until,
					Profiles: []capabilities.ProfileEvidence{{Scope: o.payload.Scope, Effect: o.payload.Effect, Facts: o.payload.Facts}}},
				ObservedAt: now, LocalAt: local, UTCUntil: until, LocalUntil: localUntil,
			})
		})
	})
}
