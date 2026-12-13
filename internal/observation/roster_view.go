package observation

import (
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

// RosterView identifies a guarded publication issued by a bindingPublisher.
// The zero value and a superseded revision cannot produce current evidence.
type RosterView struct {
	guard    *bindingGuard
	revision uint64
}

func (p *bindingPublisher) rosterView(accepted publication) (RosterView, error) {
	if p == nil || accepted.owner != p.store || accepted.revision == 0 {
		return RosterView{}, errScope
	}
	s := p.store
	s.mu.Lock()
	guard := s.currentGuard
	ok := s.live && s.historical == accepted && guard != nil && guard.publisher == p
	s.mu.Unlock()
	if !ok {
		return RosterView{}, errHistorical
	}
	view := RosterView{guard, accepted.revision}
	if err := view.WithCurrent(func(time.Time) error { return nil }); err != nil {
		return RosterView{}, err
	}
	return view, nil
}

func (v RosterView) Revision() uint64 { return v.revision }

// WithCurrent holds Pod, Node, binding enrollment, then store locks in order.
// The callback receives the store's checked time. It must be short, perform
// no I/O, and never reenter these owners. A caller can use this for final CAS
// after preparing immutable data outside the guard.
func (v RosterView) WithCurrent(commit func(time.Time) error) error {
	if commit == nil {
		return errInvalid
	}
	return v.WithCurrentUntil(func(now, _ time.Time) error { return commit(now) })
}

// WithCurrentUntil also supplies the exclusive UTC cutoff projected from
// both clocks at the guarded sample. It has the same callback restrictions.
func (v RosterView) WithCurrentUntil(commit func(now, until time.Time) error) error {
	if commit == nil {
		return errInvalid
	}
	return v.withPublication(func(_ publication, now, until time.Time) error { return commit(now, until) })
}

func (v RosterView) withPublication(use func(publication, time.Time, time.Time) error) error {
	if v.guard == nil || v.revision == 0 {
		return errScope
	}
	s := v.guard.publisher.store
	return v.guard.withCurrent(func(peer peerValidity) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		p := s.historical
		if !s.live || p.revision != v.revision || s.currentGuard != v.guard {
			return errHistorical
		}
		now, until, err := s.currentBounds(peer)
		if err != nil {
			return err
		}
		return use(p, now, until)
	})
}

// RosterSource preserves enrollment, original acquisition bounds and the
// digest of the complete source projection (original frame bytes for runtime).
type RosterSource struct {
	SourceID, Reader, Tenant, ClusterUID, Enrollment, EndpointID string
	Namespace, Selector                                          string
	Epoch, Generation, TrustRevision, IntentRevision             uint64
	ContentDigest, IntentDigest                                  [32]byte
	ResourceVersion                                              string
	Window                                                       SourceWindow
}

type SourceWindow struct{ StartedAt, ObservedAt, ExpiresAt time.Time }

func kubernetesListVector(c config, i slot, list kubeinventory.ListLineage) vector {
	return vector{source: c.sources[i], intent: c.intent, trustRevision: c.trustRevision,
		generation: list.Generation, resourceVersion: list.ResourceVersion, digest: list.ContentDigest,
		window: window{list.StartedAt, list.CompletedAt, earlier(list.WatchDeadline, list.TLSValidUntil)}}
}

func rosterSource(v vector) RosterSource {
	b := v.source
	return RosterSource{
		SourceID: b.source, Reader: b.principal, Tenant: b.tenant, ClusterUID: b.cluster,
		Enrollment: b.enrollment, EndpointID: b.endpoint, Namespace: b.namespace, Selector: b.selector,
		Epoch: b.epoch, Generation: v.generation, TrustRevision: v.trustRevision, IntentRevision: v.intent.revision,
		ContentDigest: v.digest, IntentDigest: v.intent.digest, ResourceVersion: v.resourceVersion,
		Window: SourceWindow{v.window.startedAt, v.window.observedAt, v.window.expiresAt},
	}
}

// RosterInputs is a diagnostic copy. Only an issued view can enter a join.
type RosterInputs struct {
	Pods, Nodes                                []kubeinventory.OriginalRow
	PodSource, NodeSource, RuntimeSource       RosterSource
	NodeUID, BootID, PodUID, Slot, ContainerID string
	EvaluatedAt, ValidUntil                    time.Time
	MaxAge, MaxSkew                            time.Duration
}

// Read copies both original LISTs and then checks their exact lineages with
// the runtime and publication guards. No WATCH or selected-row copy can enter.
func (v RosterView) Read() (RosterInputs, error) {
	if v.guard == nil {
		return RosterInputs{}, errScope
	}
	p, m := v.guard.publisher, v.guard.match
	ps, err := p.pods.OriginalRows(m.pods)
	if err != nil {
		return RosterInputs{}, err
	}
	ns, err := p.nodes.OriginalRows(m.nodes)
	if err != nil {
		return RosterInputs{}, err
	}
	var data RosterInputs
	err = v.withPublication(func(accepted publication, _, until time.Time) error {
		c := accepted.target
		data = RosterInputs{
			Pods: ps, Nodes: ns, PodSource: rosterSource(accepted.vectors[pods]),
			NodeSource: rosterSource(accepted.vectors[nodes]), RuntimeSource: rosterSource(accepted.vectors[runtime]),
			NodeUID: c.scope.nodeUID, BootID: c.scope.bootID, PodUID: c.workload.podUID,
			Slot: c.workload.containerSlot, ContainerID: c.workload.containerID,
			EvaluatedAt: accepted.evaluatedAt, ValidUntil: until, MaxAge: p.store.maxAge, MaxSkew: p.store.maxSkew,
		}
		return nil
	})
	return data, err
}
