package observation

import (
	"crypto/sha256"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

// A publisher owns the readers, the enrolled runtime source, a single expected
// workload, and their local publication store for the lifetime of this intent.
type bindingPublisher struct {
	pods, nodes *kubeinventory.Collector
	peer        *runtimeEnrollmentOwner
	expected    runtimeFrameClaim
	config      config
	store       *store
}

func newBindingPublisher(c config, api kubeAPIEnrollment, peer *runtimeEnrollmentOwner, expected runtimeFrameClaim, maxAge, maxSkew time.Duration) (*bindingPublisher, error) {
	pod, node, rt := c.sources[pods], c.sources[nodes], c.sources[runtime]
	if peer == nil || !expected.valid() || !qualifiedContainerID(expected.workload.containerID) ||
		expected.intent != c.intent || expected.scope != peer.enrolled.scope ||
		expected.scope.source != rt.source || expected.scope.tenant != rt.tenant ||
		expected.scope.clusterUID != rt.cluster || expected.scope.sourceEpoch != rt.epoch ||
		peer.enrolled.trustRevision != c.trustRevision || peer.enrolled.peerURI != rt.principal ||
		peer.enrolled.enrollmentID != rt.enrollment || peer.enrolled.endpointID != rt.endpoint ||
		!api.pod.permits(pod, c.intent, c.trustRevision) || !api.node.permits(node, c.intent, c.trustRevision) ||
		pod.endpoint != api.origin || node.endpoint != api.origin || pod.namespace != api.namespace ||
		pod.selector != "" || rt.selector != "" {
		return nil, errScope
	}
	st, err := newStore(c, time.Now, maxAge, maxSkew)
	if err != nil {
		return nil, err
	}
	pc, nc, err := newKubeAPICollectors(api)
	if err != nil {
		return nil, err
	}
	return &bindingPublisher{pods: pc, nodes: nc, peer: peer, expected: expected, config: st.config, store: st}, nil
}

// The guard is private to the store. A published value contains only copied
// provenance and the matched claim. Readers cannot change the guard via it.
type bindingGuard struct {
	publisher *bindingPublisher
	match     bindingMatch
}

func (g *bindingGuard) withCurrent(f func(peerValidity) error) error {
	p, m := g.publisher, g.match
	return kubeinventory.WithCurrentOriginalLists(p.pods, p.nodes, m.pods, m.nodes, func() error {
		return m.frame.withCurrentEnrollment(f)
	})
}

func (p *bindingPublisher) prepare(frame runtimeBoundFrame) (*candidate, error) {
	s := p.store
	a, err := s.start()
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*candidate, error) {
		_ = s.fail(a) // An intervening attempt owns its own failure state.
		return nil, err
	}
	if frame.owner != p.peer || frame.claim != p.expected || frame.trustRevision != p.config.trustRevision ||
		frame.generation == 0 || !frameMatchesBody(frame) {
		return fail(errScope)
	}
	scope := bindingMatchScope{p.expected.scope.tenant, p.expected.scope.clusterUID, p.config.sources[pods].namespace, p.expected.intent}
	match, found := matchBinding(p.pods, p.nodes, scope, frame)
	if !found {
		return fail(errIncomplete)
	}
	guard := &bindingGuard{publisher: p, match: match}
	var token *candidate
	err = guard.withCurrent(func(until peerValidity) error {
		for i, list := range [...]kubeinventory.ListLineage{match.pods, match.nodes} {
			if err := s.observeFrom(a, kubernetesListVector(p.config, slot(i), list), list.StartedAt); err != nil {
				return err
			}
		}
		if err := s.observeFrom(a, vector{source: p.config.sources[runtime], intent: p.expected.intent, trustRevision: frame.trustRevision,
			generation: frame.generation, digest: frame.digest, window: frame.window}, frame.localStartedAt); err != nil {
			return err
		}
		var err error
		token, err = s.prepareGuarded(a, guard, until)
		return err
	})
	if err != nil {
		return fail(err)
	}
	return token, nil
}

func frameMatchesBody(f runtimeBoundFrame) bool {
	if len(f.original) > runtimeFrameMaxBytes {
		return false
	}
	b := []byte(f.original)
	decoded, ok := decodeRuntimeBindingFrame(b)
	return ok && f.claim == decoded.claim && f.generation == decoded.generation &&
		f.window == decoded.window && f.digest == digest(sha256.Sum256(b))
}
