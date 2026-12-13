package observation

import (
	"context"
	"time"

	"github.com/tokenonaut/vetomesh/internal/kubeinventory"
)

const kubernetesSlotCount = nodes + 1

// ExpectedRosterReadConfig binds the two administrator-enrolled Kubernetes
// readers to one intent. The tokens are scoped independently by kind.
type ExpectedRosterReadConfig struct {
	TenantID, ClusterUID                   string
	Origin, Namespace, PodToken, NodeToken string
	KubernetesCA                           []byte
	IntentRevision, TrustRevision          uint64
	IntentDigest                           [32]byte
	ValidUntil                             time.Time
}

// ExpectedRosterView seals the original Pod and Node LISTs for one observation.
// It contains no runtime enrollment or proof. The zero value is invalid.
type ExpectedRosterView struct{ guard *expectedRosterGuard }

type expectedRosterGuard struct {
	ctx                              context.Context
	pod, node                        *kubeinventory.Collector
	pl, nl                           kubeinventory.ListLineage
	store                            *store
	evaluatedAt, until, elapsedUntil time.Time
}

// ReadExpectedRoster acquires a full namespace Pod LIST and a full Node LIST
// through the enrolled readers. Both original LISTs need accepted WATCHes.
// The caller must keep ctx alive for the lifetime of the resulting view.
func ReadExpectedRoster(ctx context.Context, c ExpectedRosterReadConfig) (ExpectedRosterView, error) {
	const maxAge, maxSkew = 10 * time.Second, 5 * time.Second
	validUntil := earlier(c.ValidUntil, time.Now().Add(maxAge))
	attempt, cancel := context.WithDeadline(ctx, validUntil)
	published := false
	defer func() {
		if !published {
			cancel()
		}
	}()
	if err := attempt.Err(); err != nil {
		return ExpectedRosterView{}, err
	}
	validUntil, _ = attempt.Deadline()
	i := intent{c.IntentRevision, c.IntentDigest}
	pod := binding{kind: pods, source: "kubernetes-pods", tenant: c.TenantID, cluster: c.ClusterUID,
		enrollment: "pod-reader", principal: "pod-reader", endpoint: c.Origin, namespace: c.Namespace, epoch: c.TrustRevision}
	node := binding{kind: nodes, source: "kubernetes-nodes", tenant: c.TenantID, cluster: c.ClusterUID,
		enrollment: "node-reader", principal: "node-reader", endpoint: c.Origin, epoch: c.TrustRevision}
	cfg := config{intent: i, trustRevision: c.TrustRevision, dependencyUntil: validUntil, sources: [slotCount]binding{pod, node}}
	s, err := newSourceStore(cfg, time.Now, maxAge, maxSkew, kubernetesSlotCount)
	if err != nil {
		return ExpectedRosterView{}, err
	}
	api := kubeAPIEnrollment{origin: c.Origin, namespace: c.Namespace, caPEM: c.KubernetesCA,
		pod: kubeReaderEnrollment{pod, i, c.TrustRevision, c.PodToken}, node: kubeReaderEnrollment{node, i, c.TrustRevision, c.NodeToken}}
	pc, nc, err := newKubeAPICollectors(api)
	if err != nil {
		return ExpectedRosterView{}, err
	}
	g := &expectedRosterGuard{ctx: attempt, pod: pc, node: nc, store: s}
	if err := g.acquire(); err != nil {
		return ExpectedRosterView{}, err
	}
	published = true
	return ExpectedRosterView{g}, nil
}

func (g *expectedRosterGuard) acquire() error {
	failures := make(chan error, 2)
	go func() { failures <- g.pod.RunOnce(g.ctx) }()
	go func() { failures <- g.node.RunOnce(g.ctx) }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		g.pl, g.nl = g.pod.CurrentOriginalList(), g.node.CurrentOriginalList()
		if g.pl.Generation != 0 && g.nl.Generation != 0 {
			break
		}
		select {
		case <-g.ctx.Done():
			return g.ctx.Err()
		case err := <-failures:
			if err == nil {
				return errIncomplete
			}
			return err
		case <-tick.C:
		}
	}
	return g.withSources(func() error {
		s := g.store
		for i, list := range [...]kubeinventory.ListLineage{g.pl, g.nl} {
			v := kubernetesListVector(s.config, slot(i), list)
			if err := s.observeCurrent(v, list.StartedAt); err != nil {
				return err
			}
		}
		now, err := s.sampleTime()
		if err != nil {
			return err
		}
		until, err := s.sourceValidity(now, kubernetesSlotCount)
		if err != nil {
			return err
		}
		elapsedUntil := s.sourceDeadline(until, kubernetesSlotCount)
		if !s.lastElapsed.Before(elapsedUntil) {
			return errTime
		}
		g.evaluatedAt, g.until, g.elapsedUntil = now, until, elapsedUntil
		return g.ctx.Err()
	})
}

func (g *expectedRosterGuard) withSources(commit func() error) error {
	return kubeinventory.WithCurrentOriginalLists(g.pod, g.node, g.pl, g.nl, func() error {
		g.store.mu.Lock()
		defer g.store.mu.Unlock()
		if err := g.ctx.Err(); err != nil {
			return err
		}
		return commit()
	})
}

// WithCurrentUntil rechecks both original lists and projects the exclusive
// cutoff. The callback runs under the collectors and clock locks. It must be
// short, perform no I/O, and never reenter these owners.
func (v ExpectedRosterView) WithCurrentUntil(commit func(now, until time.Time) error) error {
	if v.guard == nil || commit == nil {
		return errScope
	}
	g := v.guard
	return g.withSources(func() error {
		s := g.store
		now, err := s.sampleTime()
		if err != nil {
			return err
		}
		if !now.Before(g.until) || !s.lastElapsed.Before(g.elapsedUntil) {
			return errTime
		}
		return commit(now, earlier(g.until, now.Add(g.elapsedUntil.Sub(s.lastElapsed))))
	})
}

// Read copies both original LISTs and rechecks their exact lineages. Runtime
// fields in the diagnostic copy are zero.
func (v ExpectedRosterView) Read() (RosterInputs, error) {
	if v.guard == nil {
		return RosterInputs{}, errScope
	}
	g := v.guard
	ps, err := g.pod.OriginalRows(g.pl)
	if err != nil {
		return RosterInputs{}, err
	}
	ns, err := g.node.OriginalRows(g.nl)
	if err != nil {
		return RosterInputs{}, err
	}
	var in RosterInputs
	err = v.WithCurrentUntil(func(_, until time.Time) error {
		s := g.store
		in = RosterInputs{Pods: ps, Nodes: ns, PodSource: rosterSource(s.tips[pods]), NodeSource: rosterSource(s.tips[nodes]),
			EvaluatedAt: g.evaluatedAt, ValidUntil: until, MaxAge: s.maxAge, MaxSkew: s.maxSkew}
		return nil
	})
	return in, err
}
