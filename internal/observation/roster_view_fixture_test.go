package observation

import (
	"sync/atomic"
	"testing"
	"time"
)

// RosterFixture opens enrolled test peers and publishes one corroborated
// binding. The production package has no exported issuer or fixture factory.
func RosterFixture(t *testing.T, extraPods ...string) (RosterView, func()) {
	t.Helper()
	return rosterFixtureAtTrustRevision(t, 1, extraPods...)
}

func rosterFixtureAtTrustRevision(t *testing.T, revision uint64, extraPods ...string) (RosterView, func()) {
	t.Helper()
	api := bindingAPI(t, new(atomic.Bool), new(atomic.Bool), extraPods...)
	_, _, cfg, _ := fixture(t)
	cfg.trustRevision, api.pod.trustRevision, api.node.trustRevision = revision, revision, revision
	cfg.dependencyUntil = time.Now().Add(10 * time.Second)
	cfg.sources[pods], cfg.sources[nodes] = api.pod.source, api.node.source
	claim := runtimeFrameClaim{
		scope:  runtimePeerScope{"runtime", "tenant", "cluster", "node-uid", "boot-uid", 1, runtimeBindingEvidence},
		intent: cfg.intent, workload: runtimeWorkload{"pod-uid", "worker", "containerd://abc"},
	}
	peer := newRuntimeFixture(t, claim.scope, cfg.trustRevision)
	cfg.sources[runtime].principal = peer.owner.enrolled.peerURI
	pub, err := newBindingPublisher(cfg, api, peer.owner, claim, time.Minute, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	runBindingList(t, pub.pods, "pod-uid")
	stop := runBindingList(t, pub.nodes, "node-uid")
	now := time.Now().UTC().Truncate(time.Millisecond)
	conn := loopbackFrame(t, peer, frameBody(claim, 1, window{now.Add(-time.Second), now, now.Add(time.Minute)}, "VMR2"))
	session, err := bindRuntimePeer(conn, peer.owner)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := session.readBindingFrame(claim)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := pub.prepare(frame)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := pub.store.publish(candidate)
	if err != nil {
		t.Fatal(err)
	}
	view, err := pub.rosterView(accepted)
	if err != nil {
		t.Fatal(err)
	}
	return view, stop
}

func TestRosterViewRejectsForeignPublicationWithIdenticalFields(t *testing.T) {
	first, _ := RosterFixture(t)
	second, _ := RosterFixture(t)
	owner := first.guard.publisher
	copied := owner.store.history()
	copied.owner = second.guard.publisher.store
	if _, err := owner.rosterView(copied); err == nil {
		t.Fatal("foreign owner accepted on equal publication metadata")
	}
}

// RosterFixtureWithPeerCutoff leaves four seconds of peer validity at Read
// and one second at the join's final guarded use.
func RosterFixtureWithPeerCutoff(t *testing.T) (RosterView, time.Time) {
	t.Helper()
	view, _ := RosterFixture(t)
	pub := view.guard.publisher
	utc, local := pub.store.lastTime, pub.store.lastElapsed
	if err := pub.peer.whileCurrent(func(time.Time) error {
		return pub.peer.advance(view.guard.match.frame, local.Add(5*time.Second))
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	pub.store.clock = func() (time.Time, time.Time) {
		calls++
		if calls == 1 {
			return utc, local.Add(time.Second)
		}
		return utc, local.Add(4 * time.Second)
	}
	return view, utc.Add(time.Second)
}
