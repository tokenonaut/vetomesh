package observation

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

func loopbackFrame(t *testing.T, peer *runtimeFixture, body []byte) *tls.Conn {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	right, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { right.Close() })
	left, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { left.Close() })
	for _, conn := range []net.Conn{right, left} {
		if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	server, client := tls.Server(left, peer.server), tls.Client(right, peer.client)
	wrote := make(chan error, 1)
	go func() {
		wire := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		_, err := client.Write(append(wire, body...))
		wrote <- err
	}()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	return server
}

// DiagnosticFixture is compiled only into this package's test binary. Both
// runtime observations cross separate mutually authenticated TCP connections.
type DiagnosticFixture struct {
	Sources                                   DiagnosticSources
	StopWatch, RevokePolicy, RevokeCapability func()
	Refresh                                   func(dimensions capabilities.CompatibilityDimensions, generation uint64) error
}

// NotifyNextSample signals that an evaluation acquired the original source
// guard. It leaves both production clock readings unchanged.
func (f DiagnosticFixture) NotifyNextSample() <-chan struct{} {
	st := f.Sources.installed.bindings.store
	st.mu.Lock()
	defer st.mu.Unlock()
	ready := make(chan struct{})
	original := st.clock
	var once sync.Once
	st.clock = func() (time.Time, time.Time) { once.Do(func() { close(ready) }); return original() }
	return ready
}

// AfterSourceSample runs independent test work between sampling this
// installation's real clocks and returning those readings to its evaluator.
func (f DiagnosticFixture) AfterSourceSample(work func()) {
	st := f.Sources.installed.bindings.store
	st.mu.Lock()
	defer st.mu.Unlock()
	original := st.clock
	st.clock = func() (time.Time, time.Time) {
		utc, local := original()
		work()
		return utc, local
	}
}

func (f DiagnosticFixture) ExpireCapabilityElapsed() {
	o := f.Sources.installed.caps.peer
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tipLocalUntil = time.Now()
}

func (f DiagnosticFixture) LimitJointSkew() {
	st := f.Sources.installed.bindings.store
	st.mu.Lock()
	defer st.mu.Unlock()
	st.maxSkew = time.Nanosecond
}

func NewDiagnosticFixture(t *testing.T, pin ReleasePin, build capabilities.BuildFingerprint, dimensions capabilities.CompatibilityDimensions, extraPods ...string) DiagnosticFixture {
	t.Helper()
	r, stop := rosterFixtureAtTrustRevision(t, pin.TrustRevision, extraPods...)
	b := r.guard.publisher
	claim := b.expected
	claim.scope.kind = runtimeCapabilityEvidence
	claim.scope.source = "capabilities"
	peer := newNamedRuntimeFixture(t, claim.scope, pin.TrustRevision, "capabilities")
	release := capabilityRelease{pin.Manifest, pin.Variant, pin.Record, pin.Report}
	source, err := newRuntimeCapabilitySource(peer.owner, claim, build, release, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var policy diagnosticPolicy
	s, err := policy.install(1, b, source, pin)
	if err != nil {
		t.Fatal(err)
	}
	// Give each generation a past or current window at the wire's precision.
	last := wall(time.Now()).Truncate(time.Millisecond)
	observed := [...]time.Time{last.Add(-2 * time.Millisecond), last.Add(-time.Millisecond), last}
	refresh := func(d capabilities.CompatibilityDimensions, gen uint64) error {
		t.Helper()
		if gen == 0 || gen > uint64(len(observed)) {
			t.Fatalf("no fixture observation for generation %d", gen)
		}
		now := observed[gen-1]
		p := runtimeCapabilityPayload{Effect: domain.Observe, Scope: domain.NodeRuntime, Release: release, Build: build, Dimensions: d,
			Facts: []capabilities.CapabilityFact{
				{ID: capabilities.FactID{Kind: capabilities.ActiveLSM, Name: "bpf"}, State: capabilities.Supported, EvidenceDigest: pin.Report},
				{ID: capabilities.FactID{Kind: capabilities.Helper, Name: "synthetic"}, State: capabilities.Supported, EvidenceDigest: pin.Report},
				{ID: capabilities.FactID{Kind: capabilities.Hook, Name: "fixture-hook"}, State: capabilities.Supported, EvidenceDigest: pin.Report},
			}}
		body := capabilityBody(t, claim, gen, window{now.Add(-time.Second), now, now.Add(time.Minute)}, p)
		_, err := source.read(loopbackFrame(t, peer, body))
		return err
	}
	if err := refresh(dimensions, 1); err != nil {
		t.Fatal(err)
	}
	return DiagnosticFixture{s, stop, policy.revoke, peer.owner.revoke, refresh}
}
