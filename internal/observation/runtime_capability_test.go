package observation

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

func capabilityFixture(t *testing.T) (*runtimeFixture, *runtimeCapabilitySource, runtimeFrameClaim, runtimeCapabilityPayload, window) {
	t.Helper()
	c := runtimeFrameClaim{runtimePeerScope{"source", "tenant", "cluster", "node", "boot", 1, runtimeCapabilityEvidence},
		intent{revision: 2, digest: hash(1)}, runtimeWorkload{"pod", "slot", "containerd://id"}}
	f := newRuntimeFixture(t, c.scope, 3)
	d := "sha256:" + strings.Repeat("a", 64)
	b := capabilities.BuildFingerprint{Provider: "local", ProviderMode: "lab", Architecture: "amd64", NodeImageDigest: d,
		KernelRelease: "test", KernelBuildID: "test-build", KernelConfigDigest: d, BTFDigest: d,
		RuntimeBuild: "containerd@1", CgroupMode: "v2", CNIBuild: "local@1", CNIMode: "native",
		BackendBuildDigest: d, AdapterDigest: d, CompilerDigest: d, NativePayloadDigest: d}
	p := runtimeCapabilityPayload{
		Effect: domain.Observe, Scope: domain.NodeRuntime, Build: b,
		Release: capabilityRelease{d, "audit", "compat-a", "sha256:" + strings.Repeat("b", 64)},
		Dimensions: capabilities.CompatibilityDimensions{KubernetesVersion: "v1.34", BackendName: "tetragon", BackendVersion: "1",
			AdapterVersion: "1", WorkloadImageDigest: d, ApplicationBuildID: "abc", StartupGate: "checked",
			ActiveLSMChain: []string{"capability", "bpf"}, PersistentPolicyCapabilities: []string{"none"}},
		Facts: []capabilities.CapabilityFact{
			{ID: capabilities.FactID{Kind: capabilities.Hook, Name: "audit"}, State: capabilities.Supported, EvidenceDigest: d},
			{ID: capabilities.FactID{Kind: capabilities.Runtime, Name: "trace"}, State: capabilities.Unknown},
		},
	}
	source, err := newRuntimeCapabilitySource(f.owner, c, b, p.Release, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	return f, source, c, p, window{now.Add(-4 * time.Second), now.Add(-3 * time.Second), now.Add(5 * time.Minute)}
}

func capabilityBody(t *testing.T, c runtimeFrameClaim, gen uint64, w window, payload runtimeCapabilityPayload) []byte {
	t.Helper()
	header := frameBody(c, gen, w, "VMR2")
	copy(header[:4], "VMC1")
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

func (f *runtimeFixture) capabilityConn(t *testing.T, body []byte) *tls.Conn {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() { left.Close(); right.Close() })
	if err := left.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	server, client := tls.Server(left, f.server), tls.Client(right, f.client)
	go func() {
		wire := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		_, _ = client.Write(append(wire, body...))
	}()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	return server
}

func TestCapabilityIntakeCopiesOriginalEvidenceUnderEnrollment(t *testing.T) {
	f, source, c, payload, w := capabilityFixture(t)
	utc, local := processTimeSample()
	f.owner.clock = func() (time.Time, time.Time) { return utc, local }
	body := capabilityBody(t, c, 7, w, payload)
	receipt, err := source.read(f.capabilityConn(t, body))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err = source.withCurrent(receipt, func(got runtimeCapabilityObservation) error {
			if got.claim != c || got.generation != 7 || got.window != w || got.digest != sha256.Sum256(body) ||
				got.trustRevision != 3 || got.original != string(body) || got.validUntil != w.startedAt.Add(time.Minute) ||
				!reflect.DeepEqual(got.payload, payload) {
				t.Fatal("current evidence changed identity, bounds or measured facts")
			}
			got.payload.Facts[0].State = capabilities.Unsupported
			got.payload.Dimensions.ActiveLSMChain[0] = "changed"
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCapabilityIntakeRejectsMalformedClaims(t *testing.T) {
	tests := []struct {
		name   string
		change func(*runtimeCapabilityPayload)
	}{
		{"effect", func(p *runtimeCapabilityPayload) { p.Effect = domain.DenyOperation }},
		{"scope", func(p *runtimeCapabilityPayload) { p.Scope = domain.HostKernel }},
		{"build", func(p *runtimeCapabilityPayload) { p.Build.KernelBuildID += "-other" }},
		{"wildcard build", func(p *runtimeCapabilityPayload) { p.Build.RuntimeBuild = "containerd@*" }},
		{"missing tuple dimension", func(p *runtimeCapabilityPayload) { p.Dimensions.ApplicationBuildID = "" }},
		{"ambiguous LSM chain", func(p *runtimeCapabilityPayload) { p.Dimensions.ActiveLSMChain = []string{"bpf", "bpf"} }},
		{"missing persistence list", func(p *runtimeCapabilityPayload) { p.Dimensions.PersistentPolicyCapabilities = nil }},
		{"report", func(p *runtimeCapabilityPayload) { p.Release.ReportDigest = p.Release.Digest }},
		{"variant", func(p *runtimeCapabilityPayload) { p.Release.VariantID = "another" }},
		{"release", func(p *runtimeCapabilityPayload) { p.Release.Digest = p.Release.ReportDigest }},
		{"compatibility record", func(p *runtimeCapabilityPayload) { p.Release.CompatibilityID = "another" }},
		{"missing facts", func(p *runtimeCapabilityPayload) { p.Facts = nil }},
		{"duplicate fact", func(p *runtimeCapabilityPayload) { p.Facts[1] = p.Facts[0] }},
		{"out of order facts", func(p *runtimeCapabilityPayload) { p.Facts[0], p.Facts[1] = p.Facts[1], p.Facts[0] }},
		{"unknown fact kind", func(p *runtimeCapabilityPayload) { p.Facts[1].ID.Kind = "Z_OTHER" }},
		{"unknown fact state", func(p *runtimeCapabilityPayload) { p.Facts[0].State = "PASSED" }},
		{"unsupported evidence digest", func(p *runtimeCapabilityPayload) { p.Facts[0].EvidenceDigest = "" }},
		{"reserved tuple fact", func(p *runtimeCapabilityPayload) { p.Facts[1].ID.Name = "signed-tuple.claim" }},
		{"absent active LSM", func(p *runtimeCapabilityPayload) {
			p.Facts[0].ID = capabilities.FactID{Kind: capabilities.ActiveLSM, Name: "apparmor"}
		}},
		{"present LSM called unsupported", func(p *runtimeCapabilityPayload) {
			p.Facts[0].ID = capabilities.FactID{Kind: capabilities.ActiveLSM, Name: "bpf"}
			p.Facts[0].State = capabilities.Unsupported
		}},
		{"absent persistence capability", func(p *runtimeCapabilityPayload) {
			p.Facts[0].ID = capabilities.FactID{Kind: capabilities.Persistence, Name: "another"}
		}},
		{"present persistence capability called unsupported", func(p *runtimeCapabilityPayload) {
			p.Facts[0].ID = capabilities.FactID{Kind: capabilities.Persistence, Name: "none"}
			p.Facts[0].State = capabilities.Unsupported
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, s, c, payload, w := capabilityFixture(t)
			tt.change(&payload)
			r, err := s.read(f.capabilityConn(t, capabilityBody(t, c, 1, w, payload)))
			if err == nil || r != nil {
				t.Fatal("invalid report produced a receipt")
			}
		})
	}
}

func TestCapabilityIntakeInvalidPayloadEquivocation(t *testing.T) {
	f, s, c, p, w := capabilityFixture(t)
	body := capabilityBody(t, c, 7, w, p)
	r, err := s.read(f.capabilityConn(t, body))
	if err != nil {
		t.Fatal(err)
	}
	p.Facts[0].ID = capabilities.FactID{Kind: capabilities.ActiveLSM, Name: "absent"}
	wrong := c
	wrong.workload.containerID += "-foreign"
	for _, wire := range [][]byte{[]byte("unknown header"), capabilityBody(t, wrong, 7, w, p), capabilityBody(t, c, 8, w, p)} {
		if receipt, err := s.read(f.capabilityConn(t, wire)); err == nil || receipt != nil {
			t.Fatal("invalid source minted receipt")
		}
		if err := s.withCurrent(r, func(runtimeCapabilityObservation) error { return nil }); err != nil {
			t.Fatalf("unrelated frame fenced current receipt: %v", err)
		}
	}
	if receipt, err := s.read(f.capabilityConn(t, capabilityBody(t, c, 7, w, p))); !errors.Is(err, errConflict) || receipt != nil {
		t.Fatalf("equivocation: %v", err)
	}
	if err := s.withCurrent(r, func(runtimeCapabilityObservation) error { t.Fatal("conflicted receipt reached use"); return nil }); !errors.Is(err, errStale) {
		t.Fatalf("read: %v", err)
	}
	if receipt, err := s.read(f.capabilityConn(t, body)); !errors.Is(err, errConflict) || receipt != nil {
		t.Fatalf("original frame revived by replay: %v", err)
	}
}

func TestCapabilityIntakeRejectsAmbiguousBytes(t *testing.T) {
	f, s, c, p, w := capabilityFixture(t)
	body := capabilityBody(t, c, 1, w, p)
	k := []byte(`"Kind":"HOOK"`)
	for name, wire := range map[string][]byte{
		"duplicate key":  bytes.Replace(body, k, []byte(`"Kind":"HOOK","Kind":"HOOK"`), 1),
		"case alias":     bytes.Replace(body, k, []byte(`"kind":"HOOK"`), 1),
		"missing field":  bytes.Replace(body, []byte(`,"EvidenceDigest":""`), nil, 1),
		"unknown field":  bytes.Replace(body, k, []byte(`"Kind":"HOOK","Other":false`), 1),
		"trailing value": append(bytes.Clone(body), '1'),
		"over limit":     make([]byte, capabilityFrameMaxBytes+1),
		"truncated":      body[:len(body)-1],
		"foreign frame":  frameBody(c, 1, w, "VMR2"),
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := s.read(f.capabilityConn(t, wire)); err == nil || r != nil {
				t.Fatal("ambiguous frame produced a receipt")
			}
		})
	}
}

func TestCapabilityIntakeFencesReplayConflictAndRevocation(t *testing.T) {
	f, s, c, p, w := capabilityFixture(t)
	acquire := func(gen uint64, p runtimeCapabilityPayload, w window) (*runtimeCapabilityReceipt, error) {
		return s.read(f.capabilityConn(t, capabilityBody(t, c, gen, w, p)))
	}
	first, err := acquire(2, p, w)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := acquire(2, p, w); err != nil || replay != first {
		t.Fatalf("replay changed receipt: %v", err)
	}
	if _, err := acquire(1, p, w); !errors.Is(err, errStale) {
		t.Fatalf("older generation: %v", err)
	}
	blocked := func(runtimeCapabilityObservation) error { t.Fatal("invalid receipt reached use"); return nil }
	if err := s.withCurrent(&runtimeCapabilityReceipt{s}, blocked); !errors.Is(err, errStale) {
		t.Fatalf("reconstructed receipt: %v", err)
	}
	_, foreign, _, _, _ := capabilityFixture(t)
	if err := foreign.withCurrent(first, blocked); !errors.Is(err, errScope) {
		t.Fatalf("foreign receipt: %v", err)
	}
	p.Facts[0].State = capabilities.Unknown
	if _, err := acquire(2, p, w); !errors.Is(err, errConflict) {
		t.Fatalf("equivocation: %v", err)
	}
	if err := s.withCurrent(first, blocked); !errors.Is(err, errStale) {
		t.Fatalf("conflicted read: %v", err)
	}
	if _, err := acquire(3, p, w); !errors.Is(err, errConflict) {
		t.Fatalf("reused window: %v", err)
	}
	w.startedAt = w.startedAt.Add(time.Second)
	w.observedAt = w.observedAt.Add(time.Second)
	next, err := acquire(4, p, w)
	if err != nil || next == first {
		t.Fatalf("new acquisition: %v", err)
	}
	if err := s.withCurrent(first, blocked); !errors.Is(err, errStale) {
		t.Fatalf("superseded read: %v", err)
	}
	f.owner.revoke()
	if err := s.withCurrent(next, blocked); !errors.Is(err, errRuntimePeer) {
		t.Fatalf("revoked read: %v", err)
	}
}

func TestCapabilityIntakeRejectsWrongPeerScopeAndTarget(t *testing.T) {
	tests := []struct {
		name   string
		change func(*runtimeFrameClaim)
	}{
		{"source", func(c *runtimeFrameClaim) { c.scope.source += "-other" }},
		{"tenant", func(c *runtimeFrameClaim) { c.scope.tenant += "-other" }},
		{"cluster", func(c *runtimeFrameClaim) { c.scope.clusterUID += "-other" }},
		{"node", func(c *runtimeFrameClaim) { c.scope.nodeUID += "-other" }},
		{"boot", func(c *runtimeFrameClaim) { c.scope.bootID += "-other" }},
		{"epoch", func(c *runtimeFrameClaim) { c.scope.sourceEpoch++ }},
		{"binding kind", func(c *runtimeFrameClaim) { c.scope.kind = runtimeBindingEvidence }},
		{"intent revision", func(c *runtimeFrameClaim) { c.intent.revision++ }},
		{"intent digest", func(c *runtimeFrameClaim) { c.intent.digest[0] ^= 0xff }},
		{"pod", func(c *runtimeFrameClaim) { c.workload.podUID += "-other" }},
		{"slot", func(c *runtimeFrameClaim) { c.workload.containerSlot += "-other" }},
		{"container", func(c *runtimeFrameClaim) { c.workload.containerID += "-other" }},
		{"bare container", func(c *runtimeFrameClaim) { c.workload.containerID = "id" }},
	}
	f, s, c, p, w := capabilityFixture(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claim := c
			tt.change(&claim)
			if r, err := s.read(f.capabilityConn(t, capabilityBody(t, claim, 4, w, p))); err == nil || r != nil {
				t.Fatal("wrong scope accepted")
			}
		})
	}
	foreign := newRuntimeFixture(t, c.scope, 3)
	if r, err := s.read(foreign.capabilityConn(t, capabilityBody(t, c, 4, w, p))); !errors.Is(err, errRuntimePeer) || r != nil {
		t.Fatal("unmatched leaf accepted")
	}
}

func TestCapabilityIntakeReplacementSupersedesPriorReport(t *testing.T) {
	for _, change := range []string{"build", "container", "report"} {
		t.Run(change, func(t *testing.T) {
			f, s, c, p, w := capabilityFixture(t)
			r, err := s.read(f.capabilityConn(t, capabilityBody(t, c, 2, w, p)))
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "build":
				p.Build.KernelBuildID += "-other"
			case "container":
				c.workload.containerID += "-other"
			case "report":
				p.Release.ReportDigest = p.Release.Digest
			}
			w.startedAt = w.startedAt.Add(time.Second)
			w.observedAt = w.observedAt.Add(time.Second)
			if other, err := s.read(f.capabilityConn(t, capabilityBody(t, c, 3, w, p))); err == nil || other != nil {
				t.Fatal("mismatched replacement produced receipt")
			}
			if err := s.withCurrent(r, func(runtimeCapabilityObservation) error { t.Fatal("older report survived replacement"); return nil }); !errors.Is(err, errStale) {
				t.Fatalf("older receipt: %v", err)
			}
		})
	}
}

func TestCapabilityIntakeRespectsOriginalAndLocalExpiry(t *testing.T) {
	f, s, c, p, w := capabilityFixture(t)
	local := time.Now()
	utc := wall(local)
	f.owner.clock = func() (time.Time, time.Time) { return utc, local }
	now := utc.Truncate(time.Millisecond)
	tests := []struct {
		name string
		w    window
	}{
		{"expired", window{w.startedAt, w.observedAt, now}},
		{"future", window{w.startedAt, now.Add(time.Hour), now.Add(2 * time.Hour)}},
		{"age", window{now.Add(-time.Hour), w.observedAt, w.expiresAt}},
		{"inverted", window{now, w.startedAt, w.expiresAt}},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r, err := s.read(f.capabilityConn(t, capabilityBody(t, c, uint64(i+1), tt.w, p))); err == nil || r != nil {
				t.Fatal("invalid source time accepted")
			}
		})
	}
	// Advance the observer's wall sample to the exact original deadline.
	w = window{now.Add(-time.Second), now, now.Add(10 * time.Second)}
	r, err := s.read(f.capabilityConn(t, capabilityBody(t, c, 8, w, p)))
	if err != nil {
		t.Fatal(err)
	}
	utc = w.expiresAt
	if err := s.withCurrent(r, func(runtimeCapabilityObservation) error { t.Fatal("expired observation reached use"); return nil }); !errors.Is(err, errTime) {
		t.Fatalf("expired receipt: %v", err)
	}
}

func TestCapabilityIntakeElapsedDeadlineSurvivesWallCorrectionAndReplay(t *testing.T) {
	f, s, c, p, w := capabilityFixture(t)
	local := time.Now()
	utc := wall(local)
	f.owner.clock = func() (time.Time, time.Time) { return utc, local }
	w.startedAt = utc.Truncate(time.Millisecond).Add(-4 * time.Second)
	w.observedAt = w.startedAt.Add(time.Second)
	body := capabilityBody(t, c, 7, w, p)
	r, err := s.read(f.capabilityConn(t, body))
	if err != nil {
		t.Fatal(err)
	}
	other, err := newRuntimeCapabilitySource(f.owner, c, p.Build, p.Release, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	remaining := w.startedAt.Add(time.Minute).Sub(utc)
	// Elapsed time advances faster than UTC. Each UTC sample still increases.
	utc = utc.Add(remaining - 4*time.Second)
	local = local.Add(remaining - time.Second)
	replay, err := other.read(f.capabilityConn(t, body))
	if err != nil {
		t.Fatal(err)
	}
	// Four seconds remain in the original UTC window, but the local
	// acquisition deadline permits only one more second.
	if err := other.withCurrent(replay, func(o runtimeCapabilityObservation) error {
		if got := o.validUntil.Sub(utc); got != time.Second {
			t.Fatalf("remaining validity = %v, want 1s", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	local = local.Add(time.Second)
	utc = utc.Add(time.Second)
	blocked := func(runtimeCapabilityObservation) error { t.Fatal("elapsed receipt reached use"); return nil }
	for _, sample := range []struct {
		s *runtimeCapabilitySource
		r *runtimeCapabilityReceipt
	}{{s, r}, {other, replay}} {
		if err := sample.s.withCurrent(sample.r, blocked); !errors.Is(err, errTime) {
			t.Fatalf("elapsed read: %v", err)
		}
		if got, err := sample.s.read(f.capabilityConn(t, body)); !errors.Is(err, errTime) || got != nil {
			t.Fatalf("elapsed replay: %v", err)
		}
	}
	if s.latest.original != string(body) || s.latest.window != w {
		t.Fatal("expiry changed original history")
	}
}
