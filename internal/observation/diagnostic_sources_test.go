package observation

import (
	"strings"
	"testing"
)

func TestTrustRotationFencesPreviouslyEnrolledSourcePairs(t *testing.T) {
	_, _, _, payload, _ := capabilityFixture(t)
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	first := ReleasePin{Registry: "https://registry.invalid", Repository: "lab/scenario", Manifest: d("a"), Policy: d("1"), Attestation: d("b"), Report: d("c"), Variant: "inert", Record: "exact", TrustRevision: 1}
	rotated := first
	rotated.TrustRevision, rotated.Policy = 2, d("2")
	otherRelease := rotated
	otherRelease.Manifest = d("d")
	fresh := rotated
	fresh.TrustRevision = 3
	readers := func(pin ReleasePin) *diagnosticInstallation {
		return NewDiagnosticFixture(t, pin, payload.Build, payload.Dimensions).Sources.installed
	}
	oldReaders, newReaders, laterRelease, nextEpoch := readers(first), readers(rotated), readers(otherRelease), readers(fresh)
	for _, revoked := range []bool{false, true} {
		name := "active"
		if revoked {
			name = "revoked"
		}
		t.Run(name, func(t *testing.T) {
			var owner diagnosticPolicy
			install := func(seq uint64, pair *diagnosticInstallation, pin ReleasePin, want bool) {
				t.Helper()
				s, err := owner.install(seq, pair.bindings, pair.caps, pin)
				if (err == nil) != want {
					t.Fatalf("revision %d, trust %d, digest %s: %v", seq, pin.TrustRevision, pin.Policy, err)
				}
				if want {
					if !s.Claim() {
						t.Fatal("fresh installation not claimable")
					}
					if _, err := s.Snapshot(); err != nil {
						t.Fatal(err)
					}
				}
			}
			install(1, oldReaders, first, true)
			install(2, newReaders, rotated, true)
			install(3, laterRelease, otherRelease, true)
			if revoked {
				owner.revoke()
			}
			install(4, oldReaders, first, false)
			alias := rotated
			alias.Policy = first.Policy
			install(5, newReaders, alias, false)
			install(6, laterRelease, otherRelease, !revoked)
			install(7, nextEpoch, fresh, true)
		})
	}
}

func TestInstallationChecksEachIndependentTargetAndPolicyEpoch(t *testing.T) {
	_, _, _, payload, _ := capabilityFixture(t)
	d := "sha256:" + strings.Repeat("a", 64)
	pin := ReleasePin{Registry: "https://registry.invalid", Repository: "lab/scenario", Manifest: d, Policy: d, Attestation: d, Report: d, Variant: "inert", Record: "exact", TrustRevision: 1}
	f := NewDiagnosticFixture(t, pin, payload.Build, payload.Dimensions)
	i := f.Sources.installed
	for name, mutate := range map[string]func(*runtimeFrameClaim){
		"tenant":          func(c *runtimeFrameClaim) { c.scope.tenant = "other" },
		"cluster":         func(c *runtimeFrameClaim) { c.scope.clusterUID = "other" },
		"node":            func(c *runtimeFrameClaim) { c.scope.nodeUID = "replacement" },
		"boot":            func(c *runtimeFrameClaim) { c.scope.bootID = "replacement" },
		"pod":             func(c *runtimeFrameClaim) { c.workload.podUID = "replacement" },
		"slot":            func(c *runtimeFrameClaim) { c.workload.containerSlot = "sidecar" },
		"container":       func(c *runtimeFrameClaim) { c.workload.containerID = "containerd://other" },
		"intent revision": func(c *runtimeFrameClaim) { c.intent.revision++ },
		"intent digest":   func(c *runtimeFrameClaim) { c.intent.digest = hash(7) },
	} {
		t.Run(name, func(t *testing.T) {
			claim := i.caps.target
			mutate(&claim)
			peer := newNamedRuntimeFixture(t, claim.scope, pin.TrustRevision, "different-capability-peer")
			source, err := newRuntimeCapabilitySource(peer.owner, claim, payload.Build, i.caps.release, i.caps.maxAge)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := i.policy.install(2, i.bindings, source, pin); err == nil {
				t.Fatal("mismatched enrollment installed")
			}
		})
	}
	if !f.Sources.Claim() {
		t.Fatal("rejected replacements invalidated the current installation")
	}
	first, err := f.Sources.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	foreign := pin
	foreign.TrustRevision++
	if _, err := i.policy.install(2, i.bindings, i.caps, foreign); err == nil {
		t.Fatal("different trust revision accepted")
	}
	if _, err := i.policy.install(1, i.bindings, i.caps, pin); err == nil {
		t.Fatal("equal epoch replaced an installation")
	}
	next, err := i.policy.install(2, i.bindings, i.caps, pin)
	if err != nil || !next.Claim() {
		t.Fatalf("new epoch did not install: %v", err)
	}
	if err := first.WithCurrent(func(DiagnosticMeasurement) error { return nil }); err == nil {
		t.Fatal("retired selection still current")
	}
	if _, err := next.Snapshot(); err != nil {
		t.Fatal(err)
	}
}
