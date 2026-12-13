package capabilities_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/capabilities"
	"github.com/tokenonaut/vetomesh/internal/domain"
)

func digest(value string) string { return "sha256:" + strings.Repeat(value, 64) }

func fixture() (capabilities.CapabilitySnapshot, capabilities.CandidateRequirements) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	target := capabilities.NodeIdentity{ClusterUID: "cluster-1", NodeUID: "node-1", BootID: "boot-1"}
	build := capabilities.BuildFingerprint{
		Provider: "fixture", ProviderMode: "lab", Architecture: "amd64",
		NodeImageDigest: digest("1"), KernelRelease: "fixture-kernel", KernelBuildID: "fixture-build",
		KernelConfigDigest: digest("2"), BTFDigest: digest("3"), RuntimeBuild: "fixture-runtime",
		CgroupMode: "v2", CNIBuild: "fixture-cni", CNIMode: "fixture-mode",
		BackendBuildDigest: digest("4"), AdapterDigest: digest("5"),
		CompilerDigest: digest("6"), NativePayloadDigest: digest("7"),
	}
	lsm := capabilities.FactID{Kind: capabilities.ActiveLSM, Name: "fixture-lsm"}
	hook := capabilities.FactID{Kind: capabilities.Hook, Name: "fixture-hook"}
	snapshot := capabilities.CapabilitySnapshot{
		Target: target, Build: build, IssuedAt: at, ExpiresAt: at.Add(time.Hour),
		Profiles: []capabilities.ProfileEvidence{
			{
				Scope: domain.NodeRuntime, Effect: domain.DenyOperation,
				Facts: []capabilities.CapabilityFact{
					{ID: lsm, State: capabilities.Supported, EvidenceDigest: digest("8")},
					{ID: hook, State: capabilities.Supported, EvidenceDigest: digest("9")},
				},
			},
		},
	}
	req := capabilities.CandidateRequirements{
		Target: target, Build: build, At: at.Add(time.Minute),
		Scope: domain.NodeRuntime, Effect: domain.DenyOperation, RequiredFacts: []capabilities.FactID{lsm, hook},
	}
	return snapshot, req
}

func TestFixtureMatchesExactContextAndReturnsIndependentCopies(t *testing.T) {
	snapshot, req := fixture()
	probe, err := capabilities.NewFixtureProbe(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Profiles[0].Facts[0].State = capabilities.Unknown
	input := capabilities.ProbeRequest{Target: req.Target, Build: req.Build}
	got, err := probe.Probe(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if result := capabilities.CheckCompatibility(got, req); result.State != capabilities.Supported {
		t.Fatalf("want matching synthetic compatibility only, got %+v", result)
	}
	second, err := probe.Probe(context.Background(), input)
	if err != nil || !reflect.DeepEqual(got, second) {
		t.Fatalf("fixture is not deterministic: %v", err)
	}
	got.Profiles[0].Facts[0].State = capabilities.Unsupported
	if result := capabilities.CheckCompatibility(second, req); result.State != capabilities.Supported {
		t.Fatalf("one caller changed another caller's evidence: %+v", result)
	}
	input.Build.KernelBuildID = "different-build"
	if _, err := probe.Probe(context.Background(), input); !errors.Is(err, capabilities.ErrFixtureNotFound) {
		t.Fatalf("want no exact fixture, got %v", err)
	}
}

func TestConfiguredButInactiveLSM(t *testing.T) {
	snapshot, req := fixture()
	active := snapshot.Profiles[0].Facts[0]
	snapshot.Profiles[0].Facts[0].ID.Kind = capabilities.ConfiguredLSM
	// An observed setting is neither implicit nor positive evidence of an active LSM.
	if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != capabilities.FactNotObserved {
		t.Fatalf("configured LSM counted as active: %+v", got)
	}
	snapshot.Profiles[0].Facts = append(snapshot.Profiles[0].Facts, capabilities.CapabilityFact{
		ID: active.ID, State: capabilities.Unsupported,
	})
	if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unsupported || got.Reason != capabilities.FactUnsupported {
		t.Fatalf("inactive LSM counted as active: %+v", got)
	}
	req.RequiredFacts[0].Kind = capabilities.ConfiguredLSM
	if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != capabilities.InvalidRequirements {
		t.Fatalf("configured-only requirement qualified deny: %+v", got)
	}
}

func TestMissingHookRejectsDeny(t *testing.T) {
	snapshot, req := fixture()
	snapshot.Profiles[0].Facts = snapshot.Profiles[0].Facts[:1]
	if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != capabilities.FactNotObserved {
		t.Fatalf("missing hook counted as observed: %+v", got)
	}
	req.RequiredFacts = req.RequiredFacts[:1]
	if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != capabilities.InvalidRequirements {
		t.Fatalf("empty hook requirements qualified deny: %+v", got)
	}
}

func TestKernelOrCompilerDriftInvalidatesEvidence(t *testing.T) {
	for name, change := range map[string]func(*capabilities.BuildFingerprint){
		"kernel":         func(b *capabilities.BuildFingerprint) { b.KernelBuildID = "another-build" },
		"kernel config":  func(b *capabilities.BuildFingerprint) { b.KernelConfigDigest = digest("a") },
		"BTF":            func(b *capabilities.BuildFingerprint) { b.BTFDigest = digest("a") },
		"compiler":       func(b *capabilities.BuildFingerprint) { b.CompilerDigest = digest("a") },
		"native payload": func(b *capabilities.BuildFingerprint) { b.NativePayloadDigest = digest("a") },
		"backend":        func(b *capabilities.BuildFingerprint) { b.BackendBuildDigest = digest("a") },
		"runtime":        func(b *capabilities.BuildFingerprint) { b.RuntimeBuild = "another-runtime" },
		"CNI":            func(b *capabilities.BuildFingerprint) { b.CNIBuild = "another-cni" },
	} {
		t.Run(name, func(t *testing.T) {
			snapshot, req := fixture()
			change(&req.Build)
			if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != capabilities.DifferentBuild {
				t.Fatalf("drift reused prior evidence: %+v", got)
			}
		})
	}
}

func TestProfileTargetAndValidityAreExact(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(capabilities.CapabilitySnapshot, *capabilities.CandidateRequirements)
		reason capabilities.Reason
	}{
		{"expired at exclusive endpoint", func(s capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) { r.At = s.ExpiresAt }, capabilities.ExpiredEvidence},
		{"future evidence", func(s capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) {
			r.At = s.IssuedAt.Add(-time.Nanosecond)
		}, capabilities.FutureEvidence},
		{"node reboot", func(_ capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) {
			r.Target.BootID = "boot-2"
		}, capabilities.DifferentTarget},
		{"different effect", func(_ capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) {
			r.Effect = domain.Observe
		}, capabilities.ProfileNotObserved},
		{"different scope", func(_ capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) {
			r.Scope = domain.WorkloadRecreate
		}, capabilities.ProfileNotObserved},
		{"unknown scope", func(_ capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) { r.Scope = "CUSTOM" }, capabilities.InvalidRequirements},
		{"unspecified trusted time", func(_ capabilities.CapabilitySnapshot, r *capabilities.CandidateRequirements) { r.At = time.Time{} }, capabilities.InvalidRequirements},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snapshot, req := fixture()
			tt.mutate(snapshot, &req)
			if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != tt.reason {
				t.Fatalf("want unknown with reason %s, got %+v", tt.reason, got)
			}
		})
	}
}

func TestRejectsUnknownAmbiguousAndMalformedFacts(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*capabilities.CapabilitySnapshot)
		reason capabilities.Reason
	}{
		{"unknown fact", func(s *capabilities.CapabilitySnapshot) { s.Profiles[0].Facts[0].State = capabilities.Unknown }, capabilities.FactUnknown},
		{"unknown state", func(s *capabilities.CapabilitySnapshot) { s.Profiles[0].Facts[0].State = "CUSTOM" }, capabilities.InvalidEvidence},
		{"unknown kind", func(s *capabilities.CapabilitySnapshot) { s.Profiles[0].Facts[0].ID.Kind = "CUSTOM" }, capabilities.InvalidEvidence},
		{"no positive digest", func(s *capabilities.CapabilitySnapshot) { s.Profiles[0].Facts[0].EvidenceDigest = "" }, capabilities.InvalidEvidence},
		{"duplicate fact", func(s *capabilities.CapabilitySnapshot) {
			s.Profiles[0].Facts = append(s.Profiles[0].Facts, s.Profiles[0].Facts[0])
		}, capabilities.InvalidEvidence},
		{"duplicate profile", func(s *capabilities.CapabilitySnapshot) { s.Profiles = append(s.Profiles, s.Profiles[0]) }, capabilities.InvalidEvidence},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snapshot, req := fixture()
			tt.mutate(&snapshot)
			if got := capabilities.CheckCompatibility(snapshot, req); got.State != capabilities.Unknown || got.Reason != tt.reason {
				t.Fatalf("want unknown with reason %s, got %+v", tt.reason, got)
			}
		})
	}
}

func TestFixtureRejectsAmbiguousIdentityAndHonorsCancellation(t *testing.T) {
	snapshot, req := fixture()
	if _, err := capabilities.NewFixtureProbe(snapshot, snapshot); !errors.Is(err, capabilities.ErrInvalidFixture) {
		t.Fatalf("want invalid duplicate fixture, got %v", err)
	}
	probe, err := capabilities.NewFixtureProbe(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	input := capabilities.ProbeRequest{Target: req.Target, Build: req.Build}
	if _, err := probe.Probe(ctx, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("want cancellation, got %v", err)
	}
}
