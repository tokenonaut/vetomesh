package replacement

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/inventory"
	"github.com/tokenonaut/vetomesh/internal/observation"
)

func TestEnrolledMeasurementAndExactExit(t *testing.T) {
	originalKey, oldSigner, _ := ed25519.GenerateKey(rand.Reader)
	successorKey, newSigner, _ := ed25519.GenerateKey(rand.Reader)
	vendor, _, _ := ed25519.GenerateKey(rand.Reader)
	census, _, _ := ed25519.GenerateKey(rand.Reader)
	oldImage := "registry.example/test/bin@sha256:" + strings.Repeat("a", 64)
	fixedImage := "registry.example/test/bin@sha256:" + strings.Repeat("b", 64)
	digest := "sha256:" + strings.Repeat("c", 64)
	scope := Scope{TenantID: "lab", ClusterUID: "11111111-2222-4333-8444-555555555555", DeploymentUID: "11111111-2222-4333-8444-555555555556",
		WorkloadUID: "11111111-2222-4333-8444-555555555557", TransitionID: "11111111-2222-4333-8444-555555555558", Namespace: "audit", Workload: "application",
		Slot: "worker", NodeUID: "11111111-2222-4333-8444-555555555559", BootID: "11111111-2222-4333-8444-555555555560", APIKeyDigest: digest,
		Generation: 3, WorkloadGeneration: 5, ControllerEpoch: 7, RecoveryEpoch: 2, ClockSkewMillis: 25,
		VendorScope: inventory.ComponentVendorScope{Issuer: "vendor.example", Component: "worker", Package: "worker", Architecture: "amd64", Distribution: "fixture", Advisory: "NOTICE-1"},
		VendorKey:   vendor, CensusKey: census, Original: Image{Reference: oldImage, ConfigDigest: digest, VendorDigest: digest, SourceKey: originalKey},
		Successor: Image{Reference: fixedImage, ConfigDigest: digest, VendorDigest: "sha256:" + strings.Repeat("d", 64), SourceKey: successorKey}}
	pin, err := scope.Digest()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	before, until := now.Add(-time.Second), now.Add(8*time.Second)
	target := &observation.ObservedComponentTarget{TenantID: scope.TenantID, ClusterUID: scope.ClusterUID, APIServerKey: scope.APIKeyDigest, NodeUID: scope.NodeUID, BootID: scope.BootID,
		PodUID: "11111111-2222-4333-8444-555555555561", Slot: scope.Slot, ContainerID: "containerd://" + strings.Repeat("a", 64), SandboxID: strings.Repeat("d", 64), PID: 100, StartTicks: 10}
	result := observation.RunningComponentResult{Scope: "RUNNING_EXECUTABLE_BACKING_ARTIFACT", State: domain.Affected, Reason: "VERIFIED_RUNNING_COMPONENT", Target: target, ExecutableDigest: digest,
		VendorStatementDigest: digest, VendorScope: &scope.VendorScope, Build: &inventory.ComponentBuild{Digest: digest, BuildID: "old", PackageVersion: "1", State: domain.Affected},
		ObservedAt: &before, ExpiresAt: &until, ImageEvidence: &observation.ObservedDirectComponentImage{Binding: "DIRECT_REQUEST_AND_RUNTIME_CONFIG", RequestedImage: oldImage,
			RuntimeRequestedImage: oldImage, KubernetesImageID: oldImage, RuntimeImageRef: oldImage, RuntimeConfigDigest: digest, Platform: "linux/amd64"}}
	evidence := Evidence{Version: "v1", ScopeDigest: pin, Kind: Original, AcquiredAt: now, PodName: "application-old", RuntimeStartedAt: now.Add(-time.Minute), StartLowerBootNS: 100000000, Result: &result}
	frame, err := Seal(evidence, oldSigner)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Open(frame, scope, Original)
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Fresh(now.Add(time.Second), scope) || verified.Fresh(until, scope) {
		t.Fatal("old observation did not retain exclusive original freshness")
	}

	wrong, _ := Seal(evidence, newSigner)
	if _, err = Open(wrong, scope, Original); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("foreign signer = %v", err)
	}
	corrupted := append([]byte(nil), frame...)
	corrupted[len(corrupted)/2] ^= 1
	if _, err = Open(corrupted, scope, Original); err == nil {
		t.Fatal("tampered evidence accepted")
	}

	exitAt := now.Add(20 * time.Second)
	termination := Evidence{Version: "v1", ScopeDigest: pin, Kind: Terminal, AcquiredAt: exitAt, OriginalDigest: verified.Digest(), ExitUpperBootNS: 200000000}
	exitFrame, _ := Seal(termination, oldSigner)
	exit, err := Open(exitFrame, scope, Terminal)
	if err != nil {
		t.Fatal(err)
	}
	successorResult := result
	successorTarget := *target
	successorTarget.PodUID = "11111111-2222-4333-8444-555555555562"
	successorTarget.PID = 101
	successorTarget.StartTicks = 40
	successorTarget.ContainerID = "containerd://" + strings.Repeat("b", 64)
	successorTarget.SandboxID = strings.Repeat("f", 64)
	successorResult.Target = &successorTarget
	successorResult.State = domain.Fixed
	successorResult.VendorStatementDigest = scope.Successor.VendorDigest
	successorResult.ExecutableDigest = "sha256:" + strings.Repeat("e", 64)
	successorResult.Build = &inventory.ComponentBuild{Digest: successorResult.ExecutableDigest, BuildID: "fixed", PackageVersion: "2", State: domain.Fixed}
	successorImage := *result.ImageEvidence
	successorImage.RequestedImage = fixedImage
	successorImage.RuntimeRequestedImage = fixedImage
	successorImage.KubernetesImageID = fixedImage
	successorImage.RuntimeImageRef = fixedImage
	successorResult.ImageEvidence = &successorImage
	after, expires := exitAt.Add(time.Second), exitAt.Add(9*time.Second)
	successorResult.ObservedAt, successorResult.ExpiresAt = &after, &expires
	successor := Evidence{Version: "v1", ScopeDigest: pin, Kind: Successor, AcquiredAt: after, PodName: "application-next", Result: &successorResult,
		RuntimeStartedAt: exitAt.Add(time.Millisecond), StartLowerBootNS: 400000000}
	successorFrame, _ := Seal(successor, newSigner)
	fixed, err := Open(successorFrame, scope, Successor)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransition(verified, exit, fixed); err != nil {
		t.Fatal(err)
	}
	successor.StartLowerBootNS = 200000000
	overlapFrame, _ := Seal(successor, newSigner)
	overlap, err := Open(overlapFrame, scope, Successor)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransition(verified, exit, overlap); !errors.Is(err, ErrOverlap) {
		t.Fatalf("ambiguous overlap = %v", err)
	}
}
