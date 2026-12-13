// Package trust verifies a pinned release against locally provisioned trust policy.
package trust

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/internal/seal"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/proto"
)

// BundleRef selects an immutable OCI manifest in a local image layout.
// Repository has the form registry.example/team/scenarios. Tags are not accepted.
type BundleRef struct{ Layout, Repository, Digest string }

// TrustSnapshot contains the administrator's policy, detached evidence and
// the verifier's clock. Now is sampled at entry and completion. A zero time
// means the trusted clock is unavailable. Never obtain Policy or Now from the release.
type TrustSnapshot struct {
	Policy, Publisher, Attestation []byte
	Now                            func() time.Time
}

// VerifyBundle returns a zero receipt on every rejection. No backend is called.
func VerifyBundle(ref BundleRef, snapshot TrustSnapshot) (domain.VerifiedBundle, error) {
	return verifyBundle(ref, snapshot, func() (oci.Bundle, error) {
		return oci.Read(ref.Layout, ref.Digest)
	})
}

// VerifyRemoteBundle fetches only the signed repository and digest over HTTPS.
// The caller supplies detached evidence before any network access.
func VerifyRemoteBundle(ctx context.Context, ref BundleRef, snapshot TrustSnapshot) (domain.VerifiedBundle, error) {
	if ref.Layout != "" || ctx == nil {
		return domain.VerifiedBundle{}, reject(domain.CodeInvalidArgument, "remote verification requires a context and no local layout")
	}
	return verifyBundle(ref, snapshot, func() (oci.Bundle, error) { return oci.Pull(ctx, ref.Repository, ref.Digest) })
}

func verifyBundle(ref BundleRef, snapshot TrustSnapshot, read func() (oci.Bundle, error)) (domain.VerifiedBundle, error) {
	started := time.Now()
	var zero domain.VerifiedBundle
	if snapshot.Now == nil {
		return zero, reject(domain.CodeClockUntrusted, "trusted verification clock is required")
	}
	checkedAt := snapshot.Now().UTC()
	if checkedAt.IsZero() {
		return zero, reject(domain.CodeClockUntrusted, "trusted verification time is required")
	}
	repo, err := location.Parse(ref.Repository)
	if err != nil {
		return zero, err
	}
	signed, err := signatures.Verify(ref.Repository, ref.Digest, snapshot.Policy, snapshot.Publisher, snapshot.Attestation, checkedAt)
	if err != nil {
		return zero, err
	}
	bundle, err := read()
	if err != nil {
		return zero, err
	}
	scenario := bundle.Scenario.JSON()
	var manifest releaseManifest
	if err := json.Unmarshal(scenario, &manifest); err != nil {
		return zero, reject(domain.CodeValidationFailed, "verified config could not be read")
	}
	until, err := manifest.bind(signed, checkedAt)
	if err != nil {
		return zero, err
	}
	reference := &domain.BundleReference{
		Registry: proto.String(repo.Origin), Repository: proto.String(repo.Path), Digest: proto.String(ref.Digest),
		MediaType: proto.String(oci.ManifestMediaType), SizeBytes: proto.Uint64(uint64(bundle.ManifestSize)),
	}
	if err := plugin.ValidateMessage(reference); err != nil {
		return zero, reject(domain.CodeInvalidArgument, "verified metadata is incompatible with BundleReference")
	}
	evidence := seal.Evidence{
		Publisher: signerReceipt(signed.Publisher), Validator: signerReceipt(signed.Validator),
		PolicyDigest: signed.PolicyDigest, PublicationDigest: signed.PublicationDigest, AttestationDigest: signed.AttestationDigest, EvidenceDigest: signed.EvidenceDigest,
		RevocationCheckedAt: signed.RevocationCheckedAt, RevocationNextUpdate: signed.RevocationNextUpdate,
	}
	// Recheck wall time for forward corrections and suspension. A clock rollback
	// is ambiguous. Elapsed monotonic time also bounds a slow verification.
	completedAt := snapshot.Now().UTC()
	if completedAt.IsZero() || completedAt.Before(checkedAt) {
		return zero, reject(domain.CodeClockUntrusted, "trusted clock unavailable or moved backwards during verification")
	}
	if !completedAt.Before(until) || !checkedAt.Add(time.Since(started)).Before(until) {
		return zero, reject(domain.CodeExpired, "release validity expired during verification")
	}
	return seal.New(reference, scenario, bundle.Layer, evidence, checkedAt, completedAt, until, started), nil
}

func signerReceipt(s signatures.Principal) seal.Signer {
	return seal.Signer{Identity: s.Identity, Issuer: s.Issuer, PolicyRef: s.PolicyRef, KeyID: s.KeyID}
}

type releaseManifest struct {
	Metadata struct {
		PublisherID string `json:"publisherId"`
	}
	Spec struct {
		LocalValidation, EvidenceMaturity string
		DesignOnly                        bool
		Applicability                     struct{ Status string }
		ValidityForNewActivation          struct{ NotBefore, NotAfter time.Time }
		AttestationRequirements           struct{ PublisherSignerPolicyRef, ValidatorSignerPolicyRef, PredicateType string }
		Artifacts                         []struct{ ID, Digest, Role string }
		Compatibility                     []struct {
			LocalValidation       string
			TestReportArtifactIDs []string
			TestedAt              *time.Time
		}
	}
}

func (m releaseManifest) bind(s signatures.Verified, now time.Time) (time.Time, error) {
	var zero time.Time
	spec := m.Spec
	req := spec.AttestationRequirements
	if m.Metadata.PublisherID != s.Publisher.Identity || req.PublisherSignerPolicyRef != s.Publisher.PolicyRef ||
		req.ValidatorSignerPolicyRef != s.Validator.PolicyRef || req.PredicateType != s.PredicateType {
		return zero, reject(domain.CodeIntegrityFailed, "scenario publisher or attestation requirements differ from local trust policy")
	}
	window := spec.ValidityForNewActivation
	if now.Before(window.NotBefore) {
		return zero, reject(domain.CodePreconditionFailed, "scenario validity has not started")
	}
	if !now.Before(window.NotAfter) {
		return zero, reject(domain.CodeExpired, "scenario validity has expired")
	}
	if spec.DesignOnly || spec.LocalValidation != s.LocalValidation || spec.EvidenceMaturity != s.EvidenceMaturity || spec.Applicability.Status != s.Affectedness {
		return zero, reject(domain.CodeValidationFailed, "scenario qualification differs from the signed validation conclusion")
	}
	reports := make(map[string]bool)
	for _, artifact := range spec.Artifacts {
		if artifact.Role != "TEST_REPORT" {
			continue
		}
		if s.IsRevoked(artifact.Digest) {
			return zero, reject(domain.CodePermissionDenied, "test report "+artifact.ID+" revoked in local trust snapshot")
		}
		if artifact.Digest == s.EvidenceDigest {
			reports[artifact.ID] = true
		}
	}
	for _, record := range spec.Compatibility {
		if record.LocalValidation != "PASSED" || record.TestedAt == nil || record.TestedAt.After(now) {
			continue
		}
		for _, id := range record.TestReportArtifactIDs {
			if reports[id] {
				until := s.ValidUntil
				if window.NotAfter.Before(until) {
					until = window.NotAfter
				}
				return until, nil
			}
		}
	}
	return zero, reject(domain.CodeValidationFailed, "signed evidence digest does not identify a test report in a passed compatibility record")
}

func reject(code domain.ErrorCode, message string) error {
	return &domain.Error{Code: code, Message: message}
}
