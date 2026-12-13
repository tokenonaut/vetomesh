package signatures

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/location"
)

// Verified contains authenticated claims for VerifyBundle. It is not a bundle
// receipt. The caller must match policy references, publisher and report bytes
// against the verified OCI content before constructing that receipt.
type Verified struct {
	Publisher Principal
	Validator Principal

	PredicateType     string
	EvidenceDigest    string
	AttestationDigest string
	PublicationDigest string
	PolicyDigest      string
	LocalValidation   string
	Affectedness      string
	EvidenceMaturity  string

	ValidUntil           time.Time
	RevocationCheckedAt  time.Time
	RevocationNextUpdate time.Time
	revokedDigests       map[string]bool
}

// IsRevoked checks a digest against the same local snapshot used by Verify.
func (v Verified) IsRevoked(digest string) bool {
	return v.revokedDigests[digest]
}

// Verify checks the caller's computed final OCI digest under a separately
// provisioned local policy and clock. It performs no I/O or backend operations.
func Verify(repository, digestValue string, policyJSON, publicationJSON, attestationJSON []byte, now time.Time) (Verified, error) {
	if now.IsZero() {
		return Verified{}, reject(domain.CodeClockUntrusted, "/now", "verification time is required")
	}
	if _, err := location.Parse(repository); err != nil {
		return Verified{}, err
	}
	if !sha256Pattern.MatchString(digestValue) {
		return Verified{}, reject(domain.CodeInvalidArgument, "/digest", "invalid wrapper SHA-256 digest")
	}
	p, err := loadPolicy(policyJSON, repository, now)
	if err != nil {
		return Verified{}, err
	}
	if err := p.checkRevocation("/digest", digestValue); err != nil {
		return Verified{}, err
	}
	if err := p.checkRevocation("/policy/publisher/publicKey", p.publisher.KeyID); err != nil {
		return Verified{}, err
	}
	if err := p.checkRevocation("/policy/validator/publicKey", p.validator.KeyID); err != nil {
		return Verified{}, err
	}
	pubDigest, err := p.verifyPublication(repository, digestValue, publicationJSON)
	if err != nil {
		return Verified{}, err
	}
	att, err := p.verifyAttestation(repository, digestValue, attestationJSON, now)
	if err != nil {
		return Verified{}, err
	}
	return Verified{
		Publisher:            p.publisher.Principal,
		Validator:            p.validator.Principal,
		PredicateType:        predicateType,
		EvidenceDigest:       att.EvidenceDigest,
		AttestationDigest:    att.digest,
		PublicationDigest:    pubDigest,
		PolicyDigest:         digest(policyJSON),
		LocalValidation:      att.LocalValidation,
		Affectedness:         att.Affectedness,
		EvidenceMaturity:     att.EvidenceMaturity,
		ValidUntil:           earlier(p.validUntil, att.expiry),
		RevocationCheckedAt:  p.revocationCheckedAt,
		RevocationNextUpdate: p.revocationNextUpdate,
		revokedDigests:       p.revoked,
	}, nil
}

func (s pinnedSigner) verify(message []byte, keyID, sig, path string) error {
	if keyID != s.KeyID {
		return reject(domain.CodePermissionDenied, path+"/keyid", "signer key is not pinned for this role")
	}
	signature, err := decodeBase64(sig, path+"/sig")
	if err != nil {
		return err
	}
	if !ed25519.Verify(s.key, message, signature) {
		return reject(domain.CodeIntegrityFailed, path+"/sig", "Ed25519 signature verification failed")
	}
	return nil
}

func (s pinnedSigner) checkIdentity(identity, issuer, path string) error {
	if s.Issuer != issuer {
		return reject(domain.CodeIntegrityFailed, path+"/issuer", "signed issuer differs from local policy")
	}
	if s.Identity != identity {
		return reject(domain.CodeIntegrityFailed, path+"/identity", "signed identity differs from local policy")
	}
	return nil
}

func (p snapshot) verifyPublication(repository, wrapper string, raw []byte) (string, error) {
	pub, err := decode[publication](raw, "/publication")
	if err != nil {
		return "", err
	}
	payload, err := decodeBase64(pub.Payload, "/publication/payload")
	if err != nil {
		return "", err
	}
	if err := p.publisher.verify(payload, pub.KeyID, pub.Signature, "/publication"); err != nil {
		return "", err
	}
	claims, err := decode[simpleSigning](payload, "/publication")
	if err != nil {
		return "", err
	}
	if claims.Critical.Type != "cosign container image signature" {
		return "", reject(domain.CodeUnsupported, "/publication/critical/type", "unsupported simple-signing type")
	}
	if claims.Critical.Identity.Repository != repository {
		return "", reject(domain.CodeIntegrityFailed, "/publication/critical/identity/docker-reference", "publisher signed another repository")
	}
	if claims.Critical.Image.Digest != wrapper {
		return "", reject(domain.CodeIntegrityFailed, "/publication/critical/image/docker-manifest-digest", "publisher signed another wrapper digest")
	}
	if err := p.publisher.checkIdentity(claims.Optional.Identity, claims.Optional.Issuer, "/publication/optional"); err != nil {
		return "", err
	}
	hash := digest(payload)
	return hash, p.checkRevocation("/publication/payload", hash)
}

type signedValidation struct {
	predicate
	digest string
	expiry time.Time
}

func (p snapshot) verifyAttestation(repository, wrapper string, raw []byte, now time.Time) (signedValidation, error) {
	env, err := decode[envelope](raw, "/attestation")
	if err != nil {
		return signedValidation{}, err
	}
	if env.PayloadType != payloadType {
		return signedValidation{}, reject(domain.CodeUnsupported, "/attestation/payloadType", "expected in-toto DSSE payload type")
	}
	if len(env.Signatures) != 1 {
		return signedValidation{}, reject(domain.CodeValidationRequired, "/attestation/signatures", "exactly one validator signature is required")
	}
	payload, err := decodeBase64(env.Payload, "/attestation/payload")
	if err != nil {
		return signedValidation{}, err
	}
	sig := env.Signatures[0]
	if err := p.validator.verify(dssePAE(payloadType, payload), sig.KeyID, sig.Signature, "/attestation/signatures/0"); err != nil {
		return signedValidation{}, err
	}
	stmt, err := decode[statement](payload, "/attestation")
	if err != nil {
		return signedValidation{}, err
	}
	if stmt.Type != statementType {
		return signedValidation{}, reject(domain.CodeUnsupportedVersion, "/attestation/_type", "expected in-toto Statement v1")
	}
	if len(stmt.Subject) != 1 || stmt.Subject[0].Name != repository || "sha256:"+stmt.Subject[0].Digest.SHA256 != wrapper {
		return signedValidation{}, reject(domain.CodeIntegrityFailed, "/attestation/subject", "attestation must bind exactly the selected repository and final wrapper digest")
	}
	if stmt.PredicateType != predicateType {
		return signedValidation{}, reject(domain.CodePermissionDenied, "/attestation/predicateType", "attestation predicate is not approved by policy")
	}
	claims := stmt.Predicate
	if err := p.validator.checkIdentity(claims.Identity, claims.Issuer, "/attestation/predicate"); err != nil {
		return signedValidation{}, err
	}
	if claims.LocalValidation != "PASSED" {
		return signedValidation{}, reject(domain.CodeValidationFailed, "/attestation/predicate/localValidation", "external local validation must be PASSED")
	}
	if claims.Affectedness != "AFFECTED" {
		return signedValidation{}, reject(domain.CodeValidationFailed, "/attestation/predicate/affectedness", "external validation must attest AFFECTED")
	}
	switch domain.EvidenceMaturity(claims.EvidenceMaturity) {
	case domain.DocumentedMechanism, domain.PublicPOC, domain.VendorDemo:
	default:
		return signedValidation{}, reject(domain.CodeValidationFailed, "/attestation/predicate/evidenceMaturity", "external evidence maturity is insufficient")
	}
	if !sha256Pattern.MatchString(claims.EvidenceDigest) {
		return signedValidation{}, reject(domain.CodeInvalidArgument, "/attestation/predicate/evidenceDigest", "invalid validation report digest")
	}
	if err := p.checkRevocation("/attestation/predicate/evidenceDigest", claims.EvidenceDigest); err != nil {
		return signedValidation{}, err
	}
	_, expiry, err := currentInterval(claims.NotBefore, claims.NotAfter, "/attestation/predicate/notBefore", "/attestation/predicate/notAfter", now)
	if err != nil {
		return signedValidation{}, err
	}
	hash := digest(payload)
	return signedValidation{predicate: claims, digest: hash, expiry: expiry}, p.checkRevocation("/attestation/payload", hash)
}

// DSSEv1 Pre-Authentication Encoding uses decimal byte lengths and spaces.
func dssePAE(mediaType string, payload []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(mediaType), mediaType, len(payload)), payload...)
}
