package signatures

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/scenario"
)

var sha256Pattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

// Principal identifies one approved signer in the local policy.
type Principal struct{ Identity, Issuer, PolicyRef, KeyID string }

type pinnedSigner struct {
	Principal
	key ed25519.PublicKey
}

type snapshot struct {
	publisher, validator                                  pinnedSigner
	validUntil, revocationCheckedAt, revocationNextUpdate time.Time
	revoked                                               map[string]bool
}

func pin(c credential, path string) (pinnedSigner, error) {
	if scenario.ValidateDefinition("Identifier", c.PolicyRef) != nil {
		return pinnedSigner{}, reject(domain.CodeInvalidArgument, path+"/policyRef", "invalid signer policy reference")
	}
	if scenario.ValidateDefinition("HttpsUri", c.Issuer) != nil {
		return pinnedSigner{}, reject(domain.CodeInvalidArgument, path+"/issuer", "invalid HTTPS issuer")
	}
	if c.Identity == "" || len(c.Identity) > 2048 || strings.ContainsFunc(c.Identity, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return pinnedSigner{}, reject(domain.CodeInvalidArgument, path+"/identity", "invalid signer identity")
	}
	raw, err := decodeBase64(c.PublicKey, path+"/publicKey")
	if err != nil {
		return pinnedSigner{}, err
	}
	if !ValidEd25519Key(raw) {
		return pinnedSigner{}, reject(domain.CodeInvalidArgument, path+"/publicKey", "invalid Ed25519 public key")
	}
	return pinnedSigner{Principal: Principal{Identity: c.Identity, Issuer: c.Issuer, PolicyRef: c.PolicyRef, KeyID: digest(raw)}, key: ed25519.PublicKey(raw)}, nil
}

// ValidEd25519Key applies the same pinned-key checks to locally enrolled signers.
func ValidEd25519Key(raw []byte) bool {
	return len(raw) == ed25519.PublicKeySize && !invalidKeyEncoding(raw)
}

// Clear the x sign bit to check the encoded little-endian y coordinate.
// The five y coordinates below cover all eight low-order points on Edwards25519.
// Noncanonical y >= 2^255-19 is also forbidden. ed25519.Verify checks the curve.
func invalidKeyEncoding(raw []byte) bool {
	y := [32]byte(raw)
	y[31] &= 0x7f
	switch hex.EncodeToString(y[:]) {
	case "0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a":
		return true
	}
	return y[0] >= 0xed && bytes.Count(y[1:31], []byte{0xff}) == 30 && y[31] == 0x7f
}

func timestamp(s, path string) (time.Time, error) {
	if scenario.ValidateDefinition("UtcTimestamp", s) != nil {
		return time.Time{}, reject(domain.CodeInvalidArgument, path, "expected RFC 3339 UTC timestamp with at most nine fractional digits")
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, reject(domain.CodeInvalidArgument, path, "invalid timestamp")
	}
	return v, nil
}

func currentInterval(start, end, pathStart, pathEnd string, now time.Time) (time.Time, time.Time, error) {
	first, err := timestamp(start, pathStart)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	last, err := timestamp(end, pathEnd)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if !first.Before(last) {
		return time.Time{}, time.Time{}, reject(domain.CodeInvalidArgument, pathEnd, "interval end must follow start")
	}
	if now.Before(first) {
		return time.Time{}, time.Time{}, reject(domain.CodePreconditionFailed, pathStart, "validity interval has not started")
	}
	if !now.Before(last) {
		return time.Time{}, time.Time{}, reject(domain.CodeExpired, pathEnd, "validity interval has expired")
	}
	return first, last, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func loadPolicy(raw []byte, repository string, now time.Time) (snapshot, error) {
	p, err := decode[policy](raw, "/policy")
	if err != nil {
		return snapshot{}, err
	}
	if p.Version != "v1alpha1" {
		return snapshot{}, reject(domain.CodeUnsupportedVersion, "/policy/version", "unsupported trust policy version")
	}
	if p.Repository != repository {
		return snapshot{}, reject(domain.CodePermissionDenied, "/policy/repository", "repository is outside local policy scope")
	}
	if p.PredicateType != predicateType {
		return snapshot{}, reject(domain.CodeUnsupported, "/policy/predicateType", "unsupported validation predicate")
	}
	_, expiry, err := currentInterval(p.NotBefore, p.NotAfter, "/policy/notBefore", "/policy/notAfter", now)
	if err != nil {
		return snapshot{}, err
	}
	checked, next, err := currentInterval(p.RevocationCheckedAt, p.RevocationNextUpdate, "/policy/revocationCheckedAt", "/policy/revocationNextUpdate", now)
	if err != nil {
		return snapshot{}, err
	}
	publisher, err := pin(p.Publisher, "/policy/publisher")
	if err != nil {
		return snapshot{}, err
	}
	if scenario.ValidateDefinition("Identifier", publisher.Identity) != nil {
		return snapshot{}, reject(domain.CodeInvalidArgument, "/policy/publisher/identity", "publisher identity must be a scenario publisherId")
	}
	validator, err := pin(p.Validator, "/policy/validator")
	if err != nil {
		return snapshot{}, err
	}
	if publisher.KeyID == validator.KeyID || publisher.Identity == validator.Identity || publisher.PolicyRef == validator.PolicyRef {
		return snapshot{}, reject(domain.CodePermissionDenied, "/policy/validator", "publisher and validator must use distinct keys, identities and policy references")
	}
	if len(p.RevokedDigests) > 256 {
		return snapshot{}, reject(domain.CodeBudgetExceeded, "/policy/revokedDigests", "revocation list exceeds 256 entries")
	}
	revoked := make(map[string]bool, len(p.RevokedDigests))
	for _, hash := range p.RevokedDigests {
		if !sha256Pattern.MatchString(hash) || revoked[hash] {
			return snapshot{}, reject(domain.CodeInvalidArgument, "/policy/revokedDigests", "revocation entry must be a unique SHA-256 digest")
		}
		revoked[hash] = true
	}
	return snapshot{publisher: publisher, validator: validator, validUntil: earlier(expiry, next), revocationCheckedAt: checked, revocationNextUpdate: next, revoked: revoked}, nil
}

func (p snapshot) checkRevocation(path, hash string) error {
	if p.revoked[hash] {
		return reject(domain.CodePermissionDenied, path, "digest revoked in local trust snapshot")
	}
	return nil
}
