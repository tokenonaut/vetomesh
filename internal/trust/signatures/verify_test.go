package signatures_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

const (
	repository    = "registry.example/team/scenarios"
	predicateType = "https://vetomesh.security.example/attestations/validation/v1alpha1"
	payloadType   = "application/vnd.in-toto+json"
	start         = "2026-12-01T00:00:00Z"
	end           = "2027-01-01T00:00:00Z"
	refresh       = "2026-12-10T00:00:00Z"
)

var (
	now      = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	wrapper  = "sha256:" + strings.Repeat("a", 64)
	evidence = "sha256:" + strings.Repeat("b", 64)
)

type object = map[string]any
type documents struct {
	policy, release, statement, predicate object
	publisher, validator                  ed25519.PrivateKey
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func jsonBytes(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func signer(t *testing.T, identity, role string) (ed25519.PrivateKey, object) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, object{"policyRef": role + "-role", "issuer": "https://issuer.example", "identity": identity, "publicKey": base64.StdEncoding.EncodeToString(public)}
}

func fixture(t *testing.T) documents {
	t.Helper()
	publisher, p := signer(t, "release.service", "publisher")
	validator, v := signer(t, "validation.service", "validator")
	predicate := object{"identity": v["identity"], "issuer": v["issuer"], "localValidation": "PASSED", "affectedness": "AFFECTED", "evidenceMaturity": "DOCUMENTED_MECHANISM", "evidenceDigest": evidence, "notBefore": start, "notAfter": end}
	return documents{
		publisher: publisher, validator: validator, predicate: predicate,
		policy:    object{"version": "v1alpha1", "repository": repository, "predicateType": predicateType, "notBefore": start, "notAfter": end, "revocationCheckedAt": start, "revocationNextUpdate": refresh, "revokedDigests": []string{}, "publisher": p, "validator": v},
		release:   object{"critical": object{"type": "cosign container image signature", "image": object{"docker-manifest-digest": wrapper}, "identity": object{"docker-reference": repository}}, "optional": object{"issuer": p["issuer"], "identity": p["identity"]}},
		statement: object{"_type": "https://in-toto.io/Statement/v1", "subject": []object{{"name": repository, "digest": object{"sha256": strings.TrimPrefix(wrapper, "sha256:")}}}, "predicateType": predicateType, "predicate": predicate},
	}
}

func (d documents) envelopes(t *testing.T) (object, object) {
	t.Helper()
	pubData, statement := jsonBytes(t, d.release), jsonBytes(t, d.statement)
	encode := base64.StdEncoding.EncodeToString
	// DSSE PAE lengths count raw bytes. The standard media type has 28 bytes.
	pae := append([]byte(fmt.Sprintf("DSSEv1 28 application/vnd.in-toto+json %d ", len(statement))), statement...)
	return object{"keyid": digest(d.publisher.Public().(ed25519.PublicKey)), "payload": encode(pubData), "sig": encode(ed25519.Sign(d.publisher, pubData))},
		object{"payloadType": payloadType, "payload": encode(statement), "signatures": []object{{"keyid": digest(d.validator.Public().(ed25519.PublicKey)), "sig": encode(ed25519.Sign(d.validator, pae))}}}
}

func TestVerifyBoundSignatures(t *testing.T) {
	d := fixture(t)
	pub, att := d.envelopes(t)
	v, err := signatures.Verify(repository, wrapper, jsonBytes(t, d.policy), jsonBytes(t, pub), jsonBytes(t, att), now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publisher.Identity != "release.service" || v.Validator.Identity != "validation.service" || v.Publisher.PolicyRef != "publisher-role" || v.Validator.PolicyRef != "validator-role" || v.PredicateType != predicateType || v.EvidenceDigest != evidence || v.EvidenceMaturity != "DOCUMENTED_MECHANISM" || v.AttestationDigest != digest(jsonBytes(t, d.statement)) || v.PublicationDigest != digest(jsonBytes(t, d.release)) || v.PolicyDigest != digest(jsonBytes(t, d.policy)) || v.ValidUntil.Format(time.RFC3339) != refresh {
		t.Fatalf("unexpected claims: %+v", v)
	}
}

func requireRejection(t *testing.T, err error, code domain.ErrorCode, path string) {
	t.Helper()
	var rejected *domain.Error
	if !errors.As(err, &rejected) || rejected.Code != code || len(rejected.Violations) != 1 || rejected.Violations[0].FieldPath != path {
		t.Fatalf("expected %s at %s, got %#v", code, path, err)
	}
}

func TestSignaturesRejectInvalidPolicy(t *testing.T) {
	cases := []struct {
		name   string
		change func(documents)
		code   domain.ErrorCode
		path   string
	}{
		{"shared key", func(d documents) {
			d.policy["validator"].(object)["publicKey"] = d.policy["publisher"].(object)["publicKey"]
		}, domain.CodePermissionDenied, "/policy/validator"},
		{"shared identity", func(d documents) {
			d.policy["validator"].(object)["identity"] = d.policy["publisher"].(object)["identity"]
		}, domain.CodePermissionDenied, "/policy/validator"},
		{"shared policy reference", func(d documents) {
			d.policy["validator"].(object)["policyRef"] = d.policy["publisher"].(object)["policyRef"]
		}, domain.CodePermissionDenied, "/policy/validator"},
		{"noncanonical key", func(d documents) {
			d.policy["validator"].(object)["publicKey"] = d.policy["validator"].(object)["publicKey"].(string) + "\n"
		}, domain.CodeInvalidArgument, "/policy/validator/publicKey"},
		{"small order key", func(d documents) {
			d.policy["publisher"].(object)["publicKey"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		}, domain.CodeInvalidArgument, "/policy/publisher/publicKey"},
		{"future revocation snapshot", func(d documents) { d.policy["revocationCheckedAt"] = "2026-12-06T00:00:00Z" }, domain.CodePreconditionFailed, "/policy/revocationCheckedAt"},
		{"exclusive refresh deadline", func(d documents) { d.policy["revocationNextUpdate"] = now.Format(time.RFC3339) }, domain.CodeExpired, "/policy/revocationNextUpdate"},
		{"missing revocations", func(d documents) { delete(d.policy, "revokedDigests") }, domain.CodeInvalidArgument, "/policy/revokedDigests"},
		{"null revocations", func(d documents) { d.policy["revokedDigests"] = nil }, domain.CodeInvalidArgument, "/policy/revokedDigests"},
		{"duplicate revocation", func(d documents) { d.policy["revokedDigests"] = []string{wrapper, wrapper} }, domain.CodeInvalidArgument, "/policy/revokedDigests"},
		{"revoked publisher", func(d documents) {
			d.policy["revokedDigests"] = []string{digest(d.publisher.Public().(ed25519.PublicKey))}
		}, domain.CodePermissionDenied, "/policy/publisher/publicKey"},
		{"revoked validator", func(d documents) {
			d.policy["revokedDigests"] = []string{digest(d.validator.Public().(ed25519.PublicKey))}
		}, domain.CodePermissionDenied, "/policy/validator/publicKey"},
		{"revoked report", func(d documents) { d.policy["revokedDigests"] = []string{evidence} }, domain.CodePermissionDenied, "/attestation/predicate/evidenceDigest"},
		{"revoked release", func(d documents) { d.policy["revokedDigests"] = []string{digest(jsonBytes(t, d.release))} }, domain.CodePermissionDenied, "/publication/payload"},
		{"revoked statement", func(d documents) { d.policy["revokedDigests"] = []string{digest(jsonBytes(t, d.statement))} }, domain.CodePermissionDenied, "/attestation/payload"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(d)
			pub, att := d.envelopes(t)
			_, err := signatures.Verify(repository, wrapper, jsonBytes(t, d.policy), jsonBytes(t, pub), jsonBytes(t, att), now)
			requireRejection(t, err, tc.code, tc.path)
		})
	}
}

func TestSignaturesRejectInvalidStatement(t *testing.T) {
	cases := []struct {
		name   string
		change func(documents)
		code   domain.ErrorCode
		path   string
	}{
		{"issuer relabel", func(d documents) { d.predicate["issuer"] = "https://other.example" }, domain.CodeIntegrityFailed, "/attestation/predicate/issuer"},
		{"identity relabel", func(d documents) { d.predicate["identity"] = "alternative.subject" }, domain.CodeIntegrityFailed, "/attestation/predicate/identity"},
		{"unsupported statement", func(d documents) { d.statement["_type"] = "https://in-toto.io/Statement/v0.1" }, domain.CodeUnsupportedVersion, "/attestation/_type"},
		{"unknown predicate", func(d documents) { d.statement["predicateType"] = "https://validator.example/unrelated" }, domain.CodePermissionDenied, "/attestation/predicateType"},
		{"ambiguous subject", func(d documents) {
			subjects := d.statement["subject"].([]object)
			d.statement["subject"] = append(subjects, subjects[0])
		}, domain.CodeIntegrityFailed, "/attestation/subject"},
		{"issuer case alias", func(d documents) { d.predicate["Issuer"] = d.predicate["issuer"] }, domain.CodeInvalidArgument, "/attestation/predicate"},
		{"absent report", func(d documents) { delete(d.predicate, "evidenceDigest") }, domain.CodeInvalidArgument, "/attestation/predicate/evidenceDigest"},
		{"untrusted result field", func(d documents) { d.predicate["verified"] = true }, domain.CodeInvalidArgument, "/attestation/predicate"},
		{"not yet valid", func(d documents) { d.predicate["notBefore"] = refresh }, domain.CodePreconditionFailed, "/attestation/predicate/notBefore"},
		{"deadline equality", func(d documents) { d.predicate["notAfter"] = now.Format(time.RFC3339Nano) }, domain.CodeExpired, "/attestation/predicate/notAfter"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(d)
			pub, att := d.envelopes(t)
			_, err := signatures.Verify(repository, wrapper, jsonBytes(t, d.policy), jsonBytes(t, pub), jsonBytes(t, att), now)
			requireRejection(t, err, tc.code, tc.path)
		})
	}
}

func TestSignatureEnvelopeParsing(t *testing.T) {
	d := fixture(t)
	pub, att := d.envelopes(t)
	valid := jsonBytes(t, att)
	for _, tc := range []struct {
		name string
		data []byte
		code domain.ErrorCode
		path string
	}{
		{"duplicate member", append([]byte(`{"payloadType":"unused",`), valid[1:]...), domain.CodeInvalidArgument, "/attestation/payloadType"},
		{"trailing document", append(append([]byte(nil), valid...), valid...), domain.CodeInvalidArgument, "/attestation"},
		{"over limit", make([]byte, 64<<10+1), domain.CodeBudgetExceeded, "/attestation"},
		{"absent external envelope", nil, domain.CodeValidationRequired, "/attestation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := signatures.Verify(repository, wrapper, jsonBytes(t, d.policy), jsonBytes(t, pub), tc.data, now)
			requireRejection(t, err, tc.code, tc.path)
		})
	}
	sig := att["signatures"].([]object)[0]
	// Signing the right bytes under a different domain must fail.
	sig["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(d.validator, jsonBytes(t, d.statement)))
	_, err := signatures.Verify(repository, wrapper, jsonBytes(t, d.policy), jsonBytes(t, pub), jsonBytes(t, att), now)
	requireRejection(t, err, domain.CodeIntegrityFailed, "/attestation/signatures/0/sig")
}
