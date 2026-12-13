# Release and Report Signatures

The `v1alpha1` profile uses Ed25519 without context or prehashing.
Verification uses `crypto/ed25519.Verify`. Keys, payloads, and signatures use canonical padded standard base64.
Each document is limited to 64 KiB. All fields are required and names are case-sensitive.
The parser rejects duplicate or unknown keys, extra documents, and `null` values.

## Local policy

The administrator supplies the [trust policy](../../../config/trust/policy.schema.json) separately from the artifact.
The policy pins one repository, one predicate type, and two signers.
Each `publicKey` contains 32 public-key bytes encoded in standard base64.
Public keys, `policyRef` values, and `identity` values must differ between the two roles.
The `publisher.identity` must match the scenario's `metadata.publisherId`. Local policy binds a key to issuer and identity.
The signed fields contain the same pair.

Replace the angle-bracketed placeholders with deployment-specific values.

```json
{
  "version": "v1alpha1",
  "repository": "registry.example/team/scenarios",
  "predicateType": "https://vetomesh.security.example/attestations/validation/v1alpha1",
  "notBefore": "2026-12-01T00:00:00Z",
  "notAfter": "2026-12-31T00:00:00Z",
  "revocationCheckedAt": "2026-12-04T08:00:00Z",
  "revocationNextUpdate": "2026-12-04T16:00:00Z",
  "revokedDigests": [],
  "publisher": {
    "policyRef": "required-local-publisher-policy",
    "identity": "vetomesh.specification.example",
    "issuer": "https://issuer.example",
    "publicKey": "<publisher-public-key-base64>"
  },
  "validator": {
    "policyRef": "required-local-validator-policy",
    "identity": "validation.service",
    "issuer": "https://issuer.example",
    "publicKey": "<validator-public-key-base64>"
  }
}
```

`notBefore` and `revocationCheckedAt` are inclusive. `notAfter` and `revocationNextUpdate` are exclusive.
The local verifier supplies the clock. The earliest upper bound from the policy, revocation snapshot, and predicate limits the receipt.
Up to 256 unique revocation digests are supported. Revocation applies to the wrapper, keys, signed publisher and validator payloads, and every declared `TEST_REPORT` artifact.
A key fingerprint is `sha256:<lowercase SHA-256 hex of the 32 raw key bytes>`.
To revoke a statement, hash the decoded original bytes of its signed payload.

Revocation after `revocationCheckedAt` is visible only after a newer trusted snapshot is provided.
Verification does not extend `revocationNextUpdate`. The local administrator owns snapshot updates and rollback protection.
This profile supports locally pinned keys. Keyless signing, Fulcio certificates, and Rekor are outside its scope.

## Publisher signature

The publisher supplies a detached signature in a VetoMesh JSON envelope.

```json
{"keyid":"sha256:<key fingerprint hex>","payload":"<payload-base64>","sig":"<signature-base64>"}
```

The signature covers the raw JSON payload bytes before base64 encoding. Fields follow simple signing.
In this profile the `optional` section is required and contains issuer and identity.

```json
{
  "critical": {
    "identity": {"docker-reference": "registry.example/team/scenarios"},
    "image": {"docker-manifest-digest": "sha256:<wrapper digest hex>"},
    "type": "cosign container image signature"
  },
  "optional": {"issuer": "https://issuer.example", "identity": "vetomesh.specification.example"}
}
```

See the [Cosign signature specification](https://github.com/sigstore/cosign/blob/main/specs/SIGNATURE_SPEC.md) for the payload format.
VetoMesh verifies the exact repository name and final OCI manifest digest.

## External attestation

The validator creates an in-toto Statement v1 with one subject.
The `subject[0].digest.sha256` contains 64 lowercase hexadecimal digits with no prefix.
The `evidenceDigest` binds the conclusion to the scenario's `TEST_REPORT` artifact bytes.
The signature attests to the validator's conclusion bound to those bytes.
`VerifyBundle` matches the report digest against the verified OCI layer and its manifest role.
Matching the report to a specific architecture, kernel build, and workload requires independent target-node facts.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name":"registry.example/team/scenarios","digest":{"sha256":"<wrapper digest hex>"}}],
  "predicateType": "https://vetomesh.security.example/attestations/validation/v1alpha1",
  "predicate": {
    "identity": "validation.service",
    "issuer": "https://issuer.example",
    "localValidation": "PASSED",
    "affectedness": "AFFECTED",
    "evidenceMaturity": "DOCUMENTED_MECHANISM",
    "evidenceDigest": "sha256:<test report hex>",
    "notBefore": "2026-12-02T00:00:00Z",
    "notAfter": "2026-12-10T00:00:00Z"
  }
}
```

Valid `evidenceMaturity` values are `DOCUMENTED_MECHANISM`, `PUBLIC_POC`, and `VENDOR_DEMO`.
The DSSE signature covers the Pre-Authentication Encoding.
For `application/vnd.in-toto+json`, the first length is 28 bytes.

```text
DSSEv1 28 application/vnd.in-toto+json <decimal byte length of statement> <raw statement bytes>
```

The validator uses one space between each PAE component. Decimal lengths have no leading zeros.
Line breaks inside the statement are part of the signed bytes.
The DSSE envelope is provided separately from the OCI wrapper.

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<statement-base64>",
  "signatures": [{"keyid":"sha256:<key fingerprint hex>","sig":"<signature-base64>"}]
}
```

The verifier compares `keyid` to the local fingerprint and checks the signature with that local key.
The receipt includes the SHA-256 of the original policy, publisher payload, and statement bytes, and the digest of the embedded report.
See the [in-toto statement specification](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) for the layers.
