# Verifying a signed OCI release

`vetomesh verify` checks a release against the full OCI manifest digest. It reads a local OCI Image Layout or retrieves the manifest and layers from an OCI registry over HTTPS. Publisher signatures and validator attestations are separate files. The profile uses two distinct Ed25519 public keys pinned in advance.

The profile accepts a release with a `PASSED` external attestation, declared `AFFECTED` applicability, and a report tied to the verified variant. For an `UNTESTED` candidate, use `vetomesh validate FILE`. Neither mode connects to Kubernetes.

## Inputs

| Input | Supplied by | Purpose |
|---|---|---|
| `--layout DIR` or `--registry` | Operator | Read a local layout or retrieve the release over HTTPS |
| `--repository` | Operator | Full name such as `registry.example/team/scenarios` |
| `--digest` | Operator | Expected `sha256:<64 hex>` of the original manifest bytes |
| `--policy` | Security administrator | Trusted public keys, roles, issuer, repository, validity window, and revocation list |
| `--publisher` | Publisher | Signed publication assertion |
| `--attestation` | Validator | External DSSE attestation for this release |

Put the policy in a separate administrator-writable directory. A delivery service may provide signature and attestation paths. On Linux, use regular files and directories rather than symlinks. Local reads require procfs. The CLI reads machine UTC at start and before returning the result. The Go API receives a clock function from its caller. An unavailable clock or rollback during verification yields `CLOCK_UNTRUSTED`.

Example for a prepared layout and a digest from a trusted assignment:

```bash
./build/vetomesh verify \
  --layout /var/lib/vetomesh/incoming/release \
  --repository registry.example/team/scenarios \
  --digest "$BUNDLE_DIGEST" \
  --policy /etc/vetomesh/trust/policy.json \
  --publisher /var/lib/vetomesh/incoming/publisher.json \
  --attestation /var/lib/vetomesh/incoming/validation.dsse.json
```

Exit code `0` means verification succeeded. JSON reports `verified: true`, the digest, `validUntil`, and signer identities. `activationAuthorized` remains `false`. Exit code `1` means verification was rejected. Exit code `2` means invalid arguments, local file error, or report output error.

For HTTPS retrieval, replace `--layout /var/lib/vetomesh/incoming/release` with `--registry`. Supply a DNS registry name without a port. Use anonymous HTTPS on port 443 with a trusted TLS certificate. Network mode verifies signatures before the first request and reads only manifest and blob endpoints in the specified repository. Registries requiring credentials or storage redirects are outside this profile.

## Layout contents

The release reference is its manifest digest. `config.mediaType` is `application/vnd.vetomesh.scenario.v1+json`; config contains the ScenarioBundle JSON. Each layer corresponds to an entry in `spec.artifacts`, using `io.vetomesh.artifact.id` and `io.vetomesh.artifact.role` annotations to tie descriptor to entry. Verification checks every artifact's size, media type, and SHA-256. Limits are 1 MiB each for manifest and config, 128 layers, 16 MiB per layer, and 64 MiB total. The policy and each signature envelope are limited to 64 KiB. Layer contents are read only as data.

## Signatures and test report

1. The administrator pins publisher and validator keys to distinct roles. Policy fixes the identity, issuer, signer policy, and repository scope. See the [policy schema](../../config/trust/policy.schema.json).
2. The publisher signs the original Simple Signing JSON containing repository, OCI manifest digest, and its identity assertions. The local JSON envelope carries `keyid`, `payload`, and `sig`.
3. The validator creates an in-toto Statement v1 for the same repository and digest and signs DSSE PAE with type `application/vnd.in-toto+json`. The external attestation is not inside the manifest being verified.
4. The signed predicate contains the check result, applicability, evidence maturity, validity, and test report digest. The digest must refer to a `TEST_REPORT` layer listed in a passing compatibility check.
5. Verification rejects the release if policy revokes any declared `TEST_REPORT` artifact.
6. The verifier checks `metadata.publisherId`, both signer policy references, and the ScenarioBundle's `predicateType`. The result ties the verified wrapper, config, layers, signed conclusion, and local policy together.

In this profile, `issuer` denotes a public-key binding established by the administrator. The policy file is trusted machine configuration. Fulcio certificates, Rekor, OIDC, and network OCI referrer discovery are outside this profile.

See the [signature formats](../../internal/trust/signatures/README.md) for policy, publisher envelope, DSSE PAE, and in-toto Statement field examples.

## Receipt validity and use

The verifier checks time against the scenario, policy, attestation, and local revocation snapshot windows. Upper bounds are exclusive. After `revocationNextUpdate`, a fresh trusted snapshot is required. Revocations between updates become known after a fresh policy is delivered. The trust policy delivery path must separately protect against rollback.

`trust.VerifyBundle` returns an opaque `domain.VerifiedBundle`. Its methods expose a copy of the verified ScenarioBundle, OCI reference, signer details, and validity. JSON deserialization cannot create this result. `Layer(digest)` returns a copy of already verified in-memory bytes. Changes to source files after verification do not change the result.

The command does not invoke Stage or the Kubernetes API. Inventory and planning separately establish actual target applicability, backend compatibility, authority, and lease. A signed `AFFECTED` result is a validator assertion. Protection of a running workload requires runtime tests.

### Formats

- [OCI Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md)
- [OCI Image Manifest](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)
- [Cosign Simple Signing payload](https://docs.sigstore.dev/cosign/verifying/verify/)
- [DSSE protocol](https://github.com/dsse-lf/dsse/blob/master/protocol.md)
- [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
