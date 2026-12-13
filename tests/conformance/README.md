# Conformance Tests

The G0 suite verifies the structural boundaries of T01 through public parser and SDK functions. Expectations come from the contracts and independent synthetic fixtures, not from the implementation under test. Other tests in this package exercise offline OCI trust and confirm that a signed release does not establish fleet coverage.

- [T01](../../docs/spec/IMPLEMENTATION_PLAN.md): required semantics and restart constraints.
- [Plugin API](../../docs/spec/contracts/plugin-api.md): closed envelopes, typed identity, and parser policy.
- [Canonical schema](../../docs/spec/contracts/scenario.schema.json): fields, enums, ranges, and relationships.
- [G0](../../docs/spec/VALIDATION.md): contract consistency without fabricated runtime evidence.

## Verified boundaries

| Boundary | Expected observable result |
|---|---|
| `scenario.Read` | Accepts unambiguous bounded JSON/YAML input and rejects ambiguous or over-limit input. |
| `scenario.ValidateContract` | Rejects schema or static-reference violations. Always returns `activationAuthorized=false`. |
| `plugin.ValidateMessage` | Rejects missing fields, unknown enums, invalid identities, and inconsistent fields. |
| SDK JSON and binary codecs | Reject unknown fields and duplicate singular fields without modifying the destination on failure. |
| `plugin.NewServer` | Rejects invalid Stage before invoking the registered handler. |

The gRPC test uses in-process `bufconn`, the generated client, and the standard protobuf encoder. A handler counter confirms that rejection does not dispatch; a successful control request verifies the test path.

## Negative cases

1. Duplicate JSON/YAML keys, including escaped and equivalent Unicode spellings.
2. Invalid UTF-8, unpaired surrogates, trailing values, and wrong root types.
3. YAML anchors, aliases, merge keys, custom tags, multiple documents, and non-string keys.
4. Ambiguous numbers, NaN, Infinity, and values beyond numeric, nesting, or size limits.
5. Unknown versions, enum values, case aliases, security fields, and missing required fields.
6. Missing nullable fields, invalid timestamps, URIs, and references.
7. `WORKLOAD_RECREATE` without restart and a scope inconsistent with the compatibility record.
8. Self-declared grants, arbitrary shell or host paths, and forbidden Kubernetes operations.
9. HOST with workload identity or WORKLOAD with an inconsistent NodeIdentity.
10. Noncanonical ABI UInt64, unknown protobuf fields, and duplicate binary scalar fields.
11. Missing context, generation, intent, plan, snapshot, epoch, or authorization reference.
12. Unsupported AUDIT effect or an undeclared downgrade of ENFORCE.

## Limits of the claims

The disabled example is `DESIGN_ONLY`, `UNTESTED`, and has no activation authority. A separate synthetic example can declare ENFORCE, AFFECTED, PASSED, and a complete compatibility tuple while its structural result still says `activationAuthorized=false`. PASSED is not itself an attestation, a grant, or proof of effect. Synthetic identifiers and digests test message shape. The signed OCI tests verify inert local fixtures, never a workload or an enforcement claim.

## Run

From the repository root with the pinned Go toolchain available:

```sh
go test -mod=readonly -count=1 ./tests/conformance
```

The expected exit code is zero. `make check` also runs the package.

QA records commands, working directory, exit codes, and relevant output under `build/qa/`. Mark mutable-checkout results as drafts and rerun acceptance on a fixed revision. Check CLI exit codes separately against the built executable.

This suite does not establish Kubernetes or kernel enforcement, transport identity, real authorization grants, or live generation, fencing, lease, recovery epoch, and clock behavior.
