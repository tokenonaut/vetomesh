# T02. Trusted OCI delivery

Base commit: `515cc632d3b4f0907b52bc4d5c9cc8cafe820654`. Target: `main`.
Assignment date: 2026-12-04. Dependency T01 was accepted.
Requirements: [plan](../../docs/spec/IMPLEMENTATION_PLAN.md), [P0-01](../../docs/spec/VALIDATION.md), and [plugin contract](../../docs/spec/contracts/plugin-api.md).

Deliver the Go VerifyBundle API and verify CLI for offline OCI layouts and direct digest-pinned HTTPS registry reads.
The local administrator controls keys, roles, repository scope, and the revocation snapshot.
Verify publisher signatures, external DSSE attestation, OCI content, and links to the bundled report.
Use verified bytes, bound input sizes, and enforce the exact UTC cutoff. Return a rejection reason before Stage.
The coordinator owns the sole construction path for VerifiedBundle, CLI integration, documentation, verification, and publication.
QA checks public inputs. Standards, Spec, and Security reviewers read a fixed tree.

Accepted on December 4, 2026. See the [T02 evidence](../../docs/evidence/T02.md).
