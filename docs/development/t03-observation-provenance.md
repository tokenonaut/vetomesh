# T03: Observation provenance and authenticated issuance

The [in-process implementation](t05-authenticated-observation-wiring.md) now
publishes a diagnostic for one inert audit profile. It uses authenticated
sources and a pinned T02 release. Deployment and runtime qualification remain open.
**Tracking:** VetoMesh #15 (archived). Depends on the [roster contract](t03-roster-join.md) and informs issues #7 (archived), #9 (archived), and #12 (archived).

This contract defines the provenance required for positive preflight. The installed publisher checks the original Kubernetes lists, independent binding and capability enrollments, exact signed release and prior publication revision at the local commit. The standalone planner request cannot install these sources.

## 1. Three distinct identities

| Identity | Source of authority | Must not be inferred from |
|---|---|---|
| Kubernetes reader and API source | Trusted adapter verifies the enrolled API peer and binds the locally authorized reader, cluster enrollment, exact resource kind, scope, and configuration | Endpoint copied from input, cluster display name, response metadata, or a request-supplied identity |
| Runtime observer | Independent authentication and enrollment of the runtime peer, authorized for the exact tenant, cluster, node, boot, source epoch, and observation kind | A claimed agent identity, a collector certificate for a different scope, or Kubernetes Node readiness |
| Release verifier | T02 issues a sealed, current receipt for the exact final OCI digest and attested compatibility record | An observer's claim, a manifest field, or a copied digest alone |

TLS peer verification, authentication, and enrollment are dependencies supplied by trusted process wiring, not functions implemented by this contract. Server/peer identity, reader permission, observed content provenance, and intent are separate checks. The configured reader cannot establish runtime identity merely by successfully reading the API. A runtime peer cannot self-attest API completeness merely by authenticating. Validate current enrollment and scoped authority independently before issuance; mismatches or unavailable trust state fail closed. No credentials, enrollment artifacts, or live transport setup are specified here.

## 2. Minimal seam and authority types

Expose one positive diagnostic path to consumers, not a public factory for individually trusted facts. The following is an interface sketch, not a new Protobuf or JSON contract:

```text
EvaluateCurrent(ctx, preflight intent and sealed T02 release) -> diagnostic or typed rejection

Within trusted process wiring only:
  read independently enrolled Pod and Node views -> complete immutable source samples
  read independently authenticated runtime bindings and capability facts -> sealed inputs
  issue existing private roster observations; join exact inputs
  issue private capability proof for one exact resolved member and selected signed tuple
  evaluate matching privileged-free planner diagnostic; compare-and-publish current result
```

Construction lives beside the existing private roster and planner authority types, or behind an equally restricted internal issuer. Trust adapters are installed at the composition boundary, never supplied by a per-call request. Do not export constructors accepting raw rows, a caller-defined clock, a claimed principal, an arbitrary source implementation, or booleans such as complete, trusted, verified, or agent online as authority. An external adapter can deliver a bounded raw observation; only the trusted issuer can check the authenticated origin, policy, scope, completeness, generation, and current time and convert it into an authority-bearing value. A synthetic producer must be confined to tests and cannot be selected through a public option.

Reuse the package-private roster seal and capability proof rather than creating a second effective trust path. Retain immutable content and return defensive copies. Zero values, foreign issuer instances, reconstructed JSON, forged authority-looking records, and out-of-scope uses must fail before positive preflight. Existing private-model tests remain useful; they are not production issuance evidence.

### Kubernetes observations

Pin cluster and enrollment, reader and endpoint IDs, exact kind, namespace and allowed selector, intent revision/digest, and an authorized source epoch. First slice: one intended Pod namespace, an independently complete Node scope sufficient to resolve it, and runtime bindings for the same intent. A name match is only a candidate. Produce an authoritative source vector only after the trusted reader completes one scoped enumeration, validates rows and bounds, and accepts applicable WATCH lineage. Mixed resource versions within a single LIST, missing pages, expiration, failed WATCH, duplicate identities, scope mismatch, or an unavailable reader cannot mint fresh observations. A bookmark, reconnect, or cache read does not renew freshness. A Pod observation and a Node observation never imply an atomic cross-kind snapshot.

### Runtime observations and capability proof

Corroborate the exact tuple (tenant, ClusterUID, NodeUID, BootID, PodUID, declared container slot, ContainerID) under the authorized intent. Reject identity claims inconsistent with authenticated peer enrollment or inconsistent with the immutable roster. A replacement instance never inherits an earlier binding. Missing runtime evidence keeps expected membership unresolved or explicitly offline; it never creates coverage or capability approval.

The private capability proof binds that exact target, authenticated runtime source vector and original time bounds, intent revision/digest, exact committed roster digest and publication revision, declared effect and scope, and the exact build fingerprint. It also binds the final OCI release digest, variant/compatibility record, signed tuple and attested report, required fact-set identity, and immutable validated observations. A capability digest is not itself proof that an upstream runtime can enforce. Derive required facts from the verified signed projection; never trust a caller to remove requirements or insert a matching synthetic fact. Reject conflicts, uncertain state, stale proofs, and release/build/effect/target mismatches.

## 3. Freshness, replay, and atomic publication

Each source vector includes enrolled tenant/cluster and source identity, source epoch, local generation, canonical immutable content digest, observation window, scope, opaque API resource version when applicable, and intent binding. Compare generations only inside the same enrolled source epoch and never order Kubernetes resource versions across kinds or observers. Equal generation with different content is a conflict; exact replay does not refresh timestamps. If content can change under one LIST cycle, identify the later state with a distinct locally ordered content revision or generation; never label different row sets with the same effective revision. Restart or re-enrollment requires an explicit epoch transition; history cannot silently overwrite a new epoch.

Sample a trusted process clock at evaluation and again at publication or use; transport timestamps are facts to validate, not the clock that decides validity. Require well-formed half-open windows and bounded age and inter-source skew. Reject future, expired, malformed, or uncertain observations. Preserve original source windows and cap output validity by the earliest contributing bound, signed report/receipt validity, and profile limits. Reject untrusted time or rollback rather than reviving an expired proof.

Use one publication owner and a monotonic local publication revision or atomic compare-and-swap. Compare the exact desired intent revision/digest, enrollment/epoch, all input vectors and content digests, prior publication revision, and current trust/freshness before installing the candidate. A later source or enrollment change invalidates older pending work. Commit no piecemeal trusted samples to the public preflight result. On failed refresh, retain prior facts as historical with original timestamps; do not renew them, promote a partial result as current, or overwrite a newer accepted result. This CAS concerns local publication only and provides neither cross-kind Kubernetes atomicity nor backend execution fencing.

## 4. Inert contract matrix

All fixtures use independently controlled fake trust dependencies, a fixed trusted clock, copied synthetic rows, and a deterministic publication store. They exercise authority and value semantics, not certificates, live endpoints, or enrollment.

| ID | Fixture | Required result |
|---|---|---|
| OP-01 | Independently authorized, complete Pod and Node scopes; matching authenticated runtime tuple; valid sealed release and signed compatibility tuple | One positive point-in-time diagnostic after exact-vector CAS; no permission or backend action. |
| OP-02 | Raw rows, caller trust/completeness flags, zero value, or cross-issuer object | Reject before a trusted observation or candidate can be issued. |
| OP-03 | Wrong API peer, reader, cluster enrollment, resource type, namespace, selector, or intent | Reject source; no new publication or narrowing. |
| OP-04 | Runtime source authenticated for another tenant, node, boot, epoch, or evidence kind; claims match otherwise | Reject peer-bound evidence; do not count protection or refresh history. |
| OP-05 | Correct Node name but Pod UID, Node UID, boot, slot, or container differs | Exact workload binding fails; preserve expected member without a positive diagnostic. |
| OP-06 | Missing runtime evidence, interrupted enumeration, mixed LIST versions, or invalidated WATCH | Withhold new positive result; do not silently remove expected rows; prior freshness remains unchanged. |
| OP-07 | Future evidence, exact expiry, excessive skew, backward clock, reconnect, or bookmark | Reject or withhold current authority; observed bounds are not renewed. |
| OP-08 | Same opaque resource versions across different sources; lower generation, exact replay, and same-generation changed content within one source | Do not compare across sources; reject stale or conflicting content; exact replay is idempotent and keeps timestamps. |
| OP-09 | Refresh A starts, then different source vector or intent B commits before A finishes | A loses CAS; change of epoch does not make old work current. |
| OP-10 | Roster proof otherwise valid but wrong release, report, variant, build, fact set, effect or scope | No positive preflight; no caller-supplied replacement fact. |
| OP-11 | Observation slices or DTOs changed after issuance; old proof re-used after scope or trust revocation | No mutation of sealed source; authority from stale policy or provenance fails. |
| OP-12 | Publication attempt at exact expiry, read after expiry, or superseded vector after evaluation | No fresh positive result; earlier diagnostic stays historical and grants no authorization. |

## 5. Public positive preflight gate

Keep public evaluation fail-closed until one reviewed Go composition connects the sealed roster and target-specific capability issuer to independently authenticated adapters, binds the current T02 receipt and exact intent/vector, and has commit-scoped evidence for the positive case plus the rejection matrix. Verify that only this path can produce a positive diagnostic, including no fallback to raw DTOs, test helpers, or caller timestamps. If a necessary dependency is absent, retain the present negative path and describe the blocker.

A positive result means the reviewed evidence supports the declared compatibility diagnostic at the trusted evaluation instant. It is not approval to stage, activate, build a native payload, claim enforcement, or replace live qualification. Authenticated integration and live P0/qualification require separately approved scope and evidence. This document makes no code, credential, policy, or environment change.
