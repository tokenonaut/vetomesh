# T03: Authoritative Pod and Node roster joining

**Status:** proposed Go contract; no join implementation or live lab result.
**Tracking:** VetoMesh #3 (archived).

A Kubernetes Pod LIST and a Node LIST are independently consistent only within their own scopes. A join does not create an atomic cross-resource observation and does not authorize mitigation, confirm applicability, or prove enforcement.

## 1. Authority and source inputs

Before reading, pin an independently enrolled ClusterUID, the authenticated endpoint, exact resource kind and scope, and authorized intent revision. Namespace and selector constraints must match the intent. Disallow unrequested narrowing and choosing a cluster by display name, server-supplied label, or endpoint string alone. An authorized Node selection must account for relevant Node references; a source that could omit relevant Nodes cannot prove that an unresolved Pod is out of scope.

A trusted Go adapter issues a distinct immutable observation for each complete source. Require an authenticated and authorized origin/reader, resource kind, namespace and selector as applicable, cluster and enrollment identity, source epoch and generation, a content revision or digest, an opaque resource version, explicit completeness, original observation bounds and expiration, and a canonical bounded row set. Equal LIST generation does not establish equal content after WATCH events. Tokens and transport credentials are not observation data. Cache reads, reconnects and bookmarks never advance underlying proof timestamps.

Prefer private construction of issued observations and copied read-only accessors. Do not accept client JSON such as complete=true, trusted=true, or a caller-selected clock as proof. Bind any interprocess equivalent to an authenticated producer, then verify authorization, scope, canonical digest, expiry and freshness before converting it to the internal type. The T02 sealed bundle cannot vouch for a Kubernetes roster or runtime binding.

Publish immutable inputs only after successful enumeration. An expired continuation, failed LIST or WATCH, cancellation, protocol error, mixed resource version within a paginated LIST, or exceeded bounds cannot stamp partial rows. Existing data may remain available as stale history with original provenance. Do not compare, order, or subtract Kubernetes resource versions across kinds, namespaces, or instances. Local generation is comparable only within one enrolled source epoch. A process restart requires an explicitly re-enrolled epoch; generation reset must not defeat stale-result rejection.

The current Go kubeinventory.Latest() view is diagnostic: Live and SampledAt alone are not coverage freshness; NodeName is a scheduling hint, and the Node object's boot ID does not authenticate matching agent evidence. The verified Go coverage entry point must continue requiring separately trusted fleet input.

## 2. Expected membership and resolved identity

Build the expected roster from authorized target intent and complete scoped Pod and Node views, not from operation receipts or agent discovery. Count each expected target once at a declared granularity. A Pod-level intent retains a stable expected member by (ClusterUID, PodUID, scope); for distinct declared container slots, add a stable slot ID and retain missing slots. A host-scope member uses (ClusterUID, NodeUID, host scope). Never invent a host entry to represent an unresolved Pod. Namespace, object name, IP, and runtime display names are not runtime keys.

Within a source scope, each object UID appears once. Reject duplicate UIDs, conflicting current name-to-UID mappings, malformed or cross-scope rows, and contradictory records. Do not resolve conflicts by input order. For Pod bindings:

1. An unassigned Pod, missing Node, or ambiguous scheduling reference remains expected and unresolved. A unique name lookup creates a candidate Node, not proof.
2. Require fresh, independently authorized binding evidence for the exact (ClusterUID, PodUID, NodeUID, BootID, ContainerID) candidate. Require object identities, runtime/container provenance for this scoped instance, an accepted source epoch and observation interval, and consistency with both immutable views. Kubernetes object hints cannot stand in for authenticated runtime evidence.
3. Reject known conflicts and do not infer missing data. A replacement Node under the same name, a replaced Pod UID, Node reboot, or changed container invalidates the old instance association. Container evidence is scoped to the designated slot. Missing identity, conflicting identity, or missing agent evidence leaves the expected member UNKNOWN; it cannot increase F. Independently sourced advisory facts may be retained separately and are not runtime binding evidence.
4. Materialize inventory.TargetKey only for a resolved instance with all relevant identities. Unresolved entries retain the independent expected-member key and a typed reason: UNASSIGNED, MISSING_NODE, AMBIGUOUS_NODE, MISSING_RUNTIME_EVIDENCE, STALE_RUNTIME_EVIDENCE, or INSTANCE_CONFLICT. Scope predicates that cannot be evaluated because placement is unknown do not silently remove membership.

Use a separately typed joined roster that includes resolved and unresolved members. The current inventory.TargetKey requires a Node UID; do not insert an empty or fabricated Node UID or convert unresolved members into ordinary concrete snapshots. Until the accounting interface can preserve those members, return a diagnostic-only result and withhold a fresh authoritative coverage ratio for that intent. In later unresolved-aware accounting count unresolved expected members as U, never E or F. A membership change uses a new authorized roster revision and reason.

## 3. Time, revisions, and publication

Use a trusted local evaluation clock and explicit maximum ages and maximum skew per profile, with half-open validity windows. Compare trustworthy observation times of source facts and runtime evidence, not cache read time. Reject missing, future, expired, excessively skewed, or incompatible evidence for a fresh join. Preserve each original observation window and the independent source vector. Joined validity is bounded by the intersection of contributing observations, profile limits, and relevant identity proof expiry; derivation never renews an input. An overlapping time window does not assert an atomic Kubernetes state. If elapsed-time bounds cannot be established, the result is unknown or stale.

A join result identifies its enrolled cluster, intent revision, expected scopes, source vector (source, epoch, generation, content revision, resource version, window), evaluation instant, completeness disposition, reason set, and bounded deterministic roster order. Canonically encode identity, membership, and provenance for a join digest, with a versioned encoding and sort order; do not reuse an existing wire digest scheme by assumption. Re-evaluate when a source or generation vector changes or the validity window closes.

Incomplete, mismatched, stale, or contradictory sources cannot become a fresh roster or narrower denominator. Keep previous valid output as history with original timestamps and explicitly unavailable current status when refresh fails. Publication requires one owner and a local generation or compare-and-swap on the exact accepted intent revision and source vector. A late refresh cannot overwrite newer accepted work; opaque Kubernetes tokens are not a concurrency control. Do not join multiple Pod namespaces unless every required scope is independently complete and authenticated.

## 4. Deterministic acceptance matrix

Implement replayable Go tests with sealed fixture inputs, an injected clock, independent source generations, and a fake publication sink. No live Kubernetes API, real credentials, or runtime policies are needed. Unless varied, examples use enrolled cluster C1, namespace N, Pod P1 on Node N1, boot B1, container K1, an approved joint scope, complete immutable source samples, and fresh authorized binding evidence.

| ID | Fixture / change from baseline | Required observable result |
|---|---|---|
| RJ-01 | Pod and Node resource versions are different opaque strings; input order shuffled | Identical canonical result and stable membership; one resolved instance; independent source vector and no atomicity claim. |
| RJ-02 | Pod or Node read reports partial pagination, missing pages, cancellation, or failed watch; a previous join exists | No fresh publication, no denominator change, and no refresh of prior timestamps. |
| RJ-03 | Same endpoint/display name but Node source has a different enrollment ClusterUID; alternatively, Pod scope omits an authorized namespace | Reject source vector for the intent; no fresh ratio. |
| RJ-04 | Duplicate Pod UID across the same cluster or duplicate/conflicting Node ID and name mapping | Reject ambiguous source; reversing input order cannot change disposition. |
| RJ-05 | P1 is unassigned, references a missing Node, or cannot narrow a Node-dependent selector | Keep expected P1 key as unresolved; no guessed Node, runtime TargetKey, or F. |
| RJ-06 | Node name reused for N2; binding evidence still names N1 | No identity transfer; P1 remains unresolved until independently corroborated. |
| RJ-07 | Pod name reused for P2; only P1 binding evidence exists | P2 is unresolved; no inherited applicability or coverage. |
| RJ-08 | Same names and Pod UID, but Node boot B2 or container K2 replaces B1 or K1 | Old proof cannot resolve the replacement or contribute to F. |
| RJ-09 | P1 or an expected host has no authenticated agent evidence or recorded heartbeat expires | Expected denominator does not shrink; unresolved/unknown or independently diagnosed offline, never F. |
| RJ-10 | Wrong slot or wrong cluster in binding proof; same-looking object names | No match; retain unresolved reason and do not promote authority. |
| RJ-11 | No timestamps, observation from the future, exact expiry, or excessive inter-source time skew | Reject fresh authority; label stale or unknown. A cache resample or bookmark does not alter the outcome. |
| RJ-12 | Two observations share one LIST generation but have different WATCH-derived row sets and content revisions | Distinguish input vectors and reject reuse of the prior content result. |
| RJ-13 | Refresh A starts, then B starts and commits; A completes last. Repeat after source epoch restart | A cannot overwrite B and cannot exploit generation restart; previous published provenance stays intact. |
| RJ-14 | Join fixture A=8/U=2/E=6/F=3; two expected references are unresolved, or a partial refresh would hide both | Never display 3/8 as fresh coverage. With unresolved-aware accounting report 3/10; otherwise withhold the authoritative ratio. |
| RJ-15 | Controlled snapshot input attempts mutation after issue; forged external completeness or trust flag | Original issued observation unchanged; raw input cannot enter the trusted join. |
| RJ-16 | Explicit authorized deletion changes membership in a new complete source and intent/roster revision | Publish only under new revision with reason and updated provenance. Previous identity and coverage remain historical. |

These are proposed fixtures, not completed tests. Kubernetes watch convergence, authenticated runtime binding, and P0-19/P0-20 require separate implementation and evidence. This document changes no backend behavior.

See [T03 inventory boundary](t03-inventory-boundary.md), [Kubernetes collector lab profile](t03-kubernetes-lab.md), and [acceptance criteria](../spec/VALIDATION.md).
