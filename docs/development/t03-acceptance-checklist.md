# T03 acceptance evidence: P0-19 and P0-20

Tracking: issue #4 (archived). Scope: the Go T03 inventory and coverage implementation, the Kubernetes read-only collector, and the remaining acceptance gates in [VALIDATION.md](../spec/VALIDATION.md). This checklist is not a test result.

Status labels: **Runnable offline** means the test exists on the Go baseline; record the actual result separately. **Not run** means no execution evidence was supplied. **Blocked** means a prerequisite is missing. Neither status is a pass.

## Gate status and dependency rule

- **T03-A (implementation):** commit-scoped offline tests and an independent review of the authoritative roster interface and accounting. Reviewed consumers may proceed from this gate.
- **T03-B (integration smoke):** authorized read-only Kubernetes execution in #5 (archived). This does not imply enforcement.
- **T03-C (integration acceptance):** full P0-19/P0-20 below, after policy ownership, authenticated receipts, lifecycle components, and a scoped lab exist. It does not block implementing those prerequisites.
- **Qualification:** remains separate; depend on the exact build profile and [release gates](../spec/VALIDATION.md#8-release-gates), never on these fixtures alone.

For each record use `PASS`, `FAIL`, `BLOCKED`, or `NOT_RUN` independently; no status propagates from another gate.

## 1. Offline baseline

From a clean checkout, record the full commit SHA (or the base commit and exact Git tree), pinned Go version, working directory, command, exit code, and test output. The following tests need no Kubernetes credentials or runtime enforcement:

```sh
go test -mod=readonly ./internal/inventory ./internal/kubeinventory ./tests/conformance -count=1
go test -mod=readonly -race ./internal/inventory ./internal/kubeinventory ./tests/conformance -count=1
```

| Runnable offline | Acceptance | Evidence to retain |
|---|---|---|
| Coverage accounting | For A=8, U=2, E=6, F=3, report 30% fleet and 50% eligible coverage. Missing/offline agents and stale operation evidence do not shrink the expected roster or make a target protected. Expired assertions of fixed or not affected do not remove a target from the conservative denominator. | Named Go tests and exact counts, not percentages alone. |
| Identity and effect binding | A replacement with the same display name, different UID/container, or changed boot ID cannot inherit protection. Stale or mismatched scenario, intent, scope, generation, epoch, or exact effect cannot increase F. A containment result does not count as denial. | Positive control and rejected variants; resulting target keys and gaps. |
| Synthetic Kubernetes transport | Multi-page LIST becomes visible only after a complete consistent collection. A continuation 410 discards the whole attempt. Watch HTTP 410, a streamed 410, EOF, cancellation, or timeout require a new full LIST; retained diagnostics keep their original age and are not live. An old UID deletion cannot remove a new same-name object. | Loopback mock test logs, request sequence, and publication generations. This is not a live Kubernetes result. |
| Release and runtime evidence separation | The in-process verifier accepts a synthetic digest-pinned signed release, but that alone creates no protected target and grants no activation authority. Wrong digest, absent receipt, and expired receipt fail. | Signed inert fixture, test output, and negative outcomes. |

Avoid updating cached timestamps during retries. A stale report and a newly measured zero are distinct outcomes.

## 2. Live read-only inventory smoke test

**Passed on the ten-node kind profile at `c97d395`.** See the recorded commands, effective access, results and limits (archived issue #5). Each run requires an isolated test cluster, a trusted TLS endpoint, a dedicated reader and inert fixtures prepared by the lab operator. The collector uses only read operations.

- Verify and record the account’s effective authorization before using the collector: only `list/watch` on Pods in the designated namespace and `list/watch` on Nodes at cluster scope. Confirm that Secret reads, Pod access outside that namespace, exec, and mutation are not authorized. Keep tokens and kubeconfig out of evidence.
- Compare projections with the intended Pod and Node listings. Record the namespace, object counts, a bounded set of synthetic identities, distinct opaque resource versions, and collection times. Do not equate independently collected Pod and Node revisions or claim an atomic cross-resource snapshot.
- Observe ordered watch updates from an already approved inert fixture sequence. Compare a same-name replacement by UID, not by name. If the sequence is not available, mark that live portion `BLOCKED`; the offline test still covers the client rule.
- Confirm that a stopped or expired watch marks its previous publication diagnostic-only, preserves its age, and requires a complete new LIST before a new publication. Retain the expected and collected rows case by case. Record real requests separately from injected 410s.
- Confirm that a Node without a VetoMesh agent remains visible in inventory. Kubernetes readiness and the Kubelet Lease are not evidence of an authenticated VetoMesh agent heartbeat.

The smoke test proves access and read behavior only. It does not prove which runtime instances are protected, or close either gate below.

## 3. P0-19: single ownership and authenticated target binding

The [one-owner observation](../evidence/observation-owner.md) exercised a real CRD owner, independent backend reads and pending-intent recovery on one enrolled node. A conflicting second control loop, a replacement workload and authenticated collector receipts still need separate live evidence.

**Blocked until** the live owner controller/broker and authenticated receipt collector are integrated and an isolated lab is authorized. Use inert policies and synthetic identity fixtures only.

| Gate | Expected observation | Required evidence |
|---|---|---|
| Single owner | A managed intent and an independently presented conflicting policy candidate do not establish two active owners or control loops. The rejected path makes no backend change. | Correlated reconciliation and broker decisions, owner IDs, and a before/after record of authoritative backend state. Offline conflict decisions cannot substitute for this. |
| Replacement identity | A replacement workload with a reused name needs a new binding and new receipt. The previous UID/container and any prior boot-bound receipt do not contribute to F. | Old and new Pod UID, container ID, Node UID, boot ID, binding revision, and per-instance accounting. |
| Authenticated receipt | A controlled test agent whose authenticated source does not match the claimed Node UID is rejected; a matching positive control is accepted. A rejected record cannot confirm protection or refresh an earlier record. | Redacted authenticated principal and claimed Node UID, rejection decision, and unchanged coverage. A trusted synthetic row is not a collector-authentication test. |

Do not close P0-19 from coverage unit tests or a read-only inventory smoke result.

## 4. P0-20: startup gap and heartbeat expiry

**Blocked until** VetoMesh agent heartbeat/receipt ingestion and runtime lifecycle are connected to the expected roster on an authorized lab.

| Gate | Expected observation | Required evidence |
|---|---|---|
| Startup before agent | A target appears in the independent roster before an agent or runtime confirmation exists. It is not in F until fresh evidence of the exact effect is recorded. Admission, scheduling state, and taints do not qualify. | Ordered startup/confirmation timestamps, target key, and per-target membership in A/U/E/F. |
| Missing agent | An expected eligible Node or workload with no agent remains visible, including the relevant coverage gap. | Complete roster provenance, absence of the expected agent receipt, and stable denominator. |
| Heartbeat expires | After a previously confirmed target stops reporting, evaluate beyond the declared freshness boundary. The target stays in the same expected roster and eligible cohort for that window, its prior confirmation stops contributing to F, and historical success does not refresh it. | At least before/after timestamps, declared freshness policy, receipt/lease state, unchanged identity and denominator, and changed F. |

Do not infer runtime protection from dry-run results, schema validation, or read-only API collection. Full acceptance also does not by itself establish the remaining G2 requirements.

## Evidence record for issue #4

For each check, record: **source revision or exact tree**, **scope**, **command or observation**, **exit code when applicable**, **PASS / FAIL / BLOCKED / NOT_RUN**, **artifact location**, and **remaining limitations**. Preserve separate records for offline tests, live read-only smoke, P0-19, and P0-20. Do not publish sensitive inputs or other raw cluster data. Keep the two P0 gates open until their own required evidence is attached.
