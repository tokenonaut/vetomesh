# VetoMesh 0.1.0 Implementation Plan

> **For AI agents:** follow [AGENTS.md](../../AGENTS.md). Work in dependency order. Check off an item only after collecting its required evidence. Use external skills only when available and relevant to the task.

**Goal:** implement verifiable delivery and operation of scoped runtime mitigations on top of Tetragon.

**Architecture:** GitOps owns `MitigationDeployment`. The Operator creates `MitigationBinding`, and the node adapter manages local Tetragon over a gRPC Unix domain socket (UDS). The controller handles applicability, evidence, and multi-cluster rollouts. The collector processes events outside the synchronous denial path.

**Current delivery priority (December 6, 2026).** Work on a separate per-node VetoMesh agent is deferred. Build the external release catalog (#41 (archived)), cluster operator preview (#42 (archived)) and central collector (#43 (archived)). These components can be exercised independently of a VetoMesh DaemonSet. The single-node observation in #37 (archived) remains evidence for its enrolled lab profile.

PR #44 (archived) delivered the bounded catalog, prepared operator preview and named collector store. PR #48 (archived) added the Kubernetes intent watch, PostgreSQL catalog publication and authenticated OTLP delivery. PR #53 (archived) added API-side workload and binding observations plus binding admission. Independently authenticated proof of Pod presence on a particular Node boot remains open in #50 (archived). Verification of the live enrolled stream remains tracked in #38 (archived).

**Tech stack:** Go for all implementation components; Kubernetes, Protobuf/gRPC, OCI/Sigstore, PostgreSQL, Tetragon, Vector, Kafka, and ClickHouse. Pin exact versions before implementing the corresponding interfaces.

**Specification:** [SPEC.md](SPEC.md), [VALIDATION.md](VALIDATION.md), and the [plugin contract](contracts/plugin-api.md).

**Plan date:** 2026-12-03. **Status as of 2026-12-04:** T01 and T02 have been accepted. T02 verifies signed OCI releases. T03 has an offline Go inventory domain and a separately tested read-only Kubernetes LIST/WATCH adapter. T03 consumes verification from the existing Go T02 API directly. The offline roster and other independent slices are tracked in the task ledger. An authoritative live roster join, authenticated fleet evidence, live P0-19/P0-20 acceptance, and the full T04–T13 milestones remain open. See [T01 evidence](../evidence/T01.md). Runtime enforcement is not implemented.

## Global Constraints

- Project: VetoMesh. Specification version: `0.1.0`.
- Proposed API group: `vetomesh.security.example/v1alpha1`. Replace the reserved example domain with your own before installation.
- Effects: `OBSERVE`, `DENY_OPERATION`, `DENY_PREREQUISITE`, `CONTAIN`, `REPLACE_CODE`.
- Applicability: `AFFECTED`, `NOT_AFFECTED`, `FIXED`, `UNKNOWN`.
- Adaptation scopes: `NODE_RUNTIME`, `WORKLOAD_RECREATE`, `APPLICATION_CONFIG`, `APPLICATION_RUNTIME`, `HOST_KERNEL`.
- Each plan has exactly one adaptation scope. `WORKLOAD_RECREATE` requires `requiresRestart=true`.
- A Tetragon policy cannot have two owners. Direct `TracingPolicy` management is a separate, mutually exclusive mode.
- Enforcement requires `applicability=AFFECTED`, `localValidation=PASSED`, and an acceptable external attestation for the final OCI wrapper digest.
- `DESIGN_ONLY` and `UNKNOWN` cannot be enforced. Examples in this specification remain unverified.
- Rollback creates a new generation. It does not undo completed external actions.
- Do not assume global fleet atomicity or local atomicity across multiple hooks.
- Retrying does not change the idempotency key or extend a lease or deadline.
- Calculate coverage as `F/(A+U)` and `F/E` separately for each requested effect.
- `MATCHED`, `DENY_RETURNED`, `OPERATION_DENIED`, and `RECEIVED_DURABLY` remain distinct facts.
- Initial lease profile: 30 minutes. Renewal: every 5 minutes.
- On expiry, use an acceptable signed baseline with its own validity period, or report `ENFORCEMENT_EXPIRED`.
- The case profile determines whether rules stay attached or are removed on expiry. There is no universal auto-unload.
- The recovery epoch prevents a stale controller from reactivating a revoked generation.
- Benchmark profile: 16 vCPU, 64 GiB, 100 Pods, 20 policies, 500 events/s, and a 1 KiB average envelope.
- Design limits: 4 GiB WAL, 60 minutes offline, at most one CPU core for all node sensors, and up to 1 GiB RSS.
- Application limits versus baseline: up to 5% p99 latency overhead and up to 5% throughput degradation.
- Targets are not measurements. A `PASS` requires a retained test result.

## Parallel Delivery Gates

The [GitHub issue tracker](https://github.com/tokenonaut/vetomesh/issues) is the task ledger. This revision changes scheduling, not security invariants, evidence requirements, or release acceptance.

| Gate | What may advance | Minimum evidence |
|---|---|---|
| Implementation | Consumers of an independently reviewed Go contract and offline implementation | Exact commit, passing unit or synthetic tests, explicit unsupported cases, and independent review. This is not permission to enforce. |
| Integration | A specific connected path when its real dependencies are present and authorized | Exact build, declared test environment and access scope, observed results and known gaps. Offline output does not establish integration. |
| Qualification | A precise supported release, profile, and effect claim | Applicable [P0 and release gates](VALIDATION.md#8-release-gates), independent evidence, and measured results on the named tuple. |

Record `PASS`, `FAIL`, `BLOCKED`, or `NOT_RUN` separately for each gate. A skipped gate is not a pass. Review and merge small passing implementation slices without waiting on unrelated integration or qualification, but never lower a safety gate for an effect or public claim. Give each active ticket one write owner, and review its fixed revision independently.

### Current implementation frontier

| Slice | Start condition | Separate later gate |
|---|---|---|
| T03-A: authoritative roster and offline accounting (#7 (archived)) | T01 and T02 contracts; existing synthetic collector tests; roster contract and independent review | Full T03-C is not required to consume a reviewed T03-A interface. |
| T03-B: read-only smoke (#5 (archived)) | Authorized isolated lab and appropriate read-only access (harness #2 (archived)) | Record the actual cluster and commands; never count smoke as P0 acceptance. |
| T03-C: P0-19 and P0-20 (#4 (archived)) | Real ownership, authenticated receipts, lifecycle, and authorized lab | Keep full integration criteria intact and report missing prerequisites. |
| T04-A: offline capability model (#6 (archived)) | T01 and an exact-build fixture contract | Live probing and exact supported profile qualification stay separate. |
| T05-A: diagnostic semantic preflight (#12 (archived)) | Reviewed T02, T03-A and T04 interfaces for offline rejection tests | Positive integrated diagnostics require [sealed observation provenance](../development/t03-observation-provenance.md); native compilation and G1 are separate. |
| T06-A: journal and broker contracts (#8 (archived)) | T01 operation and T02 trust types | Real broker integration awaits T05. |
| T09-A: inert reconciliation (#11 (archived)) | T01 ownership and identity types | Live rollout waits for the required runtime gates. |
| T10-A / T11-A: events, bounded queue and collector contracts (#9 (archived)) | T01 event/identity contracts and inert fixtures | Runtime source, production durability and external export remain open. |
| T12-A / T13-A: inert fixtures and benchmark harness (#10 (archived)) | Existing offline inventory and collector interfaces | Qualification and pilot require completed dependencies and named profiles. |

## Review Focus

1. Reused names, PIDs, or cgroups must not transfer protection to a different instance. Owners: T03, T07, T10.
2. Reject unknown required fields, duplicate YAML keys, and oversized messages before mutation. Owners: T01, T02, T11.
3. Clock adjustments, retries, and reboots must not extend protection. Owners: T06, T08.
4. Persisted Tetragon policies may diverge from the VetoMesh journal after a partial restart. Owner: T07.
5. Replay beyond the ClickHouse deduplication window must not repeat a response or increase the distinct event count. Owner: T11.

## 1. Delivery Scope

The plan assumes **4–6 months with 3–5 engineers**. This is a staffing estimate, not a delivery commitment. The first deliverable is limited to one runtime adapter and two exact OS/kernel combinations. The starter set covers five profiles from the specification: three verify operation denial, and two verify detection and applicability/lifecycle.

The first production pilot uses one agreed provider profile. The other named providers are candidates for capability probing. The schedule does not promise full certification of EKS, GKE, AKS, Yandex Cloud, VK Cloud, Talos, or Bottlerocket.

Kafka, ClickHouse, PostgreSQL, and an OCI registry are assumed to be available. Deploying a new highly available installation of those services is estimated separately.

The first control-plane modules may run in one process. The accepted T01/T02 contracts remain in place. Plugins, the privileged broker, and the node agent retain their documented trust boundaries. A new BPF engine is outside the MVP.

## 2. Proposed Repository Layout

Paths describe component ownership. See [implementation status](../development/implementation.md) for what exists. A path in the table does not mean the task is complete. Paths and commands for the full T04–T13 milestones remain proposals unless the issue ledger records a shipped slice.

| Proposed path | Responsibility |
|---|---|
| `api/proto/vetomesh/v1alpha1/lifecycle.proto` | Lifecycle RPCs and OperationContext |
| `api/proto/vetomesh/v1alpha1/events.proto` | Native envelope, receipts, and loss indicators |
| `api/kubernetes/v1alpha1/types.go` | MitigationDeployment and MitigationBinding |
| `internal/domain/types.go` | Shared types for inventory, applicability, plans, and evidence |
| `internal/trust/verify.go` | OCI digest, identity, signature, and external attestation verification |
| `internal/inventory/` | Immutable expected-target snapshots, Registry A applicability, and separate per-effect coverage |
| `internal/kubeinventory/` | Bounded read-only Kubernetes LIST/WATCH and per-resource diagnostic snapshots |
| `internal/capabilities/probe.go` | Registry B, local capability probing, and freshness |
| `internal/planner/compile.go` | IR to verifiable native plan |
| `internal/agent/journal.go` | Transactions, CAS, fencing, and durable recovery |
| `internal/security/broker.go` | Typed privileged operations |
| `internal/adapters/tetragon/lifecycle.go` | Tetragon UDS, ownership, and reconciliation |
| `internal/agent/lease.go` | Lease, deadlines, and case-specific expiry |
| `internal/recovery/epoch.go` | Independent revocation and prevention of reactivation |
| `internal/operator/reconcile.go` | Intent to node bindings |
| `internal/fleet/rollout.go` | Audit, canary, enforce, and retirement |
| `internal/store/postgres.go` | Catalog, rollout, and confirmation history |
| `internal/telemetry/envelope.go` | Native event identity and facts |
| `internal/telemetry/wal.go` | Bounded WAL and redelivery |
| `internal/collector/ingest.go` | Identity validation, durable receipt, and backpressure |
| `internal/exporters/mapping.go` | OCSF, ECS, and OTel mappings |
| `internal/response/idempotency.go` | Typed response and protection against duplicate actions |
| `config/` | CRD, RBAC, Helm, and pipeline manifests |
| `tests/conformance/` | P0 suite and safe fault-injection fixtures |
| `tests/qualification/` | Registries A/B/C and benchmark harness |
| `docs/runbooks/` | Recovery, drift, offline operation, rollout, and retirement |

## 3. Shared Interfaces

The plugin contract defines canonical Protobuf fields and error codes. This plan does not introduce a parallel ABI. The following signatures describe interfaces, not executable code.

```text
Probe(ProbeRequest) -> Result<CapabilitySnapshot>
Plan(PlanRequest) -> Result<CandidatePlan>
Stage(StageRequest) -> Result<StageReceipt>
Validate(ValidateRequest) -> Result<ValidationReceipt>
Activate(ActivateRequest) -> Result<OperationStatus>
Status(StatusRequest) -> Result<OperationStatus>
Rollback(RollbackRequest) -> Result<OperationStatus>
Unload(UnloadRequest) -> Result<OperationStatus>
```

`OperationContext` retains these field names:

```text
transaction_id, idempotency_key, request_digest,
intent_digest, plan_digest, expected_generation, fencing_epoch, recovery_epoch,
target_snapshot_digest, requested_at, not_after, max_execution_ms
```

Use UTC for external timestamps. The agent creates a local monotonic deadline. Reconnecting does not create a new deadline for an existing operation.

T01 defines shared internal types. `TargetSnapshot` contains an expected roster and digest. `ApplicabilityRecord` contains one applicability value and its reasons. `CoverageSnapshot` contains the roster, sets A/U/E/F, and gap reasons. `VerifiedBundle` contains the verified OCI wrapper digest and allowed identities. `NativeEnvelope` contains immutable event facts. `DurableReceipt` identifies the exact durability boundary.

`LeaseDecision` and `RecoveryDecision` report the required change, actual state, and reason. They do not conceal `ENFORCEMENT_EXPIRED`. `RolloutDecision` reports the next permitted phase or the reason for stopping. None of these types replaces public `OperationStatus`.

Each task defines signature-specific input/output types in its own files. Derive required semantics from SPEC and VALIDATION. Do not rename an accepted task's output type in a later task.

## 4. Implementation Tasks

Each task ends with independent review and reproducible evidence. T01 checks and targeted T02 tests have run. The T03 command tests the offline domain and local Kubernetes HTTP fixtures; its live acceptance checks and the full milestone checks for T04–T13 remain planned; completed offline slices have their own issue-scoped results.

Skipping a privileged or integration test because a lab is unavailable leaves that gate `BLOCKED`. Passing unit tests does not clear it.

### T01. Contracts and Negative Fixtures

**Dependencies:** approved SPEC and plugin contract.

**Proposed files:** `api/proto/vetomesh/v1alpha1/lifecycle.proto`, `api/proto/vetomesh/v1alpha1/events.proto`, `api/kubernetes/v1alpha1/types.go`, `internal/domain/types.go`, `internal/domain/types_test.go`.

**Interfaces:** defines the types above, Lifecycle, and structural validation: `ValidateContract(Document) -> ValidationResult`.

- [x] Add `TestRejectUnknownRequiredSemantics`: reject unknown required effects or schema major versions.
- [x] Add `TestScopeRequiresRestart`: reject `WORKLOAD_RECREATE` without `requiresRestart=true`.
- [x] Record schemas, enums, error mapping, and pinned generator dependencies.
- [x] Verify that the examples and schemas agree with the following command.

```bash
go test ./internal/domain ./internal/scenario ./api/... ./pkg/plugin/... ./cmd/vetomesh ./tests/conformance -count=1
```

**Acceptance:** G0. A test fixture cannot declare evidence by merely containing a field with the value `PASS`.

**Result:** T01 passed. Named scenario tests are in `internal/scenario/validate_test.go`. The independent conformance suite checks the parser and the SDK boundary, and confirms that a manifest confers no authority. The full build, vet, tests, race tests, and Protobuf comparison ran. See [T01 evidence](../evidence/T01.md).

### T02. Trusted OCI Delivery

**Dependencies:** T01.

**Proposed files:** `internal/trust/verify.go`, `internal/trust/verify_test.go`, `config/trust/policy.schema.json`.

**Interfaces:** consumes `BundleRef` and `TrustSnapshot`, and provides `VerifyBundle(BundleRef, TrustSnapshot) -> VerifiedBundle | Rejection`.

- [x] Run `TestRejectUntrustedBundle` for unsigned bundles, wrong issuer, wrong identity, and a modified layer.
- [x] Run `TestExternalAttestationBindsFinalDigest` with the correct and an unrelated OCI wrapper digest.
- [x] Verify trust policy, validity, and structure without mutating the backend.
- [x] Verify the P0-01 boundary through the Go API and CLI. Confirming that a live backend keeps its active generation remains part of broker and adapter integration.

```bash
go test -count=1 ./internal/trust/... ./tests/conformance
```

**Acceptance:** Reject every negative fixture before Stage. The manifest does not need a circular reference to the digest of its external attestation. Offline verification exposes revocation freshness limits. See the [T02 evidence record](../evidence/T02.md).

### T03. Inventory, Applicability, and Coverage

**Dependencies:** T01. T02 is required for trusted scenario input.

**Paths:** `internal/inventory/`, `internal/kubeinventory/`, and the [T03 inventory boundary](../development/t03-inventory-boundary.md).

**Interfaces:** `BuildSnapshot(InventoryInput) -> TargetSnapshot`; `EvaluateApplicability(VerifiedBundle, TargetSnapshot) -> ApplicabilityRecord[]`; `ComputeCoverage(TargetSnapshot, ApplicabilityRecord[], OperationStatus[], Effect) -> CoverageSnapshot`. These are semantic interfaces. The Go entry point `ComputeVerifiedCoverage` consumes the current `domain.VerifiedBundle` from the existing T02 verifier directly, checks the exact scenario digest, and accounts for separately supplied fleet evidence. A valid bundle is not fleet evidence or authority to enforce.

- [x] Exercise `A=8/U=2/E=6/F=3` in local fixtures: 30% fleet coverage and 50% eligible coverage.
- [x] Check that missing and offline agents do not remove expected targets, and that evidence for `CONTAIN` does not count as `DENY_OPERATION`.
- [x] Materialize immutable snapshots from supplied offline inventory inputs, check freshness, and require current evidence for `NOT_AFFECTED` and `FIXED`.
- [x] Verify that the exact T02 release receipt is necessary at the Go trust boundary and does not create coverage without fleet evidence.
- [x] Exercise the bounded Go Kubernetes adapter against local HTTPS fixtures. Only a complete LIST and successful WATCH handshake publish a new diagnostic snapshot. HTTP or streamed 410, EOF, cancellation, and deadlines do not refresh a preceding snapshot. A same-name replacement cannot be removed by a deletion for the old UID.
- [ ] **T03-A:** preserve expected membership and freshness in the pure Go roster join; test conflicting and incomplete evidence locally and get independent review.
- [ ] **T03-B:** run the separate read-only smoke test on an authorized lab.
- [ ] **T03-C:** integrate authoritative live facts and authenticated runtime evidence; run full P0-19/P0-20 once ownership and lifecycle prerequisites exist.

```bash
go test -count=1 ./internal/inventory ./internal/kubeinventory
go test -count=1 ./tests/conformance -run '^TestVerifiedReleaseDoesNotCreateCoverage$'
```

**Acceptance:** Unknown, offline, and unsupported targets remain visible. A name match does not replace checks of UID and instance identity. Denominators are specific to the requested effect. T03-A may unblock dependent implementation. Local fixtures are not a live Kubernetes result and cannot close T03-B, T03-C, or any release gate.

### T04. Capability Probing and Exact Builds

**Implementation dependencies:** T01 for the offline model and fixture probe. **Integration and qualification:** bind to authoritative T03 data and prove support on the named builds separately.

**Proposed files:** `internal/capabilities/probe.go`, `internal/capabilities/probe_test.go`, `tests/qualification/platform-profile.schema.json`.

**Interfaces:** implements `Probe(ProbeRequest) -> CapabilitySnapshot` and provides `CheckCompatibility(CapabilitySnapshot, CandidateRequirements) -> CompatibilityResult`.

- [ ] Add `TestConfiguredButInactiveLSM` and `TestMissingHookRejectsDeny`.
- [ ] Add `TestKernelOrCompilerDriftInvalidatesEvidence`.
- [ ] Probe hooks/helpers, LSM, BTF, privileges, runtime, and CNI.
- [ ] Run P0-02 and P0-16.

```bash
go test ./internal/capabilities -count=1
```

**Acceptance:** Both selected lab profiles have reproducible Registry B records. Other profiles do not inherit their support status. Probing does not change the active policy.

### T05. Plan and Semantic Compiler Gate

**Implementation dependencies:** reviewed T02, T03-A and T04 interfaces. **Integration and qualification:** retain exact-build compatibility, signed evidence and applicable G1 checks; T03-B/C are not prerequisites for writing the compiler.

**Proposed files:** `internal/planner/compile.go`, `internal/planner/compile_test.go`, `internal/planner/semantic_gate.go`.

**Interfaces:** `Plan(PlanRequest) -> Result<CandidatePlan>`; `Validate(ValidateRequest) -> Result<ValidationReceipt>`. The plan binds the IR, compiler, native policy artifact, target snapshot, and compatibility evidence.

- [ ] Add `TestNoImplicitEffectDowngrade` and `TestNoUnstatedNativeEffects`.
- [ ] Add `TestUnsafePointerOrExistingFDRequiresGap` for P0-14 and P0-15.
- [ ] Implement the semantic gate for effect, boundary, scope, return semantics, and permissions.
- [ ] Run the planned G1 check for the planner.

```bash
go test ./internal/planner -count=1
```

**Acceptance:** `DESIGN_ONLY`, `UNKNOWN`, non-`AFFECTED`, and locally unvalidated cases cannot receive an enforcement plan. Unsupported cases receive an explicit reason, not a weaker guarantee.

### T06. Transaction Journal and Privileged Broker

**Implementation dependencies:** T01/T02 for offline journal and broker contracts. **Integration:** requires T05 and the original broker authorization and recovery invariants.

**Proposed files:** `internal/agent/journal.go`, `internal/agent/journal_test.go`, `internal/security/broker.go`, `internal/security/broker_test.go`.

**Interfaces:** `Begin(OperationContext) -> TransactionRecord | Conflict`; `ReconcileTransaction(TransactionRecord) -> OperationStatus`; `AuthorizeBrokerCall(PeerIdentity, BrokerOperation) -> AuthorizationResult`.

- [ ] Add `TestRetryAfterLostResponseDoesNotDuplicateMutation`.
- [ ] Add `TestChangedRequestDigestConflicts` and `TestStaleFenceRejected`.
- [ ] Add `TestPluginCannotExpandPrivileges` for disallowed broker operations.
- [ ] Implement a durable intent journal, CAS, and owner/reference-count checks on handles.
- [ ] Run P0-06, P0-07, and P0-12.

```bash
go test ./internal/agent ./internal/security -count=1
```

**Acceptance:** An ambiguous RPC requires `Status`. Rollback uses a new generation. The broker supplies neither arbitrary shell execution nor unrestricted access to the Tetragon socket.

### T07. Primary Tetragon Adapter

**Dependencies:** T04–T06.

**Proposed files:** `internal/adapters/tetragon/lifecycle.go`, `internal/adapters/tetragon/lifecycle_test.go`, `config/tetragon/profile.schema.json`, `tests/conformance/tetragon_restart_test.go`.

**Interfaces:** implements `Stage`, `Activate`, `Status`, `Rollback`, and `Unload`. Requires a verified plan and broker authorization.

- [ ] Add `TestAuditDoesNotDeny` and `TestDenyPreservesProtectedInvariant`.
- [ ] Add `TestPartialAttachNeverClaimsFullCoverage`.
- [ ] Add `TestPersistedPolicyRestartAndBootChange` and observe both gaps and overlap.
- [ ] Implement UDS management, persisted desired state, and reconciliation of owned runtime handles.
- [ ] Run P0-03–P0-07, P0-11, and P0-19.

```bash
go test ./internal/adapters/tetragon ./tests/conformance -count=1
```

**Acceptance:** Pin the Tetragon release digest. Verify policy-store persistence and BPF persistence across restart separately. Overlap between old and new programs does not establish atomic replacement. Event downtime is recorded as a gap. Do not restore a revoked policy from the store before checking the recovery epoch. [P1, P2]

### T08. Lease and Independent Recovery

**Dependencies:** T06, T07.

**Proposed files:** `internal/agent/lease.go`, `internal/agent/lease_test.go`, `internal/recovery/epoch.go`, `internal/recovery/epoch_test.go`, `docs/runbooks/recovery.md`.

**Interfaces:** `EvaluateLease(LeaseState, ClockObservation, BaselineEvidence) -> LeaseDecision`; `ApplyRecovery(RecoveryRequest, RecoveryTrust) -> RecoveryDecision`.

- [ ] Add `TestThirtyMinuteLeaseDoesNotExtendOnRetryOrClockRollback`.
- [ ] Add `TestExpiryUsesOnlyValidSignedBaseline` and `TestMissingBaselineReportsExpired`.
- [ ] Add `TestRecoveryEpochFencesOldGitOpsIntent`.
- [ ] Implement case-specific expiry and independent verification of recovery identity.
- [ ] Run P0-08 and P0-09.

```bash
go test ./internal/agent ./internal/recovery -count=1
```

**Acceptance:** Without a baseline, report `ENFORCEMENT_EXPIRED` and exclude the target from `F`. Actual rule retention or removal follows the case profile. Recovery works while the main control plane is unavailable. A TTL is not assumed to be a kernel timer when the agent is down.

### T09. Cluster Operator and Fleet Rollout

**Implementation dependencies:** T01 for inert ownership and reconciliation tests. **Integration and rollout:** require authoritative T03 plus T05, T07 and T08; no early live rollout.

**Proposed files:** `internal/operator/reconcile.go`, `internal/fleet/rollout.go`, `internal/store/postgres.go`, corresponding `*_test.go` files, `config/crd/`, `config/rbac/`, and `config/helm/`.

**Interfaces:** `ReconcileIntent(MitigationDeployment, TargetSnapshot) -> MitigationBinding[]`; `AdvanceRollout(RolloutState, CoverageSnapshot, HealthEvidence) -> RolloutDecision`.

- [ ] Add `TestExactlyOnePolicyOwner` and `TestStaleNodeNeverCompletesRollout`.
- [ ] Add `TestCanaryStopsOnRegression` and `TestRetireWaitsForRuntimeFixedEvidence`.
- [ ] Implement audit/canary/enforce/retire with explicit spec and status owners.
- [ ] Persist the rollout journal and snapshot history in PostgreSQL.
- [ ] Run G2 across two lab clusters.

```bash
go test ./internal/operator ./internal/fleet ./internal/store -count=1
```

**Acceptance:** Require at least one canary per declared Registry B combination. Overall rollout success must not hide a node failure. Retirement depends on evidence from the running, fixed instance.

### T10. Native Events, Identity, and Node WAL

**Implementation dependencies:** T01 for event/WAL contracts and offline behavior. **Integration:** T06/T07; live source integration may proceed in parallel with T08/T09 only after its own prerequisites.

**Proposed files:** `internal/telemetry/envelope.go`, `internal/telemetry/wal.go`, `internal/telemetry/envelope_test.go`, `internal/telemetry/wal_test.go`.

**Interfaces:** `BuildEnvelope(BackendObservation, IdentitySnapshot) -> NativeEnvelope`; `AppendWAL(NativeEnvelope) -> WALPosition`; `Acknowledge(DurableReceipt) -> PruneDecision`.

- [ ] Add `TestPIDReuseAndBootChangeHaveDistinctEntityIDs`.
- [ ] Add `TestReceiptCannotCreateOperationDenied`.
- [ ] Add `TestCrashReplayPreservesEventIDsAndLossEpochs`.
- [ ] Implement bounded WAL, a declared durability boundary, and queue priorities.
- [ ] Run P0-10, P0-11, P0-17, and P0-18.

```bash
go test ./internal/telemetry -count=1
```

**Acceptance:** The hot path does not wait for the collector or userspace fsync. Every known loss has a reason and epoch. The agent must not report an incomplete upstream stream as complete.

### T11. Collector, Export, and Response Idempotency

**Implementation dependencies:** T01 and reviewed T10-A event contracts; offline receiver contracts may start in parallel using inert fixtures. **Integration:** T02/T03/T10 and a real authenticated source plus a proven durable sink.

**Proposed files:** `internal/collector/ingest.go`, `internal/exporters/mapping.go`, `internal/response/idempotency.go`, corresponding `*_test.go` files, and `config/pipeline/`.

**Interfaces:** `Ingest(PeerIdentity, NativeEnvelope[]) -> DurableReceipt`; `MapEvent(NativeEnvelope, ExportProfile) -> ExportRecord`; `ReserveResponse(ResponseKey, RequestDigest) -> ReservationResult`.

- [ ] Add `TestRejectTenantOrNodeIdentityMismatch`.
- [ ] Add `TestVectorBufferAckIsNotKafkaCommit` and `TestReplayBeyondClickHouseWindow`.
- [ ] Add `TestDuplicateEventDoesNotRepeatResponse`.
- [ ] Implement schema limits, at-least-once delivery, and versioned OCSF/ECS/OTel mapping.
- [ ] Run G3 with each downstream component stopped in turn.

```bash
go test ./internal/collector ./internal/exporters ./internal/response -count=1
```

**Acceptance:** Ingestion does not alter source event facts. A durable receipt identifies its boundary. Retain the native envelope for re-export. The response API defaults to no authority beyond its allowlist.

### T12. Conformance Suite and Five Starter Profiles

**Implementation dependencies:** existing interfaces for inert fixtures and harness setup. **Qualification dependencies:** T02–T11 and the actual profile prerequisites.

**Proposed files:** `tests/conformance/`, `tests/qualification/`, `scenarios/`, `docs/evidence/`.

**Interfaces:** `RunCase(TestCase, QualificationProfile) -> EvidenceRecord`; `EvaluateGate(EvidenceRecord[], GateDefinition) -> GateResult`.

- [ ] Add safe sentinel fixtures for all P0 cases in VALIDATION.
- [ ] Add `TestNetworkPolicyAllowTrapDoesNotClaimIsolation`.
- [ ] Tie the five SPEC profiles to primary sources, exact builds, and declared effects.
- [ ] Run G0–G3 for each declared runtime profile.
- [ ] Sign the final evidence bundle after computing the OCI wrapper digest.

**Planned check after implementation:**

```bash
go test ./tests/conformance ./tests/qualification -count=1
```

**Acceptance:** All applicable P0 cases pass. An unsupported Cilium or Talon adapter reports capability unavailable. Neither adapter is required as a working MVP feature or receives a fictitious `PASS`.

### T13. Benchmark, Pilot, and Operational Handoff

**Implementation dependencies:** declared workload and existing offline interfaces for harness preparation. **Qualification and pilot:** T12 and all applicable release gates.

**Proposed files:** `tests/qualification/benchmark_test.go`, `docs/runbooks/rollout.md`, `docs/runbooks/offline.md`, `docs/runbooks/drift.md`, `docs/runbooks/retirement.md`, `docs/evidence/release-index.md`.

**Interfaces:** consumes Registries A/B/C and GateResult. Produces an immutable release evidence index keyed by digest.

- [ ] Run five paired benchmark trials following VALIDATION.
- [ ] Run a 60-minute offline test at 500 events/s with a 4 GiB WAL.
- [ ] Exercise independent recovery in the canary before widening the rollout.
- [ ] Run the production pilot under one agreed provider profile.
- [ ] Publish measurements, limits, runbooks, and the exact supported builds.

**Acceptance:** G5. The release index has no unknown required results. Two positive lab profiles do not establish blanket provider support. Apply G6 separately to each expansion.

## 5. Schedule and Milestones

| Period | Tasks | Verifiable result | Gate |
|---|---|---|---|
| Month 1 | T01–T04 | Contracts, trust pipeline, Registry A, and two reproducible probe profiles | G0 |
| Month 2 | T05–T07, start T10 | Planner, journal, primary adapter, audit, and scoped denial | G1 |
| Month 3 | T08–T11 | Lease/recovery, multi-cluster rollout, native WAL, and collector | G2, G3 |
| Month 4 | T12, start T13 | Full P0 suite, five starter profiles, and first pilot | G5 if conditions are satisfied |
| Months 5–6 | Finish T13, selected expansion | Repeat gates, load limits, and a second provider profile | G6 |

With three engineers, runtime and security are one workstream; Operator and inventory are another. Collector, trust, and the lab work share the third in sequence. With five engineers, telemetry and qualification each have a dedicated engineer.

Work may proceed in parallel after T01. T03 and T04 use the agreed types. T10 need not wait for the fleet controller. Production enforcement waits for every applicable gate regardless of the calendar.

## 6. Core and Future Plugins

| Area | Core 0.1.0 | Future expansion |
|---|---|---|
| Runtime enforcement | One Tetragon adapter with verified hooks | KubeArmor and additional loaders |
| Lifecycle | Versioned contract, journal, lease, and recovery | New adaptation scopes after conformance |
| Applicability | Verifiable inventory and explainable rules | Additional feeds and extended SBOM analysis |
| Response | Typed contract and idempotency; unsupported actions disabled | Verified Cilium isolation and Falco Talon adapter |
| Telemetry | Native envelope, WAL, collector, and OCSF/ECS/OTel mapping | Additional SIEMs and transports |
| Policy artifacts | Declarative, verified forms | Additional signed artifact formats, application instrumentation, and Shirudo |
| Scenario automation | An external candidate goes through full review | LLM assistance without independent enforcement authority |

`REPLACE_CODE`, `APPLICATION_RUNTIME`, and `HOST_KERNEL` are represented in the model. An enum value does not make the corresponding backend ready. Unsupported requests are covered by negative conformance tests.

## 7. Requirement Traceability

| SPEC requirements | Tasks |
|---|---|
| FR-01, FR-02, FR-03 | T02–T05, T09 |
| FR-04, FR-05, FR-06 | T05–T08, T12 |
| FR-07, FR-08, FR-12, FR-13 | T06–T09, T13 |
| FR-09 | T10, T11 |
| FR-10 | T01, T05, T06, T12 |
| FR-11, FR-14 | T03, T07, T09 |
| FR-15 | T02, T06, T11 |

## 8. Sources and Review Date

Reviewed **2026-12-03**. These sources describe upstream mechanisms, not VetoMesh implementation or test results.

| ID | Primary source | Use in this plan |
|---|---|---|
| P1 | [Tetragon persistent gRPC policies](https://tetragon.io/docs/concepts/enforcement/persistent-grpc-policies/) (updated 2026-07-15) | Separate policy-store persistence, BPF persistence, and restart overlap |
| P2 | [Tetragon persistent enforcement](https://tetragon.io/docs/concepts/enforcement/persistent-enforcement/) (updated 2024-07-31) | Check continuity and event gaps during downtime |
| P3 | [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/verify/) (no date listed) | Verify identity, issuer, and digest |
| P4 | [Vector guarantees](https://vector.dev/docs/architecture/guarantees/) (no date listed) | Require an explicit acknowledgement boundary |
| P5 | [Kafka delivery semantics](https://kafka.apache.org/44/design/design/) (no date listed) | At-least-once delivery and external consumer limitations |
| P6 | [ClickHouse insert deduplication](https://clickhouse.com/docs/concepts/features/operations/insert/deduplicating-inserts-on-retries) (no date listed) | Replay beyond the deduplication window |

See [VALIDATION.md](VALIDATION.md) for additional sources and each P0 assertion.
