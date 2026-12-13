# VetoMesh validation and acceptance criteria

**Specification version:** 0.1.0. **Date:** 2026-12-03. **Status:** proposed requirements.

This is a future acceptance plan, not completed testing. A test starts at `NOT_RUN`. See [SPEC.md](SPEC.md) and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## 1. Scope of validation

A result establishes a named effect on one scenario and exact configuration. Rule match, attachment, or collector receipt does not establish that effect. Record requested effects separately:

```text
OBSERVE
DENY_OPERATION
DENY_PREREQUISITE
CONTAIN
REPLACE_CODE
```

Containment is not operation denial. Denying a new operation does not prove that earlier state is gone. A termination signal does not prove prevention of an earlier write. [V1]

The design API group is `vetomesh.security.example/v1alpha1`; replace the reserved domain for deployment. Governance follows one owner: GitOps `MitigationDeployment` → operator `MitigationBinding` → node adapter → local Tetragon UDS/gRPC. This contract does not prove an integration is deployed. Direct `TracingPolicy` management of the same policy is mutually exclusive.

## 2. Three independent registers

### A. CVE applicability

| Field | Required content |
|---|---|
| Target | Cluster UID, node UID, boot ID, Pod UID, container ID or explicit host scope |
| Artifacts | Image digest, package identity, actually running build ID |
| Scenario | Scenario ID, revision, digest, advisory or CVE, variant |
| Conditions | Config, declared prerequisites, existing objects, exclusions |
| Result | `AFFECTED`, `NOT_AFFECTED`, `FIXED`, or `UNKNOWN` |
| Evidence | Primary sources, backports, observation time, expiry |

Missing data or agent is not `NOT_AFFECTED`. `FIXED` requires proof about the actually running component; installed files do not establish loaded code.

### B. Compatibility and semantics

| Dimension | Required precision |
|---|---|
| Platform | Provider mode, node image digest, architecture |
| Kernel | Build/release, config and BTF digests, active LSMs |
| Runtime | CRI/runtime build, cgroup mode, identity model |
| Network | CNI build, operating mode, dataplane scope |
| Backend | Tetragon image digest, adapter digest, backend schema |
| Compilation | IR, compiler, native payload digests |
| Hook | Attach type, prototype, return semantics, and phase |
| Evidence | Probe results, effect evidence, covered and uncovered routes |

Kernel version alone does not replace probes. Configured LSM is not necessarily active. Hooks have specific semantics. Pin exact provider profiles for EKS, GKE, AKS, Yandex Cloud and VK Cloud, and qualify Talos and Bottlerocket separately. Untested combinations remain `UNKNOWN` or `UNSUPPORTED`. [V2, V3, V12]

### C. Performance measurements

Record hardware, workload, versions, configuration, raw measurements, and calculation. A B compatibility result is not performance evidence. Keep targets and measured values separate; use no dummy `PASS`, no fabricated zero latency, and no design target as a measured value.

## 3. Coverage snapshot

For one requested effect and scenario digest, keep the cutoff time and inventory digest, intent revision, expected target identities, A and B records, desired and observed generation, plan digest, boot identity, hooks and mode, lease or approved baseline, recovery epoch, age, and reasons for gaps. The expected roster is independent of heartbeat. Roster changes require a new revision with a reason. A reused Pod or node name is not an identity. [V11]

```text
A = AFFECTED targets
U = UNKNOWN targets
N = NOT_AFFECTED targets
X = FIXED targets
E = subset of A with verified eligibility for the requested effect
F = subset of E with fresh confirmation of the requested effect

fleet_coverage    = |F| / (|A| + |U|)
eligible_coverage = |F| / |E|
```

A, U, N, and X are mutually exclusive. N and X require fresh supporting applicability evidence. A zero denominator is `N/A`. F requires matching identity, digest, generation, requested effect, and entire required scope, all required hooks, a valid lease or approved equivalent baseline, and recent observation (initial maximum age: 60 seconds). Partial attachment, expired guarantee, unknown boot identity, or missing evidence cannot contribute to F. A baseline counts only for its actual effect and scope.

Fixture: A=8, U=2, E=6, F=3 → 30% and 50%. Two proven NOT_AFFECTED rows do not change either ratio. Loss of one confirmation reduces F to two without removing a denominator row. Report absolute counts. Target-minutes use declared snapshot intervals; do not extend stale F into an unknown interval.

## 4. Safe lab and evidence

Use isolated nodes and synthetic workloads. Inspect benign sentinel objects, local receivers, or counters. Every case includes a positive control and an allowed-operation control. Measure the protected state and limit the result to the declared invariant. Do not include operational exploits or attack procedures.

Evidence binds test ID, scenario and fixture digests, A/B snapshots, build IDs, seed, repetitions, UTC, observed generation, operation result, invariant, telemetry losses, and raw data references. Sign it separately from production intent.

| Result | Meaning |
|---|---|
| `NOT_RUN` | No execution |
| `PASS` | Every assertion met |
| `FAIL` | At least one assertion violated |
| `BLOCKED` | Cannot finish in the available environment |

`UNSUPPORTED` can satisfy the expected result of a negative capability test, but never represents support. `BLOCKED` and `NOT_RUN` do not satisfy mandatory release gates.

## 5. P0 mandatory invariants

### P0-01. Bundle signatures and integrity

Unsigned content, unexpected signer or issuer, changed payload, and missing external attestation for the final OCI digest are rejected before backend mutation. Return the specific reason and preserve the last valid generation within its validity. Require local `PASSED`, `AFFECTED`, and qualified evidence for enforcement. The manifest does not embed its own external attestation digest. [V10]

### P0-02. Missing hook or inadmissible effect downgrade

Reject required denial where a necessary hook, helper, active LSM, or supporting enforcement capability is absent. Leave the target out of denial F. An explicitly authorized observer remains a separate plan.

### P0-03. Audit does not deny

A benign operation that matches audit must remain allowed, with the expected sentinel change. Report `MATCHED`, not `DENY_RETURNED` or `OPERATION_DENIED` for that rule. Isolate other policies or account for them separately.

### P0-04. Denial evidence

Use benign protected and allowed controls on the qualified hook. Denial must occur before the protected change, the protected sentinel must remain unchanged, and the allowed control must complete its expected change. Verify all declared routes without upgrading a preceding denial into permission. [V3]

### P0-05. Containment and existing effects

Demonstrate on synthetic state that containment and policy rollback cannot undo a prior write, network action, termination, or other completed observable effect. Retain the `CONTAIN` classification.

### P0-06. Retry and lost RPC response

Replay the identical typed request using the same key after a lost response and agent restart. Resolve ambiguity with Status; do not create a second generation, repeated response, or extra handles. Changed content with the same key is `CONFLICT`; stale fencing cannot mutate backend state.

### P0-07. Partial attachment

Inject benign failures at each step of a multi-hook plan and include an unavailable target. Expose active hooks and gaps, exclude incomplete scope from F, and revert only owned objects. Preserve unrelated and shared state. Do not claim fleet-wide atomicity.

### P0-08. TTL and offline fallback

Initial test: 30-minute lease, expected renewal every five minutes, controller absent across expiry. Before expiry preserve the last valid generation. After expiry use only a separately valid signed baseline for its own effect and scope, or mark `ENFORCEMENT_EXPIRED` and exclude from F. Rule retention/removal follows the signed profile. Retry, restart, and backward clock movement do not extend the lease. Include agent/broker unavailability; pinned state is not a kernel expiry timer or verified physical fallback.

### P0-09. Independent recovery

Verify an authorized recovery path without the primary controller. Suppress only the selected digest or target scope, increment recovery epoch, reject bad signatures without a change, and prevent old intent from reactivation. Verify backend restart and host reboot separately; persistent restore must honor recovery epoch and unsupported startup gating must be explicit. The recovery path must be independent of the affected traffic path. Verify before canary.

### P0-10. Collector unavailable

During 60 minutes of downtime at the declared profile, local decisions cannot wait on network or collector. Keep WAL within 4 GiB. Every durably accepted event ID appears downstream at least once after recovery. Record drain time separately; lease behavior remains governed by P0-08.

### P0-11. Agent restart and reboot

Distinguish agent restart from changed boot ID. Reconcile journal with backend before claiming coverage. A reboot invalidates old handles; reused PID is a different process instance. Replay retains original event/boot IDs and never proves present protection. Qualify backend policy persistence, program persistence, and generation overlap independently; stopped userspace event windows are explicit gaps. [V13, V14]

### P0-12. Authorization and tamper evidence

Verify that synthetic unauthorized principals cannot mutate backend policy and no unauthenticated administrative TCP listener is present. For an authorized simulated loss of an owned control, withdraw coverage and report drift. This does not imply a guarantee against a compromised kernel. [V4]

### P0-13. NetworkPolicy allow composition

Verify actual dataplane isolation rather than object creation. Include existing allow, connections, address families, and host traffic in a benign fixture where applicable. If traffic remains possible, do not report `NETWORK_ISOLATED`. Cilium explicit deny is qualified separately; gaps are disclosed. [V5, V6]

### P0-14. Stable object identity

Use inert negative fixtures to check object identity, concurrent change, incomplete input, and aliases. The checked input must represent the object consumed by the protected operation. Missing or unstable state must not be accepted as a full semantic match. An observation alone does not prove race freedom. [V2]

### P0-15. Async and previously opened resources

Qualify benign fixtures representing already-held state and supported asynchronous operations. `DENY_OPERATION` covers every declared route or is rejected. A restriction on new creation may count only as the scoped `DENY_PREREQUISITE` and explicitly leaves pre-existing objects out of scope.

### P0-16. Compiler and build drift

Change compiler, native payload, backend, kernel, BTF, or runtime identity. Old certificates do not transfer; recompute or reject, and restore coverage only after qualifying the new tuple. Each plan has one adaptation scope. `WORKLOAD_RECREATE` requires `requiresRestart=true`, and is not zero-restart `NODE_RUNTIME`.

### P0-17. Four evidence facts

Keep `MATCHED`, `DENY_RETURNED`, `OPERATION_DENIED`, and `RECEIVED_DURABLY` independent. A missing operation result or broken correlation is unknown; receipts or successful export cannot supply denial. Errno alone is insufficient without a verified boundary, generation, and scope.

### P0-18. Loss, replay, and idempotency

Exercise bounded buffer pressure, WAL pressure, fault states at durability transitions, duplicate batches, and storage window expiry. Report counters, loss epochs, and incomplete intervals. Preserve event IDs; replay cannot repeat responses. A buffer acknowledgment is not a replicated commit, and bounded storage deduplication is not the complete unique-event model. [V7–V9]

### P0-19. Single owner and target binding

Check policy ownership conflict, replacement workload with a reused name, and receipts whose claimed node identity fails authenticated source matching. Do not create two control loops or transfer coverage by name. Report rejected identity claims. Real backend and collector behavior require integration testing.

### P0-20. Bootstrap and incomplete observation

Keep startup gaps, nodes without agents, and missed heartbeats beyond freshness in inventory but out of F. Admission and taints are not evidence of runtime enforcement. Historical success does not refresh current observation.

## 6. Repetitions and negative controls

For each qualified profile, plan at least 10,000 repetitions of both protected and permitted behavior on benign fixtures. Use at least eight workers for concurrency tests and retain the seed. Zero violations in this test corpus is required for the declared denial invariant, and zero spurious failures for the allowed control. This is not a proof over all schedules or production workloads.

Reject unknown mandatory enums, incompatible major schema, oversized messages, tenant mismatches, and expired validity with typed errors before mutation. Narrow the declared scope or fix any violated invariant.

## 7. SLO measurement

### Fixed profile

16 vCPU, 64 GiB, 100 Pods, 20 policies, and 500 events/s with a 1 KiB average envelope. Design limits: 4 GiB WAL, 60 minutes collector offline, combined node sensors at most one core and 1 GiB RSS, p99 latency growth at most 5%, throughput loss at most 5%. Name every included sensor, loader, backend, and required local delivery component. Measure BPF map memory, page cache, and I/O separately. These values are not measured results.

### Benchmark procedure

Pin identical hardware, kernel, runtime, application, sensor builds, workload mix, and 20 policy digests. Measure baseline, audit, and enforce; retain every result across five alternating baseline/enforce pairs. Each measured interval is at least five minutes after one minute of warmup, with at least 100,000 completed operations in the latency profile. Measure latency at fixed offered load and throughput separately at matching concurrency and workload mix.

```text
latency_overhead = (p99_enforce - p99_baseline) / p99_baseline
throughput_loss  = (throughput_baseline - throughput_enforce) / throughput_baseline
```

Every applicable pair must satisfy the 5% thresholds. Report steady-state mean CPU and peak combined RSS. Validate WAL with real serialized envelopes, p99 event sizes, fsync, service records, and disk reserve; note audit sampling. At the stated average, 4 GiB corresponds to roughly 2.33 hours of raw payload; a 1.5 overhead factor estimates 2.58 GiB per hour, not a measured result.

### Operational SLOs

| Measure | Interval and threshold |
|---|---|
| Drift | Injected benign state change to observed drift; p99 at most 60 seconds with available control plane, at least 100 cases |
| Activation | Authorized prepared generation to verified full scope; p99 at most 120 seconds, at least 100 online eligible transitions |
| Recovery | Authorized recovery to verified postcondition; each required case at most 5 minutes |
| Eligible target-minutes | Fixed cohort for at least seven consecutive days; at least 99.9% of minutes with current effect evidence |
| Durable delivery | Durable append to agreed final sink; at least 99.9% within 30 seconds with healthy downstream, at least 10,000 events |

Lease or heartbeat loss does not remove a target from the fixed cohort. Scope changes begin a new revision and segment. Retain timeout observations. Use a single measurement clock or conservative bounds for clock uncertainty. An intermediate receipt does not finish delivery measurement; verify all durably accepted test IDs after drain.

## 8. Release gates

Record three independent statuses for each tracked milestone: **implementation**, **integration**, and **qualification**. Use `PASS`, `FAIL`, `BLOCKED`, or `NOT_RUN` and attach the exact revision and evidence. A reviewed offline implementation may unblock dependent development; it does not close an integration or qualification gate. In particular, T03-A may unblock implementation while T03-B read-only lab smoke and T03-C full P0-19/P0-20 remain open. Preserve the acceptance conditions below and every P0 assertion above. See the [versioned delivery plan](IMPLEMENTATION_PLAN.md#parallel-delivery-gates).

| Gate | Required result |
|---|---|
| G0: contracts | Consistent schemas; unknown mandatory semantics rejected; no fabricated evidence |
| G1: local effect | P0-01–P0-07 and P0-14–P0-16 pass for each claimed denial profile |
| G2: operations | P0-08–P0-12 and P0-19–P0-20 pass; recovery tested |
| G3: events | P0-17–P0-18 pass; durable boundary and loss model documented |
| G4: network response | P0-13 passes for each claimed adapter; missing capability is explicit |
| G5: pilot | Applicable P0 cases pass, benchmark meets targets, canary owner assigned |
| G6: expansion | New build combinations repeat relevant gates; do not copy old results |

A disabled optional plugin returns missing capability; an unverified core gate is not `PASS`.

## 9. Primary sources

All URLs were accessed on 2026-12-03. Page dates are not supported-build identifiers.

| ID | Source | Page date if available |
|---|---|---|
| V1 | [Tetragon Enforcement](https://tetragon.io/docs/concepts/enforcement/) | Edited 2023-12-01 |
| V2 | [Tetragon Selectors](https://tetragon.io/docs/concepts/tracing-policy/selectors/) | Living documentation |
| V3 | [Linux LSM BPF Programs](https://docs.kernel.org/bpf/prog_lsm.html) | Date not specified |
| V4 | [Tetragon gRPC advisory GHSA-6qqg-3qf7-p3v5](https://github.com/cilium/tetragon/security/advisories/GHSA-6qqg-3qf7-p3v5) | Published 2026-07-27 |
| V5 | [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | Living documentation |
| V6 | [Cilium Deny Policies](https://docs.cilium.io/en/stable/security/policy/deny/) | Living documentation |
| V7 | [Vector Guarantees](https://vector.dev/docs/architecture/guarantees/) | Living documentation |
| V8 | [Apache Kafka Design](https://kafka.apache.org/44/design/design/) | Versioned documentation; date not specified |
| V9 | [ClickHouse insert deduplication](https://clickhouse.com/docs/concepts/features/operations/insert/deduplicating-inserts-on-retries) | Living documentation |
| V10 | [Sigstore Verifying Signatures](https://docs.sigstore.dev/cosign/verifying/verify/) | Living documentation |
| V11 | [OpenTelemetry Kubernetes conventions](https://opentelemetry.io/docs/specs/semconv/resource/k8s/) | Living documentation |
| V12 | [KubeArmor FAQ](https://docs.kubearmor.io/kubearmor/documentation/faq) | Living documentation |
| V13 | [Tetragon Persistent gRPC policies](https://tetragon.io/docs/concepts/enforcement/persistent-grpc-policies/) | Edited 2026-07-15 |
| V14 | [Tetragon Persistent enforcement](https://tetragon.io/docs/concepts/enforcement/persistent-enforcement/) | Edited 2024-07-31 |
