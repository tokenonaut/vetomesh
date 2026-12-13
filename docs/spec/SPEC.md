# VetoMesh technical specification

**Version:** 0.1.0. **Date:** December 3, 2026. **Status:** implementation design.

VetoMesh is a Go control plane and node agent for trusted, scoped runtime mitigations over a Tetragon-first backend. Other engines integrate through checked plugin contracts. This specification does not establish a deployed product or runtime test results.

## 1. Research basis and conclusion

The original research reviewed runtime mitigation in Kubernetes. VetoMesh focuses on the operating lifecycle that existing engines do not solve as a single system: applicability, validated evidence, trusted artifact delivery, controlled rollout, and current coverage. [R0, S01, S02]

| Research conclusion | Design choice | Qualification |
|---|---|---|
| Tetragon supports runtime controls | Primary backend | Validate each operation and denial boundary. |
| A signal differs from operation denial | Separate `CONTAIN` effect | Signal receipt does not prove that the original operation was undone. |
| OCI supports artifact delivery | Immutable bundles by digest | Require trusted identities, attestation, and distinct activation authorization. |
| KubeArmor supports MAC | Optional Enforcer | Verify the selected LSM and its capabilities. |
| Falco and Tracee provide detection | Detector plugins | A finding does not prove prevention. |
| Shirudo is experimental | Isolated experimental adapter | Production requirements include a specialized kernel ABI and prepared trust environment. |
| Network policy can support response | Responder with dataplane verification | An independent deny-all does not override another Kubernetes allow. |
| Recovery requires scope and time bounds | Separate activation validity and active lease | Unconditionally removing a policy on timeout is unsafe. |
| SIEM requires evidence delivery | Native event envelope and Exporter SDK | Delivery does not prove enforcement. |

### 1.1. Implementation qualifications

- Pin the selected backend release digest and probe required features; current documentation may describe a newer release. [S02, S03]
- Confirm the actual application instance and loaded change for a Java guard; an installed agent alone is insufficient. Verify specialized Shirudo prerequisites independently. [S04, S05, S06]
- bpfman integration requires an explicit signature policy. [S07]
- Qualify network isolation against the selected CNI and existing state. [S08, S09]
- Determine both newly created and existing resource behavior; an admission-time restriction does not establish retirement of prior resources. [S10]
- Evaluate follow-up advisories independently of the original fix, including when a package version changed. [S11]

## 2. Goal and boundaries

Reduce risk between vulnerability disclosure and verified permanent repair by distributing independently tested restrictions to selected workloads and nodes. Where an applicable variant is proven, the local backend denies the scoped operation before the specified protected change. The synchronous decision never depends on SIEM, registry, controller, or a language model.

Catalog coverage accounts for all referenced cases, not all possible forms of exploitation. Unproven protection remains `UNKNOWN` or `UNSUPPORTED`.

### 2.1. Functional requirements

| ID | Requirement | Acceptance evidence |
|---|---|---|
| FR-01 | Store versioned scenarios in a shared registry | Every deployed scenario has an immutable digest. |
| FR-02 | Assess the running build | Account for vendor backports, configuration, and existing state. |
| FR-03 | Select a compatible variant | Record backend, kernel fingerprint, hooks, and scope. |
| FR-04 | Apply compatible controls without restart | Validate `requiresRestart=false` for the specific variant. |
| FR-05 | Decide locally | Verification succeeds with controller and collector unavailable. |
| FR-06 | Preserve effect semantics | Do not substitute termination or detection for `DENY_OPERATION`. |
| FR-07 | Manage audit, canary, enforce, and retirement | Every stage has a gate and an audit record. |
| FR-08 | Roll back only owned objects | Preserve unrelated policies, links, maps, and routes. |
| FR-09 | Export events and protection state | Native envelopes, ECS/OCSF mappings, and loss counters are available. |
| FR-10 | Extend through plugins | New adapters pass SDK conformance. |
| FR-11 | Report gaps | Offline, unknown, and unsupported targets are not protected. |
| FR-12 | Provide independent recovery | Verify recovery before production enforcement. |
| FR-13 | Retire temporary controls after verified repair | Confirm the actually running fixed build. |
| FR-14 | Handle workload bootstrap | Measure unprotected intervals when no startup gate is verified. |
| FR-15 | Separate tenants and privileges | A plugin or tenant cannot enlarge its authorized scope. |

### 2.2. Limits

There is no general protection guarantee for kernel memory corruption, arbitrary races, side channels, or a hostile kernel. Terminating a compromised process does not repair it, recover disclosed data, or roll back completed writes. Restart-free and kernel-update-free behavior applies only to proven variants on prepared nodes. Node preparation and application or runtime lifecycle changes can require a new image or workload recreation; record `requiresRestart` for each variant.

## 3. Guarantee model

| Effect | Meaning | Not implied |
|---|---|---|
| `OBSERVE` | Matched an event | Prevention |
| `DENY_OPERATION` | Denied the named operation before the named change | Complete CVE repair |
| `DENY_PREREQUISITE` | Denied a necessary condition of the verified variant | Coverage of unknown variants |
| `CONTAIN` | Restricted subsequent process or workload behavior | Prevention of the initial change |
| `REPLACE_CODE` | Applied a verified code change | All relevant processes have loaded it |

Effects are not a ranking. Composition requires joint tests. Record source maturity separately (`DOCUMENTED_MECHANISM`, `PUBLIC_POC`, `VENDOR_DEMO`, `DESIGN_ONLY`, `UNKNOWN`) from local validation (`UNTESTED`, `PASSED`, `FAILED`, `NOT_APPLICABLE`). Public research does not substitute for local qualification. Project case proposals remain `UNTESTED`.

### 3.1. Denial claim

Record the object and protected invariant, attachment type and phase, return and composition contract, declared scope and relevant state transitions, prerequisites, exclusions, residual risk, and an independent invariant check. A scoped administrative-access denial is testable; a claim to stop every escape is not. Attachment and return contracts differ: an observational or void hook cannot supply a denial result; a late observation cannot undo an earlier change. [S02, S12]

## 4. Architecture

Use adapters over existing engines rather than a new eBPF engine. Keep control and event processing out of the synchronous decision path.

```mermaid
flowchart TD
  F["Advisories and feeds"] --> B["Scenario Builder"]
  I["Inventory and SBOM"] --> B
  B --> V["Validation Lab"]
  V --> R["Signed OCI registry"]
  R --> C["Fleet Controller"]
  I --> C
  C --> O["Cluster Operator"]
  O --> A["Node Agent and broker"]
  A --> T["Tetragon and enforcers"]
  T --> K["Kernel or application"]
  K --> W["Node WAL"]
  W --> E["Collector and exporters"]
  E --> S["SIEM and correlation"]
  S --> P["Responder"]
  P --> O
  A --> C
```

### 4.1. Components

| Component | Responsibility | Planned implementation |
|---|---|---|
| Scenario Builder | Normalize advisories, assemble candidates and evidence | Isolated Go product jobs |
| Validation Lab | Compatibility, invariants, negative tests, performance | Isolated VM and Kubernetes fixtures |
| Registry | Bundles, payloads, SBOM, attestations | OCI registry and signature verification |
| Fleet Controller | Catalog, trust metadata, coverage, rollout intent | Go and PostgreSQL |
| Cluster Operator | Resource reconciliation and bindings | Go with Kubernetes controller-runtime |
| Node Agent | Probe, trust checks, journal, reconciliation, WAL | Go |
| Privileged broker | Narrow engine management | Go over local UDS with operation allowlist |
| Tetragon adapter | Map verified plans to compatible backend policies | Go over local gRPC |
| Collector | Verify identity and envelopes, durable receipts, routing | Go gRPC |
| Export adapters | Translate to OTel, ECS, OCSF, SIEM, and storage | Separate processes or constrained transformations |
| Response service | Authorize and verify typed defensive actions | Go with scoped RBAC |

Several control-plane modules may share one Go process. Existing backend policies come first; upstream Tetragon contains Go and C/eBPF components, but this design does not introduce a new kernel engine. [S13]

### 4.2. Ownership

GitOps owns `MitigationDeployment`; the operator creates `MitigationBinding`; the node adapter reaches the local backend through the broker. Direct `TracingPolicy` ownership is a separate, mutually exclusive mode. Treat the full engine administration socket as administrative privilege. Localhost TCP is not an adequate isolation boundary. [S14]

## 5. Plugin model

| Interface | Input | Output |
|---|---|---|
| Feed | Advisory or internal finding | Normalized metadata and provenance |
| Inventory | Kubernetes, runtime, SBOM, packages | Target and runtime-state snapshot |
| Analyzer | Scenario and inventory | Affectedness, unknowns, candidate plan |
| ProgramProvider | Policy IR and backend profile | Pinned native payload and requirements |
| Detector | Event stream and rules | Findings with observation quality |
| Enforcer | Authorized plan | Observed restriction state |
| Validator | Payload, environment, test results | Signed attestation |
| Enricher | Event and trusted reference data | Additional fields with provenance |
| Exporter | Native event | Destination mapping and receipt |
| Responder | Finding and authorized response plan | Action result and audit record |

### 5.1. Execution and trust

Use versioned, process-separated gRPC; local peer credentials over UDS and mTLS remotely. gRPC is not a sandbox. Bound process identity, CPU, memory, filesystem, egress, and credentials. WASM is only for constrained transformations and analysis, with allowlisted host calls, fuel, memory, and deadline limits. Privileged payloads go through a trusted loader and broker, never arbitrary shell.

| Level | Admission | Authority |
|---|---|---|
| T0 | External advisories and candidates | Untrusted data |
| T1 | Signed unprivileged plugins | Declared read and transform APIs |
| T2 | Verified engine adapters | Restricted broker operations |
| T3 | Admitted kernel or application payloads | Certified hooks and scope only |

Keep trust roots out of the scenario registry. Separate author, validator, and production signer identities. A manifest cannot grant its publisher additional authority.

### 5.2. Policy and payload

The IR declares subject, resource, operation, predicate, effect, boundary, and assumptions; no universal cross-backend compiler is promised. Bind native payload digest to IR, compiler version, and evidence. Reject undeclared native effects.

One adaptation scope per plan: `NODE_RUNTIME`, `WORKLOAD_RECREATE`, `APPLICATION_CONFIG`, `APPLICATION_RUNTIME`, or `HOST_KERNEL`. Composite plans form a dependency DAG, not a cross-backend atomic transaction.

### 5.3. Lifecycle

| Method | Required behavior |
|---|---|
| Probe | Capabilities, fingerprint, freshness, explicit gaps |
| Plan | Bind scenario, target snapshot, effect, and constraints |
| Stage | Prepare verified inactive state or explicitly report lack of support |
| Validate | Check evidence, permissions, budgets, compatibility |
| Activate | Recheck preconditions and apply authorized generation |
| Status | Reconcile desired with observed engine state |
| Rollback | Restore authorized prior state in a new generation |
| Unload | Remove only owned objects after dependency checks |

Mutating requests bind a transaction ID, idempotency key, request digest, expected generation, fencing epoch, and snapshot digest. Same key and content continue the operation; changed content with that key is `CONFLICT`. A lost RPC result is `UNKNOWN` until Status resolves it. Rollback cannot undo completed external effects. See [plugin API](contracts/plugin-api.md) and [extension API](contracts/extension-api.md).

## 6. Scenarios and evidence

ScenarioBundle is immutable publication, MitigationDeployment authorizes intent, and MitigationBinding binds an authorized plan to specific instances. Replace the reserved group `vetomesh.security.example/v1alpha1` before deployment.

### 6.1. Required bundle content

1. Scenario identity, publisher, revision, schema, and advisory identifiers.
2. Source provenance, access date, known discrepancies, and affectedness predicates for products, versions, backports, and configuration.
3. Declared conditions, existing state, exclusions, and residual risks.
4. Native variants with pinned payload digests, certified hooks, phase, return contract, and protected boundary.
5. Authorized permissions and map, memory, and event budgets.
6. Compatibility tuple, evidence references, test results, workload impact, and restart requirements.
7. Rollback ownership, approved baseline, irreversible effects, activation validity, active lease, and offline behavior.

Attestation is detached and binds the final OCI manifest digest. The manifest does not include its own digest. Structural validation, signature verification, and backend validation do not independently establish a correct mitigation. Reject duplicate keys, unknown mandatory security fields, unsupported versions, and unsafe parser inputs. [S15, S16, S21]

### 6.2. Compatibility attestation

Bind final OCI wrapper, variant, adapter, compiler, backend build, architecture, kernel build/BTF, and workload build IDs. Include corpus revision, tested scope, negative results, performance profile, validity, and untested conditions. Kernel version alone is insufficient. CO-RE does not imply semantic equivalence. Drift invalidates affected evidence; retest a narrower slice only if impact is documented.

## 7. Applicability and capability

Inventory distinguishes `AFFECTED`, `NOT_AFFECTED`, `FIXED`, and `UNKNOWN`. Missing SBOM or version is not evidence of safety. Use vendor package semantics and backports; distinguish loaded code from the file installed on disk.

NodeCapability includes kernel build, architecture, BTF digest, active LSMs, supported program types, helpers, hooks, privileges, runtime, CNI, cgroup mode, engine build, startup gate, and persistence profile. Reprobe after boot changes. Pin exact cloud node image and mode; qualify Talos and Bottlerocket separately. Provider names are not assertions of support.

### 7.1. Variant selection

Resolve the roster from independent inventory; evaluate applicability and unknown conditions; drop variants without required capabilities, effect evidence, acceptable restart behavior or permissions. Verify attestation, validity, ownership, and conflicts. Choose the most narrowly sufficient compatible variant and retain all gaps. Detection may be an independently authorized plan, never an implicit substitute for denial.

`ENFORCE` requires `AFFECTED`, `PASSED` local validation, trusted final bundle digest, valid independent attestation, supported capabilities, authorized scope, fresh evidence, live lease, and current recovery epoch. Any unknown mandatory input blocks activation. Neither `DESIGN_ONLY` nor `UNKNOWN` evidence grants authority.

## 8. Runtime enforcement

### 8.1. Tetragon-first

Verify action semantics at the actual pinned hook. Match the complete stable state relevant to the protected operation; a truncated or unstable argument is not proof of a semantic match. Never equate observation, a late return, or a process signal with denial before a side effect. Keep ownership for policies, maps, links, and resources; unload does not remove another owner's state. Qualify hook-specific return behavior and composition of multiple controls. [S01, S02, S12]

### 8.2. Identity and startup

Process identity includes cluster UID, node UID, boot ID, host PID, and start time. Pin object identity and mount context where available. Account for aliases, previously opened state, and attribution of asynchronous work under the declared profile; if attribution is insufficient, report `UNKNOWN`.

DaemonSet startup does not prove coverage of a new Pod's first process. A verified pre-execution gate is required for strict bootstrapping guarantees. Measure the interval before confirmed activation; a scheduling taint alone is insufficient.

### 8.3. Persistence and continuity

Qualify persistent enforcement and gRPC policy storage on the pinned backend; CRD restoration is separate. A policy store does not guarantee continuously attached code; restart may overlap generations, and stopped userspace may lose events. A host reboot needs fresh load and boot-bound receipts. Record continuity as `ATOMIC`, `OVERLAP_SAFE`, or `GAPPED`, with measured boundaries. Reject gaps when continuity is mandatory and verify composition before permitting overlaps. [S17, S28]

## 9. Rollout and recovery

```mermaid
stateDiagram-v2
  [*] --> Verified
  Verified --> Staged
  Staged --> Audit
  Audit --> Canary
  Canary --> Enforcing
  Canary --> Rejected
  Enforcing --> Degraded
  Degraded --> Enforcing
  Enforcing --> Retiring
  Retiring --> Retired
  Rejected --> [*]
  Retired --> [*]
```

Audit shows matches, not enforcement. Proposed starting schedule: 24-hour audit, 48-hour canary, waves at 5%, 25%, and 100%. Every certified kernel, architecture, runtime, and CNI combination needs a canary. Emergency schedules can shorten hold windows only under an independently signed profile; trust, scope, capability, and rollback gates remain.

### 9.1. Time and failures

Bundle validity governs new activation; the active lease governs previously installed state. Initial proposal: 30-minute lease with 5-minute renewal. An offline baseline has its own validity and compatibility evidence.

| Failure | Expected behavior |
|---|---|
| Registry unavailable | Keep valid installed generation within lease; do not activate unknown data. |
| Controller unavailable | Apply separately authorized offline behavior. |
| Collector unavailable | Continue local enforcement and bounded event buffering. |
| New generation incompatible | Preserve valid previous generation and report failure. |
| Lease expired | Use approved valid baseline or report expired guarantee. |
| Invalid payload integrity | Reject activation and record incident. |
| Kernel or boot changed | Suspend coverage confirmation until requalification. |
| Rollback unavailable | Report `DEGRADED` and follow agreed recovery. |

Runtime fail policy is scenario-specific; no missing hook can be compensated by declaring fail-closed. Agents cannot extend leases themselves. Convert a valid deadline to monotonic time and invalidate saved monotonic deadlines after reboot. Expiry is not a kernel unload timer. Rules can persist after agent failure: report `ENFORCEMENT_EXPIRED` and exclude from F unless a separately proven valid baseline applies.

### 9.2. Independent recovery

The recovery channel works without controller or collector and suppresses a particular digest or selects an approved baseline. Increase a separate recovery epoch and gate ordinary reconciliation, GitOps, and auto-restore against it and current lease. Otherwise the profile is `UNSUPPORTED`. Verify independent management and rollback before any node-wide control. A compromised kernel cannot be trusted to attest itself through an ordinary DaemonSet.

Retire only after verifying the actual fixed running build on each target. Offline targets remain `RETIRING`.

## 10. Telemetry and response

The versioned native envelope is primary; ECS, OCSF, CEF, and OTLP transformations declare mapping version.

| Group | Fields |
|---|---|
| Identity | tenant, cluster UID, node UID, boot ID, agent instance, sequence, event ID |
| Workload | pod UID, namespace, container ID, image digest, owner UID |
| Process | host PID, namespace PID, start time, parent entity ID |
| Time | kernel monotonic time, UTC observation, ingest time, uncertainty |
| Policy | scenario ID, variant digest, generation, adapter version, effective mode |
| Evidence | matched predicate, hook, phase, verdict, observed result, correlation quality |
| Delivery | WAL position, receipt stage, retry count, gaps, loss counters |

`MATCHED`, `DENY_RETURNED`, `OPERATION_DENIED`, and `RECEIVED_DURABLY` are distinct facts. `OPERATION_DENIED` requires certified boundary and verified result or independent invariant. Errno alone is insufficient. CVE annotation is a rule-to-advisory association, not proof of exploitation or repair.

### 10.1. Delivery

Proposed route: node WAL, Collector, Kafka, Exporters, SIEM/ClickHouse/S3. A pilot may omit Kafka with a declared durable boundary. OTel and Vector require explicit adapters. At-least-once begins at the declared durable boundary, not the kernel ring buffer.

Distinguish `PERSISTED_LOCAL` from `COMMITTED_REPLICATED`, name the backend and failure model, and prune WAL only after the selected receipt. In-memory receipt is not durability; a local buffer does not imply replicated commit. Preserve event IDs across retries, keep response idempotency separate, and do not claim end-to-end exactly-once. Report losses before the boundary. Backpressure must not enter the kernel decision path. Enrich by workload identity and lifecycle, not IP alone. [S18, S19, S24]

### 10.2. Correlation

Correlate by workload UID, image digest, service account, node, process lineage, and scenario digest. Preserve confidence and unknowns. Keep cross-node clock uncertainty and source sequence; UTC timestamps alone do not establish total ordering.

### 10.3. Response

Only typed, pre-authorized defensive actions are eligible, with scope, TTL, RBAC, idempotency, and checked postconditions. Keep event lineage and distinguish `QUARANTINE_REQUESTED` from `NETWORK_ISOLATED`. Verify applicable dataplane directions, existing connections, and host traffic. Cilium explicit deny is a separate capability; Kubernetes policies may combine allow rules. Falco Talon and Argo Events integrations are optional post-event adapters, not synchronous enforcement. [S08, S09]

## 11. Case coverage

See [case coverage](COVERAGE.md), [machine-readable catalog](coverage.json), and [sources](SOURCES.md). The catalog relates named CVEs, family profiles, and classes to candidate effects and limits; a single CVE result does not qualify a family. Every proposed case remains untested.

### 11.1. Integration roles

| Technology | Role and boundary |
|---|---|
| Tetragon | Primary Enforcer and basic Detector, subject to MVP qualification |
| KubeArmor | Optional MAC after composition verification |
| Tracee and Falco | Optional detection, including rule import where supported |
| Falco Talon | Typed response after contract approval |
| Cilium and Hubble | CNI-specific network control and optional telemetry |
| bpfman | Optional supported program loader under strict admission |
| Shirudo | Experimental prepared node pool only |
| Sysdig, Datadog, Elastic, Defender, Wiz, Upwind, Sweet | Proposed vendor telemetry or response, depending on interfaces and qualification |
| Isovalent enterprise products and Runtime Radar | Proposed vendor integrations, without shared-API claims |
| Pixie and Parca | Observability, not mandatory controls |
| OPA/Gatekeeper and Kyverno | Admission and governance, distinct from runtime enforcement |
| Sigma | Detection import where mappings exist |
| WAF/RASP and Java/native instrumentation | Separate application profiles |
| seccomp and Landlock | Process-lifecycle-specific restrictions |
| livepatch, kpatch, Ksplice | Verified code change when a compatible patch exists |
| gVisor, Kata, Firecracker | Isolation profile, commonly requiring new placement or recreation |

Published integration and monitoring experience does not establish universal synchronous prevention. [RU01, RU02]

## 12. Platform security

Threat model: compromised workload, untrusted scenario artifacts, malfunctioning plugins, and unavailable control plane. Restrict elevated kernel capabilities and engine socket access to the authorized boundary. Reporter cannot read Secrets or create workloads. Publisher cannot directly activate a release. Validator does not approve unverified payloads.

Pin digests and verify signer identity, issuer, provenance, scope, validity, and revocation as applicable. Limit unpacking, parser nesting, predicates, compile time, and memory. Treat all research input as untrusted. A language model may summarize defensive requirements and review plans in isolation; it receives no signing key, privileged socket, or production mutation authority. Verify backend payload admissibility, semantics, negatives, and performance separately. [S15, S16]

## 13. Metrics and design SLOs

These are targets, not measurements. Baseline: 16 vCPU, 64 GiB, 100 Pods, 20 policies, 500 events/s, 1 KiB average envelope.

| Metric | Initial target |
|---|---|
| Application p99 latency growth | At most 5% against baseline |
| Throughput reduction | At most 5% at equal demand |
| Combined sensor CPU | At most one core |
| Combined sensor RSS | At most 1 GiB |
| Node WAL | 4 GiB |
| Offline telemetry horizon | At least 60 minutes |
| Drift detection with healthy control plane | p99 within 60 seconds |
| Confirmed generation for online eligible targets | p99 within 120 seconds |
| Confirmed enforcement | At least 99.9% of eligible target-minutes |
| Durable-event delivery with healthy downstream | At least 99.9% within 30 seconds |
| Independent emergency recovery | Within 5 minutes for the qualified profile |

At the baseline, 500 events/s × 1 KiB yields about 1.72 GiB/hour raw, or 2.58 GiB/hour with a 1.5 multiplier. Verify p99 size and bursts. Qualify all enabled engines together.

### 13.1. Coverage calculation

Count scenario × target × node × interval against independent inventory. A = affected; U = unknown; E = eligible within A; F = fresh confirmation of the requested effect within E.

```text
fleet_coverage = F / (A + U)
eligible_coverage = F / E
```

A zero denominator is N/A. Report counts and gaps. Offline and unsupported targets remain visible. Calculate per effect. Containment cannot increase denial coverage; bootstrap, drift, and lease-expired intervals remain distinct.

## 14. Acceptance

See [validation](VALIDATION.md). Unit, conformance, integration, workload regression, and fault-state tests are separate. Compare baseline, audit, and enforce on benign fixtures and inspect the protected state, not just emitted messages. Required legitimate operations must continue to work. Review identity changes, partial observation, lifecycle uncertainty, alternative supported paths, revoked trust, and data loss. No operational attack material is included. Zero failures in a finite test set do not imply zero production risk.

## 15. MVP and delivery sequence

Prove one complete supported profile before broadening. Initial profiles are: scoped administration access, unnecessary child-process behavior (containment in CVE context), a selected protected file object, detection-only signals, and affected-component inventory plus lifecycle. Exact policies require supported builds and separate validation; none is declared production-ready.

A 4–6 month plan assumes 3–5 engineers and an available lab. Start with contracts and lab, then adapter, denial evidence, signed rollout, collector, and recovery. Add other backends after measured pilot results. See [implementation plan](IMPLEMENTATION_PLAN.md).

## 16. Product readiness

Release one profile only after end-to-end validation and independent recovery. Report incompatible targets and missing intervals. Add confirmed CVE entries only for tested variants, backends, and compatibility tuples. Users need to see what is affected, which control acts, its proven boundary, and remaining risk.

## 17. Deliverables

The [specification index](README.md) lists the API contracts, schemas, disabled example, research catalog, validation plan, sources, and implementation plan. This specification is not an installation artifact and does not claim an active agent, chart, runtime policy, or production validation.
