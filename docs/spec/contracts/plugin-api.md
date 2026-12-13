# VetoMesh: Plugin Contract v1alpha1

**Project:** VetoMesh. **Specification:** 0.1.0. **Date:** 2026-12-03.

This is an interface specification. Go contracts and generated bindings are documented in the [T01 implementation](../../development/contracts.md).
A working runtime agent and a CRD installation package are later implementation tasks.

The group `vetomesh.security.example/v1alpha1` uses the reserved example domain. `ScenarioBundle`, `MitigationDeployment`, and `MitigationBinding` name proposed resources.

Main specification: [SPEC.md](../SPEC.md). Manifest structure: [scenario.schema.json](scenario.schema.json). Disabled example: [scenario.example.yaml](scenario.example.yaml).

## 1. Required Invariants

1. Each plan has exactly one `adaptationScope`. Unknown scopes are rejected.
2. The controller splits a compound scenario into a DAG of separate plans. It does not assume atomicity across plans.
3. Each plan declares `requiresRestart`. The effect does not determine that value automatically.
4. `WORKLOAD_RECREATE` requires `requiresRestart=true`. The other scopes require capability checks for the selected backend.
5. A backend must not substitute a weaker action for the required effect. An alternative needs a newly authorized plan.
6. A missing hook returns `UNSUPPORTED`. It does not establish a fail-closed guarantee.
7. The agent verifies the observed handles and targets before issuing a protection receipt.
8. Exactly one broker owns mutation of each policy. Desired state must not be jointly managed through Tetragon CRDs and gRPC.
9. A plugin cannot change trust roots, signer policies, its own permissions, or the recovery epoch.
10. Neither the collector nor an LLM participates in the synchronous decision to admit an operation.

## 2. Effects and Scopes

### 2.1. Effect

| Value | Obligation |
|---|---|
| `OBSERVE` | Observe the declared route with measurable losses and limits |
| `DENY_OPERATION` | Deny the operation before the explicitly specified protected effect |
| `DENY_PREREQUISITE` | Deny the necessary prerequisite for the specific, independently validated security scenario |
| `CONTAIN` | Limit the declared scope of downstream effects |
| `REPLACE_CODE` | Replace the specified code using a verified compatibility and transition mechanism |

This is one enum for both the logical requirement and the claimed effect. Its values do not form a linear quality scale.

A guarantee comprises the effect, target scope, routes, boundary, time interval, and prerequisites. Guarantees for the same scope are compared by inclusion of fulfilled obligations. Their intersection gives the common obligations. Their union describes a joint guarantee that must be established separately.

`AUDIT` does not execute required deny, contain, or replace actions; its actual effect is limited to `OBSERVE`. `DISABLED` does not run the scenario. In this version, `designOnly=true` requires `DISABLED` and `UNTESTED`.

### 2.2. AdaptationScope

| Value | Change Boundary |
|---|---|
| `NODE_RUNTIME` | Verified runtime hooks and node objects |
| `WORKLOAD_RECREATE` | Template changes and workload recreation |
| `APPLICATION_CONFIG` | Supported application or WAF configuration change |
| `APPLICATION_RUNTIME` | Supported JVM or native-process instrumentation |
| `HOST_KERNEL` | Verified live patch or another explicitly authorized kernel change |

Scope does not establish that an update can be applied live. The contract does not cover arbitrary runtime seccomp injection or moving a container to a VM without restarting.

## 3. Extension Points

| Interface | Typed Result | Authority Boundary |
|---|---|---|
| `Feed` | Advisory records and source evidence | Data does not authorize activation |
| `Inventory` | Versioned target snapshot | Keep UNKNOWN and stale status explicit |
| `Analyzer` | Applicability assessment and candidate intent | A proposal is not authorization |
| `Detector` | Findings, sequence, and loss counters | An event does not establish prevention |
| `Enforcer` | Stage receipts and observed enforcement status | Authorized scopes, effects, and native payloads only |
| `Validator` | Validation receipt and external attestation | Separate identity and local signer policy |
| `Enricher` | Additional fields with provenance | Do not replace original identity or verdict |
| `Exporter` | Delivery receipts and retry status | Bounded queue, redaction, and deduplication |
| `Responder` | Typed action receipt and verification result | No general Kubernetes proxy or shell |
| `ProgramProvider` | Native artifact references and requirements | Publishing a payload does not authorize loading it |

A plugin announces supported interfaces in `Probe`. An unsupported method returns `UNSUPPORTED`. Combining interfaces does not automatically combine their permissions.

The RPCs below specify the lifecycle. Functional RPCs for the other extension points appear in [extension-api.md](extension-api.md).
Generated bindings and structural conformance tests are part of T01, not evidence of runtime implementation or plugin authorization.

## 4. Transport and Trust

The baseline ABI uses gRPC between separate processes. The local transport uses UDS with verified peer credentials; remote transport uses mTLS.

Limit each process's UID, namespaces, filesystem access, egress, CPU, and memory. gRPC is not a sandbox.

| Execution | Admission Requirements |
|---|---|
| Out-of-process gRPC | Signed process image and authorization for the specific interfaces |
| WASM | Allowed host calls and bounds on fuel, memory, and deadline |
| Privileged BPF ELF | Separate T3 approval, certified hooks, and broker-mediated loading |
| Application/native payload | Separate T3 approval, verified build identity, and a verified transition mechanism |

The manifest declares requested permissions; local root policy grants them. A manifest cannot grant itself capabilities.

Plugins cannot access the Tetragon management socket directly. Only the trusted broker applies policies over gRPC and checks ownership. The operator writes VetoMesh resources, and the node adapter reconciles them locally.

`networkAccess=BROKER_ONLY` prohibits arbitrary outbound plugin connections. A source URI does not grant network access. The broker enforces the allowlist and checks DNS/IP destinations, TLS, and every redirect, excluding metadata endpoints and other prohibited addresses.

Kubernetes declarations are not general API grants. The broker accepts only fixed operations over bounded fields and targets. It prohibits `exec`, `attach`, `portforward`, `proxy`, RBAC changes, and trust configuration changes. Creating a workload with elevated privileges requires a separate administrative process outside this plugin API.

bpfman requires `verify_enabled=true` and `allow_unsigned=false`. A signature does not replace checks on signer identity, permissions, compatibility, or semantics.

## 5. ABI Types

Below are the exact design-contract types. The `.proto` sources are under `api/proto/`; generated bindings are under `api/gen/`.
All listed fields are required unless their type permits `null`. Reject unknown security fields.

### 5.1. Scalar types

| Type | Representation and Constraints |
|---|---|
| `UUID` | Canonical lowercase UUID string |
| `Identifier` | 1–128 ASCII characters in the JSON Schema Identifier format |
| `Digest` | The prefix `sha256:` followed by 64 lowercase hexadecimal characters |
| `UInt64` | Unsigned 64-bit integer. The JSON mapping uses a decimal string without leading zeroes |
| `UInt32` | Unsigned 32-bit integer |
| `UtcTimestamp` | RFC 3339 UTC only, with the `Z` suffix |
| `DurationMs` | Positive `UInt32`, in milliseconds |
| `Token` | 1–128 ASCII characters: letters, digits, periods, hyphens, and underscores |
| `OpaqueHandle` | Opaque broker token, not an access right |

ScenarioBundle numbers are limited to JSON's safe integer range. The manifest representation differs from the JSON mapping for ABI `UInt64`.

### 5.2. OperationContext

| Field | Type | Meaning |
|---|---|---|
| `transaction_id` | `UUID` | Stable ID of one operation |
| `idempotency_key` | `Token` | Key scoped to plugin identity, method, and binding |
| `request_digest` | `Digest` | Canonical request digest |
| `intent_digest` | `Digest or null` | Immutable authorized intent |
| `plan_digest` | `Digest or null` | Plan digest excluding its own digest field |
| `expected_generation` | `UInt64 or null` | Expected current binding generation |
| `fencing_epoch` | `UInt64` | Epoch of the active controller leader |
| `recovery_epoch` | `UInt64` | Independent recovery suppression epoch |
| `target_snapshot_digest` | `Digest or null` | Snapshot of targets and their instance identities |
| `requested_at` | `UtcTimestamp` | Request creation time |
| `not_after` | `UtcTimestamp` | UTC deadline for the request and its authorized changes |
| `max_execution_ms` | `DurationMs` | Upper time limit on local execution |

`Probe` and `Status` allow `null` for intent, plan, generation, and snapshot, and allow a zero controller epoch. `Plan` requires intent, generation, and snapshot; `plan_digest` is `null`.

`Stage`, `Validate`, `Activate`, `Rollback`, and `Unload` require all context fields to be non-null. Mutating methods require current fencing and recovery epochs. Generation checks run on the node, not just in the controller.

Compute the request digest over the canonical security envelope, excluding only `request_digest` and transport metadata. Include all scopes, deadlines, references, and authorization references. JSON uses RFC 8785. The Protobuf mapping must preserve the same semantics and reject unknown security fields.

### 5.3. Common Structures

| Type | Fields |
|---|---|
| `BundleReference` | `registry: HttpsUri`, `repository: IdentifierPath`, `digest: Digest`, `media_type: String`, `size_bytes: UInt64` |
| `ArtifactReference` | `bundle_digest: Digest`, `artifact_id: Identifier`, `digest: Digest`, `media_type: String`, `size_bytes: UInt64` |
| `Identity` | `plugin_id: Identifier`, `instance_id: UUID`, `image_digest: Digest`, `abi_version: v1alpha1` |
| `NodeIdentity` | `cluster_uid: UUID`, `node_uid: UUID`, `boot_id: UUID` |
| `WorkloadIdentity` | `pod_uid: UUID`, `container_id: String`, `image_digest: Digest`, `node: NodeIdentity`, `cgroup_id: UInt64` |
| `ProcessIdentity` | `node: NodeIdentity`, `process_scope: HOST or WORKLOAD`, `workload: WorkloadIdentity or null`, `host_pid: UInt32`, `pid_namespace_id: UInt64`, `start_time_ns: UInt64` |
| `AuthorizationReference` | `policy_id: Identifier`, `decision_id: UUID`, `decision_digest: Digest`, `expires_at: UtcTimestamp` |
| `ExternalAttestationReference` | `artifact_digest: Digest`, `subject_digest: Digest`, `predicate_type: HttpsUri`, `locator: HttpsUri` |
| `Violation` | `code: ErrorCode`, `field_path: String`, `reason: String`, `affected_target_ids: List<Identifier>` |

`String` is a UTF-8 string of 1–2048 bytes. `IdentifierPath` consists of 1–16 Identifier segments separated by `/`. Repository does not contain a tag, digest, scheme, or credentials. `HttpsUri` follows the schema and additional broker network checks.

`List<T>` contains 0–4096 items unless the method specifies a narrower limit. A complete RPC envelope is limited to 4 MiB. Large payloads are passed by pinned artifact reference. An API string field cannot carry a native ELF or an arbitrary command.

`TargetSnapshot` contains `digest: Digest`, `captured_at: UtcTimestamp`, `expires_at: UtcTimestamp`, `nodes: List<NodeIdentity>`, `workloads: List<WorkloadIdentity>`, `processes: List<ProcessIdentity>`, and `endpoint_ids: List<Identifier>`. Empty lists are permitted only for inapplicable levels. The target list for the selected scope cannot be empty.

`TargetSnapshot.digest` is outside its own canonical body. All other fields contribute to the digest.

Identity maps resolve Kubernetes names and labels against this snapshot. Names, PIDs, or cgroup IDs are not durable instance identifiers in isolation. Changing the boot ID invalidates associated receipts.

An independent enrollment authority issues `cluster_uid`; it is not derived from the cluster's display name. `host_pid` belongs to the host PID namespace. `start_time_ns` uses the monotonic clock of the specified boot.

For `HOST`, the workload field is `null`. For `WORKLOAD`, it is required and contains the same NodeIdentity. Do not invent a Pod UID for a host or runtime process. Host scope requires explicit authorization in the binding and broker policy. Missing Pod metadata does not authorize host scope.

`Result<T>` has exactly one variant: `{ok: true, value: T}` or `{ok: false, error: Error}`. `Error` contains `code: ErrorCode`, `message: String`, `retryable: Boolean`, `violations: List<Violation>`, and `current_generation: UInt64 or null`.

## 6. Lifecycle Signatures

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

### 6.1. Requests

| Request | Fields in Addition to Required `context: OperationContext` |
|---|---|
| `ProbeRequest` | `accepted_abi_versions: List<Identifier>`, `requested_interfaces: List<InterfaceName>`, `requested_scopes: List<AdaptationScope>` |
| `PlanRequest` | `bundle: BundleReference`, `targets: TargetSnapshot`, `required_effect: Effect`, `adaptation_scope: AdaptationScope`, `restart_allowed: Boolean`, `capability_snapshot_digest: Digest`, `authorization: AuthorizationReference` |
| `StageRequest` | `plan: CandidatePlan`, `authorization: AuthorizationReference` |
| `ValidateRequest` | `plan: CandidatePlan`, `stage: StageReceipt`, `attestations: List<ExternalAttestationReference>`, `authorization: AuthorizationReference` |
| `ActivateRequest` | `plan: CandidatePlan`, `stage: StageReceipt`, `validation: ValidationReceipt`, `attestations: List<ExternalAttestationReference>`, `authorization: AuthorizationReference`, `activation_kind: APPLY_PLAN or RENEW_LEASE` |
| `StatusRequest` | `lookup_kind: TRANSACTION or BINDING`, `lookup_id: UUID`, `require_fresh_observation: Boolean` |
| `RollbackRequest` | `binding_id: UUID`, `target_plan_digest: Digest`, `rollback_plan_digest: Digest`, `authorization: AuthorizationReference` |
| `UnloadRequest` | `binding_id: UUID`, `owned_handles: List<OpaqueHandle>`, `authorization: AuthorizationReference` |

`InterfaceName` is the closed enum in section 3. `Effect` and `AdaptationScope` use the values in section 2. Activation does not accept inline native commands or arbitrary Kubernetes manifests.

### 6.2. CapabilitySnapshot

The snapshot contains `identity: Identity`, `node: NodeIdentity`, `digest: Digest`, `issued_at: UtcTimestamp`, `expires_at: UtcTimestamp`, `interfaces: List<InterfaceName>`, `scopes: List<AdaptationScope>`, `effects: List<Effect>`, `facts: List<CapabilityFact>`, `compatibility_tuple: CompatibilityTuple`, and `signature: SignatureReference`.

`CapabilityFact` contains `id: Identifier`, `state: SUPPORTED or UNSUPPORTED or UNKNOWN`, `evidence_digest: Digest or null`, and `reason: String`. `CompatibilityTuple` matches the schema definition of the same name. UNKNOWN is never compatible.

`SignatureReference` contains `artifact_digest: Digest`, `signer_policy_id: Identifier`, and `subject_digest: Digest`. The snapshot's `digest` and `signature` fields are in the outer envelope, not in the snapshot body digest. The signature is kept separate from the signed body.

Probe checks the kernel build and configuration, BTF, LSM chain, hooks, helpers, runtime, CNI, backend build, permissions, and persistence. A version check alone does not establish actual features. Probe does not modify active policy.

### 6.3. CandidatePlan

The plan contains the following fields:

| Field | Type |
|---|---|
| `plan_digest` | `Digest` outside the hashed plan body |
| `binding_id` | `UUID` |
| `bundle` | `BundleReference` |
| `variant_id` | `Identifier` |
| `adaptation_scope` | `AdaptationScope` |
| `requires_restart` | `Boolean` |
| `required_effect` | `Effect` |
| `delivered_effect` | `Effect` |
| `mode` | `AUDIT or ENFORCE` |
| `targets` | `TargetSnapshot` |
| `capability_snapshot_digest` | `Digest` |
| `payloads` | `List<ArtifactReference>` |
| `compatibility_record_id` | `Identifier` |
| `boundary` | `Boundary` from the schema |
| `coverage` | `Coverage` from the schema |
| `privileges` | `Privileges` from the schema |
| `budgets` | `Budgets` from the schema |
| `stage_mode` | `NATIVE_INACTIVE or SERIALIZE_ONLY` |
| `transition_mode` | `ATOMIC or OVERLAP_SAFE or GAPPED` |
| `atomicity_scope` | `NONE or SINGLE_BACKEND_OBJECT or NODE_LOCAL_VERIFIED` |
| `transition_description` | `String` |
| `rollback_plan_digest` | `Digest` |
| `active_lease` | `Lease` from the schema |
| `offline_action` | `OfflineAction` from the schema |
| `expires_at` | `UtcTimestamp` |
| `violations` | `List<Violation>` |

Plan can return a candidate with violations for review; that candidate cannot be activated. With `ENFORCE`, the actual and required effects must match. With `AUDIT`, the actual effect is `OBSERVE`, and authorization must explicitly allow auditing.

`DISABLED` and design-only bundles do not receive an activatable CandidatePlan. Structural validation does not start a lifecycle mutation. For continuous protection, reject `GAPPED`. `OVERLAP_SAFE` requires evidence that old and new restrictions are mutually compatible.

### 6.4. Receipts and Status

`StageReceipt` contains `transaction_id: UUID`, `plan_digest: Digest`, `stage_handle: OpaqueHandle`, `stage_mode: NATIVE_INACTIVE or SERIALIZE_ONLY`, `node: NodeIdentity`, `verified_payloads: List<ArtifactReference>`, `allocated_handles: List<OpaqueHandle>`, and `expires_at: UtcTimestamp`.

`SERIALIZE_ONLY` means neither that a program is loaded nor that a hook is attached. Stage allocates only declared inactive resources. A backend call that immediately modifies a workload belongs in Activate.

`ValidationReceipt` contains `transaction_id: UUID`, `plan_digest: Digest`, `node: NodeIdentity`, `local_validation: LocalValidation`, `attestation_digests: List<Digest>`, `compatibility_record_id: Identifier`, `validated_at: UtcTimestamp`, `expires_at: UtcTimestamp`, and `violations: List<Violation>`.

`LocalValidation` is `UNTESTED`, `PASSED`, `FAILED`, or `NOT_APPLICABLE`. FAILED in the compatibility matrix means a completed test on a known tuple. Probe errors and admission rejections are separate in Status. Validate does not run security scenarios against production targets. Live tests require an isolated environment and safe fixtures.

`OperationStatus` contains:

| Field | Type |
|---|---|
| `transaction_id`, `binding_id` | `UUID` |
| `state` | `PLANNED, STAGED, VALIDATED, ACTIVATING, ACTIVE, DEGRADED, ROLLING_BACK, UNLOADING, UNLOADED, REJECTED, UNKNOWN` |
| `desired_generation`, `observed_generation` | `UInt64` |
| `fencing_epoch`, `recovery_epoch` | `UInt64` |
| `plan_digest` | `Digest or null` |
| `node` | `NodeIdentity` |
| `observed_at` | `UtcTimestamp` |
| `owned_handles` | `List<OpaqueHandle>` |
| `coverage_state` | `VERIFIED, PARTIAL, MISMATCH, UNKNOWN, NOT_APPLICABLE` |
| `effective_effect` | `Effect or null` |
| `coverage_gaps` | `List<Violation>` |
| `lease_state` | `VALID, EXPIRED, NONE, UNKNOWN` |
| `lease_deadline` | `LocalDeadline or null` |
| `irreversible_effects` | `List<String>` |
| `errors` | `List<Error>` |

These transaction states do not replace the Audit, Canary, and Enforcing rollout phases in the main specification. `ACTIVE` means there is a confirmed active generation. A complete guarantee also requires VERIFIED coverage, a valid lease, and matching scope and effect.

## 7. Idempotency and Reconciliation

The agent persists the request digest and result before replying. Reusing the key with the same digest resumes the operation or returns its saved result. Reusing it with a different digest returns `CONFLICT`.

A lost response does not imply no change occurred. The client calls Status with the original transaction ID. Until observed, the outcome remains `UNKNOWN`.

Activate checks generation CAS, controller fencing, and the recovery epoch before commit. The agent journals intent before modifying the backend. Stage and Validate do not guarantee that preconditions still hold at Activate.

Recovery increments an independent epoch and persists suppression. A newer controller fencing epoch does not cancel recovery suppression. Ordinary reconciliation cannot restore a prohibited digest without separate authorization from the recovery authority.

This restriction also applies to the backend's persisted state. Verify recovery suppression, binding, and lease before automatic restoration. If the backend restores a prohibited policy before verification, it does not establish the corresponding continuity capability. A verified startup gate must prevent that path.

Rollback creates a new generation. Unload removes only owned handles after checking dependencies. Neither call removes objects owned by Cilium, KubeArmor, or another owner based on a matching name.

Partial commits across nodes and backends are possible. Status lists actual results. Rollback compensates; it does not recover transmitted data, previous file contents, or terminated processes.

## 8. Time, Lease, and Offline Behavior

Portable timestamps use UTC. The agent converts the authorized interval into a local monotonic deadline, bounded by the lesser of `max_execution_ms` and time remaining until `not_after`. After the deadline, it does not start another mutating step. An irreversible action already running may complete later and requires reconciliation.

`LocalDeadline` contains `node: NodeIdentity`, `clock: NODE_LOCAL_MONOTONIC`, `deadline_ns: UInt64`, `issued_at: UtcTimestamp`, and `duration_ms: DurationMs`. The value is not portable across nodes and is invalid after reboot.

An existing request's deadline does not move on retry or reconnect. Untrusted time blocks new admission. Local root policy specifies acceptable clock skew.

`validityForNewActivation` limits new bundle activations. `activeLease` governs an installed restriction. Keep these intervals separate.

`RENEW_LEASE` requires a new transaction ID, idempotency key, and authorized intent. It checks current handles and generation. It does not reload the payload without independent cause. Replaying a prior Activate does not extend the lease.

Renewal grace does not automatically extend verified protection. After the main deadline, the lease becomes EXPIRED. Root policy independently determines whether the physical policy may remain attached temporarily.

The main specification proposes a **30-minute** lease and a **5-minute** renewal interval. The YAML fixture contains an inactive **60-second** example, not a production profile or an active lease.

`KEEP_LAST_VERIFIED` applies only to verified live handles. If the hook is missing, it does not preserve protection. Report lease expiry explicitly even if local policy remains attached temporarily.

A monotonic deadline is not a timer inside a BPF program. If the agent is down, automatic physical removal of the policy is not guaranteed. That transition needs a separately verified watchdog or backend capability. Verified protection expires independently of the physical policy state.

Preauthorized containment or a baseline needs its own capability, compatibility, and validity period. Unavailable containment returns an error and leaves status DEGRADED. A Responder request alone does not establish isolation.

## 9. Native Payloads and Hook Semantics

ProgramProvider returns only artifact references, dependencies, hooks, budgets, and permission requests. The broker selects a supported loader. A plugin does not pass executable shell scripts or arbitrary host paths.

External attestation binds the logical IR, native payload, compiler or adapter digest, backend build, and compatibility tuple. List additional native effects. Changes to significant components invalidate the corresponding evidence.

Deny profiles require boundary and route descriptions. Coverage separately accounts for existing descriptors, memory mapping, asynchronous and zero-copy interfaces, kernel workers, and alternative application routes. Marking a route inapplicable requires evidence. Missing events do not prove coverage.

The LSM contract includes the attachment type, hook prototype, phase, and return semantics. The baseline deny profile permits only verified int/errno hooks ahead of the protected effect. Void and boolean audit hooks are not considered deny-capable.

`BPF_LSM_MAC` uses the hook's errno semantics. `BPF_LSM_CGROUP` follows a separate table: on the errno path, `0` denies and `1` does not independently cancel an earlier denial. `bpf_set_retval` requires independent certification of policy composition.

Verification must preserve denials from other policies. Independently verified policies are not necessarily safe in combination.

The BPF verifier checks whether a program may execute. Signatures establish provenance and integrity under trust policy. Neither establishes scenario correctness, freedom from outages, or CVE prevention.

## 10. Manifest and External Attestation

The schema uses JSON Schema Draft 2020-12. All objects are closed with `additionalProperties=false`. Reject unknown enum values and security fields.

The manifest does not include its own bundle digest. The outer OCI wrapper binds the config and layers by digest; it does not contain the digest of the attestation that signs that same wrapper.

The manifest declares only `attestationRequirements`. The actual attestation is supplied separately or discovered via OCI referrers. The validator verifies its subject against the final wrapper digest.

Internal test reports may refer to payloads and the compatibility tuple, not a future wrapper digest. Once packaged, the external attestation ties those results to the final bundle.

`localValidation=PASSED` in the manifest is a declaration. ENFORCE requires a verified external attestation. Root policy requires separate identities for the publisher, validator, and production authority.

The schema requires `AFFECTED`, `PASSED`, operational evidence maturity, a native payload, capabilities, and a passing compatibility record for ENFORCE. `DESIGN_ONLY`, `UNKNOWN`, and `UNTESTED` prohibit ENFORCE. The schema does not establish the truth of those values.

## 11. Parser and Semantic Gate

Before JSON Schema validation, the parser must reject:

1. Duplicate keys in JSON and YAML.
2. YAML merge keys, anchors, aliases, and nonstandard tags.
3. Multiple YAML documents and non-string object keys.
4. Excessive nesting, oversized input, and numbers outside the allowed range.
5. NaN, Infinity, and other values outside the JSON data model.

YAML is a presentation format. Security-relevant strings require explicit string values. The parsed object must conform to the JSON data model. Use YAML 1.2 semantics or reject ambiguous scalar forms.

The schema validator must check `format`. Verify that date-time and URI checkers are active; a FormatChecker object alone is insufficient. A separate semantic gate checks:

1. Unique IDs and existence of every artifact, variant, hook, route, and evidence reference.
2. Timestamp ordering, snapshot freshness, clock trust, and signer-policy expiry.
3. Each OCI layer's digest, size, media type, and role.
4. Signatures, trusted signers, external attestation subject, and absence of cycles.
5. Measured compatibility tuple and validity of each `NOT_APPLICABLE` for the chosen scope.
6. Hook availability, prototype, return semantics, and actual boundary.
7. Completeness of intended scope, existing-descriptor coverage, and the startup interval of new workloads.
8. Broker permission, least privilege, ownership, and absence of conflicts.
9. Resource budgets, workload impact, and authorized restart constraints.
10. Rollout state, generation CAS, fencing, recovery suppression, and an independent recovery route.

`uniqueItems` does not ensure uniqueness of an `id` field within an array of objects. URI validation does not authorize fetching that URI. Structural validity does not establish that activation is allowed.

## 12. Error Codes

| Code | Meaning and Behavior |
|---|---|
| `INVALID_ARGUMENT` | Invalid structure, type, duplicate-key policy, or URI policy |
| `UNSUPPORTED_VERSION` | An ABI, schema, or IR version required by the request is unsupported |
| `UNSUPPORTED` | Scope, capability, hook, or lifecycle method is unavailable |
| `PERMISSION_DENIED` | Root policy disallows the requested operation |
| `INTEGRITY_FAILED` | Digest, signature, or trusted identity mismatch |
| `APPLICABILITY_UNKNOWN` | Insufficient evidence to assess whether the target is affected |
| `VALIDATION_REQUIRED` | No valid independent PASSED attestation |
| `VALIDATION_FAILED` | A check or test returned a negative result |
| `COVERAGE_MISMATCH` | Actual targets or routes do not meet the requirement |
| `CONFLICT` | The idempotency key was reused with a different request digest |
| `GENERATION_CONFLICT` | Expected and current generations differ |
| `STALE_FENCE` | Stale controller epoch |
| `RECOVERY_SUPPRESSED` | Recovery authority has prohibited the intent or digest |
| `PRECONDITION_FAILED` | The state changed between Plan and Activate |
| `BUDGET_EXCEEDED` | No acceptable resource or performance budget |
| `EXPIRED` | The period for new admission, receipt, or authorization has expired |
| `CLOCK_UNTRUSTED` | The UTC deadline cannot be verified with the required precision |
| `PARTIAL_COMMIT` | Some operations took effect; reconciliation is required |
| `ROLLBACK_INCOMPLETE` | Compensating recovery did not complete |
| `UNAVAILABLE` | Transport or backend unavailable; Status may be required to determine the outcome |

gRPC transport status does not replace domain status. Timeout or cancellation after dispatch does not prove that no side effects occurred.

## 13. Mechanism References

These primary sources document mechanism constraints; they do not certify VetoMesh compatibility. Reviewed 2026-12-03.

- [Tetragon: Enforcement](https://tetragon.io/docs/concepts/enforcement/): Signal versus Override.
- [Tetragon: Hook points](https://tetragon.io/docs/concepts/tracing-policy/hooks/): LSM prerequisites and TOCTOU.
- [Linux: LSM BPF Programs](https://kernel.org/doc/html/latest/bpf/prog_lsm.html): Hook semantics and preserving previous denials.
- [Linux: kernel/bpf/cgroup.c](https://github.com/torvalds/linux/blob/master/kernel/bpf/cgroup.c) — cgroup return composition.
- [Linux: eBPF verifier](https://www.kernel.org/doc/html/latest/bpf/verifier.html) — verifier checks.
- [bpfman: Configuration](https://bpfman.io/main/developer-guide/configuration/): Independent verify and allow_unsigned controls.
- [OCI: Image Manifest](https://github.com/opencontainers/image-spec/blob/main/manifest.md): Config and artifact layers.
- [Sigstore: Verifying Signatures](https://docs.sigstore.dev/cosign/verifying/verify/): Identity, issuer, and digest claims.
