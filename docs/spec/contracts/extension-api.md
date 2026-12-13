# VetoMesh: Functional Extension Contracts v1alpha1

**Specification:** 0.1.0. **Date:** 2026-12-03. **Status:** Contract for phased implementation.

This document defines the RPCs for nine extension points. The Enforcer uses the lifecycle in [plugin-api.md](plugin-api.md).
Generated bindings and SDK structural validation are documented in the [T01 implementation](../../development/contracts.md). Working extension services require separate implementation tasks.

Transport, trust, canonical digest, deadline, and error-code rules are inherited from plugin-api.md. These RPCs do not extend plugin permissions. Unknown fields, enum values, and required versions are rejected.

## 1. Common Types

The types `UUID`, `Identifier`, `Digest`, `String`, `UInt32`, `UInt64`, `UtcTimestamp`, `DurationMs`, `Token`, `Result<T>`, and `List<T>` come from plugin-api.md. The contracts also use `ArtifactReference`, `BundleReference`, `AuthorizationReference`, `ExternalAttestationReference`, `NodeIdentity`, `ProcessIdentity`, `TargetSnapshot`, `OperationContext`, `CandidatePlan`, receipts, and `OperationStatus`.

All fields are required unless they explicitly allow `null`. Objects reject unknown fields. Allowed values for Effect, AdaptationScope, EvidenceMaturity, and LocalValidation follow the ScenarioBundle schema.

`ApplicabilityStatus` is the enum `AFFECTED`, `NOT_AFFECTED`, `FIXED`, or `UNKNOWN` from Applicability.status in the ScenarioBundle schema. It is not the full Applicability object.

### 1.1. Contexts

`ReadContext` follows OperationContext with the Probe/Status rules for nullable fields. It scopes read, analysis, and streaming calls and does not authorize modifications to a host or workload.

`WriteContext` follows OperationContext for mutating lifecycle calls. Intent, plan, expected generation, and snapshot are required, as are current fencing and recovery epochs. Exporter and Responder use this context.

Exporter binds its generation to its destination binding. Responder binds it to its mitigation binding. Equal generation numbers in the two bindings do not imply a shared transaction.

### 1.2. Common Records

| Type | Fields |
|---|---|
| `ContentReference` | `digest: Digest`, `media_type: String`, `size_bytes: UInt64`, `store_object_id: Identifier` |
| `ConditionAssessment` | `id: Identifier`, `result: TRUE or FALSE or UNKNOWN`, `reason: String`, `evidence: List<ContentReference>` |
| `Cursor` | `producer_id: Identifier`, `producer_instance_id: UUID`, `epoch: UInt64`, `sequence: UInt64`, `opaque_token: Token or null` |
| `RecordReference` | `record_id: UUID`, `schema_id: Identifier`, `schema_version: v1alpha1`, `content: ContentReference` |
| `TypedValue` | Exactly one variant: `{kind: STRING, value: String}`, `{kind: BOOLEAN, value: Boolean}`, `{kind: UINT64, value: UInt64}`, `{kind: STRING_LIST, value: List<String>}` |

ContentReference points to an immutable object in the broker's store. It does not contain an arbitrary URL or host path. The broker verifies the digest, size, media type, and access permission.

Administrators install and version-pin record schemas. An unknown schema ID returns `UNSUPPORTED_VERSION`. Specifying a schema ID does not authorize downloading or executing a new parser.

Large source documents, native payloads, and test reports are passed by reference. Envelope and list limits are inherited from plugin-api.md. The limit applies independently to each stream message.

## 2. Feed

```text
Feed.Sync(FeedSyncRequest) -> Result<FeedBatch>
```

`FeedSyncRequest` contains `context: ReadContext`, `source_profile_id: Identifier`, `after: Cursor or null`, and `max_records: UInt32`.

`FeedBatch` contains `records: List<AdvisoryRecord>`, `next_cursor: Cursor`, `complete_through: UtcTimestamp or null`, `has_more: Boolean`, and `warnings: List<String>`.

`AdvisoryRecord` contains `record_id: UUID`, `source_profile_id: Identifier`, `source_revision: String`, `recorded_at: UtcTimestamp`, `cve_ids: List<String>`, `advisory_ids: List<String>`, `raw_document: ContentReference`, `normalized_claims: RecordReference`, and `authority: UNTRUSTED_EVIDENCE`.

CVE IDs use the format defined by the ScenarioBundle schema. `complete_through=null` means source completeness is not established. A missing record does not establish that no vulnerability exists.

Feed retains versions, discrepancies, and provenance. It does not acquire signing authority for ScenarioBundles, validation attestations, or production authorization. A vendor advisory's signature remains source evidence.

A source profile permits broker-mediated access to one specific source. Feed does not forward arbitrary URLs to the fetcher.

## 3. Inventory

```text
Inventory.Collect(InventoryCollectRequest) -> Result<InventorySnapshot>
```

`InventoryCollectRequest` contains `context: ReadContext`, `binding_id: UUID`, `target_selection_digest: Digest`, `requested_fact_kinds: List<InventoryFactKind>`, and `max_age_ms: DurationMs`.

`InventoryFactKind` — enum `KERNEL`, `RUNTIME`, `WORKLOAD`, `PACKAGE`, `APPLICATION`, `CNI`, `CAPABILITY`.

`InventorySnapshot` contains `snapshot_digest: Digest`, `captured_at: UtcTimestamp`, `expires_at: UtcTimestamp`, `targets: TargetSnapshot`, `facts: List<InventoryFact>`, `missing_fact_kinds: List<InventoryFactKind>`, and `warnings: List<String>`.

`InventoryFact` contains `fact_id: UUID`, `target_id: Identifier`, `kind: InventoryFactKind`, `state: KNOWN or UNKNOWN or STALE`, `observed_at: UtcTimestamp`, `expires_at: UtcTimestamp`, `record: RecordReference or null`, and `provenance: List<ContentReference>`.

The snapshot digest is outside the snapshot's canonical body. The agent does not substitute “not vulnerable” for UNKNOWN. Facts about loaded objects are stored separately from facts about files on disk.

Independent controller inventory resolves target selection. A plugin cannot widen the scope at its discretion. Host processes use an explicit NodeIdentity and nullable workload, as specified by plugin-api.md.

## 4. Analyzer

```text
Analyzer.Assess(AnalyzerAssessRequest) -> Result<AnalysisResult>
```

`AnalyzerAssessRequest` contains `context: ReadContext`, `bundle: BundleReference`, `inventory: InventorySnapshot`, `advisories: List<RecordReference>`, `required_effect: Effect`, `adaptation_scope: AdaptationScope`, and `restart_allowed: Boolean`.

`AnalysisResult` contains `analysis_id: UUID`, `applicability: ApplicabilityStatus`, `conditions: List<ConditionAssessment>`, `candidate_variant_ids: List<Identifier>`, `evidence_maturity: EvidenceMaturity`, `local_validation: LocalValidation`, `residual_risks: List<String>`, `proposal: RecordReference or null`, and `authority: PROPOSAL_ONLY`.

Each candidate variant belongs to the requested bundle. UNKNOWN preconditions remain explicit. Analyzer does not equate a CVE match with confirmed exploitation or prevention.

A proposal may become a Plan input after controller review. It does not carry valid activation authorization. LLM-generated analyses pass through the same admission process.

## 5. ProgramProvider

```text
ProgramProvider.Resolve(ProgramResolveRequest) -> Result<ProgramOffer>
```

`ProgramResolveRequest` contains `context: ReadContext`, `bundle: BundleReference`, `variant_id: Identifier`, `logical_ir: LogicalIR`, `adaptation_scope: AdaptationScope`, `backend_id: Identifier`, `capability_snapshot_digest: Digest`, and `compatibility_record_id: Identifier`.

`LogicalIR`, `Hook`, `Privileges`, and `Budgets` follow their definitions in the ScenarioBundle schema.

`ProgramOffer` contains `offer_id: UUID`, `variant_id: Identifier`, `effect: Effect`, `payloads: List<ArtifactReference>`, `hooks: List<Hook>`, `privileges: Privileges`, `budgets: Budgets`, `requires_restart: Boolean`, `compiler: CompilerIdentity or null`, `provenance: List<ArtifactReference>`, `side_effects: List<String>`, and `limitations: List<String>`.

`CompilerIdentity` contains `name: Identifier`, `version: String`, and `build_digest: Digest`. Null does not establish compiler provenance. If policy requires provenance, missing data prevents activation.

Resolve selects an allowed pinned artifact or returns a prepared artifact as a proposal. It does not attach BPF, modify maps, or run arbitrary build commands on the node.

A generated payload must be published, signed, and validated before Activate. The offer does not replace independent certification that its native payload meets the logical requirement.

## 6. Detector

```text
Detector.Watch(DetectorWatchRequest) -> stream<Result<DetectorEnvelope>>
```

`DetectorWatchRequest` contains `context: ReadContext`, `detector_profile_id: Identifier`, `target_snapshot_digest: Digest`, `start_after: Cursor or null`, and `max_records_per_message: UInt32`.

DetectorEnvelope has exactly one of the following variants:

| Variant | Fields |
|---|---|
| `DATA` | `kind: DATA`, `cursor: Cursor`, `records: List<DetectionRecord>` |
| `GAP` | `kind: GAP`, `after: Cursor or null`, `before: Cursor or null`, `reason: SOURCE_LOSS or BUFFER_OVERFLOW or RESTART or RETENTION_EXPIRED`, `lost_count: UInt64 or null` |
| `HEARTBEAT` | `kind: HEARTBEAT`, `cursor: Cursor`, `observed_at: UtcTimestamp`, `target_snapshot_digest: Digest`, `source_loss_total: UInt64` |
| `END` | `kind: END`, `last_cursor: Cursor or null`, `reason: COMPLETE or CANCELLED or DEADLINE or SOURCE_UNAVAILABLE` |

`DetectionRecord` contains `event_id: UUID`, `occurred_at: UtcTimestamp`, `observed_at: UtcTimestamp`, `node: NodeIdentity`, `subject: ProcessIdentity or null`, `rule_id: Identifier`, `rule_digest: Digest`, `observed_fact: MATCHED or DENY_RETURNED or OPERATION_DENIED`, `policy_generation: UInt64 or null`, `raw_record: RecordReference`, and `evidence: List<ContentReference>`.

Subject=null means attribution is unknown. A known host process uses ProcessIdentity with process_scope=HOST and workload=null. NodeIdentity includes the cluster UID, node UID, and boot ID. The agent does not attribute an action to an arbitrary kernel worker. `OPERATION_DENIED` requires evidence of the corresponding outcome and boundary.

Native facts are append-only. A new fact has a separate record and provenance. Correlation does not replace an event ID with an incident ID; the latter belongs to a separate correlation object that may refer to several original event IDs.

A cursor is valid only for its specified producer instance and epoch. If replay is impossible, the caller receives GAP or an error. Resetting the sequence does not hide event loss.

Backpressure uses bounded queues. A drop produces a GAP. A stream error does not disable local enforcement, and no observed events does not imply that no attacks occurred.

## 7. Validator

```text
Validator.Attest(ValidatorAttestRequest) -> Result<AttestationResult>
```

`ValidatorAttestRequest` contains `context: ReadContext`, `authorization: AuthorizationReference`, `bundle: BundleReference`, `variant_id: Identifier`, `compatibility_record_ids: List<Identifier>`, `test_reports: List<ArtifactReference>`, `plan_digest: Digest or null`, and `predicate_type: HttpsUri`.

The predicate type must match the bundle's attestationRequirements. It does not select new validator code.

`AttestationResult` contains `validation_id: UUID`, `subject_digest: Digest`, `local_validation: LocalValidation`, `evidence_maturity: EvidenceMaturity`, `attestation: ExternalAttestationReference or null`, `expires_at: UtcTimestamp`, `violations: List<Violation>`, and `authority: VALIDATION_ONLY`.

Validator independently verifies the test reports, compatibility tuple, and provenance. A client's PASSED declaration is not evidence. The validator does not issue a PASSED attestation for an unknown result.

The subject is the final OCI wrapper digest. The attestation is published outside the bundle. The manifest does not include that attestation's digest. Reports inside the bundle do not refer to an as-yet uncomputed wrapper digest.

The validator's identity is separate from Feed and publisher identities. A valid PASSED attestation is not production authorization. Validate and Activate also verify the selected environment and scope.

## 8. Enricher

```text
Enricher.Enrich(EnricherRequest) -> Result<EnrichmentPatch>
```

`EnricherRequest` contains `context: ReadContext`, `profile_id: Identifier`, `input: RecordReference`, and `allowed_namespace: Identifier`.

`EnrichmentPatch` contains `input_record_id: UUID`, `input_digest: Digest`, `producer_id: Identifier`, and `additions: List<EnrichmentField>`.

`EnrichmentField` contains `namespace: Identifier`, `key: Identifier`, `value: TypedValue`, `observed_at: UtcTimestamp`, `expires_at: UtcTimestamp`, and `provenance: List<ContentReference>`.

The broker applies the patch. All additions belong to the allowed namespace. An existing key cannot be replaced or removed. Repeating an identical addition is a no-op; a conflicting value returns `CONFLICT`.

The broker prohibits writes to the system namespaces identity, verdict, policy, effect, authorization, signature, original_timing, and durability. Enrichment does not increase the authority of the original event.

## 9. Exporter

```text
Exporter.Export(ExporterRequest) -> Result<ExportReceiptBatch>
```

`ExporterRequest` contains `context: WriteContext`, `authorization: AuthorizationReference`, `destination_profile_id: Identifier`, and `records: List<ExportItem>`.

`ExportItem` contains `record: RecordReference` and `idempotency_key: Token`. The key is bound to the destination profile and record digest. Reusing the key with a different digest returns `CONFLICT`.

`ExportReceiptBatch` contains `batch_id: UUID` and `receipts: List<ExportReceipt>`. Partial success is represented by a separate receipt for each input record.

`ExportReceipt` contains `record_id: UUID`, `destination_profile_id: Identifier`, `idempotency_key: Token`, `state: ACCEPTED or REJECTED or UNKNOWN`, `durability: DurabilityBoundary`, `boundary_id: Identifier`, `committed_at: UtcTimestamp or null`, `retention_until: UtcTimestamp or null`, `ack_id: String or null`, `survives_failures: List<FailureDomain>`, `evidence: List<ContentReference>`, and `error: Error or null`.

| DurabilityBoundary | Exact Acknowledgment Boundary |
|---|---|
| `NONE` | Durable commit is unconfirmed |
| `LOCAL_WAL_FSYNC` | An fsync is confirmed on the named exporter's local journal |
| `REPLICATED_QUORUM_COMMIT` | Commit to the specified storage quorum is confirmed |
| `FINAL_DESTINATION_COMMIT` | The destination system's documented commit is confirmed |

`FailureDomain` is the enum `EXPORTER_PROCESS_RESTART`, `NODE_RESTART`, `ONE_REPLICA_FAILURE`, or `NODE_LOSS`. The list includes only guarantees of the pinned destination profile. A local WAL does not imply survivability if the node is lost.

Durability other than NONE requires committed_at, ack_id, and evidence. HTTP success or in-memory admission does not prove a durable commit. A broker acknowledgment is not presented as an acknowledgment from the final SIEM.

`RECEIVED_DURABLY` is allowed only with an explicit boundary and failure domains. Retention and eventual delivery remain separate properties. Exactly-once is not promised. Retries deduplicate by record and destination.

The destination profile defines the address, credentials, redaction, and retry limits outside the request. Exporter does not accept arbitrary URLs or recipients.

## 10. Responder

```text
Responder.Respond(ResponderRequest) -> Result<ResponseReceipt>
```

`ResponderRequest` contains `context: WriteContext`, `authorization: AuthorizationReference`, `response_profile_id: Identifier`, `finding_refs: List<RecordReference>`, and `action: ResponseAction`.

ResponseAction has exactly one variant:

| Variant | Fields |
|---|---|
| `APPLY_APPROVED_PLAN` | `kind: APPLY_APPROVED_PLAN`, `plan: CandidatePlan`, `stage: StageReceipt`, `validation: ValidationReceipt`, `attestations: List<ExternalAttestationReference>` |
| `ROLLBACK_APPROVED_PLAN` | `kind: ROLLBACK_APPROVED_PLAN`, `binding_id: UUID`, `target_plan_digest: Digest`, `rollback_plan_digest: Digest` |
| `UNLOAD_OWNED_PLAN` | `kind: UNLOAD_OWNED_PLAN`, `binding_id: UUID`, `owned_handles: List<OpaqueHandle>` |

The action is sent to the binding's existing owner through Activate, Rollback, or Unload. Responder does not become a second policy owner. Containment uses an authorized CandidatePlan with effect=CONTAIN and a verifiable scope.

The broker persists the mapping from the originating transaction to the lifecycle transaction before attempting a side effect. The child request receives the digest of its own canonical envelope. Its idempotency key is deterministically bound to the originating transaction, action, and binding. Retries reuse that mapping and key. Delegation does not widen authorization or epochs. A changed originating digest or plan returns `CONFLICT`.

`ResponseReceipt` contains `response_id: UUID`, `response_profile_id: Identifier`, `action_kind: APPLY_APPROVED_PLAN or ROLLBACK_APPROVED_PLAN or UNLOAD_OWNED_PLAN`, `lifecycle_transaction_id: UUID`, `operation: OperationStatus`, `verification: REQUESTED or VERIFIED or FAILED or UNKNOWN`, `observed_at: UtcTimestamp`, and `evidence: List<ContentReference>`.

REQUESTED does not mean the action completed. VERIFIED requires both the observed outcome and verification on the relevant data plane. Sending a quarantine request does not verify network isolation.

Responder applies lifecycle generation CAS, fencing, recovery suppression, deadlines, and idempotency. A retry does not extend the lease. Verify a lost response using lifecycle Status.

Signed control-plane objects govern the response profile and allowed channels. A finding or external Feed cannot create a new channel, switch owners, or raise permissions.

The request does not carry a shell command, inline script, arbitrary Kubernetes patch, host path, or network destination. A new action requires a new versioned contract and separate broker policy.

## 11. Contract Verification

This document defines types and semantics, not transport interoperability or working RPCs. Implementation requires conformance tests for serialization, authorization, replay, stream loss, and partial commits.

The ScenarioBundle schema stays unchanged. The runtime parser checks this document's closed envelopes and types separately from the bundle schema. Successful parsing does not prove authorization or the truth of evidence.
