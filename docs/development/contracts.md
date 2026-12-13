# T01 executable contracts

## Scope

T01 provides domain types, a strict ScenarioBundle parser, Protobuf bindings, Kubernetes types, and a registration SDK.
Lifecycle and extension services have compiled client and server interfaces.
Default SDK handlers return domain `UNSUPPORTED`.
This does not establish that a backend exists or a restriction occurred.

Contracts derive from [plugin-api.md](../spec/contracts/plugin-api.md), [extension-api.md](../spec/contracts/extension-api.md), and [CONTROL_PLANE.md](../spec/CONTROL_PLANE.md).
T01 does not create a controller, node agent, privileged broker, collector, or CVE policy.

## Public boundaries

| Package | Purpose |
|---|---|
| `internal/domain` | Closed manifest enums, OperationContext, unprivileged records, and opaque VerifiedBundle |
| `internal/scenario` | Bounded JSON/YAML parsing, ValidateContract, and ValidateDefinition |
| `api/gen/vetomesh/v1alpha1` | Generated messages, clients, and server interfaces |
| `pkg/plugin` | Strict codecs, ValidateMessage, Registration, and NewServer |
| `api/kubernetes/v1alpha1` | Resource types, AddToScheme, and independent DeepCopy |

Shared domain transport types are aliases for generated types.
There is no second copy of the lifecycle ABI.
Domain string enums serve ScenarioBundle and internal records.
Generated numeric enums serve Protobuf.
The SDK always rejects `UNSPECIFIED=0`.
`UNKNOWN` and `UNTESTED` remain distinct facts.

T01 exposes no public constructor for VerifiedBundle.
JSON cannot create a verified result.
T02 issues the result after [full release verification](trust.md).
ValidationResult.ActivationAuthorized always remains false.
A `PASSED` field does not grant production authorization.

## Protobuf and field presence

Sources live in `api/proto/vetomesh/v1alpha1`.
`lifecycle.proto`, `events.proto`, and `extensions.proto` define public messages.
`scenario.proto` represents typed security fields from the ScenarioBundle schema.
`options.proto` defines required fields and constraints.

Every singular scalar uses proto3 optional.
A missing required value differs from explicit `false` or `0`.
`nullable` permits omission only for fields named by the contract.
An empty repeated Protobuf field represents an empty list.
Binary Protobuf does not distinguish an absent repeated field from a zero-length list.
A list is limited to 4096 elements unless the schema specifies a smaller limit.
The full envelope is limited to 4 MiB.
Nesting is limited to 64 levels.
The binary scanner checks list sizes before calling the generated decoder.
The JSON scanner reads tokens sequentially and rejects oversized arrays before building objects.
Both scanners enforce the 4 MiB ABI limit and shared budgets for nested messages.
Packed and unpacked values in the same repeated field share a counter.
The overall budget is 65,536 message objects and 1,048,576 wire values.
A packed field consumes the values budget even if its payload is empty.
These limits prevent a small envelope from expanding into excessive objects.
Raw uint32 is checked before conversion to Go uint32.
Raw enums must be in range and recognized by the closed enum before conversion.
A Boolean wire value must be one byte, `0` or `1`.

Result uses `ok` and oneof `outcome`.
Exactly one variant is valid: `value` with `ok=true`, or `error` with `ok=false`.
The SDK checks that the discriminator matches the chosen variant.
The SDK rejects unknown fields and enum numbers, including nested messages.
Binary decoding also rejects duplicate singular fields and multiple alternatives of one oneof.

## JSON and logical form

Use `plugin.MarshalJSON` and `plugin.UnmarshalJSON` for the ABI.
They require exact snake_case field names and symbolic enum names.
UInt64 is a decimal string without leading zeroes.
Nullable singular fields are represented as null.
Kubernetes resource JSON is a distinct resource representation, not an RPC envelope.
ABIRecord preserves SDK JSON for nested generated Kubernetes records.
UInt64 remains a string, including the maximum 64-bit value.
Do not substitute encoding/json on a generated struct for the SDK RPC codecs.

A Protobuf oneof cannot use one field with different scalar types.
The union wire representation therefore explicitly maps to the logical extension contract:

| Logical extension-api form | Protobuf and SDK JSON |
|---|---|
| TypedValue: `kind=STRING`, `value` | `kind=STRING`, `string_value` |
| TypedValue: `kind=BOOLEAN`, `value` | `kind=BOOLEAN`, `boolean_value` |
| TypedValue: `kind=UINT64`, `value` | `kind=UINT64`, `uint64_value` |
| TypedValue: `kind=STRING_LIST`, `value` | `kind=STRING_LIST`, `string_list_value.values` |
| DetectorEnvelope: DATA and record fields | `kind=DATA` and a `data` object with those fields |
| DetectorEnvelope: GAP, HEARTBEAT, or END | `kind` and corresponding `gap`, `heartbeat`, or `end` object |
| ResponseAction: APPLY_APPROVED_PLAN and plan fields | `kind` and an `apply_approved_plan` object |
| ResponseAction: ROLLBACK_APPROVED_PLAN or UNLOAD_OWNED_PLAN | `kind` and a `rollback_approved_plan` or `unload_owned_plan` object |

Nested objects preserve logical names and types.
This mapping defines the v1alpha1 transport form.
It changes neither action permissions nor requirements.

**T01 MarshalJSON and normalization do not implement RFC 8785.**
They do not calculate request, plan, or target snapshot digests.
Deterministic Protobuf encoding is not security envelope canonicalization.
T01 checks the format of digest strings.
Recalculation and cryptographic binding are required at later gates.

## Operation context

Probe and Status allow nullable intent, plan, expected generation, and target snapshot.
Plan requires intent, expected generation, and snapshot, with no plan digest.
Stage, Validate, Activate, Rollback, and Unload require all context references.
Mutating contexts require a nonzero fencing epoch.
A recovery epoch may be zero: T01 does not know the authority's latest value.
Exporter and Responder follow WriteContext.
Other extensions follow ReadContext.

Timestamps use the UTC suffix `Z` and must parse as calendar RFC 3339 values.
Not-after must follow requested-at.
Max-execution-ms must be positive.
T01 does not compute a persisted monotonic deadline or extend a lease.
Epoch freshness, generation CAS, clock trust, and retry persistence belong to later tasks.

## Selected targets

PlanRequest and CandidatePlan reject an entirely empty TargetSnapshot for every scope.
These rules follow scope and TargetSnapshot definitions in plugin-api §§2.2 and 5.3.
T01 applies only the following structural checks:

| Scope | Required target level |
|---|---|
| HOST_KERNEL | Nonempty `nodes`: the change targets the selected node kernel |
| WORKLOAD_RECREATE | Nonempty `workloads`: the change recreates the selected workload |
| NODE_RUNTIME | Nonempty snapshot; backend and intent determine exact target levels |
| APPLICATION_CONFIG | Nonempty snapshot; backend and intent determine exact target levels |
| APPLICATION_RUNTIME | Nonempty snapshot; backend and intent determine exact target levels |

For the last three scopes, T01 does not establish that an arbitrary populated level is compatible with the selected backend.
T05 must check suitable target levels, the complete intended scope, and instance binding.
An endpoint ID or process identity does not replace this check.
A host application process may set workload=null under the shared ProcessIdentity contract.

## Advisory records

Feed checks every CVE ID through the shared ScenarioBundle scalar validator.
It uses fragment `#/$defs/Applicability/properties/cveIds/items`, without copying the regular expression.
The CVE ID suffix contains 4 to 19 digits.
This check does not inherit manifest field array limits.
The JSON and binary codecs and outbound Feed response checks reject an invalid ID.

## NativeEnvelope

SPEC defines NativeEnvelope groups, but not every wire field.
T01 fixes this transport representation:

| Group | Representation |
|---|---|
| Identity | `tenant_id`, `node`, `agent_instance_id`, `sequence`, `event_id`, `schema_version` |
| Workload | Nullable `NativeWorkload`: WorkloadIdentity, namespace, and nullable owner UID |
| Process | Nullable `NativeProcess`: ProcessIdentity, namespace PID, and nullable parent entity ID |
| Time | Kernel monotonic time, UTC observation, nullable ingest time, and clock uncertainty |
| Policy | Scenario ID, variant digest, generation, adapter version, and effective mode |
| Evidence | Matched predicate, hook, phase, own verdict, observed fact, correlation quality, and references |
| Delivery | Nullable WAL position, receipt stage, retry count, gaps, and loss counters |

Do not fill missing metadata by inventing a Pod, namespace, or owner UID.
A standalone Pod may have a null owner UID.
NodeIdentity must match across all known portions.
When both workload identities are present, the SDK compares the entire WorkloadIdentity.
A HOST process is not assigned workload identity.

ObservedFact contains only MATCHED, DENY_RETURNED, and OPERATION_DENIED.
DurableReceipt uses the separate DeliveryFact RECEIVED_DURABLY.
DurableReceipt requires an explicit durability boundary and evidence references.
A delivery receipt does not upgrade the observed fact.
T01 validates the structure of these statements, not the kernel outcome or durable commit.
EXACT, PARTIAL, and UNKNOWN describe only the quality of the claimed correlation.

## Registration SDK

Create `plugin.Registration` with the required generated server interface implementations.
Pass the registration to `plugin.NewServer`.
For partial implementations, embed `plugin.UnimplementedLifecycleServer` or the corresponding extension server.
An unimplemented method returns a Result with `ok=false` and domain `UNSUPPORTED`.
Detector writes this Result as a stream message and ends the stream.

NewServer wraps generated dispatch with strict input and output validation.
An invalid request never reaches the caller's handler.
An unknown ABI, schema, or IR returns domain `UNSUPPORTED_VERSION`.
Other structural failures return `INVALID_ARGUMENT`.
Domain errors remain in gRPC status details.
Invalid handler output returns transport Internal with domain `VALIDATION_FAILED`.
Implementation errors remain distinct from operation status.

The SDK does not start a listener.
The caller must provide UDS peer credential checks or mTLS.
The SDK does not create a sandbox, broker permissions, or signer authority.
Calling generated RegisterServer directly does not install SDK validation.
Registering an interface grants no production activation permission.

## Kubernetes

The package provides MitigationDeployment, MitigationBinding, NodeCapability, and PluginRegistration.
Every resource has distinct spec and status, a list type, DeepCopy, and runtime.Object.
AddToScheme registers vetomesh.security.example/v1alpha1.
This is the reserved example domain from the specification.

ScenarioReference accepts exactly one pinned digest or signed channel reference.
Label selectors retain intent and do not replace instance identity.
A binding carries node boot, intent, snapshot, authorization, generation CAS, and epochs.
Observed handles, effective effect, and lease are in status.
DeepCopy independently copies metadata, lists, selectors, and nested Protobuf records.

T01 does not ship installable CRD/OpenAPI schemas, admission webhooks, or RBAC.
Go resource types do not prove Kubernetes server-side ownership or authorization.

## Generation and checks

Go, protoc, and plugin versions are pinned in `scripts/tools/versions.json`.
See the [toolchain guide](toolchain.md) for the pin file and format.

Generate bindings:

```bash
make generate PYTHON=.venv/bin/python
```

Compare against regeneration:

```bash
make check-generated PYTHON=.venv/bin/python
```

Check contracts:

```bash
make check-go PYTHON=.venv/bin/python
```

The suite covers closed enums, nullable contexts, UInt64 JSON, binary/JSON boundaries, and Kubernetes DeepCopy.
Actual gRPC tests cover unary dispatch, Detector streaming, UNSUPPORTED followed by EOF, and rejection before a handler.
An invalid outbound Result without an outcome is not sent to clients.
Allocation regressions check early rejection of binary repeated messages, packed values, JSON arrays, and aggregate expansion.
T01 tests the contract layer. A separate [T02](trust.md) suite verifies OCI signatures.
Kernel hooks, CVE protection, durable storage, and production authorization require later stages.
