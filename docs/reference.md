# Component reference

VetoMesh uses Go for the CLI, services and plugin SDK. Start with the process that owns the state you need to inspect. The full source tree contains more commands than the [binary distribution](releases.md).

## Processes

| Command | Responsibility | Read first |
|---|---|---|
| `vetomesh validate` | Read a scenario and report structural errors | [Quick start](quickstart.md) |
| `vetomesh-console` | Import scoped snapshots and inspect inventory, events and drafts on loopback | [Local console](console.md) |
| `vetomesh-host-report` | Emit unsigned metadata for one assigned Linux host | [Host report](console.md#observe-one-standalone-linux-host) |
| `vetomesh verify` | Check an OCI digest and independent evidence | [Release trust](development/trust.md) |
| `vetomesh-catalog` | Serve versioned policy references and signed channels | [Catalog guide](../cmd/vetomesh-catalog/README.md) |
| `vetomesh-operator` | Observe cluster intent and project approved bindings | [Operator guide](../internal/operator/README.md) |
| `vetomesh node-plan` | Check the selected build and enrolled workload | [Planning](development/node-planning.md) |
| `vetomesh node-runtime` | Run local observation, broker and recovery workflows | [Runtime](development/node-runtime.md) |
| `vetomesh-node-source` | Admit observations from an enrolled source | [Source guide](../cmd/vetomesh-node-source/README.md) |
| `vetomesh-node-spool` | Retain and replay a bounded event stream | [Spool guide](../cmd/vetomesh-node-spool/README.md) |
| `vetomesh-collector` | Authenticate producers and acknowledge a named commit | [Collector guide](../internal/collector/README.md) |

The [central service chart](../config/central/README.md) packages the catalog, operator and collector. Node enrollment and recovery require separate provisioning. See the [operations guide](runbooks/operations.md) for the rollout boundary.

## Contracts

| Interface | Definition |
|---|---|
| Scenario | [JSON Schema](spec/contracts/scenario.schema.json) and [disabled YAML example](spec/contracts/scenario.example.yaml) |
| Kubernetes | [Resource types](../api/kubernetes/v1alpha1) and [CRDs](../config/crd) |
| Plugins | [Lifecycle contract](spec/contracts/plugin-api.md), [extensions](spec/contracts/extension-api.md) and [Go SDK](../pkg/plugin) |
| Wire format | [Protobuf sources](../api/proto) and [generated bindings](../api/gen) |

## What a result means

| Fact | What the evidence establishes |
|---|---|
| `MATCHED` | The observation matched a predicate. |
| `DENY_RETURNED` | A backend reported a denial return. |
| `OPERATION_DENIED` | Separate evidence confirms that the scoped operation was denied before the protected effect. |
| `RECEIVED_DURABLY` | The named destination committed the event at the declared boundary. |

These facts have different evidence requirements. A durable receipt cannot establish a denial. The [validation plan](spec/VALIDATION.md) defines acceptance criteria. The [evidence index](evidence/release-index.md) records available results.
