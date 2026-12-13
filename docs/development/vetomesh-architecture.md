# VetoMesh architecture

VetoMesh separates three questions: **Is the release trusted? Does it apply to this target? Is there current evidence of the requested effect?** A valid signature does not establish applicability, applicability is not activation, and activation alone is not confirmed coverage.

Kubernetes is the first target environment and Tetragon the proposed runtime backend. Go is the implementation language. See the [implementation status](implementation.md) for what has actually been checked.

## Installed services and node scope

The external catalog publishes immutable release references and signed channel snapshots. The cluster operator verifies the release, reconciles Kubernetes intent, and can project an independently approved observation Binding. The enrolled Linux broker owns one fixed namespaced observation policy on its selected node. The collector authenticates each producer and issues a receipt after its named destination commits the original event.

The operator can report a proposed change without claiming it was applied. A Kubernetes write acknowledgement, a Tetragon observation on one node and a collector receipt each establish a different fact. The [one-node owner experiment](../evidence/observation-owner.md) measured the first two for one namespaced observation. A missing node observation leaves that node's runtime state unknown.

## Components and boundaries

| Milestone | Component | Boundary |
|---|---|---|
| T01 | Go contracts, SDK, structural scenario checks, and offline CLI | Checks data and its relationships. Grants no activation authority. |
| T02 | Go verification of a pinned OCI digest against independent publisher and validator policy | Checks release identity and integrity within a bounded local revocation window. |
| T03 | Go inventory, applicability, and coverage; read-only Kubernetes LIST/WATCH boundary | Accounts for complete observations. Does not mutate Kubernetes or authenticate all runtime evidence by itself. |
| T04–T05 | [Installed node planner](node-planning.md) | Verifies the selected native observation policy against the signed release, current host, Kubernetes target and two independent enrolled peers. |
| T06–T08 | [Linux broker and recovery](node-runtime.md) | Authenticates separate Unix clients and operation signers. A durable journal fences stale generations and recovery epochs. The vm37 adapter checks the original policy UID and Tetragon sensor. |
| T09 | [Operator](../../internal/operator/README.md) and [external catalog](../../cmd/vetomesh-catalog/README.md) | The operator verifies release selection and live observations. A separately authorized write projects a Kubernetes Binding with its recorded UID. |
| T10/T11 | [Node spool](../../cmd/vetomesh-node-spool/README.md) and [central collector](../../internal/collector/README.md) | Preserve source bytes and stream identity. Node checkpoint advancement requires a receipt from the enrolled destination. |

The [T03 inventory boundary](t03-inventory-boundary.md) defines freshness and coverage requirements. [T03 lab checks](t03-kubernetes-lab.md) distinguish offline and live observations.

## Decision and data flow

Solid edges show implemented interfaces. Dashed edges show integration that still needs separate end-to-end evidence. The central chart packages the catalog, operator and collector. The node CLI has its own provisioning.

```mermaid
flowchart LR
    Catalog["External catalog / PostgreSQL"] -->|signed release selection| Operator
    Intent["MitigationDeployment"] --> Operator["Cluster operator"]
    Approval["Approval ConfigMap and ledger"] --> Operator
    Operator -->|projection| Binding["MitigationBinding"]
    Binding -.-> Plan["Installed node planner"]
    OCI["Pinned OCI release"] --> Operator
    OCI --> Plan
    Readers["Enrolled runtime and capability readers"] --> Plan
    Plan -->|guarded proposal| Broker["Node broker and journal"]
    Recovery["Independent recovery signer"] --> Broker
    Broker -->|one enrolled owner| Policy["TracingPolicyNamespaced"]
    Policy --> Tetragon["Tetragon on the selected node"]
    Broker -->|read version and policy list| Tetragon
    Tetragon -.-> Source["Enrolled observation producer"]
    Source -.-> Spool["Bounded Linux spool"]
    Spool -->|mTLS| Collector["Central collector"]
    Collector -->|commit| Store["Named durable destination"]
```

The operator writes the approved Binding. The broker owns one namespaced Tetragon policy through the Kubernetes API. It reads the sensor separately to check whether the policy is present on the selected node. An administrator provisions the broker's target and primary and recovery authorities. The verified node proposal still needs an operation-specific grant. The collector and release catalog stay outside kernel decision processing. See the [fleet management contract](../spec/CONTROL_PLANE.md) and [plugin contract](../spec/contracts/plugin-api.md).

The opt-in worker profile binds the grant to the selected Node, workload Pod and sensor instance. Admission policies reserve the scope labels for the enrolled Node and workload Pod. The broker verifies the sensor executable and Unix socket for its reads. Sensor replacement requires fresh enrollment and authorization. The recovery path checks the original policy UID and resource version before withdrawal. The worker integration issue (archived issue #152) tracks live replacement and withdrawal evidence.

## Trust boundaries

1. **Release.** An administrator sets trusted policy and repository scope. T02 binds publisher and validator evidence to a pinned OCI digest and a bounded validity period. T03 consumes the Go verification result directly. Release verification grants no Stage or Activate authority.
2. **Inventory.** Independent expected targets are not derived from heartbeats. Use cluster UID, node UID, boot ID, and workload pod UID and container ID where applicable. A replacement or reboot does not inherit evidence. Digest inputs describe observed facts, not only object IDs.
3. **Runtime.** The enrolled broker checks the signed grant, target, scope, original lease and recovery epoch before a write. Fleet coverage additionally requires the exact target, binding, plan and fresh evidence of the requested effect.

## LIST and WATCH

One paginated LIST must complete at a consistent resource version for one resource and selector. Discard partial state after HTTP 410 and restart from the initial page. An older snapshot does not become fresh because a new attempt started. Resource versions are opaque and do not imply atomicity across resources.

WATCH must be initialized for the same resource and selector. Publish a new live view only after complete initialization. Disconnection invalidates freshness; a previous generation cannot mutate the new view. Deletions require the same UID, so an old event cannot delete a replacement with the same name. An event or bookmark does not prove agent presence, build identity, or capabilities. Transport, reconnection, and multi-resource consistency need their own evidence.

## Coverage per scenario and effect

`A` is the group of affected expected targets and `U` the group with unknown applicability. `E ⊆ A` is technically eligible for the requested effect, and `F ⊆ E` has current confirmation of that exact effect. Fleet coverage is `|F| / (|A| + |U|)`; eligible coverage is `|F| / |E|`. A zero denominator yields no result.

An absent heartbeat does not remove a target. `NOT_AFFECTED` and `FIXED` require current evidence; `FIXED` concerns the build actually running. The case `A=8, U=2, E=6, F=3` yields 30% and 50%; a partial list without two unknown targets must not report 37.5%. `CONTAIN` does not count as `DENY_OPERATION`. See [validation](../spec/VALIDATION.md).

## Following milestones

| Stage | Component | Evidence required |
|---|---|---|
| T03 | Kubernetes transport, LIST/WATCH, roster and evidence provenance | Fresh observations and recovery without silent roster loss. |
| T04–T05 | Capabilities and plan validation | Support on the exact build for the requested effect. |
| T06–T08 | Journal, broker, Tetragon adapter, lease, and recovery | Idempotency, partial failures, privileges, and independent recovery. |
| T09 | Cluster Operator and rollout | One owner, desired/observed reconciliation, and rollout limits. |
| T10–T11 | Event identity, WAL, durable collector, and export | Deduplication, visible loss, original facts, and redaction before WAL. |
| T12–T13 | Conformance, benchmarks, and pilot | The [T13 operational handoff](../runbooks/operations.md#t13-pilot-handoff) lists the paired workload trials, collector outage and seven-day provider pilot required for G5. G6 requires repeat evidence for each new build combination. |

The [specification](../spec/README.md), [implementation plan](../spec/IMPLEMENTATION_PLAN.md), and [acceptance criteria](../spec/VALIDATION.md) remain authoritative. This document does not establish that any scenario passed runtime qualification.
