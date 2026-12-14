# VetoMesh architecture

VetoMesh separates three questions: **Is the release trusted? Does it apply to this target? Is there current evidence of the requested effect?** A valid signature does not establish applicability, applicability is not activation, and activation alone is not confirmed coverage.

The [architecture overview](../architecture.md) introduces the Kubernetes and Linux `OBSERVE` profile. The Go adapter uses upstream Tetragon. See the [implementation status](implementation.md) for what has actually been checked.

## Installed services and node scope

The external catalog publishes immutable release references and signed channel snapshots. The cluster operator verifies the release, reconciles Kubernetes intent, and can project an independently approved observation Binding. The enrolled Linux broker owns one fixed namespaced observation policy on its selected node. The collector authenticates each producer and issues a receipt after its named destination commits the original event.

The operator can report a proposed change without claiming it was applied. A Kubernetes write acknowledgement, a Tetragon observation on one node and a collector receipt each establish a different fact. The [one-node owner experiment](../evidence/observation-owner.md) measured the first two for one namespaced observation. A missing node observation leaves that node's runtime state unknown.

## Components and boundaries

| Milestone | Component | Boundary |
|---|---|---|
| T01 | [Scenario checks](../../internal/scenario) and [plugin SDK](../../pkg/plugin) | Check data and its relationships. Grant no activation authority. |
| T02 | [OCI verifier](../../internal/trust/verify.go) | Checks release identity and integrity against publisher and validator policy within a bounded local revocation window. |
| T03 | [Inventory and coverage](../../internal/inventory) and [Kubernetes reader](../../internal/kubeinventory) | Account for complete observations. The caller must authenticate runtime evidence. |
| T04–T05 | [Installed node planner](node-planning.md) | Verifies the selected native observation policy against the signed release, current host, Kubernetes target and two independent enrolled peers. |
| T06–T08 | [Linux broker and recovery](node-runtime.md) | Authenticates separate Unix clients and operation signers. A durable journal fences stale generations and recovery epochs. The vm37 adapter checks the original policy UID and Tetragon sensor. |
| T09 | [Operator](../../internal/operator/README.md) and [external catalog](../../cmd/vetomesh-catalog/README.md) | The operator verifies release selection and live observations. A separately authorized write projects a Kubernetes Binding with its recorded UID. |
| T10/T11 | [Node spool](../../cmd/vetomesh-node-spool/README.md) and [central collector](../../internal/collector/README.md) | Preserve admitted bytes and stream identity. Node checkpoint advancement requires a receipt from the enrolled destination. |

The [T03 inventory boundary](t03-inventory-boundary.md) defines freshness and coverage requirements. [T03 lab checks](t03-kubernetes-lab.md) distinguish offline and live observations.

## Decision and data flow

The diagrams trace information across interfaces. Each arrow describes a handoff. The [policy lifecycle](policy-lifecycle.md) uses an inert backend to exercise the signed Binding path. The [vm37 trial](../evidence/observation-owner.md) exercised the real policy owner with a local administrative grant.

### From intent to a policy UID

```mermaid
flowchart TD
    Catalog["Catalog and pinned release"] --> Operator["Cluster operator"]
    Intent["MitigationDeployment"] --> Operator
    Approval["Binding approval and ledger"] --> Operator
    Operator -->|projection| Binding["MitigationBinding"]
    Binding -->|UID and version| Agent["Binding agent"]
    Readers["Runtime and capability evidence"] --> Plan["Broker preparation and local planner"]
    OCI["Pinned release"] --> Plan
    Plan -->|proposal| Agent
    Agent -->|offer| Signer["Independent primary signer"]
    Signer -->|signed request via agent| Broker["Broker execution and journal"]
    Recovery["Separate recovery authority"] -->|recovery request| Broker
    Broker -->|Kubernetes API| Policy["TracingPolicyNamespaced"]
    Policy --> Sensor["Tetragon on selected node"]
    Broker -->|read version and policy list| Sensor
```

The operator writes the approved Binding. The broker owns one namespaced Tetragon policy through the Kubernetes API. It reads the sensor separately to check whether the policy is present on the selected node. An administrator provisions the broker's target and primary and recovery authorities. The verified node proposal still needs an operation-specific grant. The collector and release catalog stay outside kernel decision processing. See the [fleet management contract](../spec/CONTROL_PLANE.md) and [plugin contract](../spec/contracts/plugin-api.md).

The opt-in worker profile binds the grant to the selected Node, workload Pod and sensor instance. Admission policies reserve the scope labels for the enrolled Node and workload Pod. The broker verifies the sensor executable and Unix socket for its reads. Sensor replacement requires fresh enrollment and authorization. The recovery path checks the original policy UID and resource version before withdrawal. The worker integration issue (archived issue #152) tracks live replacement and withdrawal evidence.

### From an export to a checkpoint

The [node source](../../cmd/vetomesh-node-source/README.md) admits selected records. The [spool command](../../cmd/vetomesh-node-spool/README.md) can deliver retained events separately. Only one owner opens a given spool at a time. This diagram follows individual delivery of an admitted marker. The reader can also withhold a record before assigning a sequence.

The [component specification](../spec/SPEC.md#41-components) proposes a gRPC collector. The [installed receiver](../../internal/collector/receiver.go) uses HTTPS with mutual TLS. The file store returns a commit proof. The collector builds the delivery receipt from that proof and the event.

```mermaid
sequenceDiagram
    participant S as Node source
    participant W as Local spool
    participant C as HTTPS collector
    participant D as File store
    S->>S: Check export and independent capture
    S->>S: Persist cursor reservation
    S->>W: Append admitted marker
    W-->>S: Return durable position
    S->>S: Confirm cursor position
    W->>C: Deliver envelope over mTLS
    C->>D: Commit by event identity
    D-->>C: Return commit proof
    C-->>W: Issue delivery receipt
    W->>W: Verify destination and event, then checkpoint
```

The spool participant includes its delivery client. The [vm34 trial](../evidence/one-node-durable-receipt.md) used a default sensor process marker. A buffered vm37 event lacks the independent policy UID witness required for admission. See [event delivery](event-delivery.md) for the failure cases at each write.

## Trust boundaries

1. **Release.** An administrator sets trusted policy and repository scope. T02 binds publisher and validator evidence to a pinned OCI digest and a bounded validity period. T03 consumes the Go verification result directly. Release verification grants no Stage or Activate authority.
2. **Inventory.** Independent expected targets are not derived from heartbeats. Use cluster UID, node UID, boot ID, and workload pod UID and container ID where applicable. A replacement or reboot does not inherit evidence. Digest inputs describe observed facts, not only object IDs.
3. **Runtime.** The enrolled broker checks the signed grant, target, scope, original lease and recovery epoch before a write. Fleet coverage additionally requires the exact target, binding, plan and fresh evidence of the requested effect.

## LIST and WATCH

One paginated LIST must complete at a consistent resource version for one resource and selector. Discard partial state after HTTP 410 and restart from the initial page. An older snapshot does not become fresh because a new attempt started. Resource versions are opaque and do not imply atomicity across resources.

WATCH must be initialized for the same resource and selector. Publish a new live view only after complete initialization. Disconnection invalidates freshness; a previous generation cannot mutate the new view. Deletions require the same UID, so an old event cannot delete a replacement with the same name. An event or bookmark does not prove agent presence, build identity, or capabilities. Transport, reconnection, and multi-resource consistency need their own evidence.

## Coverage per scenario and effect

The [twelve-target walkthrough](coverage-example.md) maps each row to a Go fixture and shows how a replacement, a stale observation or an incomplete roster changes the result.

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
