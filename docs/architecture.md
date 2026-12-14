# VetoMesh architecture

VetoMesh connects a signed release to a specific Kubernetes workload. Its Linux `OBSERVE` profile asks Tetragon to record `getpid` calls in one enrolled container. The calls proceed normally. The [CVE scenarios](spec/COVERAGE.md) remain `UNTESTED`.

The diagram shows implemented interfaces. Policy ownership and event delivery were tested in separate trials.

![The operator writes an approved Binding. A separate grant lets the broker manage a Tetragon policy. A different trial delivered a process marker through the node spool to the collector.](assets/architecture.svg)

## Trace a result

| Question | Walkthrough |
| --- | --- |
| The Binding exists. Can the node apply it? | [Policy lifecycle](development/policy-lifecycle.md) follows the approval, transaction and recovery decisions. |
| The sensor saw a match. Why is the collector empty? | [Event delivery](development/event-delivery.md) traces admission, local persistence, replay and receipts. |
| Three targets have current evidence. Why do the percentages differ? | [Fleet coverage](development/coverage-example.md) reconstructs both denominators from a twelve-target test. |

## What runs where

The [central Helm chart](../config/central/README.md) packages the catalog, operator and collector. Administrators enable each service explicitly. The Linux broker and event sources require separate enrollment.

| Boundary | What the administrator provisions | What to verify |
| --- | --- | --- |
| Control plane | Configure release selection, Binding approval and the collector destination. Run the [inventory console](console.md) separately. | The operator needs separate authority to write a Binding. The console displays signed reports and grants no activation authority. |
| Linux host | Enroll the [broker and measurement roles](../config/node-observe/README.md). Provide the selected workload, sensor identity and separate signing authorities. | Check the original policy UID and the selected sensor independently. A Helm release cannot supply this evidence. |
| Data plane | Enroll the [node source](../cmd/vetomesh-node-source/README.md) and its local spool. Give each stream a single writer. | Compare the source cursor, [spool checkpoint](../cmd/vetomesh-node-spool/README.md) and destination receipt. Each records a different stage of delivery. |

The [component map](development/vetomesh-architecture.md) connects these installations to the Go packages. The [target design](spec/SPEC.md#4-architecture) also describes planned services.

## Follow one observation

1. **Select the release.** The [catalog](../cmd/vetomesh-catalog/README.md) indexes immutable OCI releases. The [verifier](../internal/trust/verify.go) checks the pinned digest, publisher signature and independent validator attestation against local trust policy. Both `vetomesh validate` and `vetomesh verify` report `activationAuthorized: false` on success.
2. **Record the target.** The operator reads a `MitigationDeployment` and checks the selected Pod and Node. With [independent approval](evidence/central-installation.md), its [Binding writer](../internal/operator/binding_writer.go) records the desired state in a `MitigationBinding` for that Pod UID and Node boot.
3. **Prepare the local plan.** The [node planner](../internal/planner/node_plan.go) checks current workload and capability measurements. The compiled policy must match the signed bytes exactly. The [Binding agent](../internal/noderuntime/binding_agent_linux.go) pairs that proposal with the exact Binding version for a separate signer to review.
4. **Apply and inspect.** The [privileged broker](../internal/noderuntime/broker_linux.go) checks the signed grant, generation, controller fence, recovery epoch and lease. It journals the request. Its [Tetragon adapter](../internal/adapters/tetragon/observation_linux.go) manages one `TracingPolicyNamespaced` through the Kubernetes API. It uses the sensor socket only to inspect the backend. The [plugin contract](spec/contracts/plugin-api.md) reserves policy changes for the broker.

In the [vm37 trial](evidence/observation-owner.md), independent readers saw the same policy UID across a retry. Tetragon reported monitor-only mode and recorded the selected call. This trial used a local administrative grant. Live activation through the full signed workflow remains open.

## Where the event goes

A buffered tracepoint can carry the name of a policy that has since been replaced. The installed vm37 [node source](../cmd/vetomesh-node-source/README.md) lacks an independent witness tying the event to the original policy UID. It increments `UnprovenPolicy` and [withholds the record](../internal/nodesource/source_linux.go) from the spool.

The [vm34 delivery trial](evidence/one-node-durable-receipt.md) used a process marker from Tetragon’s default sensor. After checking its origin, the source appended the event to a bounded [write-ahead log](../cmd/vetomesh-node-spool/README.md). The [collector](../internal/collector/README.md) authenticated the stream over mutual TLS and issued a receipt after the named file store committed the event.

`MATCHED` records the observation. `RECEIVED_DURABLY` records the storage outcome at that destination. Neither establishes `DENY_RETURNED` or `OPERATION_DENIED`. The catalog and collector stay outside the synchronous kernel decision path.

## When evidence is missing

| Condition | Consequence |
| --- | --- |
| A required capability is `UNKNOWN` | The planner withholds the proposal. The supplied probe can return this result. |
| A Pod is replaced or a Node reboots | The new instance needs fresh enrollment and measurements. |
| The broker reply is lost | Query the original signed transaction. A pending create without its original UID stays unresolved. A retry preserves the deadline. |
| A lease expires | The guarantee expires even if the policy remains loaded. A [recovery signer](development/node-runtime.md) can independently suppress activation and authorize withdrawal of the original object. |
| The collector is offline | The spool retains pending records and retries. A full spool pauses admission. Loss before local persistence is still possible. |

## From one node to a fleet

[Coverage](../internal/inventory/coverage.go) counts targets with current evidence for the exact requested effect. Unknown applicability stays in the fleet denominator. In the [installed Audit assessment](development/implementation.md), one target was eligible and zero had confirmed effect coverage.

The [specification](spec/SPEC.md) also defines denial, containment and code replacement. Each needs its own authorization and evidence. The [release evidence index](evidence/release-index.md) tracks outstanding build qualification, event loss tests and the provider pilot.

See the [detailed architecture](development/vetomesh-architecture.md) for inventory and ownership rules and the [operations guide](runbooks/operations.md) for rollout and retirement.
