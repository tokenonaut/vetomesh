# Trace an observation policy

The operator wrote a Binding. The node submitted a signed request. The connection closed before the caller saw a reply. Is it safe to submit again?

Start with the original transaction. The answer depends on which response was lost and what the node recorded. This walkthrough follows the Linux `OBSERVE` profile in the [architecture overview](../architecture.md). It uses the [Binding agent test fixture](../../internal/noderuntime/binding_agent_linux_test.go) with an inert backend.

## Follow the identities

The fixture starts with `MitigationDeployment` named `deploy-one` and Binding `policy/bind-one`. The Binding has resource version `21`. Its Kubernetes generation is 1. The node journal starts at generation 0, controller fence 1 and recovery epoch 0.

| Question | Record to inspect | What to compare |
|---|---|---|
| Which object did the operator write? | [BindingWriteResult](../../internal/operator/binding_writer.go) | Match the Binding UID and resource version. A successful write leaves `activationAuthorized` false. |
| Which instance did the node enroll? | [BindingAgentConfig](../../internal/noderuntime/binding_selection_linux.go) | Compare cluster UID, Node UID, boot ID, Pod UID and container ID. A reused Pod name cannot identify the original workload. |
| What did the signer review? | [BindingOffer](../../internal/noderuntime/binding_agent_linux.go) | Inspect the central selection alongside the local proposal, release digest, workload, budgets and validity window. |
| Which operation reached the broker? | [Grant](../../internal/noderuntime/broker_linux.go) and [journal entry](../../internal/journal/journal.go) | The broker checks the transaction ID, idempotency key and digest of the canonical grant bytes. A changed grant cannot continue the original transaction. |
| Which policy did the broker create? | [Observation journal](../../internal/journal/observation_linux.go) | Look for the policy UID from the create response. The Binding UID identifies a different object. |

## Read the offer and the grant

The [operator](../../internal/operator/README.md) projects approved intent into a `MitigationBinding`. The [node planner](node-planning.md) checks local measurements and the signed native policy. An unknown required capability can stop the flow before an offer exists.

The fixture deliberately gives the central selection and the local proposal different plan and snapshot digests. The selection describes the requested work. The local proposal describes what this node can apply. The independent signer reviews their correspondence.

| Offer field | Where the signer binds it in the activation grant |
|---|---|
| `BindingSelectionDigest` and `BindingResourceVersion` | Same two fields on the grant |
| `LocalPlanDigest` | `Operation.PlanDigest` |
| `BackendSnapshot` | `Operation.TargetSnapshotDigest` |
| `Selection.JournalGeneration` | `Operation.ExpectedGeneration` |
| `Selection.Spec.FencingEpoch` and `Selection.Spec.RecoveryEpoch` | Corresponding epochs on `Operation` |

The broker verifies the signature, enrollment, generation, epochs and time limits. It checks both UTC and time since boot. A retry preserves the original lease. A new boot invalidates the old boot identity.

The [Tetragon adapter](../../internal/adapters/tetragon/observation_linux.go) writes one `TracingPolicyNamespaced` through Kubernetes. It reads the local sensor separately. The sensor socket provides no second policy writer in this profile.

## Diagnose a lost reply

In `TestBindingAgentLostReplyAndJournalReadback`, the agent reports `BROKER_OUTCOME_UNKNOWN` and `SUBMISSION_ATTEMPTED`. The backend has already received one write. Only the test can count that write directly.

On an enrolled node, the primary account can query the transaction with the original signed `execute` request. Keep the request private.

```sh
vetomesh node-runtime binding-status < signed-request.json
```

In the fixture, the journal reopens after a restart. The Binding now has resource version `22` with the same selection. The agent checks history before considering a new submission. Readback returns `HANDLE_VERIFIED_HEARTBEAT_UNKNOWN`. Even a repeated submit returns `READ_ONLY` and leaves the write count at one. A fresh submission against an outdated resource version would fail with `BINDING_VERSION_CHANGED`.

The agent's `dispatch` field describes **this call**. The journal's `CreateDispatch` describes **the original create**. Read the latter together with the transaction state.

| Journal evidence | Interpretation and next check |
|---|---|
| `RECORDED` with original policy UID | Compare the owned object with fresh sensor evidence. A verified handle alone cannot establish an event match. |
| `PENDING` and `NOT_DISPATCHED` | The broker retained evidence that it never sent the create. Independent recovery can consider `abandon-create` after verifying absence. |
| `PENDING` and `POSSIBLY_DISPATCHED` without the original UID | The create outcome remains unresolved. Do not adopt a same-name object, repeat the write or infer non-dispatch from current absence. |
| Legacy entry without `CreateDispatch` | Dispatch is unknown. The entry cannot support `abandon-create`. |

The broker persists `POSSIBLY_DISPATCHED` before sending the Kubernetes request. It rechecks the Binding after that journal sync. If the selection changed, the broker can still stop the write. The conservative journal marker remains even in that case.

In [TestUnknownCreateReceiptCannotAdoptExternalHandle](../../internal/noderuntime/broker_linux_test.go), the backend create reply itself disappears. Both execution and status require reconciliation. Even subsequent absence cannot establish that the request never reached Kubernetes.

## Separate suppression from removal

The [recovery authority](node-runtime.md#independent-recovery) uses a separate signing key and Unix account. Each action answers a different question.

- **Can the old authorization still activate?** `suppress` advances the recovery epoch and fences activation. The installed policy may remain present.
- **Can the original object be removed?** `withdraw` requires separate authorization. The delete uses the original policy UID and a resource-version precondition.
- **Can a pending create be closed without deletion?** `abandon-create` requires durable `NOT_DISPATCHED` evidence, the exact original transaction and digest, and confirmed absence in Kubernetes and the sensor. The operation advances the recovery epoch. The original key remains spent.

Lease expiry ends the guarantee. Confirm actual removal independently. The [vm37 trial](../evidence/observation-owner.md) measured a retry and recovery after an interrupted delete under a local administrative grant. Live activation through the entire signed Binding workflow remains open. The trial establishes no CVE protection.
