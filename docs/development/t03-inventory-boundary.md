# T03: Inventory and coverage boundary

T03 uses the Go `internal/inventory` package for the domain boundary and `internal/kubeinventory` for the Kubernetes collection boundary. The release scenario comes from the same Go trust API as T02. Repository documentation and validation tools do not replace evidence from the running system.

## Inputs and trust

- The expected fleet roster comes from independent inventory, not from agent heartbeats. Use cluster UID, node UID, boot ID, and workload pod UID and container ID where applicable. A replacement with the same name is a different target; earlier boot and workload evidence cannot carry over.
- Bind a complete snapshot to its intent revision, digest, observed facts, and observation time. An incomplete list cannot publish a fresh snapshot or extend the freshness of the preceding one. Kubernetes `resourceVersion` is opaque and resource-specific; do not compare it as a number or infer atomicity across separate lists.
- Unknown or stale applicability remains `UNKNOWN`. `NOT_AFFECTED` and `FIXED` require current evidence; `FIXED` requires proof about the build actually running.
- Bind applicability and capability evidence to a snapshot digest that includes relevant build, configuration, and capability facts, not just target IDs. Expected plans bind the scenario and current intent. Do not copy a node-scoped confirmation to a workload without a trusted binding to its identity and plan.
- `inventory.ComputeVerifiedCoverage` consumes `domain.VerifiedBundle` from the Go trust verifier and checks the exact OCI digest and receipt expiry at a caller-supplied trusted evaluation time. Reverify after policy changes. Do not accept caller JSON or re-read mutable OCI files as verified evidence. T02 gives no authority to Stage or Activate, and does not authenticate fleet facts.

## LIST and WATCH

A bounded paginated LIST must finish for one resource and selector. Restart from the initial page if Kubernetes returns HTTP 410; never mix pages from different resource versions or reuse a replacement continuation token. Repeated cursors, invalid metadata, and limits exceeded fail closed. Use stream deadlines and decoder limits in the transport. See the [Kubernetes pagination contract](https://kubernetes.io/docs/reference/using-api/api-concepts/#retrieving-large-results-sets-in-chunks).

Each `RunOnce` cycle starts with a complete LIST and opens WATCH at its exact resource version. A generation becomes live only after WATCH is accepted within the bootstrap deadline. Cycles are serialized; previously opened streams do not update a replacement generation. Match deletions by UID so a delayed event cannot remove a new object with the same name. When a stream stops proving freshness, retain the previous diagnostic snapshot without claiming it is current. Do not equate watch or bookmark activity with a capability observation or agent heartbeat.

## Coverage per scenario and required effect

- `A`: affected expected targets.
- `U`: targets with unknown applicability.
- `E ⊆ A`: targets technically eligible for the requested effect.
- `F ⊆ E`: targets with current confirmation of the exact effect.

Fleet coverage is `|F| / (|A| + |U|)`. Eligible coverage is `|F| / |E|`. A zero denominator yields no result. The control case `A=8, U=2, E=6, F=3` means 30% fleet coverage and 50% eligible coverage; dropping two unknown targets from a partial list must not yield 37.5%.

A target without an agent remains in the expected roster. Membership in `F` requires the same target, scenario, intent, plan, generation, recovery epoch, effect, scope, complete hooks, an observation at most 60 seconds old, and a valid lease or explicitly approved baseline for that scope and effect. Stale or partial evidence cannot increase `F`. `CONTAIN` does not count as `DENY_OPERATION`. Coverage is as-of a point in time and must be recomputed against fresh inputs.

## Open acceptance gates

Offline fixtures cannot close live Kubernetes provenance, the combined roster, authenticated agent receipts, or runtime lifecycle. Use the [lab checklist](t03-kubernetes-lab.md) and [validation specification](../spec/VALIDATION.md) for live acceptance and P0-19/P0-20. Do not claim runtime enforcement from inventory alone.
