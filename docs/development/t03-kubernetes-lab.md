# T03: Kubernetes inventory lab check

This is a read-only collector smoke test for an approved non-production lab. It does not prove runtime enforcement or close P0-19/P0-20.

## Preparation

- Use a separate context, one test namespace, synthetic Pods, and at least two nodes to check completeness. Do not use production kubeconfig or workload data.
- Have the lab operator create the fixtures and grant a dedicated identity only `list/watch` on Pods in the designated namespace and `list/watch` on Nodes. The repository does not grant permissions automatically.
- Verify that the collector cannot read Secrets or unrelated namespaces, use `pods/exec`, or mutate resources. The collector does not need a privileged container or operator credentials.
- Record the tested SHA, Kubernetes version, lab context, and namespace. Do not record tokens, kubeconfig, or Pod contents.

## Entry point

Use `kubeinventory.NewPods(client, origin, namespace)` and `kubeinventory.NewNodes(client, origin)` independently. Supply the HTTPS origin and a trusted client transport that validates TLS and provides only the lab credentials. Use `RunOnce(ctx)` for one complete LIST and bounded WATCH, and `Latest()` for a sampled diagnostic snapshot. The caller owns retry backoff. The collector does not select a kubeconfig or grant permissions. Separate Pod and Node views are not a joined fleet snapshot. Record the exact revision and configuration used; tests with a substituted HTTP endpoint are not a live Kubernetes result.

## Expected results

| Condition | Expected observation |
|---|---|
| Initial LIST spans several pages | No complete snapshot is published early. Pod and Node versions are opaque and independent. |
| A Pod is replaced under the same name | A late delete for the old UID does not remove the replacement. Old agent evidence does not transfer. |
| WATCH fails or its version expires | Previous data becomes stale without refreshing its timestamp. Publish a new generation only after complete reinitialization. Test HTTP 410 both when opening the watch and in its event body. |
| A node or workload has no agent | The Kubernetes object remains visible and the expected target stays in the future joined roster. It cannot count toward confirmed coverage `F` without evidence. |
| Pod-to-Node mapping is ambiguous | Node name does not substitute for Node UID. Without trusted mapping, do not remove the target from the denominator or claim protection. |

Record deterministic transport tests and live results separately. Full [P0-19](../spec/VALIDATION.md) additionally needs one verified policy owner and a collector that authenticates identity; full [P0-20](../spec/VALIDATION.md) needs live bootstrap and heartbeat expiry while preserving the expected roster.
