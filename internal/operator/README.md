# T09-A independent reconciliation model

The [`reconcile-bindings` and `write-binding` commands](binding-writer.md) record approved observation intent in Kubernetes with separate writer credentials, authority inputs, and durable attempt state.

This is an offline planning seam for issue #11 (archived). It accepts a prepared observation for one policy and one stable target instance. It has no client, backend payload, transport, or mutation callback.

- The requested GitOps or API owner must match the single claim in a complete ownership view. A direct policy claim conflicts with the managed path. A name is not an owner UID.
- The target observation must match the exact target identity and target generation and show READY during its half-open observation window. Unknown, negative, future, or stale readiness blocks the plan.
- Confirmed binding absence and present observations are distinct from an unknown or contradictory result. The policy and target scope must match even when absence was observed.
- An absent binding yields PLAN_CREATE. A same-owner binding behind the desired intent yields PLAN_UPDATE. An identical current generation and identity yields UNCHANGED. A newer observed generation, or different content under the same generation, yields no decision. The result retains the observed binding generation for a future compare-and-swap; it is not itself a write precondition or permission.

## Preview a pinned observation release

`vetomesh-operator preview` computes a desired binding for one selected workload and node from a Kubernetes resource export and an independently prepared cluster observation. It requires read access to these files and the catalog. Configure the repository, scenario ID, and trust policy from administrator-controlled settings. Supply the publisher and validator envelopes for the pinned manifest.

```sh
go run ./cmd/vetomesh-operator preview \
  --deployment deployment.json --view cluster-view.json \
  --catalog https://catalog.example.org --scenario-id audit-file-access \
  --repository registry.example.org/security/scenarios \
  --policy trust-policy.json --publisher publisher.json --attestation attestation.json
```

By default the command reads the OCI manifest and layers from the pinned repository over HTTPS. Pass `--layout DIR` to verify a local OCI image layout against the same repository and signatures. Both modes query the catalog by exact scenario ID, repository, and deployment digest. A numeric loopback address also supports plain HTTP for a local catalog.

Use the JSON export of an authorized, namespaced `vetomesh.security.example/v1alpha1` `MitigationDeployment`. Preserve its name, namespace, UID, resource version, generation and spec. For a pinned preview, specify `spec.scenario.pinnedDigest`, cluster UID and namespace selection. The prepared target must satisfy the pool and workload selectors. The signed release must declare an enabled AUDIT scenario with OBSERVE, the requested operation and adaptation scope, and no restart requirement.

The deployment namespace scopes the policy identity. The target namespace identifies the observed workload and must appear explicitly in `spec.targets.namespaces`. In the example below, a deployment in `policies` selects workloads in `apps`. The administrator must have independently authorized that target scope for the tenant before supplying these inputs. The command performs no Kubernetes access review.

The administrator supplies a view like the following. Replace identifiers, labels and times with a single authenticated cluster observation. The target's observation interval covers the entire view. The policy key uses the deployment namespace and UID. This command supports the `NODE_RUNTIME` adaptation scope and a Pod as the selected workload instance. It evaluates labels from that Pod and makes no container-specific claim. The target key joins the cluster UID, node UID, current Linux boot UUID, and Pod UID with slashes. The observed binding must identify the same four components. A replacement Pod or a reboot requires a new scoped binding read. An empty label set is represented by `{}`. Supply `ABSENT` only after a successful scoped binding read.

```json
{
  "tenantID": "team-a",
  "deploymentUID": "deployment-uid",
  "deploymentGeneration": 3,
  "deploymentResourceVersion": "1789",
  "clusterUID": "cluster-uid",
  "nodeUID": "node-uid",
  "bootID": "33333333-3333-4333-8333-333333333333",
  "podUID": "pod-uid",
  "targetScope": "POD",
  "namespace": "apps",
  "pool": "workers",
  "labels": {"app":"api"},
  "target": {
    "ID":"cluster-uid/node-uid/33333333-3333-4333-8333-333333333333/pod-uid", "Generation":2, "Readiness":"READY",
    "ObservedAt":"2026-01-01T10:00:00Z", "ExpiresAt":"2026-01-01T10:01:00Z"
  },
  "ownership": {
    "Policy":"policies/deployment-uid", "Complete":true,
    "Claims":[{"Mode":"GITOPS","UID":"deployment-uid"}]
  },
  "binding": {
    "State":"ABSENT","Policy":"policies/deployment-uid","Target":"cluster-uid/node-uid/33333333-3333-4333-8333-333333333333/pod-uid"
  }
}
```

For `PRESENT`, include `Owner`, `Generation`, `TargetGeneration`, and `Digest` in the binding observation. Use the existing binding's recorded intent digest. The preview computes its desired intent digest over the typed deployment spec in Go JSON encoding. Errors produce a nonzero exit and no plan on stdout.

The JSON result identifies the source as `PREPARED_OBSERVATIONS`. It reports a binding action, the desired generation and release digest. `kubernetesWrite` is `NOT_ATTEMPTED`, `nodeState` is `UNKNOWN`, and `activationAuthorized` is false. The caller establishes the authenticity and collection time of the local export and view.

## Inspect expected workloads before runtime enrollment

`vetomesh-operator expected-roster` reads the declared Pod and container
membership of one administrator-enrolled namespace using separate TLS
clients for Pod and Node LIST and WATCH. A scheduled or unassigned Pod
can appear before the first runtime report. Each member carries its Pod
UID, declared container slot and reason for unresolved runtime identity.

```sh
vetomesh-operator expected-roster \
  --enrollment expected-roster.json --kube-ca ca.pem \
  --pod-list-token pods.token --node-list-token nodes.token
```

Provide a bounded JSON enrollment in an administrator-owned directory.
Set `origin` to the exact HTTPS API origin. Supply the independently
enrolled `tenantID`, `clusterUID` and `namespace`, the positive
`intentRevision` and `trustRevision`, the canonical `sha256:` intent
digest as `intentDigest`, and the RFC3339 `validUntil` cutoff.
Grant the Pod credential LIST and WATCH on Pods in that namespace.
Grant the separate Node credential LIST and WATCH on Nodes. Use the
pinned cluster CA for both readers.

The report names the two original resource versions, evaluated membership
and exclusive validity cutoff. The command rechecks the administrator
inputs after preparing the report. It commits the point-in-time report
at `publishedAt` while confirming both original watches and their cutoff. Standard output
transports that committed sample. A change after the commit can retire
the source while the sample is being delivered. Watch failure, expiry or
changed inputs detected before commit yields an error. `accountingReady`
and `activationAuthorized` remain false. Runtime identity, authenticated
agent heartbeat and measured coverage require their own evidence.

### Compare an approved console snapshot before signing

The Linux operator can compare an unsigned console snapshot with the
original Pod and Node LISTs. Use an administrator-approved report for
one tenant, source, cluster and namespace. This mode contacts the
enrolled Kubernetes API. Obtain permission for the readers and the
inventory scope before using it. The output contains the producer's
inventory. Keep the report and the output private.

```sh
set -e
checked=$(mktemp "$HOME/vetomesh-inventory.XXXXXXXX")
vetomesh-operator expected-roster \
  --enrollment expected-roster.json --kube-ca ca.pem \
  --pod-list-token pods.token --node-list-token nodes.token \
  --console-snapshot approved.json --console-source "$SOURCE_ID" >"$checked"
```

Supply both console options together. Omit `--presence`. The output is
one unsigned v1alpha1 inventory body for an external signer. The default
diagnostic format stays available without the console options.

The comparison requires a complete roster with an explicit entities
array. Include every cluster Node, every Pod in the enrolled namespace
and each declared container slot. Host names must match Node names.
Node UID, boot ID, Pod name, namespace, UID and placement must agree.
Use the slot name as the container name. Preserve the exact qualified
container ID from Kubernetes status. The comparison recognizes regular,
init and ephemeral slots. The original slot projection cannot
independently identify a sidecar. A distinct `SIDECAR` role, a
standalone container, a Linux-only host, a missing slot identity,
deletion in progress or an unresolved placement prevents output.
Use the ordinary roster diagnostic to inspect unresolved members.

The operator retains the source observation time. It bounds expiration
by the source deadline, the original observation plus the roster age
limit and the joined source cutoff. The age limit is currently ten
seconds. The operator rereads inputs and checks both original LIST
lineages under their WATCH guards before committing the output. It
performs transport after committing. Use output only on success.

Sign the exact resulting bytes using the [console producer protocol](../../docs/console.md#receive-signed-reports-while-the-console-runs).
Retain them with the detached signature for retries. A new comparison
may produce a different deadline. Assign a new snapshot ID and revision
for a changed report. The output includes no independent proof of this
comparison. It cannot certify process presence, image contents, software
usage, system ownership, policy effects or agent enrollment. Preserve
source gaps and use separate evidence for these facts.

## Inspect agent presence

On Linux, run `vetomesh-operator agent-presence --config PRESENCE.json` to read one authenticated heartbeat. The reader uses the same protected enrollment format as the [node source](../../cmd/vetomesh-node-source/README.md#report-enrolled-agent-presence). Supply its local listen address and its own server certificate and key. The read accepts connections for up to four seconds, bounds each to one second, and issues a fresh challenge after authentication. A `PRESENT` result names the exact enrolled agent, boot, and spool epoch. It expires within five seconds of the challenge. An unavailable exchange reports `UNAVAILABLE`.

Use `expected-roster --presence PRESENCE.json` alongside the roster's usual options to add a diagnostic for an exact Node UID and boot from its current Kubernetes Node LIST. Missing or expired evidence or a changed presence enrollment leaves each expected member and its reason available. Presence carries no coverage or policy authority.

## Reconcile live deployment intent and observations

`vetomesh-operator reconcile` continuously reads one named `MitigationDeployment` from an authenticated Kubernetes API. The administrator must enroll the cluster API origin, its CA bundle, the read-only credential, and one selected deployment. The cluster must already serve the namespaced `vetomesh.security.example/v1alpha1` custom resource. This repository provides an example [intent reader Role](../../config/rbac/vetomesh-operator-intent-reader.yaml). Set its namespace and resource name, then bind it to the designated service account. The Role grants `get`, `list`, and `watch` on that name. Kubernetes requires the `metadata.name` selector for these name-restricted LIST and WATCH calls. [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

```sh
go run ./cmd/vetomesh-operator reconcile \
  --kube-api https://kubernetes.default.svc \
  --kube-ca /var/run/secrets/kubernetes.io/serviceaccount/ca.crt \
  --kube-token /var/run/secrets/kubernetes.io/serviceaccount/token \
  --namespace policies --name audit-file-access --enrollment enrollment.json \
  --catalog https://catalog.example.org --scenario-id audit-file-access \
  --repository registry.example.org/security/scenarios \
  --policy trust-policy.json --publisher publisher.json --attestation attestation.json
```

The command rereads the token file for each API request. It uses only the supplied CA bundle and sends credentials to the configured HTTPS origin. Restart after changing the origin or CA bundle. As with `preview`, `--layout DIR` selects a local OCI layout. The enrollment and trust inputs use regular files in an administrator-owned directory. If the enrollment file changes or becomes unavailable, preview evidence is withdrawn. Restart with the new enrollment to authorize the changed scope.

```json
{
  "clusterUID": "11111111-1111-4111-8111-111111111111",
  "targetNamespace": "apps",
  "targetNamespaceUID": "22222222-2222-4222-8222-222222222222",
  "podName": "audit-target",
  "tenantID": "team-a",
  "deploymentUID": "33333333-3333-4333-8333-333333333333",
  "ownerMode": "GITOPS"
}
```

An administrator establishes the trusted API origin and CA, verifies the tenant's authorized workload namespace, and enrolls one deployment UID and owner mode. Enrollment declares that this owner has exclusive authority for the policy. Restrict deployment writes to that owner, restrict binding writes to the designated binding controller, and exclude direct backend policy owners for the enrolled policy. The operator reads the live UID, tenant, and owner mode and requires them to match. Workload labels only determine selector matches. The `kube-system` namespace UID identifies the enrolled API's cluster, and the workload namespace UID prevents a replacement namespace from inheriting the grant. Use a dedicated policy namespace because the binding reader lists its entire binding collection. Enrollment grants observation scope. Attesting that a workload ran on a particular Node boot requires separate evidence.

Configure the [observation reader roles](../../config/rbac/vetomesh-operator-observations-reader.yaml) for the enrolled Pod, namespace, and eligible Node names. Apply them separately from the intent reader. The cluster must serve the namespaced `MitigationBinding` resource. The operator reads the Pod reported as Running and Ready, its assigned Node reported as Ready, the Node's reported Linux boot UUID, and that Node's Lease in `kube-node-lease`. The Lease holder and Node owner reference must identify the same Node. The command accepts a duration from one to sixty seconds and requires a present, nonfuture, unexpired `renewTime`. A stored Pod Ready condition can outlive a Node reboot or replacement. The Lease establishes heartbeat freshness for a Node object. Correlating the Pod UID, Node UID, and boot UUID requires independent authenticated observations of that running Pod. This API-only path supports one named Pod and deployments without pool selectors. [Kubernetes Node status](https://kubernetes.io/docs/reference/node/node-status/#heartbeats)

### Correlate existing bindings

Observed binding absence requires completion of a namespaced LIST. The operator requests one object per page, follows the opaque continuation token, and verifies that all pages carry the same collection resource version. A read is bounded by eight seconds, 32 pages, 2 MiB per page, and 16 MiB in total. An API error, missing CRD, broken continuation, or exhausted budget leaves absence unknown. A binding for the enrolled deployment must use a name computed as `vm-` plus the lowercase, unpadded Base32 SHA-256 of `namespace/deploymentUID`, a newline, and `clusterUID/nodeUID/bootID/podUID`. It must have a single controller owner reference to the enrolled deployment, match `spec.deploymentUID` and `spec.node`, and carry `vetomesh.security.example/pod-uid` and `vetomesh.security.example/deployment-generation` annotations. The writer must preserve these annotations and immutable identity under its exclusive authority. [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/#retrieving-large-results-sets-in-chunks)

The target snapshot digest covers the candidate identity, namespace UID, and Pod labels. Pod and Node resource versions are compared across both reads and reported separately. An update that only changes resource versions preserves the digest in a later assessment. For a binding matching the candidate, the operator checks snapshot and intent digests, release compatibility at the observed deployment generation, `OBSERVE`, and `NODE_RUNTIME`. It reports the binding UID, object generation, resource version, and observed binding intent digest. A future writer must separately verify its inputs and enforce compare-and-swap and fencing. Runtime binding diagnostics are outside candidate evidence. A well-formed binding for a replaced Pod or Node boot remains scoped to its original target. The operator rejects uncorrelatable legacy bindings for the enrolled deployment.

### Prepared observation mode

Pass `--view cluster-view.json` instead of `--enrollment` to use the independently prepared view described above. Every deployment update requires a matching prepared observation, including status changes that alter only `resourceVersion`. Both continuous modes read deployment intent from the authenticated API.

The operator watches from the collection's LIST resource version and advances the cursor as it accepts object events and bookmarks. It retries interrupted watches from that cursor, and clears cached intent before relisting after expiration or a contradictory event. A most-recent object GET confirms the UID, generation, resource version and spec after verification and before publishing a ready preview. The watch and GET observe the API at different instants. A subsequent event can supersede an emitted preview. [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes)

## Resolve a signed release channel

The `preview` and `reconcile` commands also accept `spec.scenario.signedChannel` with `id` and `signerPolicyID` in place of `pinnedDigest`. The ID and signer policy must match the administrator's [channel pin](../../cmd/vetomesh-catalog/README.md#signed-release-channels). Set `--repository` and `--scenario-id` independently, and enroll the deployment tenant with `--channel-tenant`. Use an HTTPS catalog origin. Set `--catalog-ca` for a privately issued catalog certificate. Provide the original OCI release trust policy. Channel verification and OCI verification are independent.

Supply both `--publisher` and `--attestation` to use local signed sidecars. Omit both flags to fetch [immutable release evidence](../../cmd/vetomesh-catalog/README.md#immutable-release-evidence) over the configured HTTPS connection. The operator requests the exact scenario, repository, OCI digest and SHA-256 of its own local `--policy` bytes. It verifies the returned signed documents and OCI content under that local policy and fetches the evidence again before publication. After the final fetch and channel checkpoint check, catalog mode rereads the local policy and requires the exact bytes used for verification. When explicit sidecars are configured, this final check also rereads the publisher and attestation files and compares their exact bytes. A successful catalog evidence preview records the immutable OCI digest and `releaseEvidenceId`. A missing, conflicting, expired or untrusted record prevents a ready report. Advancing a channel to a second OCI digest uses its catalog evidence without replacing local sidecars. Updating or revoking trust still requires the administrator's updated policy.

On Linux, explicitly initialize an empty private state directory in an administrator-controlled parent on storage that supports file and directory fsync, atomic rename and advisory locking. Share the same state directory across operator processes that assess the same scopes. Keep it across restarts. Normal reads fail if the state is missing or damaged.

```sh
install -d -m 0700 /var/lib/vetomesh/channel-consumer
vetomesh-operator init-channel-state --channel-state /var/lib/vetomesh/channel-consumer
vetomesh-operator preview --deployment deployment.json --view view.json \
  --catalog https://catalog.example --catalog-ca catalog-ca.pem \
  --channel-tenant tenant-a --channel-policy channel-pins.json \
  --channel-state /var/lib/vetomesh/channel-consumer \
  --repository registry.example/security/scenarios --scenario-id file-observation \
  --policy trust-policy.json --publisher publisher.json --attestation attestation.json
```

The state records the highest verified sequence and exact envelope digest for each tenant, channel, scenario, repository and release policy. A signed withdrawal advances the same sequence floor as an active release after signature, scope and sequence verification. The catalog's explicit unsigned HTTP 410 response for expiry or release removal disables the sequence known when that authenticated lookup started, while preserving any higher acceptance from a concurrent lookup. Retrying that disabled release requires a higher verified sequence. Malformed or untrusted withdrawal documents leave previously accepted sequences intact. An unsigned, expired or untrusted message confers no release selection.

Before publication, the operator fetches the channel again over authenticated HTTPS after the final release evidence read and checks that the exact accepted envelope and pins still match. It prepares the result before the final check of the durable sequence and trusted UTC floor under the state lock. After the lock is released, it checks the exact local trust files, cancellation, and the earliest wall-clock and elapsed-time bounds immediately before writing stdout. A signed report includes the exclusive `validUntil` bounded by the channel, the target observation, and verified release validity. Continuous reconciliation also caps report freshness at ten seconds from the intent confirmation read. Output failures are returned and do not roll back an accepted sequence. A delayed or buffered report can be superseded, so compare its channel sequence and honor `validUntil`. The report retains the original Deployment intent digest and records the resolved OCI digest, channel sequence, envelope digest and expiration separately. An equal-generation observed binding for a different resolved digest blocks a signed-channel report. Prepared inputs with an existing binding at the same generation must provide its `ScenarioDigest`. API-only observations report unknown boot correlation.

The operator relies on trusted UTC and durably rejects a clock reading behind its recorded floor. Keep the system clock synchronized and protect the local volume and catalog database from restoration to older state. After suspected rollback, lost state or unreliable time, suspend channel use until an administrator recovers trusted time and sequence state. The online operator requires fresh authenticated catalog reads and cannot detect newer publications hidden by a stale server before it has seen their sequence. Offline consumers cannot learn about newer releases or revocations without refreshed trusted inputs.

Stdout is a stream of JSON documents, one per line. Each record reports its evidence state. With `--enrollment` alone, `OBSERVATION_CANDIDATE` reports `candidateTarget`, `bootCorrelation: UNKNOWN`, `bindingObservation: PRESENT` or `ABSENT`, the relevant resource versions, heartbeat expiry, target snapshot digest, and binding identity when present. Its source is `KUBERNETES_OBSERVATIONS`. Candidate records omit `target` and `bindingAction`. Binding presence or absence is scoped to the candidate key. The API reads are independent. The operator repeats the target and binding reads after release verification and rejects incompatible observations. A prepared view produces `KUBERNETES_INTENT_PREPARED_OBSERVATIONS` evidence and can produce `PREVIEW_READY` with plan fields. The administrator owns the independent, fresh evidence connecting the Pod instance to the observed Node boot in that view.

For a live Pod-to-boot proof, supply separate administrator-enrolled runtime credentials and the Pod and Node LIST readers. The same intake is available through `qualify-target` and optional flags on `reconcile`. A qualifying read-only reconcile reports `KUBERNETES_ENROLLED_RUNTIME` with the evidence cutoff and provenance for the enrolled Pod and selected container slot. Complete LIST lineage and roster checks stay inside the operator. [Runtime target evidence](runtime-target.md)

The exclusive `validUntil` is bounded by the target observation, heartbeat in live mode, release verification, and ten seconds after the intent confirmation read starts. The command checks for changed and expired inputs every five seconds while the watch is open. Retain the latest record and use it only within its reported evidence scope and validity interval. `PREVIEW_CHECKING`, `PREVIEW_REJECTED`, `INTENT_ABSENT`, `INTENT_UNAVAILABLE`, and `STOPPED` supersede prior evidence. Interrupted watches emit `INTENT_UNAVAILABLE` before reconnection. Stop the loop with SIGINT or SIGTERM.

Both commands produce preview evidence only. Binding and status writes, fleet-wide target discovery, rollout admission, generation compare-and-swap, fencing, recovery, and Tetragon load status remain outside this path.

## Verification

Run the following offline from the repository root:

```sh
go test ./internal/operator ./cmd/vetomesh-operator -count=1
go vet ./internal/operator ./cmd/vetomesh-operator
go test -race ./internal/operator ./cmd/vetomesh-operator -count=1
```

Unit fixtures use inert identities, generations, and a fixed clock. The command tests use a local TLS server as the Kubernetes API and verify the configured credential, LIST/WATCH cursors, scoped reads, stale heartbeat rejection, binding correlation, replacement, and deletion. Runtime protection requires separate evidence.
