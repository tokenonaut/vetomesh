# Reconcile authorized MitigationBindings

`vetomesh-operator write-binding` records desired observation intent for an exact Pod and Node boot in a dedicated policy namespace. It supports `OBSERVE` and `NODE_RUNTIME` with a pinned, independently verified local OCI release, one target, no restart, and no dependency bindings. It uses the installable Deployment and Binding CRDs. The read-only `preview` and `reconcile` commands retain their existing permissions. [Binding CRD](../../config/crd/mitigationbinding.md)

## Provision authority and credentials

Use a dedicated writer service account. Apply scoped reader access for the enrolled namespaces, named Pod, Node and Node Lease. The writer also needs a named Deployment `get`, namespaced Binding `list` and `create`, and `get` and `patch` on the derived Binding name. Kubernetes RBAC grants `create` on the namespace collection. Isolate that namespace from other tenants and grant the writer credential only to the operator. Bind the separate authority ConfigMap `get` roles explicitly. Keep authority writes, Binding status, and runtime privileges outside the writer identity. Set `VETOMESH_BINDING_AUTHORITY_DSN` to the read-only projector login, and commit the exact `approval.json` as a current decision using the separate controller credential before requesting projection. [Writer roles](../../config/rbac/vetomesh-operator-binding-writer.yaml) · [Core observation reader roles](../../config/rbac/vetomesh-operator-observations-reader.yaml) · [Binding authority ledger](../bindingauthority/README.md)

Provision two administrator-controlled ConfigMaps in namespaces where tenants and operator writers have no write access. Assign separate rights to the authority that establishes an approved decision and to the authority that advances the current controller and recovery epochs or revokes the decision. Pin their API-assigned UIDs, names, namespaces, and authorization policy ID in the administrator's `write-authorities.json` file. The API's CA, release trust snapshot, target enrollment, and authority pins are administrator settings. A prepared view or an API-only observation candidate cannot substitute for either authority record. [Target enrollment](README.md#reconcile-live-deployment-intent-and-observations)

```json
{
  "approval": {"namespace": "vetomesh-approvals", "name": "audit-target-approval", "uid": "approval-uid-from-kubernetes"},
  "fence": {"namespace": "vetomesh-recovery", "name": "audit-current-fence", "uid": "fence-uid-from-kubernetes"},
  "policyID": "operator-observation"
}
```

The approval ConfigMap has a single `data` entry, `approval.json`. Its JSON fields are `tenantID`, `deploymentUID`, `deploymentGeneration`, `deploymentResourceVersion`, `ownerMode`, `compatibilityID`, `target`, `expected`, and `spec`. The authority must establish exclusive policy ownership, independently verify and retain the evidence that correlates the Pod and Node boot, qualify the exact compatibility profile and scope, and authorize the complete binding spec before publishing the entry. This interface takes the authority's authenticated record as its source for those facts. The operator also checks the named Kubernetes Deployment, namespace, Pod, assigned Node and heartbeat, and validates the selected signed compatibility record against the verified attestation's report digest.

| Approval field | Expected value |
| --- | --- |
| Deployment identity and owner | Exact enrolled tenant, UID, API generation, resource version and owner mode |
| `compatibilityID` | ID of the exact signed `PASSED` compatibility record with the attested report, selected variant and adapter digest |
| `target` | `scope` set to `POD`, `clusterUID`, `namespaceUID`, `podUID`, `nodeUID`, `bootID`, SHA-256 `evidenceDigest`, UTC `observedAt` and `expiresAt` |
| `expected` for create | `{"state":"ABSENT"}` |
| `expected` for update | `{"state":"PRESENT","uid":"…","resourceVersion":"…","generation":2}` with the exact current Binding values |
| `spec` | Complete `MitigationBindingSpec`, including the verified release, approved plan digest, exact intent and target snapshot digests, node identity, budgets, policy and decision reference, epochs, and deadline |

Use `spec.expectedGeneration` equal to `"0"` for create and equal to the existing Binding's `vetomesh.security.example/deployment-generation` value for update. The writer adds that annotation and the independently qualified Pod UID. An update advances the deployment generation and needs a new decision ID. Existing bindings created by another writer or owner require separate review. Use a short independently qualified target interval of at most 60 seconds. The spec deadline is a whole-second UTC timestamp no later than the target, authorization, recovery fence, and verified release deadlines.

The fence ConfigMap has one `data` entry, `fence.json`. The record includes `tenantID`, `deploymentUID`, decimal-string `fencingEpoch` and `recoveryEpoch`, explicit Boolean `revoked`, and UTC `expiresAt`. The controller epoch must be positive. Both epochs must match the approval. Refresh the fence independently as authority changes. The writer requires current, non-revoked evidence and rejects a fence whose expiry is more than 60 seconds ahead.

## Record desired intent once

All invocations for an authoritative writer must share one persistent local Linux state directory on storage that honors exclusive creation and file and directory sync. Give the writer exclusive ownership and mode `0700`. Preserve this state across restarts and recovery. Restoring an older state directory or using multiple independent copies can lose single-attempt history.

```bash
vetomesh-operator write-binding \
  --kube-api "$LAB_API" --kube-ca "$LAB_CA" --kube-token "$BINDING_WRITER_TOKEN_FILE" \
  --namespace policies --name audit --enrollment enrollment.json \
  --write-authorities write-authorities.json --write-state-dir /var/lib/vetomesh/binding-writer \
  --catalog https://catalog.example.org --scenario-id audit-file-access \
  --repository registry.example.org/security/scenarios --layout ./release-layout \
  --policy trust-policy.json --publisher publisher.json --attestation attestation.json
```

The writer checks current database authority and local trust before reserving one attempt per scoped decision ID on durable local storage. Missing authority or a database error at this preflight leaves the decision available for a later valid submission. After reservation, a failed final authority check returns `binding decision reserved but not dispatched` and leaves the decision consumed. Reconcile the current Binding and authority records before issuing a new approval for a consumed decision. Kubernetes creates by deterministic name. Updates atomically test the Binding UID, resource version, and generation before changing the approved spec and writer annotations. Kubernetes owns the status subresource independently.

`CREATED` and `UPDATED` acknowledge that the API response and an authoritative GET agreed on the exact approved Binding and UID. `REPLAYED` requires that durable acknowledgment and the same UID and desired state. An ambiguous response can earn `CONFIRMED` after an authoritative GET finds the exact match. The writer durably pins that UID before reporting it. Later reports for that decision require the pinned UID and preserve the original confirmation kind. A `CONFIRMED` result describes the first accepted match without establishing which UID the request originally created.

An interrupted attempt can confirm its first matching UID on a later invocation. Before using an existing reservation or UID receipt, the writer syncs the file descriptor it read and the state directory. This also applies when another invocation created the receipt first. If either sync fails, the writer returns an error without a favorable result. A missing, conflicting, replaced, or unavailable Binding leaves the decision consumed. A prior reservation with a durable UID remains readable after an upgrade. Prior reservations without a durable UID remain unresolved since an earlier version could have reported a different UID. An approval always retains its original `notAfter`.

`authorityConsistency: PRE_WRITE_RECHECK` describes the publication boundary. Kubernetes atomically compares the Binding being patched. The writer confirms the parent, target, and independent authority ConfigMaps through most-recent API reads. The earlier wall-clock and elapsed-time horizons from both target and Node Lease samples bound dispatch. A regressing Lease renewal stops the attempt. After the final ConfigMap reads and request preparation, the writer checks the exact active decision in PostgreSQL. It rereads local release trust, enrollment, and authority pins after the database check, then rechecks expiry and cancellation immediately before dispatch or replay reporting.

The PostgreSQL ledger serializes authorization and revocation. The final grant read and the Kubernetes mutation are separate operations. Revocation during the local trust read after the grant check, or while the HTTP request is in flight, can leave an inert Kubernetes projection. Persistence of a Binding or a projection receipt does not convey authority. Every projection result reports `activationAuthorized: false`. Runtime enforcement needs an independent node-side check. [Binding authority ledger](../bindingauthority/README.md)

## Run continuous reconciliation

Use `vetomesh-operator reconcile-bindings` with the same enrollment, approval and fence pins, projector login, and durable writer state. Bind the named Deployment reader role to the dedicated writer service account in addition to the binding writer roles. This grants `list` and `watch` with a `metadata.name` field selector for the enrolled Deployment. Keep the namespace and name aligned with the command and enrollment. [Named Deployment reader role](../../config/rbac/vetomesh-operator-intent-reader.yaml)

The example follows a signed channel. The administrator enrolls its tenant, scenario, repository, signer policy, and HTTPS trust roots. Initialize the private channel-state directory with `init-channel-state` once. Preserve that state along with the writer state. Use an independently managed release policy with trusted publisher and validator keys. The command uses archived evidence served by the catalog when both local sidecar flags are omitted. With both flags present, it checks the exact local sidecar bytes. Add `--layout` to verify a local OCI layout. The default fetches the selected OCI digest from the pinned registry repository. [Signed channels and evidence](README.md#resolve-a-signed-release-channel)

```bash
vetomesh-operator reconcile-bindings \
  --kube-api "$LAB_API" --kube-ca "$LAB_CA" --kube-token "$BINDING_WRITER_TOKEN_FILE" \
  --namespace policies --name audit --enrollment enrollment.json \
  --write-authorities write-authorities.json --write-state-dir /var/lib/vetomesh/binding-writer \
  --catalog https://catalog.example.org --catalog-ca catalog-ca.pem \
  --scenario-id audit-file-access --repository registry.example.org/security/scenarios \
  --policy trust-policy.json --channel-policy channel-policy.json --channel-tenant example-tenant \
  --channel-state /var/lib/vetomesh/channel-state
```

For a signed channel, include `channel` in the exact approval committed to the ledger and published in the ConfigMap. It contains `id`, a positive decimal-string `sequence`, and the SHA-256 `envelopeDigest` of the signed channel envelope. Approve the resolved OCI digest in `spec.scenarioDigest` and set `spec.notAfter` no later than the signed channel expiry. A moved or withdrawn channel invalidates an approval for the previous selection. Changing an already recorded binding requires a new Deployment generation and exact approval for the new selection. A pinned Deployment uses `pinnedDigest` and omits the approval's `channel` field.

The operator reconciles the initial Deployment, watch revisions, and periodic samples while the watch is open. It reconnects from the accepted cursor when the requested watch lifetime ends. An early disconnect or a failed reconnect reports degraded reads. The operator confirms the current Deployment through a most-recent API read before using a sample. It relists when the API expires the cursor. Each sample reloads the administrator enrollment, authority pins, and release trust. The token file is read per API request. Rotate the API CA or projector login by restarting the process with the updated configuration. The final authenticated channel read follows the final immutable evidence read. The operator then rechecks the Kubernetes target, parent, fence, and approval, followed by the independent ledger grant and all local trust and enrollment files. It confirms the durable channel sequence after those file reads, then checks expiry and cancellation. The same `PRE_WRITE_RECHECK` boundary applies to continuous projections.

The operator writes newline-delimited JSON condition transitions to stdout. Each record identifies the named Deployment and includes its UID and resource version when available. `WAITING_FOR_TRUSTED_INPUT` means a required current input is missing, unverified, or inactive. `CONFLICT` reports incompatible ownership, binding revision, or approved release selection. A Kubernetes HTTP 409 or 422 reports `CONFLICT` with `kubernetesWrite: REJECTED` even if the follow-up read finds the exact approved Binding or is unavailable. The operator durably records the first matching UID it observes. A later reconciliation can confirm that UID independently. `DEGRADED_READ` reports unavailable intent or admission reads. `COMMIT_UNCERTAIN` leaves the decision consumed and allows later authoritative confirmation without retransmission. The durable reservation survives a rejected request. A later process can confirm a matching binding or report the consumed decision as unresolved. `RECORDED_DESIRED_INTENT` includes the confirmed binding UID and original deadline. All conditions have `activationAuthorized: false` and `nodeState: UNKNOWN`. Condition records describe observations at the recorded time. The operator reports them on stdout and leaves the Kubernetes status subresources to their owners.

## Approve a process-held runtime observation

To require live Pod-to-boot qualification, add the runtime flags from [Enrolled runtime evidence](runtime-target.md) to `reconcile-bindings`. Keep the Kubernetes Pod and Node LIST reader credentials separate from the writer. The normal writer service account still uses only the existing read and inert Binding permissions. The guarded conditions report `qualification: ENROLLED_RUNTIME`. The mode that consumes externally issued target evidence reports `qualification: EXTERNAL_APPROVAL`.

The Kubernetes API CA and reader tokens can use kubelet projected files. The named-object client and both LIST readers use the same pinned CA bytes. A change to a pinned credential retires the running guarded installation. Restart the operator with the new credentials and the same durable writer journal before acquiring another proof.

The approval and recovery actors retain their existing permissions. Create the pinned approval ConfigMap before starting the process. Its `approval.json` value can initially be an unusable placeholder. Keep its assigned UID when publishing the actual approval. The independent recovery actor provides a current, non-revoked fence. Provision the approval actor as a separate controller in the authoritative PostgreSQL ledger.

1. The operator emits `WAITING_FOR_RUNTIME`. The enrolled runtime peer measures the selected container after the challenge's `notBefore` and supplies one fresh VMR2 frame over mTLS.
2. The operator holds the resulting guard and emits `WAITING_FOR_APPROVAL`. The record includes the Deployment UID, generation and resource version, verified release digest and any channel selection. Its `approvalInput` contains the exact `target` (including digest and original times), `expected` predecessor, `expectedGeneration`, `intentDigest`, `targetSnapshotDigest`, `ownerMode`, authorization policy, current epochs, and `maxNotAfter`.
3. The independent controller establishes the complete approved spec, verifies the compatibility record, and supplies its own authorization decision. Copy the exact offered target and predecessor into that approval. Set the approved whole-second `spec.notAfter` at or before `maxNotAfter`. Commit that approval through `binding-authority authorize` with the controller credential. Publish the exact same approval to the pinned ConfigMap. Finish both operations while the original offer remains current.

The offer expires within the original watch, runtime frame, Node Lease, enrollment, and release bounds. The source protocol and clock bounds typically leave only seconds for receipt and authorization. Keep the producer and approval actor ready before the challenge. An expired offer requires a new acquisition and independent approval. The digest changes on each acquisition, and an earlier report cannot recreate the guard. If the ConfigMap never matches the offer, the operator reports `binding_approval_window_expired`. If it matches and the independent ledger grant remains unavailable, the operator reports `binding_ledger_grant_unavailable_before_expiry`. The writer performs only reads while waiting.

Before reserving a guarded decision, the writer finishes the final remote release and channel reads. It rechecks the exact parent, selected target and scoped Binding, then the pinned approval, recovery fence and exact ledger grant. It rereads local runtime enrollment and release trust before the durable channel checkpoint. The final dispatch repeats the runtime target and authority checks and samples both the process-held guard and deadline immediately before the request. The Kubernetes request still has the same-object compare-and-swap boundary. A revocation after its final check can overlap the request, which records inert intent under `PRE_WRITE_RECHECK`.

A lost API response uses the existing authoritative GET and durable UID confirmation. The live guard expires with its process or source window. A guarded restart can observe that a Binding for the same desired generation exists. It does not retransmit the earlier decision or restore that proof. Preserve the journal for recovery and inspect its known UID alongside current Kubernetes and ledger state before issuing a new decision.
