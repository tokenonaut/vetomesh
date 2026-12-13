# Binding authority ledger

The operator can commit an approved `OBSERVE` and `NODE_RUNTIME` Binding decision for an exact Pod and Node boot. A successful authorization records desired intent, including its original deadline. The Kubernetes writer checks the current PostgreSQL decision before publishing its inert projection. The runtime and node broker need separate qualification and authorization. [Binding writer](../operator/binding-writer.md)

## Set up the database

Use the database administrator to apply `internal/fleet/postgres.sql` on a new fleet database, then apply `internal/bindingauthority/postgres.sql`. Apply only the second script to an existing fleet database. Leave both schemas and functions owned by an administrator credential that the operator never uses for projection. Configure PostgreSQL durability and a trusted UTC clock. Give the CLI distinct credentials for the fleet controller, projector, recovery, and administrative provisioning. [Fleet enrollment](../fleet/README.md)

Route every authority operation to the externally fenced authoritative PostgreSQL primary. Inspection rejects hot standby and recovery servers even when they can read an older authorized decision. Before resuming issuance, recovery, or projection after a database failover, fence the former primary and ensure the new primary contains all acknowledged authority WAL, including decisions, revocations, and epoch changes. Keep authority unavailable while either guarantee is unresolved. A server reporting that it is out of recovery does not prove that the old primary is fenced or acknowledged WAL survived promotion.

Map the controller, future replacement controller, recovery, and projector logins to the tenant in `vetomesh_fleet.tenant_logins`. Register the active controller, generation, and epochs in `vetomesh_fleet.enrollments`. Grant only the applicable binding functions. The following example assumes the named roles already exist.

```sql
GRANT USAGE ON SCHEMA vetomesh_binding TO binding_writer, binding_standby, binding_recovery, binding_projector;
GRANT EXECUTE ON FUNCTION vetomesh_binding.authorize(text,uuid,uuid,bytea,bytea,bytea) TO binding_writer, binding_standby;
GRANT EXECUTE ON FUNCTION vetomesh_binding.revoke(text,uuid,uuid,bigint,bigint) TO binding_recovery;
GRANT EXECUTE ON FUNCTION vetomesh_binding.inspect(text,uuid,uuid,uuid) TO binding_projector;
```

Set `VETOMESH_BINDING_AUTHORITY_DSN` to the appropriate credential for each command. Use authenticated, certificate-verified PostgreSQL transport in a deployment. Enroll the binding scope using the administrator credential.

```bash
vetomesh-operator binding-authority enroll --request enrollment.json
```

The enrollment JSON names `tenantID`, `clusterUID`, `deploymentUID`, `ownerMode`, `recoveryLogin`, and `projectorLogin`. The Deployment UID is the immutable policy owner UID. The existing tenant and fleet deployment enrollment supplies the active controller login and both epoch floors. The database checks that the controller, recovery, and projection logins are distinct and in the enrolled tenant.

## Record, inspect and project a decision

Use the active controller login to authorize a request. Its JSON has `previousRevision`, `issuedAt`, and `approval`. Set `previousRevision` to the exact latest authority revision for the deployment, or `0` before any committed decision. Set `issuedAt` to current UTC at microsecond precision, after the last committed authority timestamp. `approval` is the complete typed `approval.json` object described in the writer documentation. The command keeps `spec.notAfter` as submitted. The database requires fresh qualified target evidence, a complete supported spec, and either confirmed absence or the exact predecessor UID, resource version, and generation. [Approval format](../operator/binding-writer.md#provision-authority-and-credentials)

A channel-bound approval may also carry `channel` with `id`, `sequence`, and `envelopeDigest`. The sequence is a positive canonical unsigned 64-bit decimal string. This provenance is part of the approval digest. Omit the field for a pinned release. An explicit JSON null is invalid. The pinned writer rejects a channel-bound approval. The approved `spec.scenarioDigest` pins the concrete OCI release in either form.

```bash
vetomesh-operator binding-authority authorize --request grant.json
vetomesh-operator binding-authority inspect --tenant tenant-a \
  --cluster-uid "$CLUSTER_UID" --deployment-uid "$DEPLOYMENT_UID" --decision-id "$DECISION_ID"
```

Inspect uses the projector login. Each inspection opens a fresh read-committed snapshot on the primary. The SQL function rejects other isolation levels. It returns `AUTHORIZED`, `REVOKED`, `EXPIRED`, or `UNKNOWN` for the exact decision ID. An absent decision gives `UNKNOWN` without an approval. A tenant or scope mismatch returns an authorization error. `recordedAt`, `originalExpiry`, `revision`, `approvalDigest`, and `specDigest` describe an immutable archive entry. The approval and spec digests are SHA-256 over their validated typed Go JSON encodings prefixed with `vetomesh-binding-approval-v1` or `vetomesh-binding-spec-v1` and a newline respectively. The SQL insertion computes the digests from the request bytes it compares against the archived approval and spec. The projector verifies both digests and the unchanged original deadline against the local validated approval.

The scope has one monotonic revision sequence. New decisions for the same namespace UID, Pod UID, Node UID, and boot supersede prior decisions for that target. Current decisions for different exact targets coexist. The same decision ID can replay only its original request within the tenant. A replay returns historical provenance and its current status, which may be revoked or expired. It never advances the head, changes the UID or original expiry, or restores authority. On an uncertain database commit, retry the identical request with the current enrolled controller credential.

`write-binding` uses the projector login and retains the signed OCI, scoped target, ConfigMap, local ledger, and Kubernetes CAS checks. PostgreSQL must report the exact current grant before the final local trust and expiry checks and the Kubernetes call. Database errors and grants already revoked or expired at that read block dispatch. Revocation after the final grant read can coincide with the local trust read before HTTP dispatch or with an HTTP request already in flight. Either case can materialize an inert Binding. A Kubernetes object or local projection receipt does not convey activation authority. [Binding writer](../operator/binding-writer.md#record-desired-intent)

## Raise the recovery floor or replace the controller

Using the independent recovery login, call `binding-authority revoke --request recovery.json`. Include the three scope fields `tenantID`, `clusterUID`, and `deploymentUID`, plus `previousRecoveryEpoch` and a strictly higher `recoveryEpoch`. This invalidates every earlier decision for the deployment. Recovery still advances the floor if the database clock moves backwards. It cannot grant decisions, rotate the controller, or use the projector entry point.

Using the database administrator, call `binding-authority failover --request failover.json`. Include the same scope fields, `previousControllerEpoch`, a strictly higher `controllerEpoch`, and `controllerLogin` for a different, already tenant-enrolled login. A failover preserves the recovery floor. The old controller can no longer authorize or replay through the writer entry point. Revocation, failover, and issuance serialize on the same enrollment row. Fleet enrollment updates on a binding-enrolled deployment cannot lower its generation or epochs, replace a controller at the same epoch, or assign the controller login to a recovery or projector identity. The writer samples the database clock after obtaining the lock and rejects backdated or expired issues. Keep database time trustworthy between reads. An independently verified node-side lease or suppression mechanism is still required for disconnected operation.

## Verify with disposable PostgreSQL

```bash
bash internal/bindingauthority/check-postgres.sh
```

The test uses pinned PostgreSQL 16.16 over loopback. It checks ordered transactions, role permissions, per-target heads, exact replay, expiry, and a lost COMMIT response. The local harness adds a physical standby and pauses its WAL replay to verify rejection of stale authority. Hosted CI runs the primary ledger suite in a dedicated database on its PostgreSQL service. The Kubernetes projection fixture uses test approvals and an isolated API. These checks cover desired-intent authority and projection only. [Implementation plan](../../docs/spec/IMPLEMENTATION_PLAN.md#t09-cluster-operator-and-fleet-rollout)
