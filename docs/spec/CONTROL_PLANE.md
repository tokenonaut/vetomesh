# VetoMesh fleet management and resource contract

**Version:** 0.1.0. **Date:** 2026-12-03. **Status:** proposed API; no installable CRDs are implied.

This document supplements SPEC.md. It defines required resource semantics. Concrete OpenAPI schemas and generated Go types are implementation work.

## 1. Sources of truth

| Data | Owner | Rule |
|---|---|---|
| ScenarioBundle and payload | OCI registry, by digest | Published versions are immutable. |
| Trust roots and signer policy | Security administrator | The bundle cannot change them. |
| MitigationDeployment intent | GitOps in default mode | The fleet UI proposes changes to that source. |
| MitigationBinding | Cluster Operator | Only a derived plan from authorized intent. |
| Observed backend state | Node Agent via broker | Inspect the running backend. |
| Emergency suppression | Independent recovery authority | Takes precedence over old intent and local restore. |
| Events | Native envelope and durable storage | Export mapping preserves original identity and verdict. |

PostgreSQL stores catalog records, indexes, rollout state, and audit history. Its cache does not replace observed node state. API-owned intent is a separate installation mode. One object cannot have both an API writer and a GitOps owner. Ownership changes require explicit handover.

## 2. MitigationDeployment

This resource belongs to a tenant namespace. Cluster-wide deployments require separate permission.

| Field group | Required semantics |
|---|---|
| Identity | Kubernetes UID, tenant ID, generation, owner mode |
| Scenario reference | Exactly one pinned digest or trusted signed channel |
| Target selector | Authorized cluster, pool, namespace, and workload selectors |
| Security requirement | Required effect, protected operation, scope, and constraints |
| Restart policy | Whether restart is allowed, allowed actions, and execution window |
| Rollout | Audit/canary policy, waves, stop conditions, and max unavailable |
| Failure policy | Lease, offline baseline reference, expiry behavior, and recovery profile |
| Admission policy | Required evidence, signer identities, and compatibility profiles |
| Retirement policy | Confirm the permanent fix and remove the temporary restriction |

A label selector expresses intent. The operator resolves it to instance UIDs and saves the target snapshot digest. Target roster changes create a new snapshot.

A replacement Pod does not inherit protection by name. User labels are not a trust boundary. Tenants cannot remove mandatory node policy by relabeling their workloads.

## 3. MitigationBinding

A binding connects an authorized plan, a specific node boot, and target instances. A composite scenario creates several bindings with a dependency DAG.

| Section | Contents |
|---|---|
| Desired | Deployment UID, intent digest, target snapshot digest, scenario digest, variant and adapter digests |
| Authorization | Trusted decision reference, scope, not-after, fencing epoch, recovery epoch |
| Execution | Plan digest, generation CAS, required effect, restart constraint, budgets |
| Observed | Backend build, active handles, observed generation, boot ID, effective effect |
| Freshness | Observation time, monotonic lease state, snapshot expiration |
| Result | Conditions, route gaps, incompatibility reasons, rollback state, receipt references |

Binding creation is not activation. Successful attachment is not complete coverage. A target enters F only after verification of every required part. Conditions have reason codes and observation times. Do not silently substitute a stale success for unknown state.

## 4. NodeCapability and PluginRegistration

NodeCapability is an access-controlled environment snapshot. It records node and boot identity, kernel fingerprint, architecture, BTF, LSM chain, hooks, runtime, CNI, and backend builds.

PluginRegistration binds the plugin image digest to ABI version, interfaces, scopes, and an authorized privilege profile. Registration and production activation require separate administrator approval. A new plugin digest does not inherit old evidence. Backward compatibility requires a conformance claim and tests.

Keep specific `UNSUPPORTED` reasons for absent BPF LSM, unknown BTF, incompatible hooks, and missing permission.

## 5. Release channels

Use pinned digests for fixed rollouts. Signed channels can authorize automatic retrieval of newly validated scenarios. A channel carries a sequence, bundle digest, release policy ID, publication time, and expiration, signed by an authorized publisher. The node still receives the final digest.

New releases pass normal gates. The channel cannot replace same-digest content or expand approved scope. Reject channel replay and rollback; an old signed index is not a new release. Supply an independently expiring signed snapshot for air-gapped use.

An authorized product rollback creates a new generation and may select an older verified payload. It does not reduce release sequence or recovery epoch.

## 6. Roles and permissions

| Role | Authorized action | Prohibited expansion |
|---|---|---|
| Researcher | Prepare candidate and test plan | Production activation or trust changes |
| Validator | Run lab checks and sign evidence | Unilateral production scope changes |
| Publisher | Publish signed release | Modify consumer trust roots |
| Tenant operator | Select allowed profile for own workloads | Node-wide privileges or other namespaces |
| Security administrator | Approve trust and privilege profiles | Undetectably replace audit history |
| Cluster Operator | Generate derived bindings | Change the approved guarantee or production signer |
| Node identity | Read own bindings and update own status | Act for a different node UID |
| Responder | Execute a preauthorized typed action | Arbitrary shell, RBAC edit, or generic API proxy |
| Recovery authority | Revoke digest and increase suppression epoch | Restore a suppressed generation without renewed authorization |

Do not give plugins long-lived cloud credentials. Grant network and Kubernetes permissions per interface and scope.

## 7. High availability and reconciliation

Failover issues a higher controller fencing epoch. The broker rejects older leaders. Reconciliation compares intent, the transaction journal, and observed backend state. RPC timeout alone does not justify deleting an object.

The local journal holds idempotency records, owned handles, generations, epochs, and known baseline. The agent resolves uncertain crash outcomes via Status. Verify persisted state before issuing a new receipt. Tetragon restoration also obeys recovery gating; otherwise mark continuity `UNSUPPORTED`.

## 8. Telemetry and data

The native envelope preserves identity, generation, effect, and evidence quality. Workload fields do not apply to host processes; never invent a Pod UID. Deduplicate deliveries with a stable event ID. Incident correlation uses a separate incident ID and does not erase original records.

Do not collect file contents, request bodies, tokens, or complete process environments by default. Allowlist specific fields. Redact before writing even to local WAL. Tenant policy controls retention, permitted destinations, and access to raw evidence. Delivery credentials grant no Kubernetes Secret access.

Use mTLS for transport and encryption plus separately scoped access keys for storage and backups. Delete under the retention policy. Public evidence includes build identifiers, results, and inspectable invariants without operational attack material or user secrets.

## 9. Administrative views

The first version can use CLI and API without a web UI. Required views:

1. Scenario catalog: applicability, maturity, localValidation, sources.
2. Plan preview: targets, effect, restart, permissions, impact, gaps.
3. Rollout: wave, desired and observed generation, errors, rollback.
4. Coverage: absolute A/U/E/F, both ratios, lost intervals.
5. Incident: facts, lineage, delivery gaps, response verification.
6. Recovery: suppression epoch, revoked digests, recovery outcome.

Preview performs no mutation. Activation requires authorized intent. Errors identify the exact failed check.
