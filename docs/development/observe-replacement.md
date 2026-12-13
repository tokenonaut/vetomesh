# Record an observed workload replacement

FR-13 requires evidence that a replacement is actually running the fixed build. This command records one observed replacement in fleet history. The supported profile is one Linux amd64 executable slot in a one-replica Kubernetes Recreate Deployment, on one enrolled node and boot. It uses the direct requested-image and runtime-config profile of [running-component evidence](running-component-evidence.md).

The logical Deployment and the original and successor runtime instances have separate identities. The assessment binds the workload Deployment UID and its original generation plus one to the two owner chains. It records the fleet MitigationDeployment UID, generation, controller epoch and recovery epoch independently. An omitted or changed source, unknown membership, continued overlap, or stale evidence yields HOLD. The evidence applies to one enrolled process and component. It carries no authorization to withdraw a control, transfer protection, modify Kubernetes, or transition the fleet rollout.

## Authorities and credentials

Provision one immutable replacement Scope before acquiring the original. Use independent Ed25519 keys for the vendor, original measurement source, successor measurement source, and operator census verifier. Enroll the two exact immutable platform-image references, measured runtime configuration digests and vendor declarations. The fleet administrator binds the Scope digest and a distinct verifier MAC secret to the exact transition and writer login in PostgreSQL.

Run each component source as an independently managed nonroot reader with empty capability sets. Give it only its exact running-component enrollment, scoped CRI reader and named Kubernetes credentials, and its own measurement key. Place the key and source configuration in an independently protected mount inaccessible to the workload, including when artifact access requires matching the workload UID and GID. The command disables process dumpability before opening the signing key. It checks zero time namespace offsets and uses the original procfs start ticks and a retained pidfd on the enrolled boot. Use an environment in which the source process and credential mount are protected from the subject. Unsupported isolation or an unavailable procfs or cgroup view requires HOLD for that target.

The operator uses a separate read-only Kubernetes credential. Its protected configuration pins the API origin, CA and server public key. Grant GET on the exact Deployment and resolved Node, and LIST on Pods and ReplicaSets in the isolated workload namespace. The source and operator separately resolve their readings to the enrolled API identity. Independently restrict workload and owner-reference authorship in this namespace to the trusted controllers and provisioner. API object owner references are controller data under that trust boundary. Labels only help detect ambiguous orphans and constrain consistency; they cannot prove lineage.

The operator takes bounded, complete namespace lists and follows the exact Deployment and ReplicaSet controller UIDs. It confirms the Deployment generation and Recreate strategy, exact live container and current node/boot. It rejects an original Pod still present in the successor census. Immutable object identity and opaque resource versions are kept as provenance. No resource-version ordering is inferred across kinds. The operator confirms the same scoped census again under the write fence and leaves changes or unavailable reads visible as HOLD.

## Fleet database

Apply the base [fleet schema](../../internal/fleet/postgres.sql) and the [replacement migration](../../internal/fleet/replacement.sql) as the database administrator. The replacement migration uses PostgreSQL pgcrypto for HMAC-SHA256. Add separate enrolled writer and read-only login roles to 'vetomesh_fleet.tenant_logins'. The existing fleet enrollment must supply the pinned generation and epochs.

Use the protected operator configuration to obtain its canonical scope digest.

~~~sh
vetomesh-operator observe-replacement scope-digest --config /etc/vetomesh/replacement/operator.json
~~~

Provision 'vetomesh_fleet.replacement_enrollments' using parameterized administrator SQL. The row contains 'tenant_id', 'deployment_uid', 'transition_uid', the exact 'observer_login', 'scope_digest' and 'verifier_secret'. The verifier secret is 32 independently random raw bytes. Install the identical bytes as the writer-only StorageKeyPath file. Do not put secret values in SQL command lines, logs, receipts, or reader configurations.

Grant each login only its intended interfaces. Replace the illustrative role names with existing designated roles.

~~~sql
GRANT USAGE ON SCHEMA vetomesh_fleet TO replacement_writer, replacement_reader;
GRANT EXECUTE ON FUNCTION vetomesh_fleet.authorized_tenant() TO replacement_writer, replacement_reader;
GRANT SELECT ON vetomesh_fleet.published_replacements TO replacement_writer, replacement_reader;
GRANT EXECUTE ON FUNCTION vetomesh_fleet.record_replacement(text, uuid, uuid, text, text, bigint, bigint, bigint, bytea, bytea, bytea, bytea, bytea) TO replacement_writer;
GRANT EXECUTE ON FUNCTION vetomesh_fleet.publish_replacement(text, uuid, uuid, text, text, bigint, bigint, bigint, bytea, bytea) TO replacement_writer;
~~~

The writer login has no direct table grants. Its database credential alone cannot authorize an append. PostgreSQL verifies the MAC and the exact bound scope, phase, sample, terminal witness, census, and recording window. The verifier takes the same deployment lock used by fleet admission, and the database checks the generation and epochs under that lock. An unpublished stage may survive a lost or late commit acknowledgement. After the first synchronous commit returns successfully, the verifier samples PostgreSQL's clock on the same connection. A sample within the original recording window provides a conservative upper bound on when the first commit was durable. The verifier signs that sample together with the exact evidence and the earlier database recording cut. Only published records appear in the tenant-scoped view. A stale stage cannot become new current evidence on retry.

## Protected configuration and commands

Use the same Scope object in the original source, successor source, operator and public-history configurations. Its identifiers are canonical UUIDs except TenantID, Namespace, Workload and Slot. Workload is the Kubernetes Deployment name. WorkloadGeneration is the original Kubernetes Deployment generation. Generation, ControllerEpoch and RecoveryEpoch refer to the current fleet enrollment. APIKeyDigest is the SHA-256 digest of the pinned TLS server SubjectPublicKeyInfo. ClockSkewMillis bounds the pairwise clock difference among the source, operator and PostgreSQL. A value of zero requires a common recording clock. The verifier checks the database samples against the operator clock and retains the original exclusive source and census cutoffs. The census precedes the database request, so the census lower bound admits a database clock behind the operator by the enrolled skew. VendorScope takes the same JSON fields as the packaged running-component enrollment.

| Scope field | Value |
|---|---|
| TenantID, ClusterUID, DeploymentUID, WorkloadUID, TransitionID | Independent tenant, cluster, fleet deployment, workload deployment and transition IDs |
| Namespace, Workload, Slot, NodeUID, BootID, APIKeyDigest | Exact workload and authenticated node/boot binding |
| Generation, WorkloadGeneration, ControllerEpoch, RecoveryEpoch, ClockSkewMillis | Original workload generation and bounded fleet enrollment |
| VendorScope, VendorKey, CensusKey | Exact advisory and package scope, base64 vendor and operator census public keys |
| Original, Successor | Objects with Reference, ConfigDigest, VendorDigest and a distinct base64 SourceKey |

Source configuration fields are Scope, Phase, ComponentPath, SigningKeyPath and Until. Set Phase to ORIGINAL or SUCCESSOR. ComponentPath points to the exact [root-owned running-component enrollment](running-component-evidence.md), and SigningKeyPath points to that phase's raw 32-byte Ed25519 seed file. Until sets the finite UTC session deadline, within one hour. All source inputs must be reached through protected paths.

The source command writes one signed JSON line for the original or successor live sample. For ORIGINAL, keep the same process running after the first line. It produces a separate signed terminal line after the exact held pidfd reports exit, and binds it to the original sample digest. An interrupted or restarted source cannot reconstruct that terminal claim from a numeric PID.

~~~sh
vetomesh running-component-evidence --config /etc/vetomesh/replacement/original.json
vetomesh running-component-evidence --config /etc/vetomesh/replacement/successor.json
~~~

Capture each line separately through the independently managed transport into a private file. Dispatch the original line to the operator immediately while the workload is still live. The command also accepts the first signed sample line on stdin using '--sample -'. Preserve the exact bytes for retry. The successor source runs independently under its own narrowly scoped credentials and key.

The operator configuration fields are Scope, KubeOrigin, KubeCA, KubeTokenPath, OriginalVendor, SuccessorVendor, CensusSigningKeyPath and StorageKeyPath. KubeCA, OriginalVendor and SuccessorVendor are objects with lower-case 'path' and 'digest' keys. The operator independently verifies the vendor declarations against the pinned reference and config, and verifies the exact live artifact digest. The census signing key is a raw private Ed25519 seed. Access to the writer configuration and verifier key files is reserved to the trusted operator. Set VETOMESH_FLEET_DSN through the service account's protected environment.

~~~sh
vetomesh-operator observe-replacement original --config /etc/vetomesh/replacement/operator.json --sample /run/vetomesh/replacement/original.frame
vetomesh-operator observe-replacement complete --config /etc/vetomesh/replacement/operator.json --sample /run/vetomesh/replacement/successor.frame --terminal /run/vetomesh/replacement/terminal.frame
vetomesh-operator observe-replacement history --config /etc/vetomesh/replacement/history.json
~~~

The protected public-history configuration needs only the canonical Scope and no private credentials aside from the read-only database login. History and exact replay authenticate the stored source envelopes and census publication against independently pinned keys. History includes the original acquisition window of each measurement, the database recording cut, and the observed durable time. An exact retry is historical and cannot refresh either observation. Treat any unavailable or ambiguous fixture, evidence, and controller ancestry as HOLD. The source and operator commands run without issuing Kubernetes writes, changing fleet phases, or authorizing action.
