# Fleet rollout decisions

An enrolled trusted controller can use `fleet.Store.Advance` to assess one deployment generation and record its requested rollout state. This API computes and journals decisions. It grants no lifecycle authority. `vetomesh-operator rollout-history` provides a tenant-scoped read interface.

## Evidence boundary

The [replacement assessment](../../docs/development/observe-replacement.md) records the original executable, its exit, and the sole fixed successor for one enrolled Recreate Deployment. Its history is independent of rollout state.

The caller supplies an independently collected, complete `inventory.SnapshotInput`, a pinned `fleet.TargetDigest`, exact Registry B combination assignments, and authenticated applicability, capability, operation, and health records. Verify their provenance before calling this internal writer. Each combination carries the digest of its complete authenticated Registry B profile. The controller supplies that digest from the qualified profile, including dimensions such as backend build, BTF, image and adapter. The four display dimensions alone cannot identify a profile. `inventory.ComputeVerifiedCoverage` verifies the match against an in-process T02 release receipt and accounts for the exact effect. Coverage expectations bind the rollout intent revision and recovery epoch. Inventory checks the binding generation independently for each operation. Health findings also bind the profile digest, enrolled controller epoch, snapshot source digest and runtime identity. Evidence windows are exclusive at expiry. Lookups of part of the roster, expired inputs, and diagnostic Kubernetes `OBSERVATION_CANDIDATE` records cannot qualify targets. Missing runtime identity and missing or stale health remain unknown. No CLI accepts rollout evidence as an arbitrary JSON write request.

The target digest binds all expected runtime identities and combination assignments. Rosters and rollout policy remain pinned across one desired generation. A different or reduced membership set cannot complete retirement in that generation. Replacing or decommissioning a member requires a separately verified lifecycle lineage before rollout can carry progress between rosters. That lineage is outside this API.

A new generation requires a current roster and verified release at its first assessment. Their original validity bounds apply through the append, including a first HOLD. A later stale assessment can record a HOLD without establishing a new generation. Invalid or conflicting operation evidence preserves a coverage gap and blocks selection. A missing operation alone can qualify a healthy target before selection. Retirement verifies the independently classified fixed running build.

## Record an enrolled OBSERVE assessment

On Linux, use the authorized fleet writer login to assess one fixed namespace cohort.

```sh
vetomesh-operator assess-observe-fleet \
  --config /etc/vetomesh/fleet-observe.json \
  --request-id 4e82176f-fa84-41f0-9c44-e8d04fb26ab2 --previous-revision 0
```

Set `VETOMESH_FLEET_WRITER_DSN` to the dedicated writer login. Give the CLI a private administrator enrollment using the same Linux input ownership rules as [agent presence](../../cmd/vetomesh-node-source/README.md#report-enrolled-agent-presence). The enrollment has these fields.

| Field | Enrolled value |
|---|---|
| `version` | `v1alpha1` |
| `tenantID`, `clusterUID`, `deploymentUID`, `deploymentName`, `generation`, `controllerEpoch`, `recoveryEpoch` | Fixed fleet journal scope and named MitigationDeployment |
| `intentDigest`, `trustRevision`, `namespace`, `kubeOrigin` | Exact intent digest, positive trust revision, isolated cohort namespace, and pinned HTTPS Kubernetes API origin |
| `release` | `layout`, `repository`, and `digest` for the local immutable OCI release |
| `trustPolicy`, `publisher`, `attestation`, `kubeCA`, `cohort` | Objects with a protected absolute `path` and a `digest` of the exact file bytes as `sha256:` plus lowercase hex |
| `podTokenPath`, `nodeTokenPath`, `deploymentTokenPath` | Three distinct token files for namespace Pod LIST/WATCH, cluster Node LIST/WATCH, and GET of the exact named MitigationDeployment |
| `cohortAuthorityID`, `cohortPublicKey`, `cohortSignature` | Independent eligibility authority, base64 Ed25519 public key, and base64 signature over `vetomesh-observe-fleet-cohort-v1` followed by a NUL and the exact cohort file bytes |
| `targetDigest` | `fleet.TargetDigest` over the expected workload keys and exact assignments |
| `presence` | Optional list of pinned presence files. Each carries `path` and `digest` and enrolls one node, boot, agent and spool epoch. |

The signed cohort file carries `authorityID`, `tenantID`, `clusterUID`, `deploymentUID`, `generation`, `intentDigest`, `releaseDigest`, `compatibilityID`, `observedAt`, `validUntil`, and `targets`. Each target has `nodeUID`, `bootID`, `podUID`, `slot`, full `containerID`, `applicabilityProof`, and `planDigest`. The authority independently qualifies every declared workload slot in the isolated namespace against the selected attested Registry B record. Its signing key is separate from the release publisher and validator. The operator verifies the release and derives the combination from the selected signed compatibility record and its attested test report. The profile digest covers the exact compatibility record bytes in the verified scenario. The display dimensions are kernel release, architecture, runtime name and version, and CNI name and version. The latter pairs are joined with `@`.

### Publish the initial Audit status

Apply the [Audit authority extension](../bindingauthority/audit_status.sql) after the fleet and binding authority schemas. Grant `EXECUTE` on `vetomesh_binding.authorize_audit(text,uuid,uuid,uuid,jsonb)` to the enrolled controller login and on `vetomesh_binding.current_audit(text,uuid,uuid,uuid)` to the enrolled projector login. Use the existing tenant and binding enrollment. Scope a separate Kubernetes principal with the [named status writer Role](../../config/rbac/vetomesh-operator-audit-status.yaml) for the enrolled Deployment.

The enrolled controller uses its own `VETOMESH_BINDING_AUTHORITY_DSN` to submit `vetomesh-operator binding-authority authorize-audit --request APPROVAL.json`. Supply `tenantID`, `clusterUID`, `deploymentUID`, `decisionID`, `namespace`, `name`, `ownerMode`, `resourceVersion`, `generation`, `controllerEpoch`, `recoveryEpoch`, `intentDigest`, `releaseDigest`, `cohortDigest`, `enrollmentDigest` and `expiresAt`. The enrollment digest covers the exact fleet configuration file bytes. Set the expiry to a UTC timestamp within 60 seconds of authorization. The authority records issuance with synchronous commit. A new approval supersedes the earlier one for that Deployment. Recovery and controller epoch changes invalidate the earlier approval.

Run the writer with the read-only projector login in `VETOMESH_BINDING_AUTHORITY_DSN` and the distinct named status token. Inspection uses a fresh read-committed snapshot on the authoritative PostgreSQL primary.

```sh
vetomesh-operator publish-observe-audit --config /etc/vetomesh/fleet-observe.json \
  --decision-id 4e82176f-fa84-41f0-9c44-e8d04fb26ab2 --status-token /run/secrets/audit-status/token
```

The status writer requires the exact named Deployment, UID, original resource version and generation for an initial transition. Its patch sets only `status.phase` and `status.observedGeneration`. A retry can complete an earlier request that never reached the API, or confirm the same generation already in Audit. A current authorization and the same exact intent are required in both cases. Authority is checked before dispatch. PostgreSQL and Kubernetes are separate commit boundaries, so revocation can overlap an in-flight inert status write. The resulting status records the phase only. After publication, run `assess-observe-fleet` with its separate enrolled fleet writer login.

The named MitigationDeployment must report its enrolled generation in Audit and request the pinned signed release, operation, and OBSERVE scope. `intentDigest` is the SHA-256 digest of the typed MitigationDeployment spec encoded as JSON. Enroll one cluster and one isolated namespace with no pool selector. The workload selector can cover the entire namespace or require the same `vetomesh-observe` value on every enrolled Pod. The operator reads the Deployment at acquisition and rechecks its exact resource version and intent at journal admission.

The operator corroborates every member against the authenticated Pod and Node LISTs. An absent container hint leaves the authority's original eligible member available during startup. A conflicting container, node, boot, or roster prevents a new journal entry. Presence comes from the authenticated agent connection. An idle online agent leaves the member eligible with missing operation evidence. Agent silence or expiry leaves the same member eligible and offline. This assessment supplies no exact workload operation and its confirmed coverage count is zero.

The journal archives the original source windows and evaluates them at its PostgreSQL recording boundary. It checks the exclusive cutoff using database time and also rechecks the original presence reader's elapsed-time deadline before assessment and again after the final database clock read. If presence expires across either boundary, the operator rolls back the staged entry and re-evaluates the same original input. A reader-expired proof retains its original window in the archive and contributes no online state. The stored evaluation and recording timestamps describe that historical decision. The commit and response can arrive later. Successful assessments return `RECORDED`. Repeating the same protected enrollment, request ID, and previous revision returns the immutable stored record as `HISTORICAL_REPLAY`, including a concurrent retry whose first commit occurred while it waited for the writer lock. Read the history through `rollout-history` or `coverage` with a separate enrolled reader login.

## Decisions

- **Audit** evaluates all enrolled members. An observation-only release remains in Audit. A qualified enforcement release can select one deterministic canary per declared Registry B profile after a stable audit interval.
- **Canary** requires current health and exact-effect coverage for selected members before starting a wave. A fresh authenticated regression rejects the canary, even if the same member is offline. The decision retains both findings.
- **Enforcing** is a proposed rollout phase. Each wave retains the canaries and grows the required target set to the declared percentage. All selected members must qualify before the next wave. Missing or stale evidence resets the stability interval. A fresh wave regression is recorded as Degraded before any retirement transition. `Complete` requires a stable full wave and is cleared by later unqualified evidence or expired continuity.
- **Retiring** requires an explicit request and a still-current complete rollout. Each pinned member must currently be healthy with verified protection or independently verified to be running a fixed build before entry. Every pinned member must have verified evidence of the actually running fixed build before a Retired decision. Offline, conflicting, or regression evidence remains visible and blocks retirement.

The caller owns approved schedule and compatibility policy. The journal stores the exact intervals and wave percentages it applies. It records declared members even when there is a gap and uses a zero unavailable-member budget for progression. Evidence freshness and qualification are separate from the proposed changes.

## PostgreSQL and query

Apply [postgres.sql](postgres.sql) as the database administrator. Provision each login as a separate non-owner without `BYPASSRLS`, administrative privileges, or membership in other tenant roles. This example assumes the reader and controller login roles already exist.

```sql
INSERT INTO vetomesh_fleet.tenant_logins (login_role, tenant_id)
SELECT oid, 'tenant-a' FROM pg_catalog.pg_roles WHERE rolname IN ('fleet_reader_a', 'fleet_writer_a');

GRANT USAGE ON SCHEMA vetomesh_fleet TO fleet_reader_a, fleet_writer_a;
GRANT EXECUTE ON FUNCTION vetomesh_fleet.authorized_tenant() TO fleet_reader_a, fleet_writer_a;
GRANT SELECT ON vetomesh_fleet.decisions TO fleet_reader_a, fleet_writer_a;
GRANT EXECUTE ON FUNCTION vetomesh_fleet.append_decision(text,uuid,uuid,bigint,bigint,bigint,bigint,text,jsonb,jsonb,bigint)
  TO fleet_writer_a;
INSERT INTO vetomesh_fleet.enrollments
SELECT 'tenant-a', '70000000-0000-4000-8000-000000000001', oid, 1, 7, 3
FROM pg_catalog.pg_roles WHERE rolname = 'fleet_writer_a';
```

The administrator controls the desired generation, controller epoch, controller login and recovery epoch for each enrolled deployment. The append function locks the login mapping and deployment enrollment and checks the pool's expected tenant, enrolled controller identity, generation and epochs. Use distinct database logins when handing control to another writer. Journal revisions use compare-and-swap. Writers have no table mutation grants. The enrolled writer is a trusted controller identity and is responsible for submitting verified inputs. Keep its credentials separate from the read-only CLI login. Row-level security binds each login to its tenant. Remove login enrollments before deleting or replacing roles.

Each accepted record persists the snapshot, decision, request ID and SHA-256 digest of the typed request JSON. Submit the same request ID and identical input fields after an uncertain commit. Exact replay returns the persisted decision without refreshing its evidence or checking the new head. A changed request under the same ID conflicts. New assessments require the expected revision and epochs. The evaluation's whole-millisecond timestamp must reach the previous recording time at its full precision. The new recording must also reach the evaluation and preserve recording order, including after a generation change. An advance or a HOLD that retains `Complete` requires unexpired evidence at recording time. Use PostgreSQL fsync and verified TLS for network database connections.

Set `VETOMESH_FLEET_DSN` to the read-only login's connection string and run:

```sh
go run ./cmd/vetomesh-operator rollout-history \
  --deployment-uid 70000000-0000-4000-8000-000000000001 --after 0 --limit 16
```

The response contains the decision records in ascending revision order. Use the last returned revision as `--after` when paging. A scoped database query can also read `snapshot` from `vetomesh_fleet.decisions` to inspect the submitted evidence and policy.

## Historical coverage

Use the same read-only login and set `--tenant` to its administrator-enrolled tenant. The command checks the enrollment and reads one PostgreSQL snapshot under tenant row-level security. This query selects revisions 1 through 16 for an exact deployment UID and effect. The range is `(after, through]` and can span up to 32 revisions. Use the previous `--through` as the next `--after`.

```sh
go run ./cmd/vetomesh-operator coverage --tenant tenant-a \
  --deployment-uid 70000000-0000-4000-8000-000000000001 \
  --effect OBSERVE --after 0 --through 16
```

`samples` reports the individual evaluation and recording times, roster identity, generation and epochs. Matching samples report ordered target sets and absolute counts for affected (`A`), unknown (`U`), eligible (`E`), and freshly confirmed at the evaluation (`F`). `fleetRatio` reports `F/(A+U)` and `eligibleRatio` reports `F/E` as exact numerator and denominator. Ratios are `null` at a zero denominator. Missing applicability and offline members remain visible. `memberGaps` preserves the recorded target-level reasons. A revision for another effect has state `SCOPE_EFFECT_MISMATCH` and supplies no counts for the requested effect.

The reader checks the archived request digest and complete pinned roster, then recalculates the point using the shared inventory rules and compares the recorded member qualifications. Operation evidence expires at the earliest of its observation expiry, the 60-second observation age limit, and its authorization expiry. That cutoff is exclusive. A `RECORDED_SNAPSHOT` requires a stored evidence deadline strictly after evaluation. `RECONSTRUCTED_SNAPSHOT` means a legacy point retained enough information to reproduce its counts at evaluation time without a stored independent freshness bound. A stale roster produces `STALE_ROSTER`. A point evaluated at or after its stored deadline, or an archive without sufficient provenance, produces `EVIDENCE_UNAVAILABLE`. These unavailable points return `null` counts, sets and ratios. Journal records remain unchanged.

`gaps` gives open intervals between journal evaluations and missing revision ranges without UTC bounds. Interval reasons report changes seen between evaluations, including the target cohort, boot identity, generation, effect and recovery epoch. A recorded lease or evidence expiry documents when those inputs stopped being usable. It does not show when a target actually lost protection. Adjacent evaluations, an API lease and an accepted binding cannot prove continuous runtime attachment. The reader does not extrapolate `F` over time or across an identity change.

Use `--current` in place of `--after` and `--through` to read the head as of the PostgreSQL snapshot. The latest point remains historical. This mode reports `CURRENT_UNVERIFIED` because the journal supplies no fresh independently verified live coverage. The mode cannot authorize activation or dispatch. A current runtime view requires separately verified current roster, release trust and exact-effect operation evidence.

## Verification

```sh
bash internal/fleet/check-postgres.sh
```

This command runs race tests with disposable PostgreSQL 16.16. An existing empty disposable database may be supplied as `VETOMESH_FLEET_TEST_DSN` when running `go test -mod=readonly -race -count=1 ./internal/fleet`. Model tests exercise all proposed phases. The database test uses a signed inert Audit release and checks the append boundary and exact replay. The operator CLI test covers tenant isolation, effect separation, roster and boot changes, lease expiry, missing evidence, and a known empty denominator. Runtime action routing, multiparty evidence acquisition across clusters, member replacement lineage, and G2 qualification remain separate work.
