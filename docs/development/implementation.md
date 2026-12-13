# Implementation status

Updated December 13, 2026. See the [implementation plan](../spec/IMPLEMENTATION_PLAN.md).

## Local inventory console

The [standalone Linux assembler](../console.md#assemble-a-standalone-linux-inventory) checks separate signed host snapshots against an independently approved roster. It retains offline hosts and validates system membership before external fleet signing. It accepts supplied reports only. Real host enrollment, collection privileges and independently measured freshness remain open.

The [recovery check](../console.md#verify-a-restored-signed-stream) compares signed reports and local drafts with a separately retained checkpoint. It can gate startup after a file or PostgreSQL restore. Authenticated status separates access to the stream from inventory freshness. The signed viewer announces new revisions without switching the selected report. These checks cover local inventory only.

The [standalone reporter](../console.md#observe-one-standalone-linux-host) emits an unsigned observation for one assigned Linux host. It reads kernel and boot metadata only. The operator supplies identity and scope. No system assignment, running software or agent enrollment follows from a host report.

The offline `-prepare` mode validates a single approved v1alpha1 snapshot. It can add flat CycloneDX image metadata or [installed packages from an approved export](../console.md#add-installed-packages-from-an-approved-database-export). It writes unsigned JSON. The receiving ledger still checks historical consistency. A producer must supply the scoped inventory and an independently enrolled signature. The package check uses an isolated synthetic dpkg database and supplied RPM and APK rows. It does not collect host data.

The Linux operator's [expected roster comparison](../../internal/operator/README.md#compare-an-approved-console-snapshot-before-signing) checks one supplied Kubernetes projection against the original guarded Node and namespace Pod lists. It can shorten the producer deadline. The comparison emits unsigned inventory. The local TLS fixtures exercise the operator and signed ledger with synthetic identities. Live integration and P0-19/20 remain open.

The [console](../console.md) adds an isolated Linux projection for T03, T09 and T10–T11. It accepts manual imports or signed loopback reports in separate ledgers, retains membership and event history, and computes non-executable proposals. Standalone hosts use this projection only. The existing Kubernetes target, enrollment and telemetry contracts retain their cluster requirements. No console field grants runtime authority or satisfies a qualification gate.

Signed inventory supports an optional [PostgreSQL schema](../../internal/console/ledger/postgres.sql). A dedicated login selects one tenant, source and public key. The console verifies stored reports and reconstructs its indexes on startup. It checks out new revisions under a stream lock. The [database exercise](../../tests/console/postgres.py) uses a disposable cluster, synthetic data and separate source and restore databases. It exercises the CLI through the same HTTP interface as the file ledger. It cannot establish a production retention period, a recovery time objective or a live producer enrollment.

## T01: Contracts and offline validation

**Accepted.** T01 establishes the Go application foundation, not runtime enforcement.

| Component | Implementation |
|---|---|
| Domain | Closed effects, scopes, error codes, operation context, and separate evidence states |
| Protobuf | Lifecycle, events, nine extension interfaces, and typed scenario fields |
| Plugin SDK | Serialization, registration, and rejection of unknown required semantics |
| Kubernetes API | Resource types, separate spec and status, and DeepCopy |
| Scenario reader | Bounded JSON/YAML reader and an embedded canonical schema |
| Static validation | Structure, versions, references, IDs, and timestamp ordering |
| CLI | Offline `vetomesh validate FILE` command |
| Toolchain | Pinned Go, protoc, generators, modules, and CI checks |

See [contracts](contracts.md) for wire mappings and [toolchain](toolchain.md) for build and check commands. `valid: true` establishes only structure and static relationships. The result always includes `activationAuthorized: false`; an unsupported SDK method does not imply a functioning backend. A declaration of `localValidation=PASSED` cannot create a `VerifiedBundle`. Research CVE scenarios remain `UNTESTED`.

The T01 acceptance run completed `make check` with the race detector. Go build, vet, tests, and race tests passed; all seven generated Protobuf files matched regeneration. It included 47 Python tests, 61 schema checks, and an actual CLI invocation. Independent Standards, Spec, and Security reviews passed. See [T01 evidence](../evidence/T01.md) for the exact revision and scope. No kernel tests, Tetragon enforcement, multi-cluster rollout, or benchmarks were within this result.

## T02: Release trust

**Accepted at the release verification boundary.** `vetomesh verify` checks the original OCI manifest bytes, its config and layers, the publisher signature, and the validator's external attestation. The Go API returns verified scenario material and the validity limits of the local revocation snapshot. See the [trust guide](trust.md) for inputs and CLI codes, and [T02 evidence](../evidence/T02.md) for API, CLI, and review results.

## T03: Inventory, applicability, and coverage

The Go implementation is organized into `internal/inventory` and `internal/kubeinventory`. T03 reuses the verified bundle from Go T02 directly. See the [T03 boundary](t03-inventory-boundary.md) for the target input, coverage and freshness semantics.

The read-only collector publishes each Pod or Node generation after a complete LIST and an accepted WATCH. In the T03-B lab run (archived issue #5), it returned 129 Pods and ten Nodes from Kubernetes v1.37.0. A separate live check observed a same-name Pod replacement, stale history after WATCH EOF, and a complete relist. HTTP and streamed 410 were tested with synthetic transport. P0-19 and P0-20 still require lifecycle and receipt evidence.

The [private observation publisher](t05-authenticated-observation-wiring.md) correlates a declared container slot with the original Pod and Node LISTs and an independent enrolled runtime peer. It retains the full container ID, checks source validity through local publication, and preserves historical timestamps after replacement or expiry. The implementation and CI (archived PR #22) cover one container.

### Installed OBSERVE operator workflow

The operator can record `AUDIT`/`HOLD` for one independently enrolled, signed namespace cohort and exact MitigationDeployment generation. It corroborates the release, named Deployment, and roster through journal admission. Optional authenticated agent presence expires independently of membership. The journal preserves eligibility when a member is offline and retains the original evidence on exact historical replay. These assessments supply no exact workload operation evidence, so confirmed effect coverage remains `F=0`. Assessment implementation and review (archived PR #124)

An optional PostgreSQL authority grant and a separate Kubernetes status-only principal can publish the initial Audit phase and its observed generation. The patch can resume after an undelivered request using the current exact grant and Deployment fences. The recorded phase describes the accepted intent state. Runtime activation and exact-effect qualification require separate evidence and procedures. Audit publication implementation and review (archived PR #127) · [Central operator handoff](../../config/central/README.md#run-an-enrolled-observe-assessment)

Local installed acceptance used Kubernetes API server v1.37.0 and PostgreSQL 16.16 for Audit publication, interruption and retry, fleet append, and read-only history. The handoff recorded one affected and eligible member with zero confirmed effect coverage (`A=1`, `E=1`, `F=0`). A separate two-member fixture used synthetic Kubernetes responses over TLS and actual PostgreSQL. It checked same-request concurrency, independent presence expiry with the database clock two seconds behind, and preserved eligibility and zero confirmed effect coverage. Fleet acceptance (archived PR #124) · Audit handoff acceptance (archived PR #127)

The Timeweb inventory and scoped marker trials cover the selected target. The combined Audit status-to-fleet workflow and workload-effect qualification remain unverified there. The short fixed-load diagnostic leaves T13 resource and performance qualification open. Labeled-node evidence (archived issue #78) · Provider pilot tracking (archived issue #79)

### Enrolled worker on Timeweb

| What the trial checked | Observed result |
|---|---|
| Sensor replacement on one worker | The worker and boot stayed the same. The Pod UID, container ID, process and socket changed. Node-shell checks matched both running executables to the reviewed Linux amd64 Tetragon image. Replacement trial (archived issue #152) |
| Workload image identity | Kubernetes reported a parent OCI index for a direct platform manifest request. The installed read proxy and worker CRI reader corroborated the original request and config digest. A different enrolled index yielded no evidence. CRI trial (archived issue #154) |
| Installed broker and sensor proof service | The enrolled capability reader obtained Tetragon v1.8.0 twice and rechecked the same connection. The broker refused a foreign UID with the same GID. The trial removed its temporary units, RBAC, admission guards, namespace and worker label. Installed service trial (archived issue #152) |
| Signed recovery from initial absence | A primary key was refused on the recovery endpoint. Separate recovery grants advanced the epoch from 0 to 1 on suppression and to 2 on restoration. The broker checked the Kubernetes API and sensor. The journal stayed at generation 0 with zero policy transactions. Recovery trial (archived issue #152) |

These trials ran in OBSERVE mode. Signed activation, exact withdrawal of an active policy and independent postcondition reads remain tracked in worker integration (archived issue #152).

## Parallel delivery status

Track work in the [GitHub issue tracker](https://github.com/tokenonaut/vetomesh/issues) and recorded results in the [release evidence index](../evidence/release-index.md). The [versioned gate table](../spec/IMPLEMENTATION_PLAN.md#parallel-delivery-gates) defines each acceptance boundary.

| Gate or slice | Scope |
|---|---|
| T03-A | The offline single-namespace Pod/container roster rejects contradictory instance claims and preserves unresolved entries. No production issuer, source publication CAS or fleet ratio is exposed by this slice. |
| T03-B | Read-only smoke passed (archived issue #5) on an isolated ten-node kind cluster at `c97d395`. |
| T03-C | The [one-node observation](../evidence/one-node-observation.md) matched the live roster and an enrolled guest CRI producer to a Tetragon process event. [P0-19 and P0-20](t03-acceptance-checklist.md) still require ownership, receipt and lifecycle evidence. |
| T04 | The unprivileged [host-facts command](host-facts.md) measured all five local fields on the [Ubuntu observation profile](../evidence/one-node-observation.md). Exact build compatibility and runtime qualification remain open. |
| T04/T05 | The [installed node planner](node-planning.md) compiles the signed vm37 getpid observation policy against enrolled measurements and current Kubernetes identity. Two Registry B build qualifications remain open. |
| T06/T07 | The [installed Linux node runtime](node-runtime.md) verifies signed local grants, journals owned vm37 observation operations and provides independent recovery. Local broker and protocol fixtures cover this path. Installed live acceptance remains open. |
| T05-A | The [in-process diagnostic](t05-authenticated-observation-wiring.md) joins current enrolled observations with the pinned, signed release for one inert audit profile. Standalone requests cannot install sources. Production enrollment distribution and runtime qualification remain open. |
| T10 | The Linux node-local WAL (archived PR #28) recovers records and reports capacity pressure. One [enrolled vm34 lab observation](../evidence/one-node-durable-receipt.md) reached a named file store after source and collector process restarts. Qualification for ordinary labeled nodes and G3 remain open. |
| T06-A | The [Linux transaction journal](../../internal/journal/README.md) persists intents and fencing epochs across a process restart. A recovered pending operation requires independent reconciliation. Implementation and checks (archived PR #31). |
| T06/T07/T08 observation owner | One [enrolled monitor-only policy](../evidence/observation-owner.md) was created through a namespaced CRD and checked against the local Tetragon sensor. The journal retained ownership through an exact retry, interrupted removal and process restart. A missing socket or changed boot left recovery pending. Production deployment, authenticated receipts and full lifecycle qualification remain open. |
| T11 | The [collector](../../internal/collector/README.md) preserves enrolled source bytes and store receipts across restart. It supports OTLP delivery and tenant-scoped ECS and OCSF exports. The [reference pipeline](../../tests/qualification/downstream/README.md) checked Vector acceptance, Kafka offsets, ClickHouse rows and response reservations through process outages and replay. The [live vm34 receipt](../evidence/one-node-durable-receipt.md) covers the collector file store. |
| T02/T09 | The [catalog](../../cmd/vetomesh-catalog/README.md) serves paginated PostgreSQL snapshots, signed channels and immutable detached release evidence. The [operator](../../internal/operator/README.md) verifies releases and retains withdrawal and sequence state across restart. |
| T03/T09 | The operator reads [historical coverage](../../internal/fleet/README.md) for an enrolled tenant, deployment and exact effect. It reports unknown intervals and exclusive evidence deadlines. Current qualification requires fresh evidence. |
| T09 Binding projection | The [continuous Kubernetes writer](../../internal/operator/binding-writer.md) creates or patches one independently approved observation Binding. It checks its predecessor, records its UID and reports confirmed and rejected writes. The [read-only target consumer](../../internal/operator/runtime-target.md) corroborates the exact Pod, container and Node boot over mTLS. The central integration used an inert runtime peer. Binding activation and qualification of the installed node producer require separate evidence. |
| T09/T11 installation | The [central service package](../../config/central/README.md) provides digest-pinned images, scoped identities and persistent state. An [installation check](../evidence/central-installation.md) verified the rendered Kubernetes resources, signed channel, projector and collector processes, and restart behavior. |
| T12-A/T13-A | Independent offline slices can proceed. Privileged execution, rollout, production durability and live qualification require their own gates. |

Missing required lab evidence is `BLOCKED` or `NOT_RUN`, not a unit-test pass.
