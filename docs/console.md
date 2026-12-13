# Local inventory console

The Linux developer preview reads approved inventory reports. Its Go server embeds the web assets. The console has no cluster credentials, collection agent, policy writer or activation endpoint. Runtime qualification still follows the [release evidence](evidence/release-index.md).

## Start with an empty ledger

Run `./build/vetomesh-console -help` separately. Combining help with any operation returns a nonzero exit code. Use the equals form for literal flag-like values, such as `-dir=-help`. Parser diagnostics omit argument values.

Use the [development toolchain](../CONTRIBUTING.md#set-up-a-branch) on Linux amd64 or WSL. Keep the ledger on a private native Linux filesystem with directory locks, rename and directory sync. In WSL use a directory under `$HOME`.

```bash
make build PYTHON=.venv/bin/python
state=$(mktemp -d "$HOME/vetomesh-console.XXXXXXXX")
./build/vetomesh-console -dir "$state" -tenant team-a -source approved-inventory
```

Open [the console](http://127.0.0.1:8787/) and enter the access token printed in the terminal. Keep stdout private. The token grants access to the entire selected tenant and source. Restarting rotates it. The browser holds it in memory. Use `-port 0` for an available port. Use the exact printed IPv4 address. Run one instance per private directory. Stop it with Ctrl+C.

The empty view has no example records. A read failure leaves an explicit error. The optional `-export`, `-propose-system` and `-propose-host` switches grant separate capabilities for this session. Every reader can inspect all returned data. The download switch controls the export endpoint only.

## Prepare a report for an external signer

Run this optional step on the producer side with an approved, redacted v1alpha1 snapshot. Use a private output file. Keep the original input separate.

```bash
set -e
prepared=$(mktemp "$HOME/vetomesh-report.XXXXXXXX")
./build/vetomesh-console -prepare -tenant team-a -source approved-inventory \
  -import snapshot.json -sbom image.cdx.json -host worker-id -root image-root >"$prepared"
```

Omit all three image flags to prepare the snapshot alone. Use `-import -` for standard input. The [CycloneDX profile](#add-an-approved-image-sbom) is the same as for a manual import. Check the host and image root against your source records. Adding image metadata cannot establish that a process loaded the component.

The command validates one cut and writes unsigned JSON to standard output without a trailing newline. It does not open a ledger, load keys or contact a service. It checks the source pair, timestamps, references and size. Expired and partial reports stay expired or partial. The receiving ledger checks cross-revision identity, event origins, order and conflicts.

Only use the output after a successful exit. Review the resulting bytes before signing. Re-encoding can change whitespace, field order, default fields and timestamp spelling. Pass the exact output file to your signer and use that same file as the HTTP body. Keep it with the detached signature for retries. Never run this step on an already signed body.

An enrolled Linux operator can also [compare a Kubernetes report with the original Pod and Node lists](../internal/operator/README.md#compare-an-approved-console-snapshot-before-signing). Run that optional step after adding approved image metadata and before signing. It requires separate permission for cluster reads. The console itself never opens a Kubernetes connection.

## Observe one standalone Linux host

Run `vetomesh-host-report` only on the assigned Linux system with permission to read local metadata. Use a dedicated source for one host with no system assignments. The administrator assigns a stable host ID and a display alias. Keep that ID across reboots. Assign distinct IDs to WSL distributions even when they share the kernel and boot ID.

Run as an unprivileged user. Replace the sample identities, snapshot ID and revision with the assigned values. Increment the revision for each new observation.

```bash
set -eu
umask 077
report=$(mktemp "$HOME/vetomesh-host.XXXXXXXX")
./build/vetomesh-host-report -tenant team-a -source host-a \
  -host-id host-a -host-name "Linux host A" \
  -snapshot-id cut-1 -revision 1 >"$report"
```

The command reads the kernel release and machine architecture through uname. It reads the boot UUID from `/proc/sys/kernel/random/boot_id`. It writes one unsigned v1alpha1 report to stdout. Only use the output after a successful exit. Keep it private.

The five-minute observation window starts at collection. `COMPLETE` covers the single assigned host and the empty system roster. `ONLINE` records this local observation. It grants no agent or policy authority. Processes and usage remain `UNKNOWN`. Software is `PARTIAL` with no rows until you supply separate evidence.

Check the host and boot against your assignment before [adding an approved package export](#add-installed-packages-from-an-approved-database-export). Review the resulting bytes before signing or [manual import](#import-approved-metadata-manually). Never replace a multi-host source with this single-host report.

## Add installed packages from an approved database export

Use this producer step before signing an individual Linux report or comparing a Kubernetes roster. It reads a sanitized list for one package database and one filesystem. The console never queries the host. An administrator must approve the exact snapshot and list from the same observation. Keep the plan under independent administrative control. A matching digest cannot authenticate the plan.

```bash
set -eu
umask 077
prepared=$(mktemp "$HOME/vetomesh-packages.XXXXXXXX")
./build/vetomesh-console -prepare -tenant team-a -source approved-inventory \
  -import snapshot.json -package-plan approved.json -package-list installed.tsv >"$prepared"
```

Use each option once. Only `-import` accepts `-` for stdin. Supply regular files without symlinks. Use a separate preparation step for each additional database or image SBOM. Approve the exact output from the previous step as the next input. Sign the final reviewed bytes only after a successful exit.

The plan is a JSON object with all fields required. Replace both digest placeholders with `sha256:` followed by the lowercase SHA-256 hex of the corresponding file, including its original line endings.

```json
{
  "apiVersion": "vetomesh.console.packages.v1",
  "tenantId": "team-a",
  "sourceId": "approved-inventory",
  "snapshotId": "cut-7",
  "revision": 7,
  "snapshotDigest": "sha256:<snapshot.json hex>",
  "listDigest": "sha256:<installed.tsv hex>",
  "hostId": "worker-id",
  "bootId": "boot-id",
  "root": "/",
  "distribution": "debian-12",
  "ecosystem": "DEB",
  "count": 2
}
```

Use `DEB`, `RPM` or `APK`. Supply only installed records. Each row has three tab-separated fields in order. Supply the package name, full vendor version and architecture. Preserve epochs, release suffixes and vendor revisions such as `1:2.0~rc1-4`, `2:1.0-7.el9` and `1.2.3-r4`. End every row with LF. Each field takes 1–512 printable ASCII bytes without spaces. Omit headers and blank lines. The parser reserves any combination of `name` or `package`, `version` or `full-version`, and `arch` or `architecture` in those columns, ignoring ASCII case.

The count must match the number of rows. An empty file requires zero. Duplicate rows fail. Limits are 16,384 rows, 64 KiB for the plan, and 4 MiB each for the list, snapshot and final JSON. The root and distribution are trimmed, nonempty labels up to 512 UTF-8 bytes without control characters. The root identifies a filesystem and is never opened.

The selected host must be online with the approved boot and `COMPLETE` or `PARTIAL` software evidence. Every existing `INSTALLED` entry for that host, root and ecosystem must have exactly one matching name, version, architecture and distribution. The importer keeps its original ID, metadata and consumer links. It rejects conflicts and appends new rows with `PACKAGE_DB:<ecosystem>` provenance in deterministic order. Generated IDs bind the host, root, distribution, ecosystem, name, version and architecture. No version ordering or package ownership is inferred.

The source must assess usage completeness independently for the combined inventory. Report a gap if coverage is partial or unknown. A package list alone cannot establish that a process loaded the package. With no reported consumers, the software export returns `null` for incomplete usage evidence and `[]` for a known empty set. Expiry, gaps and earlier loaded versions are preserved.

## Assemble a standalone Linux inventory

Use this producer step when several Linux hosts report to one fleet source. Each online host has its own approved Ed25519 public key. An administrator supplies the expected machines, boots, exact observations and system membership for one cut. The command combines existing redacted reports offline. It has no host credentials and performs no collection.

```bash
set -eu
umask 077
prepared=$(mktemp "$HOME/vetomesh-fleet.XXXXXXXX")
./build/vetomesh-console -tenant team-a -source approved-inventory \
  -assemble-linux "${APPROVED_ROSTER:?set the trusted roster file}" \
  -import "${HOST_REPORTS:?set the report bundle file}" >"$prepared"
```

Only consume the output on exit 0. Review it before the separate fleet signer signs the exact bytes for [publication](#receive-signed-reports-while-the-console-runs). Dedicate the fleet key to that source. The viewer verifies the fleet signature. It cannot reconstruct the host approvals from the aggregate. Keep the approved roster, original reports, signatures and signed output together for audit under the assigned retention policy.

### Prepare the independent roster

Obtain this file from a trusted administrator through a protected channel. Anyone who can replace it can choose new producers and system membership. Do not copy identity or approval fields from an unverified report. The roster is an unsigned local input. Require independent approval again for each new cut, changed boot or key rotation.

Supply a regular JSON file up to 1 MiB. All of the following fields are required.

| Field | Meaning |
|---|---|
| `apiVersion` | `vetomesh.console.linux-roster.v1` |
| `tenantId`, `sourceId` | The approved tenant and fleet source from the command line. |
| `snapshotId`, `revision` | Unique fleet snapshot ID and increasing positive fleet revision below 2^53. |
| `asOf`, `expiresAt` | Active RFC 3339 observation window of the approved roster. |
| `hosts` | Ordered list of online host approvals. Each entry binds `hostId`, `bootId`, `sourceId`, `sourceKey`, `snapshotId`, `revision` and `bodyDigest` of one host report. |
| `offlineHosts` | Full [host records](../internal/console/model/model.go) for expected offline machines. Use `LINUX`, `OFFLINE`, three `UNKNOWN` domain states and gap reasons. Omit an unknown boot ID. |
| `systems` | Each system supplies `id`, `name`, `owner`, `scope`, `selectorRevision` and `members`. Each member binds `hostId` and `entityId`. |

Use a unique host ID per machine, a distinct host source ID separate from the fleet source and one unique 64-hex-character raw public key per online source. The digest is `sha256:` plus lowercase hex over the original report bytes, including any final newline. The roster must contain at least one host. Use explicit empty arrays for absent groups and a system with no members. Several systems may share a host or entity.

### Pack the signed reports

The `-import` input is a regular JSON file or `-` for stdin, up to 8 MiB including encoding. Set `apiVersion` to `vetomesh.console.linux-reports.v1`. Include a `reports` array with exactly one entry per approved online host. Order is immaterial. Each entry contains only these fields.

- `hostId` identifies the approved machine.
- `body` contains standard padded base64 of the original v1alpha1 JSON bytes, up to 4 MiB before encoding.
- `signature` contains the 128-hex-character detached Ed25519 signature under the [snapshot signing domain](#receive-signed-reports-while-the-console-runs).

Each signed body must represent one complete host roster with exactly one online Linux host and an empty `systems` array. Use the approved tenant and the host's source, snapshot, revision and boot. Supply `lastSeen` at the host report's `asOf`. Preserve collection gaps on the host. Include only local entity, software and usage references. Use globally unique instance and component IDs across the cut. Host reports cannot assign systems, supply policies, submit alerts or assert recovery state.

The host observation must be no later than the roster's `asOf`. All windows must still be active. Output follows roster order, then offline hosts. It retains the roster observation time and expires at the earliest deadline. A complete roster can contain unknown data. Assignment inventory remains unknown. No result authorizes a policy change.

If a host report is missing, invalid or expired, assembly fails. Never silently remove the host. Obtain fresh evidence or a new approved roster with explicit offline records. If the roster itself is uncertain, use the existing partial-report path to declare the gap. A previously signed report can still be replayed under the same approval while valid. The receiving fleet ledger checks the order and identity of fleet revisions.

The [local integration exercise](../tests/console/linux_fleet.py) runs with `python3 -B tests/console/linux_fleet.py` after a Linux build. It uses synthetic approvals, ephemeral keys and a temporary loopback viewer.

## Receive signed reports while the console runs

Use a separate private directory. Obtain the approved producer's **public** Ed25519 key through an independent enrollment channel. Set `SOURCE_PUBLIC_HEX` to the 64 hex characters encoding the raw 32-byte public key. Dedicate this key to one tenant and source. Keep signing keys outside the console. Check the assignment, data retention and redaction rules before accepting any real reports.

```bash
state=$(mktemp -d "$HOME/vetomesh-signed.XXXXXXXX")
./build/vetomesh-console -dir "$state" -tenant team-a -source approved-inventory \
  -source-key "${SOURCE_PUBLIC_HEX:?set the enrolled public key}"
```

In this mode a producer on the same host can submit a report without stopping the viewer. Keep the listener on loopback. Do not expose it through a proxy. The transport does not encrypt data or authenticate the receiver to the sender. The source details display `sourceKeyId` as `sha256:` followed by the lowercase hex SHA-256 digest of the raw public key.

While a signed stream is open, the visible tab checks its status every 30 seconds and when you return to the tab. A newer report triggers a notice showing the latest revision and the last complete revision separately. Your selected report, search and history stay in place. Choose **Refresh** to load the latest state. After a partial update, the viewer can still show the last complete report with a gap warning. The notice describes committed inventory. It cannot confirm that a producer is still running.

When a status check fails, the browser clears the inspection. Choose **Retry** to reopen your selection or **Load latest** to start from the current state. An invalid viewer token requires a new sign-in. Background tabs can delay detection. These checks do not replace server-side authorization.

The producer signs the ASCII bytes of `vetomesh.console.snapshot.v1`, one zero byte, then the **exact** UTF-8 snapshot bytes using Ed25519. Include the final newline if the body contains it. The snapshot itself carries the tenant and source. Submit one uncompressed JSON body of up to 4 MiB. Send a single hex-encoded 64-byte signature. Omit query parameters, trailers, Origin and Authorization. The viewer token cannot publish inventory. A source signature grants no viewer access.

For a report and its detached signature already supplied by the approved producer, run the following in the producer's trusted environment. Use the actual printed loopback port.

```bash
curl --noproxy '*' --fail-with-body --show-error --silent \
  --header 'Content-Type: application/json' \
  --header "X-VetoMesh-Signature: ${SIGNATURE_HEX:?set the detached signature}" \
  --data-binary @snapshot.json http://127.0.0.1:8787/ingest/v1/snapshots
```

| HTTP result | Producer action |
|---|---|
| 204 | The local ledger committed the report or already holds the same bytes for this ID. This is separate from runtime event receipts. |
| 400, 401, 403, 413, 415 | Check the URL, enrollment, signature, headers and size. |
| 409 | Check the schema, source pair, timestamps, revision order and history. Reusing an ID with different bytes fails even after signing again. |
| 429 | Serialize publications and retry the same bytes after a delay. |
| 503 or lost response | The outcome is uncertain. Check local storage, reopen if needed and retry exactly the same signed report. |

Use a new increasing revision for each new report. A valid signature does not establish accuracy, completeness or freshness. Expired and partial reports keep their original limitations. Include image metadata before signing. Signed mode rejects manual imports and local SBOM additions.

The `console.signed.v1` ledger retains original bytes and signatures. Opening it verifies the source key, signatures, scope and history. Manual ledgers keep their existing format. Switching modes or keys requires another directory. To rotate a key, stop publication, reconcile the last accepted revision with the producer, archive the original directory and enroll the replacement separately. Retain the old public key for historical reads. Never merge unsigned history into a signed timeline. Local drafts remain unsigned. A directory owner can omit reports or restore an older valid history. Compare the head against an independent producer record after recovery.

## Keep signed history in PostgreSQL

Use the PostgreSQL mode for a continuous signed stream that can exceed the file limit. The listener remains local. The original signed reports stay in the database. The console verifies the archive on startup and reads new revisions under a database lock on each operation. It fetches selected reports and historical event origins by ID. The process retains summary, identity, membership, policy and event indexes in memory. Startup work increases with archive size. There is no automatic expiration or deletion of history.

### Enroll one source

Use a dedicated writable database. Apply [postgres.sql](../internal/console/ledger/postgres.sql) once as the schema administrator with errors set to stop. The release archive contains the same file as `console-postgres.sql`. Use a separate, dedicated login without ownership, membership in the owner role, role management, superuser or row security bypass privileges. The administrator owns enrollment. The example uses an existing `console_team_a` login. Set the psql variable `key_id` from the independently enrolled public key fingerprint.

```sql
BEGIN;
INSERT INTO vetomesh_console.streams (tenant_id, source_id, key_id, login_role)
VALUES ('team-a', 'approved-inventory', :'key_id', 'console_team_a'::regrole);
GRANT USAGE ON SCHEMA vetomesh_console TO console_team_a;
GRANT SELECT ON vetomesh_console.reports, vetomesh_console.drafts TO console_team_a;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA vetomesh_console TO console_team_a;
COMMIT;
```

Provide the dedicated connection configuration through `VETOMESH_CONSOLE_DSN` in the service environment. Use a protected connection with server identity verification and a connection timeout. Keep the application login private. It can submit data to the SQL functions. Signature checks and semantic validation run in Go. SQL enforces the login scope, append order and head comparison. Protect administrator and backup access separately. Revoking the login assignment by setting its `login_role` to `NULL` prevents subsequent console transactions. An operation that already holds the stream lock may finish before revocation commits.

```bash
./build/vetomesh-console -postgres -tenant team-a -source approved-inventory \
  -source-key "${SOURCE_PUBLIC_HEX:?set the enrolled public key}"
```

The database, tenant, source and key must match at startup and on each transaction. Each signed report commits its original body, signature, normalized digest, revision and ID together with the stream head. The last complete revision advances only for a complete report. Writers serialize per stream. An exact replay is safe after an uncertain result. Writes request synchronous commit. Availability and replication still depend on the database configuration. The console refuses recovery replicas and read-only sessions. It never falls back to local history on database failure.

### Transfer a signed file and recover

1. Stop the file console and pause publication. Back up the private directory and record its hash, latest revision and digest independently. Keep the matching executable. Enroll the same key and source on an empty database stream.
2. With the database connection configured, run the following command using the original signed directory. It locks and verifies the source without changing it. It imports the reports and checks historical drafts against their original cuts in a single transaction. Migration rejects manual history. A retry accepts the same prefix and refuses divergent history.

```bash
./build/vetomesh-console -postgres -tenant team-a -source approved-inventory \
  -source-key "${SOURCE_PUBLIC_HEX:?set the enrolled public key}" -migrate-from "$state"
```

3. Start the database console. Compare revisions, digests, membership, drafts and event origins before resuming the producer. Before new publications, rollback consists of stopping the database console and reopening the unchanged signed file. After new writes, reconcile subsequent signed reports and drafts first. A file may no longer fit the history.
4. Back up the database, enrollment and associated roles. Test restoration into an isolated primary with the same roles. Verify role ownership and recheck the pinned source. Compare the latest complete and partial cuts with independent producer records. A chain of report hashes checks continuity during replay. It cannot detect restoration of an older valid database without an external checkpoint.

## Verify a restored signed stream

Pause both publication and draft writes across all sessions. Capture an independent checkpoint of the trusted source while taking the backup. For a file ledger, stop the console first. Keep the checkpoint in a separate protected location under a new name. Retain the matching binary and public key. Compare the source with the producer's records before trusting it.

```bash
set -eu
umask 077
scope=(-tenant team-a -source approved-inventory -source-key "${SOURCE_PUBLIC_HEX:?set the enrolled public key}")
saved="${CHECKPOINT_PATH:?set an unused independent path}"
(set -C; ./build/vetomesh-console -dir "$state" "${scope[@]}" -checkpoint > "$saved")
./build/vetomesh-console -dir "$state" "${scope[@]}" -verify-checkpoint "$saved"
```

Check the exit status before retaining the file. Quote all variables. For a literal value that looks like a checkpoint option, use the equals form, such as `-dir=-checkpoint`. After migration or an isolated restore, verify the destination before resuming writes. Use the same options with `-dir` for a file restore. PostgreSQL requires the enrolled login configuration described above.

```bash
./build/vetomesh-console -postgres "${scope[@]}" -verify-checkpoint "$saved"
./build/vetomesh-console -postgres "${scope[@]}" -require-checkpoint "$saved"
```

`-verify-checkpoint` exits silently on an exact match. `-require-checkpoint` checks before issuing session credentials or serving. An older, newer or different history fails. So does a change to the saved drafts. Empty and manual ledgers cannot produce checkpoints. A partial report can be the first or latest revision. Checking a file neither initializes missing history nor clears pending data. A successful required startup rechecks under the file lock before discarding an interrupted write.

The CLI replays the archive on open. The PostgreSQL check covers the state read in one transaction under the stream lock. The lock ends before the viewer session. Subsequent commits can change the stream. Take a new independent checkpoint for each backup. Investigate any mismatch before selecting a different backup. Never replace the trusted checkpoint with one derived from an unverified restore.

The unsigned `vetomesh.console.checkpoint.v1` file uses compact JSON in [field order](../internal/console/model/recovery.go). Verification accepts one optional final LF and at most 1024 bytes. Digests use SHA-256 with a `sha256:` prefix and lowercase hex. The key ID covers the raw public key. The scope digest covers the JSON array of tenant, source and key ID.

The [chain](../internal/console/ledger/postgres_linux.go) covers original signatures and exact report bytes in revision order. Report count is independent of revision numbering. The draft digest covers stored order using Go JSON encoding of the [preview records](../internal/console/model/model.go) with an empty list encoded as `[]`. Drafts remain unsigned. Anyone able to replace both copies can defeat comparison. This check establishes neither freshness nor a runtime recovery epoch.

### Monitor the local session

Use the authenticated loopback viewer with no query parameters. Keep its bearer token private. Neither response contains inventory rows.

- `GET /ui/v1/status` returns the storage type, signed mode and latest and complete revisions with separate freshness values. Zero means no such revision. A readable stream can be `EMPTY`, `PARTIAL` or `STALE`. A complete cut is `FRESH` only from its observation time up to but excluding expiry. A partial head never upgrades a previous complete cut.
- `GET /ui/v1/checkpoint` returns the same checkpoint for a signed stream. Manual mode returns 409. PostgreSQL uses the verified prefix plus newly committed reports and reads drafts in the same transaction. Use a fresh CLI process for a full replay.

An unavailable read returns 503. Checkpoint requests also return 503 for empty signed streams. Service availability alone says nothing about fleet coverage or mitigation.

## Import approved metadata manually

Stop the server before importing. Keep the same shell and substitute the assigned tenant and source in all commands. Obtain a redacted JSON report from an approved producer. Verify its origin independently. The operator supplies the trust decision and the allowed pair. A matching pair in JSON alone cannot authenticate a producer. Use different ledgers for different scopes.

```bash
./build/vetomesh-console -dir "$state" -tenant team-a -source approved-inventory -import snapshot.json
./build/vetomesh-console -dir "$state" -tenant team-a -source approved-inventory -export -propose-system
```

Use `-import -` to read stdin. Import one object up to 4 MiB. Duplicate keys, extra fields, invalid references, a mismatched tenant or source and future snapshots fail. Exclude secrets, command lines, environment variables, file contents and unrestricted payloads before import. All free text must already be redacted.

The [Go model](../internal/console/model/model.go) defines the JSON field names. The [validator](../internal/console/inventory) defines required fields and reference checks. This minimal object illustrates a complete, explicitly empty roster. Its fixed time window will expire.

```json
{
  "apiVersion": "v1alpha1",
  "tenantId": "team-a",
  "sourceId": "approved-inventory",
  "snapshotId": "first",
  "revision": 1,
  "asOf": "2026-01-01T10:00:00Z",
  "expiresAt": "2026-01-01T10:05:00Z",
  "completeness": "COMPLETE",
  "systems": [],
  "hosts": [],
  "entities": [],
  "software": [],
  "usages": [],
  "policies": [],
  "assignments": [],
  "alerts": []
}
```

Use an increasing positive source revision below 2^53. Use RFC 3339 timestamps with uppercase `T`, a zone of `Z` or `±HH:MM` and at most nine fractional digits after a decimal point. Snapshot IDs must fit 512 UTF-8 bytes. Never compare Kubernetes resource versions across object types. A producer must complete all required LIST and WATCH handshakes before claiming a complete roster. Report a disrupted watch as `PARTIAL` with `gaps`. Partial updates preserve the last complete roster and its original deadline. Snapshot IDs bind to the SHA-256 digest of the parsed, re-encoded Go snapshot. Exact replays do not extend freshness. The selected cut expires at `expiresAt`.

## Model systems and machines

- A system has a stable ID, name, owner, scope, selector revision and explicit entity IDs. Resolve authorized workload membership upstream. Retain expected workloads and offline hosts. A shared host appears once. Inspect membership changes across complete reports. These intervals describe observations and cannot establish continuous presence.
- A host uses a registered ID and a separate boot ID. A Kubernetes host also requires cluster and node UIDs. Omit these UIDs for standalone Linux. A missing agent can have unknown boot identity. Report presence independently of the roster.
- Set `entitiesState`, `softwareState` and `usagesState` per host. Use `COMPLETE` with an explicit array for a known count. `PARTIAL`, `UNKNOWN`, `DENIED`, `PENDING` and `UNSUPPORTED` require gap reasons. An absent observation cannot establish an empty set.
- Entity IDs identify individual instances. Give a new process or execution a new ID even when it reuses a PID. Report start time, host and namespace PIDs, file and build when known. Distinguish placement, owner, parent and dependency edges. Leave unresolved owners empty. Project a multi-host owner once per host using distinct IDs and its original UID. Container instances carry an immutable image digest, root, role and container ID.
- A software ID identifies one component on one host and filesystem root. Preserve DEB epochs and revisions, RPM releases, APK suffixes, language ecosystems, architecture, provenance and build metadata. Report installed, image, embedded and unowned components separately. Include the reason for an unknown package owner.
- Usage connects a consumer to software with its own observation time, quality, source, kind and exact version. A process may retain an earlier build. Search for `version:mismatch` to compare reported strings. Differences cannot establish version order, applicability or repair. A matching installation exports every reported consumer. An SBOM alone supplies no execution evidence.

In **Software**, the gap panel includes incomplete hosts that match the search directly or through any matching component or consumer. This includes results on later pages. The view also counts incomplete hosts outside the filter. A search with no matching components cannot establish absence on those hosts. Open a component to inspect its host's software and usage gaps.

## Add an approved image SBOM

Attach one flat CycloneDX JSON document to an import. Supply the original host ID and the filesystem identity from the approved report. The host must allow software observations. Use a unique root per image installation.

```bash
./build/vetomesh-console -dir "$state" -tenant team-a -source approved-inventory \
  -import snapshot.json -sbom image.cdx.json -host worker-id -root image-root
```

The importer accepts a restricted metadata profile. It rejects unknown fields, duplicates, nulls and nested components. The document requires `bomFormat` set to `CycloneDX`, `specVersion` set to `1.5` or `1.6`, and a flat `components` array. The document version is an optional positive integer. Each component requires a unique `bom-ref`, name, version and type. Allowed types are application, library, framework, container and operating-system. Optional metadata includes a package URL with arch and distro qualifiers, supplier name, one license or expression and one SHA-256 hash. Dependency entries use `ref` and `dependsOn` with local references.

The limit is 1 MiB, 2,048 components and 8,192 edges. The combined projection must fit the snapshot limit. Use the [profile tests](../internal/console/sbom/components_test.go) for exact input examples. Records use the IMAGE kind and retain the input digest. Validation runs before and after the join. The document cannot satisfy a previously unresolved process reference.

## Review a policy or event

Use an explicit empty `assignments` array for known absence. Missing assignments or an unresolved overlapping desired version block drafts. The server resolves effects from the exact policy ID and version in complete reports up to the selected cut. It keeps recovery history visible during a regression. Once a recovery epoch is known, omitting it or supplying a lower epoch blocks proposals. Contradictory revocations in one epoch require a higher epoch.

Use `deliveryGaps` for explicitly reported delivery gaps and `gaps` for incomplete attribution or other uncertainty. The delivery counter counts events with reported gaps in delivery. It cannot measure losses outside the available records.

Choose a system or a host. Preview resolves explicit entities, host coverage and overlaps against the selected snapshot digest. A host proposal may reach several systems. An unresolved effect conflict, missing permission, offline target, partial roster, expiry, suppression or revocation blocks saving. A new complete cut requires a new preview. The local profile accepts only observation drafts. It preserves the designated API or GitOps owner. Drafts never create a binding, publish intent or authorize activation. A repeated save for the same scope, policy and digest is idempotent.

Read desired, observed and confirmed versions as separate source statements. Inspect actions and delivery gaps independently. One event ID represents a single event. An incident ID may group several. Late delivery can name a prior complete cut with `originSnapshotId`. An exact link must match the boot and historical policy version, scenario, digest and effect. A receipt can arrive later without changing the original event. Facts remain source assertions. Neither `MATCHED`, `DENY_RETURNED` nor `RECEIVED_DURABLY` proves `OPERATION_DENIED`. This viewer cannot certify the denial boundary. No imported report contributes to runtime coverage.

## Local HTTP interface

For the viewer API, send the bearer token in the Authorization header. Viewer POST requests require the exact local Origin and JSON content type. The browser checks the token through `POST /ui/v1/login`. No cookie is issued. The separate producer endpoint is available only in signed mode.

| Method and path | Result |
|---|---|
| `GET /ui/v1/state` | Selected snapshot, digest, freshness, history, membership, event history and local proposals. Optionally select a historical cut by `snapshotId`. |
| `GET /ui/v1/status` | Storage and signing mode, latest and last complete revisions and freshness. No query parameters. |
| `GET /ui/v1/checkpoint` | [Portable comparison record](#verify-a-restored-signed-stream) for signed history and local drafts. No query parameters. |
| `GET /ui/v1/history` | Newest summaries first. Optional `limit` from 1 to 100, default 50. Pass a nonzero `nextBefore` as the exclusive `before` revision to read the next page. Zero ends traversal. |
| `GET /ui/v1/export` | JSON software export for a required `snapshotId` and optional case-insensitive query `q`. The `hosts` array preserves source states and matching gap reasons even without component rows. |
| `POST /ui/v1/preview` | Non-mutating scope calculation for `snapshotDigest`, `policyId`, `targetKind` and `targetId`. |
| `POST /ui/v1/proposals` | Revalidate the same input and store a permitted local draft. |

The browser requests the latest 50 summaries with the `X-VetoMesh-History-Limit` header on the state request. Older pages remain stable when new reports arrive. Omitting the header preserves the full ascending history. The header accepts 1 through 100. Events, membership and proposals span revisions even on a limited page. A selected older snapshot changes the inventory context. The API has no tenant override.

## Retention and recovery

The file ledger is limited to 32 MiB including base64 overhead for signed reports. It retains history until retired by the operator. A full ledger refuses additional writes. Plan retention and encrypted storage before connecting any real source. The directory must belong to the current user with mode 0700. The ledger uses mode 0600. It has no at-rest encryption or remote replication. Its checksum detects accidental corruption. A local owner can replace or roll back the file.

Stop the process and back up the entire private directory before upgrading. Keep the matching executable. Use a separate directory for each format migration. Reimport approved inputs in revision order and compare IDs, digests and historical links. Preserve the old directory for drafts. Incompatible input or checksum failure requires restoring a known-good private copy. Do not edit checksums or overwrite the failed directory. Roll back by starting the earlier binary against its matching backup. Reconcile any subsequent local drafts separately. Existing PostgreSQL schemas, node WAL and runtime identities remain unchanged.
