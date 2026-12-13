# Enrolled Tetragon JSON source

`vetomesh-node-source` reads authorized Tetragon v1.8.0 JSON and delivers
selected records through the [node spool](../vetomesh-node-spool/README.md).
The [vm34 marker capture](../../docs/evidence/one-node-observation.md)
supplies the independently verified default-sensor observation. The
[vm37 policy profile](../../docs/evidence/observation-owner.md) requires
separate historical provenance for its policy-specific tracepoints.

## Install and enroll

Build the Linux command with `go build -o vetomesh-node-source ./cmd/vetomesh-node-source`.
Use pinned Tetragon and the enrolled local CRI reader for the selected
profile. The vm34 and vm37 guest profiles use their pinned K3s binary.
The vm37 probe also uses the profile's kube API and sensor reader credentials. Keep the
configuration at `/etc/vetomesh/node-source.json` or supply its trusted
absolute path with `--config`. The JSON object contains these fields.

| Field | Enrolled value |
|---|---|
| `ExportPath` | Absolute path to the authorized Tetragon export file |
| `CursorDir` | Absolute path to an empty, private `0700` directory |
| `SpoolDir` | Absolute path to the independently initialized `0700` spool |
| `Enrollment` | Enrolled `NodeUID`, `BootID`, `PodUID`, and full `ContainerID`. The vm37 profile adds its owner and complete sensor enrollment. |
| `PolicyUID` | vm37's immutable Kubernetes policy UID from independent enrollment. Leave this empty for the default-sensor profiles. |
| `K3sSHA256` | `sha256:` followed by the pinned K3s binary digest for the vm34 and vm37 guest profiles. Leave this empty for the projection profile. |
| `RedactionProfile` | `tetragon-1.8-vm34-marker-v1`, `tetragon-1.8-vm37-fields-v1` or `tetragon-1.8-marker-projection-v1` |
| `MarkerCapture` | Absolute path to the independent private capture report for a default-sensor profile. Leave this empty for vm37. |
| `ProjectedMarker` | Required only for the projection profile. Enroll the node, workload, marker and scoped CRI reader as described below. |
| `NotBefore` | RFC3339 timestamp from trusted enrollment at or after the boot. For vm37 also require the policy's activation. |
| `Spool` | Existing node spool configuration for exactly the enrolled node/boot and tenant/cluster/agent/epoch |
| `Destination` | HTTPS destination configuration with the same stream, destination ID, and `FINAL_DESTINATION_COMMIT` boundary |

Provision `SpoolDir` with the existing node spool administrator command.
Use the same `Spool` configuration when provisioning it. Reserve both
directories and the export's parent path for their trusted local owners.
Use a local filesystem with file birth times, atomic rename, locking and
durable file and directory synchronization. Protect the client cert and key
with the existing spool credential requirements.

With the enrolled workload and export in place, initialize before the new
marker is captured. For vm37 keep the enrolled observation policy active.

```bash
vetomesh-node-source init
vetomesh-node-source run
```

Initialization requires current identity evidence, a fresh spool, and an
empty cursor directory. It records the export's current end at a record
boundary. Run one source process for the two directories. It owns the spool
and delivers concurrently through the same handle. Each stdout record names
an accepted local `LOCAL_WAL_FSYNC` position. The collector provides the
separate final receipt.

## Report enrolled agent presence

Start the installed source with `vetomesh-node-source run --config NODE.json --presence PRESENCE.json`. For a managed unit, pass the same option through the administrator-owned service configuration. The source sends presence from its own running process after source readiness. It checks the kernel boot ID before each response. This exchange does not depend on a new event or a collector receipt.

On Linux, place the presence config at a trusted absolute path. Use mode 0600 with service ownership, or mode 0640 with root ownership and the service's dedicated primary group. Set `version` to `v1alpha1`, `address` to the exact reader host and port, and `serverName` to the reader certificate's DNS name or IP. Supply `roots`, `certificate`, and `key` as base64-encoded PEM in JSON. The `enrollment` object contains these pins.

| Field | Enrolled value |
|---|---|
| `agentID`, `tenantID`, `clusterUID`, `nodeUID`, `bootID`, `epoch` | The exact agent instance, tenant, cluster, node, boot, and positive epoch of the source spool stream |
| `agentURI`, `agentLeafDigest` | The dedicated TLS client SPIFFE URI with path `/vetomesh/presence/agent/<agentID>` and `sha256:` digest of its leaf DER |
| `readerURI`, `readerLeafDigest` | The dedicated TLS server SPIFFE URI with path `/vetomesh/presence/reader` and `sha256:` digest of its leaf DER |
| `expiresAt` | The enrollment's RFC3339 cutoff |

Use a distinct client certificate with only the client authentication EKU and a reader certificate with only the server authentication EKU. Restart the source with updated enrollment after credential rotation or replacement of the node, boot, or spool epoch. See [the operator reader](../../internal/operator/README.md#inspect-agent-presence) to check the enrolled process.

## vm34 default process observation

Enroll a Tetragon export whose upstream field filter limits
`PROCESS_EXEC` to `process.binary`, `process.arguments` and
`process.pod.{namespace,name,uid,container.{id,name}}`. Retain the response
`node_name` and `time`. Omit other process, parent, and response fields.
Tetragon v1.8.0 preserves response-level `node_labels` outside its event
field mask. The source rejects that extra field. The [live receipt run](../../docs/evidence/one-node-durable-receipt.md)
records the constrained lab setup that produced the exact export shape.
Use the established [vm34 capture and producer procedure](../../tests/qualification/testdata/one-node-observe34/README.md)
with `VM34_SPOOL_CAPTURE=1` for `capture-marker.py`. Configure `MarkerCapture`
to the report in that capture's pre-provisioned private directory. The
capture helper writes one report for the enrolled marker. It records the
digest of the original record without its LF, its device, inode, birth time,
byte range, and the measured exec and source
acquisition times. The report stays local and private. The source reads
the exact authorized bytes at that original export position. The capture
requires `statx` birth time on the open export descriptor.

The source checks actual local CRI against the enrolled boot, workload,
slot and full container ID before admission. It requires the capture
helper's independent Kubernetes and CRI checks around the successful exec,
the exact inert `/bin/echo` or `/bin/busybox` binary and `vm34-` nonce, and
the observation time within the exec interval. A copied line at another
offset, an arbitrary command argument, an additional JSON field, or a marker
without matching capture evidence produces no local admission. The capture
uses Tetragon's default process lifecycle sensor. The `MATCHED` envelope
records the enrolled marker observation. [vm34 capture procedure](../../docs/evidence/one-node-observation.md)

## Marker observation on labeled nodes

Select `tetragon-1.8-marker-projection-v1` for one default process
lifecycle marker on an enrolled containerd node. Use the same event
field mask as vm34. Tetragon v1.8.0 can add response-level `node_labels`
outside that mask. This profile accepts that bounded string map and
discards it during admission. The approved JSON fields are
`node_name`, `time`, and the allowlisted `process_exec`.

In `ProjectedMarker`, independently set `Node`, `Namespace`, `Pod`,
`Slot`, and the exact pre-issued `Marker` matching `vetomesh-` followed
by 24 lowercase hexadecimal digits. Set `CRISocket` to an absolute
Unix socket path for a separately administered scoped CRI v1 reader.
Set `CRIPeerUID` to the reader's nonzero Unix peer UID and
`RuntimeVersion` to the exact containerd version returned by that
reader. Limit the reader to version and the enrolled Pod sandbox and
container read operations. The source checks the actual boot and
authenticates the socket peer. It repeats the live check after saving
the reservation, then verifies the original bytes and report before
appending to the WAL. Kernel instrumentation remains in Tetragon.

Run projected admission as a dedicated nonroot UID with an empty capability set.
Root owns the export,
the capture report and every ancestor directory. Each path must lead to a
regular file with one hard link and no symlink components. Keep group and
other write permissions clear on both files and all ancestors, including
sticky directories. Give the source search permission on the directories
and read permission on the export. Publish the report as
`root:<source group>` with mode `0640`. Keep the cursor and spool private
to the source UID. The vm34 report continues to use mode `0600`.

The independent capture owner supplies the same private report shape
as the vm34 helper, with the enrolled identities and timing, the
original byte range including its LF, and SHA-256 over the original
record without the LF. Keep the capture report and original export
available to verify the origin before creating a reservation and again before
appending it, including after a restart. A
reservation retains the projected JSON, bounded source framing, and
private SHA-256 digests of the original record and the fixed capture
report. The original bytes, label values, and source digests stay
outside the WAL and collector.
After durable append, retries send the exact admitted projection.
The collector's native digest and receipt refer to that projection.

Provision a fresh cursor, spool, and stream instance or epoch before
switching profiles. Enroll the resulting stream with the receiving
store. Deploy the [enrolled marker CRI reader](../../config/cri-read-proxy/README.md)
and provision the independent capture for the selected labeled worker.
The existing vm34 capture helper enrolls the fixed vm34 guest.

## Capture local append timing for G5

Use the approved source enrollment and a private output file owned by the measurement operator. The opt-in run writes only fresh measured append rows to standard output. The default run still reports the local boundary and position.

```sh
(umask 077; set -C; vetomesh-node-source run --config "$SOURCE_CONFIG" --append-evidence > append-capture.ndjson)
```

Each row supplies `stream`, `sequence`, `eventID`, `digest` and `nativeSHA256` for the exact envelope that entered the durable spool. The native digest covers the admitted bytes, including any source projection. The output contains no event body. `startedAt` and `completedAt` are UTC samples around the append call. `elapsedNs` measures the same interval on the source's monotonic clock. The source emits the row after publishing the cursor that acknowledges that local append.

An excluded record, failed write, inconclusive clock sample or previously durable append recovered without its original timing produces no measurement row. A reservation that was still unwritten can produce evidence when it is first appended. Capture output and the source journal are separate. A crash or broken output can leave a committed event without a row. Preserve the observed bytes and keep every planned sequence in the qualification population. [G5 projection and reconciliation](../../docs/development/qualification-evidence.md#project-source-append-evidence)

## vm37 policy-specific tracepoints

Enroll a Tetragon export whose upstream field filter limits
`PROCESS_TRACEPOINT` to `subsys`, `event`, `policy_name`, `action`, and
`process.pod.{namespace,name,uid,container.{id,name}}`. Retain `node_name`
and `time` on the response. The pinned encoder emits the protobuf
field names and one JSON object per line. The adapter rejects duplicate and
extra fields, unrelated events, and records outside the enrolled target
or time floor. [v1.8.0 encoder](https://github.com/cilium/tetragon/blob/v1.8.0/pkg/encoder/encoder.go),
[response schema](https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/events.proto),
[tracepoint schema](https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/tetragon.proto).

The exporter supplies the unqualified `policy_name`. The installed probe
checks the current object UID, active monitor-only policy, node, workload
and sensor. CRI checks the running sandbox and target against the full
container ID. The adapter requires `syscalls/sys_enter_getpid`,
`KPROBE_ACTION_POST`, node `vm37-node`, and the `target` container in
`vm37/vm37-observer`. A current inspection cannot establish which policy
incarnation generated a buffered or rotated record. The installed vm37
profile records eligible name matches as `UnprovenPolicy` and withholds
admission. [v1.8.0 tracepoint construction](https://github.com/cilium/tetragon/blob/v1.8.0/pkg/grpc/tracing/tracing.go)

The Go evidence seam accepts a witness from an independently authenticated
source-side authority that establishes continuous provenance from event
generation through exporter buffering. The witness binds that record's
file incarnation, exact byte range and native digest to the enrolled boot,
namespace, policy UID and observation interval. The installed vm37 path
has no such witness provider. The fixtures exercise the separate seam
with independently recorded evidence.

The two guest profiles preserve the authorized JSON bytes excluding the
LF separator. The labeled-node profile retains the deterministic admitted
projection. The envelope leaves process attribution unset because these records
provide no verified boot-monotonic process start identity.

## Restart and gaps

The cursor binds the source enrollment to a device, inode, birth time,
and file offset. It stages at most one authorized record before appending
to the spool. Restart resolves an ambiguous append using the exact spool
position and digest. Run and drain check that identity before sending any
records. A full spool pauses admission while collection retries.
Use fresh cursor and spool directories for a new boot or enrollment. An
uncommitted reservation that lacks the required provenance stays blocked.
If initialization stops with only its complete staged cursor, rerun
`init` with the original configuration and fresh spool. It validates the
export identity and original EOF, including its record boundary and cursor
anchor, before publishing the stage.

`status` reports the enrolled `Stream`, the existing counters and flags,
and `Gaps` from the last durable cursor. Each entry has a reason and a
gap `Epoch` local to that stream. This sequence is separate from the
enrollment's `Stream.Epoch`. The cursor retains every open interval and
up to eight closed intervals, evicting the oldest closed entry by gap
epoch. `LastEpoch` is the latest assigned gap epoch. `Evicted` is the
cumulative number of evicted entries. Entries can have holes.

| Reason | Opening observation | Closing observation |
|---|---|---|
| `MISSING_EXPORT` | The reader first sees the export path absent and retains the preceding cursor boundary. `ExportMissing` remains set across retries and restart. | The original file is accepted again or a newer export is accepted. A separate truncation can still block admission. |
| `TRUNCATION` | The file is shorter than the saved offset or the bytes at its saved anchor changed. The reader retains the last cursor boundary and blocks admission from that file. | A newer export is accepted. Regrowth of the same file leaves this interval open. |
| `ROTATION` | The reader accepts a newer file and records the old cursor boundary. | The same observation records the new file at offset zero. Unread archives require separate recovery. |
| `OVERSIZED_RECORD` | The reader consumes a prefix beyond the record limit without a delimiter. | A delimiter is consumed on the original file, or a newer file interrupts the discard. `DiscardedThrough` is the exclusive end of the bytes actually discarded from the opening offset on the original file. It includes the delimiter when observed. |

`Opened` and `Closed`, when recorded, carry the file device, inode and birth
time, the byte offset, and the UTC time sampled by the reader. These are
observation boundaries. They provide no exact outage onset, continuous
absence between polls, unread record count, or kernel loss time.
The source omits a UTC sample that regresses against its saved
high-water mark and retains the file boundary and gap sequence.
Upstream losses can occur before any local byte offset exists.
Backpressure and reservation replay do not create gap entries.

Older cursors retain their counters. Active flags without history appear
as intervals with unknown openings and, for an oversized discard, an
unknown original byte range. Their initial epochs are deterministic
migration IDs and carry no ordering claim about the original openings.
The first normal cursor update persists this evidence. An older reader
rejects a cursor once it contains the new history fields.

## Drain and prune

Stop the source and run `vetomesh-node-source drain` with the original
configuration and collector credentials. The command delivers the locally
committed prefix under its original stream and stops after validating the
final receipts. The export, workload and policy may already be gone. A
reserved record stays outside the drain until it has a local spool commit.
`vetomesh-node-source status` also works without live source access.

Delivery leaves records in the spool. Pruning requires a separate authorized
operator to stop the source and use the existing spool administrator command.
If `Pending` is true and `Spool.Tail` is greater than `ConfirmedPosition`,
reconcile the source cursor before retiring that commit.
[Node spool administration](../vetomesh-node-spool/README.md)

Package and command tests use temporary exports, independent evidence
fixtures, and an enrolled local mTLS collector. The [fixed vm34 lab](../../docs/evidence/one-node-durable-receipt.md)
verified actual VM event delivery. The projection tests verify admission,
restart, and the exact receipt for projected bytes. Real labeled-node
delivery and pilot qualification remain open.

The opt-in `TestInstalledProjectedMarkerCommand` exercises the installed
command in an isolated Linux test environment with `VETOMESH_TEST_PROJECTED_COMMAND=1`.
Build the test binary with `go test -c -o source.test ./cmd/vetomesh-node-source`.
In the authorized disposable guest, install it in a root-controlled directory
on an executable filesystem. Both test UIDs (390034 and 390035) need directory
traversal and permission to execute the binary. Keep the binary and all
parent directories protected from writes by those UIDs.
Run the installed binary as root with the opt-in variable above and
`-test.run '^TestInstalledProjectedMarkerCommand$' -test.v`.
The source and CRI peer run that same executable under separate nonroot UIDs.
Their temporary files and socket stay under `/run`, which can remain mounted
with `noexec`. Run with `umask 077` to verify that the two root-owned input
directories grant the source group the required access. The test checks
ownership and modes at first admission and after interruption.
It uses a protected temporary Unix socket and
a loopback mTLS collector with temporary credentials. It verifies the
exact projected WAL and receipt through the command's real evidence path.
