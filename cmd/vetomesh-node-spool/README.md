# Node telemetry spool

`vetomesh-node-spool` is a Linux command for retaining and delivering already-redacted native source records. Go producers can use `internal/telemetry.Spool` from an asynchronous worker. Both paths use the existing native event identity and exact observation bytes.

## Provision independent inputs

Create a private empty directory owned by the worker on a local filesystem. Keep its parent directory trusted and stable. Provision the source identity and named receiver independently of data from the producer.

Save a spool configuration with these fields:

```json
{
  "ID": "node-spool-1",
  "Stream": {
    "TenantID": "lab",
    "ClusterUID": "cluster-1",
    "NodeUID": "node-1",
    "BootID": "boot-1",
    "AgentInstanceID": "agent-1",
    "Epoch": 1
  },
  "DestinationID": "lab-collector",
  "Boundary": "FINAL_DESTINATION_COMMIT",
  "MaxRecords": 1800000,
  "MaxBytes": 4294967296
}
```

The existing collector binary reports `FINAL_DESTINATION_COMMIT` for its named file-backed store. Its actual guarantee is determined by the deployed backend and local storage. Use the same stream in the collector's enrollment for the worker's TLS client leaf. Allocate a separate spool and enrollment when the source's boot, agent instance, or epoch changes. Keep the old spool and its enrolled client identity available to drain the old stream. [Collector configuration](../../internal/collector/README.md)

Save a separate destination configuration. Keep it and the TLS materials under administrator control. Delivery verifies the server certificate and hostname and requires a fresh TLS 1.3 handshake with the enrolled client certificate before sending native bytes. The collector verifies and authorizes that client independently. Use the same `Stream` value as the spool profile. `ID` names the collector's commit boundary.

```json
{
  "ID": "lab-collector",
  "Stream": {
    "TenantID": "lab",
    "ClusterUID": "cluster-1",
    "NodeUID": "node-1",
    "BootID": "boot-1",
    "AgentInstanceID": "agent-1",
    "Epoch": 1
  },
  "Boundary": "FINAL_DESTINATION_COMMIT",
  "Origin": "https://collector.example.org:8443",
  "CAFile": "/etc/vetomesh/collector-ca.pem",
  "CertFile": "/etc/vetomesh/collector-client.pem",
  "KeyFile": "/etc/vetomesh/collector-client.key"
}
```

## Enqueue and deliver

For a collector provisioned with compact storage, add `"Batch": true` to the destination JSON. Each checkpoint then requires the exact ordered set of per-event receipts. Missing, altered or reordered receipts leave the entire group available for replay. The default destination profile sends individual events. Both profiles use the independently enrolled stream and fresh mutual TLS connection.

```bash
vetomesh-node-spool init --dir /var/lib/vetomesh/spool --config spool.json
vetomesh-node-spool enqueue --dir /var/lib/vetomesh/spool --config spool.json < input.ndjson
vetomesh-node-spool recover --dir /var/lib/vetomesh/spool --config spool.json
vetomesh-node-spool deliver --dir /var/lib/vetomesh/spool --config spool.json --destination destination.json
vetomesh-node-spool stats --dir /var/lib/vetomesh/spool --config spool.json
```

Each line on standard input supplies the source sequence as a decimal string, the observed fact, and the original redacted bytes in base64. Optional process attribution uses `hostPID` and a decimal-string `startTimeNS` together.

```json
{"sequence":"1","fact":"MATCHED","native":"Zml4dHVyZQ=="}
```

Keep a producer copy until stdout reports a durable position. The command commits input in bounded groups and flushes the remaining group at EOF. SIGTERM releases the spool lock even when stdin is idle. After interruption, retry any record whose durable position was unconfirmed. Producer code can set its own group deadline or flush via `Spool.AppendBatch`. Replaying already accepted input after interrupted output returns the same positions. New source sequences must increase within the provisioned stream. Changed content at a retained source position is a conflict. An unaccepted lower sequence is rejected. Pressure reports the first affected source position and leaves the submitted group uncommitted.

`deliver` sends one bounded prefix, up to 128 events by default. Use `--follow` to poll and retry with capped backoff. Each exact verified receipt advances the eligible prefix. The spool persists its last verified receipt and checkpoint together. An unverified response stops that prefix. A lost response can lead to exact redelivery after restart. The collector deduplicates by its independently derived event identity. A receipt records delivery and preserves the source's observed fact.

Only one process can open a spool at once. Sequence separate CLI invocations for batch jobs. A node worker can enqueue and deliver concurrently using the same open Go spool. The worker's enqueue path holds no network connection and works while the collector is unavailable.

## Inspect skipped source sequences

Run this diagnostic before pruning. Use the same private directory and enrollment as for `stats`.

```bash
vetomesh-node-spool gaps --dir /var/lib/vetomesh/spool --config spool.json
```

The command takes the spool lock and performs normal open-time recovery. It does not enqueue, deliver or retire records. It uses up to eight extra bytes per retained position for the sequence index snapshot. Keep the report private. It identifies the source but contains no event payloads.

The first NDJSON line has schema `vetomesh.spool.gaps.v1`, `spoolId`, the enrolled `stream` (including boot, agent instance and epoch) and these decimal strings.

| Field | Meaning |
|---|---|
| `tailSequence` | Last accepted source sequence. Zero for an empty spool. |
| `retiredSequence` | Last retired source sequence. Zero before any retirement. |
| `sequenceGaps` | Count of skipped sequence numbers between accepted records over the spool lifetime. |
| `retiredGaps` | Part of that count inside the retired prefix. Exact intervals there are no longer available. |
| `rangeCount` | Number of interval lines that follow. |

Each subsequent line gives inclusive decimal strings `first` and `last` in ascending sequence order. For example, accepted sequences 7, 9 and 13 yield ranges 8–8 and 10–12. Retiring through 9 leaves `sequenceGaps` at 4 and `retiredGaps` at 1. The interval 10–12 remains visible using 9 as the last retired position.

Accept a report only on exit zero with the entire header and the stated number of rows. The sum of interval lengths plus `retiredGaps` must equal `sequenceGaps`. No range is inferred before the first accepted event or after the tail. A skipped number alone does not establish a loss reason or upstream coverage. Correlate with producer evidence for the same stream and epoch. Preserve reports before retirement if exact historical intervals are required.

## Reclaim storage explicitly

Run `prune` with the same `--dir` and `--config` to retire fully acknowledged segments. This operation discards their native content after making the retired position durable. Retired source positions remain ineligible for admission and their payloads become unavailable locally. An acknowledged record in a segment that still contains an undelivered record is retained. An empty or uninitialized directory is never repaired by adopting legacy data. Preserve VMW1 directories and continue using their existing reader independently.

`stats` reports tail, acknowledged and retired positions, retained count, segment count, and charged bytes. The byte limit includes retained segment allocation and a metadata staging allowance. Filesystem directory, inode and journal space are outside that charge. Use a volume quota for a hard limit on all filesystem usage. Sequence gaps between newly accepted positions persist across restart. Pressure rejection and failed delivery counters are per process. Report actual upstream loss from producer evidence.

The local durability claim assumes working file and directory fsync, atomic same-directory rename, and Linux flock. A successful append means it is recoverable on that local storage. A matching collector receipt records the named sink's boundary. These facts do not imply replication, node-loss survival, or an end-to-end exactly-once guarantee.
