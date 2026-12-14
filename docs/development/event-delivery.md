# Trace an event from export to receipt

The node source can advance past a Tetragon record without sending it.
The collector can commit a record while the node still reports it as pending delivery.
To distinguish these cases, compare the export cursor, the local write-ahead log (WAL) and the collector receipt.

The [architecture overview](../architecture.md) shows where this asynchronous path branches from policy management.
The [specification](../spec/SPEC.md#10-telemetry-and-response) describes the target pipeline.
This guide follows the installed HTTPS receiver and its named file store.

## Check what entered the spool

The [Linux source](../../internal/nodesource/source_linux.go) starts at the end of a complete export record during initialization.
It checks each new candidate against an independently provisioned profile.
The profiles admit different evidence.

| Profile | Evidence available | Result |
|---|---|---|
| [vm34 marker](../evidence/one-node-durable-receipt.md) | Independent capture of a default sensor process event, including its original file range and digest, plus live workload checks | The enrolled marker reached the collector. No custom policy was loaded. |
| [vm37 policy](../evidence/observation-owner.md) | The current policy UID and a buffered tracepoint naming the policy | The installed reader lacks a witness linking the tracepoint to that UID at observation time. For a matching candidate it increments `Statistics.UnprovenPolicy` and skips the record. |
| [Projected marker](../../internal/nodesource/projection_linux.go) | Independent capture and workload evidence for a labeled node | The source removes node labels before local append. The [projection tests](../../internal/nodesource/projection_linux_test.go) cover the admitted bytes. |

The vm37 ownership trial and the vm34 delivery trial used different events.
The vm34 receipt cannot close the missing provenance step for vm37.

## Match a retry to the original event

[BuildEnvelope](../../internal/telemetry/envelope.go) derives the event ID from the stream and source sequence.
The stream contains `TenantID`, `ClusterUID`, `NodeUID`, `BootID`, `AgentInstanceID` and `Epoch`.
Restarting the sequence requires a new instance or stream epoch with corresponding enrollment.
Keep the original stream available to drain its existing records.

| Value | What to compare |
|---|---|
| `eventID` | Same position in the same source stream. A retry preserves this ID. |
| `nativeSHA256` | SHA-256 of the admitted native bytes. For a projected marker, use the projection. |
| `digest` | Envelope digest over the event ID, process ID, source fact and native bytes. |
| `boundaryID` and `boundary` | The configured store and its required commit boundary. |

When a producer supplies process attribution, the process ID includes the host PID and monotonic start time within the boot.
This distinguishes a reused PID. The installed node source leaves that optional attribution empty.

The [receiver](../../internal/collector/receiver.go) matches the verified TLS client certificate to its enrolled stream.
It rebuilds the envelope and submits it to the store.
The [delivery client](../../internal/telemetry/spool_delivery.go) checks the receipt against the event and destination before advancing the checkpoint.
In batch mode, a missing or reordered receipt leaves the [entire group available for replay](../../internal/telemetry/group_delivery_linux_test.go).

## Work through a lost reply

Consider a synthetic source with four acknowledged records and no retired segments.
One more admitted marker gets sequence 5. The installed reader uses its next WAL position as the sequence.
The example assumes individual delivery and a collector that retains its committed records.

| Transition | `Pending` | `ConfirmedPosition` | `Spool.Tail` | `Spool.Acknowledged` |
|---|---|---:|---:|---:|
| The source saves a reservation for the marker. | true | 4 | 4 | 4 |
| The WAL append completes. The source crashes before updating its cursor. | true | 4 | 5 | 4 |
| The restarted reader verifies the existing tail and finishes the cursor update. | false | 5 | 5 | 4 |
| The collector commits event 5. The reply is lost. | false | 5 | 5 | 4 |
| The node retries the same envelope and checkpoints the verified receipt. | false | 5 | 5 | 5 |

Two recovery checks prevent duplication at different stages.
The [source recovery test](../../internal/nodesource/source_linux_test.go) exercises a completed append with an outstanding reservation.
The reader compares the event ID and digest at the reserved position before completing the cursor update.
The [store replay test](../../internal/collector/store_linux_test.go) checks that identical input preserves the original commit evidence after reopening.
Changed bytes under the same identity produce a conflict.

The local append establishes `LOCAL_WAL_FSYNC` on the node.
The collector reports `RECEIVED_DURABLY` at `FINAL_DESTINATION_COMMIT` after the file store synchronizes the record and directory.
The vm34 trial exercised collector process restart. Disk loss, replication and downstream delivery require separate evidence.
The source fact remains `MATCHED`. Neither checkpoint establishes `DENY_RETURNED` or `OPERATION_DENIED`.

## Diagnose a missing receipt

Use the original enrollment while the source and other spool owners are stopped.
The [status command](../../cmd/vetomesh-node-source/main_linux.go) opens the cursor and spool exclusively.
It needs no live export and sends no events.

```bash
vetomesh-node-source status --config "$SOURCE_CONFIG"
```

| Observation | Interpretation and next check |
|---|---|
| `Offset` advances while `Spool.Tail` stays fixed | Check `Statistics.Excluded`, `Statistics.UnprovenPolicy` and the source gap history before investigating transport. |
| `Pending` is true and the tail equals `ConfirmedPosition` | The reservation has no WAL commit. Check local capacity and source evidence. A drain can send only committed records. |
| `Pending` is true and the tail is one position ahead | Preserve the tail until the reader reconciles the reservation. Retiring it early removes the record needed for verification. |
| `Spool.Acknowledged` trails the tail | The node lacks a checkpoint for that suffix. Check collector availability, stream enrollment and the named destination. A lost reply can produce the same state. |
| Acknowledgment reaches the tail but disk use stays high | The [spool](../../cmd/vetomesh-node-spool/README.md) retains acknowledged records until an administrator retires eligible segments. |

Inspect [source gaps](../../internal/nodesource/gaps_linux.go) and [sequence gaps](../../internal/telemetry/spool_gaps_linux.go) separately.
Source gaps describe missing exports, rotation, truncation or oversized records. Their gap epochs are local to the stream.
The spool counts skipped sequence numbers between accepted records.
For example, a producer submitting sequences 7 and 9 leaves one skipped number.
The installed reader can skip an export record before assigning any sequence.
Even consecutive WAL entries cannot establish a complete upstream stream.

See the [source procedures](../../cmd/vetomesh-node-source/README.md) for reservation recovery and the [collector guide](../../internal/collector/README.md) for downstream verification.
