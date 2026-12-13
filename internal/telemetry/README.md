# Offline telemetry contract

`BuildEnvelope` preserves an already-redacted native source record and its
observed fact. The source stream position (tenant, cluster, node, boot, agent
instance, epoch, and sequence) determines the event ID. The content digest
distinguishes an exact replay from changed data at the same position. PID reuse
and boot changes do not preserve process identity. This representation is not
the complete native Protobuf envelope.

`Queue` bounds pending events by count and native payload bytes. Overflow does
not evict a previously queued event; `Push` returns the rejected stream
position and reason to the caller. The queue is volatile. It does not record
upstream losses, persist gaps, guarantee crash recovery, or acknowledge
durability.

`Collector.Ingest` compares the source stream with a peer binding passed by a
trusted caller. It issues a separate `RECEIVED_DURABLY` receipt only after an
injected store returns proof for that exact event, digest, and configured
boundary. The store is responsible for atomic commit, exact-replay
deduplication, conflict rejection, and retaining replay state independently
from any downstream export window. If that state is unavailable, the store
must fail closed.

Collector authentication, a production collector store, external export and
response dispatch remain open. Collector tests inject a persistence contract.
A receipt leaves the source event's verdict unchanged.

## Segmented Linux delivery spool

The [node telemetry spool](../../cmd/vetomesh-node-spool/README.md) provides bounded asynchronous append, replay, and authenticated delivery to the real collector. Initialize a separate enrolled spool explicitly. It preserves native bytes and source identity, verifies collector receipts before checkpointing, and only prunes on an explicit retention operation. The independent VMW1 API below remains available for existing directories.

## Linux node-local WAL

The asynchronous telemetry worker can open a dedicated directory with
`OpenWAL(directory, maxRecords, maxBytes)`. The operator must durably
provision this directory in a trusted parent on the same local filesystem.
Use an empty directory or a directory from a previous run. The effective
user must own it and deny all group and other access. All writers must honor
the directory lock. Keep the directory and its ancestors stable while open.

`Append` returns a one-based `WALPosition` after syncing the complete
record, renaming it to its final position and syncing the directory.
The result means local persistence on the named filesystem. It carries no
collector acknowledgement. Each position retains the original stream,
epoch, sequence, process identity, observed fact and redacted native bytes.
An exact retry returns the existing position. Different content at that
event ID returns `ErrConflict`, including after restart.

`Replay(position)` returns a verified envelope. The first position is 1.
The position immediately after the tail returns `io.EOF`. Recovery checks
record versions, lengths, checksums, positions and identities. It discards
a private interrupted staging file only after validating the directory,
even if the process stopped between creating the file and setting its
permissions. The writer explicitly sets mode 0600 before writing the record.
A failed write, rename or sync returns zero and fences this handle. Close
and reopen it before retrying. If a whole rename survived an uncertain
directory sync, recovery syncs the directory before serving that position.

The limits cover record count and data allocation, including the staging file.
Before creating a file, the writer rounds its encoded length up to the
filesystem allocation unit. After file sync and again on recovery, it charges
the greater of this estimate and the file's allocated 512-byte block count
in bytes. A filesystem can transiently allocate extra blocks during a write.
If those blocks exceed the budget, the writer removes the staging file and
syncs the directory before reporting capacity. If the writer stops first,
recovery removes the validated staging file and its extra blocks after checking
all committed records. Recovery preserves the files and fails if the committed
records exceed either limit or the staging file could not have been admitted
under the configured count and rounded logical size limits.
Directory blocks, inodes and filesystem journal space are outside this bound.
Use a filesystem quota when the deployment needs a hard storage ceiling.

At capacity, `WALPressure.Gap` identifies the
rejected stream, source epoch and sequence with reason `WAL_CAPACITY`.
The producer retains this event and records any actual loss. Admitted events
stay in place. Receipt-authorized pruning and durable loss accounting remain
separate integration work. Run disk I/O outside the kernel decision path.

The durability boundary assumes a local filesystem and storage that honor
file and directory fsync, atomic same-directory rename and Linux flock.
Process restart can replay committed events. Checksums detect damaged
records. Hostile directory edits, rollback of the complete storage volume,
node loss and replicated durability are outside this boundary. The tests
exercise process termination, interrupted writes and injected sync failures.
