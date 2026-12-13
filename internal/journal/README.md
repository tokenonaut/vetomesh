# Local intent journal

`New` creates an in-memory model for one binding. On Linux, use
`CreateDurable(directory, binding, generation, fence, recovery)` once
when an independent trusted coordinator provisions a new binding. Provision
the empty directory durably in a trusted, stable parent on local storage.
The process must own the directory and deny group and other access. All
writers must honor its exclusive flock.

On restart, use `OpenDurable(directory, expectedBinding)`. Missing state
requires independent recovery. Reinitializing an empty directory after
storage loss would forget its transactions and epochs. The directory
contents alone cannot distinguish that loss from first provisioning.

`Begin` persists the scoped idempotency key, complete request and original
deadline. `Commit` persists the local result under the original generation
and epochs. `AdvanceFence` persists a strictly newer controller epoch.
Exact retries of recorded operations return their original result. Status
requires the original transaction ID. Authentication and authorization of
these calls belong to the trusted caller.

The durable handle samples its own local clock after entering the serialized
transition. A request waiting behind disk I/O is checked at admission or
commit. Elapsed-time checks retain the clock's monotonic reading in the
running process. Status exposes a portable UTC deadline.

A recovered `PENDING` record blocks new admissions until independent
reconciliation. Its original deadline is available in Status. A matching
Begin returns the saved record and `ErrReconcile`. Advancing its controller
fence preserves this restriction. Legacy records without dispatch evidence
remain uncertain. A missing create-response UID alone does not prove absence
of dispatch.

On Linux, `Observe` coordinates a trusted adapter for one enrolled target
and a fixed observation policy. The caller supplies the authorized request
and authenticates the peer. The journal binds the adapter's enrollment and
policy digest to the request snapshot. It validates generation, fencing and
recovery epochs. It serializes the operation under the binding's writer lock.
The adapter receives the original local deadline and a synchronous dispatch
check. After inspecting identity and ownership, the adapter rechecks elapsed
time, the original UTC bound and cancellation immediately before the write.
A clock step during the inspection can therefore leave an intent pending.
Final confirmation checks the same bounds after the independent backend read.

Creation requires independently verified absence. The journal syncs the
pending intent with `CreateDispatch: NOT_DISPATCHED`. After its final checks,
the adapter invokes the dispatch callback. The journal syncs
`POSSIBLY_DISPATCHED` before the adapter can send the request. The adapter
rechecks its deadlines and guards after that sync. The journal then persists
the UID returned by the backend's create response. A fresh backend read must
match that UID before the journal records the new generation. An unload
requires the UID of the current recorded activation on the same target. The
trusted adapter must condition deletion on that UID. The journal records
removal only after the adapter independently verifies absence.

A create on a new snapshot requires the previous recorded generation to have
a verified unload. An absence reading from a different snapshot leaves the
original ownership unresolved. The journal checks the full ownership history.
Overlapping creates in an older journal or a committed generation without a
backend witness require independent reconciliation. The original transactions
remain available through `Status`. Reconciliation cannot confirm current
ownership or absence from a conflicting history. Before completing a pending
operation, it checks that operation against the recorded owner. A pending
create without durable proof that it was never dispatched blocks confirmation
of a recorded activation. An initialized journal with no recorded backend
transactions can admit its first create after verifying absence on its
enrolled snapshot.

Confirmation of backend state requires a fresh read. Exact observation
retries retain the original deadline. Recovery of a pending observation
performs no backend mutation. A missing create-response UID, changed object,
changed enrollment or unavailable backend leaves the operation unresolved.
An expired deadline or stale epoch prevents completion of a pending
operation. Its history remains available through `Status`. Generic `Commit`
cannot complete an observation transaction.

`AbandonObservationCreate` requires separately authorized recovery at the
current generation and epochs. It matches the original peer, transaction,
grant digest and target snapshot. It requires a pending `NOT_DISPATCHED`
create and a fresh verification of backend absence. The journal records
`ABANDONED` and advances the recovery epoch in one save. The original
generation, deadline, and spent transaction ID and idempotency key remain in
the record. A matching replay returns the terminal record without accessing
the backend. Recovery preserves any existing suppression and any valid
recorded owner. Absence on the abandoned create's snapshot establishes absence
only for that snapshot.

Each durable mutation writes a private versioned snapshot, syncs its file,
renames it over the previous snapshot, and syncs the directory. A failed
storage operation fences the open handle. Close it and reopen the binding
to discover which complete version survived. Recovery validates the checksum,
binding, scoped requests, feasible deadlines and generation transitions,
including fence order across committed generations. It discards
a private interrupted staging file only after validating the saved snapshot.
The persisted UTC clock watermark also prevents rollback after restart.
An active process additionally enforces its original elapsed-time deadline.

The journal retains up to 4096 transactions. Each portable request timestamp
is limited to 128 bytes. Committed snapshots are limited to 16 MiB of
encoded data and 16 MiB of allocated file blocks. Replacement needs space
for one additional snapshot. Filesystem metadata, journal space and transient
allocation during a write require extra capacity. A deployment that needs
a hard physical ceiling should use a filesystem quota.

Durability assumes local storage honors file and directory fsync and atomic
same-directory rename. Checksums cover accidental corruption. A hostile
writer, rollback of the complete volume, node loss, cross-node transactions,
and replicated storage require independent controls.
