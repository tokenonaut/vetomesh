# Supervised Linux node observation

`vetomesh node-runtime binding-supervise` runs the [installed Binding consumer](node-runtime.md) for one enrolled `MitigationBinding`. It obtains the existing broker challenges, routes them to independent node measurement roles and presents the exact broker-backed offer to an approval owner. The root broker retains authority over `OBSERVE` activation. The supervisor uses the named Binding's read-only Kubernetes enrollment and the public primary verification key.

## Opt-in installation

Use the [opt-in Linux systemd package](../../config/node-observe/README.md) to stage the broker, supervisor and two measurement roles.

Provision the existing broker, Binding consumer, and distinct VMR2 and VMC1 measurement enrollments first. Give the supervisor the UID enrolled on the broker's primary socket. The recovery socket and signer remain under separate authority. Give the measurement processes access to their own configuration and the installed local measurement prerequisites. Keep both producer keys and the Kubernetes Binding reader token in their respective roles' readable files.

Install root-owned `/etc/vetomesh/node-binding-supervisor.json` with mode `0640` and a group limited to the processes that read it. Use four distinct nonzero UIDs. The values below are examples.

```json
{
  "Version": "v1alpha1",
  "SupervisorUID": 2301,
  "BindingProducerUID": 2302,
  "CapabilityProducerUID": 2303,
  "ApprovalUID": 2304
}
```

Under root-owned `/run/vetomesh`, provision a directory for each endpoint. Each directory belongs to its endpoint UID. Give the supervisor search permission and permission to connect through the socket's group. Use a setgid directory with mode `2750` and an appropriate group to inherit that group for the socket. Limit directory write access to its owner.

| Endpoint | Path | Process |
| --- | --- | --- |
| Binding measurement | `/run/vetomesh/binding-producer/supervision.sock` | `vetomesh node-runtime binding-source-serve` |
| Capability measurement | `/run/vetomesh/capability-producer/supervision.sock` | `vetomesh node-runtime capability-source-serve` or an independently enrolled complete VMC1 provider |
| Approval mailbox | `/run/vetomesh/binding-approval/supervision.sock` | `vetomesh node-runtime binding-approval-serve` or an independently operated local endpoint |

The role services listen on `AF_UNIX` `SOCK_SEQPACKET`. They authenticate the caller's UID through `SO_PEERCRED`. The supervisor authenticates each listener's UID before sending any data. Each producer receives one JSON `NodeChallenge` datagram of at most 4,096 bytes. It publishes only through its existing authenticated broker channel. The local response is exactly `PUBLISHED` after a successful publication or `WITHHELD` on failure. `PUBLISHED` covers the delivery of a producer result, which may report `UNKNOWN`. The broker evaluates that result and decides whether it can build an offer. If an unclean service exit leaves a socket path, the role owner must verify the old listener has exited before removing its stale socket.

Provision `/var/lib/vetomesh/node-binding-supervisor` on persistent local storage under root-owned `/var/lib/vetomesh`. The state directory belongs to the supervisor UID and uses mode `0700`. Start one supervisor for this state directory. Start the new entry point only where the operator has provisioned all three peers and the state directory.

On [an enrolled worker](../../config/node-observe/README.md#enable-worker-binding-supervision), use the worker supervisor unit and the worker broker's named Binding selection. The VMR2 producer reads `binding-producer.json` through its own role mount. Its matching worker enrollment pins the local hostname, boot, Pod, container and exact CRI proxy at `/run/vetomesh-cri-read/binding/containerd.sock`. The producer uses the enrolled broker challenge address and its own client key through the existing TLS channel. VMR2 needs neither the vm37 K3s executable nor the sensor socket. The capability producer still needs its separate CRI and sensor evidence and a complete capability profile. `WAIT` is a normal approval response for a current offer. The supervisor retains the offer for a later poll and withholds dispatch until it checks and durably stages a matching signed request.

## Approval exchange

The approval owner listens at the fixed approval path under the enrolled UID and authenticates `SupervisorUID` with `SO_PEERCRED`. Each connection carries one [`BindingOffer`](../../internal/noderuntime/binding_agent_linux.go) JSON datagram of up to 160 KiB. Reply with exactly `WAIT` while there is no decision. To approve, return the original signed `Request` JSON envelope with `command` set to `execute`, sized at most 160 KiB. Use the existing [canonical grant and signature rules](node-runtime.md#signed-requests). The offer contains the exact selection, Binding resource version, transaction and idempotency IDs, local plan digest, backend snapshot and time bounds for independent review. The supervisor checks these values and the original Ed25519 signature. The approval mailbox can return a reviewed envelope produced by a separate signer.

A current offer stays byte-identical across approval polls. Replacing the Binding, withdrawing its trust, losing the retained source output or expiring the offer prevents use of that offer. A fresh grant must match the current Binding resource version and current proposal. The existing consumer and broker repeat these checks before any new admission, and the broker requires the current recovery epoch.

Before a submission the supervisor syncs the exact signed envelope and its directory. Each Binding UID and desired generation maps to its own private `grant-<digest>.json` slot. Startup reads the original bytes for the enrolled slot. The consumer performs signed journal readback first. A definite `TRANSACTION_NOT_FOUND` can lead to submission only while the original authorization and retained proposal remain admissible. A committed transaction can still be read back within its existing authorization bounds after a status-only Binding update or a lost reply.

A slot stays pinned to its approved grant after expiry. Independently resolve an ambiguous broker outcome before rolling forward. For a legitimate new desired generation, stop the old supervisor, explicitly re-enroll the Binding, producer and broker inputs for that generation, and restart against the same state directory. The new intent uses a separate slot and needs its own current offer and independent approval. The existing journal scope, generation, fencing and recovery checks still apply. The supervisor retains old slot files and never uses their grants for the new intent.

The supervisor runs serial cycles of at most 30 seconds. Local peer dials have a two-second limit and exchanges have an eleven-second limit. Repeated states back off from one to eight seconds. Standard output contains bounded JSON state changes with dispatch and broker handle status. The supervisor cancels socket waits and retry timers when it receives a shutdown signal.

## Publish enrolled Binding status

The supervisor can publish one `ObservationReadback` condition, the corresponding typed `status.operation`, and `status.snapshotExpiresAt` on its exact enrolled MitigationBinding. Provide a separate status-only ServiceAccount. The existing named GET credential and signed broker readback remain independent. Store the new bearer in protected `/etc/vetomesh/node-binding-status.json` in the supervisor's filesystem view, with root ownership, mode 0640 and the supervisor's private group. The JSON fields are `Version` set to `v1alpha1` and `Token` set to that bearer. Give this file only to the supervisor. Omitting the file keeps local reporting. [Node package role paths](../../config/node-observe/README.md#provision-the-vm37-roles)

Render the [example admission and RBAC](../../config/rbac/vetomesh-observe-binding-status.example.yaml) for one enrollment. Set unique policy and policy binding names. Set the exact Binding namespace, name, UID and Kubernetes generation, cluster, node UID, boot, recovery epoch and intent digest. Use the actual ServiceAccount username and its immutable UID. Use the approved operation's transaction and local plan digest, the desired generation and the committed journal generation expected for that activation. The operation's local plan digest is in the approved node grant. The Binding spec carries the independently approved central plan digest.

Install the admission policy and its Deny binding before the named status role binding. Use an administrator-controlled token to verify both authorized readback and denied direct out-of-scope writes before releasing the token to the supervisor. Keep the status ServiceAccount unused by workloads and keep TokenRequest authority independent. Remove the RoleBinding before retirement or changes to the admission enrollment. A replacement Binding or recreated account requires separate authorization even when its name is unchanged.

The supervisor leaves the initial offer and submit path alone because status writes advance Kubernetes resource version. After a successful signed status query on the committed transaction, it uses the broker's original inspection window. The portable cutoff rounds down to the CRD timestamp precision and cannot exceed the signed lease or original Binding window. An authenticated loss of evidence can withdraw the exact prior sample the supervisor read before calling the broker. A newer sample keeps its own cutoff and can become unknown after that cutoff. The archived operation keeps its original observation time and cutoff. A Binding without a prior owned report stays without readback until a signed inspection supplies proof. Consumers compare the current recovery epoch, approved intent and cutoff before using the report. Status carries no semantic effect or coverage claim. [Binding status schema](../../config/crd/mitigationbinding.md)

Each patch checks UID, resource version and generation and preserves unrelated status fields. The supervisor confirms an uncertain response through GET without retransmitting it. `statusPublication` reports the status write outcome in the local diagnostic. `CONFIRMED` identifies exact readback. `RECORDED_HISTORICAL` means the matching observation expired before confirmation. `UNCONFIRMED`, `REJECTED` and `WITHHELD` carry no positive claim. A new successful broker inspection may supply new evidence without renewing the original lease.

Run the isolated API authority check with pinned Kubernetes and etcd binaries.

```bash
.venv/bin/python -B tests/qualification/testdata/mitigation-binding-crd/status_owner.py "$CRD_ASSETS"
```

## Optional approval mailbox

Add `ApprovalPrimaryKey` to `/etc/vetomesh/node-binding-supervisor.json` to enable the supplied mailbox. Its JSON value is the base64 encoding of the same raw 32-byte Ed25519 public key used by the installed Binding consumer. Give the approval process access to the shared supervisor config and its own private state only. It needs no signer key, Kubernetes credential, producer credential, or broker socket. The optional key is unnecessary with a separately implemented approval endpoint.

Provision `/var/lib/vetomesh/node-binding-approval` on persistent local storage under root-owned `/var/lib/vetomesh`. The directory belongs to `ApprovalUID` and uses mode `0700`. Start `vetomesh node-runtime binding-approval-serve` as `ApprovalUID`. The mailbox checks `SupervisorUID` before reading a packet. It processes one connection at a time with a five-second socket deadline. The existing supervisor authenticates the approval listener before sending its offer.

The mailbox durably stages one current private `offer.json` record. `offer` contains the exact packet as base64 and `offerSHA256` identifies the decoded bytes. Read the record in a private review environment. Decode `offer` and verify its SHA-256 against `offerSHA256`. Have the independent signer produce the canonical signed request for that offer through the existing approval workflow. The existing grant signature covers the selected Binding and digests. The mailbox pairs the exact packet SHA with the original signed envelope when the approval owner imports it.

As `ApprovalUID`, atomically place the signed request at `/var/lib/vetomesh/node-binding-approval/signed-request.json`. Use a regular file owned by `ApprovalUID` with mode `0600` and one hard link. Run `vetomesh node-runtime binding-approval-supply <offer-sha256>` with the `sha256:` value from the reviewed record. The mailbox checks the signature, selected Binding, resource version, generation, proposal digests and time bounds. The next matching poll receives the original request bytes while they remain current. A missing decision yields `WAIT`. These commands report generic errors and keep payloads out of logs.

The mailbox retains one offer and its decision. A different offer atomically retires the previous decision. Changing the installed supervisor config requires a fresh staging and approval. The supervisor's separate durable slot owns admitted grant readback across restart. The mailbox requires a regular local filesystem supporting advisory locks, atomic same-directory rename and directory sync.

## Evidence boundary

The offline supervisor tests use the actual Binding consumer, root-broker protocol and private durable journal, with an inert backend and independently exercised local peers. They cover absent and stale approval, lost reply, status-only update, restart, explicit re-enrollment, source loss, trust withdrawal, recovery suppression and cancellation.

The mailbox socket fixtures cover peer rejection, exact offer and request bytes, restart, file safety, same-offer replacement, supersession, expiry, and config rotation. Installed account and directory provisioning need separate node acceptance.

The supplied installed VMC1 producer can report `UNKNOWN`. A live positive run needs an independently enrolled complete capability source and a qualified node. This implementation supplies no live K3s measurement, kernel event, enforcement evidence or G2 pass.
