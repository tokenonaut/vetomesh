# Node observation runtime

The Linux `vetomesh node-runtime` commands manage the single-owner vm37
observation profile. The only native policy is the namespaced
`syscalls/sys_enter_getpid` tracepoint. The adapter writes its fixed CRD and
reads the sensor separately. A verified handle records the sensor and CRD
state at inspection time. An event match requires separate runtime evidence.

## Provision

Build the regular `vetomesh` binary with `make build`. Install the
[node planner selection](node-planning.md) and the [vm37 adapter's guest
prerequisites](../../tests/qualification/testdata/one-node-observe37/LAB.md).
The broker uses the exact enrolled guest, owner, sensor, CLI digest and
service-account credential selected by that adapter. Create the following
root-owned directories on the node before starting the service.

| Path | Mode and purpose |
|---|---|
| `/etc/vetomesh` | `0755` or more restrictive. Root owns each file. Grant individual reader groups access with file mode `0640`. |
| `/run/vetomesh` | `0755`. The broker creates two Unix sequence-packet sockets and assigns each to one enrolled UID with mode `0600`. |
| `/var/lib/vetomesh` | `0755` or more restrictive. Use persistent local storage that honors directory and file fsync. |
| `/var/lib/vetomesh/node-observe` | `0700`. Provision once as an empty binding journal. Preserve this directory across restarts. |

`/etc/vetomesh/node-runtime.json` contains the fields of
[`noderuntime.Config`](../../internal/noderuntime/broker_linux.go). Supply
`Version` (`v1alpha1`), binding UUID, tenant, cluster UID, exact release
digest, two distinct non-root Unix UIDs and base64-encoded raw Ed25519 public
keys for primary and recovery authorization. Keep both signing keys outside
the broker and plugin. Set `Enrollment` to the complete vm37 Tetragon enrollment.
Encode initial generation, controller fence and recovery epoch as decimal JSON
strings. The first controller fence must be positive.

Run `vetomesh node-runtime init` once under independent administrative
provisioning. Run `vetomesh node-runtime serve` as root. Subsequent starts
reopen the existing journal. The primary and recovery sockets must both bind
before either can accept requests. A lost or ambiguous journal requires independent
recovery. Control the service restart policy through the deployment supervisor.

## Measure and prepare

From the enrolled primary Unix account, send a prepare request.

```sh
printf '%s\n' '{"command":"prepare"}' | vetomesh node-runtime request
```

The broker emits one `WAITING_FOR_RUNTIME` record for each acquisition. Route
each record's `challenge` object to its independently provisioned producer.
Starting a refresh retires the previous proposal. Concurrent refreshes are
rejected. Suppression and fencing cancel any acquisition in progress.
The producer commands read that object on standard input.

| Challenge | Producer command | Installed file |
|---|---|---|
| `VMR2` | `vetomesh node-runtime binding-source` | `/etc/vetomesh/binding-producer.json` |
| `VMC1` | `vetomesh node-runtime capability-source` | `/etc/vetomesh/capability-producer.json` |

Each producer file uses the case-sensitive fields in
[`producerConfig`](../../internal/observation/node_producer_linux.go).
Install the exact server IP, TLS name, server leaf DER SHA-256 digest, server
roots, own client certificate and private key, registered peer, Pod UID,
container ID, original intent revision, K3s executable SHA-256 and release
selection. The producer sends measurement bytes only after the pinned server
requests the enrolled client certificate on a fresh handshake. PEM bytes use base64 in JSON. Give the two processes distinct
keys. Both require read access to the named local CRI. Treat this as a trusted
node measurement role.

The producer verifies the K3s binary before using its fixed CRI read
commands. It brackets a ready sandbox and running container with the boot
identity, repeats their status reads and requires exact metadata. The
capability producer also measures its executable and the visibility of the
fixed getpid tracepoint. It reads the unique GNU build ID from running kernel
notes in sysfs and hashes the decompressed bytes from procfs `config.gz`.
It reports the cgroup version when its process membership and the filesystem
at `/sys/fs/cgroup` agree. A missing interface or ambiguous layout leaves
that field unknown. These observations describe the producer's namespaces.

The capability producer accepts an optional installed `Kubernetes` enrollment.
Configure `Origin` with the HTTPS API origin, `Roots` with the base64-encoded
CA PEM, `ServerKeyDigest` with the SHA-256 digest of the API certificate's
DER SubjectPublicKeyInfo, and `Bearer` with its read-only credential. Provision
a distinct key for this API. Its reader needs GET on the following resources.

| Resource | Required read |
|---|---|
| API server | `/version` |
| Node | `vm37-node` |
| Pod | `vm37/vm37-observer` |
| Node Lease | `kube-node-lease/vm37-node` |

The producer brackets the API version read with matching object revisions.
It checks the ready Node, local boot ID, assigned Pod and running container
against the local CRI. It requires a fresh Lease owned by the Node and caps
the evidence window at the Lease expiry. A matching repository-qualified
digest in both CRI ListContainers and ContainerStatus and the enrolled Pod
status identifies the workload image reference. Equivalent pullable-reference
prefixes are normalized. Missing, changed or conflicting image evidence leaves
that digest unknown while the stable container identity remains usable. A failed API
read leaves the Kubernetes dimensions unknown. The producer repeats the CRI
read and verifies its enrollment again before sending the frame.

### Optional running Tetragon identity

For the reviewed vm37 Linux/amd64 profile, the trusted node measurement
process can also populate `backendName` and `backendVersion`. An
administrator who already operates that process with access to the sensor
socket, its peer's procfs cgroup and executable can add `Kubernetes.Sensor` to the
capability producer enrollment. Set `PodName`, `PodUID` and the full
`containerd://` `ContainerID` from independent sensor inventory.
Set `SocketDevice` and `SocketInode` to the decimal device and inode of
`/run/tetragon/tetragon.sock`. The API credential needs one additional
named GET for that sensor Pod in `kube-system`. Refresh the enrollment on
sensor or socket replacement. Set `ExecutableDigest` to the SHA-256 of the
daemon executable obtained independently from the reviewed Linux/amd64 image.
Use the `sha256:<hex>` format. A peer executable larger than 512 MiB or an
unavailable independent pin leaves backend identity unknown.

Enroll the receiving broker separately in the producer's `SensorReader`.
Set `Profile` to `vmc1-negative-tetragon-v1` only after confirming that the
reader accepts this extended diagnostic. Bind its exact server certificate
digest in `LeafDigest`. An absent profile, an unknown profile or a different
receiver leaf selects the original canonical negative report. Refresh this
enrollment when rotating the reader certificate.

The producer brackets a single unary `GetVersion` call with stable sensor
Pod reads inside the existing Node, boot, workload and Lease checks.
It requires the enrolled running, ready `tetragon` container and the
[reviewed Linux/amd64 image](../evidence/one-node-observation.md). On
the same Unix connection it checks the root-owned protected socket, device,
inode, root peer UID, peer container cgroup and the actual running executable
digest. The producer holds the named socket inode, connected transport,
`SO_PEERPIDFD` and executable descriptors across the final CRI, Kubernetes
and enrollment reads. After verifying the receiving TLS peer and reloading
the enrollment, it reads the named Node, target Pod, Lease and sensor Pod
once more. Each must still match its original revision and scope. A changed
target, Node, boot or Lease withholds the combined Kubernetes measurements.
A changed or deleted sensor Pod withholds only the two backend fields.
The producer rechecks enrollment after these reads and checks the socket,
live peer, cgroup and running executable immediately before frame encoding. The response is bounded to 128
bytes. Only a v1.8.0 daemon response agreeing with the enrolled image
supplies a version. The server implements this call by returning its
running version. [Upstream wire contract](https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/sensors.proto#L215-L218)
and [daemon implementation](https://github.com/cilium/tetragon/blob/v1.8.0/pkg/server/server.go#L504-L506).

The shipped units grant no sensor socket access to this producer. The raw
Tetragon socket also exposes control operations. Keep it confined to an
existing administratively trusted measurement owner. Unprivileged plugins
and the central reader use the enrolled VMC1 output. An installation lacking
this boundary, procfs access or a peer PID descriptor leaves both backend
fields unknown. The image reference pins identity for this measurement.
`backendBuildDigest` and qualified hook support retain their separate
evidence requirements.

The installed producer sends an authenticated `UNKNOWN` when dimensions
lack evidence. The report lists each remaining dimension, including provider
and mode, exact node OS image, CNI and backend build, adapter, application
build, startup gate, persistent policy capabilities and qualified hook
support. Labels, the selected release and tracepoint visibility cannot
qualify the hook or establish the deployment provider.

### Explicitly enrolled worker producers

Copy the exact installed public adapter `Enrollment` object into
`WorkerEnrollment` in both producer files. Omit `K3sDigest`. The worker
producers check their local hostname and boot, and the scoped CRI reader
supplies the exact target Pod UID, full container ID, runtime version,
namespace, workload name, and running regular `target` slot. Provision
`WorkerCRI` with `Socket`, `PeerUID`, `Device`, `Inode`, and
`RuntimeVersion`. Use the exact
`/run/vetomesh-cri-read/binding/containerd.sock` or
`/run/vetomesh-cri-read/capability/containerd.sock` for the producer role.
For the socket-activated package, use the socket's actual numeric owner
and gRPC connection peer UID of 0. Keep the two upstream scopes separated
and provision independently checked pins. [Scoped CRI readers](../../config/cri-read-proxy/README.md)

The worker VMC1 source uses the protected API origin, CA, and API serving
key digest from the worker enrollment. Provision the same values in
`Kubernetes` with the narrow named GET credential. It corroborates the
Node and target reservation labels, workload image, and current Node
Lease. The enrolled sensor Pod name, UID, container ID, namespace, and
platform image must agree with the running sensor. Set
`SensorReader.BrokerIdentity` to true for the authenticated broker
`GetVersion` proof. The capability producer, node planner, and broker use
the same `WorkerSensor` executable, device, and inode pins from the shared
enrollment.
A raw CRI content ID can establish a stable container identity. The
direct workload profile requires matching digest-bearing CRI List and
Status references and the Kubernetes runtime image. The [enrolled index
alias profile](../../config/node-observe/README.md#provision-one-enrolled-worker)
instead verifies the original direct request and config IDs through scoped
CRI and requires the Kubernetes and CRI status references to agree. A
missing image or owner statement leaves the result `UNKNOWN`.

The complete worker profile uses `enrolled-worker-observe-profile-v1` and
the six independent roles below. Its evidence signature domain is
`vetomesh/enrolled-worker-observe-evidence/v1/ROLE\n` followed by the
canonical statement JSON. The statement subject adds `WorkerSnapshot`.
The canonical live digest also includes `WorkerSnapshot` and
`SensorImage`, `SensorSocketDevice`, and `SensorSocketInode`. The snapshot
binds the worker's endpoint, selectors, target, and sensor identity pins.
The live digest binds the
measured sensor daemon executable, and the qualification statement binds
the exact report and observed compatibility tuple. The guard attestation's
signer is distinct from the measurement, release, TLS, and API identities.
The worker claims
observation of the single getpid tracepoint. Persistent startup gating
and host reboot qualification require separate evidence.

### Complete vm37 OBSERVE profile

The installed `node-runtime capability-source` can publish a complete
`vm37-observe-profile-v1` frame. The producer needs the running vm37
Linux/amd64 host, complete kernel/LSM/BTF observations, a visible getpid
tracepoint, an exact CRI target, a current Kubernetes Node/Pod/Lease, the
independently verified running Tetragon identity above, and six current
owner statements. It compiles the action-free policy for the enrolled owner
with its executing compiler. The planner verifies the T02 compiler report for
the selected release and compatibility record. It compares its own compiled
bytes with the native layer.

| Source role | Evidence the enrolled operator must obtain |
|---|---|
| `platform` | Actual provider, operating mode and booted node image digest for this Node and boot. |
| `dataplane` | Running CNI name and version, and its measured dataplane mode on this Node. |
| `backend` | The measured artifact identity of the deployed Tetragon build. Bind the reviewed image and independently identified running executable to that build digest. |
| `adapter` | The deployed adapter build digest and version from its artifact owner. |
| `application` | The actual application build identity of the repository-qualified workload image independently observed through CRI and the Pod API. |
| `qualification` | A signed observation of the `sys-enter-getpid` hook for the exact assembled build and dimensions. Include the tested startup gate and ordered persistence capabilities. Use `Report` and `ReportDigest` to link the original T02 compiler report for this release and compatibility record. |

Install `/etc/vetomesh/observe-profile-evidence.json` in the trusted
producer's filesystem view with root ownership, mode 0640 and its dedicated
reader group. Use the existing protected configuration directory. The file
contains only the public signed envelopes. Keep each signing key with its
independent operator. The fixed-profile binary has no evidence-signing entry
point. Existing unit privileges and runtime socket requirements still apply.

In `capability-producer.json` keep the `Kubernetes.Sensor` and
`SensorReader` enrollments described above. Add `Profile` with its `Profile`
field set to `vm37-observe-profile-v1`, the policy `Owner`, exact
`ReaderLeafDigest`, public DER `BindingCertificate`, and the original T02
`Policy`, `Publisher` and `Attestation` bytes. Set `Sources` to an object
keyed by the six lowercase roles above. Each entry contains an Ed25519
`PublicKey`, the active `EnvelopeDigest` and original `NotBefore` and
`ExpiresAt` times. Independently install `Profile.Profile` and the active
`Profile.Sources` pins in the reader's `node-plan.json`. Both ends verify
the original signatures and the T02 signer and revocation identities.
The source keys must all differ from each other and from the TLS, API,
release publisher and attestation keys used by the profile.

The [wire types](../../internal/observation/profile_evidence.go) define
the exact compact Go JSON encoding. The evidence file has the six
capitalized role fields in declaration order. Each envelope has a
`Payload` JSON object and base64 `Signature`. Sign the UTF-8 bytes of
`vetomesh/vm37-observe-evidence/v1/`, the lowercase role, one LF and
the original compact payload. SHA-256 hashes use the `sha256:<hex>`
form. Each subject binds the tenant, enrolled source and revision, cluster,
Node/boot, Pod/slot/container, owner, release/variant/record/report, exact
operation/prototype and a digest of the independently observed live inputs.
The qualification additionally binds the SHA-256 of compact JSON with the
complete `Build` and `Dimensions` fields in that order. The hook fact's
`EvidenceDigest` identifies the original signed qualification envelope,
including its issuer signature and observation window. The plan's
`ReportDigest` identifies the T02 compiler report. Several hook observations
can refer to the same compiler report and native artifact. Each source supplies
its own observation time and an exclusive expiry within five minutes.
Refresh from the actual source before rotating both active envelope pins.
The complete authenticated frame, including all six original envelopes,
must fit the existing 64 KiB limit.

#### Canonical platform statement example

The [unsigned example inputs](examples/vm37-platform-input.json) come from
one successful run of the installed integration fixture. Its host, CRI and
Kubernetes rows describe a synthetic deployment. The sensor RPC used a
local Unix socket and the measured test executable. The fixture's source
observations produced the compact `Live` bytes before the producer compared
the result with the independently signed release. `PlatformStatement`
contains the complete subject and the platform operator's three fields.
All six signers bind this same subject, each with its own measurement.

To reproduce the exact bytes for the platform signer, run the following
from the repository root. This ASCII-only example preserves the field order
from the wire types. Its recorded times and identities are fixture values.

```sh
python3 - <<'PY' > platform.msg
import hashlib
import json
import sys
from pathlib import Path

example = json.loads(Path("docs/development/examples/vm37-platform-input.json").read_bytes())

def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")

statement = example["PlatformStatement"]
live_digest = "sha256:" + hashlib.sha256(compact(example["Live"])).hexdigest()
assert live_digest == statement["Subject"]["LiveDigest"]
message = b"vetomesh/vm37-observe-evidence/v1/platform\n" + compact(statement)
assert len(message) == 1226
assert hashlib.sha256(message).hexdigest() == "b85698c45b6119b861630fbb12ac2111a83d9d4fbf81a8b9db96fb3d43d50771"
sys.stdout.buffer.write(message)
PY
```

Byte 43 (offset 42) is the LF between the role and the statement. The
first payload byte is `{` and the last is `}`. An Ed25519 platform authority
signs the whole message. To verify a returned raw 64-byte signature with
its independently enrolled public key, use
`openssl pkeyutl -verify -pubin -inkey platform-public.pem -rawin -in platform.msg -sigfile platform.sig`.
The envelope stores the original payload as a JSON object and the signature
as standard padded base64. Hash the original compact envelope bytes to set
`Sources.platform.EnvelopeDigest` on both ends. The example contains no
signature or signing key.

On an enrolled worker, run the following command as the existing capability
producer UID in its protected filesystem view. Capture stdout privately for
the independent measurement owners.

```sh
vetomesh node-runtime capability-subject
```

The command reads `worker-capability-measurement.json` and checks the
capability UID and configuration in `node-binding-supervisor.json`.
Install the files in the existing capability role configuration directory
as root-owned mode 0640 for its reader group. The shared input uses the
existing producer fields `Version`, `ServerLeafDigest`, `WorkerEnrollment`,
`WorkerCRI`, `Peer`, `PodUID`, `ContainerID`, `IntentRevision`, `Pin`,
`Kubernetes` and `SensorReader`. Keep only the scoped Kubernetes read
credential there. Use the same enrolled worker scope and broker identity
pins described above. The exporter uses the role's existing mounts,
named Kubernetes GETs, scoped CRI requests and authenticated broker
`GetVersion`. It never opens the VMC1 transport configuration or the
six-envelope evidence file.

To use the same input for VMC1, put `WorkerMeasurementDigest` in
`capability-producer.json`. Set it to `sha256:` followed by the lowercase
hex digest of the original shared file. Move the measurement fields to
that file. Keep the matching `Version` and `ServerLeafDigest`, broker
address, transport TLS credentials and the existing signed-evidence
`Profile` in the producer configuration. The VMC1 producer rejects a
digest mismatch or mixed shared and inline measurement settings. It
rechecks both files before publishing. Workers that keep the original
inline VMC1 configuration can continue to use it without the new digest.

A current acquisition returns `UNSIGNED_MEASUREMENT_INPUT`, the compact
JSON objects `subject` and `live`, `liveDigest`, and the observation
window `startedAt`, `observedAt` and `expiresAt`. Use the original nested
JSON bytes. The SHA-256 of `live` equals both `liveDigest` and
`subject.LiveDigest`. Any missing or changed acquisition input yields
`UNKNOWN` with a reason and without either canonical object or their
digest. Every result has `activationAuthorized: false`. The command does
not send a VMC1 frame, sign a statement, create a broker plan, or change
Kubernetes. Keep observations and scope identities within the review
group.

The source owners each verify their own measurements before signing
against the common subject. The `missing` list names dimensions without
independent measurements in the export, including the deployed provider's
booted node image and qualified hook support. Release expectations supply
the OCI selection. A subsequent normal acquisition still recomputes the
subject and checks all six original envelopes. For each changed live
identity or scope revision, measure again, obtain new statements, and
stage matching active pins on producer and reader. A mismatch withholds
the complete plan.

At publication the producer checks the Kubernetes objects, then rereads the
CRI target, image and local host facts. It rechecks the original evidence
file, enrollment, held daemon identity and expiry before sending. These
are sequential observations within a bounded acquisition. A missing, changed
or conflicting source withholds the complete report. Original signer, source, challenge and lease cutoffs bound
the resulting plan. Withdrawing evidence at the producer prevents fresh
publication. A previous frame can remain current through its original
cutoff. Changing reader enrollment invalidates the process-held plan
through its existing configuration guard. A reader enrolled for this
profile rejects legacy positives. All readers retain their original
negative report handling.

The [installed integration test](../../internal/observation/profile_acceptance_linux_test.go)
uses local test authorities and controlled host/CRI/API inputs. It compares
the resulting OBSERVE native digest and covers withdrawal, role substitution
and conflicting measurements. Real platform qualification still requires
independent evidence from the six operators for each declared build.
The ordinary planner outputs `activationAuthorized: false`.

A separately enrolled complete VMC1 provider can supply current measurements
through the same protocol. The broker compiles the sealed [planner](node-planning.md)
receipt and reads the lease profile from the same signed release. A successful
`OBSERVATION_PROPOSED` reply includes the plan digest, intent revision,
target, immutable release, backend snapshot digest, Linux boot time in
nanoseconds and maximum signed lease duration. The serialized proposal is
for review and grant signing. The broker retains the current in-process plan.

## Signed requests

The primary signer may authorize `activate`, `unload` or `advance-fence`.
The recovery signer may authorize `suppress`, `restore`,
`restore-initial-absence`, `abandon-create` or `withdraw`.
Use the fields in [`Grant`](../../internal/noderuntime/broker_linux.go).
Bind the exact tenant, binding, release, boot ID, intent revision, original
plan and intent digests, backend snapshot, expected generation, controller
fence, recovery epoch and transaction. The operation has an exclusive UTC
deadline and execution budget. The grant also specifies original lease
expiry and absolute boot-clock bounds. Boot clock values are nanoseconds
from `CLOCK_BOOTTIME`, including suspend. Use the same boot for each value.
A new activation requires the signed release's lease duration and expiry action.
Set the input `request_digest` to an empty string. The broker computes it
from the complete signed grant.

Generate the bytes on the signing host.

```sh
vetomesh node-runtime canonical-grant < grant.json > canonical.json
{ printf 'vetomesh/node-grant/v1\n'; cat canonical.json; } > grant.message
openssl pkeyutl -sign -rawin -inkey authority.pem -in grant.message -out grant.sig
```

Send a JSON request with `command` set to `execute`, `grant` containing the
exact compact JSON object from `canonical.json`, and `signature` containing
standard base64 of `grant.sig`. Use `vetomesh node-runtime request` for the
primary account and `vetomesh node-runtime recovery` for the recovery account.
The Linux kernel authenticates the socket peer. The broker independently
verifies the role-specific signature and rechecks the installation, clock and
current plan at admission and just before a primary write.

Use the identical grant and signature after a lost response. Set `command`
to `status` for explicit readback. A known transaction cannot run a second
backend write. A pending create without its original UID remains unresolved.
An expired lease reports `ENFORCEMENT_EXPIRED`. The signed retention profile
keeps the handle for independent inspection or authorized withdrawal.
After a process restart, a matching live sensor and CRD may report
`HANDLE_VERIFIED_HEARTBEAT_UNKNOWN` until a current plan is available.

## Consume one projected Binding

Run the three `node-runtime binding-*` commands as the broker's enrolled,
non-root primary Unix user. Install `/etc/vetomesh/node-binding-agent.json`
as a root-owned regular file with mode `0640` and a dedicated reader group.
The [configuration fields](../../internal/noderuntime/binding_selection_linux.go)
select one HTTPS API origin, trusted PEM CA, read-only bearer token, policy
namespace, Binding name and API UID, parent Deployment name and UID, tenant,
cluster, node, boot, Pod and full container ID. Set `Owner` to the owner in
the protected broker enrollment for that node. Enroll the release
digest, compatibility record ID, authorization policy ID and independent
primary Ed25519 public key. Binary fields use base64. Set `Version` to
`v1alpha1`. Set `BindingGeneration` and `DesiredGeneration` to the positive
API and desired Deployment generations as numbers. Set `Fence`, `Recovery`
and `JournalGeneration` to the current broker counters as decimal strings.
Use the Binding's API UID as the broker's binding UUID. Restrict its Kubernetes
Role to `get` on `mitigationbindings` in the `vetomesh.security.example`
group with `resourceNames` containing exactly the enrolled name. Bind that
Role only in the enrolled policy namespace. Rotate the file when any pin or
credential changes. Keep producer credentials, signing keys and the recovery
socket outside the agent account.

1. Trigger `vetomesh node-runtime binding-offer` when the enrolled Binding is
   projected. Its stdout is NDJSON. Forward each `WAITING_FOR_RUNTIME`
   challenge to the corresponding independent producer described above. Both
   challenge frames share a fresh attempt digest. The final offer identifies
   the complete central selection, exact Kubernetes resource version, current
   local proposal, journal generation and backend snapshot. A missing source
   or unmatched selection withholds the offer. An authenticated capability
   gap is returned with the unavailable result.
2. The independent primary authority checks the current central decision,
   resource version, target, epochs, budget, validity and local proposal.
   The central approval's `planDigest` and `targetSnapshotDigest` have their
   own meanings. The local execution grant uses the broker's
   `LocalPlanDigest` and `BackendSnapshot`. The central `expectedGeneration`
   identifies the predecessor Deployment decision. The execution grant uses
   the broker's `JournalGeneration`. Authorize the correspondence explicitly
   by signing the ordinary `activate` Grant with the offer's
   `BindingSelectionDigest` and `BindingResourceVersion`. Use its stable
   `TransactionID` and `IdempotencyKey`. The stable intent digest, variant,
   approved budget, adapter, effect, scope and release must match. Bound the
   grant and both lease clocks by the original Binding deadline. Preserve the
   exact signed request on the signing or supervisory host.
3. Run `vetomesh node-runtime binding-submit < signed-request.json`. The
   consumer checks the signature and performs scoped journal readback first.
   Only a definite `TRANSACTION_NOT_FOUND` permits an execution attempt.
   It checks the current retained plan and re-reads the named Binding after
   authenticating the primary broker socket and immediately before sending.
   The broker opens the root-installed Binding enrollment independently and
   reads the named object through its own HTTPS client. For every fresh
   Binding-bound grant, including a direct primary socket request, it checks
   the selection digest, UID, resource version, current proposal and journal
   before admission. It repeats the API check after the adapter's last
   inspection and immediately before the backend write. A change at that
   point leaves the admitted intent pending with zero backend writes.
   Kubernetes replacement or revocation can race that final check. Independent
   broker suppression advances the durable recovery epoch.
4. Trigger `vetomesh node-runtime binding-status < signed-request.json` on
   restart or after a lost reply. Submit and status both inspect the original
   signed transaction. A status-only Kubernetes update permits readback of
   the same selection. A fresh submission requires the current resource
   version. Reconcile from a supervisor on Binding projection, decision
   delivery or process restart. On an unavailable dependency, retry with
   bounded exponential backoff from one to ten seconds while the original
   authorization is current. At expiry, wait for a new independent decision.
   Reacquire an offer when the retained proposal expires. A different signed
   payload for an already admitted transaction requires reconciliation.

The result reports dispatch and handle state separately. A verified handle
describes the broker inspection. Event evidence comes through the enrolled
telemetry path. The current capability producer can return `UNKNOWN` on the
installed path. The integration checks use a private HTTPS API, Unix sockets,
an inert backend and a durable journal.

## Independent recovery

`suppress` increments the selected binding's recovery epoch and durably
fences activation. It can run with the sensor and Kubernetes offline.
`withdraw` uses a separate signed operation and the original creation UID.
Deletion pins the UID and resource version. A different boot, replaced object
or missing witness prevents deletion. `restore` requires a subsequent
recovery epoch and a fresh independent adapter inspection of the original
enrollment. The current generation must have a durable witness. A recorded
activation requires its exact UID. A recorded withdrawal requires confirmed
absence. Pending state and foreign handles keep the suppression in force.

A suppression before the first transaction pins the enrolled backend snapshot
at generation zero. The recovery signer may authorize `restore-initial-absence`
for the next epoch on that snapshot. The broker checks the complete journal
history and verifies that the CRD and sensor policy are both absent.
An older pristine journal with an unpinned suppression needs a fresh signed
suppression at the next epoch to pin its snapshot. Restoration permits a
later activation with a fresh grant at the recorded recovery epoch.

`abandon-create` resolves a pending OBSERVE create with durable
`NOT_DISPATCHED` evidence. A failed Binding recheck before the dispatch sync
can leave this evidence. The broker records `POSSIBLY_DISPATCHED` before it
can send the first POST. It checks the Binding again after the sync before
sending that request. A rejection at that point also retains the conservative
`POSSIBLY_DISPATCHED` record.
A lost backend POST reply, a refusal after dispatch, or a legacy record with no dispatch
evidence stays outside this recovery action, even when the policy is absent.

After a lost submit reply, give `vetomesh node-runtime binding-status` the
original signed execute request. While the grant's historical authorization
is current, an exact pending `NOT_DISPATCHED` create returns
`RECONCILIATION_REQUIRED` with the journal record, even if its Binding is
deleted or replaced. Status returns the history with handle `UNKNOWN`.
Live handle evidence still requires the current enrolled Binding.

Use a new recovery grant and its own transaction ID. Set `OriginalCreate`
to an object with `TransactionID` from the original create and `RequestDigest`
to `sha256:` followed by the lowercase hex SHA-256 of the original compact
canonical grant bytes. `Operation` still names the current journal generation,
fencing epoch, recovery epoch and enrolled snapshot. `NextEpoch` must be the
current recovery epoch plus one. The broker checks the exact original grant
reference and verifies that the CRD and sensor policy are currently absent.
Recovery performs only backend reads and one durable journal transition.

Run the signed request through `vetomesh node-runtime recovery` using the
recovery account. `RECOVERY_EPOCH_RECORDED` includes the original journal
record in state `ABANDONED`, with its original generation and deadline.
An exact recovery retry at the same scope returns the saved result.
The original primary grant returns `CREATE_ABANDONED` while its historical
authorization is current. The original transaction ID and idempotency key
remain spent. Future creates require a fresh grant at the new recovery epoch
and a current Binding where applicable. If recovery began with the binding
suppressed, it stays suppressed. Use separately authorized `restore` to
clear that suppression after verifying the current backend state. At the
initialized generation, restoration based on abandonment requires that every
transaction is an abandoned create for the same enrolled snapshot.

With the primary broker stopped, a node administrator can feed the same signed
recovery request to `vetomesh node-runtime offline-recovery`. The process
reopens the existing journal under its exclusive lock.

### Recover an enrolled worker with the broker stopped

Use the packaged `vetomesh-observe-worker-offline-recovery.service` for one
signed worker recovery operation. Stop the primary broker explicitly and
keep it stopped throughout the drill. Leave the existing enrollment and
journal in place. The same exclusive lock arbitrates broker and recovery
access. The recovery unit has no service dependency that starts or stops
the broker or the proof helper.

Start the enrolled worker's sensor proof helper separately when the action
requires sensor readback. Supply the dedicated recovery API token and
original enrolled sensor on their installed paths. The helper authenticates
the recovery unit using its fixed cgroup, root peer and pinned executable.
Suppression can record a recovery epoch without the API, sensor or proof
helper. See the [worker package configuration](../../config/node-observe/README.md#provision-one-enrolled-worker).
Restoration requires fresh corroboration from the Kubernetes named read
and the authenticated Tetragon policy list. A lost or changed sensor
cannot corroborate absence.

Have the independent recovery authority sign one `execute` request for
the exact current journal scope and intended recovery action. While the
recovery unit is inactive, stage the packet at the fixed path in the
root-owned mode `0700` directory created by the package. Replace the
staged file atomically as root and keep it at mode `0600`.

```sh
install -o root -g root -m 0600 /private/recovery-request.json /run/vetomesh-recovery/.request.new
mv -T /run/vetomesh-recovery/.request.new /run/vetomesh-recovery/request.json
systemctl start vetomesh-observe-worker-offline-recovery.service
```

The unit reads only the installed request file. A successful exit prints
only `RECOVERY_EPOCH_RECORDED` or `OWNED_OBSERVATION_ABSENT`. For
`suppress`, the former attests only to a durable suppression transition.
The unit authenticates the recovery signer and enrolled scope before opening
the journal. A refusal, cancellation or uncertain completion exits nonzero.
The command reports `RECOVERY_NOT_CONFIRMED` when it cannot confirm the
outcome. Unit logs contain status labels only.

Read back the journal and, where required, the exact policy and sensor
state independently. An interruption can leave a completed journal step
or an unresolved backend result. Keep the broker stopped while resolving
it. An exact manually started retry of the original signed bytes retains
the stock lease and journal retry rules. Remove the staged request from
`/run/vetomesh-recovery` after readback. Each invocation requires an explicit
start. Active-owner withdrawal requires separate verification with an
owned policy present.

## Checks and boundaries

Run `go test -race ./internal/noderuntime ./internal/observation ./internal/journal`.
The checks use temporary Unix sockets, distinct signing keys, actual local
Linux reads, synthetic CRI and sensor responses, verified TLS peers and
temporary signed OCI layouts. The CLI serves only the qualified observation
shape. Registry B hardware qualification, live acceptance of the installed
broker, node event WAL and end-to-end collector delivery have separate gates.

## Native event handoff to the node spool

The [node source command](../../cmd/vetomesh-node-source/README.md) reads
the authorized Tetragon JSON export and delivers through the existing
node spool, outside the broker's write path. The vm34 path requires the
independently captured default-sensor marker and checks its byte range,
digest, time window, and live CRI identity before admission. Its `MATCHED`
fact describes the enrolled observation.

The vm37 adapter verifies the current policy and workload. Tetragon's
tracepoint export gives the policy name alone. Applying exact policy
provenance to a buffered or rotated record requires an independently
authenticated source-side incarnation witness. The installed vm37 source
counts eligible name matches as unproven and withholds admission. The
[prior vm37 capture](../../tests/qualification/testdata/one-node-observe37/LAB.md)
remains evidence for its own recorded observation.

The cursor preserves assigned positions across an ambiguous append and
reports observed rotation, truncation and missing-export intervals.
`drain` delivers the committed prefix under the original enrollment after
the source disappears. A separate authorized spool operation retires
acknowledged records.

For #38 (archived), independent
QA still needs an approved live vm34 observation run with the enrolled
workload, an excluded workload and a harmless sentinel. Compare the
authorized export, spool and collector digests. Exercise restart, rotation,
identity reuse, loss, collector outage and drain for the declared profile.
Record original IDs and sequences, observed gaps, retained capacity and
the named collector's final receipt.
