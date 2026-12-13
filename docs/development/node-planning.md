# Installed node observation planner

`vetomesh node-plan` compiles the action-free Tetragon policy from the
[vm37 observation profile](../evidence/observation-owner.md) or an explicitly
enrolled observation worker. Its tracepoint is
`syscalls/sys_enter_getpid`. The harmless executable used to generate a
sentinel in the original experiment is a test driver. The selected effect is
`OBSERVE` with `NODE_RUNTIME` scope.

## Installed inputs

On Linux the process reads `/etc/vetomesh/node-plan.json`. The parent
directories and file must be root-owned and only root may write them. Use a
regular file with mode `0640` and a dedicated reader group. The process opens
the directory chain without following symlinks. The file contains private
credentials. Keep it outside the repository. The command accepts no arguments.

The strict JSON object uses the following case-sensitive field names.

| Fields | Administrator provisions |
|---|---|
| `Version`, `Revision`, `Owner` | `v1alpha1`, positive installation revision and the 32-character lowercase hex vm37 owner |
| `IntentRevision`, `IntentDigest` | Positive revision and SHA-256 digest of the installed intent |
| `Origin`, `PodToken`, `NodeToken`, `KubernetesCA` | Enrolled Kubernetes HTTPS origin, separate Pod and Node read-only bearer tokens and trusted PEM roots |
| `PodUID`, `ContainerID` | Exact Pod UID and full `containerd://` identity of the regular `target` container |
| `Listen`, `RuntimeCA`, `ServerCertificate`, `ServerKey` | Address for the two successive TLS listeners, trusted client roots, server certificate chain and matching private key in PEM format |
| `Binding`, `Capability` | Two distinct [runtime enrollments](../../internal/observation/enrolled_binding.go), each with its own source identity, client URI, leaf digest and expiry |
| `Layout`, `Policy`, `Publisher`, `Attestation` | Absolute local OCI layout path and original [T02 trust documents](trust.md) |
| `Pin` | `Registry` (HTTPS origin), `Repository`, `Manifest`, `Policy`, `Attestation`, `Report`, `Variant`, `Record` and positive `TrustRevision` |
| `Build` | All fields of the exact [BuildFingerprint](../../internal/capabilities/probe.go), including executing compiler and signed native payload digests |

Encode the seven byte fields (four TLS materials and three T02 documents)
using standard base64. Use the JSON field names declared by
`BindingReaderEnrollment` for the two nested enrollments. Their tenant,
cluster, node UID, boot ID, trust revision and slot must agree. Each producer
needs its own private key and the trusted server identity. The two verified
TLS leaf public keys must differ.

For the complete installed vm37 producer, enroll the exact reader profile and
its six independent source pins. [Installed profile evidence](node-runtime.md#complete-vm37-observe-profile).

### Explicitly enrolled worker

Install the exact public runtime `Enrollment` object as `WorkerEnrollment`
in the planner and both producers. Set its `Worker` version to
`enrolled-worker-v1`. The top-level owner, Node UID, boot ID, Pod UID,
container ID, API origin, and CA must agree with the corresponding planner
fields. The Node and fixture Pod must carry the enrollment owner's reserved
selector labels as well as their enrolled hostname and observation labels.
Install the original worker admission guards and a current attestation from
their independent authority. Planner acquisition and proposal validity end by
the attestation cutoff. An activation grant's lease must also fit within it.
The planner uses the enrolled Pod namespace for LIST and WATCH. Both
inventory credentials require the enrolled CA, TLS hostname, and API serving
key digest before the reader sends credentials or accepts rows.

Set `Profile.Profile` to `enrolled-worker-observe-profile-v1`. Install the
six independent source pins in `Profile.Sources`. The shared enrollment's
`WorkerSensor` pins the running daemon executable digest and Unix socket
device and inode.
The original TLS and source epoch checks apply. The private VMR2 and VMC1
frame headers use the SHA-256 of
`vetomesh/enrolled-worker/challenge/v1\n`, the 32 decoded challenge bytes,
and the ASCII adapter enrollment snapshot digest in that order. Each
producer computes this digest from its protected enrollment. The two
frame magics and legacy vm37 challenges retain their original format.

Provision a signed worker release with advisory
`VETOMESH-ENROLLED-WORKER-OBSERVATION`, assessment
`Observe getpid on the enrolled worker workload.`, and permission profile
`enrolled-worker-observe`. The measured compatibility tuple uses
`startupGate` equal to `none` and `persistentPolicyCapabilities` equal to
`["none"]`. The compiled native layer remains action-free and must match
the signed artifact byte for byte. The broker checks the exact worker
snapshot, executable digest, and native bytes before it publishes a
proposal and before it uses an activation grant.

### Prepare the native artifact

Compile the worker policy offline with the same serializer the installed
planner uses.

```sh
vetomesh node-runtime worker-compile-policy < enrollment.json > worker-policy.json
sha256sum worker-policy.json
```

Supply one strict JSON object of at most 4 MiB with the intended `Owner`
and an explicit, valid `Worker` profile. The compiler checks the owner,
worker names and selectors, image references and any supplied OCI alias
proofs, and the HTTPS API identity fields. Runtime UID and socket pins and
the signed admission guards may be supplied later. Use the same namespace,
owner and selector values in the final enrollment.

On success, stdout contains the compact, action-free
`TracingPolicyNamespaced` JSON for the regular `target` container and the
`sys_enter_getpid` tracepoint. Preserve those exact bytes as the OCI
`NATIVE_POLICY` layer. Formatting the JSON changes its digest. The command
does not contact Kubernetes or produce a report, signature or grant.
The [release verifier](trust.md) and installed planner still require the
independently validated build, matching original compiler report and
current runtime evidence.

## Acquisition and compilation

Run `vetomesh node-plan` as the unprivileged enrolled reader. The process
verifies the pinned OCI wrapper, detached signatures, selected compatibility
record, compiler report and native layer. It reads complete Pod and Node
lists and keeps their original watches open. Exactly one label-selected Node,
Pod and regular container must match the installed identities.

Standard output is NDJSON. The process emits a `VMR2` challenge followed by
a `VMC1` challenge. Each contains the listener address, earliest acquisition
time, intent revision and a fresh attempt digest. Route each challenge to its
enrolled producer. Each producer measures its own data and sends one
length-prefixed frame on its mutually authenticated TLS connection. The
capability producer reports the complete build and compatibility dimensions
and scoped facts with their evidence digests. The process corroborates boot
ID, architecture, kernel release, BTF digest and active LSM order through its
own kernel interfaces. It hashes its running compiler image.

The compiler independently serializes the audited namespaced policy for the
installed owner and requires byte equality with the signed native layer.
A success record contains a plan, copied measurements, source revisions,
target identity, report and artifact digests, native policy and a conservative
expiry. The overall command deadline is 30 seconds. An unsupported, stale or
conflicting measurement returns a rejection and exit code 1. Invalid arguments
return exit code 2. A measured incompatibility identifies the exact fact, its
state and its reason, including a missing observation or explicit lack of support. Success returns exit code 0 and
`activationAuthorized: false`.

## Lifecycle handoff

Call `planner.PlanNode(ctx, emitChallenge)` for a process-owned plan. Keep its
context alive and use `plan.WithCurrent(func(planner.NodePlanData) error)` for
short in-memory work. Each call samples the installation and kernel identity
after acquiring the observation guards, then rechecks the release and time
bounds. These samples describe the point of admission. Cancellation, changed Kubernetes objects,
compiler or host drift, observed policy replacement and expired evidence
retire the plan. Serialized output is a point-in-time proposal. The lifecycle
owner must independently verify authorization, ownership, leases and recovery
state before a backend change.

## Verification scope

The loopback acceptance test uses two independent TLS identities, an HTTPS
Kubernetes fixture, synthetic host measurements and a signed temporary OCI
layout. It exercises `sys_enter_getpid` policy compilation, selector overlap,
missing hook support, host/compiler drift and changed installation bytes.
Run `go test -race ./internal/observation ./internal/planner ./cmd/vetomesh`.
The original inert diagnostic remains available through `EvaluateCurrent`.
Hardware qualification of two declared Registry B builds, deployment of real
measurement producers and backend lifecycle acceptance remain open.
