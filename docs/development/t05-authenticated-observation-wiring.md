# T05: Authenticated observation wiring

Trusted process wiring can publish one point-in-time `OBSERVE` diagnostic for
the inert audit profile. The integration uses a sealed OCI release, a complete
scoped roster and an independent enrolled capability source.
[The observation provenance contract](t03-observation-provenance.md) defines
the authority model and OP-01 through OP-12.

The publisher uses a pinned Kubernetes API origin and independent runtime
mTLS enrollment. Its configuration fixes the readers, intent, enrolled
runtime scope, and expected Pod and container identities.
Each Kubernetes reader credential comes with an independently installed
source binding, trust revision, and intent. Admission compares them with the
requested source before constructing either reader. The accepted bindings
contain reader identifiers. Bearer tokens stay in the transports.

Runtime intake reads one bounded private binding frame from the same enrolled
TLS connection and retains its original bytes and SHA-256 digest. A publishable
frame includes the source generation and the original collection window. Current
enrollment and an independently determined workload scope are required. The
decoding contract is local draft code, not a deployed protocol.

Kubernetes acquisition keeps the original paginated LIST rows, resource
version and acquisition window separate from later WATCH mutations. Pod
container slots are keyed by Pod UID and retain a reported ID only when
status exists. Publication requires a verified TLS chain on every contributing
LIST page and the WATCH response and expires by their earliest validity
bound. The existing public smoke snapshot remains diagnostic.

A private correlator now matches one declared slot against the original Pod
and Node LISTs. It requires the Node UID and boot ID, the Pod UID and slot,
and the full runtime-qualified container ID to agree. A bare ID stays
unresolved. A data-changing WATCH event, closed watch, missing status, or
replacement LIST prevents a match against the original sample. The candidate
retains the independent LIST windows and resource versions without ordering
them.

The publisher installs one corroborated observation by local compare-and-swap.
It holds both LIST read locks and the runtime enrollment guard through commit.
The store compares the exact source vector, intent, trust revision, and prior
publication revision. It samples the process clock again under those locks.
Validity ends at the earliest source, profile, enrollment, or certificate
bound. Reading a current observation checks the original sources again.
History retains its original timestamps when a refresh fails.

The roster bridge (archived issue #24) reads the
complete original Pod and Node projections through a guarded publication.
Unresolved Pods and container slots remain in the expected set. The result
retains the original source digests and independent enrollment identifiers.
Consumers can recheck the issuing publication revision before using the result.

The capability reader (archived issue #23)
accepts a bounded report over the enrolled capability peer's TLS connection.
It binds one workload, source generation, original observation window,
build and release selection. The report carries measured tuple values and
individual facts. The planner compares the signed record with those values,
including the order of both lists. A report cannot supply its own
`signed-tuple.*` approval.

The private `VMC1` frame uses the timed identity header and a compact JSON
payload with an exact encoding. The 64 KiB body admits at most 128 distinct
facts sorted by kind and name. Each measured list has 1–64 unique elements.
The reader retains the original bytes. Its maximum age starts at collection
start and ends earlier if the report, certificate or enrollment expires.

## Keep the intake paths separate

- **Kubernetes:** A trusted read-only adapter authenticates the enrolled API
  endpoint. Match the reader, tenant, cluster, enrollment, intent, resource
  kind, and authorized scope before accepting complete Pod and Node views.
  One complete Pod namespace and an independently complete Node view are the
  initial scope. A diagnostic cache, bookmark, or reconnect does not renew
  provenance. Pod and Node observations are not a joint atomic read.
- **Runtime:** A separate adapter authenticates the peer and checks current
  enrollment for its tenant, cluster, node, boot, source epoch, and allowed
  evidence kind. Match the independently observed Pod UID, container slot and
  container ID to the roster. A verified TLS peer does not prove a workload
  claim, authorize Kubernetes reads, or establish capability support.

Transport identity is not evidence provenance. A read from an authenticated
socket does not make every workload claim on that socket true. Keep raw
runtime frames and Kubernetes container status as separate inputs. Status
does not prove an active container, and an absent status does not remove a
declared slot. Correlate Pod UID, Node UID, boot ID, container slot and full
container ID independently; do not resolve by name alone. Do not silently
rewrite identifiers to force a match.

## Publish a diagnostic

The supervisor installs one scoped binding publisher, one separate capability
enrollment, and a release selection. It pins the registry, repository, manifest
digest, policy digest, attestation digest, report digest, variant, record and
trust revision. A newer installation or revocation retires the previous handle.
The supervisor retains the highest trust revision and its policy digest. While
that policy is current, a newer selection can name a different release under
the same trust revision and digest. After explicit revocation, installing a
selection requires a higher trust revision and readers enrolled at that revision.
Only one diagnostic publisher can claim each installed selection.

`Diagnostics.EvaluateCurrent` joins the original LISTs and requires every
expected member to be resolved. The resolved Pod, slot, container, Node and boot
must match the capability peer's authorized instance. The planner compares all
signed tuple dimensions and required facts. It requires explicitly empty
side effect lists on the logical boundary and the selected variant. It reads the compiler qualification
from the selected T02-verified `TEST_REPORT` layer. This inert profile accepts a
compact UTF-8 JSON object with the following fields in order and no trailing
bytes. The field values must match the selected record and measured build.

```json
{"version":"v1alpha1","variantId":"…","compatibilityId":"…","testSuiteDigest":"…","compilerDigest":"…"}
```

Final publication holds the publisher lock, the Kubernetes and runtime source
guards, the installed policy lock and the release receipt clock. It checks the
previous revision, exact source tips, cross-source skew and exclusive UTC and
elapsed cutoffs. `Current` rechecks the original inputs. Exact replay keeps the
original timestamp and publication revision. Failed refreshes leave the
original diagnostic available through `History`. Returned values are copies.

The [integration tests](../../internal/observation/diagnostic_acceptance_test.go)
use a signed inert OCI release, Kubernetes over loopback TLS and separate
mutually authenticated runtime connections. They exercise publication, explicit
rejection, supersession, stale reads and revocation.

## What remains open

Deployment still requires an administrator-controlled source of enrollments,
reader credentials, release selections, revocation updates and restart epochs.
Callers cannot install these through a planner request. Standalone
`Evaluate(Request)` remains rejection-only. This in-memory diagnostic grants
no execution authority. P0-19, P0-20 and G1 require separate evidence.
