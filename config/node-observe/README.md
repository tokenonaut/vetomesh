# Opt-in Linux observation units

The `vm37` package runs one OBSERVE broker, one Binding supervisor and two independently enrolled measurement services on the vm37 guest. The `enrolled-worker` package provides an OBSERVE broker, journal initializer, executable proof helper, two independent measurement producers and an optional Binding supervisor for one enrolled Kubernetes worker. The separately staged `vm34-marker` package runs the default-sensor event source on its own guest. The central Helm chart continues to install cluster services. Each package needs a Linux amd64 host with systemd, host procfs and a durable local filesystem.

## Stage a reviewed binary

Build the supervised `cmd/vetomesh` from a reviewed revision that includes the optional mailbox commands. Use the pinned Go toolchain. The separate marker source requires a reviewed revision containing `cmd/vetomesh-node-source`. The marker package was checked against source revision `7159b5c6257fd1dd2e179b7ea7c1436aa6cbfc46`. Read `cmd/vetomesh-node-source/README.md` at that revision for the source enrollment contract. Record a trusted binary digest for each build. Use Linux with Python 3.12, Go, GNU readelf and systemd-analyze.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/vetomesh ./cmd/vetomesh
python3 config/node-observe/stage.py vm37 --binary build/vetomesh \
  --sha256 "$APPROVED_BROKER_BUILD" --output build/vm37-package
python3 config/node-observe/stage.py enrolled-worker --binary build/vetomesh \
  --sha256 "$APPROVED_WORKER_BUILD" --output build/enrolled-worker-package

# Build vetomesh-node-source from its reviewed source checkout first.
python3 config/node-observe/stage.py vm34-marker --binary "$REVIEWED_SOURCE_BINARY" \
  --sha256 "$APPROVED_SOURCE_BUILD" --output build/vm34-marker-package
```

Staging requires a new output directory. It verifies the byte digest, Go command path, target and static executable, then verifies the units with systemd-analyze. Deliver the package through the host's trusted administrative installation process. Install its named `/usr/lib` unit and tmpfiles files and its private `/opt/vetomesh/observe-root` tree with root ownership and the staged modes. Where supplied, apply the package's sysusers definition before its tmpfiles definition. Keep the service root free of credentials, executables and host mounts beyond the profile. Record the resulting numeric UIDs before creating enrollments. The staged packages contain no enablement symlinks.

## Provision one enrolled worker

Install the `enrolled-worker` package on a dedicated, enrolled worker. Use one broker profile per worker because the units share the journal and socket locations. Use distinct enrolled accounts for the primary client, recovery client and the two producers. Retain the signers outside the service root. Start the broker, one-time initializer and each producer explicitly. Provision approval separately.

| Host input | Broker view and ownership |
|---|---|
| `/etc/vetomesh-roles/worker-broker` | Read-only `/etc/vetomesh`. Supply root-owned mode-0600 `node-runtime.json` and the authorized planner inputs. |
| `/etc/vetomesh-roles/worker-adapter/worker-api.token` | Read-only `/run/vetomesh/worker-api.token`. The source is a regular root-owned mode-0600 file. The host path under `/run/vetomesh` is an empty mount point created by tmpfiles. |
| `/run/tetragon` | Read-only, root-owned sensor socket directory. The broker corroborates the local peer with the enrolled sensor process and its host procfs identity. |
| `/var/lib/vetomesh/observe-layout` | Read-only, independently verified OCI release layout. |
| `/run/vetomesh-sensor-proof` | Read-only directory for the executable proof helper. Only the helper owns and writes its private Unix socket. |

Use the protected `Enrollment.Worker` profile with the reviewed Kubernetes API origin, CA and server public-key digest. Enroll the local hostname, Kubernetes node name and hostname label, the single workload and its selector, and the sensor namespace. Bind the exact Pod, container and approved image identities.

Keep `WorkloadImage` and `SensorImage` set to fully qualified direct Linux amd64 platform references. When containerd reports a parent OCI index, set `WorkloadImageAlias` or `SensorImageAlias` for that image. Set `Reference` to the exact fully qualified parent index in the same repository. Supply `Index`, `Manifest` and `Config` as base64 of the original OCI documents. The verifier checks the index hash, a unique Linux amd64 descriptor, and the exact platform manifest and config. A reported index cannot serve as the requested image. Prepare the proofs before signing `WorkerGuards`. The complete protected enrollment, including both proofs when needed, goes in each worker role's configuration.

Give the adapter its own service account and use a separate read-only API identity for each measurement source. Limit the adapter's RBAC to the following rules.

| Resource | Scope and verbs |
|---|---|
| `nodes` | Cluster-scoped `list`. The adapter verifies the enrolled node and rejects ambiguous hostname labels. |
| `pods` | `list` in the dedicated fixture namespace. |
| `pods` | `get` in the sensor namespace with `resourceNames` containing only the enrolled sensor Pod name. |
| `admissionregistration.k8s.io/validatingadmissionpolicies` | Cluster-scoped `get` with `resourceNames` containing only the worker's Node and Pod guard policy names. |
| `admissionregistration.k8s.io/validatingadmissionpolicybindings` | Cluster-scoped `get` with `resourceNames` containing only the worker's Node and Pod guard binding names. |
| `cilium.io/tracingpoliciesnamespaced` | `get` and `delete` in the fixture namespace with `resourceNames` containing only the enrolled policy name. |
| `cilium.io/tracingpoliciesnamespaced` | `create` in the dedicated fixture namespace. Kubernetes grants top-level create at namespace scope. The adapter restricts the submitted name and action-free content. |

Install only the dedicated adapter token in its mounted file. Reserve admin kubeconfigs for administrators and omit `update`, `patch` and `deletecollection` from the adapter role.

Before authorizing observation, select the existing Node and Pod UIDs. Keep both reserved labels absent during initial enrollment. From the approved binary, render the two guard policies and their Deny bindings. Have a separate cluster admission administrator install those exact objects.

```sh
vetomesh node-runtime worker-guard-manifests < enrollment.json > worker-guards.json
```

Read the installed UIDs and verify the policies' observed generations and error-free type checking. Check that the exact enrolled UID can acquire its reservation and that a duplicate or replacement UID is refused. Apply `vetomesh.security.example/observe-worker` to the Node and `vetomesh.security.example/observe-workload` to the Pod with a UID-tested update. Use the same `Owner` value for both labels.

Record the four API UIDs and the guard authority's public key and UTC validity window in `WorkerGuards`. Render the statement and have the independent guard authority sign its original bytes. Install the signature as `WorkerGuards.Signature`. Use the same complete signed enrollment wherever the worker profile is consumed. Keep the guards and reservations in place through verified withdrawal. The adapter can read the original guards through its narrow service account. Installation and signing belong to the separate authorities.

```sh
vetomesh node-runtime worker-guard-statement < enrollment-with-guard-pins.json > worker-guard-statement.bin
```

The initializer receives only `node-runtime.json` and the private state directory. Each unit uses a root-owned read-only `/run` with mode `0755`. The broker can write the journal and local broker socket directory. It hides existing Binding approval and producer socket directories. It mounts the sensor socket directory so that a replacement is visible to the enrollment check. Stop the service before changing any bound file or directory, including the token. Preserve the journal and its recorded ownership. Independently validate a replacement enrollment and follow [the recovery procedure](../../docs/development/node-runtime.md#independent-recovery) for unresolved ownership.

Provision `/etc/vetomesh-roles/worker-sensor-proof/sensor-proof.json` as root:vm-sensor-proof with mode `0640`. Set `Version` to `v1alpha1` and `BrokerExecutableDigest` to the approved `sha256:` digest of the installed `vetomesh` executable used by both the broker and the offline recovery unit. Under `Sensor`, set `ContainerID`, `ExecutableDigest`, `SocketDevice` and `SocketInode` from the exact sensor enrollment. Keep these pins in agreement with the broker's `WorkerSensor` and capability identity enrollment. The helper accepts the pidfd for the connected sensor peer and an `O_PATH` descriptor for the pinned socket inode. It checks the fixed broker or offline recovery cgroup, root peer and executable before and after each proof. The caller retains the sensor stream and owns its RPC. Both callers authenticate the helper's exact systemd cgroup. The helper has no Kubernetes or CRI credentials and its unit blocks outbound socket connections and process-tracing syscalls. It runs under a distinct nonroot UID with `CAP_SYS_PTRACE` for the executable read. Trust the approved helper binary. That capability can confer access to other processes' procfs files on some hosts even with the syscall restrictions. Start the helper on the worker before attempting sensor readback.

Install the [separate worker CRI readers](../cri-read-proxy/README.md#enroll-a-worker-runtime) and enroll the same workload independently for each role. Record the numeric UIDs assigned by sysusers and use `vm-supervisor` for the worker primary client. Put only that role's producer JSON and a copy of the shared `node-binding-supervisor.json` under `/etc/vetomesh-roles/worker-binding` or `/etc/vetomesh-roles/worker-capability`. Use root ownership, the reader's dedicated group and mode `0640`. Keep the shared file byte-identical across its readers, with the [local challenge and approval UIDs](../../docs/development/node-supervision.md#opt-in-installation) recorded in it.

For `WorkloadImageAlias`, set `projectDirectImage: true` on the two scoped CRI proxies. Both readers must see the exact direct create-time request and the verified config ID in typed `ListContainers` and `ContainerStatus` fields. The capability producer also requires Kubernetes and CRI to agree on the reported reference. A mismatched or unqualified reference cannot establish the workload image dimension. The sensor still requires the live executable and socket proof.

Set `WorkerEnrollment` to the complete worker enrollment in both producer configurations and in `node-plan.json`. Each producer's `WorkerCRI` pins only `/run/vetomesh-cri-read/ROLE/containerd.sock`. Set its `PeerUID`, `Device`, `Inode` and `RuntimeVersion` from independent socket and runtime reads. Omit `K3sDigest` for these workers. For the complete worker profile, select `enrolled-worker-observe-profile-v1`. Enable `SensorReader.BrokerIdentity` in the capability configuration and provision the corresponding broker `SensorIdentity` using the capability account's numeric UID and GID. Set `WorkerEnrollment.WorkerSensor.ExecutableDigest` to the independently verified daemon digest. Use the same digest, socket device and inode in `Kubernetes.Sensor` and the broker configuration field `SensorIdentity`. The capability process accesses sensor evidence through the broker's read-only identity endpoint. Keep each producer's credentials separate from the other roles and the adapter token.

On the enrolled worker, initialize an empty journal explicitly and start the broker separately. A valid grant and complete current proposal remain required for an OBSERVE write. Verify policy load and continuity across sensor replacement separately from the broker's socket startup. The enrolled worker profile leaves persistent startup gating unsupported.

```sh
systemctl start vetomesh-observe-worker-broker-init.service
systemctl start vetomesh-observe-worker-sensor-proof.service
systemctl start vetomesh-observe-worker-broker.service
systemctl start vetomesh-observe-worker-binding-producer.service
systemctl start vetomesh-observe-worker-capability-producer.service
stat -c '%u:%g %a %n' /run/vetomesh/node-broker.sock /run/vetomesh/node-recovery.sock
```

The enrolled-worker package also stages `vetomesh-observe-worker-offline-recovery.service`. The tmpfiles rules provision root-owned mode `0700` directories at `/run/vetomesh-recovery` and `/etc/vetomesh-roles/worker-recovery`. The manual unit shares the broker enrollment and existing journal while the primary broker is stopped. Its only writable bind is the journal. Keep the broker configuration directory stable so an atomic `node-runtime.json` replacement remains visible to the installed configuration check. The unit masks `node-plan.json` and uses only the Tetragon and proof sockets for sensor reads.

For recovery actions that read the Kubernetes API, install a separately authorized token at `/etc/vetomesh-roles/worker-recovery/worker-api.token` as root:root with mode `0600`. For the initial-absence drill, give this identity the worker identity reads in the table above and `get` on the exact named policy only. Add `delete` on that same name only for separately authorized active-owner withdrawal. Omit `create`, `update`, `patch` and `deletecollection`. Follow the [offline recovery procedure](../../docs/development/node-runtime.md#recover-an-enrolled-worker-with-the-broker-stopped).

### Enable worker Binding supervision

The worker supervisor runs as `vm-supervisor` and makes a read-only Kubernetes GET for its one enrolled `MitigationBinding`. Set the worker broker's `PrimaryUID` to that account's numeric UID. Install the same approved `node-binding-agent.json` in the worker broker's protected config and in `/etc/vetomesh-roles/worker-supervisor`. The selection pins the worker Node UID and boot, exact Pod and container, release and Binding generations. Use a distinct API credential scoped to GET on the exact Binding name. Set the API origin and CA for the enrolled worker cluster and pin the primary verification public key. [Binding enrollment](../../docs/development/node-runtime.md#consume-one-projected-binding)

In the supervisor directory, install only `node-binding-agent.json` and `node-binding-supervisor.json` as root:vm-supervisor with mode `0640`. Use the same bytes of `node-binding-supervisor.json` in both worker producer directories. Configure four distinct nonzero UIDs for the supervisor, Binding producer, capability producer and approval listener. Keep producer enrollment, adapter and recovery credentials, and every signing key in their respective roles. This installation uses local status reporting and leaves the optional status-writer config absent.

The unit mounts `/run/vetomesh` read-only over its private `/run`. Keep that directory and the endpoint directories in place across restarts. The primary socket and peer sockets can be recreated inside them. The broker owns the primary listener and restricts the mode-0600 socket to `vm-supervisor`. The recovery socket uses its separate mode-0600 owner even if the pathname is visible. The supervisor checks the server UID at every connection. It can write only its durable grant directory at `/var/lib/vetomesh/node-binding-supervisor`, owned by vm-supervisor:vm-supervisor with mode `0700`. Preserve the directory across restarts and upgrades.

Run the approval listener separately under the enrolled `vm-approval` UID. The package provisions `/run/vetomesh/binding-approval` as vm-approval:vm-supervisor with mode `2750`. The listener owns `supervision.sock` there and gives the supervisor group connect access. It returns `WAIT` until independent review yields the exact signed request. The worker package stages neither the listener nor its signer. [Approval exchange](../../docs/development/node-supervision.md#approval-exchange)

Start the supervisor explicitly after the primary broker, both producers and the independent approval listener are ready. The supervisor uses the worker producer's scoped CRI reader for VMR2 through the existing challenge exchange. Continue to require a complete VMC1 profile and a current verified OBSERVE release for an offer.

```sh
systemctl start vetomesh-observe-worker-supervisor.service
```

## Provision the vm37 roles

The target depends on four services. Each service sees its own root-owned configuration directory as `/etc/vetomesh`. Keep each directory inode stable and replace the files inside it when rotating credentials. Stop the affected services before replacing a bound directory, executable, API CA or socket directory. Stop the supervisor and all consumers of a shared enrollment before changing it. Install byte-identical copies of the shared enrollment and verify their hashes before restart.

| Host configuration directory under /etc/vetomesh-roles | Files and owner/group |
|---|---|
| broker | `node-runtime.json`, `node-plan.json` and `node-binding-agent.json`. Use root:root, mode 0600. Pin the verified OCI layout at `/var/lib/vetomesh/observe-layout`. |
| adapter | `adapter.token`, root:root 0600. It is visible only in the broker's `/run/vm37`. Scope its independent Kubernetes credential to the reviewed vm37 adapter profile. |
| supervisor | `node-binding-agent.json` and `node-binding-supervisor.json`, root:vm-supervisor 0640. Enroll named Binding GET access. |
| binding | `node-binding-supervisor.json` and `binding-producer.json`, root:vm-bind-probe 0640. Install only the VMR2 identity and its broker pin. |
| capability | `node-binding-supervisor.json` and `capability-producer.json`, root:vm-cap-probe 0640. Install the distinct VMC1 identity and broker pin. |

Use the same `node-binding-agent.json` on both sides of the broker's selection check. Share only the supervisor role/UID enrollment among the supervisor and its producers. Set the broker's primary UID to `vm-supervisor` and its recovery UID to `vm-recovery`. Set the supervisor's four distinct UIDs to `vm-supervisor`, `vm-bind-probe`, `vm-cap-probe` and `vm-approval`. Keep the recovery and approval authorities separate. The primary and recovery signing keys belong outside all service roots. Provision the approval mailbox under its own UID and check its peer contract before starting supervision. [Supervision and mailbox](../../docs/development/node-supervision.md) · [Broker and grants](../../docs/development/node-runtime.md) · [Planner enrollment](../../docs/development/node-planning.md)

Check the numeric account assignments, shared enrollments and directory modes before enabling the target. These commands read metadata and compare files without printing enrollment contents.

```sh
id vm-supervisor
id vm-bind-probe
id vm-cap-probe
id vm-approval
id vm-recovery
cmp /etc/vetomesh-roles/broker/node-binding-agent.json /etc/vetomesh-roles/supervisor/node-binding-agent.json
for role in binding capability; do
  cmp /etc/vetomesh-roles/supervisor/node-binding-supervisor.json "/etc/vetomesh-roles/$role/node-binding-supervisor.json"
done
stat -c '%U:%G %a %n' /etc/vetomesh-roles/* /etc/vetomesh-roles/*/*.json /run/vetomesh/* /var/lib/vetomesh/node-{observe,binding-supervisor}
```

The root broker needs the real socket under `/run/tetragon`, the pinned `/opt/vm37/tetra`, guest API CA and exact signed layout. The adapter authenticates the sensor's process and cgroup. Reserve the socket directory for the enrolled sensor. The broker owns the journal and creates the UID-owned primary and recovery sockets. It retains CHOWN for that transfer and DAC_OVERRIDE to check stale mode-0600 sockets owned by the enrolled clients. All other units have empty capability sets. The producer endpoint directories use setgid mode 2750 so the supervisor group can connect to their sockets. A failed producer can leave a stale socket. Its owner must establish that the old listener is gone before removing that socket and restarting the role.

The broker and its journal initializer mount a private, root-owned `/run` as read-only tmpfs with mode `0755`. With `MountAPIVFS=yes`, systemd can mount `/run` as `1777` over the staged root directory. Both commands reject that ancestor because its mode grants write permission to group and other users. The broker receives the named `/run/vetomesh`, `/run/tetragon`, and `/run/vm37` binds in its private view.

For each producer, provision an independently administered, root-owned CRI read proxy directory at `/run/vetomesh-cri-read/binding` or `/run/vetomesh-cri-read/capability`. Its `containerd.sock` must authenticate the enrolled measurement UID and enforce the workload scope. Give the corresponding role traversal and connection permissions. Each unit exposes only that directory at the fixed in-service CRI path.

The [optional CRI read proxy](../cri-read-proxy/README.md) provides these two nonroot vm37 endpoints. The vm34 marker path has its own enrollment and requires a separately administered proxy.

Allow `RuntimeService/Version`, `ListPodSandbox`, `ListContainers`, `PodSandboxStatus` and `ContainerStatus` for the scoped identity checks. Preserve the actual runtime version fields and real status creation timestamps. A container status also needs its actual image name and nonempty image reference for the pinned client. The client can report an image digest as unknown when a usable manifest reference is unavailable. Independently validate the admitted Pod, sandbox, container and their attempts. Omit unrelated objects, labels, annotations and verbose status data. [Pinned CRI client status validation](https://github.com/k3s-io/kubernetes/blob/v1.37.3-k3s1/staging/src/k8s.io/cri-client/pkg/utils.go#L29-L79)

The pinned `crictl ps` and `crictl inspect` commands also initialize an image client. For that connection check admit `ImageService/ImageFsInfo` with an empty request and return an empty successful response. The client only checks whether this RPC succeeds. The proxy can omit backing filesystem information. Refuse all other image and runtime methods. A read-only mount still permits socket RPCs, so require these controls in the independently administered proxy. [Pinned K3s CRI dependencies](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/go.mod) · [Image client connection check](https://github.com/k3s-io/kubernetes/blob/v1.37.3-k3s1/staging/src/k8s.io/cri-client/pkg/remote_image.go#L215-L225)

Provision the pinned root-owned K3s multicall executable at `/usr/local/bin/k3s`. Its approved, already-extracted release asset tree goes in `/opt/vetomesh/k3s-data`. Preserve the asset-digest directory, original relative links and executable modes, and verify the assets independently. The unit exposes it read-only at K3s's default data location. This path supplies the pinned launcher's external crictl helper. [K3s v1.37.3+k3s1 launcher](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/cmd/k3s/main.go)

After validating the accounts, proxy services, keys, API scopes and independent approvals, the installer may explicitly run `vetomesh-observe-broker-init.service` once for an empty journal. Preserve existing journal state on upgrades. The service target is `vetomesh-observe.target`. Each signed grant, enrolled capability measurement and current backend check is still required. An incomplete VMC1 result leaves the plan unknown. Provide a separately enrolled complete VMC1 endpoint only when the measurement authority exists. Use the independent recovery procedure for unresolved state.

### Enable broker-owned daemon identity

Use the existing staged broker and capability producer. The broker owns the raw sensor socket and process inspection. The capability unit mounts only the root-owned `/run/vetomesh/sensor-identity` directory, read-only in its filesystem view. The broker creates `observe.sock` with mode 0660 and group `vm-cap-probe`. The bridge authenticates the calling UID on every connection and accepts only the current enrolled identity request. [Sensor Pod and socket enrollment](../../docs/development/node-runtime.md#optional-running-tetragon-identity)

In the broker's `node-runtime.json`, set the optional `SensorIdentity` object.

| Field | Enrolled value |
|---|---|
| `CapabilityUID`, `CapabilityGID` | Numeric UID and private GID for `vm-cap-probe` |
| `Peer` | The exact public `Peer` object from the capability producer, including its original UTC expiry and full TLS leaf pin |
| `ExecutableDigest` | SHA-256 of the daemon executable independently sourced from the reviewed sensor image |
| `SocketDevice`, `SocketInode` | Decimal device and inode of the enrolled, protected Tetragon socket |

Keep the broker's existing sensor Pod name, Pod UID, and full container ID in `Enrollment`. In the capability role's `capability-producer.json`, use the same sensor values under `Kubernetes.Sensor` and set `SensorReader.BrokerIdentity` to `true`. Retain the expected broker TLS leaf and distinct VMC1 identity. The capability producer still performs authenticated named Node, target Pod, Lease and sensor Pod reads. The bridge returns only the daemon version and original expiry and keeps its socket, process, and executable evidence until the final recheck. Rotate the affected enrollments together after sensor or socket replacement.

If the broker cannot inspect its enrolled daemon, the capability report leaves backend identity unknown. Linux can deny the broker's `/proc/PID/exe` read even when the daemon also runs as root. The broker's permitted capabilities must cover the daemon's permitted capabilities for that same-UID check on the tested WSL setup. Access also depends on the kernel, procfs and security policy. A controlled fixture with equal capability sets allowed the read. A daemon with an additional permitted capability returned permission denied. The deployed Timeweb daemon remains unverified. Keep the existing broker capability bound and require measured evidence before using a complete profile.

## Optional vm37 approval mailbox

The vm37 package stages `vetomesh-observe-approval.service` and the manual `vetomesh-observe-approval-supply@.service` template. The observation target still starts its four existing services. Use either the supplied mailbox or a separately enrolled compatible endpoint at `/run/vetomesh/binding-approval/supervision.sock`.

For the supplied mailbox, install only `node-binding-supervisor.json` under `/etc/vetomesh-roles/approval`. Use root:vm-approval ownership and mode `0640`. Put the approved primary verification **public** key in `ApprovalPrimaryKey`. Keep the shared file byte-identical across the supervisor, producer and approval role directories. Keep signer keys, Kubernetes credentials and producer keys outside the approval role's view. The service mounts its config directory read-only and can write only its existing socket directory and `/var/lib/vetomesh/node-binding-approval`. The latter belongs to vm-approval and uses mode `0700`. Preserve it through restarts and upgrades.

After provisioning and checking the role's UID and paths, start `vetomesh-observe-approval.service` explicitly. The approval owner reviews the exact offer and its SHA-256 from the private mailbox snapshot. The independent signer produces the request externally. As vm-approval, atomically supply the signed envelope at `/var/lib/vetomesh/node-binding-approval/signed-request.json` with mode `0600`. Start the `vetomesh-observe-approval-supply@<offer-hex>.service` instance explicitly, using only the 64 lowercase hex characters from the reviewed `offerSHA256` value. The template runs the existing import command under vm-approval. It can access only its read-only role config and private state directory. Use one explicit import per independently approved offer. The service and import template have no automatic starts. [Exact approval exchange](../../docs/development/node-supervision.md#optional-approval-mailbox)

The package check stages a pinned static binary and verifies the unit files with `systemd-analyze`. Run `python3 -B config/node-observe/test_approval_units.py` for the additional approval isolation checks. Verify the actual numeric UID mappings, read-only views, socket group access and persistent file permissions on the enrolled host before relying on the service.

## Provision the independent vm34 marker source

Use the separately built marker package only on the enrolled vm34 guest. It opens the current marker capture, field-filtered export and dedicated spool. It uses UID 0 to read the independently owned mode-0600 capture file, with an empty capability set and a separate filesystem root. It receives neither broker socket nor sensor control socket. The vm37 target has no dependency on this service.

Provision `/etc/vetomesh-roles/marker-source/node-source.json`, the collector CA and a separately enrolled client certificate/key in that directory. Keep the directory root:root 0700 and the private files root:root 0600. Set the source's in-service paths to the following values.

| Configuration | Enrolled location |
|---|---|
| RedactionProfile | `tetragon-1.8-vm34-marker-v1` |
| ExportPath | The upstream field-filtered export under `/var/log/vetomesh-marker` |
| MarkerCapture | `/var/lib/vetomesh/marker-capture/spool-capture.json` from the independent capture owner |
| CursorDir and SpoolDir | `/var/lib/vetomesh/marker-cursor` and `/var/lib/vetomesh/marker-spool`, both root:root 0700 |
| Destination TLS paths | The enrolled files in `/etc/vetomesh` inside the unit |
| CRI | Root-owned `/run/vetomesh-cri-read/marker/containerd.sock`, independently restricted to the enrolled vm34 workload reads |

Use the same pinned K3s binary and verified assets as the enrolled source profile. Set the exact boot, workload, stream, destination and observation time bounds in the source enrollment. Preserve source byte ranges and original export inode identity. Provision a fresh spool through the separate `vetomesh-node-spool init` command with exactly the enrolled Spool configuration. Run `vetomesh-observe-marker-init.service` for the fresh cursor before the independently authorized capture. Start `vetomesh-observe-marker-source.service` separately. Preserve the cursor and spool through restart and rotate them explicitly for a new enrollment. [Marker observation](../../docs/evidence/one-node-observation.md) · [Spool administration](../../cmd/vetomesh-node-spool/README.md)

A vm34 marker establishes only its own default-sensor observation. For vm37, the installed event source lacks continuous evidence binding a buffered event to the policy UID at generation. This package withholds a vm37 telemetry unit pending that independent authority. Live vm37 authorization, complete VMC1 qualification and kernel effects remain unverified.
