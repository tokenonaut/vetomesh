# Enrolled CRI readers for Linux OBSERVE

This opt-in package supplies Unix sockets for the vm37 and enrolled-worker binding and capability producers and for the labeled-node marker profile. Install each role separately. The supervisor and broker have no need for upstream container-runtime access. The vm34 marker source retains its external CRI prerequisite.

## Stage the package

Build with the pinned repository toolchain. These commands create a staging directory and leave host services untouched.

```sh
stage=$(mktemp -d)
mkdir -p "$stage/usr/libexec/vetomesh"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath \
  -o "$stage/usr/libexec/vetomesh/vetomesh-cri-read-proxy" ./cmd/vetomesh-cri-read-proxy
install -d "$stage/usr/lib/systemd/system" "$stage/usr/lib/sysusers.d" "$stage/usr/lib/tmpfiles.d"
install -m 0644 config/cri-read-proxy/*.socket config/cri-read-proxy/*.service "$stage/usr/lib/systemd/system/"
install -m 0644 config/cri-read-proxy/sysusers.conf "$stage/usr/lib/sysusers.d/vetomesh-cri-read.conf"
install -m 0644 config/cri-read-proxy/tmpfiles.conf "$stage/usr/lib/tmpfiles.d/vetomesh-cri-read.conf"
sha256sum "$stage/usr/libexec/vetomesh/vetomesh-cri-read-proxy"
```

The administrator verifies the staged executable against the approved build and installs the files. For the vm37 roles, provision the observation package's dedicated `vm-bind-probe` and `vm-cap-probe` accounts before applying the sysusers and tmpfiles declarations. Each role has a separate unprivileged proxy UID and socket access group. The vm37 role directories are owned by root with mode 0750. Their root-owned sockets use mode 0660. Each socket unit passes one named listener to its service. The service checks its absolute bind name and authenticates each client connection with Linux `SO_PEERCRED`.

## Enroll one workload per role

Install `/etc/vetomesh-cri-read/binding.json` owned by `root:vm-cri-binding` with mode 0640. Use a separate `capability.json` owned by `root:vm-cri-capability` for the other role. Provision the following fields from independent node, Kubernetes and runtime inventory. Every field is required, including zero attempts.

| Field | Source |
|---|---|
| `role` | `binding` or `capability`, matching the endpoint |
| `bootID` | Current node boot UUID |
| `peerUID` | Numeric UID of this role's measurement producer |
| `upstreamUID` | Numeric UID of the dedicated containerd listener and its process |
| `upstreamDevice`, `upstreamInode` | Decimal device and inode of `/run/k3s/containerd/containerd.sock` from `stat -Lc '%d %i' /run/k3s/containerd/containerd.sock` |
| `namespace`, `podName`, `podUID` | Independently selected Kubernetes Pod identity |
| `sandboxID`, `sandboxAttempt` | Full 64-character lowercase hex sandbox ID and its numeric attempt |
| `containerName`, `containerID`, `containerAttempt` | The approved `target` slot, its full lowercase hex container ID and its numeric attempt |

Independently authorize the proxy's service account to connect to the upstream socket. The package provisions no upstream permission. Each proxy is trusted with the access that the underlying runtime grants that account. Reserve its account, executable and configuration for this process. Keep the upstream path's parent directories root-controlled. The proxy checks the socket owner, device, inode and peer UID and rejects a world-writable socket. A read-only filesystem bind still permits socket RPCs. The allowlist is enforced in the proxy.

After provisioning, an administrator can enable the selected `vetomesh-cri-read-binding.socket` or `vetomesh-cri-read-capability.socket`. A producer connects to `/run/vetomesh-cri-read/ROLE/containerd.sock`; its service mount exposes this endpoint at its fixed K3s CRI path. Enrollment is fixed at service launch and rechecked on each request. For Pod, runtime socket, boot or role replacement, stop the role's socket and service, replace its enrollment, recheck access and start its socket. A running service can retain its original read-only socket bind mount.

## Enroll a worker runtime

Use the existing `binding` and `capability` proxy roles and give each producer access to only its own socket. Apply the worker observation package's sysusers declaration first. Enroll the live worker boot, full sandbox and container IDs, attempts and the matching producer UID separately for each proxy. Set `upstreamPath` to the actual absolute runtime socket path in both proxy configurations. Independently record its owner, device and inode from `stat -Lc '%u %d %i' "$upstream_path"`. Use the direct path with root-controlled parents. Provision upstream connection permission separately for each proxy UID. Only the proxy processes receive the upstream socket.

The instance's `/run` is private. Install a root-owned drop-in on each `vetomesh-cri-read@ROLE.service` to reset the legacy bind list and mount the exact enrolled upstream socket and the instance's own listener directory. The following example applies to a binding instance enrolled at `/run/k0s/containerd.sock`. Use the actual protected path and the matching role on the selected worker.

```ini
[Service]
BindReadOnlyPaths=
BindReadOnlyPaths=/run/k0s/containerd.sock /run/vetomesh-cri-read/binding
```

Start the two named proxy `.socket` units after validating the installed drop-ins and the corresponding configurations. Pin the device, inode and peer UID of each listening socket in the corresponding producer's worker enrollment. The supplied socket units use UID 0 for the listener. Stop and re-enroll the affected roles when any pinned identity changes. [Enrolled worker unit paths](../node-observe/README.md#provision-one-enrolled-worker)

## Enroll the labeled-node marker reader

Install `/etc/vetomesh-cri-read/marker.json` as `root:vm-cri-marker` with mode 0640. Use the same enrollment fields with these values and one extra field.

| Field | Source |
|---|---|
| `role` | `marker` |
| `peerUID` | Numeric UID of the dedicated node source. Use a nonzero UID distinct from `vm-cri-marker` and the upstream UID. |
| `upstreamPath` | The runtime's exact absolute Unix socket path. Use the direct path with root-controlled parents. |
| `upstreamUID`, `upstreamDevice`, `upstreamInode` | Numeric socket owner, device and inode of `upstreamPath` from `stat -Lc '%u %d %i' "$upstream_path"`. The peer UID must match the socket owner. |
| `containerName` | The exact enrolled Kubernetes container slot as a DNS label. |

Grant `vm-cri-marker` search permission on the upstream path's parent directories and connect permission on the socket. Linux requires write permission on the socket inode to connect. Use the runtime's approved socket group or a narrow ACL for that account. The service mount does not grant these permissions. Give only the approved node source search and connect access through `vm-cri-marker-read`. Set the source's `CRISocket` to `/run/vetomesh-cri-read/projected-marker/containerd.sock` and its `CRIPeerUID` to the numeric UID of `vm-cri-marker`. The source uses its own exact containerd version pin.

The service's `TemporaryFileSystem=/run:ro` hides host paths under `/run`. For an upstream socket under `/run`, add an administrator-owned drop-in for `vetomesh-cri-read-marker.service` with a read-only bind for that exact enrolled path. An enrollment that uses `/run/containerd/containerd.sock` uses the following drop-in.

```ini
[Service]
BindReadOnlyPaths=/run/containerd/containerd.sock
```

After provisioning, an administrator can enable `vetomesh-cri-read-marker.service`. Its unprivileged listener binds a mode 0660 socket in the private `/run/vetomesh-cri-read/projected-marker/stage` directory. The single service bind mount covers the root-owned 0750 `projected-marker` directory and its private staging subdirectory. This puts both names on one host-backed mount for a hard link. The root post-start command verifies the live peer and publishes a second name for the same inode. The check rejects an existing endpoint. This preserves the listener's nonzero UID in `SO_PEERCRED`. The root cleanup command removes the two names only after the listener stops and the staged name identifies the published inode. A foreign endpoint requires administrator inspection. Systems without systemd can apply the same ordered prepare, `serve marker`, `publish-marker`, stop and `cleanup-marker` steps with the same dedicated accounts and paths. Stop and re-enroll after boot, workload or runtime socket replacement.

The marker role exposes `Version(v1)`, a running-only `ListContainers` query and nonverbose `PodSandboxStatus` and `ContainerStatus` for the pinned full IDs. Upstream calls use the enrolled sandbox, container and association. Replies carry the metadata and times used by the source. The marker endpoint omits image details, network details, annotations, labels, diagnostics and the image service. It applies the same request and response limits as the vm37 readers.

## Supported vm37 observations

The proxy answers CRI v1 `Version`, `ListPodSandbox`, `ListContainers`, `PodSandboxStatus` and `ContainerStatus`. It constructs its own upstream filters for the enrolled full IDs, state and sandbox association. It checks returned Kubernetes metadata, slot and attempts before building a new minimal reply. Upstream status requests have verbose disabled. The pinned K3s image client also needs a successful `ImageFsInfo` handshake. The proxy answers with an empty response locally. Each request is limited to 4 KiB, each downstream response to 8 KiB, and each upstream response to 256 KiB. Upstream failure returns a scoped error.

The original list and status image references remain separate. The installed measurement producer accepts the manifest dimension only when both name the same manifest digest. A missing list reference, raw image ID, tag or conflicting pair can leave this dimension unknown while preserving stable VMR2 identity. The pinned client requires a nonempty image name and image reference in container status and a positive creation time in both status responses. Missing required status fields make the read unavailable. No replacement reference is synthesized. [K3s pin](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/go.mod) · [Pinned CRI status checks](https://github.com/k3s-io/kubernetes/blob/v1.37.3-k3s1/staging/src/k8s.io/cri-client/pkg/utils.go)

For the [direct-image executable inventory profile](../../docs/development/running-component-evidence.md#directly-pinned-platform-image), the operator can enroll a dedicated `binding` or `capability` instance with `"projectDirectImage": true`. The same full sandbox, container, slot and peer pins apply. The proxy also forwards the original list `ImageId`, `Image.UserSpecifiedImage` and creation time, and the original status `ImageId` and lifecycle times. It requires the typed config digest in the original list and status, digest-bearing image tokens for the create request and current status, and consistent timestamps. The inventory reader verifies the fully qualified registry and repository of each reference. `ImageRef` remains the runtime's original value in each response. This option grants no additional RPC, and the marker role rejects it. Omit the option for legacy consumers.

For the client compatibility test, supply the approved K3s v1.37.3+k3s1 Linux amd64 executable (SHA-256 `08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c`). The test runs its five crictl commands as an unprivileged user with a temporary asset directory and a private socket connected to an inert runtime.

```sh
VETOMESH_TEST_PINNED_K3S=/path/to/verified/k3s go test -mod=readonly -race ./cmd/vetomesh-cri-read-proxy -count=1 -v
```

The fixture exercises the client, authenticated Unix transport and the CRI projections. Real runtime enrollment, system service installation, upstream permission and hardware qualification remain deployment work.

The optional `TestMarkerSocketPublication` fixture uses a temporary directory under `/run` and a synthetic child with nonroot credentials. On an authorized disposable Linux test environment, run it as root with `VETOMESH_TEST_ROOT_SOCKET=1 go test -mod=readonly ./cmd/vetomesh-cri-read-proxy -count=1 -run '^TestMarkerSocketPublication$'`. It checks the peer UID after publication and stale-socket cleanup.
