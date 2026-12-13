# Running component evidence

`vetomesh running-component` verifies the executable or one declared shared object backing an enrolled Linux process. It classifies that artifact against an independently signed vendor declaration. The command performs no workload changes or policy operations.

```sh
vetomesh running-component --config /etc/vetomesh/running-component.json
```

Place the configuration file and vendor statement in root-owned directories. Root must own both files. Use `0600` for an authorized root reader or `0640` with the dedicated reader's primary group. The command does not elevate privileges. Run it where the actual procfs and cgroup v2 hierarchy for the enrolled PID are visible. If the reader lacks permission to inspect the process, it reports `UNKNOWN`. Provision an independently administered, image-capable CRI read endpoint for the exact workload under protected root-owned directories. The packaged binding and capability sockets support the `target` slot through their dedicated enrolled nonroot client UIDs. Their socket-activated server peer can be UID 0. A root client or another slot requires a separately provisioned scoped endpoint with a distinct peer UID and the same typed protocol. The projected marker listener omits the image evidence this command requires.

| Enrollment fields | Meaning |
| --- | --- |
| `version`, `artifactKind`, `expiresAt` | Use `v1alpha1`, `linux-executable` or `linux-shared-object`, and an exclusive UTC deadline. |
| `tenantId`, `clusterUid` | Administrator enrollment that binds this tenant and cluster to the approved API origin, private CA and exact server SPKI. The result labels `enrolledClusterUid` as an enrollment value. No Kubernetes object supplies it in this command. |
| `node`, `nodeUid`, `bootId`, `namespace`, `pod`, `podUid`, `slot`, `containerId`, `manifestDigest` | Exact named Node and Pod identity, container slot and full `containerd://` ID, and OCI manifest digest. The Node UID and boot, Pod UID, running slot, container ID and manifest come from authenticated live reads. The local kernel must agree on boot. The Kubernetes and CRI image references must unambiguously name the same enrolled manifest. |
| `pid`, `startTicks` | Independently enrolled PID and boot-relative Linux process start ticks from the host view. The approved PID must belong directly to the exact container under its Kubernetes Pod cgroup. The supported Linux layout is unified cgroup v2 with the containerd cgroupfs or systemd Kubernetes naming convention. |
| `kubernetes` | `origin`, `caPem` as base64 of the private CA PEM, `serverKeyDigest` as SHA-256 of server leaf SPKI DER, and `token` for only the two named GETs. |
| `cri` | Scoped Unix `socket`, `peerUid`, `device`, `inode`, exact `runtimeVersion`, full hexadecimal `sandboxId`, `sandboxAttempt`, and `containerAttempt`. Supply both attempts and the peer UID explicitly, including zero where applicable. |
| `vendor` | Exact `issuer`, `component`, `package`, `distribution`, `architecture`, `advisory`, `publicKey` as base64 of the Ed25519 public key, and the original signed `statementPath` and `statementDigest`. |

Use `sha256:` followed by 64 lower-case hex characters for digests. The vendor envelope has padded base64 `payload` and `signature`. Ed25519 signs `vetomesh-running-component-v1`, a NUL byte, and the exact payload JSON bytes. The protected enrollment pins the SHA-256 of the entire original envelope file independently of the workload. The payload has `version`, `issuer`, `component`, `package`, `distribution`, `architecture`, `advisory`, `artifactKind`, `manifestDigest`, `notBefore`, `expiresAt`, and `builds`. Each build supplies its exact executable `digest`, `buildId`, `packageVersion` and `state`. A `FIXED` build also carries `fixKind` (`vendor-backport` or `upstream`) and the applicable `fixId`. The verifier compares exact digests and scope. Package versions alone cannot create a classification.

The command binds the held pidfd to the numeric PID in the same kernel procfs view it reads, then holds `/proc/PID/exe` while hashing the executable. It rechecks boot, cgroup, executable identity, named Kubernetes and CRI views, and both protected inputs before reporting. `observedAt`, `expiresAt` and `ageMillis` describe the original acquisition, bounded by the local ten-second window and both enrollments. An atomic replacement of an installed pathname leaves the old running process attributable to its old executable. A newly enrolled process can report `FIXED` only for the exact verified new backing executable. Shared libraries, scripts as application artifacts, process memory, workload succession and fleet retirement are outside this executable scope.

An exit status of `0` reports a completed observation or an explicit `UNKNOWN` outcome. Invalid arguments or an invalid protected enrollment exit with `2`. Inspect the JSON state, reason, target and evidence window. The report is local and unsigned. `replacementLineageVerified`, `retirementAuthorized`, and `activationAuthorized` are always false. A `FIXED` row does not establish that the previous workload ended or that all other targets are fixed.

## Directly pinned platform image

The explicit direct-image profile supports one Linux amd64 executable under containerd 2.3.6. Use the existing `linux-executable` enrollment and add `directImage` with these fields.

| Field | Provisioned value |
|---|---|
| `reference` | Full registry and repository followed by `@sha256:…` for one direct OCI platform manifest. The same digest is required in the enclosing `manifestDigest` enrollment field. |
| `manifestPath` and `manifestSize` | Root-protected path and exact byte count of the original platform manifest. |
| `configPath` | Root-protected path to the exact configuration blob named by the manifest. |

Pin the original OCI documents independently. The reader compares raw hashes, media types, schema version, descriptor sizes, and the Linux amd64 config and layer descriptors. Kubernetes Node platform and the held process ELF must agree. The measurement makes no registry calls and rejects an image index in this profile. It also checks the protected OCI inputs again before publication.

Use the [opted-in image-capable CRI reader](../../config/cri-read-proxy/README.md#supported-vm37-observations). Kubernetes must report the same full repository and digest in the named Pod slot's spec and current status image ID. The original create-time CRI `ListContainers.Image.UserSpecifiedImage` must hold the same full reference, as must the current CRI `ContainerStatus.ImageRef`. Under this runtime, `ListContainers.ImageRef` is the raw config digest. It must match both typed CRI `ImageId` values and the validated config descriptor. Missing, mixed or conflicting image references withhold classification, including different manifest or repository references that share a config.

The separate vendor statement signs the exact executable classification for the requested image and observed configuration. Use the existing envelope and vendor scope fields, with `requestedImage` and `configDigest` in place of `manifestDigest` in the vendor payload. The signature preimage is `vetomesh-running-component-direct-image-v1`, one NUL byte, and the exact payload JSON bytes. A legacy manifest-only declaration cannot establish this association. The supplied configuration and OCI descriptors are never used as a substitute for hashing the held running executable.

The result reports `DIRECT_REQUEST_AND_RUNTIME_CONFIG` in `imageEvidence.binding`. It distinguishes the full requested platform reference, original runtime request, current qualified views, and runtime-observed config digest. The artifact claim covers the exact measured executable. Multiple manifest documents can describe the same configuration. These observations cannot establish which distinct manifest bytes the runtime selected when all observable references and config agree. The legacy `target.manifestDigest` field is omitted for this profile.

Run the same-PID exec and direct-image manifest alias regressions only in an explicitly authorized local Linux cgroup v2 fixture. They create a unique disposable cgroup for each benign process and use controlled TLS and Unix CRI peers. The direct-image regression changes the reported manifest after the initial acquisition while keeping the config and process unchanged.

```sh
test_dir=$(mktemp -d)
go test -mod=readonly -c -o "$test_dir/observation.test" ./internal/observation
sudo -n env VETOMESH_TEST_COMPONENT_CGROUP=1 "$test_dir/observation.test" \
  -test.run '^(TestRunningComponentRejectsExecDuringFinalRead|TestDirectRunningComponentRejectsManifestAliasDuringFinalRead)$' -test.v
```

## Shared object on a sealed SquashFS image

The shared-object profile supports ordinary 64-bit ELF shared objects on Linux amd64 or arm64. Use the same workload, Kubernetes and CRI enrollment with `artifactKind` set to `linux-shared-object`. Run the reader under a dedicated nonroot UID and primary GID with access to the target procfs view. The extra `mapped` object has four fields.

| Field | Provisioned value |
| --- | --- |
| `mountRoot` | Absolute node-side canonical SquashFS mount path visible to both reader and witness. Keep the original mount accessible for as long as it is enrolled. |
| `member` | Exact relative path to the regular ELF file below that root. Symlinks and nested mounts are outside this profile. |
| `imageDigest` | SHA-256 of the entire sealed SquashFS image backing the mount. |
| `witnessSocket` | Absolute path for the one-shot root witness in a protected root-owned directory. |

Use the shared-object artifact kind in the original vendor payload and add the exact SquashFS `imageDigest`. The vendor statement independently signs the OCI manifest digest, filesystem image digest, package/advisory scope, and exact DSO digests and build facts. The enclosing signature format is the same as for an executable. A separately signed backport can classify a different digest as `FIXED` at the same package version.

The node administrator provisions one direct read-only, `nodev` SquashFS mount over a whole, strongly sealed regular image. The image must have all four Linux seals `WRITE`, `SHRINK`, `GROW`, and `SEAL`. The trusted provisioner takes an exclusive `flock` on a dedicated root-owned `0600` lease file before configuring or mounting the loop device. Reserve a root-only loop node from the start. A previously shared device, an accessible alias, or an untrusted process with an existing device descriptor puts the mount outside this profile. The administrator owns these provisioning requirements and serializes changes through the same lease. Retain the supplied backing, offset and extent for the mount's lifetime. After configuring the loop and before its initial mount, record its kernel disk sequence from `/sys/dev/block/MAJOR:MINOR/diskseq`. Installations can retain old and new mounts at different canonical paths and redirect the application’s ordinary installation alias without changing its loader.

Start the installed witness using the provisioner's existing root authority. Inherit the read-only sealed image descriptor and the existing, exclusively locked lease descriptor from provisioning. A parent can close its duplicate after handoff without unlocking the shared file description. For successive observations of the same original mount, the trusted provisioner keeps a duplicate and never releases the exclusive lock between witnesses. If the lease has been released, provision a fresh immutable mount before observing it. The witness measures the already mounted image without configuring the loop, mounting a filesystem, or changing the workload.

```sh
vetomesh component-mount-witness --config /etc/vetomesh/component-mount-witness.json --image-fd 3 --lease-fd 4
```

The witness configuration is root-owned `0600` and contains `version: v1alpha1`, `readerUid`, `readerGid`, `socket`, `readerConfigDigest`, `mountRoot`, `member`, `imageDigest`, the numeric original `diskSequence`, and the absolute `leasePath`. Compute `readerConfigDigest` from the exact complete reader configuration file. Preserve those bytes through the acquisition. This binds the independently enrolled scope, including the boot, exact workload, process and vendor pins, without passing the Kubernetes bearer token to the witness. The socket is root-owned with mode `0660` and the enrolled reader group. The witness waits up to 30 seconds for an enrolled client and serves one observation. Set up a fresh witness for each read. A normal shutdown removes its own socket. After abrupt process loss, an administrator must verify the old socket has no owner before clearing it.

The witness checks the peer UID and verifies the kernel's exclusive lock on the original inherited file description at both readbacks. It measures the held sealed image, mounted file, root-only loop node, active read-only loop backing device and inode, zero offset and full extent, and kernel disk sequence. The reader authenticates the root peer over the protected socket. It holds its own copies of the same mount and member during challenge-bound initial and final readbacks. Both roles keep the mount live so Linux cannot recycle its mount ID during acquisition. The reader independently checks the mounted file digest and joins its device and inode to the process's executable VMAs. It checks executable ELF segment offsets, lengths and load bias, revalidates the workload and process, and requires the original boot and evidence window throughout. The reader never receives a block device descriptor, a mount-control operation, the lease descriptor, or the sealed image descriptor.

`RUNNING_SHARED_OBJECT_BACKING_ARTIFACT` reports `sharedObjectDigest` and `mountEvidence` with the original mount timing, image, mount ID, device, inode and disk sequence. If an old process keeps the exact enrolled mapping after installation moves to new bytes, the original mount can still prove its old digest. Observing only the new installed object leaves the old process `UNKNOWN`. A second executable mapping of another object under the same declared filename is also `UNKNOWN`. The profile covers the executable file-backed segments of one declared object. Libraries under other names, memory bytes, symbol use, replacement lineage and retirement authority fall outside that observation. Unsupported filesystems, unverified device sources, expired evidence, and inconsistent or incomplete process mappings also withhold a classification.
