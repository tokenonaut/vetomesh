# One-node observation owner

Use a fresh disposable QEMU/KVM guest with the image, K3s binary, container images and Tetragon chart pinned in the [one-node observation profile](../../../../docs/evidence/one-node-observation.md#reproduce-the-profile). Use the guest hostname and Kubernetes node name `vm37-node`. Expose the guest SSH port on loopback and pin the fresh SSH host key. Keep the disk, cloud-init seed and SSH keys in a private directory. Use the local API at `https://127.0.0.1:6443` and the guest K3s TLS files for all administrative commands.

Render the same Tetragon manifest with its Kubernetes API, tracing policy CRD watcher and policy filter enabled. Apply it in the guest. The sensor exposes `/run/tetragon/tetragon.sock` inside the guest. Use the Pod manifest in the linked profile with namespace `vm37`, name `vm37-observer`, label `vetomesh-observe: vm37`, and the regular container `target`. Wait for both the sensor and workload to be ready. Verify that cluster-wide and namespaced tracing policy lists and the sensor's active policy list are empty.

Copy [enroll.py](lab/enroll.py) into the guest. Run the following as the guest administrator.

```sh
sudo python3 -IB /tmp/enroll.py
```

Enrollment checks actual Kubernetes and CRI identities for both containers. It copies `tetra` from the running, digest-pinned sensor container and records its SHA-256. It creates a private owner identity and enrolls the node UID, boot ID, Pod UIDs and both full container IDs. Credentials stay in the guest. The adapter's Kubernetes account can create namespaced observation objects in `vm37`. Kubernetes authorizes creation at namespace scope. The adapter restricts the submitted name and content. The account can read and delete the single named policy. It can list target Pods and read the named workload, sensor and node. The CRD is the only policy writer. The adapter uses the sensor socket for independent reads.

The allowed policy name has the prefix `vm37-observe-` and a 24-hex-digit suffix derived from the private enrollment. Both the adapter and the enrollment script compute the suffix from the same owner. The Kubernetes create response supplies the immutable policy UID. The supported Tetragon policy list supplies its namespace, name, domain, mode and load state.

## Run the lifecycle

Build from the fixed revision with the repository's pinned Go toolchain on Linux amd64. Record the revision and the binary digest.

```sh
CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -o vm37-observe ./tests/qualification/testdata/one-node-observe37
sha256sum vm37-observe
```

In the enrolled guest install that binary at `/opt/vm37/vm37-observe` and verify the transferred digest. Run the following in a guest root Bash shell. Issue the grant once. A retry or restart must reuse its original timestamp and journal.

```sh
set -eu
umask 077
cd /opt/vm37
(set -C; date -u '+%Y-%m-%dT%H:%M:%SZ' >granted-at)
./vm37-observe init
./vm37-observe inspect
./vm37-observe create
./vm37-observe retry
if ./vm37-observe stale; then exit 1; fi
./vm37-observe status-create
```

Verify the stale request reports `GENERATION_CONFLICT`. Read the namespaced CRD through the guest administrator and the loaded policy through the local socket. Use `/opt/vm37/tetra --server-address unix:///run/tetragon/tetragon.sock tracingpolicy list -o json`. Compare the object UID, backend ID, generation and deadline before and after the retry.

While the policy is loaded, run this marker in the guest root shell. Define `guest_kubectl` as in the pinned profile, with its hostname check set to `vm37-node`. Record the current EOF of `/var/log/tetragon/tetragon.log` before issuing the command.

```sh
nonce="vm37-$(openssl rand -hex 12)"
guest_kubectl -n vm37 exec vm37-observer -c target -- /bin/sh -c \
  'printf "%s %s\n" "$$" "$1"' vm37-check "$nonce"
```

Require exit zero, a positive process ID and the original nonce in stdout. In the new log records, find the `process_exec` whose arguments contain that nonce and whose Pod UID, slot and full container ID match the enrollment. Match its `process.exec_id` to a `process_tracepoint` with that same workload identity, the expected `policy_name`, subsystem `syscalls` and event `sys_enter_getpid`. Compare the event time with the execution request interval and sample both policy sources again. Keep raw records in the guest.

```sh
rc=0
./vm37-observe interrupt-unload || rc=$?
test "$rc" -eq 73
./vm37-observe status-unload
```

The interrupted process exits after Kubernetes accepts the conditional deletion and before it records the result. Inspect the journal for `PENDING` and retain the original deadline. Verify that Kubernetes and Tetragon both report absence. Exercise the unavailable-socket and changed-boot checks in private mount namespaces before normal recovery. These mounts affect only the test process and its descendants.

```sh
fault_dir=$(mktemp -d)
mkdir "$fault_dir/empty"
printf '00000000-0000-4000-8000-000000000037\n' >"$fault_dir/other-boot"
if cmp -s "$fault_dir/other-boot" /proc/sys/kernel/random/boot_id; then exit 1; fi
for fault in socket boot; do
  if unshare --mount --propagation private -- sh -eu -c '
    if test "$1" = socket; then mount --bind "$2/empty" /run/tetragon
    else mount --bind "$2/other-boot" /proc/sys/kernel/random/boot_id; fi
    exec /opt/vm37/vm37-observe recover
  ' sh "$fault" "$fault_dir"; then exit 1; fi
  ./vm37-observe status-unload
done
./vm37-observe recover
./vm37-observe inspect
```

Check that each fault returns an error and leaves the journal pending. Normal recovery must report `RECORDED`, advance the generation once and retain the original deadline. Compare the final journal with independent Kubernetes and Tetragon reads. Preserve private inputs for independent verification, then destroy the named guest and verify removal of its disk and keys.
