# One-node observation profile

Issue #34 (archived) covers one disposable guest, one inert Pod and one observed execution. The product baseline is `5c3909e922a3365e7cd843f3a0b2bd98d5adc8ff`. The [guest binding harness](../../tests/qualification/testdata/one-node-observe34/README.md) supplies a test entry point to the existing publisher. Its cooperating processes run inside the guest.

## Reproduce the profile

| Component | Pin |
|---|---|
| VM | QEMU/KVM x86_64, 4 virtual CPUs, 6144 MiB RAM, 18 GiB sparse disk, hostname `vm34-node` |
| Guest | Ubuntu 24.04.5, kernel `6.8.0-147-generic`. The [Ubuntu cloud image](https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img) has SHA-256 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`. Verify the release SHA256SUMS signature using the Ubuntu cloud image keyring. |
| Kubernetes | [K3s v1.37.3+k3s1](https://github.com/k3s-io/k3s/releases/tag/v1.37.3%2Bk3s1) amd64 binary, SHA-256 `08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c` |
| CRI | K3s containerd `v2.3.7-k3s1`, CRI v1 |
| Tetragon | Helm 4.1.3, chart 1.8.0, chart SHA-256 `38a10bca4bffd3efac7cbcc7f99b24dbcd3ef76402aa7bbb72c0b2e2dc0c8111`. The command below pins the published container image. |

Boot the guest from the verified image. Install the verified K3s binary at `/usr/local/bin/k3s`. Use the following helper for every administrative Kubernetes call in the guest, including manifest installation and marker execution. It selects the local API, its CA and its administrator certificate explicitly.

```sh
guest_kubectl() {
  test "$(hostname -s)" = vm34-node || return 1
  tls=/var/lib/rancher/k3s/server/tls
  sudo env NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 /usr/local/bin/k3s kubectl \
    --kubeconfig=/dev/null --server=https://127.0.0.1:6443 \
    --certificate-authority="$tls/server-ca.crt" --client-certificate="$tls/client-admin.crt" \
    --client-key="$tls/client-admin.key" "$@"
}
sudo systemd-run --unit=vm34-k3s --property=Delegate=yes --property=KillMode=process \
  /usr/local/bin/k3s server --node-name vm34-node --disable traefik \
  --disable servicelb --disable metrics-server --disable local-storage --write-kubeconfig-mode 0600
guest_kubectl wait --for=condition=Ready node/vm34-node --timeout=180s
```

Render the sensor configuration and copy the manifest to the guest. Apply it using its local K3s administrator. The default process lifecycle sensor emits `process_exec` without a custom tracing policy. [Upstream process lifecycle](https://tetragon.io/docs/use-cases/process-lifecycle/)

```sh
helm pull tetragon --repo https://helm.cilium.io --version 1.8.0
echo '38a10bca4bffd3efac7cbcc7f99b24dbcd3ef76402aa7bbb72c0b2e2dc0c8111  tetragon-1.8.0.tgz' | sha256sum -c
helm template tetragon tetragon-1.8.0.tgz --namespace kube-system --kube-version 1.37.3 \
  --set tetragon.image.override=quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d \
  --set tetragonOperator.enabled=false --set crds.installMethod=helm \
  --set export.mode=none --set tetragon.prometheus.enabled=false --include-crds > tetragon.yaml
# Inside the disposable guest
guest_kubectl apply --server-side --field-manager=vm34-lab -f tetragon.yaml
guest_kubectl -n kube-system rollout status daemonset/tetragon
```

In the guest, create namespace `vm34`. Use a Pod named `vm34-observer` with one regular container named `target`. This manifest reproduces the inert workload.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: vm34-observer
  namespace: vm34
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  containers:
  - name: target
    image: docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
    command: ["/bin/sleep", "17200"]
    resources:
      requests: {cpu: 5m, memory: 4Mi}
      limits: {cpu: 100m, memory: 32Mi}
    securityContext:
      runAsNonRoot: true
      runAsUser: 65534
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
```

Wait for this Pod to become Ready. Verify zero `TracingPolicy` and `TracingPolicyNamespaced` objects and an empty `tetra tracingpolicy list`. Install the four files from the [guest binding harness](../../tests/qualification/testdata/one-node-observe34/README.md) in the guest. Also copy [capture-marker.py](../../tests/qualification/testdata/one-node-observe34/capture-marker.py) to the same root-owned `/opt/vm34-run` directory. Mode 0644 is sufficient for the Python file.

On the fresh guest, narrow the default ClusterTrustBundle discovery grant before provisioning the readers. The measured K3s version grants it to every service account. This one-time patch checks the original subject and preserves discovery for the four other namespaces in this profile. Run it only on the designated disposable guest.

```sh
patch=$(guest_kubectl get namespaces -o json | python3 -c '
import json, sys
names = {item["metadata"]["name"] for item in json.load(sys.stdin)["items"]}
if names != {"vm34", "default", "kube-public", "kube-system", "kube-node-lease"}:
    sys.exit("Unexpected guest namespaces")
def group(name):
    return {"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": name}
replacement = [group("system:serviceaccounts:" + ns) for ns in sorted(names - {"vm34"})]
print(json.dumps([{"op": "test", "path": "/subjects", "value": [group("system:serviceaccounts")]},
                  {"op": "replace", "path": "/subjects", "value": replacement}]))')
guest_kubectl patch clusterrolebinding system:cluster-trust-bundle-discovery --type=json -p "$patch"
```

Run the following inside the guest. It starts the receiver, waits for its current-publication signal, and executes the reader within the receiver's nine-second deadline. The helper uses the kube-apiserver and CA shown above and the producer's fixed guest CRI socket. It compares fresh Kubernetes and CRI measurements on both sides of the exec with the independent enrollment.

```sh
sudo bash -eu <<'GUEST'
umask 077
bundle=/opt/vm34-run
private=$(mktemp -d /run/vm34-capture.XXXXXXXX)
cd "$private"
(ulimit -f 2048; exec timeout -k 60s 90s env VM34_LIVE_MARKER=1 bash "$bundle/run-live.sh") >runner.log 2>&1 &
runner=$!
trap 'wait "$runner" || :' EXIT
deadline=$((SECONDS + 60))
until grep -Fxq VM34_CURRENT_READY runner.log; do
  if ! kill -0 "$runner" 2>/dev/null || (( SECONDS >= deadline )); then
    echo "Receiver did not reach a current publication" >&2
    exit 1
  fi
  sleep .025
done
marker_dir=$(sed -n 's/^MARKER_DIR=//p' runner.log)
timeout -k 1s 8s python3 -EsB "$bundle/capture-marker.py" "$marker_dir" >capture.json
wait "$runner"
trap - EXIT
grep -Fq '"operatorMarkerWindowUTC":' runner.log
cat capture.json
printf 'Private guest evidence in %s\n' "$private"
GUEST
```

The reader seeks to the end of `/var/log/tetragon/tetragon.log` before invoking `/bin/echo` with a fresh nonce. It requires exit 0, the expected stdout, and a new `process_exec` with the matching binary, argument, namespace, Pod name and UID, regular container slot and full container ID. It checks the kernel event time against the exec request interval and retains the matching record inside the private guest directory. Only then does it create `observe-done`. The receiver rechecks the publication and runs its watch-ended negative control. A rotated log, mismatched identity or timeout fails the run. The reproduction helper was exercised with offline inputs after the VM run. The measured run below used the same file export and handshake with separate operator scripts.

## Measured host and identities

The guest container store supplied the linux/amd64 platform manifests. Tetragon resolved to `sha256:ecd2dc7dc31beccc54e40b7a3180f4a7c1f5feb27c901c26fb83af80bd38504f` and BusyBox to `sha256:66a6306db78bf2dbf3487f293aa8d6990d8e506fdffab9cc43fe422becf886e4`.

On December 5, 2026, `vetomesh host-facts` ran as UID 65534 with zero effective capabilities. Between `18:10:07.626982304Z` and `18:10:07.630098822Z` it returned `COMPLETE` for the five local fields. QA compared both boot reads, uname, the BTF bytes and the ordered LSM list. BTF SHA-256 was `8c10e7e174e89c92f1d2708f12bb5268dc381e57e867397534c4e145348622e0`. The active LSMs in order were `lockdown`, `capability`, `landlock`, `yama` and `apparmor`.

For each Kubernetes reader, the token holder checked the actual user and groups, 18 access reviews and two live LIST requests. The Pod reader could list and watch Pods in `vm34`. The Node reader could list and watch Nodes. Both were refused the other reader's LIST. The CRI peer's certificate was pinned independently before capture. The guest administrator assigned the Node UID to this enrollment. The producer obtained the Pod UID, slot and full container ID from the local runtime and bracketed its reads with the Linux boot ID. The workload carried no service-account token.

## Live result

The guest administrator narrowed the default `system:cluster-trust-bundle-discovery` binding to service-account groups in the four guest namespaces outside `vm34`. The two readers were tested with that configuration. The harness removed its six temporary reader accounts, roles and bindings. Before shutdown the backend reported zero active tracing policies.

**Integration PASS** for the named guest. On the first run the marker arrived after the harness deliberately ended its Pod watch. The second run checked that the same publication was current both before the marker and after its event was read. The independent guest-side verifier reconstructed the runtime frame from the retained CRI values, enrollment and original timestamps. Its SHA-256 matched the publisher's source digest.

All times below are UTC on December 5, 2026. Each source kept its original acquisition window and its own expiry.

| Source | Acquisition start | Acquisition finish | Expiry |
|---|---|---|---|
| Kubernetes Pods | 18:11:52.236286585 | 18:11:52.240436993 | 18:12:12.243068523 |
| Kubernetes Nodes | 18:11:52.247316349 | 18:11:52.250851091 | 18:12:12.252764655 |
| Guest CRI | 18:11:52.249 | 18:11:52.537 | 18:12:52.537 |

| Guest measurement | Result |
|---|---|
| Current publication | Revision 1 checked on both sides of the interval 18:11:52.555483670–18:11:53.315050148. |
| Allowed operation | `/bin/echo` returned the requested marker and exit 0. The execution request ran from 18:11:52.933898751 to 18:11:53.022837320. |
| Tetragon | `process_exec` at 18:11:53.015817910. The reader acquired it at 18:11:53.305512. The binary, argument, Pod and full container identity matched. |
| Identity checks | Independent Kubernetes, Linux and CRI reads before and after the operation matched at the same Node UID, boot ID, Pod UID, declared slot and full container ID. |
| Negative controls | A different leaf with the same URI, an expired frame, a missing slot and a mismatched Pod all failed. Ending the Pod watch after the second current-state check invalidated the publication and preserved its original history. |

The guest test executable had SHA-256 `f799592c2b9bc03bc0115fa0276e73583a73399262c512db1b28c2b6ae117acc`. Its source is the [binding harness](../../tests/qualification/testdata/one-node-observe34/live_test.go). The enrolled producer was an administrator-provisioned lab process. The observation establishes the identity and execution of this one workload. Hook compatibility, enforcement, durable collector receipts and P0-19/P0-20 require additional evidence. Qualification was `NOT_RUN`.

The [shell runner used in the guest](https://github.com/tokenonaut/vetomesh/blob/a9826726ff697bedb06cf9c18269409e7a33fb3c/tests/qualification/testdata/one-node-observe34/run-live.sh) had SHA-256 `1352bbe2cf2c3f5bbbdd49c0599a6a37dd3eea2b82954d8de7f4d55d23ac0a18`. Its CRI producer and reader-access checker had SHA-256 `ee1c411b4c4d02c14a5be00af16b7352cb9e9e04c8cd86935e5217e70bd5014e` and `d0d90069879b821935852e6780dfcfa5c553d8d48fd03a34517609a2a5d8989e` respectively. At 18:14:23 UTC the operator confirmed QEMU had exited and removed the VM disk, seed, keys and private records. After teardown, the runner gained a fix for interrupted reader creation. Offline tests checked signal handling, object ownership and cleanup.
