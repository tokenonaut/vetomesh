# One-node observation binding harness

This guest-only test exercises the VetoMesh binding publisher with real Pod and Node LIST/WATCH requests and a separately enrolled CRI process. Issue #34 (archived) owns the live integration. The disposable VM operator supplies K3s, a running inert workload and a separately captured Tetragon event.

## Build

Use the Go version from the repository toolchain. From the repository root, run the following command. Set `GO` to the pinned Go executable if it is outside `PATH`.

```sh
python3 tests/qualification/testdata/one-node-observe34/build.py
```

The script writes `build/issue34/guest-bundle`. The test overlay links the package-private publisher and collectors into a Linux amd64 executable. It adds a test entry point to the fixed product code. Record the source revision, tree and executable SHA-256 with the run.

## Guest prerequisites

Use one dedicated, operator-authorized Linux guest. Its short hostname and Kubernetes Node name are `vm34-node`. K3s runs at `https://127.0.0.1:6443`. Its server CA and administrator certificate and key reside under `/var/lib/rancher/k3s/server/tls`. The CLI `/usr/local/bin/k3s` provides kubectl and crictl. The producer uses the local socket `/run/k3s/containerd/containerd.sock`. The namespace `vm34` contains Pod `vm34-observer` with the running regular container `target`. This profile expects containerd, the `nobody` account, the `nogroup` group, OpenSSL, runuser and Python 3. Use a single test operator without concurrent RBAC modifications.

Copy the four bundle files to the guest's root-owned `/opt/vm34-run`. Set the directory and `livecheck.test` mode to 0755. Run the following in the guest.

```sh
sudo bash /opt/vm34-run/run-live.sh
```

For a simultaneous observation, enable `VM34_LIVE_MARKER=1` in the guest runner's environment. The receiver prints `VM34_CURRENT_READY` after the binding becomes current. The operator then executes the inert marker, checks the event, and creates the regular file `observe-done` in the root-owned directory printed as `MARKER_DIR`. The receiver allows nine seconds. It checks the original publication again before ending the watch and reports the interval in UTC. Compare the upstream event time and the independent acquisition times to that interval.

Start the guest event reader before the run. In a separate guest administrator shell, define the [guest_kubectl helper](../../../../docs/evidence/one-node-observation.md#reproduce-the-profile), set `marker_dir` to the printed directory and prepare a fresh marker value. After the ready line, run the following command and check for the matching successful `process_exec` at the upstream reader.

```sh
guest_kubectl -n vm34 exec vm34-observer -c target -- /bin/echo "$marker"
```

Only after verifying the event and the surrounding identity measurements, run `touch "$marker_dir/observe-done"` as guest root. An absent marker or an expired publication fails the simultaneous check.

The administrator provisions two temporary reader accounts. One can list and watch Pods in `vm34`; the other can list and watch Nodes. The script checks actual tokens, positive access and refusals before using them. The administrator records Kubernetes identity expectations, creates distinct TLS identities and pins the CRI client's leaf certificate. This disposable profile uses the UID of the `kube-system` namespace as its cluster identifier. The Node UID is an administrative enrollment fact.

The producer reads the local boot ID around the CRI acquisition. It reads the runtime name, sandbox UID, container slot and full running container ID from CRI. It sends its measured frame to the unprivileged receiver over verified loopback mTLS. The receiver uses its own pinned Kubernetes API origin, CA and separate reader credentials. It compares all identity fields through the production publisher and reports the original source windows. Negative cases exercise a different leaf with the same URI, expired evidence, a missing slot, a mismatched Pod and invalidation of the original watch.

The node spool integration uses `VM34_SPOOL_CAPTURE=1` for
`capture-marker.py` in the existing private guest evidence directory.
Use the [field-filtered vm34 source profile](../../../../cmd/vetomesh-node-source/README.md#vm34-default-process-observation)
before running the capture. In this mode the helper supplies the exact
export line digest, file range, and the birth time of the open export descriptor
through `spool-capture.json` with mode
`0600`. The original completion signal and stdout window report are
preserved. The private handoff includes the enrolled marker and independent
pre- and post-exec identity measurements. The source separately rechecks
the current actual CRI target before local admission.

The guest retains credentials and raw evidence in a private directory on `/run` for the duration of independent verification. On exit, the runner requests deletion of each RBAC object whose creation the API confirmed. A lost create response can leave an object in the guest. If a create or cleanup result is uncertain, inspect the guest's RBAC objects before retrying or discard the VM. Destroy the disposable VM after verification.

The summarized report uses hashes for guest identities. Host-fact comparison and Tetragon event attribution require separate measurements on the same guest and workload. A passing binding establishes a point-in-time observation of one instance. Enforcement and runtime qualification require their own gates.
