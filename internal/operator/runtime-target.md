# Enrolled runtime evidence for a Kubernetes target

`vetomesh-operator qualify-target` corroborates an enrolled running Pod container against complete Kubernetes Pod and Node LISTs and a fresh report from a separate authenticated runtime source. It reads a named MitigationDeployment so selection includes the exact owner, tenant, desired revision and workload selector. Regular containers are supported. Pool selection remains unavailable. The Node must be Ready and hold a current Lease with its UID as owner. This establishes point-in-time Pod and Node boot correlation for one container. The qualification command uses portable clients and does not require offline OCI verification. Continuous reconciliation inherits the existing platform requirements of release and policy verification.

The regular `reconcile` command accepts the same optional runtime flags alongside the existing live Kubernetes enrollment and release verification inputs. A current proof and a matching scoped binding observation can produce `PREVIEW_READY`. If the boot correlation is current and the preview cannot derive a binding action, the report uses `TARGET_EVIDENCE_VERIFIED` and omits the action. The existing Binding schema lacks the scoped runtime observation generation used by the preview, so a present Binding is reported without inferring an unchanged or update action from live runtime evidence. A failed runtime proof leaves the independently read API candidate at `bootCorrelation: UNKNOWN` when the candidate itself remains current. The operator continues to enforce its release, attestation, and channel checks for a preview.

## Provision two independent observation sources

The Kubernetes administrator enrolls the workload and grants scoped reads for the named MitigationDeployment, namespaces, Pod, assigned Node and its Lease. Continuous reconciliation also reads the scoped Binding collection. The runtime evidence path requires two additional credentials. One can LIST and WATCH all Pods in the enrolled namespace. The other can LIST and WATCH Nodes. The independent namespace and cluster snapshots preserve unresolved workloads and declared slots. Use separate read-only service accounts. See the [named observation roles](../../config/rbac/vetomesh-operator-observations-reader.yaml) and [LIST and WATCH reader roles](../../config/rbac/vetomesh-operator-runtime-target-readers.yaml).

The runtime administrator independently provisions an observe-only source for the same tenant, cluster, enrolled Node and boot. Configure client-authentication EKU, one exact SPIFFE URI SAN and a separate trusted runtime client CA. Create `runtime-enrollment.json` in an administrator-owned configuration directory.

```json
{
  "sourceID": "runtime-observer",
  "tenantID": "tenant-a",
  "clusterUID": "11111111-1111-4111-8111-111111111111",
  "nodeUID": "22222222-2222-4222-8222-222222222222",
  "bootID": "33333333-3333-4333-8333-333333333333",
  "sourceEpoch": 7,
  "enrollmentID": "observer-epoch-7",
  "endpointID": "operator-target-intake",
  "peerURI": "spiffe://lab.example/runtime-observer",
  "leafDigest": "sha256:<SHA-256 of the entire runtime client leaf certificate DER>",
  "trustRevision": 2,
  "expiresAt": "2026-12-07T08:00:00Z",
  "slot": "app"
}
```

Set `expiresAt` from the actual enrollment horizon. Advance the source epoch on re-enrollment and the trust revision when changing administrative policy. Use regular administrator-owned files for the enrollment and runtime TLS inputs. Kubernetes API reader tokens and its CA can use kubelet projected file symlinks. The process pins the bytes at startup and checks them while waiting and at final admission. A change observed by the process retires that installation. Restart the process with current credentials after rotation. Keep the listener on trusted ingress, and give the producer the server CA and the expected server name. The default listener is an ephemeral loopback port.

```sh
vetomesh-operator qualify-target \
  --kube-api "$KUBE_ORIGIN" --namespace policies --name audit \
  --enrollment enrollment.json --kube-ca kube-ca.pem --kube-token kube-reader.token \
  --pod-list-token pods-reader.token --node-list-token nodes-reader.token \
  --runtime-enrollment runtime-enrollment.json --listen 127.0.0.1:0 \
  --runtime-ca runtime-ca.pem --runtime-cert operator.crt --runtime-key operator.key
```

## Collect and read evidence

Once both original watches are live, stdout emits `WAITING_FOR_RUNTIME` with `address`, `notBefore`, `intentRevision`, `intentDigest` and a target hint. The producer uses the challenge's revision and digest, measures the exact instance independently after `notBefore`, and sends one length-prefixed VMR2 frame over mTLS. The hint tells the producer which workload to measure. Treat the runtime's Pod UID, slot, complete runtime-prefixed container ID and boot measurement as independently collected values. The intent digest commits to this attempt and the installed scope. A previous frame cannot satisfy a new attempt.

The frame has a four-byte network-order body length and a body of at most 4096 bytes. The body starts with ASCII `VMR2`, evidence kind byte `1`, source epoch and intent revision as network-order uint64 values, and 32 raw intent digest bytes. It continues with uint64 source generation, start, observation and expiry timestamps in Unix milliseconds. Those fields are followed by the source ID, tenant, cluster UID, Node UID, boot ID, Pod UID, slot, and full container ID. Each UTF-8 string has a network-order uint16 byte-length prefix. The original acquisition window and frame digest are retained. The intake uses the existing runtime peer reader and guarded roster view. [Observation provenance](../observation/README.md)

The final report shows the enrolled Pod and selected container slot, runtime frame digest and original window under `runtimeSource`, and the exclusive `validUntil`. The process checks the full Pod and Node LIST lineage and roster internally. Stdout omits other workloads, full-roster counts and digests, and Pod and Node LIST provenance. The report's `evidenceDigest` covers the selected target, parent intent revision and runtime frame provenance. This keeps reports scoped when stdout is forwarded.

Check the cutoff before consuming a buffered report. The deadline is bounded by the initial and final API observations, Node Lease, original Kubernetes LIST and WATCH lifetimes, runtime window, certificate chain and installed enrollment. For reconciled reports it also includes the verified release and selected channel. Same-name Pod replacement, a new container instance, boot changes, clock rollback and stale or superseded source input withhold positive evidence. An earlier report remains a historical record of its original observation.

The three sources are read independently. Reconciliation finishes the remote release and channel reads, then repeats the scoped Binding and target observations and confirms the parent identity and revision. It reads local enrollment and trust before the final durable channel check. It then verifies the original LIST and runtime guards and the cutoff. Kubernetes and the local policy directory have no cross-system transaction. A change after its final check can supersede an emitted report. `activationAuthorized` stays false. Preview and qualification perform only reads. JSON reports do not reconstruct the process-owned guard required for current evidence. Binding publication still requires its separate authority and CAS checks. [Binding writer](binding-writer.md)

The CLI regressions use an inert VMR2 producer with real mTLS. The central consumer requires separate qualification with an installed CRI producer on an observe-only node. Historical CRI evidence or a Kubernetes Ready condition alone cannot establish the present correlation.
