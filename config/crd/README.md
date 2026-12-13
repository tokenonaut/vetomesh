# MitigationDeployment

The [CRD](mitigationdeployments.yaml) serves namespaced `vetomesh.security.example/v1alpha1` intent. This API group uses the specification's reserved domain for lab use. The Go resource contract defines the group, field names, and value types. [Go resource contract](../../api/kubernetes/v1alpha1/types.go) · [Fleet management specification](../../docs/spec/CONTROL_PLANE.md)

For a cluster reserved for this lab, use an explicit kubeconfig and context with permission to register CRDs. Confirm that the resource becomes `Established` before submitting intent.

```bash
kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  apply --server-side --validate=strict -f config/crd/mitigationdeployments.yaml
kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  wait --for=condition=Established --timeout=60s \
  crd/mitigationdeployments.vetomesh.security.example
```

- The intent writer owns `spec`. Scope write permissions to the selected mode and tenant namespace. `tenantID` and `ownerMode` stay fixed for a resource UID. An explicit handover requires reauthorizing intent before creating a replacement with a new UID.
- The status writer uses `mitigationdeployments/status`. Give that writer the status permission separately. A preview reader can use namespace and resource name scoped `get`, `list`, and `watch` permissions on `mitigationdeployments`. LIST and WATCH require `fieldSelector=metadata.name=<name>` under that restriction. [Kubernetes RBAC resource names](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)
- Intent selects exactly one lowercase SHA-256 digest or a signed channel ID with a signer policy ID. The operator preview supports the pinned digest path. Verification of signatures, channel sequence and expiry, selected target authorization, and release evidence remains downstream.
- `targets` specifies cluster UIDs, namespaces, and a Kubernetes workload selector. `pools` may be omitted. An empty `workloads` selector matches all workloads within the selected scope. The schema bounds `matchLabels` and `matchExpressions` at 256 entries each for CEL validation. The preview can omit restart, rollout, failure, admission, and retirement policy groups.
- The nested ABI records use snake_case, symbolic enums, and decimal strings for `uint64` fields such as `offlineBaseline.size_bytes`. `rollout.maxUnavailable` accepts an integer count or a percentage string. Use strict field validation on writes to reject unknown fields.

Installation registers an intent API. Enforcement and rollout remain subject to the separate authorization and runtime gates. [Kubernetes CRD validation and status subresource](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)

## Verify on an isolated API server

Run the [qualification harness](../../tests/qualification/testdata/mitigation-deployment-crd/run.py) on Linux amd64 or WSL amd64 with Python 3.12, the repository's Python dependencies, and OpenSSL. Use the `envtest-v1.37.0-linux-amd64.tar.gz` archive from the pinned release. [Controller Tools envtest v1.37.0](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.37.0)

From the repository root, set `ENVTEST_ARCHIVE` to the downloaded archive path and run:

```bash
printf '%s  %s\n' f03faedfc68d2a78cee5cb02618bb44e7f67044f4c5fc957f72d3307fda61a9c "$ENVTEST_ARCHIVE" | sha256sum --check
```

After the checksum passes, extract the binaries and run the test:

```bash
mkdir -p build/crd-envtest
tar -xzf "$ENVTEST_ARCHIVE" --strip-components=2 -C build/crd-envtest
.venv/bin/python -B tests/qualification/testdata/mitigation-deployment-crd/run.py build/crd-envtest
```

Expect the Kubernetes version and a `PASS` line. The harness provisions temporary TLS credentials and a synthetic reader, then starts loopback Kubernetes and etcd processes. It exercises admission, status ownership, scoped LIST and WATCH, and denied writes. It removes the temporary API state and stops both processes on exit. On failure it reports the rejected request or API readiness log. This verifies Kubernetes resource behavior in the isolated API environment.

Writers in this profile use strict field validation. With Kubernetes Warn or Ignore handling, pruning a misspelled field in a workload selector can leave an empty selector, which matches every workload in the selected namespaces. RBAC grants API verbs in a namespace. Independent authorization establishes which tenant and owner mode the writer can represent.
