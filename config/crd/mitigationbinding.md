# MitigationBinding

The [CRD](mitigationbindings.yaml) serves namespaced `vetomesh.security.example/v1alpha1` bindings. This API group uses the specification's reserved lab domain. Use the same namespace as the parent `MitigationDeployment`. [Fleet management specification](../../docs/spec/CONTROL_PLANE.md)

For a cluster reserved for this lab, register the resource with an explicit kubeconfig and context:

```bash
kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  apply --server-side --validate=strict -f config/crd/mitigationbindings.yaml
kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  wait --for=condition=Established --timeout=60s \
  crd/mitigationbindings.vetomesh.security.example
kubectl --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  apply --server-side --validate=strict -f config/crd/mitigationbinding-status-policy.yaml
```

- The binding writer owns `spec`. `deploymentUID` and the complete `node` identity are immutable for a binding UID. A different node or boot requires a different binding. The schema requires pinned digests, a typed authorization reference, scope, effect, budgets, and generation and epoch fields. `notAfter` must be within the authorization interval.
- The status writer uses `mitigationbindings/status` with separately scoped permissions. Status can represent stale and mismatched observations. Consumers compare observed identity, freshness, generations, epochs, effect, and lease with independently authorized intent before deriving any conclusions.
- ABI objects use snake_case, symbolic enums, and decimal strings for `uint64` values. Kubernetes retains full precision, including values above JavaScript's safe integer range. The accompanying [admission policy and binding](mitigationbinding-status-policy.yaml) enforce the 2048-byte ABI limit for nested error diagnostics on `/status` updates. The policy uses the runtime CEL budget and fails closed if validation fails. Install both resources before enabling writers to that subresource. [Go resource contract](../../api/kubernetes/v1alpha1/types.go) · [Protobuf lifecycle contract](../../api/proto/vetomesh/v1alpha1/lifecycle.proto) · [Kubernetes admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- The operator observation path reads `OBSERVE` bindings with `NODE_RUNTIME` scope. It checks a controller `ownerReference` to the deployment and uses the `vetomesh.security.example/pod-uid` and `vetomesh.security.example/deployment-generation` annotations to correlate the observed binding. The API preserves those metadata values. The reader performs the cross-resource identity checks.

This registration grants no RBAC rights or activation authority. Signatures, authorization, generation CAS, fencing, and recovery still require their respective verification gates.

## Verify on an isolated API server

Prepare the pinned Kubernetes and etcd binaries using the [deployment CRD lab instructions](README.md#verify-on-an-isolated-api-server). From the repository root, run:

```bash
.venv/bin/python -B tests/qualification/testdata/mitigation-binding-crd/run.py build/crd-envtest
```

Expect the Kubernetes version and a `PASS` line covering negative admission, spec and status isolation, exact binding and node identities, preserved observation metadata, and ABI round trips. The harness provisions fresh temporary TLS credentials and API state. It connects only to its loopback API server.
