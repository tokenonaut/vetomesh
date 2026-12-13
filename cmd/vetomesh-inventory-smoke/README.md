# Kubernetes inventory smoke command

Use this command only in an explicitly approved non-production lab. Have the lab operator provide a dedicated service account with only `list/watch` on Pods in the designated namespace and on cluster-scoped Nodes. The command does not create an account or grant access. It does not check all effective RBAC grants; verify those before running.

```sh
go run ./cmd/vetomesh-inventory-smoke \
  -endpoint https://kubernetes.lab.example:6443 \
  -namespace vetomesh-smoke \
  -ca-file /run/vetomesh/lab-ca.pem \
  -token-file /run/vetomesh/lab-token \
  -timeout 65s
```

All four lab parameters are required. The endpoint must be an HTTPS origin without a path other than `/`, query, fragment, or embedded credentials. The command uses only the CA PEM file as its trust anchor set, verifies the server name, and does not use a system proxy, ambient credentials, or kubeconfig. Pass the credentials only in the token file, not on the command line. Do not copy the files into the repository or publish them with the evidence.

The command runs one bounded LIST/WATCH cycle for Pods and one for Nodes. It does not retry failed WATCH runs. Output consists of independent diagnostic summaries: whether a view was published, the row count, and a fixed result category. No credentials, names, UIDs, or resource versions appear in the report. An exit code of 0 means both bounded streams closed after publishing a view; it does not attest that Pods and Nodes form an authoritative roster or that an effect is enforced. Exit code 1 means an incomplete or failed smoke result, and 2 means invalid configuration.

Local checks:

```sh
go test -count=1 -race ./cmd/vetomesh-inventory-smoke ./internal/kubeinventory
go vet ./cmd/vetomesh-inventory-smoke
```

Tests use synthetic local HTTPS responses, including an expired LIST continuation, replacement objects, cancellation, an untrusted CA, and a blocked redirect. No live Kubernetes cluster is used by these tests. A separately authorized live run must record the tested commit and lab scope without retaining credentials. Neither the command nor its tests establish P0-19 or P0-20 acceptance.
