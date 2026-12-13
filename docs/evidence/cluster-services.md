# Cluster service acceptance

Issues #41 (archived), #42 (archived) and #43 (archived) cover three executable interfaces. The independent test used Linux 6.6.87.2 under WSL2, an ext4 receiving volume, Go 1.27.4 and real loopback TLS connections.

| Interface | Input | Observed result |
|---|---|---|
| Catalog | 100,000 synthetic OCI references supplied in reverse order | A client traversed 1,000 pages and matched every reference in order. Exact lookups matched the first, middle and last releases. A cursor from a previous snapshot or another filter was rejected. |
| Operator | An exported deployment, a prepared view, a live catalog and a locally signed OCI layout | The preview returned `PLAN_CREATE`, `nodeState=UNKNOWN`, `kubernetesWrite=NOT_ATTEMPTED` and `activationAuthorized=false`. A substituted digest, stale target, wrong tenant, invalid signature or modified manifest produced an error with empty stdout. |
| Collector | A temporary enrolled mTLS identity and 518 bytes containing all byte values | An independent reader verified the record checksum, exact bytes, identity and commit proof. Exact replay returned the same receipt after process kill and restart. Conflicting bytes returned HTTP 409. A staging failure returned HTTP 503 without a receipt and fenced the writer until restart. |

These observations establish bounded discovery, a prepared binding decision and single-volume persistence. Catalog size counts synthetic release references. Power loss, volume loss, multi-replica durability, live Kubernetes reconciliation and delivery from an enrolled Tetragon stream require separate evidence. Issue #38 (archived) tracks live stream delivery.

## Kubernetes and PostgreSQL integration

Issue #45 (archived) ran against the upstream Kubernetes 1.37.0 API server and etcd on loopback. The release archive SHA-256 was `f03faedfc68d2a78cee5cb02618bb44e7f67044f4c5fc957f72d3307fda61a9c`. The test installed a namespaced fixture CRD and assigned the reader get, list and watch on one named deployment. Attempts by that reader to delete the deployment returned 403. The operator reported a signed preview through its normal CLI. An administrator update changed the resource version and invalidated the prepared target view. A refreshed matching view produced a new preview. Deleting the deployment invalidated the decision. The test used a signed local OCI fixture, synthetic target observations and an ephemeral API server with no worker nodes.

Issue #46 (archived) used PostgreSQL 16.16. An independent reader continued to see the prior snapshot during an interrupted publication. Rolling back preserved the old rows and cursor. A committed replacement invalidated the previous cursor. The CLI smoke used separate reader and publisher roles. The reader could serve pages and could not publish an index. CI runs the transactional concurrency test against a disposable PostgreSQL service.

## Downstream interoperability

Issue #47 (archived) used an upstream OpenTelemetry Collector Contrib 0.166.0 HTTP receiver and file exporter on loopback. The release archive SHA-256 was `928cb39c115d428c53211818b7e33cd8b26810b8896dc74e0bd13b8d1457c391`. Both source streams used enrolled client certificates. The configured downstream tenant delivered all 518 synthetic binary bytes and its original event identifier over mTLS. The other tenant remained in the local store. An exact replay after restarting VetoMesh returned the original local receipt and left one exported record in this run. An ambiguous remote acknowledgement can produce duplicates. This profile covers file contents observed at one receiving process. Live Tetragon event delivery and G3 remain open.

## Catalog capacity and enrolled Kubernetes observations

On main revision `7077e47a78a157ec39c4767416802e94a62b3fda`, the catalog CLI committed 100,000 distinct synthetic release records to PostgreSQL 16.16. An attempted 100,001-row publication left the original snapshot intact. A loopback HTTP client retrieved every expected record in order across 1,000 cursor pages and confirmed the last release by exact digest. Catalog capacity evidence (archived issue #46)

At `977065fab82ff44a4b04dc93282cd9c1923f8c16`, a Kubernetes 1.37.0 API and etcd served both installable resources. The operator reported the actual binding UID and object revision, retained the target digest after an unrelated Node metadata change, rejected an expired Lease and distinguished a replacement Pod. The fixture supplied synthetic Pod and Node status. Each successful API observation reported unknown boot correlation and carried no binding action. The deployment admission harness rejected 29 invalid creates, and the binding harness rejected 32 writes. Operator and CRD integration (archived PR #53)
