# Central service installation

The Linux installation check used source revision `507b2517ca401ee6453c3e50245d3c6b810d1683`. Helm 4.1.3 rendered the scoped resources. A Kubernetes 1.37.0 API server backed by etcd accepted them. The service processes ran in separate nonroot containers with read-only root filesystems. PostgreSQL 16.16 provided the external catalog and authorization databases.

| Service | Tested OCI manifest |
| --- | --- |
| Operator | `sha256:7de54be95990722958c0374dba0f40a397c0807c5bbb904460bf711bb14d652e` |
| Catalog | `sha256:9a1f2bf390896eae1b85dcd7ed8a9193a8203c9d7294e59c3fc484c27dad8e2e` |
| Collector | `sha256:da72916adfe60f6296c1f37153e9e1be75d5b47f84dbf4831e63e5c021534106` |

Two builds on the same host produced these manifest digests. The builder verified the descriptor, config and layer bytes in each exported archive.

The catalog accepted a signed channel from its enrolled publisher and refused a corrupted signature. The reader login could retrieve the channel and detached evidence. It could not publish. Restarting PostgreSQL and replacing the catalog container preserved the release list, channel and detached evidence bytes.

The operator used the chart's arguments and ServiceAccount token, the installed RBAC and an enrolled read-only OCI layout. The databases used TLS peer and hostname verification. Without a current database decision the operator withheld the write. After the independent decision it created one observation Binding. Replacing the operator preserved the Binding UID and resource version. A signed withdrawal stopped further projection.

The collector used the rendered arguments and its initialized event volume. An enrolled mTLS producer submitted a synthetic native record. Replacing the collector container and retrying the submission returned the original durable receipt.

The test covers the API, service processes, configured credentials and local persisted state. Pod scheduling, kubelet volume projection, replicated storage failures, the live node stream and the provider pilot require separate runs. Use the tested revision to reproduce the listed digests. Build a new set for a different source revision. [Installation guide](../../config/central/README.md)
