# T11 downstream conformance

Run the disposable profile on Linux with Docker Compose on the local `/var/run/docker.sock`, Python 3, OpenSSL and the repository-pinned Go toolchain.

```sh
make tools PYTHON=python3
export GOPATH="$PWD/build/tools/gopath" GOCACHE="$PWD/build/tools/gocache"
python3 -B tests/qualification/downstream/run.py --go "$PWD/build/tools/go/bin/go"
```

The harness builds the normal collector and a test-only response reservation client. It creates a uniquely named Compose project and a private temporary directory with generated credentials and synthetic observations. It removes its containers, networks and volumes on exit. Only the Vector listeners and the reservation database are bound to random loopback ports. Docker control and the fixture directory are administrator interfaces. The harness has no option for using a remote Kafka broker or ClickHouse server.

[compose.yml](compose.yml) pins upstream Vector 0.63.0, Apache Kafka 4.2.0, ClickHouse 25.8 and PostgreSQL 16.16 by OCI manifest digest. Kafka and ClickHouse communicate only on the private bridge. The test uses SASL/PLAIN and HTTP authentication on that bridge and mTLS to access Vector. The combined KRaft broker/controller's administrative controller listener is restricted to its own loopback interface. Kafka ACLs restrict producer rights, consumer topics and consumer groups. ClickHouse grants restrict inserts and reads to the tenant's table. Each Vector ingress accepts certificates from a different fixture client CA. The harness checks cross-tenant refusal at the collector, Vector, Kafka and ClickHouse.

The authenticated listener fixes the expected tenant and destination profile. Before Kafka, the ingress filter checks `vetomesh.stream.tenant_id`, `vetomesh.collector.producer.stream.TenantID`, `vetomesh.collector.destinationProfileID`, and the `vetomesh.profile` mapping. Missing and conflicting claims are dropped and counted by the listener's `ingress_scope` filter. The Kafka consumer applies the same checks before ClickHouse. The stored `tenant_id` comes from the fixed route. The regression uses an enrolled tenant A certificate on the tenant A listener to submit conflicting claims, then verifies that none of those IDs have offsets or rows after a valid event has passed and the consumers have drained.

The pinned Vector HTTP server accepts TLS 1.2 with enrolled client certificates. `deliver-vector` verifies the server identity and restricts TLS 1.2 to ECDHE and AEAD suites, with TLS 1.3 available when supported by the endpoint. The original collector ingress retains TLS 1.3. [Vector v0.63.0 acceptor](https://github.com/vectordotdev/vector/blob/v0.63.0/lib/vector-core/src/tls/incoming.rs)

The profile submits an enrolled `NativeEnvelope` using the regular HTTPS collector. It sends its normalized ECS mapping through `deliver-vector` and resolves the source digest through `read-native`. The receipt embedded in ECS is a payload claim. Neither mTLS nor the tenant filter establishes that the claimed collector store committed the event. The harness checks this claim against the original HTTPS collector receipt, compares the full mapping at each receiving store, and recovers and hashes the original bytes. The harness retries delivery from a committed collector record when it observes a failed Vector attempt. Delivery remains a bounded administrative operation.

| Observation | Meaning in this profile |
| --- | --- |
| Collector `RECEIVED_DURABLY` | Commit to `t11-collector` on the local filesystem, with the original event, acknowledgement ID and time. |
| `VECTOR_ACCEPTED` | The authenticated Vector endpoint returned HTTP 202 at the transport boundary. Vector can return 202 for a deliberate filter discard. For events that pass the filter, this profile configures an acknowledged 300 MB disk buffer per Kafka sink. Check the discard counter and downstream offsets separately. [Vector acknowledgement behavior](https://vector.dev/docs/architecture/guarantees/#acknowledgement-guarantees) |
| Kafka offset and key | A record is independently readable from the tenant's Kafka topic. Each topic has one partition, replication factor 1 and `min.insync.replicas=1`. The producer uses `acks=all` and enables broker-session idempotence. |
| ClickHouse row | A tenant reader verified the synchronous `MergeTree` insert and the complete mapped JSON record. |
| Response reservation | The separate PostgreSQL store returned the same response and child mapping after replay. The fixture reserves one mapping and dispatches no response. |

Stop and restart Vector, Kafka and ClickHouse in turn. The run reports collector retention during failed delivery, Vector acceptance while Kafka is down, Kafka offsets and consumer lag while ClickHouse is down, and reconciliation after recovery. Restarting Vector with the Kafka broker unavailable exercises the persisted buffer. After recovery, the fixture appends an exact redelivery before stopping ClickHouse. A tenant auditor reads the new event from the partition end sampled before that outage. The auditor checks its key and complete collector projection under `read_committed`. The ClickHouse consumer group must leave that specific offset pending until recovery. The bounded audit permits the Kafka producer's configured 120-second delivery timeout and reports its observed offsets and keys on failure. The fixture changes producer epoch and verifies the declared source loss counter and gaps on both sides of that boundary. These are synthetic inputs to the pipeline.

ClickHouse receives exactly one source event per insert block. The test uses `MergeTree`, `async_insert=0`, `insert_deduplicate=1`, and `non_replicated_deduplication_window=2`. It replays the last Kafka key and its exact message while the block is inside the window and checks that the table still contains one row for that source. It then replays the first exact message after more than two other blocks have been inserted. The expected tenant A result is five physical rows, four distinct event IDs, and one response reservation for the replayed first identity. A successful write or an in-window duplicate count cannot establish end-to-end exactly-once delivery.

The evidence covers this single-broker topology and the process stops exercised by the harness. It establishes no replication, host-power-loss, production throughput or live kernel-event guarantee. Live enrolled source and full G3 qualification remain separate.
