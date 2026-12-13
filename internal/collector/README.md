# Central telemetry collector

`vetomesh-collector` accepts HTTPS submissions on Linux and issues delivery receipts after a commit to a named local file destination. The source supplies the observed fact and the exact native bytes. The source must have authorization to submit the data and must redact it **before submission**. The receiver verifies the enrolled stream and preserves those bytes. It does not interpret opaque native data or independently establish a kernel outcome.

## Provision and start

Use an encrypted local Linux volume with reliable file and directory fsync, atomic same-directory rename, and advisory flock. Provision and durably mount the destination before initialization. The service account needs a dedicated private directory in a trusted parent. Only that account and the storage administrator may modify its contents. Protect the server key, client CA and enrollment file using administrator-controlled paths.

```sh
go build -o vetomesh-collector ./cmd/vetomesh-collector
install -d -m 0700 /var/lib/vetomesh/collector
./vetomesh-collector -init -id receiver-01 -dir /var/lib/vetomesh/collector
./vetomesh-collector -id receiver-01 -dir /var/lib/vetomesh/collector \
  -listen 127.0.0.1:8443 -cert server.pem -key server.key \
  -client-ca client-ca.pem -enrollments enrollments.json
```

Initialization requires an empty directory. Each serving process takes an exclusive lock and checks the provisioned destination name. Keep the name unique across storage volumes. Supply a listener address reachable from the intended producers.

For each approved source certificate, obtain the SHA-256 fingerprint of its DER leaf from a trusted enrollment record. For example, use `openssl x509 -in client.pem -outform DER | sha256sum`. Independently assign the complete stream, including boot identity and source epoch. The enrollment file is a JSON array with this structure:

```json
[{"leafSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","stream":{"TenantID":"lab","ClusterUID":"cluster","NodeUID":"node","BootID":"boot","AgentInstanceID":"reader","Epoch":1}}]
```

The service requires TLS 1.3, a valid certificate chain to a configured client CA and an enrolled leaf. The listener terminates TLS itself. Authorization uses the verified connection and local enrollment. The client must use the exact stream path for that enrollment. Update the enrollment file and restart to apply enrollment changes, revocations or certificate rotation.

## Compact group storage

Select `-format compact` on both initialization and startup to enable group commits in a new private destination directory. Set `-compact-max-records` and `-compact-max-bytes` to the same provisioned limits each time. The defaults are 2,000,000 records and 4 GiB. Keep the receiver ID and storage volume together through restart. The compact profile supports durable ingestion and replay. The file-based OTLP exporter requires the files profile. The compact profile supports the bounded local export option below. A separate destination and enrollment are required when changing storage identity.

The compact receiver serves the existing single-observation endpoint and a group endpoint at the same enrolled stream path ending in `/batch`. The latter accepts a JSON array with up to 256 records and 8 MiB of native bytes in total. Each item supplies a decimal `sequence` string, the source `fact` and base64 `native` bytes. When available, include `hostPID` and the decimal `startTimeNS` together. The receiver obtains the stream from its enrolled client certificate. It verifies every input before committing and returns the original per-event receipts in request order. An ambiguous response can be retried with the same identities and bytes.

The compact store retains all committed identities until the configured record or storage limit. At capacity, existing exact retries can still obtain their receipts. New records require capacity planning for the named destination. Its local durability boundary depends on reliable file and directory fsync. Record the filesystem and limits when measuring receipt latency.

### Compact administrative reads

Start the compact receiver with `-compact-reexport`. Supply the same flag
to `reexport`, `read-native`, or `deliver-vector` with the existing policy,
event, format and profile arguments. The trusted launcher pins the storage
flag as part of the authorized command. Existing compact ledgers use their
original destination, record limits and proofs. This option takes effect on
each receiver start.

The reader opens the private ledger read-only and asks the running receiver
for the retained event's offset through a mode-0600 Unix socket inside the
private store. Run the launcher as the storage owner with access to that
volume. A read-only mount suffices. Both sides check peer credentials and
bind the opened directory and log inodes to the destination ID. The receiver returns a location from
its in-memory event index only after the group and its state are durable.
The reader verifies the retained record, ID and original proof before
applying the tenant, source format and native-read policy. The socket serves
up to 16 concurrent lookups, each with a two-second connection deadline.
An unavailable receiver or a full lookup queue yields a retryable command
failure. The receiver rebuilds its index once during normal recovery.
Each export then looks up one ID and reads one bounded record. Recovery
removes a stale owned lookup socket after validating the ledger under the
writer lock. For rollback to an older compact binary after an unclean stop,
remove the stale `.compact-reexport.sock` socket from the stopped store.

## Submit an observation

This versioned HTTPS endpoint transports the current `telemetry.Observation` contract. The sequence is a positive decimal integer owned by the source. Keep identity, fact, process and bytes identical on retries. Sources that restart their sequence need a new source epoch or instance with corresponding enrollment.

```sh
curl --fail-with-body --cacert server-ca.pem --cert client.pem --key client.key \
  -H 'Content-Type: application/octet-stream' -H 'X-VetoMesh-Fact: MATCHED' \
  --data-binary @authorized-redacted-event.bin \
  https://localhost:8443/v1/events/lab/cluster/node/boot/reader/1/1
```

The body can contain 1 byte to 1 MiB. Supply decimal `X-VetoMesh-Host-PID` and `X-VetoMesh-Start-Time-NS` together when process identity is known. The receiver accepts the source facts defined by `telemetry.BuildEnvelope`. A successful JSON response has `fact=RECEIVED_DURABLY`, `boundary=FINAL_DESTINATION_COMMIT`, the configured `boundaryID`, `eventID`, `ackID`, UTC `committedAt`, the raw-byte `nativeSHA256` and the domain-separated envelope `digest`. The time is the timestamp assigned to the committed record. These fields describe delivery separately from the reported source fact.

An exact retry returns the original receipt. Changed content at the same event position returns HTTP 409. A stream or enrollment mismatch returns 403. Body size violations return 413. Unsupported media types or encodings return 415. A failed store or saturated receiver returns 503. Retry ambiguous transport and storage failures using the original sequence and bytes.

## Read an exact committed receipt

Add `-receipt-readers receipt-readers.json` to the serving command for a files or compact destination. It enables readback on the existing TLS 1.3 listener and uses the existing client CA pool. This route reads the serving store directly. It needs no re-export upgrade, socket, filesystem mount for the reader, or signer.

The reader enrollment is a separate strict JSON array. Bind each independently held reader certificate and private key to the complete enrolled stream and the collector's `-id`. Use the lowercase SHA-256 of the certificate's original DER leaf. Give producers and readers distinct certificates and independently held private keys. Startup fails if a leaf is enrolled for both roles or if it is repeated in the reader list. Keep the enrollment path, its parent directories and any symlink chain under trusted administrative control. The opened target must be a regular file owned by root or the collector UID with no group or other write permission. Trusted projected Secret symlinks are supported. Restart the service to apply changes.

```json
[{"leafSHA256":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","destinationID":"receiver-01","stream":{"TenantID":"lab","ClusterUID":"cluster","NodeUID":"node","BootID":"boot","AgentInstanceID":"reader","Epoch":1}}]
```

```sh
curl --cacert server-ca.pem --cert receipt-reader.pem --key receipt-reader.key \
  https://localhost:8443/v1/receipts/lab/cluster/node/boot/reader/1/1
```

Send a GET for one exact stream and positive decimal sequence. A query, escaped alternative path or request body is rejected. Reader certificates grant access only to the scoped receipt route. Producer enrollment grants no receipt read access. The response includes `Cache-Control: no-store`. The endpoint accepts at most four concurrent store lookups. Excess requests receive HTTP 503 without waiting on the storage lock.

- **HTTP 200** supplies the original receipt for the exact published commit. The collector checks the stored identity and emits only the existing receipt fields, including the native digest.
- **HTTP 404** identifies an authorized lookup that missed the usable store at the time of the request. Record a delivery loss only after independent evidence confirms a healthy observation window, the completed drain and a fresh exact absence at the planned final destination.
- **HTTP 503** identifies an unavailable or uncertain lookup, including corruption, fencing or read saturation. Withhold an absence claim. Authentication, scope and protocol rejection also carry no storage conclusion.

An independent measurement sampler records its own observation time after receiving and validating a successful receipt and retains the original response. The receipt's original `committedAt` may precede the final storage sync. Use the independent observation time and an independently enrolled signing key for the [G5 readback evidence](../../docs/development/qualification-evidence.md#project-source-append-evidence).

## Storage and recovery

`destination.v1` contains the pinned destination name. Each `<eventID>.event` holds a JSON record of the destination, timestamp and complete observation (native bytes encoded as base64), followed by the 32-byte binary SHA-256 of that JSON. The service writes a private staging file, syncs and closes it, renames it and syncs the containing directory before issuing a receipt. A write or sync failure fences the writer. Restart with the same volume and identifier once the underlying failure is resolved. Opening the volume discards an unfinished staging file and syncs the directory. Replays verify the stored record checksum and identity. Damaged records produce errors.

This backend retains every event and its replay state. Size the dedicated filesystem or quota for the expected retention period, including inodes and encoding overhead. Monitor free space and inodes externally. There is no automatic eviction, replication or signed proof. Removing a committed event loses deduplication for that identity. Restoring an older snapshot, storage loss, tampering by the trusted storage owner and dishonest fsync acknowledgments are outside this commit boundary.

## Export to an OTLP receiver

Enable the optional OTLP/HTTP JSON worker by adding the following flags to the existing collector process. The destination must support TLS 1.3 and require the dedicated exporter client certificate. The collector verifies its server name and chain using the configured CA. Each `-otlp-tenant` explicitly authorizes one enrolled tenant's retained records for this destination. Repeat the flag for additional tenants.

```sh
./vetomesh-collector -id receiver-01 -dir /var/lib/vetomesh/collector \
  -listen 127.0.0.1:8443 -cert server.pem -key server.key \
  -client-ca client-ca.pem -enrollments enrollments.json \
  -otlp-endpoint https://otel.example:4318/v1/logs -otlp-ca otel-ca.pem \
  -otlp-cert exporter.pem -otlp-key exporter.key -otlp-tenant lab
```

The `otlp-collector-observation-v1` profile sends one log record per request. Its body contains the exact native bytes as an OTLP byte value. Attributes carry the collector's enrolled identity, stable event ID and envelope digest, and the reported source fact. The OTLP observation timestamp is the local commit time. The exporter treats the source body as opaque and uses the enrolled envelope to authorize delivery. The receiver can use `vetomesh.event_id` and `vetomesh.envelope.sha256` for downstream deduplication and conflict detection.

The worker inspects at most 64 directory entries per poll and resumes from the directory cursor on its next poll. Polls start at least one second apart. Reaching the end starts a fresh sweep. Each eligible record gets at most one export attempt per poll. Connection failures and retryable HTTP responses schedule another attempt for that record after exponential backoff and any applicable `Retry-After` delay. Other eligible records can continue. HTTP 200 with a valid full acknowledgement or a warning with zero rejected records counts as accepted. A rejected record, malformed acknowledgement or nonretryable HTTP response records an unconfirmed outcome. The worker logs outcome classes and event IDs without copying receiver messages or observation bodies into logs. The OTLP receiver's acceptance does not establish a downstream durable commit. The collector's ingestion receipt continues to describe its local file commit.

The collector stores each destination's delivery state in a private `.otlp-<key>` directory keyed by the endpoint URL and mapping profile. Each `<eventID>.result` records an outcome, tenant exclusion or retry schedule with the original envelope digest. A checksum binds the state to the destination and event ID. The worker skips completed records, records for excluded tenants and retries that are not due without reopening their immutable source files. Widening the tenant allowlist makes newly authorized retained records eligible after restart. Retry timing persists across restarts. A crash before a result is synced can cause replay with the same event ID and bytes. To replay an unconfirmed record after resolving the receiver error, stop the collector, remove that exact destination's result file, and restart with the same storage and endpoint. The source records remain available locally.

The integration test uses synthetic observations and a loopback mTLS receiver. It interrupts the collector mid-request, verifies the same request after restart and transient failure, and checks that accepted and rejected records stay checkpointed. Live enrolled source and downstream qualification require separate evidence.

Tests use synthetic redacted events and test certificates. Live source enrollment, loss accounting over a real stream and G3 qualification remain open.

## Re-export a committed observation

For a files destination, stop the receiver and enable administrative re-export on its existing store. Back up the stopped store before upgrading. Initialization and receiving without this command continue to use the original store format. Use a private local Linux filesystem that supports hardlinks in addition to the earlier storage requirements.

```sh
./vetomesh-collector enable-reexport -dir /var/lib/vetomesh/collector -id receiver-01
```

The command takes the writer lock, recovers and syncs the directory, then atomically replaces `destination.v1` with the same store name and the `committed-links-v1` marker. Existing event identities and bytes remain in place. The command can be repeated after an interrupted upgrade. A writer from before this feature rejects the upgraded store. To roll back, restore a complete offline backup with the previous writer. Restoring a backup also restores its replay history and may lose later commits. Retain the upgraded volume until any newer receipts have been accounted for.

The receiver can run while an administrator reads the upgraded store. Each new record is made visible through a hardlink to the synced staging file. The writer durably creates the staging name before publishing the event link. It syncs the event link before removing staging and syncs the removal before acknowledging the producer. A reader rejects files with a staging link still present. A write or sync failure fences the writer and withholds its reply. On restart, the writer syncs a surviving event link before it removes the staging link, after validating that both names point to the same intact record. An event recovered this way may have committed even if the producer never received a reply. The original observation and store commit identity stay stable on exact replay. The administrative reads never acquire the writer lock or change the store.

Place the store and policy under administrator-controlled paths. Run the command as the store account in a trusted local administrative session. The store directory must remain private and the policy file must be owned by root or the administering account, with no group or other write permission. The CLI trusts the operating-system account and administrator-supplied policy. It does not authenticate an administrative caller or bind one to a tenant. A caller with unrestricted filesystem access as the store account can already read every tenant's files.

For delegated access, use a separate launcher that authenticates the caller and binds them to an authorized tenant, profile, and mode. Use a dedicated policy that lists only that tenant's streams and approved profiles. Pin the absolute executable, store and policy paths, store ID, profile, format, and subcommand in the launcher. Accept only the validated event ID and, for separately authorized raw reads, the expected digest as caller inputs. Do not grant generic `sudo` access to the collector binary or pass through arbitrary arguments. Keep `enable-reexport` available only to the local administrator.

The policy independently pins the store name, the complete enrolled producer stream and its approved format, and the tenant assigned to each named destination profile. Build the stream list from the authenticated receiver enrollments. Use a new stream epoch or instance when a producer changes format. The collector record retains the enrolled stream. Certificate rotation and historical leaf fingerprints remain in the receiver's enrollment records.

```json
{
  "storeID": "receiver-01",
  "sources": [
    {
      "stream": {
        "TenantID": "lab",
        "ClusterUID": "11111111-2222-4333-8444-555555555555",
        "NodeUID": "11111111-2222-4333-8444-555555555556",
        "BootID": "11111111-2222-4333-8444-555555555557",
        "AgentInstanceID": "11111111-2222-4333-8444-555555555558",
        "Epoch": 1
      },
      "format": "native-envelope-json-v1"
    }
  ],
  "profiles": [
    {"id": "lab-ecs", "tenantID": "lab", "mapping": "ecs-9.5-v1"},
    {"id": "lab-native", "tenantID": "lab", "mapping": "ecs-9.5-v1", "allowNativeRead": true}
  ]
}
```

Use the `eventID` returned by ingestion. A single `reexport` call returns one JSON record to stdout using the profile's `ecs-9.5-v1` or `ocsf-1.10-v1` mapping. `read-native` resolves the source digest found in `vetomesh.source` or `unmapped.vetomesh.source` and writes the exact original bytes without a terminating newline. The original bytes can contain fields absent from the mapping. Only a profile with `allowNativeRead: true` may access them, and the same tenant, stream, format and digest checks apply. Both an omitted property and `false` authorize mapping only.

```sh
./vetomesh-collector reexport -dir /var/lib/vetomesh/collector -id receiver-01 \
  -policy reexport.json -profile lab-ecs -format native-envelope-json-v1 -event "$COLLECTOR_EVENT_ID"
./vetomesh-collector read-native -dir /var/lib/vetomesh/collector -id receiver-01 \
  -policy reexport.json -profile lab-native -format native-envelope-json-v1 -event "$COLLECTOR_EVENT_ID" \
  -digest "$NATIVE_SHA256_REFERENCE"
```

The `native-envelope-json-v1` and `native-envelope-protobuf-v1` formats require valid v1alpha1 data and exact agreement with the committed tenant, cluster, node, boot, agent, sequence, source fact and any host process identity. The native event ID must agree with the collector ID derived from the authenticated stream, epoch and sequence. Both IDs are represented separately. An `opaque-v1` enrollment yields an unsupported result and no stdout. Missing or conflicting enrollment, wrong tenant or digest, and damaged or contradictory records also fail without stdout.

The mapping retains source facts and source delivery claims. The profile, enrollment, and original store receipt appear under `vetomesh.collector` for ECS or `unmapped.vetomesh.collector` for OCSF. The projected stream epoch is a decimal string to preserve its full precision. `receipt` has the ingestion field names and describes only the named collector file commit. Re-export success means the mapping was written to stdout. Output failures are reported separately. This path has no downstream connector or acknowledgement. A downstream receiver determines its own acceptance and durability.

## Deliver a mapped record to Vector

`deliver-vector` reads one committed event through its enrolled ECS profile. It sends the same JSON record produced by `reexport` in an authenticated HTTPS POST to `/v1/events`. Configure the following file in a directory controlled by the service administrator. Protect the client key and pin the destination file, re-export policy, profile, format, store and operation in the trusted launcher.

```json
{
  "storeID": "receiver-01",
  "tenantID": "lab",
  "profileID": "lab-ecs",
  "endpoint": "https://vector.example.test/v1/events",
  "caFile": "/etc/vetomesh/vector/ca.pem",
  "certFile": "/etc/vetomesh/vector/client.pem",
  "keyFile": "/etc/vetomesh/vector/client.key"
}
```

```sh
vetomesh-collector deliver-vector -dir /var/lib/vetomesh/collector -id receiver-01 \
  -policy /etc/vetomesh/reexport.json -profile lab-ecs \
  -event "$event_id" -format native-envelope-json-v1 \
  -destination-config /etc/vetomesh/vector/lab.json
```

An empty HTTP 202 response returns `VECTOR_ACCEPTED`, the event ID and the profile ID. The sender verifies the server and requires it to request the enrolled client certificate before sending event bytes. Configure the Vector listener to verify that client certificate against its tenant-specific CA. The connection uses TLS 1.2 ECDHE/AEAD or TLS 1.3. It rejects redirects. If delivery is unconfirmed, retry the same event. A lost response can produce a duplicate submission. The original collector receipt remains available. Check the Kafka offset and ClickHouse row independently when those are required boundaries. The [disposable pipeline profile](../../tests/qualification/downstream/README.md) exercises outages, replay and distinct identity counts.
