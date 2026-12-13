# Export a native event to OTLP Logs

The CLI reads one VetoMesh v1alpha1 `NativeEnvelope` from a regular file. It writes one OTLP JSON `ExportLogsServiceRequest` to standard output. The mapping profile is `otlp-logs-v1`. Its body contains the complete source file, including the native evidence. Use input approved for the intended reader.

```bash
./build/vetomesh export otlp-logs-v1 json internal/exporters/testdata/native.json
./build/vetomesh export otlp-logs-v1 protobuf event.pb
```

Choose the encoding explicitly. The native JSON ABI uses snake_case field names, symbolic enums and decimal strings for unsigned 64-bit values. The Protobuf command takes a binary message. Both use the strict native codec. The file must contain 1 byte to 4 MiB. Keep the file stable during the read. The CLI opens it read-only and performs the transformation locally. Collecting kernel events, authenticating the producer, transmitting records and acknowledging durable delivery require separate components.

On Windows, use an ordinary drive path or a path relative to a drive-backed working directory. A leading single separator selects that drive's root. A drive-relative name such as `C:sample.pb` requires the working directory to be on C:. The CLI rejects UNC paths, device namespaces, reserved DOS names and alternate data streams before querying the file. The operator controls the underlying mounts, mapped drives, links, reparse points and stdout redirections. Choose local storage and an appropriate stdout destination for the record.

## Mapping

One resource block contains one scope named `vetomesh.exporter`, with version `otlp-logs-v1`, and one log record. The resource block carries no inferred service identity.

| OTLP field | Mapping |
|---|---|
| `body.bytesValue` | Exact source bytes, base64-encoded in OTLP JSON. Decode to reproduce the original file, including JSON whitespace. |
| `vetomesh.source.sha256`, `vetomesh.source.encoding` | SHA-256 of those bytes as `sha256:<lowercase hex>` and the encoding `json` or `protobuf`. |
| `observedTimeUnixNano`, `timeUnixNano` | Both are absent. The offline source supplies neither an OpenTelemetry collection time nor a UTC event occurrence time. Native observation and ingestion UTC, kernel monotonic time and uncertainty retain their original semantics and precision under `vetomesh.time.*`. |
| Native singular fields | Every present scalar is a string-valued attribute named `vetomesh.<native field path>`. Use snake_case names and dots between nested fields. Integers are unsigned decimal and enums use native symbolic names. Absent optionals have no attribute. Present zero values remain visible. |
| Native repeated fields | The body preserves the items, their order, and all cursor and evidence fields. A decimal `.count` attribute indexes each list, including empty lists. |

For example, `vetomesh.event_id` identifies the same source event across both encodings. `vetomesh.evidence.observed_fact` preserves the source's claim. `vetomesh.delivery.receipt_stage` and `vetomesh.delivery.loss_counters.source_loss_total` reflect source-reported delivery state. `vetomesh.delivery.gaps.count` gives the number of gap records. Transformation itself creates no receipt.

The same input and encoding reproduce the same output bytes. Exit 0 means the CLI wrote the full OTLP JSON request. Exit 1 indicates an invalid native envelope. Exit 2 indicates incorrect usage, a file error, or an error returned by the output writer. On Unix a closed stdout pipe can terminate the process with `SIGPIPE`. An input failure leaves stdout empty. An output failure can leave a partial request at the destination.

The wire format and timestamp semantics follow the [OTLP JSON specification](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding) and the [OpenTelemetry Logs Data Model](https://opentelemetry.io/docs/specs/otel/logs/data-model/).

For normalized records backed by a verified native content reference, see the [ECS and OCSF export profiles](ecs-ocsf.md).
