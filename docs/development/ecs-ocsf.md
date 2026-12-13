# Export native observations to ECS and OCSF

The administrative export command reads one validated VetoMesh v1alpha1 `NativeEnvelope` from a regular file. It writes one JSON record to stdout using an explicit destination profile. Configure the stdout destination outside the native event. The event cannot select an address, index, topic or mapping profile.

| Profile | Standard | Pinned definitions |
|---|---|---|
| `ecs-9.5-v1` | Elastic Common Schema 9.5.0 | [ECS 401807e0](https://github.com/elastic/ecs/tree/401807e0547301525acd28c4fb667203fec66d59) |
| `ocsf-1.10-v1` | OCSF 1.10.0 Detection Finding | [OCSF 2d209039](https://github.com/ocsf/ocsf-schema/tree/2d209039d9c476ab76e83fb58b6f99374d40a994) |

Provision an administrator-controlled native content store on a local filesystem with hard-link support. The normalized export retains the exact original bytes before writing the record. The local store may contain sensitive source material and requires access controls independent of the normalized records. Keep retained objects for as long as their references are used.

```bash
mkdir -m 0700 /var/lib/vetomesh/native
./build/vetomesh export ecs-9.5-v1 json event.json --native-store /var/lib/vetomesh/native
./build/vetomesh export ocsf-1.10-v1 protobuf event.pb --native-store /var/lib/vetomesh/native
./build/vetomesh export native-ref-v1 "$source_digest" /var/lib/vetomesh/native > original-event
```

Set `source_digest` to the record's `vetomesh.source.digest` in ECS or `unmapped.vetomesh.source.digest` in OCSF. The resolver verifies the SHA-256 digest before writing the original file bytes, including any JSON whitespace. The store directory is configuration and does not appear in the export. An existing object with different bytes, a missing object, or a store write failure leaves stdout empty. Repeat exports of the same input and profile produce identical records and share their content object. The store flushes the file before publication. Filesystem crash durability also depends on the platform and storage honoring flushes. Windows file flush does not provide a directory-flush guarantee through this command.

| Value | ECS mapping | OCSF mapping |
|---|---|---|
| Native event ID | `event.id` | `metadata.original_event_uid` and `finding_info.uid` |
| Source observation time | `@timestamp` | Finding `time` and `finding_info.created_time`, in UTC milliseconds |
| Native observation fact | `event.action` and `vetomesh.fact.observed_fact` | `unmapped.vetomesh.fact.observed_fact` |
| Outcome | `event.outcome = unknown` | `unmapped.vetomesh.fact.outcome = unknown` |
| Host identity | `host.id` and `host.boot.id` | `unmapped.vetomesh.stream` |
| Native qualifiers, source reference and source delivery state | `vetomesh` | `unmapped.vetomesh` |

The observation timestamp identifies the normalized record. It does not assert an underlying UTC occurrence time. The custom namespace preserves the original UTC timestamp, kernel monotonic time and clock uncertainty at native precision. It includes the tenant, cluster, node, boot, agent instance and stream sequence. It preserves any provided process and workload identity. Both `workload.cgroup_id` and `process.workload.cgroup_id` use canonical unsigned decimal strings. A host process has no synthesized workload fields. An absent optional owner or parent stays absent. Large unsigned native counters remain decimal strings.

The normalized profile projects only the listed fields. The original source includes the remaining free-form verdict, matched predicate, hook, evidence and gap details. Those fields are available through the verified content reference under the store's access policy. `MATCHED`, `DENY_RETURNED`, and `OPERATION_DENIED` remain distinct source facts, with separate phase, mode and correlation quality. Mapping one of these facts does not verify its protection guarantee.

Source delivery stage, retries, gap counts and loss counters stay in `source_delivery`. The output is a mapping with no newly issued delivery receipt. OTLP HTTP acceptance means receiver acceptance. A Vector buffer acknowledgement describes the buffer's configured boundary. A Kafka commit describes the broker's configured durability boundary. A downstream receipt must identify its own destination and proven boundary.

## Validate the pinned standard fields

The [verification helper](../../internal/exporters/testdata/check_pinned_profiles.py) checks examples against unpacked archives of the exact revisions above. It checks the ECS keys, types and allowed values from `generated/ecs/ecs_flat.yml` and the OCSF category, class, required attributes and types from the class definitions, dictionary and objects. It validates the standard fields emitted by these profiles. Go tests check the custom projection, native semantics, duplicate bytes and content-store round trip.

```bash
python internal/exporters/testdata/check_pinned_profiles.py ecs /path/to/ecs/ ecs-record.json
python internal/exporters/testdata/check_pinned_profiles.py ocsf /path/to/ocsf/ ocsf-record.json
```

## Follow-up brief for collector-spool re-export

Add a scoped administrative re-export reader for committed collector records. Authenticate the operator's destination and tenant selection, verify the existing store checksum and original bytes, and preserve the enrolled collector envelope as the authority for identity and source fact. Treat opaque source payloads independently of that trusted envelope. Emit ECS or OCSF only after checking the selected projection against the destination's allowlist and producing a verified native content reference. Keep outbound delivery separate from offline transformation and verify restart, duplicate, corrupted store and schema rejection behavior in an integration lab. This follow-up owns the collector-store trust boundary and live downstream acceptance. Full G3 remains a separate qualification. Collector re-export issue #65 (archived)
