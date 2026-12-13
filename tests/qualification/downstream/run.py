#!/usr/bin/env python3
"""Run the disposable T11 collector-to-ClickHouse conformance profile."""

import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import ssl
import tempfile
from uuid import UUID

from collector import Collector, post, sha256
from pipeline import GROUP, ROOT, TENANTS, TOPIC, Pipeline, command, eventually


def kafka_records(lab, tenant, count, *, start=0):
    # Both fixture topics have one partition. Direct assignment reads the requested
    # position without using an auditor group's previous offsets or joining a rebalance.
    result = lab.kafka("kafka-console-consumer", f"auditor_{tenant}", "--topic", TOPIC.format(tenant=tenant),
                       "--partition", "0", "--offset", str(start), "--max-messages", str(count), "--timeout-ms", "3500",
                       "--consumer-property", "enable.auto.commit=false", "--consumer-property", "isolation.level=read_committed",
                       "--property", "print.key=true", "--property", "print.offset=true",
                       check=False, timeout=15)
    return [line for line in result.stdout.splitlines() if line.startswith(b"Offset:")]


def kafka_end(lab, tenant):
    topic = TOPIC.format(tenant=tenant)
    result = lab.kafka("kafka-get-offsets", f"auditor_{tenant}", "--topic", topic, "--partitions", "0", "--time", "latest")
    prefix = f"{topic}:0:"
    row = result.stdout.decode().strip()
    assert row.startswith(prefix) and row[len(prefix):].isdigit(), f"unexpected end offset for {topic}"
    return int(row[len(prefix):])


def wait_kafka_event(lab, tenant, event, start):
    position = start
    seen = []
    end = None

    def read_new():
        nonlocal position, end
        end = kafka_end(lab, tenant)
        assert start <= end <= start + 64, f"unexpected fixture offset range [{start}, {end})"
        if end > position:
            for line in kafka_records(lab, tenant, end - position, start=position):
                raw_offset, key, payload = line.split(b"\t", 2)
                offset = int(raw_offset.removeprefix(b"Offset:"))
                assert position <= offset < end, f"unexpected offset {offset} in [{position}, {end})"
                position = offset + 1
                seen.append((offset, key.decode()))
                if key.decode() == event:
                    return offset, payload
        return None

    # The producer's configured delivery timeout is 120 s. Allow a final audit read.
    try:
        return eventually(read_new, f"Kafka audit did not read committed event {event}", seconds=135)
    except AssertionError:
        print(f"Kafka audit tenant={tenant} event={event} start={start} end={end} observed={seen}", flush=True)
        raise


def clickhouse_rows(lab, tenant, event):
    query = f"SELECT record_json FROM tenant_{tenant}.records WHERE event_id = '{event}' FORMAT JSONEachRow"
    return [json.loads(row)["record_json"] for row in lab.clickhouse(query, f"auditor_{tenant}").stdout.splitlines()]


def wait_clickhouse(lab, tenant, event, count=1):
    return eventually(lambda: rows if len(rows := clickhouse_rows(lab, tenant, event)) >= count else None,
                      f"ClickHouse did not persist {count} copies of {event}")


def group_offsets(lab, tenant):
    topic, group = TOPIC.format(tenant=tenant), GROUP.format(tenant=tenant)
    result = lab.kafka("kafka-consumer-groups", "admin", "--describe", "--group", group, check=False)
    for line in result.stdout.decode().splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[:3] == [group, topic, "0"] and all(field.isdigit() for field in fields[3:6]):
            return tuple(map(int, fields[3:6]))
    return None


def verify_record(lab, collector, tenant, event, kafka_record):
    kafka_offset, payload = kafka_record
    _, epoch, _, original, receipt = collector.records[event]
    mapped = json.loads(payload)
    expected_mapping = command([collector.binary, "reexport", *collector.scope(tenant, event)]).stdout
    assert mapped == json.loads(expected_mapping), "Kafka did not preserve the complete ECS record"
    source = mapped["vetomesh"]["source"]
    delivery = mapped["vetomesh"]["source_delivery"]
    provenance = mapped["vetomesh"]["collector"]
    assert provenance["receipt"] == receipt and provenance["nativeEventID"] == event and mapped["event"]["id"] == event
    assert mapped["vetomesh"]["stream"]["tenant_id"] == f"tenant-{tenant}" and provenance["destinationProfileID"] == f"profile-{tenant}"
    assert provenance["producer"]["stream"]["TenantID"] == f"tenant-{tenant}" and provenance["producer"]["stream"]["Epoch"] == str(epoch)
    assert provenance["sourceFact"] == "MATCHED" and mapped["event"]["action"] == "MATCHED"
    assert delivery["source_loss_total"] == str(2 - epoch) and delivery["gap_count"] == 2 - epoch
    assert source["digest"] == "sha256:" + sha256(original) and source["size_bytes"] == len(original)
    rows = wait_clickhouse(lab, tenant, event)
    assert all(json.loads(row) == mapped for row in rows)
    query = f"SELECT tenant_id, event_id, source_fact, envelope_digest, source_digest FROM tenant_{tenant}.records WHERE event_id = '{event}'"
    columns = lab.clickhouse(query, f"auditor_{tenant}").stdout.decode().splitlines()
    expected = "\t".join((f"tenant-{tenant}", event, "MATCHED", receipt["digest"], source["digest"]))
    assert columns == [expected] * len(rows), columns
    recovered = command([collector.binary, "read-native", *collector.scope(tenant, event), "-digest", source["digest"]]).stdout
    assert recovered == original
    print(json.dumps({"event": event, "tenant": tenant, "collectorAck": receipt["ackID"], "vectorStage": "VECTOR_ACCEPTED",
                      "kafkaOffset": kafka_offset, "clickhouseRows": len(rows), "sourceEpoch": epoch,
                      "declaredSourceLoss": delivery["source_loss_total"], "nativeDigest": source["digest"]}), flush=True)
    return payload


def replay_kafka(lab, tenant, event, payload):
    lab.kafka("kafka-console-producer", f"producer_{tenant}", "--topic", TOPIC.format(tenant=tenant), "--property", "parse.key=true",
              "--property", "key.separator=\t", "--producer-property", "acks=all", "--producer-property", "enable.idempotence=true",
              data=event.encode() + b"\t" + payload + b"\n")


def wait_drained(lab, tenant):
    eventually(lambda: (offsets := group_offsets(lab, tenant)) is not None and offsets[2] == 0, f"{tenant} consumer did not drain")


def post_conflicting_claims(lab, payload):
    projection_tenant = ("vetomesh", "stream", "tenant_id")
    producer_tenant = ("vetomesh", "collector", "producer", "stream", "TenantID")
    profile = ("vetomesh", "collector", "destinationProfileID")
    conflicts = (
        {projection_tenant: "tenant-b", producer_tenant: "tenant-b"},
        {projection_tenant: "tenant-b"},
        {producer_tenant: "tenant-b"},
        {projection_tenant: None},
        {producer_tenant: None},
        {profile: "profile-b"},
        {profile: None},
    )
    forged = []
    for index, changes in enumerate(conflicts, 1):
        record = deepcopy(payload)
        event_id = str(UUID(int=index, version=4))
        record["event"]["id"] = event_id
        record["vetomesh"]["collector"]["nativeEventID"] = event_id
        record["vetomesh"]["collector"]["receipt"]["eventID"] = event_id
        for path, value in changes.items():
            parent = record
            for segment in path[:-1]:
                parent = parent[segment]
            if value is None:
                del parent[path[-1]]
            else:
                parent[path[-1]] = value
        response = post(lab.endpoint("vector", 9201), lab.path / "vector-server-a", lab.path / "exporter-a",
                        "/v1/events", json.dumps(record).encode(), "application/json", minimum=ssl.TLSVersion.TLSv1_2)
        assert response == (202, b""), response
        forged.append(event_id)
    return forged


def assert_claims_discarded(lab, forged, sentinel):
    def through_sentinel():
        rows = [line.split(b"\t", 2) for line in kafka_records(lab, "a", len(forged) + 2)]
        return rows if any(key.decode() == sentinel for _, key, _ in rows) else None

    rows = eventually(through_sentinel, "Kafka did not receive the valid sentinel after conflicting claims")
    assert [(offset, key.decode()) for offset, key, _ in rows] == [(b"Offset:0", sentinel)], "conflicting claims reached Kafka tenant A"
    for tenant in TENANTS:
        wait_drained(lab, tenant)
        assert not any(line.split(b"\t", 2)[1].decode() in forged for line in kafka_records(lab, tenant, 2)), "unexpected Kafka offset for a conflicting claim"
        ids = ",".join(f"'{event_id}'" for event_id in forged)
        result = lab.clickhouse(f"SELECT count() FROM tenant_{tenant}.records WHERE event_id IN ({ids})", f"auditor_{tenant}")
        assert result.stdout.strip() == b"0", "conflicting claims reached ClickHouse"
    eventually(lambda: lab.vector_metric("component_discarded_events_total", "ingress_scope_a") == len(forged),
               "Vector did not account for every conflicting claim", seconds=10)
    print(f"Vector counted {len(forged)} conflicting tenant or profile claims. No rejected ID reached Kafka or ClickHouse.", flush=True)


def verify_boundaries(lab, collector):
    a = collector.commit("a", 1, 1)
    b = collector.commit("b", 1, 1)
    _, _, path, original, _ = collector.records[b]
    assert collector.post("a", 1, path, original)[0] == 403
    incorrect_scope = collector.try_delivery("a", b)
    assert incorrect_scope.returncode and not incorrect_scope.stdout, "collector accepted a foreign export profile"

    a_payload = command([collector.binary, "reexport", *collector.scope("a", a)]).stdout
    try:
        status, _ = post(lab.endpoint("vector", 9202), lab.path / "vector-server-b", lab.path / "exporter-a",
                         "/v1/events", a_payload, "application/json", minimum=ssl.TLSVersion.TLSv1_2)
    except ssl.SSLError as error:
        assert "CA" in error.reason or "CERTIFICATE" in error.reason, error
    else:
        assert status != 202, "foreign tenant certificate passed Vector mTLS"
    kafka_denied = lab.kafka("kafka-console-consumer", "auditor_a", "--topic", TOPIC.format(tenant="b"), "--group", "audit-a",
                            "--max-messages", "1", "--timeout-ms", "3500", check=False, timeout=15)
    assert b"TopicAuthorizationException" in kafka_denied.stderr and b"Processed a total of 0 messages" in kafka_denied.stderr, kafka_denied.stderr.decode()
    clickhouse_denied = lab.clickhouse("SELECT count() FROM tenant_b.records", "auditor_a", check=False)
    assert clickhouse_denied.returncode and b"privilege" in clickhouse_denied.stderr.lower()

    forged = post_conflicting_claims(lab, json.loads(a_payload))
    for tenant, event in (("a", a), ("b", b)):
        eventually(lambda: collector.accepted(tenant, event), f"Vector did not accept {event}")
    assert_claims_discarded(lab, forged, a)
    a_payload = verify_record(lab, collector, "a", a, wait_kafka_event(lab, "a", a, 0))
    verify_record(lab, collector, "b", b, wait_kafka_event(lab, "b", b, 0))
    wait_drained(lab, "a")
    wait_drained(lab, "b")
    print("Tenant isolation verified at the collector, Vector mTLS, Kafka ACL and ClickHouse grants", flush=True)
    return a, a_payload


def refresh_vector_destinations(lab, collector):
    for port, tenant in enumerate(TENANTS, 9201):
        collector.destination(tenant, lab.endpoint("vector", port))


def verify_outages(lab, collector):
    vector_start = kafka_end(lab, "a")
    lab.compose("stop", "-t", "3", "vector")
    vector_event = collector.commit("a", 1, 2)
    offline = collector.try_delivery("a", vector_event)
    assert offline.returncode and not offline.stdout, "delivery succeeded with Vector stopped"
    assert not clickhouse_rows(lab, "a", vector_event), "ClickHouse received a record before Vector recovered"
    lab.compose("start", "vector")
    refresh_vector_destinations(lab, collector)
    eventually(lambda: collector.accepted("a", vector_event), "Vector retry did not recover")
    verify_record(lab, collector, "a", vector_event, wait_kafka_event(lab, "a", vector_event, vector_start))
    print("Vector outage left a recoverable collector commit and an unconfirmed delivery", flush=True)

    kafka_start = kafka_end(lab, "a")
    lab.compose("stop", "-t", "3", "kafka")
    previous_buffer_count = lab.vector_metric("buffer_received_events_total", "to_kafka_a")
    kafka_event_id = collector.commit("a", 1, 3)
    assert collector.accepted("a", kafka_event_id), "Vector did not acknowledge its disk buffer with Kafka stopped"
    assert not clickhouse_rows(lab, "a", kafka_event_id), "Vector acknowledgement was incorrectly equated with sink persistence"
    buffered = eventually(lambda: count if (count := lab.vector_metric("buffer_received_events_total", "to_kafka_a")) > previous_buffer_count else None,
                          "Vector did not record the event entering its buffer", seconds=10)
    print(f"Vector accepted into its disk buffer with Kafka stopped. Buffer received count={buffered:g}. ClickHouse had no event.", flush=True)
    lab.compose("stop", "-t", "3", "vector")
    lab.compose("start", "vector")
    refresh_vector_destinations(lab, collector)
    lab.compose("start", "kafka")
    eventually(lambda: lab.kafka("kafka-topics", "admin", "--list", check=False, timeout=10).returncode == 0, "Kafka did not restart")
    previous_payload = verify_record(lab, collector, "a", kafka_event_id, wait_kafka_event(lab, "a", kafka_event_id, kafka_start))
    # A legitimate redelivery can precede the next event in an at-least-once stream.
    replay_start = kafka_end(lab, "a")
    replay_kafka(lab, "a", kafka_event_id, previous_payload)
    replay_offset, replay_payload = wait_kafka_event(lab, "a", kafka_event_id, replay_start)
    assert replay_payload == previous_payload
    wait_drained(lab, "a")
    assert len(clickhouse_rows(lab, "a", kafka_event_id)) == 1
    print(f"Kafka redelivery before ClickHouse outage consumed offset {replay_offset}.", flush=True)

    sink_start = kafka_end(lab, "a")
    lab.compose("stop", "-t", "3", "clickhouse")
    sink_event = collector.commit("a", 2, 1)
    eventually(lambda: collector.accepted("a", sink_event), "Vector did not accept the record during the ClickHouse outage")
    kafka_record = wait_kafka_event(lab, "a", sink_event, sink_start)
    offset, payload = kafka_record
    assert json.loads(payload) == json.loads(command([collector.binary, "reexport", *collector.scope("a", sink_event)]).stdout)

    def pending_event():
        offsets = group_offsets(lab, "a")
        if offsets is not None:
            current, end, lag = offsets
            if current <= offset < end and lag == end - current:
                return offsets
        return None

    current, end, lag = eventually(pending_event, f"ClickHouse group did not leave offset {offset} pending")
    print(f"Kafka committed {sink_event} at offset {offset} while ClickHouse was stopped. "
          f"Consumer group current={current} end={end} lag={lag}.", flush=True)
    lab.compose("start", "clickhouse")
    eventually(lambda: lab.clickhouse("SELECT 1", check=False).returncode == 0, "ClickHouse did not recover")
    last_payload = verify_record(lab, collector, "a", sink_event, kafka_record)
    wait_drained(lab, "a")
    return sink_event, last_payload


def verify_replay(lab, collector, reservation, dsn, first, first_payload, last, last_payload):
    ddl = lab.clickhouse("SHOW CREATE TABLE tenant_a.records").stdout.decode()
    assert "MergeTree" in ddl and "non_replicated_deduplication_window = 2" in ddl, ddl
    env = {**os.environ, "VETOMESH_T11_RESPONSE_DSN": dsn}
    proof = collector.records[first][-1]
    request = json.dumps({"originatingEventID": first, "sourceEnvelopeDigest": proof["digest"], "fixture": "reservation-replay"},
                         sort_keys=True, separators=(",", ":")).encode()
    reserve = [str(reservation), first, "sha256:" + sha256(request)]
    original = json.loads(command(reserve, env=env).stdout)

    replay_start = kafka_end(lab, "a")
    replay_kafka(lab, "a", last, last_payload)
    assert wait_kafka_event(lab, "a", last, replay_start)[1] == last_payload
    wait_drained(lab, "a")
    assert len(clickhouse_rows(lab, "a", last)) == 1, "ClickHouse did not suppress the identical in-window block"

    replay_start = kafka_end(lab, "a")
    replay_kafka(lab, "a", first, first_payload)
    assert wait_kafka_event(lab, "a", first, replay_start)[1] == first_payload
    assert all(json.loads(row) == json.loads(first_payload) for row in wait_clickhouse(lab, "a", first, count=2))
    wait_drained(lab, "a")
    counts = lab.clickhouse("SELECT count(), uniqExact(event_id) FROM tenant_a.records", "auditor_a").stdout.decode().strip()
    assert counts == "5\t4", counts
    assert len(kafka_records(lab, "b", 2)) == 1, "tenant B topic gained foreign records"
    assert json.loads(command(reserve, env=env).stdout) == original
    reserved = lab.postgres(f"SELECT count(*) FROM vetomesh_response.reservations WHERE tenant_id='tenant-a' AND originating_transaction_id='{first}';").stdout.strip()
    assert reserved == b"1", reserved
    print("ClickHouse duplicate outside the two-block window produced five rows and four distinct IDs. One response reservation remained.", flush=True)


def run(go, supplied_collector):
    if not __debug__:
        raise RuntimeError("run conformance with Python assertions enabled")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="vetomesh-t11-") as temp:
        path = Path(temp)
        binary = supplied_collector or path / "collector"
        reservation = path / "reserve"
        if supplied_collector is None:
            command([go, "-C", str(ROOT), "build", "-mod=readonly", "-o", str(binary), "./cmd/vetomesh-collector"], timeout=90)
        command([go, "-C", str(ROOT), "build", "-mod=readonly", "-o", str(reservation), "./tests/qualification/downstream/reserve"], timeout=90)
        lab, collector = Pipeline(path), Collector(path, binary)
        try:
            lab.prepare()
            collector.prepare()
            lab.provision()
            version = lab.clickhouse("SELECT version()").stdout.decode().strip()
            print(f"ClickHouse {version}. Kafka topics use replication factor 1 and min.insync.replicas=1. Producer acks=all.", flush=True)
            dsn = lab.provision_reservations()
            collector.start()
            refresh_vector_destinations(lab, collector)
            first, first_payload = verify_boundaries(lab, collector)
            last, last_payload = verify_outages(lab, collector)
            verify_replay(lab, collector, reservation, dsn, first, first_payload, last, last_payload)
            tenant, epoch, saved_path, native, receipt = collector.records[first]
            collector.stop()
            collector.start()
            status, body = collector.post(tenant, epoch, saved_path, native)
            assert status == 200 and json.loads(body) == receipt, "collector receipt changed after restart"
        except Exception:
            logs = lab.compose("logs", "--tail", "25", "kafka", "clickhouse", "vector", check=False).stdout.decode(errors="replace")
            for password in lab.passwords.values():
                logs = logs.replace(password, "[lab credential]")
            print(logs, flush=True)
            raise
        finally:
            collector.stop()
            lab.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default=os.environ.get("VETOMESH_TEST_GO", "go"))
    parser.add_argument("--collector", type=lambda path: Path(path).resolve())
    options = parser.parse_args()
    run(options.go, options.collector)
