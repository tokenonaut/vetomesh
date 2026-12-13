"""Run python3 -B tests/console/linux_fleet.py after make build.

Requires unprivileged Linux and OpenSSL 3. Uses synthetic reports, temporary
Ed25519 keys, a loopback viewer and a private file ledger.
"""

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from postgres import exchange, serve, signed_request, submit
from session import source_key


CLI = ["./build/vetomesh-console", "-tenant", "lab", "-source", "fleet"]


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def host_report(key, public, host, revision, observed, expires):
    reader = host == "a"
    boot = f"boot-{host}-{revision}"
    process = f"reader-{revision}" if reader else "worker"
    machine = dict(id=host, name=host, bootId=boot, kind="LINUX", status="ONLINE",
                   lastSeen=observed, entitiesState="COMPLETE", softwareState="COMPLETE",
                   usagesState="COMPLETE")
    if not reader:
        machine.update(usagesState="DENIED", gaps=["maps unavailable"])
    entity = dict(id=process, hostId=host, name="Reader" if reader else "Worker",
                  kind="PROCESS", pid=422, startedAt=observed)
    software = dict(id="lib-" + host, hostId=host, name="libdemo", root="/", kind="INSTALLED",
                    version="2:3.0-2", ecosystem="DEB", provenance="inventory")
    usages = []
    if reader:
        usages.append(dict(entityId=process, softwareId=software["id"], kind="LOADED",
                           version="2:2.9-1", source="maps", quality="exact", observedAt=observed))
    identity = dict(sourceId="local-" + host, snapshotId=f"{host}-{revision}", revision=revision)
    leaf = dict(apiVersion="v1alpha1", tenantId="lab", **identity, asOf=observed, expiresAt=expires,
                completeness="COMPLETE", hosts=[machine], systems=[], entities=[entity],
                software=[software], usages=usages, policies=[], assignments=[], alerts=[])
    # Sign the original noncompact bytes, including the final newline.
    body = json.dumps(leaf, indent=2).encode() + b"\n"
    message = key.with_name("message")
    message.write_bytes(b"vetomesh.console.snapshot.v1\x00" + body)
    signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                         "-inkey", key, "-in", message], timeout=30)
    pin = dict(hostId=host, bootId=boot, sourceKey=public.hex(), bodyDigest=digest(body), **identity)
    report = dict(hostId=host, body=base64.b64encode(body).decode(), signature=signature.hex())
    return pin, report


def assemble(directory, revision, observed, expires, first, second):
    a, report_a = first
    b, report_b = second
    offline = dict(id="c", name="Missing", kind="LINUX", status="OFFLINE", entitiesState="UNKNOWN",
                   softwareState="UNKNOWN", usagesState="UNKNOWN", gaps=["no heartbeat"])
    reader = dict(hostId="a", entityId=f"reader-{revision}")
    worker = dict(hostId="b", entityId="worker")
    system = dict(id="app", name="App", owner="ops", scope="lab", selectorRevision="r1",
                  members=[reader, worker])
    shared = dict(system, id="audit", name="Audit", members=[reader])
    roster = dict(apiVersion="vetomesh.console.linux-roster.v1", tenantId="lab", sourceId="fleet",
                  snapshotId=f"cut-{revision}", revision=revision, asOf=observed, expiresAt=expires,
                  hosts=[a, b], offlineHosts=[offline], systems=[system, shared])
    manifest = directory / "roster.json"
    bundle = directory / "reports.json"
    command = CLI + ["-assemble-linux", manifest, "-import"]

    def run(approved, reports, reject=False, from_file=False):
        manifest.write_text(json.dumps(approved))
        data = json.dumps(dict(apiVersion="vetomesh.console.linux-reports.v1", reports=reports)).encode()
        if from_file:
            bundle.write_bytes(data)
        result = subprocess.run(command + [bundle if from_file else "-"], env={}, timeout=30,
                                capture_output=True, input=b"" if from_file else data)
        if reject:
            assert result.returncode == 1 and not result.stdout
            return
        assert result.returncode == 0 and not result.stderr, "Linux assembly failed"
        return result.stdout

    reports = [report_b, report_a]
    body = run(roster, reports)
    # A successful assembly must always emit signable bytes. Even help
    # and parse errors must fail without echoing private input arguments.
    for extra in (["-h"], ["--help"], ["-source-key", "private-fixture"], ["-private-fixture"]):
        for args in (command + ["-"] + extra, CLI + extra + command[len(CLI):] + ["-"]):
            result = subprocess.run(args, input=b"", env={}, timeout=10, capture_output=True)
            assert result.returncode == 1 and not result.stdout and b"private-fixture" not in result.stderr
    result = subprocess.run(CLI + ["-source-key", "--assemble-linux=private-fixture"],
                            input=b"", env={}, timeout=10, capture_output=True)
    assert result.returncode == 1 and not result.stdout and b"private-fixture" not in result.stderr
    result = subprocess.run([CLI[0], "-help"], input=b"", env={}, timeout=10, capture_output=True)
    assert result.returncode == 0 and b"-assemble-linux" in result.stderr
    for mode in ("-prepare", "-import=-", "-migrate-from=missing", "-checkpoint",
                 "-verify-checkpoint=missing", "-require-checkpoint=missing"):
        result = subprocess.run(CLI + [mode, "-help"], input=b"", env={}, timeout=10, capture_output=True)
        assert result.returncode == 1 and not result.stdout
    assert body == run(roster, [report_a, report_b], from_file=True)
    assert body == json.dumps(json.loads(body), separators=(",", ":")).encode()
    run(dict(roster, tenantId="other"), reports, reject=True)
    run(dict(roster, hosts=[dict(a, bootId="wrong-boot"), b]), reports, reject=True)
    run(dict(roster, systems=[system, dict(shared, members=[dict(reader, hostId="b")])]),
        reports, reject=True)
    run(roster, [report_b, dict(report_a, signature=report_b["signature"])], reject=True)
    run(roster, [report_a], reject=True)
    return body


def exercise(directory):
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def at(minutes):
        return (now + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    a, b, fleet = (directory / name for name in ("a.pem", "b.pem", "fleet.pem"))
    key_a, key_b, key_fleet = map(source_key, (a, b, fleet))
    worker = host_report(b, key_b, "b", 1, at(-6), at(30))
    command = CLI + ["-dir", directory / "ledger", "-source-key", key_fleet.hex(), "-port", "0", "-export"]
    with serve(command) as (address, api):
        for revision in (1, 2):
            reader = host_report(a, key_a, "a", revision, at(2 * revision - 6), at(45))
            body = assemble(directory, revision, at(2 * revision - 5), at(60), reader, worker)
            cut = json.loads(body)
            assert cut["expiresAt"] == at(30) and cut["completeness"] == "COMPLETE"
            assert [h["id"] for h in cut["hosts"]] == ["a", "b", "c"]
            online, restricted, offline = cut["hosts"]
            assert online["bootId"] == f"boot-a-{revision}"
            assert restricted["usagesState"] == "DENIED" and restricted["gaps"] == ["maps unavailable"]
            assert offline["status"] == "OFFLINE" and not offline["bootId"]
            assert offline["gaps"] == ["no heartbeat"]
            assert all(offline[k] == "UNKNOWN" for k in ("entitiesState", "softwareState", "usagesState"))
            assert all(cut[k] is None for k in ("policies", "assignments", "alerts"))

            submit(a, address, body, expected=401)
            port, method, path, headers, raw = signed_request(fleet, address, body)
            exchange(port, method, path, headers, raw + b" ", 401)
            exchange(port, method, path, headers, raw, 204)
            state = api()
            assert state["sourceKeyId"] == digest(key_fleet)
            assert state["snapshot"] == cut and state["snapshotDigest"] == digest(body)
            assert state["freshness"] == "FRESH"
            if revision == 1:
                original = cut

    with serve(command) as (_, api):
        assert api() == state
        assert api("state?snapshotId=cut-1")["snapshot"] == original
        assert [row["revision"] for row in state["history"]] == [1, 2]
        intervals = [(m["systemId"], m["entityId"], m["hostId"], m["bootId"],
                      m["fromSnapshotId"], m["toSnapshotId"]) for m in state["membership"]]
        assert sorted(intervals) == sorted([
            ("app", "worker", "b", "boot-b-1", "cut-1", ""),
            *[(system, "reader-1", "a", "boot-a-1", "cut-1", "cut-2") for system in ("app", "audit")],
            *[(system, "reader-2", "a", "boot-a-2", "cut-2", "") for system in ("app", "audit")],
        ])
        for revision in (1, 2):
            row, = api(f"export?snapshotId=cut-{revision}&q=version:mismatch")["results"]
            assert row["software"]["version"] == "2:3.0-2" and row["host"]["id"] == "a"
            consumer, = row["consumers"]
            assert consumer["usage"]["kind"] == "LOADED" and consumer["usage"]["version"] == "2:2.9-1"
            assert consumer["entity"]["id"] == f"reader-{revision}" and consumer["entity"]["pid"] == 422
    print("PASS signed Linux assembly, scope rejection, fleet publication, reboot and file replay")


if __name__ == "__main__":
    if not __debug__ or os.geteuid() == 0:
        raise SystemExit("Run as an unprivileged user with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="console-linux-", dir="/tmp") as workdir:
        exercise(Path(workdir))
