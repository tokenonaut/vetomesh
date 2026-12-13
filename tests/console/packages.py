"""Check approved package exports against a synthetic dpkg database and signed viewer.

Run python3 -B tests/console/packages.py on unprivileged Linux after make build.
Requires dpkg-query and OpenSSL 3. Never reads the machine's installed packages.
"""

import json
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from linux_fleet import digest
from postgres import serve, submit
from session import source_key


CLI = ["./build/vetomesh-console", "-tenant", "lab", "-source", "node"]


def deb_rows(directory):
    db = directory / "synthetic-dpkg"
    db.mkdir()
    entries = [("libdemo", "1:2.0~rc1-4", "installed"),
               ("unused", "3.4+deb12u2", "installed"),
               ("removed", "1.0", "config-files")]
    (db / "status").write_text("".join(
        f"Package: {name}\nStatus: install ok {status}\nArchitecture: amd64\n"
        f"Version: {version}\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n\n"
        for name, version, status in entries))
    fields = r"-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n"
    data = subprocess.check_output(["dpkg-query", f"--admindir={db}", "-W", fields], timeout=15)
    rows = [line.split(b"\t", 1)[1] for line in data.splitlines(keepends=True)
            if line.startswith(b"installed\t")]
    assert rows == [b"libdemo\t1:2.0~rc1-4\tamd64\n", b"unused\t3.4+deb12u2\tamd64\n"]
    return rows


def exercise(directory):
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def at(minutes):
        return (now + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    host = dict(id="bare", name="Worker", kind="LINUX", status="ONLINE", bootId="b1",
                lastSeen=at(-3), entitiesState="COMPLETE", softwareState="PARTIAL",
                usagesState="PARTIAL", gaps=["language packages and some mappings unavailable"])
    software = dict(id="linked", hostId="bare", name="libdemo", kind="INSTALLED", root="/",
                    arch="amd64", distribution="debian-12", ecosystem="DEB", version="1:2.0~rc1-4",
                    provenance="admin", supplier="Example", license="MIT", buildId="new")
    process = dict(id="reader", hostId="bare", name="Reader", kind="PROCESS", pid=42, startedAt=at(-5))
    usage = dict(entityId="reader", softwareId="linked", kind="LOADED", version="1:1.9-1",
                 buildId="old", source="maps", quality="exact", observedAt=at(-3))
    snapshot = dict(apiVersion="v1alpha1", tenantId="lab", sourceId="node", snapshotId="cut",
                    revision=1, asOf=at(-2), expiresAt=at(20), completeness="COMPLETE", hosts=[host],
                    systems=[], software=[software], entities=[process], usages=[usage])
    raw = json.dumps(snapshot).encode() + b"\n"
    plan, package_list = directory / "plan.json", directory / "packages.tsv"
    command = CLI + ["-prepare", "-import", "-", "-package-plan", plan, "-package-list", package_list]

    def prepare(body, rows, ecosystem, distribution, root):
        data = b"".join(rows)
        approval = dict(apiVersion="vetomesh.console.packages.v1", tenantId="lab", sourceId="node",
                        snapshotId=snapshot["snapshotId"], revision=snapshot["revision"],
                        hostId="bare", bootId="b1", root=root,
                        ecosystem=ecosystem, distribution=distribution, count=len(rows),
                        snapshotDigest=digest(body), listDigest=digest(data))
        plan.write_text(json.dumps(approval))
        package_list.write_bytes(data)
        return subprocess.check_output(command, input=body, timeout=30, env={})

    rows = deb_rows(directory)
    deb = prepare(raw, rows, "DEB", "debian-12", "/")
    assert deb == prepare(raw, rows[::-1], "DEB", "debian-12", "/")
    for changed in (raw + b" ", raw):
        if changed == raw:
            package_list.write_bytes(b"".join(rows))
        result = subprocess.run(command, input=changed, capture_output=True, timeout=30, env={})
        assert result.returncode == 1 and not result.stdout
    rpm = prepare(deb, [b"libdemo\t2:1.0-7.el9\tx86_64\n"], "RPM", "el9", "sandbox")
    body = prepare(rpm, [b"libdemo\t1.2.3-r4\tx86_64\n"], "APK", "alpine", "other")
    cut = json.loads(body)
    assert [row["version"] for row in cut["software"]] == [
        "1:2.0~rc1-4", "3.4+deb12u2", "2:1.0-7.el9", "1.2.3-r4"]
    assert len({row["id"] for row in cut["software"]}) == 4
    key = directory / "key.pem"
    viewer = CLI + ["-dir", directory / "ledger", "-source-key", source_key(key).hex(),
                    "-port", "0", "-export"]
    with serve(viewer) as (address, api):
        submit(key, address, body)
        submit(key, address, body)
        assert api()["snapshot"] == cut
        # A later independently complete usage report can establish zero consumers.
        snapshot.update(snapshotId="next", revision=2, asOf=at(-1))
        host.update(usagesState="COMPLETE", gaps=["language packages unavailable"])
        later = prepare(json.dumps(snapshot).encode(), rows, "DEB", "debian-12", "/")
        submit(key, address, later)
    with serve(viewer) as (_, api):
        assert len(api()["history"]) == 2
        exported = api("export?snapshotId=cut")
        assert len(exported["results"]) == 4
        mismatch, = api("export?snapshotId=cut&q=version:mismatch")["results"]
        component = mismatch["software"]
        assert component["id"] == "linked" and component["supplier"] == "Example"
        assert component["license"] == "MIT" and component["buildId"] == "new"
        consumer, = mismatch["consumers"]
        assert consumer["usage"]["version"] == "1:1.9-1" and consumer["usage"]["buildId"] == "old"
        unused, = api("export?snapshotId=cut&q=unused")["results"]
        assert unused["consumers"] is None and unused["host"]["usagesState"] == "PARTIAL"
        assert unused["host"]["gaps"] == cut["hosts"][0]["gaps"]
        known, = api("export?snapshotId=next&q=unused")["results"]
        assert known["consumers"] == [] and known["host"]["usagesState"] == "COMPLETE"
        assert known["software"] == unused["software"]
    print("PASS isolated dpkg-query, DEB/RPM/APK, exact pins, signed replay, partial consumers and mismatch")


if __name__ == "__main__":
    if not __debug__ or os.geteuid() == 0:
        raise SystemExit("Run as an unprivileged user with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="console-packages-", dir="/tmp") as workdir:
        exercise(Path(workdir))
