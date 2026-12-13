"""Private Linux subprocess for browser.py. Use a disposable ledger and real CLI."""

import hashlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit


def snapshots():
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def at(minutes):
        return (now + timedelta(minutes=minutes)).isoformat()

    def host(key, name, kind, **identity):
        return dict(id=key, name=name, kind=kind, bootId="boot-" + key,
                    status="ONLINE", lastSeen=at(-15), entitiesState="COMPLETE",
                    softwareState="COMPLETE", usagesState="COMPLETE", **identity)

    def system(key, name, member):
        return dict(id=key, name=name, owner="Lab", scope="Local",
                    selectorRevision="r1", entityIds=[member])

    def policy(version, digit):
        return dict(id="watch", name="Observe files", version=version,
                    owner="API", effect="OBSERVE", scenario="lab",
                    operation="read", digest="sha256:" + digit * 64, maturity="UNTESTED")

    first = policy("rev-old", "1")
    previous = dict(policy("guard-old", "3"), id="guard", name="File guard",
                    effect="DENY_OPERATION")
    event = dict(eventId="event-5", incidentId="incident-9", title="Report opened",
                 severity="HIGH", status="OPEN", hostId="linux", bootId="boot-linux",
                 entityId="reader", policyId="watch", version="rev-old",
                 scenario="lab", digest=first["digest"], generation="1",
                 effect="OBSERVE", measure="OBSERVE", correlation="EXACT",
                 observedAt=at(-16), receivedAt=at(-15), evidence=["MATCHED"],
                 gaps=["Owner unreported"])
    old = dict(
        apiVersion="v1alpha1", tenantId="lab", sourceId="fixture",
        snapshotId="prior", revision=1, asOf=at(-14), expiresAt=at(-10),
        completeness="COMPLETE",
        systems=[system("blue", "Blue team", "front"), system("gold", "Gold team", "batch")],
        hosts=[host("shared", "Shared node", "KUBERNETES", clusterUid="cluster", nodeUid="node"),
               host("linux", "Plain Linux", "LINUX"),
               dict(host("restricted", "Private node", "LINUX"),
                    softwareState="DENIED", gaps=["package data withheld"])],
        entities=[
            dict(id="front", hostId="shared", name="Frontend", kind="POD",
                 uid="pod-a", namespace="blue"),
            dict(id="batch", hostId="shared", name="Batch", kind="POD",
                 uid="pod-b", namespace="gold"),
            dict(id="reader", hostId="linux", name="Reader", kind="PROCESS",
                 pid=422, startedAt=at(-20)),
            dict(id="writer", hostId="linux", name="Writer", kind="PROCESS",
                 pid=423, startedAt=at(-20)),
        ],
        software=[
            dict(id="lib", hostId="linux", name="libdemo", root="/", kind="INSTALLED",
                 version="2:3.0-2", ecosystem="DEB", provenance="inventory"),
            dict(id="orphan", hostId="linux", name="helper", root="/", kind="UNOWNED",
                 reason="Unknown package owner", provenance="inventory"),
        ],
        usages=[dict(entityId=consumer, softwareId="lib", kind="LOADED",
                     version=version, source="maps", quality="exact", observedAt=at(-15))
                for consumer, version in [("reader", "2:2.9-1"), ("writer", "2:3.0-2")]],
        policies=[first, previous], alerts=[event],
        assignments=[dict(policyId="watch", targetKind="SYSTEM", targetId="blue",
                          desired="rev-old"),
                     dict(policyId="guard", targetKind="HOST", targetId="linux",
                          desired="guard-old")],
    )
    yield old
    replay = dict(event, evidence=["MATCHED", "RECEIVED_DURABLY"],
                  receiptAt=at(-5), boundary="Test collector")
    current = dict(policy("guard-new", "4"), id="guard", name="File guard")
    yield dict(old, snapshotId="latest", revision=2, asOf=at(-1), expiresAt=at(60),
               policies=[policy("rev-new", "2"), current], alerts=[replay])
    yield dict(apiVersion="v1alpha1", tenantId="lab", sourceId="fixture",
               snapshotId="incomplete", revision=3, asOf=at(0), expiresAt=at(60),
               completeness="PARTIAL", gaps=["Watch interrupted"])


def source_key(key):
    subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
    der = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    # Ed25519 SubjectPublicKeyInfo contains an algorithm identifier and a 32-byte key.
    prefix = bytes.fromhex("302a300506032b6570032100")
    if not der.startswith(prefix) or len(der) != len(prefix) + 32:
        raise RuntimeError("Unexpected Ed25519 public key format")
    return der[len(prefix):]


def publish(key, address, *reports):
    port = urlsplit(address.decode().split()[-1]).port
    message = key.with_name("message")
    for report in reports:
        body = json.dumps(report).encode()
        message.write_bytes(b"vetomesh.console.snapshot.v1\x00" + body)
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                             "-inkey", key, "-in", message])
        headers = {"Content-Type": "application/json", "X-VetoMesh-Signature": signature.hex()}
        for data, expected in ((body + b" ", 401), (body, 204)):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.request("POST", "/ingest/v1/snapshots", data, headers)
                if connection.getresponse().status != expected:
                    raise RuntimeError("Unexpected signed report response")
            finally:
                connection.close()


def add_search_fixture(report):
    # Keep one incomplete host's matching package beyond the first 40 rows.
    host = next(h for h in report["hosts"] if h["id"] == "linux")
    host.update(softwareState="PARTIAL", gaps=["language package index unavailable"])
    for i in range(41):
        name = f"batch-tool-{i}"
        report["software"].append(dict(id=name, hostId="shared" if i < 40 else "linux",
                                       root="/", name=name, kind="INSTALLED", provenance="inventory"))


def run(directory):
    binary = directory + "/console"
    subprocess.run(["go", "build", "-o", binary, "./cmd/vetomesh-console"], check=True)
    reports = snapshots()
    for phase in ("empty", "stale", "fresh", "restart", "partial", "signed"):
        if sys.stdin.readline().strip() != phase:
            raise RuntimeError("Unexpected console phase")
        ledger = "signed" if phase == "signed" else "ledger"
        cli = [binary, "-dir", directory + "/" + ledger, "-tenant", "lab", "-source", "fixture"]
        if phase == "signed":
            key = Path(directory) / "producer.pem"
            public = source_key(key)
            cli.extend(["-source-key", public.hex()])
        if phase in ("stale", "fresh", "partial"):
            report = next(reports)
            if phase == "fresh":
                add_search_fixture(report)
            subprocess.run(cli + ["-import", "-"], input=json.dumps(report).encode(),
                           stdout=subprocess.DEVNULL, check=True)
        grants = [] if phase in ("restart", "signed") else ["-export", "-propose-host", "-propose-system"]
        # Only the parent test reads the CLI startup pipe. EOF also stops the server.
        with subprocess.Popen(cli + ["-port", "0"] + grants,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as server:
            try:
                address = server.stdout.readline()
                access = server.stdout.readline()
                if not access:
                    raise RuntimeError("Missing console startup message")
                sys.stdout.buffer.write(address + access)
                sys.stdout.buffer.flush()
                if phase == "signed":
                    print("sha256:" + hashlib.sha256(public).hexdigest(), flush=True)
                    if sys.stdin.readline().strip() != "publish-partial":
                        break
                    prior, latest, partial = snapshots()
                    earlier = datetime.fromisoformat(prior["asOf"]) - timedelta(minutes=1)
                    publish(key, address, dict(partial, snapshotId="initial-gap", revision=1,
                                               asOf=earlier.isoformat()))
                    print("published-partial", flush=True)
                    if sys.stdin.readline().strip() != "publish":
                        break
                    publish(key, address, dict(prior, revision=2), dict(latest, revision=3))
                    publish(key, address, *(dict(latest, revision=i, snapshotId=f"page-{i}") for i in range(4, 53)))
                    print("published", flush=True)
                    if sys.stdin.readline().strip() != "publish-gap":
                        break
                    publish(key, address, dict(partial, revision=53))
                    print("published-gap", flush=True)
                    if sys.stdin.readline().strip() != "publish-more-gaps":
                        break
                    publish(key, address, *(dict(partial, revision=i, snapshotId=f"gap-{i}") for i in range(54, 105)))
                    print("published-more-gaps", flush=True)
                if sys.stdin.readline().strip() != "stop":
                    break
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    raise
                if server.returncode:
                    raise RuntimeError("Console did not shut down cleanly")


if __name__ == "__main__":
    if os.geteuid() == 0 or sys.stdin.isatty() or sys.stdout.isatty():
        sys.exit("Run browser.py as an unprivileged user")
    with tempfile.TemporaryDirectory(prefix="console-", dir="/tmp") as workdir:
        run(workdir)
