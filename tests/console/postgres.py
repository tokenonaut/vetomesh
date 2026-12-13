"""Run from the root after make build, on a disposable loopback PostgreSQL cluster.

Set VETOMESH_CONSOLE_TEST_DSN to an administrator URL for an empty test database.
Use postgres://USER:PASSWORD@127.0.0.1:PORT/DB?sslmode=disable. Run as a non-root
Linux user with OpenSSL 3 and matching PostgreSQL clients. CI uses the PostgreSQL
service's clients. Discard the cluster after testing. No runtime target is needed.
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import select
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import unquote, urlsplit

from session import publish, snapshots, source_key


def admin_tools(service):
    dsn = urlsplit(os.environ.pop("VETOMESH_CONSOLE_TEST_DSN", ""))
    if (dsn.scheme not in ("postgres", "postgresql") or dsn.hostname != "127.0.0.1"
            or not dsn.port or not dsn.username or not dsn.password or dsn.fragment
            or dsn.query != "sslmode=disable" or not re.fullmatch(r"/[a-z][a-z0-9_]*", dsn.path)
            or dsn.path in ("/postgres", "/template0", "/template1")):
        raise RuntimeError("Provide a disposable local PostgreSQL test database")
    if service and (os.environ.get("GITHUB_ACTIONS") != "true" or not re.fullmatch("[0-9a-f]{64}", service)):
        raise RuntimeError("Use the service container only in GitHub Actions")
    prefix = ["docker", "exec", "-i", service] if service else []
    env = {"PATH": os.environ["PATH"]}
    if not service:
        env.update(PGHOST=dsn.hostname, PGPORT=str(dsn.port), PGSSLMODE="disable",
                   PGPASSWORD=unquote(dsn.password))

    def tool(name, *args, data=b""):
        cmd = prefix + [name, "-U", unquote(dsn.username), "-w", *args]
        result = subprocess.run(cmd, input=data, capture_output=True, env=env, timeout=90)
        if result.returncode:
            raise RuntimeError(f"{name} failed on the test database")
        return result.stdout

    return tool, dsn.path[1:], dsn.port


@contextmanager
def serve(command, dsn=None):
    env = {}
    if dsn:
        env["VETOMESH_CONSOLE_DSN"] = dsn
    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            address = process.stdout.readline()
            access = process.stdout.readline()
            if not access.startswith(b"Access token: "):
                raise RuntimeError("Console startup failed")
            port = urlsplit(address.decode().split()[-1]).port
            auth = {"Authorization": "Bearer " + access.decode().split()[-1]}

            def request(path="state", proposal=None, status=200):
                headers = {**auth, "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
                if proposal is None:
                    return exchange(port, "GET", "/ui/v1/" + path, headers, None, status)
                return exchange(port, "POST", "/ui/v1/" + path, headers, json.dumps(proposal), status)

            yield address, request
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
        if process.returncode:
            raise RuntimeError("Console shutdown failed")


def exchange(port, method, path, headers, body, expected):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        if response.status != expected:
            raise RuntimeError(f"{method} {path} returned {response.status}, expected {expected}")
        if expected == 200:
            return json.loads(response.read())
    finally:
        connection.close()


def signed_request(key, address, report):
    body = report if isinstance(report, bytes) else json.dumps(report).encode().ljust(1 << 20)
    message = key.with_name("message")
    message.write_bytes(b"vetomesh.console.snapshot.v1\x00" + body)
    signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message])
    port = urlsplit(address.decode().split()[-1]).port
    headers = {"Content-Type": "application/json", "X-VetoMesh-Signature": signature.hex()}
    return port, "POST", "/ingest/v1/snapshots", headers, body


def submit(key, address, report, expected=204):
    exchange(*signed_request(key, address, report), expected)


def check_retries(key, address, pending, api, sql, role):
    def head():
        return sql("""
            SELECT (SELECT count(*) FROM vetomesh_console.reports),
                   s.revision, s.complete_revision, r.snapshot_id,
                   encode(sha256(r.body), 'hex'), encode(r.signature, 'hex'), s.chain
              FROM vetomesh_console.streams s
              JOIN vetomesh_console.reports r USING (stream_id, revision, chain);
        """).decode().strip().split("|")

    def committed(revision, request):
        *_, headers, body = request
        row = head()
        assert row[:-1] == [str(revision)] * 3 + [
            f"report-{revision}", hashlib.sha256(body).hexdigest(), headers["X-VetoMesh-Signature"]]
        state = api()
        assert [x["revision"] for x in state["history"]] == list(range(1, revision + 1))
        assert state["snapshot"]["revision"] == revision
        for field in ("membership", "alerts", "proposals"):
            assert state[field] == original[field]
        return row, state

    original, previous = api(), head()
    request = signed_request(key, address, dict(pending, revision=3, snapshotId="report-3"))
    # A sequence records that the deferred trigger ran even after rollback.
    sql(f"""
        CREATE SEQUENCE vetomesh_console.commit_attempt;
        GRANT USAGE ON SEQUENCE vetomesh_console.commit_attempt TO {role};
        CREATE FUNCTION vetomesh_console.fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM nextval('vetomesh_console.commit_attempt');
            RAISE EXCEPTION 'injected commit failure';
        END;
        $$;
        CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON vetomesh_console.reports
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION vetomesh_console.fail_commit();
    """)
    try:
        exchange(*request, 503)
        assert sql("SELECT is_called FROM vetomesh_console.commit_attempt;") == b"t\n"
        assert head() == previous and api() == original
    finally:
        sql("""
            DROP TRIGGER fail_commit ON vetomesh_console.reports;
            DROP FUNCTION vetomesh_console.fail_commit();
            DROP SEQUENCE vetomesh_console.commit_attempt;
        """)
    exchange(*request, 204)
    committed(3, request)
    print("PASS deferred commit failure, HTTP 503, unchanged state and same-process retry")

    request = signed_request(key, address, dict(pending, revision=4, snapshotId="report-4"))
    port, method, path, headers, body = request
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=30)) as connection:
        connection.request(method, path, body, headers)
        # Wait for the server to finish without consuming the producer's response.
        assert select.select([connection.sock], [], [], 30)[0]
        saved = committed(4, request)
    exchange(*request, 204)
    assert committed(4, request) == saved
    print("PASS unread response after verified commit, exact signed retry and unchanged projections")


def prepare_image(directory, snapshot):
    # Match the reader's loaded version without attributing its usage to the image.
    bom = directory / "image.cdx.json"
    bom.write_bytes(b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":['
                    b'{"type":"library","bom-ref":"demo","name":"libdemo","version":"2:2.9-1"}]}')
    source = directory / "approved.json"
    source.write_bytes(json.dumps(snapshot).encode())
    command = ["./build/vetomesh-console", "-prepare", "-tenant", "lab", "-source", "fixture",
               "-sbom", bom, "-host", "linux", "-root", "image-a", "-import"]
    body = subprocess.check_output(command + [source], env={}, timeout=30)
    assert body == subprocess.check_output(command + ["-"], input=source.read_bytes(), env={}, timeout=30)
    prepared = json.loads(body)
    assert body == json.dumps(prepared, separators=(",", ":"), ensure_ascii=False).encode()
    image = prepared["software"][-1]
    assert prepared == dict(snapshot, software=snapshot["software"] + [image])
    assert (image["kind"], image["hostId"], image["root"]) == ("IMAGE", "linux", "image-a")
    assert (image["name"], image["version"]) == ("libdemo", "2:2.9-1")
    assert image["provenance"] == "CycloneDX 1.6 sha256:" + hashlib.sha256(bom.read_bytes()).hexdigest()
    return body


def check_image_export(api, state):
    exported = api("export?snapshotId=with-image")
    assert exported["snapshotDigest"] == state["snapshotDigest"]
    rows = exported["results"]
    assert [row["software"] for row in rows] == state["snapshot"]["software"]
    assert rows[-1]["consumers"] == []
    assert [c["usage"] for row in rows for c in row["consumers"]] == state["snapshot"]["usages"]


def checkpoint_cli(command, *args, dsn=None, expected=0):
    env = {"VETOMESH_CONSOLE_DSN": dsn} if dsn else {}
    result = subprocess.run(command + list(args), env=env, capture_output=True, timeout=30)
    assert result.returncode == expected
    if args[0] == "-checkpoint":
        assert result.stdout == json.dumps(json.loads(result.stdout), separators=(",", ":")).encode()
        return result.stdout
    assert not result.stdout
    if expected == 0:
        assert not result.stderr


def check_recovery(api, checkpoint):
    assert api("checkpoint") == json.loads(checkpoint.read_bytes())
    assert api("status") == dict(storage="POSTGRESQL", signed=True, revision=39, completeRevision=38,
                                 freshness="PARTIAL", completeFreshness="FRESH")


def exercise(directory, key, public, dsn, sql, role):
    base = ["./build/vetomesh-console", "-tenant", "lab", "-source", "fixture", "-source-key", public.hex()]
    session = ["-port", "0", "-propose-host"]
    ledger = directory / "ledger"
    archive = base + ["-dir", ledger]
    postgres = base + ["-postgres"]
    db = postgres + session
    prior, latest, partial = snapshots()
    pending = dict(latest, alerts=[])
    with serve(archive + session) as (address, api):
        publish(key, address, prior, pending)
        draft = dict(snapshotDigest=api()["snapshotDigest"], policyId="watch",
                     targetKind="HOST", targetId="shared")
        assert api("proposals", draft)["activationAuthorized"] is False
        original = api()
        online = api("checkpoint")
        assert online["reportCount"] == online["revision"] == online["completeRevision"] == 2
        assert online["draftCount"] == 1
    source = ledger / "ledger.json"
    checksum = hashlib.sha256(source.read_bytes()).digest()
    earlier = directory / "earlier.json"
    earlier.write_bytes(checkpoint_cli(archive, "-checkpoint"))
    assert json.loads(earlier.read_bytes()) == online
    checkpoint_cli(archive, "-verify-checkpoint", earlier)
    for _ in range(2):
        result = subprocess.run(db + ["-migrate-from", ledger], timeout=30,
                                env={"VETOMESH_CONSOLE_DSN": dsn}, capture_output=True)
        if result.returncode:
            raise RuntimeError("Signed console migration failed")
        assert hashlib.sha256(source.read_bytes()).digest() == checksum
    assert checkpoint_cli(postgres, "-checkpoint", dsn=dsn) == earlier.read_bytes()
    checkpoint_cli(postgres, "-verify-checkpoint", earlier, dsn=dsn)
    with serve(db + ["-require-checkpoint", earlier], dsn) as (address, api):
        assert api("checkpoint") == online
        assert api() == original
        assert api("proposals", draft)["activationAuthorized"] is False
        assert len(api()["proposals"]) == 1
        print("PASS repeatable migration, unchanged file, state parity and idempotent draft")

        check_retries(key, address, pending, api, sql, role)
        for revision in range(5, 36):
            submit(key, address, dict(pending, revision=revision, snapshotId=f"report-{revision}"))
        api("proposals", draft, 409)
        page = api("history?limit=7")
        submit(key, address, dict(latest, revision=36, snapshotId="receipt"))
        submit(key, address, dict(partial, revision=37))
        for index in range(5):
            first = 35 - index * 7
            assert [item["revision"] for item in page["history"]] == list(range(first, first - 7, -1))
            if index < 4:
                assert page["nextBefore"] == first - 6
                page = api(f"history?limit=7&before={first - 6}")
        assert page["nextBefore"] == 0
        print("PASS 33 MiB of signed bodies, stale draft refusal and stable pagination during updates")

    with serve(db, dsn) as (address, api):
        before = api()
        assert before["freshness"] == "PARTIAL" and before["snapshot"]["revision"] == 36
        assert len(before["proposals"]) == 1 and len(before["alerts"]) == 1
        event = before["alerts"][0]
        assert event["snapshotId"] == "prior" and event["evidence"] == ["MATCHED", "RECEIVED_DURABLY"]
        old = api("state?snapshotId=prior")
        assert old["freshness"] == "HISTORICAL"
        assert old["snapshotDigest"] == original["history"][0]["snapshotDigest"]
        assert old["snapshot"]["alerts"][0]["evidence"] == ["MATCHED"]
        publish(key, address, prior)
        submit(key, address, dict(pending, revision=38, snapshotId="prior", asOf=partial["asOf"]), 409)
        assert api() == before
        print("PASS restart, old selection, late receipt, exact replay and conflicting ID rejection")

        snapshot = dict(before["snapshot"], revision=38, snapshotId="with-image",
                        asOf=before["history"][-1]["asOf"])
        body = prepare_image(directory, snapshot)
        request = signed_request(key, address, body)
        exchange(*request[:-1], body + b" ", 401)
        assert api() == before
        exchange(*request, 204)
        saved = api()
        assert saved["snapshot"] == json.loads(body)
        assert saved["snapshotDigest"] == "sha256:" + hashlib.sha256(body).hexdigest()
        exchange(*request, 204)
        submit(key, address, body + b" ", 409)
        assert api() == saved
        print("PASS prepared CycloneDX body, signature rejection, exact retry and signed byte conflict")

    db += ["-export"]
    with serve(db, dsn) as (address, api):
        state = api()
        assert state == dict(saved, canExport=True)
        check_image_export(api, state)
        print("PASS restart and IMAGE export with unchanged usage evidence")
        # Back up different latest and complete revisions. Recovery must
        # retain both pointers and select the last complete software report.
        submit(key, address, dict(partial, revision=39, snapshotId="gap-after-image"))
        state = api()
        assert state["freshness"] == "PARTIAL" and state["history"][-1]["revision"] == 39
        assert state["snapshot"] == saved["snapshot"] and state["snapshot"]["revision"] == 38
        print("PASS partial head preserves the previous complete report with IMAGE metadata")
        checkpoint = directory / "latest.json"
        checkpoint.write_bytes(checkpoint_cli(postgres, "-checkpoint", dsn=dsn))
        head = json.loads(checkpoint.read_bytes())
        assert head["reportCount"] == head["revision"] == 39 and head["completeRevision"] == 38
        assert head["draftCount"] == 1 and head["draftDigest"] == online["draftDigest"]
        assert head["chainDigest"] != online["chainDigest"]
        check_recovery(api, checkpoint)
        sql(f"ALTER ROLE {role} NOLOGIN;")
        try:
            api("status", status=503)
            api("checkpoint", status=503)
        finally:
            sql(f"ALTER ROLE {role} LOGIN;")
        check_recovery(api, checkpoint)
        print("PASS status and checkpoint return 503 during login revocation and recover in the same session")

    checkpoint_cli(postgres, "-verify-checkpoint", earlier, dsn=dsn, expected=1)
    checkpoint_cli(archive, "-verify-checkpoint", checkpoint, expected=1)
    checkpoint_cli(db, "-require-checkpoint", earlier, dsn=dsn, expected=1)
    checkpoint_cli(archive + session, "-require-checkpoint", checkpoint, expected=1)
    assert hashlib.sha256(source.read_bytes()).digest() == checksum
    checkpoint_cli(postgres, "-verify-checkpoint", checkpoint, dsn=dsn)
    with serve(db + ["-require-checkpoint", checkpoint], dsn) as (_, api):
        check_recovery(api, checkpoint)
    print("PASS signed checkpoint parity after migration and refusal of mismatched history in both directions")
    return db, state, checkpoint


def run(directory, service):
    tool, database, port = admin_tools(service)
    key = directory / "producer.pem"
    public = source_key(key)
    role = "console_" + secrets.token_hex(8)
    password = secrets.token_hex(20)
    fingerprint = "sha256:" + hashlib.sha256(public).hexdigest()
    dsn = f"postgres://{role}:{password}@127.0.0.1:{port}"
    args = ["-X", "-v", "ON_ERROR_STOP=1", "-d", database]

    def sql(statement):
        return tool("psql", *args, "-qAt", data=statement.encode())

    guard = b"""
        SELECT 1 FROM pg_namespace
            WHERE nspname !~ '^pg_' AND nspname NOT IN ('information_schema', 'public')
        UNION ALL SELECT 1 FROM pg_class WHERE relnamespace = 'public'::regnamespace LIMIT 1;
    """
    if tool("psql", *args, "-qAt", data=guard):
        raise RuntimeError("The test database must be empty")
    tool("psql", *args, data=Path("internal/console/ledger/postgres.sql").read_bytes())
    tool("psql", *args, data=f"""
        BEGIN;
        CREATE ROLE {role} LOGIN PASSWORD '{password}';
        INSERT INTO vetomesh_console.streams(tenant_id, source_id, key_id, login_role)
            VALUES ('lab', 'fixture', '{fingerprint}', '{role}'::regrole);
        GRANT USAGE ON SCHEMA vetomesh_console TO {role};
        GRANT SELECT ON vetomesh_console.reports, vetomesh_console.drafts TO {role};
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA vetomesh_console TO {role};
        COMMIT;
    """.encode())
    try:
        command, state, checkpoint = exercise(directory, key, public, f"{dsn}/{database}?sslmode=disable", sql, role)
        restored = role + "_restored"
        dump = tool("pg_dump", "-Fc", "-d", database)
        tool("createdb", restored)
        tool("pg_restore", "--single-transaction", "-d", restored, data=dump)
        with serve(command + ["-require-checkpoint", checkpoint], f"{dsn}/{restored}?sslmode=disable") as (_, api):
            check_recovery(api, checkpoint)
            assert api() == state
            check_image_export(api, state)
        print("PASS pg_dump and pg_restore to a separate disposable database")
    finally:
        tool("psql", *args, data=f"ALTER ROLE {role} NOLOGIN PASSWORD NULL;".encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", help="GitHub Actions service container ID")
    options = parser.parse_args()
    if not __debug__ or os.geteuid() == 0:
        parser.error("Use enabled assertions and an unprivileged user")
    with tempfile.TemporaryDirectory(prefix="console-pg-", dir="/tmp") as workdir:
        run(Path(workdir), options.service)
