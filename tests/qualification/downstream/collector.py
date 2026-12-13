"""Exercise the normal collector listener and administrative delivery commands."""

import hashlib
import http.client
import json
import socket
import ssl
import struct
import subprocess
import uuid

from pipeline import ROOT, TENANTS, command, create_ca, create_leaf, eventually, tls_context, write_json


NATIVE_FORMAT = "native-envelope-json-v1"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def post(port, ca, client, path, body, content_type, headers=None, *, minimum=ssl.TLSVersion.TLSv1_3):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls_context(ca, client, minimum), timeout=12)
    try:
        conn.request("POST", path, body, {"Content-Type": content_type, **(headers or {})})
        result = conn.getresponse()
        return result.status, result.read(16384)
    finally:
        conn.close()


def independent_id(stream, epoch, sequence):
    fields = ["vetomesh-event-id-v1", *stream]
    digest = hashlib.sha256(b"".join(struct.pack(">Q", len(field.encode())) + field.encode() for field in fields)
                            + struct.pack(">QQ", epoch, sequence)).digest()
    out = bytearray(digest[:16])
    out[6] = (out[6] & 15) | 128
    out[8] = (out[8] & 63) | 128
    return str(uuid.UUID(bytes=bytes(out)))


class Collector:
    def __init__(self, path, binary):
        self.path = path
        self.binary = str(binary)
        self.process = None
        self.records = {}
        self.streams = {}
        self.delivery_errors = {}
        self.template = json.loads((ROOT / "internal/exporters/testdata/native.json").read_bytes())
        self.base = ["-dir", str(path / "store"), "-id", "t11-collector"]

    def prepare(self):
        (self.path / "store").mkdir(mode=0o700)
        command([self.binary, "-init", *self.base])
        command([self.binary, "enable-reexport", *self.base])
        create_ca(self.path / "collector-ingest")
        create_leaf(self.path / "collector-server", self.path / "collector-ingest", "serverAuth")
        sources, enrollments = [], []
        for tenant, epoch in (("a", 1), ("a", 2), ("b", 1)):
            leaf = self.path / f"source-{tenant}-{epoch}"
            create_leaf(leaf, self.path / "collector-ingest", "clientAuth")
            node = self.template["node"]
            fields = [f"tenant-{tenant}", node["cluster_uid"], node["node_uid"], node["boot_id"], self.template["agent_instance_id"]]
            stream = dict(zip(("TenantID", "ClusterUID", "NodeUID", "BootID", "AgentInstanceID"), fields), Epoch=epoch)
            fp = sha256(ssl.PEM_cert_to_DER_cert(leaf.with_suffix(".pem").read_text(encoding="utf-8")))
            enrollments.append({"leafSHA256": fp, "stream": stream})
            sources.append({"stream": stream, "format": NATIVE_FORMAT})
            self.streams[tenant, epoch] = fields
        write_json(self.path / "enrollments.json", enrollments)
        write_json(self.path / "reexport.json", {"storeID": "t11-collector", "sources": sources, "profiles": [
            {"id": f"profile-{tenant}", "tenantID": f"tenant-{tenant}", "mapping": "ecs-9.5-v1", "allowNativeRead": True}
            for tenant in TENANTS
        ]})

    def start(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        with (self.path / "collector.log").open("ab") as log:
            self.process = subprocess.Popen([self.binary, *self.base, "-listen", f"127.0.0.1:{self.port}",
                                             "-cert", str(self.path / "collector-server.pem"),
                                             "-key", str(self.path / "collector-server.key"),
                                             "-client-ca", str(self.path / "collector-ingest.pem"),
                                             "-enrollments", str(self.path / "enrollments.json")], stdout=log, stderr=log)

        def healthy():
            if self.process.poll() is not None:
                raise RuntimeError("collector exited before readiness")
            try:
                return self.post("a", 1, "/", b"probe")[0] == 403
            except OSError:
                return False

        eventually(healthy, "collector did not accept mTLS", seconds=10)

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=4)
        self.process = None

    def commit(self, tenant, epoch, sequence):
        stream = self.streams[tenant, epoch]
        event = independent_id(stream, epoch, sequence)
        native = dict(self.template, tenant_id=f"tenant-{tenant}", sequence=str(sequence), event_id=event)
        delivery = self.template["delivery"]
        native["delivery"] = dict(delivery, gaps=delivery["gaps"] if epoch == 1 else [],
                                  loss_counters=dict(delivery["loss_counters"], source_loss_total=str(2 - epoch)))
        body = json.dumps(native, indent=2).encode() + b"\n"
        path = "/v1/events/" + "/".join(stream) + f"/{epoch}/{sequence}"
        status, reply = self.post(tenant, epoch, path, body)
        assert status == 200, (status, reply)
        proof = json.loads(reply)
        assert proof["eventID"] == event and proof["nativeSHA256"] == sha256(body), proof
        assert proof["fact"] == "RECEIVED_DURABLY" and proof["boundary"] == "FINAL_DESTINATION_COMMIT", proof
        assert proof["boundaryID"] == "t11-collector" and proof["committedAt"] and proof["ackID"], proof
        self.records[event] = (tenant, epoch, path, body, proof)
        return event

    def post(self, tenant, epoch, path, body):
        return post(self.port, self.path / "collector-ingest", self.path / f"source-{tenant}-{epoch}", path, body,
                    "application/octet-stream", {"X-VetoMesh-Fact": "MATCHED"})

    def scope(self, tenant, event):
        return [*self.base, "-policy", str(self.path / "reexport.json"), "-profile", f"profile-{tenant}",
                "-event", event, "-format", NATIVE_FORMAT]

    def try_delivery(self, tenant, event):
        return command([self.binary, "deliver-vector", *self.scope(tenant, event),
                        "-destination-config", str(self.path / f"destination-{tenant}.json")], check=False, timeout=16)

    def accepted(self, tenant, event):
        result = self.try_delivery(tenant, event)
        if result.returncode:
            message = result.stderr.decode(errors="replace").strip()
            if self.delivery_errors.get(event) != message:
                self.delivery_errors[event] = message
                print(json.dumps({"event": event, "vectorStage": "UNCONFIRMED", "detail": message}), flush=True)
            return False
        assert json.loads(result.stdout) == {"stage": "VECTOR_ACCEPTED", "eventID": event, "profileID": f"profile-{tenant}"}
        return True

    def destination(self, tenant, port):
        write_json(self.path / f"destination-{tenant}.json", {
            "profileID": f"profile-{tenant}", "storeID": "t11-collector", "tenantID": f"tenant-{tenant}",
            "endpoint": f"https://127.0.0.1:{port}/v1/events", "caFile": str(self.path / f"vector-server-{tenant}.pem"),
            "certFile": str(self.path / f"exporter-{tenant}.pem"), "keyFile": str(self.path / f"exporter-{tenant}.key"),
        })
