"""Exercise the deployment CRD on a fresh loopback Kubernetes API and etcd."""

import argparse
import json
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

import yaml


ROOT = Path(__file__).resolve().parents[4]
GROUP = "vetomesh.security.example"
VERSION = f"{GROUP}/v1alpha1"
RESOURCE = "mitigationdeployments"
NAMESPACE = "policies"
NAME = "audit-file-access"
PATH = f"/apis/{VERSION}/namespaces/{NAMESPACE}/{RESOURCE}"
DIGEST = "sha256:" + "a" * 64


def resource(kind, version, name, **fields):
    return dict(apiVersion=version, kind=kind, metadata=dict(name=name), **fields)


def intent(name=NAME):
    return resource("MitigationDeployment", VERSION, name, spec={
        "tenantID": "test-tenant",
        "ownerMode": "GITOPS",
        "scenario": {"pinnedDigest": DIGEST},
        "targets": {
            "clusterUIDs": ["test-cluster"], "pools": ["test-pool"], "namespaces": ["apps"],
            "workloads": {
                "matchLabels": {"sample.example/app": "store", "blank": ""},
                "matchExpressions": [
                    {"key": "tier", "operator": "In", "values": ["backend"]},
                    {"key": "track", "operator": "NotIn", "values": ["edge"]},
                    {"key": "ready", "operator": "Exists"},
                    {"key": "retired", "operator": "DoesNotExist", "values": []},
                ],
            },
        },
        "security": {"requiredEffect": "OBSERVE", "protectedOperation": "example.observe",
                     "adaptationScope": "NODE_RUNTIME", "constraints": ["read-only"]},
        "restart": {"allowed": False, "allowedActions": None},
        "rollout": {"auditProfileID": "audit", "canaryProfileID": "canary", "maxUnavailable": "25%",
                    "waves": [{"percent": 25, "compatibilityProfileID": "canary"}],
                    "stopCriteria": ["health-regression"]},
        "failure": {"activeLease": {"duration_ms": 60000, "renewal_grace_ms": 0,
                                    "clock": "NODE_LOCAL_MONOTONIC", "renewal_authority": "NEW_AUTHORIZED_INTENT",
                                    "on_expiry": "KEEP_LAST_VERIFIED_WITH_EXPIRED_STATUS"},
                    "offlineBaseline": {"registry": "https://registry.example", "repository": "test/observe",
                                        "digest": DIGEST, "media_type": "application/example",
                                        "size_bytes": "18446744073709551615"},
                    "recoveryProfileID": "test-recovery"},
        "admission": {"requiredEvidence": ["DOCUMENTED_MECHANISM"], "signerPolicyIDs": ["test-signers"],
                      "compatibilityProfileIDs": ["canary"]},
        "retire": {"permanentFixProfileID": "permanent-fix", "conditions": ["workloads-verified"]},
    })


def assert_rejected(call, method, path, code, body=None, token=None, expected=None):
    try:
        call(path, method, body, token)
    except HTTPError as err:
        detail = json.load(err)
        assert err.code == code, detail
        if expected is not None:
            assert expected in detail["message"], detail
    else:
        raise AssertionError(f"{method} {path} accepted an invalid request (expected HTTP {code})")


def exercise(call, reader):
    original = intent()
    original["status"] = {"phase": "Enforcing"}
    saved = call(PATH, "POST", original)
    assert "status" not in saved, saved
    assert saved["spec"] == original["spec"], saved

    channel = intent("channel")
    channel["spec"]["failure"]["offlineBaseline"]["media_type"] = "\u00e9" * 1024
    channel["spec"]["ownerMode"] = "API"
    channel["spec"]["scenario"] = {"signedChannel": {"id": "stable", "signerPolicyID": "test-signers"}}
    channel["spec"]["rollout"]["maxUnavailable"] = 2
    channel["spec"]["restart"] = {"allowed": True, "allowedActions": ["rollout"], "window": {
        "notBefore": "2026-12-06T00:00:00Z", "notAfter": "2026-12-06T01:00:00Z"}}
    assert call(PATH, "POST", channel)["spec"] == channel["spec"]

    minimal = intent("preview")
    minimal["spec"] = {k: minimal["spec"][k] for k in ("tenantID", "ownerMode", "scenario", "targets", "security")}
    del minimal["spec"]["targets"]["pools"]
    del minimal["spec"]["security"]["constraints"]
    assert call(PATH, "POST", minimal)["spec"] == minimal["spec"]

    invalid = [
        ("failure.offlineBaseline.media_type", "\u00e9" * 1025, "2048 UTF-8 bytes"),
        ("", {}, "spec"),
        ("tenantID", "", "spec.tenantID"),
        ("tenantID", "test tenant", "spec.tenantID"),
        ("tenantID", "test\u2003tenant", "spec.tenantID"),
        ("tenantID", "test\u0085tenant", "spec.tenantID"),
        ("ownerMode", "BOTH", "spec.ownerMode"),
        ("scenario", {}, "exactly one"),
        ("scenario", {"pinnedDigest": DIGEST, "signedChannel": {"id": "stable", "signerPolicyID": "root"}}, "exactly one"),
        ("scenario.pinnedDigest", "latest", "spec.scenario.pinnedDigest"),
        ("scenario", {"signedChannel": {"id": "stable"}}, "spec.scenario.signedChannel.signerPolicyID"),
        ("targets.clusterUIDs", [], "spec.targets.clusterUIDs"),
        ("targets.workloads.matchLabels", {"/invalid": "value"}, "Kubernetes label"),
        ("targets.workloads.matchExpressions", [{"key": "app", "operator": "In"}], "nonempty values"),
        ("targets.workloads.matchExpressions", [{"key": "app", "operator": "Exists", "values": ["wrong"]}], "must omit values"),
        ("security.requiredEffect", "KILL", "spec.security.requiredEffect"),
        ("security.adaptationScope", "UNKNOWN", "spec.security.adaptationScope"),
        ("restart.window", {"notBefore": "2026-12-06T01:00:00Z", "notAfter": "2026-12-06T00:00:00Z"}, "notBefore must precede"),
        ("rollout.maxUnavailable", -1, "spec.rollout.maxUnavailable"),
        ("rollout.maxUnavailable", "101%", "spec.rollout.maxUnavailable"),
        ("rollout.waves", [{"percent": 101, "compatibilityProfileID": "canary"}], "spec.rollout.waves"),
        ("failure.activeLease.duration_ms", 0, "spec.failure.activeLease.duration_ms"),
        ("failure.activeLease.on_expiry", 1, "spec.failure.activeLease.on_expiry"),
        ("failure.offlineBaseline.registry", "https://user@registry.example", "spec.failure.offlineBaseline.registry"),
        ("failure.offlineBaseline.repository", "test/../observe", "spec.failure.offlineBaseline.repository"),
        ("failure.offlineBaseline.size_bytes", 1, "spec.failure.offlineBaseline.size_bytes"),
        ("failure.offlineBaseline.size_bytes", "18446744073709551616", "unsigned 64-bit"),
        ("admission.requiredEvidence", ["PASSED"], "spec.admission.requiredEvidence"),
    ]
    for path, value, message in invalid:
        body = intent("invalid")
        keys = ["spec", *path.split(".")] if path else ["spec"]
        where = body
        for key in keys[:-1]:
            where = where[key]
        where[keys[-1]] = value
        assert_rejected(call, "POST", PATH, 422, body, expected=message)

    unknown = intent("unknown")
    unknown["spec"]["failure"]["activeLease"]["durationMs"] = 60000
    assert_rejected(call, "POST", PATH, 400, unknown, expected="unknown field")

    name_path = f"{PATH}/{NAME}"
    for field, value in (("ownerMode", "API"), ("tenantID", "other-tenant")):
        update = deepcopy(saved)
        update["spec"][field] = value
        assert_rejected(call, "PUT", name_path, 422, update, expected="immutable")

    status = {"observedGeneration": saved["metadata"]["generation"], "phase": "Audit", "targetSnapshotDigest": DIGEST,
              "bindingUIDs": ["synthetic-binding"], "conditions": [{"type": "Ready", "status": "True",
                  "observedGeneration": saved["metadata"]["generation"], "lastTransitionTime": "2026-12-06T00:00:00Z",
                  "reason": "PreviewReady", "message": "Synthetic observation"}]}
    invalid_status = deepcopy(saved)
    invalid_status["status"] = {"phase": "Invalid"}
    assert_rejected(call, "PUT", name_path + "/status", 422, invalid_status, expected="status.phase")
    write_status = deepcopy(saved)
    write_status["spec"]["ownerMode"] = "API"
    write_status["status"] = status
    with_status = call(name_path + "/status", "PUT", write_status)
    assert with_status["spec"] == saved["spec"] and with_status["status"] == status, with_status
    assert with_status["metadata"]["generation"] == status["observedGeneration"], with_status

    query = urlencode({"fieldSelector": f"metadata.name={NAME}"})
    listed = call(f"{PATH}?{query}", token=reader)
    assert [item["metadata"]["name"] for item in listed["items"]] == [NAME], listed
    assert call(name_path, token=reader)["status"] == status
    assert_rejected(call, "GET", PATH, 403, token=reader)
    assert_rejected(call, "GET", f"{PATH}?watch=true", 403, token=reader)
    assert_rejected(call, "GET", f"{PATH}/channel", 403, token=reader)
    assert_rejected(call, "GET", f"/apis/{VERSION}/namespaces/other/{RESOURCE}/{NAME}", 403, token=reader)
    assert_rejected(call, "POST", PATH, 403, intent("reader-create"), token=reader)
    assert_rejected(call, "PUT", name_path, 403, with_status, token=reader)
    assert_rejected(call, "PUT", name_path + "/status", 403, with_status, token=reader)
    assert_rejected(call, "DELETE", name_path, 403, token=reader)

    update = deepcopy(with_status)
    update["status"]["phase"] = "Enforcing"
    update["spec"]["scenario"]["pinnedDigest"] = "sha256:" + "b" * 64
    changed = call(name_path, "PUT", update)
    assert changed["status"] == status, changed
    assert changed["metadata"]["generation"] == status["observedGeneration"] + 1, changed
    watch = urlencode({"fieldSelector": f"metadata.name={NAME}", "watch": "true", "timeoutSeconds": 3,
                       "resourceVersion": listed["metadata"]["resourceVersion"]})
    events = call(f"{PATH}?{watch}", token=reader, watch=True)
    assert events["type"] == "MODIFIED" and events["object"]["spec"] == changed["spec"], events
    print(f"PASS admission round trips, {len(invalid) + 1} invalid creates, immutable ownership, status isolation, scoped GET/LIST/WATCH and RBAC")


def listen_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def wait_for(check, proc, log):
    for _ in range(400):
        if proc.poll() is not None:
            break
        try:
            if check():
                return
        except URLError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Kubernetes API did not become ready:\n{log.read_text(encoding='utf-8')[-3000:]}")


@contextmanager
def api_environment(assets):
    assets = assets.resolve(strict=True)
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vetomesh-crd-")))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "tls.key", "-out", "tls.pem"], cwd=tmp, check=True, capture_output=True)
        admin, reader = secrets.token_urlsafe(34), secrets.token_urlsafe(34)
        (tmp / "tokens.csv").write_text(f'{admin},test-admin,test-admin,"system:masters"\n{reader},test-reader,test-reader\n',
                                        encoding="utf-8")
        tls = ssl.create_default_context(cafile=tmp / "tls.pem")
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls))
        ports = set()
        while len(ports) < 3:
            ports.add(listen_port())
        db, peer, api_port = ports
        storage, peer_url = f"http://127.0.0.1:{db}", f"http://127.0.0.1:{peer}"
        origin = f"https://127.0.0.1:{api_port}"

        def start(binary, *flags):
            log = stack.enter_context((tmp / f"{binary}.log").open("wb"))
            proc = subprocess.Popen([assets / binary, *flags], cwd=tmp, stdout=log, stderr=log)
            stack.callback(stop, proc)
            return proc

        def call(path, method="GET", body=None, token=None, watch=False):
            if body is not None:
                path += ("&" if "?" in path else "?") + "fieldValidation=Strict"
            data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode()
            req = Request(origin + path, method=method, data=data,
                          headers={"Authorization": f"Bearer {token or admin}", "Content-Type": "application/json"})
            with opener.open(req, timeout=5) as response:
                if watch:
                    return json.loads(response.readline())
                if path == "/readyz":
                    return response.read()
                return json.load(response)

        start("etcd", "--data-dir=etcd-data", f"--listen-client-urls={storage}", f"--advertise-client-urls={storage}",
              f"--listen-peer-urls={peer_url}", f"--initial-advertise-peer-urls={peer_url}", f"--initial-cluster=default={peer_url}")
        api = start("kube-apiserver", "--bind-address=127.0.0.1", "--advertise-address=127.0.0.1",
                    "--endpoint-reconciler-type=none", f"--secure-port={api_port}", f"--etcd-servers={storage}",
                    "--authorization-mode=RBAC", "--token-auth-file=tokens.csv", "--anonymous-auth=false",
                    "--tls-cert-file=tls.pem", "--tls-private-key-file=tls.key", "--service-account-issuer=https://issuer.invalid",
                    "--service-account-key-file=tls.key", "--service-account-signing-key-file=tls.key",
                    "--service-cluster-ip-range=10.180.0.0/24")
        wait_for(lambda: call("/readyz") == b"ok", api, tmp / "kube-apiserver.log")
        print("Kubernetes", call("/version")["gitVersion"], flush=True)
        for namespace in (NAMESPACE, "other"):
            call("/api/v1/namespaces", "POST", resource("Namespace", "v1", namespace))

        def install(manifest, collection):
            crd = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            try:
                call("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", "POST", crd)
            except HTTPError as err:
                raise RuntimeError(json.load(err)["message"]) from err
            wait_for(lambda: call(collection)["items"] == [], api, tmp / "kube-apiserver.log")

        yield call, install, reader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path, help="directory containing kube-apiserver and etcd")
    args = parser.parse_args()
    with api_environment(args.assets) as (call, install, reader):
        install(ROOT / "config/crd/mitigationdeployments.yaml", PATH)
        rbac = "rbac.authorization.k8s.io/v1"
        rbac_path = f"/apis/{rbac}/namespaces/{NAMESPACE}"
        role = resource("Role", rbac, "intent-reader", rules=[
            dict(apiGroups=[GROUP], resources=[RESOURCE], resourceNames=[NAME], verbs=["get", "list", "watch"])])
        call(f"{rbac_path}/roles", "POST", role)
        call(f"{rbac_path}/rolebindings", "POST", resource("RoleBinding", rbac, "intent-reader",
             subjects=[dict(kind="User", name="test-reader", apiGroup="rbac.authorization.k8s.io")],
             roleRef=dict(kind="Role", name="intent-reader", apiGroup="rbac.authorization.k8s.io")))
        exercise(call, reader)


if __name__ == "__main__":
    main()
