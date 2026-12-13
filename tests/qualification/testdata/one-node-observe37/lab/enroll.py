"""Provision the reader and CRD writer for one fresh vm37-node guest."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess


K3S = "/usr/local/bin/k3s"
TLS = Path("/var/lib/rancher/k3s/server/tls")
K = [K3S, "kubectl", "--kubeconfig=/dev/null", "--server=https://127.0.0.1:6443",
     "--certificate-authority=" + str(TLS / "server-ca.crt"),
     "--client-certificate=" + str(TLS / "client-admin.crt"),
     "--client-key=" + str(TLS / "client-admin.key")]
C = [K3S, "crictl", "--runtime-endpoint=unix:///run/k3s/containerd/containerd.sock"]
PIN = "quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
TARGET_IMAGE = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
PROFILE = Path("/opt/vm37")
RUN = Path("/run/vm37")


def require(value, message):
    if not value:
        raise ValueError(message)


def read(cmd):
    return json.loads(subprocess.check_output(cmd, timeout=15))


def container(pod, slot, image):
    require(pod["spec"]["nodeName"] == "vm37-node", "wrong Kubernetes node")
    spec, = [x for x in pod["spec"]["containers"] if x["name"] == slot]
    require(spec["image"] == image, "unexpected container image")
    status, = [x for x in pod["status"]["containerStatuses"] if x["name"] == slot]
    cid = status["containerID"]
    require(status["ready"] and re.fullmatch("containerd://[a-f0-9]{64}", cid), "container unavailable")
    info = read(C + ["inspect", "-o", "json", cid[13:]])
    runtime = info["status"]
    require(runtime["id"] == cid[13:] and runtime["state"] == "CONTAINER_RUNNING"
            and runtime["metadata"]["name"] == slot and runtime["labels"]["io.kubernetes.pod.uid"] == pod["metadata"]["uid"],
            "Kubernetes and CRI disagree")
    return cid, info["info"]["pid"]


def provision(sensor, owner):
    account = "vm37-adapter"
    policy_name = "vm37-observe-" + hashlib.sha256(("vm37/policy/v1\n" + owner).encode("ascii")).hexdigest()[:24]

    def create(kind, name, ns, **fields):
        manifest = {"apiVersion": "v1" if kind == "ServiceAccount" else "rbac.authorization.k8s.io/v1",
                    "kind": kind, "metadata": {"name": name}, **fields}
        if ns:
            manifest["metadata"]["namespace"] = ns
        subprocess.run(K + ["create", "-f", "-"], input=json.dumps(manifest).encode(), check=True, timeout=15)

    def bind(kind, name, ns, rules):
        create(kind, name, ns, rules=rules)
        create(kind + "Binding", name, ns, subjects=[{"kind": "ServiceAccount", "name": account, "namespace": "vm37"}],
               roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name})

    create("ServiceAccount", account, "vm37", automountServiceAccountToken=False)
    bind("Role", account, "vm37", [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
        {"apiGroups": [""], "resources": ["pods"], "resourceNames": ["vm37-observer"], "verbs": ["get"]},
        {"apiGroups": ["cilium.io"], "resources": ["tracingpoliciesnamespaced"], "verbs": ["create"]},
        {"apiGroups": ["cilium.io"], "resources": ["tracingpoliciesnamespaced"],
         "resourceNames": [policy_name], "verbs": ["get", "delete"]},
    ])
    bind("Role", account, "kube-system", [
        {"apiGroups": [""], "resources": ["pods"], "resourceNames": [sensor], "verbs": ["get"]},
    ])
    bind("ClusterRole", account, None, [
        {"apiGroups": [""], "resources": ["nodes"], "resourceNames": ["vm37-node"], "verbs": ["get"]},
    ])
    token = subprocess.check_output(K + ["-n", "vm37", "create", "token", account, "--duration=4h"], timeout=15)
    with (RUN / "adapter.token").open("xb") as stream:
        stream.write(token.strip())


def main():
    require(os.geteuid() == 0 and socket.gethostname() == "vm37-node", "wrong guest")
    os.umask(0o077)
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1"
    PROFILE.mkdir(mode=0o700)
    RUN.mkdir(mode=0o700)
    node = read(K + ["get", "node", "vm37-node", "-o", "json"])
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(boot == node["status"]["nodeInfo"]["bootID"], "boot mismatch")
    workload, = read(K + ["-n", "vm37", "get", "pods", "-l", "vetomesh-observe=vm37", "-o", "json"])["items"]
    require(workload["metadata"]["name"] == "vm37-observer" and len(workload["spec"]["containers"]) == 1, "wrong target")
    target_id, _ = container(workload, "target", TARGET_IMAGE)
    sensor, = read(K + ["-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/name=tetragon", "-o", "json"])["items"]
    sensor_id, pid = container(sensor, "tetragon", PIN)
    root = Path("/proc") / str(pid) / "root"
    binary, = [root / path for path in ["usr/bin/tetra", "usr/local/bin/tetra"] if (root / path).is_file()]
    shutil.copyfile(binary, PROFILE / "tetra")
    (PROFILE / "tetra").chmod(0o700)
    with (PROFILE / "tetra").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(Path("/run/tetragon/tetragon.sock").is_socket(), "local Tetragon socket missing")
    require(boot == Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "boot changed")
    enrollment = {"Owner": secrets.token_hex(16), "NodeUID": node["metadata"]["uid"], "BootID": boot,
                  "PodUID": workload["metadata"]["uid"], "ContainerID": target_id, "TetraSHA256": digest,
                  "SensorPodName": sensor["metadata"]["name"], "SensorPodUID": sensor["metadata"]["uid"],
                  "SensorContainerID": sensor_id}
    (PROFILE / "enrollment.json").write_text(json.dumps(enrollment) + "\n")
    provision(sensor["metadata"]["name"], enrollment["Owner"])
    print(json.dumps({"enrolled": True, "workloadAndSensorCRIMatched": True, "tetraSHA256": digest}))


if __name__ == "__main__":
    main()
