#!/usr/bin/env python3
"""Disposable guest CRI producer. Raw identity values remain inside the guest."""
import hashlib
import json
import pathlib
import re
import socket
import ssl
import struct
import subprocess
import sys
import time


def raw_cri(*args):
    socket_uri = "unix:///run/k3s/containerd/containerd.sock"
    p = subprocess.run(["/usr/local/bin/k3s", "crictl", "--runtime-endpoint", socket_uri,
                        "--image-endpoint", socket_uri, *args],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    return p.stdout


def cri(*args):
    return json.loads(raw_cri(*args))


def one(seq):
    values = list(seq)
    if len(values) != 1:
        raise ValueError("ambiguous or missing CRI evidence")
    return values[0]


def boot():
    return pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def capture():
    started = time.time_ns() // 1_000_000
    before = boot()
    # crictl version prints labeled lines. It has no JSON output mode.
    output = raw_cri("version").decode("utf-8").splitlines()
    runtime = one(line.split(":", 1)[1].strip() for line in output if line.startswith("RuntimeName:"))
    if runtime != "containerd":
        raise ValueError("unapproved runtime")
    sand = one(s for s in cri("pods", "-o", "json")["items"]
               if s["metadata"]["namespace"] == "vm34" and s["metadata"]["name"] == "vm34-observer"
               and s["state"] == "SANDBOX_READY")
    sand_status = cri("inspectp", sand["id"])["status"]
    if sand_status["metadata"] != sand["metadata"] or sand_status["id"] != sand["id"] or sand_status["state"] != "SANDBOX_READY":
        raise ValueError("sandbox changed")
    obj = one(c for c in cri("ps", "-o", "json")["containers"] if c["podSandboxId"] == sand["id"]
              and c["metadata"]["name"] == "target" and c["state"] == "CONTAINER_RUNNING")
    status = cri("inspect", obj["id"])["status"]
    if status["state"] != "CONTAINER_RUNNING" or status["id"] != obj["id"] or status["metadata"] != obj["metadata"]:
        raise ValueError("container changed")
    if not re.fullmatch(r"[a-f0-9]{64}", status["id"]) or before != boot():
        raise ValueError("invalid container identifier or mixed boot")
    finished = time.time_ns() // 1_000_000
    if finished < started:
        raise ValueError("clock rolled back")
    return before, sand_status["metadata"]["uid"], status["metadata"]["name"], runtime + "://" + status["id"], started, finished


def build(fields, window):
    frame = b"VMR2" + struct.pack(">BQQ", 1, 1, 1) + hashlib.sha256(b"vm34/observe/v1").digest()
    frame += struct.pack(">QQQQ", 1, *window)
    for field in fields:
        data = field.encode()
        frame += struct.pack(">H", len(data)) + data
    return struct.pack(">I", len(frame)) + frame


def send(frame, root, leaf):
    ctx = ssl.create_default_context(cafile=str(root / "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(root / (leaf + ".pem")), str(root / (leaf + ".key")))
    deadline = time.monotonic() + 15
    while True:
        try:
            conn = socket.create_connection(("127.0.0.1", 41334), timeout=4)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)
    with conn:
        with ctx.wrap_socket(conn, server_hostname="vm34-receiver.local") as paired:
            paired.sendall(frame)
            # Wait for the receiver to finish this one-shot connection.
            try:
                paired.recv(1)
            except ConnectionResetError:
                pass


def main():
    root = pathlib.Path(sys.argv[1])
    measured_boot, pod, slot, cid, start, end = capture()
    node = (root / "node").read_text().strip()
    cluster = (root / "cluster").read_text().strip()
    fields = ["node-cri", "vm34", cluster, node, measured_boot, pod, slot, cid]
    original = (start, end, end+60_000)
    # Keep a private evidence projection on the guest for the independent event comparison.
    (root / "cri.json").write_text(json.dumps(dict(nodeUID=node,bootID=measured_boot,podUID=pod,
        slot=slot,containerID=cid,startedMs=start,finishedMs=end)))
    send(build(fields,original),root,"unregistered")
    # Give the deliberately expired control a chance to age. A wall clock
    # rollback or stall must not keep this privileged process running.
    time.sleep(.005)
    if time.time_ns() // 1_000_000 <= end + 1:
        raise ValueError("clock did not advance beyond the expiry control")
    send(build(fields,(start,end,end+1)),root,"node-client")
    partial=fields.copy(); partial[6]=""
    send(build(partial,original),root,"node-client")
    changed=fields.copy();changed[5]="mismatch-"+pod
    send(build(changed,original),root,"node-client")
    send(build(fields,original),root,"node-client")


if __name__=="__main__":
    main()
