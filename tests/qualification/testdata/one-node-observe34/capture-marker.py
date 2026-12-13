"""Root-side marker capture for one named guest. Run only after the receiver is ready."""
import calendar
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import time

from producer import capture


LOG = Path("/var/log/tetragon/tetragon.log")
TLS = "/var/lib/rancher/k3s/server/tls"
KUBECTL = ["/usr/local/bin/k3s", "kubectl", "--kubeconfig=/dev/null", "--server=https://127.0.0.1:6443",
           f"--certificate-authority={TLS}/server-ca.crt", f"--client-certificate={TLS}/client-admin.crt",
           f"--client-key={TLS}/client-admin.key", "--request-timeout=3s"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def kube(*args):
    return subprocess.check_output(KUBECTL + list(args), timeout=3, stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "127.0.0.1"})


def sample(expected):
    start = time.time_ns()
    boot, uid, slot, cid, cri_start, cri_finish = capture()
    pod = json.loads(kube("-n", "vm34", "get", "pod", "vm34-observer", "-o", "json"))
    node = json.loads(kube("get", "node", "vm34-node", "-o", "json"))
    finish = time.time_ns()
    require(start <= finish and start // 1_000_000 <= cri_start <= cri_finish <= finish // 1_000_000,
            "inconsistent sample timestamps")
    require(pod["spec"]["nodeName"] == node["metadata"]["name"] == "vm34-node", "wrong node")
    require(node["status"]["nodeInfo"]["bootID"] == boot and pod["metadata"]["uid"] == uid, "identity changed")
    declared, = pod["spec"]["containers"]
    status, = pod["status"]["containerStatuses"]
    require(declared["name"] == status["name"] == slot == "target" and status["containerID"] == cid
            and "running" in status["state"], "slot changed")
    observed = (node["metadata"]["uid"], boot, uid, slot, cid)
    require(observed == expected, "enrolled identity differs")
    return {"startNs": start, "finishNs": finish, "criStartMs": cri_start, "criFinishMs": cri_finish}


def matches(event, marker, uid, cid):
    proc = event.get("process_exec", {}).get("process", {})
    pod = proc.get("pod", {})
    container = pod.get("container", {})
    return (proc.get("binary") in ("/bin/echo", "/bin/busybox") and proc.get("arguments") == marker
            and (pod.get("namespace"), pod.get("name"), pod.get("uid")) == ("vm34", "vm34-observer", uid)
            and container.get("name") == "target" and container.get("id") in (cid, cid.removeprefix("containerd://")))


def read_event(stream, marker, uid, cid):
    deadline = time.monotonic() + 6
    pending = b""
    consumed = 0
    while time.monotonic() < deadline:
        require(os.path.samestat(os.fstat(stream.fileno()), LOG.stat()), "event file rotated")
        chunk = stream.readline(1024 * 1024 + 1 - len(pending))
        consumed += len(chunk)
        pending += chunk
        require(len(pending) <= 1024 * 1024 and consumed <= 4 * 1024 * 1024, "event log limit")
        if pending.endswith(b"\n"):
            if marker.encode() in pending:
                event = json.loads(pending)
                if matches(event, marker, uid, cid):
                    end = stream.tell()
                    return event, pending, end - len(pending), end
            pending = b""
        elif not chunk:
            time.sleep(.025)
    raise ValueError("matching event timed out")


def utc_ns(value):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    require(match, "invalid upstream UTC")
    seconds = calendar.timegm(time.strptime(match[1], "%Y-%m-%dT%H:%M:%S"))
    return seconds * 10**9 + int((match[2] or "").ljust(9, "0"))


def birth_time(fd):
    """Read Linux statx birth time from the open export descriptor."""
    at_empty_path = 0x1000
    statx_btime = 0x0800
    statx = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    require(statx is not None, "statx unavailable")
    statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
    statx.restype = ctypes.c_int
    # Linux UAPI statx is 256 bytes. stx_btime starts at offset 0x50.
    result = (ctypes.c_uint64 * 32)()
    if statx(fd, b"", at_empty_path, statx_btime, ctypes.byref(result)) != 0:
        raise OSError(ctypes.get_errno(), "statx export birth time")
    mask, = struct.unpack_from("=I", result)
    sec, ns = struct.unpack_from("=qI", result, 0x50)
    require(mask & statx_btime and sec > 0 and ns < 1_000_000_000, "export birth time unavailable")
    return sec, ns


def spool_capture(event, native, marker, identity, report, origin):
    """Write the opt-in observation proof beside, never into, stdout evidence."""
    def unique_fields(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), "duplicate fields in export")
        return fields

    require(json.loads(native, object_pairs_hook=unique_fields) == event, "capture changed")
    process = event["process_exec"]["process"]
    pod = process["pod"]
    require(len(native) <= 4097 and set(event) == {"process_exec", "node_name", "time"}
            and event["node_name"] == "vm34-node" and set(event["process_exec"]) == {"process"}
            and set(process) == {"binary", "arguments", "pod"}
            and set(pod) == {"namespace", "name", "uid", "container"}
            and set(pod["container"]) == {"id", "name"}, "export is outside the authorized redaction profile")
    node, boot, pod_uid, slot, cid = identity
    require(slot == "target", "wrong marker slot")
    device, inode, birth_second, birth_nano, start, end = origin
    capture = dict(report, source=dict(marker=marker, nodeUID=node, bootID=boot, podUID=pod_uid,
                                       containerID=cid, device=device, inode=inode, birthSecond=birth_second,
                                       birthNano=birth_nano, start=start, end=end,
                                       nativeSHA256=hashlib.sha256(native[:-1]).hexdigest()))
    stage = Path(".spool-capture-pending")
    target = Path("spool-capture.json")
    require(not target.exists(), "capture report already exists")
    fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(capture, stream)
        stream.flush()
        os.fsync(stream.fileno())
    stage.rename(target)
    directory = os.open(".", os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def main(marker_dir):
    require(os.geteuid() == 0 and socket.gethostname().split(".")[0] == "vm34-node", "wrong guest")
    require(re.fullmatch(r"/run/vm34-binding\.[A-Za-z0-9]{8}/marker", str(marker_dir))
            and marker_dir == marker_dir.resolve(), "invalid marker directory")
    for path in (marker_dir, marker_dir.parent, Path.cwd()):
        info = path.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "untrusted directory")
    require(not Path.cwd().stat().st_mode & 0o077, "evidence directory must be private")
    enrollment = json.loads((marker_dir.parent / "producer/cri.json").read_bytes())
    expected = tuple(enrollment[k] for k in ("nodeUID", "bootID", "podUID", "slot", "containerID"))
    marker = "vm34-" + secrets.token_hex(12)
    spool_mode = os.environ.get("VM34_SPOOL_CAPTURE") == "1"
    before = sample(expected)
    with os.fdopen(os.open(LOG, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid event file")
        stream.seek(0, os.SEEK_END)
        started = time.time_ns()
        result = kube("-n", "vm34", "exec", "vm34-observer", "-c", "target", "--", "/bin/echo", marker)
        finished = time.time_ns()
        require(result == (marker + "\n").encode(), "unexpected exec output")
        after = sample(expected)
        event, native, start, end = read_event(stream, marker, expected[2], expected[4])
        file = os.fstat(stream.fileno())
        require(os.path.samestat(file, LOG.stat()), "event file rotated after capture")
        if spool_mode:
            birth = birth_time(stream.fileno())
        acquired = time.time_ns()
    require(before["finishNs"] <= started <= utc_ns(event["time"]) <= finished <= after["startNs"]
            and after["finishNs"] <= acquired, "inconsistent capture timestamps")
    report = {"before": before, "execStartNs": started, "execFinishNs": finished, "after": after,
              "eventUTC": event["time"], "acquiredNs": acquired, "identitiesMatched": True, "execExit": 0}
    if spool_mode:
        spool_capture(event, native, marker, expected, report, (file.st_dev, file.st_ino, *birth, start, end))
    else:
        with Path("process-exec.json").open("x") as raw:
            json.dump(event, raw)
    print(json.dumps(report), flush=True)
    with (marker_dir / "observe-done").open("xb"):
        pass


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]))
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        sys.exit("Marker capture failed. Completion withheld.")
