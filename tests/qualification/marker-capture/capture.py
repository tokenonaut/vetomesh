#!/usr/bin/env python3
"""Acquire one labeled process-exec witness on the enrolled Linux worker."""

import argparse
import base64
import calendar
import ctypes
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import stat
import struct
import subprocess
import sys
import time
from urllib.parse import urlsplit


PROFILE = "tetragon-1.8-marker-projection-v1"
FRAME_LIMIT = 4097
SCAN_LIMIT = 4 << 20
WINDOW_NS = 8_000_000_000


class CaptureError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise CaptureError(reason)


def path_parts(path):
    parts = path.split("/")[1:]
    require(path.startswith("/") and all(p not in ("", ".", "..") for p in parts), "unsafe input path")
    return parts


def trusted_open(path, source_uid, directory=False, strict_parents=False):
    parts = path_parts(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            ancestor = i < len(parts) - 1
            want_dir = ancestor or directory
            new = os.open(part, flags | (os.O_DIRECTORY if want_dir else 0), dir_fd=fd)
            os.close(fd)
            fd = new
            st = os.fstat(fd)
            sticky = not strict_parents and ancestor and st.st_uid == 0 and st.st_mode & stat.S_ISVTX
            require(st.st_uid in (0, source_uid) and (not st.st_mode & 0o022 or sticky), "unsafe local ownership")
            require(stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
                    "unsafe local file type")
        return fd
    except BaseException:
        os.close(fd)
        raise


def file_identity(fd):
    statx = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    require(statx is not None, "statx unavailable")
    statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
    statx.restype = ctypes.c_int
    # Linux UAPI struct statx is 256 bytes. stx_btime starts at offset 0x50.
    result = (ctypes.c_uint64 * 32)()
    mask = 0x800 | 0x100 | 0x200  # STATX_BTIME, STATX_INO, STATX_SIZE
    if statx(fd, b"", 0x1000, mask, ctypes.byref(result)) != 0:  # AT_EMPTY_PATH
        raise OSError(ctypes.get_errno(), "statx failed")
    supported, = struct.unpack_from("=I", result)
    inode, length = struct.unpack_from("=QQ", result, 0x20)
    second, nano = struct.unpack_from("=qI", result, 0x50)
    major, minor = struct.unpack_from("=II", result, 0x88)
    require(supported & mask == mask and 0 < inode and 0 < second and nano < 10**9, "export identity unavailable")
    return (os.makedev(major, minor), inode, second, nano), length


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate JSON fields")
    return fields


def utc_ns(value):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    require(match, "expected a UTC timestamp")
    seconds = calendar.timegm(time.strptime(match[1], "%Y-%m-%dT%H:%M:%S"))
    require(time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) == match[1], "invalid UTC timestamp")
    return seconds * 10**9 + int((match[2] or "").ljust(9, "0"))


def check_kubernetes(node, pod, marker, enrolled):
    nmeta, pmeta = node["metadata"], pod["metadata"]
    require((nmeta["name"], nmeta["uid"], node["status"]["nodeInfo"]["bootID"]) ==
            (marker["Node"], enrolled["NodeUID"], enrolled["BootID"]) and nmeta.get("labels") and
            not nmeta.get("deletionTimestamp") and not pmeta.get("deletionTimestamp"), "worker changed or lacks labels")
    require((pmeta["namespace"], pmeta["name"], pmeta["uid"], pod["spec"]["nodeName"]) ==
            (marker["Namespace"], marker["Pod"], enrolled["PodUID"], marker["Node"]) and
            pod["status"]["phase"] == "Running", "workload changed or is unavailable")
    declared, = pod["spec"]["containers"]
    status, = pod["status"]["containerStatuses"]
    require(declared["name"] == status["name"] == marker["Slot"] and
            status["containerID"] == enrolled["ContainerID"] and isinstance(status["state"].get("running"), dict),
            "workload slot changed")


def approved_event(frame, marker, enrolled):
    require(frame.endswith(b"\n") and len(frame) <= FRAME_LIMIT, "invalid export frame")
    event = json.loads(frame.decode("utf-8"), object_pairs_hook=unique_fields)
    require(set(event) == {"process_exec", "node_name", "time", "node_labels"} and
            set(event["process_exec"]) == {"process"}, "export shape differs")
    labels = event["node_labels"]
    require(isinstance(labels, dict) and 0 < len(labels) <= 64 and
            all(0 < len(k.encode()) <= 317 and isinstance(v, str) and len(v.encode()) <= 63
                for k, v in labels.items()), "expected a bounded labeled record")
    proc = event["process_exec"]["process"]
    pod = proc["pod"]
    container = pod["container"]
    require(set(proc) == {"binary", "arguments", "pod"} and set(pod) == {"namespace", "name", "uid", "container"} and
            set(container) == {"id", "name"}, "unexpected process fields")
    require(event["node_name"] == marker["Node"] and proc["binary"] in ("/bin/echo", "/bin/busybox") and
            proc["arguments"] == marker["Marker"] and (pod["namespace"], pod["name"], pod["uid"], container["name"]) ==
            (marker["Namespace"], marker["Pod"], enrolled["PodUID"], marker["Slot"]) and
            container["id"] in (enrolled["ContainerID"], enrolled["ContainerID"].removeprefix("containerd://")),
            "export does not match enrolled marker")
    return event["time"]


def report_for(frame, origin, before, started, finished, after, acquired, floor, marker, enrolled):
    event_time = approved_event(frame, marker, enrolled)
    event_ns = utc_ns(event_time)
    require(floor <= event_ns and before["finishNs"] <= started <= event_ns <= finished <= after["startNs"] and
            after["finishNs"] <= acquired and acquired - before["startNs"] <= WINDOW_NS,
            "event outside the measured acquisition window")
    device, inode, second, nano, start = origin
    return {"before": before, "execStartNs": started, "execFinishNs": finished, "after": after,
            "eventUTC": event_time, "acquiredNs": acquired, "identitiesMatched": True, "execExit": 0,
            "source": {"marker": marker["Marker"], "nodeUID": enrolled["NodeUID"], "bootID": enrolled["BootID"],
                       "podUID": enrolled["PodUID"], "containerID": enrolled["ContainerID"], "device": device,
                       "inode": inode, "birthSecond": second, "birthNano": nano, "start": start,
                       "end": start + len(frame), "nativeSHA256": hashlib.sha256(frame[:-1]).hexdigest()}}


def run(command, deadline, step, data=None):
    left = deadline - time.monotonic()
    require(left > 0, "acquisition deadline elapsed")
    try:
        limit = (1 << 20) if step.startswith("Kubernetes ") else 4096
        until = time.monotonic() + min(3, left)
        inherited = ()
        if "--kubeconfig" in command:
            path = command[command.index("--kubeconfig") + 1]
            require(re.fullmatch(r"/proc/self/fd/[0-9]+", path), "expected a private credential descriptor")
            inherited = (int(path.rsplit("/", 1)[1]),)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=inherited,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}) as proc:
            try:
                if data:
                    require(len(data) <= 4096, "CRI enrollment too large")
                    proc.stdin.write(data)
                proc.stdin.close()
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while selector.select(max(0, until - time.monotonic())):
                        chunk = os.read(proc.stdout.fileno(), min(65536, limit + 1 - len(output)))
                        if not chunk:
                            require(proc.wait(timeout=max(0, until - time.monotonic())) == 0, step + " failed")
                            return bytes(output)
                        output.extend(chunk)
                        require(len(output) <= limit and time.monotonic() < until, step + " exceeded bounds")
                raise CaptureError(step + " timed out")
            finally:
                if proc.poll() is None:
                    proc.kill()
    except (OSError, subprocess.SubprocessError):
        raise CaptureError(step + " failed") from None


def sample(kube, cri, cri_enrollment, marker, enrolled, deadline):
    start = time.time_ns()
    run(cri, deadline, "scoped CRI sample", cri_enrollment)
    cri_done = time.time_ns()
    node = json.loads(run(kube + ["get", "node", marker["Node"], "-o", "json"], deadline, "Kubernetes Node read"))
    pod = json.loads(run(kube + ["-n", marker["Namespace"], "get", "pod", marker["Pod"], "-o", "json"],
                         deadline, "Kubernetes Pod read"))
    check_kubernetes(node, pod, marker, enrolled)
    end = time.time_ns()
    require(0 < start <= cri_done <= end, "identity sample clock changed")
    return {"startNs": start, "finishNs": end, "criStartMs": start // 10**6, "criFinishMs": cri_done // 10**6}


def read_marker(stream, cut, identity, nonce, deadline):
    stream.seek(cut)
    pending = b""
    while time.monotonic() < deadline:
        current, size = file_identity(stream.fileno())
        require(current == identity and size >= stream.tell(), "export truncated or replaced")
        pending += stream.readline(FRAME_LIMIT + 1 - len(pending))
        end = stream.tell()
        require(len(pending) <= FRAME_LIMIT and end - cut <= SCAN_LIMIT, "export scan limit exceeded")
        if pending.endswith(b"\n"):
            if nonce in pending:
                return pending, end - len(pending)
            pending = b""
        else:
            time.sleep(.025)
    raise CaptureError("marker absent from shared export")


def publish(dir_fd, target, report, source_gid):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "renameat2 unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    stage = ".capture-" + secrets.token_hex(12)
    fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(report, stream, separators=(",", ":"))
            stream.flush()
            os.fchown(stream.fileno(), -1, source_gid)
            os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
        if rename(dir_fd, os.fsencode(stage), dir_fd, os.fsencode(target), 1) != 0:  # RENAME_NOREPLACE
            raise OSError(ctypes.get_errno(), "capture publish failed")
    except BaseException:
        os.unlink(stage, dir_fd=dir_fd)
        raise
    try:
        os.fsync(dir_fd)
    except OSError:
        raise CaptureError("report renamed; directory durability uncertain") from None


def check_kubeconfig(raw, context, origin, ca_digest):
    require(len(raw) <= 128 << 10, "kubeconfig exceeds limit")
    cfg = json.loads(raw, object_pairs_hook=unique_fields)
    require(set(cfg) <= {"apiVersion", "kind", "preferences", "current-context", "contexts", "clusters", "users"} and
            cfg["apiVersion"] == "v1" and cfg["kind"] == "Config" and cfg.get("preferences", {}) == {} and
            cfg["current-context"] == context, "unexpected kubeconfig")
    ctx, = cfg["contexts"]
    cluster, = cfg["clusters"]
    user, = cfg["users"]
    require(all(set(row) == {"name", key} for row, key in ((ctx, "context"), (cluster, "cluster"), (user, "user"))) and
            ctx["name"] == context and ctx["context"] == {"cluster": cluster["name"], "user": user["name"]},
            "unexpected credential scope")
    trust, auth = cluster["cluster"], user["user"]
    endpoint = urlsplit(origin)
    require(endpoint.scheme == "https" and endpoint.hostname and endpoint.path in ("", "/") and
            not endpoint.username and not endpoint.password and not endpoint.query and not endpoint.fragment and
            set(trust) == {"server", "certificate-authority-data"} and trust["server"] == origin and
            hashlib.sha256(base64.b64decode(trust["certificate-authority-data"], validate=True)).hexdigest() == ca_digest and
            set(auth) == {"token"} and isinstance(auth["token"], str) and auth["token"] and
            not any(ch.isspace() for ch in auth["token"]), "unapproved API origin, CA or credential")


def capture(args):
    require(sys.platform == "linux" and os.geteuid() == 0 and args.source_uid > 0 and args.source_gid > 0 and
            args.cri_gid > 0, "expected the authorized Linux capture owner")
    with os.fdopen(trusted_open(args.kubeconfig, 0), "rb") as credential:
        require(stat.S_IMODE(os.fstat(credential.fileno()).st_mode) == 0o600, "kubeconfig must be root-owned 0600")
        raw = credential.read((128 << 10) + 1)
    check_kubeconfig(raw, args.context, args.api_origin, args.api_ca_sha256)
    with os.fdopen(os.memfd_create("capture-kubeconfig", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), "w+b") as snapshot:
        snapshot.write(raw)
        snapshot.flush()
        snapshot.seek(0)
        fcntl.fcntl(snapshot, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        acquire(args, f"/proc/self/fd/{snapshot.fileno()}")


def acquire(args, kubeconfig):
    with os.fdopen(trusted_open(args.source_config, 0), "rb") as config:
        raw = config.read((16 << 10) + 1)
        require(len(raw) <= 16 << 10, "source configuration exceeds its size limit")
        obj = json.loads(raw, object_pairs_hook=unique_fields)
    marker, enrolled = obj["ProjectedMarker"], obj["Enrollment"]
    require(obj["RedactionProfile"] == PROFILE and re.fullmatch(r"vetomesh-[a-f0-9]{24}", marker["Marker"]) and
            re.fullmatch(r"containerd://[a-f0-9]{64}", enrolled["ContainerID"]) and
            0 < marker["CRIPeerUID"] != args.source_uid, "invalid projected enrollment")
    for key in ("Node", "Namespace", "Pod", "Slot"):
        require(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", marker[key]), "invalid Kubernetes name")
    paths = (args.kubeconfig, args.kubectl, args.cri_sample, args.setpriv, obj["MarkerCapture"], obj["ExportPath"])
    for path in paths:
        path_parts(path)
    for binary in (args.kubectl, args.setpriv, args.cri_sample):
        fd = trusted_open(binary, 0)
        try:
            require(os.fstat(fd).st_mode & 0o111, "trusted binary lacks executable mode")
        finally:
            os.close(fd)
    require(obj["MarkerCapture"] != obj["ExportPath"], "capture and export paths must differ")
    floor = utc_ns(obj["NotBefore"])
    require(floor <= time.time_ns(), "enrollment is not current")
    kube = [args.kubectl, "--kubeconfig", kubeconfig, "--context", args.context, "--request-timeout=2s"]
    cri = [args.setpriv, f"--reuid={args.source_uid}", f"--regid={args.source_gid}", f"--groups={args.cri_gid}",
           "--no-new-privs", "--", args.cri_sample]
    cri_enrollment = json.dumps({"Socket": marker["CRISocket"], "PeerUID": marker["CRIPeerUID"],
                                 "RuntimeVersion": marker["RuntimeVersion"], "Namespace": marker["Namespace"],
                                 "Pod": marker["Pod"], "Slot": marker["Slot"], "PodUID": enrolled["PodUID"],
                                 "BootID": enrolled["BootID"], "ContainerID": enrolled["ContainerID"]}).encode()
    parent, target = os.path.split(obj["MarkerCapture"])
    out = trusted_open(parent, 0, directory=True, strict_parents=True)
    try:
        out_info = os.fstat(out)
        require(out_info.st_uid == 0 and stat.S_IMODE(out_info.st_mode) == 0o750 and
                out_info.st_gid == args.source_gid, "capture directory must be root:source 0750")
        require(target not in os.listdir(out), "capture already exists; use a fresh enrollment")
        with os.fdopen(trusted_open(obj["ExportPath"], 0, strict_parents=True), "rb") as stream:
            identity, cut = file_identity(stream.fileno())
            anchor_start = max(0, cut - FRAME_LIMIT)
            anchor = os.pread(stream.fileno(), cut - anchor_start, anchor_start)
            require(len(anchor) == cut - anchor_start and (not anchor or anchor.endswith(b"\n")),
                    "export tail is not at a record boundary")
            deadline = time.monotonic() + 8
            before = sample(kube, cri, cri_enrollment, marker, enrolled, deadline)
            nonce = marker["Marker"].encode()
            started = time.time_ns()
            result = run(kube + ["-n", marker["Namespace"], "exec", marker["Pod"], "-c", marker["Slot"], "--",
                                 "/bin/echo", marker["Marker"]], deadline, "Kubernetes marker exec")
            finished = time.time_ns()
            require(result == nonce + b"\n", "unexpected marker stdout")
            after = sample(kube, cri, cri_enrollment, marker, enrolled, deadline)
            frame, start = read_marker(stream, cut, identity, nonce, deadline)
            with os.fdopen(trusted_open(obj["ExportPath"], 0, strict_parents=True), "rb") as named:
                current, size = file_identity(named.fileno())
                require(current == identity and size >= start + len(frame) and
                        os.pread(named.fileno(), len(anchor), anchor_start) == anchor and
                        os.pread(named.fileno(), len(frame), start) == frame, "export origin changed")
            report = report_for(frame, (*identity, start), before, started, finished, after,
                                time.time_ns(), floor, marker, enrolled)
            publish(out, target, report, args.source_gid)
    finally:
        os.close(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source-config", "kubeconfig", "context", "kubectl", "cri-sample", "api-origin", "api-ca-sha256"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--setpriv", default="/usr/bin/setpriv")
    for option in ("source-uid", "source-gid", "cri-gid"):
        parser.add_argument("--" + option, required=True, type=int)
    try:
        capture(parser.parse_args())
    except CaptureError as exc:
        sys.exit(f"Marker capture failed ({exc}). Completion withheld.")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        sys.exit("Marker capture failed. Check the local prerequisites. Completion withheld.")
    print("Marker capture published.")
