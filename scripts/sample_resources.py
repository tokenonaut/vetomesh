"""Sample a fixed enrolled Linux sensor cohort through read-only kernel interfaces."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
import time
from uuid import UUID


MAX_RAW = 32 << 20
MAX_OBSERVATIONS = 150_000
IO_COUNTERS = ("read_bytes", "write_bytes", "cancelled_write_bytes")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(value, low=0):
    require(type(value) is int and low <= value < 2**64, "invalid unsigned integer")
    return value


def bounded(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    require(len(data) <= limit, f"oversized input {path.name}")
    return data


def decode(raw):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, f"duplicate field {key}")
            obj[key] = value
        return obj

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(obj, *names):
    require(type(obj) is dict and set(obj) == set(names), "unexpected or missing fields")


def enrollment(e):
    fields(e, "version", "run_id", "boot_id", "profile_sha256", "processes", "cgroups", "bpf_maps")
    require(uint(e["version"]) == 1 and re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", e["run_id"]), "invalid run enrollment")
    require(str(UUID(e["boot_id"])) == e["boot_id"] and re.fullmatch(r"[0-9a-f]{64}", e["profile_sha256"]), "invalid boot/profile")
    for name in ("processes", "cgroups", "bpf_maps"):
        require(isinstance(e[name], list) and len(e[name]) <= 64, f"invalid {name} cohort")
    groups, paths, cache = set(), set(), []
    for group in e["cgroups"]:
        fields(group, "path", "device", "inode", "measure_file_cache")
        path = PurePosixPath(group["path"])
        require(path.root == "/" and str(path) == group["path"] and ".." not in path.parts, "invalid cgroup path")
        identity = uint(group["device"]), uint(group["inode"], 1)
        require(identity not in groups and path not in paths, "duplicate cgroup")
        require(type(group["measure_file_cache"]) is bool, "invalid cache enrollment")
        if group["measure_file_cache"]:
            require(all(other not in path.parents and path not in other.parents for other in cache), "overlapping memory cgroups")
            cache.append(path)
        groups.add(identity)
        paths.add(path)
    names = {str(path) for path in paths}
    pids = set()
    for process in e["processes"]:
        expected = ("pid", "start_ticks", "cgroup", "exe_device", "exe_inode")
        if type(process) is dict and "measure_io" in process:
            require(type(process["measure_io"]) is bool, "invalid I/O enrollment")
            expected += ("measure_io",)
        fields(process, *expected)
        uint(process["exe_device"])
        uint(process["exe_inode"], 1)
        pid = uint(process["pid"], 1)
        uint(process["start_ticks"])
        require(pid not in pids and process["cgroup"] in names, "invalid process cohort")
        pids.add(pid)
    require(pids and names == {p["cgroup"] for p in e["processes"]}, "incomplete cgroup/process enrollment")
    ids, refs = set(), set()
    for entry in e["bpf_maps"]:
        fields(entry, "pid", "fd", "map_id")
        key = uint(entry["pid"], 1), uint(entry["fd"])
        map_id = uint(entry["map_id"], 1)
        require(key[0] in pids and key not in refs and map_id not in ids, "invalid or duplicate BPF map")
        ids.add(map_id)
        refs.add(key)


def number(text, key, *, suffix=""):
    parts = (line.split(maxsplit=1) for line in text.splitlines())
    values = [parts_of_line for parts_of_line in parts if parts_of_line[:1] == [key]]
    require(len(values) == 1 and len(values[0]) == 2, f"missing or ambiguous {key}")
    match = re.fullmatch(r"([0-9]+)" + re.escape(suffix), values[0][1].rstrip())
    require(match, f"invalid {key}")
    return uint(int(match[1]))


def task_counters(directory, process):
    raw = bounded(directory / "stat", 65536)
    prefix, end, rest = raw.rpartition(b") ")
    require(prefix.startswith(f"{process['pid']} (".encode()) and end, "wrong task")
    parts = rest.split()
    require(len(parts) >= 20 and parts[0] not in (b"Z", b"X", b"x")
            and int(parts[19]) == process["start_ticks"], "task replaced or exited")
    return uint(int(parts[11])), uint(int(parts[12]))


def check_task_scope(directory, process):
    executable = (directory / "exe").stat()
    require((executable.st_dev, executable.st_ino) == (process["exe_device"], process["exe_inode"]), "process executable replaced")
    text = bounded(directory / "cgroup", 65536).decode()
    unified = [line[3:] for line in text.splitlines() if line.startswith("0::")]
    require(unified == [process["cgroup"]], "process cgroup changed")


def capture(e, count, interval_ns, *, proc=Path("/proc"), cgroups=Path("/sys/fs/cgroup"),
            now=time.monotonic_ns, sleep=time.sleep, ticks=None):
    enrollment(e)
    size = len(e["processes"]) + len(e["bpf_maps"]) + len(e["cgroups"])
    require(2 <= uint(count) <= 100_000 and count * size <= MAX_OBSERVATIONS, "capture size exceeds budget")
    uint(interval_ns, 1)
    hz = uint(os.sysconf("SC_CLK_TCK") if ticks is None else ticks, 1)
    bounded(cgroups / "cgroup.controllers", 65536)
    boot = proc / "sys/kernel/random/boot_id"

    def check_boot():
        require(bounded(boot, 128).decode().strip() == e["boot_id"], "boot changed")

    def pinned(stack, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        return Path("/proc/self/fd") / str(fd)

    check_boot()
    samples = []
    with ExitStack() as stack:
        tasks = {p["pid"]: pinned(stack, proc / str(p["pid"])) for p in e["processes"]}
        groups = [(g, cgroups / g["path"].lstrip("/")) for g in e["cgroups"]]
        group_dirs = [pinned(stack, path) for _, path in groups]

        def check_groups():
            for (g, path), handle in zip(groups, group_dirs, strict=True):
                expected = g["device"], g["inode"]
                for location in (path, handle):
                    stat = location.stat()
                    require((stat.st_dev, stat.st_ino) == expected, "cgroup replaced")

        for index in range(count):
            begin = now()
            check_boot()
            check_groups()
            readings = []
            for p in e["processes"]:
                directory = tasks[p["pid"]]
                check_task_scope(directory, p)
                before = task_counters(directory, p)
                status = bounded(directory / "status", 65536).decode("ascii", "replace")
                require(number(status, "Tgid:") == p["pid"], "task is not a process leader")
                rss = number(bounded(directory / "smaps_rollup", 65536).decode(), "Rss:", suffix=" kB") * 1024
                if samples:
                    old = samples[-1]["process"][len(readings)]
                    require(before[0] >= old[0] and before[1] >= old[1], "CPU counter rolled back")
                reading = [*before, rss]
                if p.get("measure_io"):
                    # Keep duplicate keys visible even without a space after the colon.
                    io = bounded(directory / "io", 65536).decode("ascii").replace(":", ": ")
                    reading.extend(number(io, key + ":") for key in IO_COUNTERS)
                readings.append(reading)
            pages = [number(bounded(handle / "memory.stat", 65536).decode(), "file")
                     for (g, _), handle in zip(groups, group_dirs, strict=True) if g["measure_file_cache"]]
            maps = []
            for entry in e["bpf_maps"]:
                info = bounded(tasks[entry["pid"]] / "fdinfo" / str(entry["fd"]), 65536).decode()
                require(number(info, "map_id:") == entry["map_id"] and number(info, "map_type:") > 0, "BPF map changed")
                maps.append(number(info, "memlock:"))
            for p, reading in zip(e["processes"], readings, strict=True):
                directory = tasks[p["pid"]]
                check_task_scope(directory, p)
                user, system = task_counters(directory, p)
                require(user >= reading[0] and system >= reading[1], "CPU counter rolled back during read")
                reading[:2] = user, system
            check_groups()
            check_boot()
            end = now()
            row = {"begin_ns": begin, "end_ns": end, "process": readings, "file_bytes": pages, "map_memlock_bytes": maps}
            validate_row(row, samples[-1] if samples else None, interval_ns, e["processes"], gauge_counts(e))
            samples.append(row)
            if index + 1 < count:
                sleep(max(0, interval_ns - (end - begin)) / 1e9)
    raw = {"version": 1, "clock": "CLOCK_MONOTONIC", "ticks_per_second": hz,
           "interval_ns": interval_ns, "samples": samples}
    return raw


GAUGES = ("file_bytes", "map_memlock_bytes")


def gauge_counts(e):
    return sum(g["measure_file_cache"] for g in e["cgroups"]), len(e["bpf_maps"])


def validate_row(row, prev, interval, processes, counts):
    fields(row, "begin_ns", "end_ns", "process", *GAUGES)
    begin, end = uint(row["begin_ns"]), uint(row["end_ns"])
    require(0 <= end - begin <= interval, "invalid or slow acquisition")
    require(type(row["process"]) is list and len(row["process"]) == len(processes), "missing process")
    for i, reading in enumerate(row["process"]):
        size = 3 + len(IO_COUNTERS) if processes[i].get("measure_io") else 3
        require(type(reading) is list and len(reading) == size, "unexpected or missing process counters")
        user, system, _, *io = map(uint, reading)
        if prev is not None:
            old = prev["process"][i]
            require(user >= old[0] and system >= old[1], "CPU counter rolled back")
            require(all(value >= old[j] for j, value in enumerate(io, start=3)), "I/O counter rolled back")
    for key, n in zip(GAUGES, counts, strict=True):
        require(type(row[key]) is list and len(row[key]) == n, "missing enrolled gauge")
        for value in row[key]:
            uint(value)
    if prev is not None:
        require(0 < begin - prev["end_ns"] and begin - prev["begin_ns"] <= 2 * interval, "overlap or sampling gap")


def summarize(e, raw, window=None):
    enrollment(e)
    fields(raw, "version", "clock", "ticks_per_second", "interval_ns", "samples")
    require(uint(raw["version"]) == 1 and raw["clock"] == "CLOCK_MONOTONIC", "unknown raw sample format")
    hz, interval = uint(raw["ticks_per_second"], 1), uint(raw["interval_ns"], 1)
    rows = raw["samples"]
    require(isinstance(rows, list) and 2 <= len(rows) <= 100_000
            and len(rows) * sum(len(e[k]) for k in ("processes", "bpf_maps", "cgroups")) <= MAX_OBSERVATIONS,
            "insufficient or oversized capture")
    counts = gauge_counts(e)
    prev = None
    for row in rows:
        validate_row(row, prev, interval, e["processes"], counts)
        prev = row
    if window is not None:
        require(window["capture_complete"] is True, "incomplete workload window")
        require(window["run_id"] == e["run_id"] and window["runner_boot_id"] == e["boot_id"]
                and window["profile_sha256"] == e["profile_sha256"], "window belongs to another run or boot")
        start, stop = uint(window["sample_start_ns"]), uint(window["sample_end_ns"])
        require(rows[0]["end_ns"] <= start < stop <= rows[-1]["begin_ns"], "capture does not bracket the window")
        rows = [r for r in rows if start <= r["begin_ns"] and r["end_ns"] <= stop]
        require(len(rows) >= 2, "fewer than two complete samples in the window")
    first, last = rows[0], rows[-1]
    delta = sum(b[0] + b[1] - a[0] - a[1] for a, b in zip(first["process"], last["process"], strict=True))
    lower = last["begin_ns"] - first["end_ns"]
    upper = last["end_ns"] - first["begin_ns"]
    numerator = delta * 10**12
    report = {"samples": len(rows), "first_begin_ns": first["begin_ns"], "last_end_ns": last["end_ns"],
              "elapsed_lower_ns": lower, "elapsed_upper_ns": upper, "cpu_ticks_delta": delta,
              "cpu_tick_rate_millicores_lower": numerator // (upper * hz),
              "cpu_tick_rate_millicores_upper": -(-numerator // (lower * hz)),
              "max_sampled_combined_rss_bytes": max(sum(r[2] for r in row["process"]) for row in rows)}
    io_processes = [i for i, p in enumerate(e["processes"]) if p.get("measure_io")]
    if io_processes:
        for column, key in enumerate(IO_COUNTERS, start=3):
            report[f"combined_io_{key}_delta"] = sum(
                last["process"][i][column] - first["process"][i][column] for i in io_processes)
    for key, name, n in zip(GAUGES, ("max_sampled_cgroup_file_bytes", "max_sampled_bpf_map_memlock_bytes"), counts, strict=True):
        if n:
            report[name] = max(sum(row[key]) for row in rows)
    if window is not None:
        report.update(sample_start_ns=start, sample_end_ns=stop)
    return report


def publish(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as dest:
        tmp = Path(dest.name)
        try:
            dest.write(raw)
            dest.flush()
            os.fsync(dest.fileno())
            os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("capture", "window"))
    parser.add_argument("enrollment", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("raw", type=Path)
    parser.add_argument("--enrollment-sha256", required=True)
    parser.add_argument("--samples", type=int)
    parser.add_argument("--interval-ms", type=int)
    parser.add_argument("--raw-sha256")
    parser.add_argument("--windows", type=Path)
    parser.add_argument("--window", type=int)
    args = parser.parse_args()
    try:
        enrollment_raw = bounded(args.enrollment, 65536)
        require(digest(enrollment_raw) == args.enrollment_sha256, "enrollment digest mismatch")
        e = decode(enrollment_raw)
        enrollment(e)
        profile = digest(bounded(args.profile, 1 << 20))
        require(profile == e["profile_sha256"], "original profile digest mismatch")
        pins = {"enrollment_sha256": args.enrollment_sha256, "profile_sha256": profile}
        if args.operation == "capture":
            require(args.windows is None and args.window is None and args.raw_sha256 is None, "invalid capture options")
            require(args.interval_ms is not None and 10 <= args.interval_ms <= 60000, "interval must be 10..60000 ms")
            raw = capture(e, args.samples, args.interval_ms * 10**6)
            packet = json.dumps(dict(pins, capture=raw), separators=(",", ":"), allow_nan=False).encode() + b"\n"
            require(len(packet) <= MAX_RAW, "capture exceeds raw file limit")
            publish(args.raw, packet)
            report = summarize(e, raw)
        else:
            require(args.samples is None and args.interval_ms is None and args.windows and args.window, "invalid window options")
            packet = bounded(args.raw, MAX_RAW)
            require(digest(packet) == args.raw_sha256, "original resource capture digest mismatch")
            bound = decode(packet)
            fields(bound, *pins, "capture")
            require(all(bound[k] == v for k, v in pins.items()), "raw capture has a different enrollment/profile")
            windows = bounded(args.windows, 16 << 20)
            data = decode(windows)
            index = uint(args.window, 1)
            require(isinstance(data, list) and index <= len(data) <= 22
                    and all(uint(row["window"], 1) == i for i, row in enumerate(data, 1)), "wrong window")
            report = summarize(e, bound["capture"], data[index - 1])
            pins.update(windows_sha256=digest(windows), window=index)
        print(json.dumps(dict(pins, raw_sha256=digest(packet), **report), sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, IndexError, RecursionError) as error:
        parser.exit(2, f"resource sample unavailable: {error}\n")


if __name__ == "__main__":
    main()
