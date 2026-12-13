"""Compare five pairs of latency and throughput measurements from one run."""

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from fractions import Fraction
from pathlib import Path


MAX_WINDOWS_BYTES = 16 << 20
MAX_NATIVE_PROFILE_BYTES = 1 << 20
PROFILE_READ_CHUNK = 64 << 10
NATIVE_WORKLOAD_FIELDS = {"url", "body_sha256", "offered_per_second", "concurrency", "timeout_ms"}
NATIVE_SAMPLE_SECONDS = 300
MAX_COLLECTION_ITEMS = 100_000
MAX_JSON_NODES = 1_000_000
MAX_JSON_DEPTH = 64
MAX_COMPACT_HISTOGRAM_BYTES = 4 << 20
MAX_COMPACT_HISTOGRAM_PAIRS = 600_000
CAPTURE_MARKERS = ("plan_sha256", "requests_sha256", "capture_complete")
CAPTURE_COUNTS = ("failed", "warmup_failed")


def integer(value, minimum=1):
    if type(value) is not int or not minimum <= value < 2**64:
        raise ValueError(f"expected a uint64 >= {minimum}")
    return value


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate key {key}")
        result[key] = value
    return result


def bounded_number(token, convert):
    if len(token) > 128:
        raise ValueError("number exceeds representation limit")
    return convert(token)


def invalid_constant(_):
    raise ValueError("nonfinite JSON value")


def read_windows(path):
    with path.open("rb") as source:
        raw = source.read(MAX_WINDOWS_BYTES + 1)
    if len(raw) > MAX_WINDOWS_BYTES:
        raise ValueError("measurement windows exceed 16 MiB")
    return raw, parse_benchmark_json(raw)


def parse_benchmark_json(raw):
    records = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys,
                         parse_int=lambda s: bounded_number(s, int),
                         parse_float=lambda s: bounded_number(s, float),
                         parse_constant=invalid_constant)
    pending = [(records, 0)]
    nodes = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if isinstance(value, (dict, list)):
            if depth >= MAX_JSON_DEPTH or len(value) > MAX_COLLECTION_ITEMS:
                raise ValueError("measurement windows exceed JSON collection or depth limit")
            if isinstance(value, dict):
                nodes += len(value)
                for key in value:
                    key.encode("utf-8")
                value = value.values()
            pending.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            value.encode("utf-8")
        if nodes + len(pending) > MAX_JSON_NODES:
            raise ValueError("measurement windows exceed JSON node limit")
    return records


def positive_uvarint(data, position):
    value = 0
    for i in range(10):
        if position == len(data):
            raise ValueError("truncated compact histogram integer")
        byte = data[position]
        position += 1
        value |= (byte & 127) << (7 * i)
        if byte < 128:
            if byte == 0 or value >= 2**64:
                raise ValueError("nonpositive, noncanonical or overflowing compact histogram integer")
            return value, position
    raise ValueError("overflowing compact histogram integer")


def latency_pairs(window):
    array, compact = "latency_ns_counts", "latency_ns_counts_uvarint_v1"
    if (array in window) == (compact in window):
        raise ValueError("benchmark requires one latency histogram representation")
    if array in window:
        yield from window[array]
        return
    raw = window[compact]
    if not isinstance(raw, str) or not raw or len(raw) > 4 * ((MAX_COMPACT_HISTOGRAM_BYTES + 2) // 3):
        raise ValueError("invalid or oversized compact latency histogram")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid compact latency histogram base64") from exc
    if len(decoded) > MAX_COMPACT_HISTOGRAM_BYTES or base64.b64encode(decoded).decode("ascii") != raw:
        raise ValueError("compact latency histogram requires canonical padded base64")
    position = ns = pairs = 0
    while position < len(decoded):
        pairs += 1
        if pairs > MAX_COMPACT_HISTOGRAM_PAIRS:
            raise ValueError("too many compact latency histogram pairs")
        delta, position = positive_uvarint(decoded, position)
        frequency, position = positive_uvarint(decoded, position)
        ns = integer(ns + delta)
        yield ns, frequency


def measure(window, previous_end):
    start = integer(window["warmup_start_ns"], 0)
    sample = integer(window["sample_start_ns"])
    end = integer(window["sample_end_ns"])
    if start < previous_end or sample - start < 60_000_000_000:
        raise ValueError("overlapping windows or short warmup")
    if end - sample < 300_000_000_000:
        raise ValueError("short measurement interval")
    if window["kind"] == "throughput":
        count = integer(window["completed"], 1 if window["mode"] == "baseline" else 0)
        return Fraction(count * 1_000_000_000, end - sample), end
    count = integer(window["completed"])
    if window["kind"] != "latency" or count < 100_000:
        raise ValueError("invalid latency sample")
    seen = previous_ns = 0
    p99 = None
    for ns, frequency in latency_pairs(window):
        integer(ns)
        integer(frequency)
        if ns <= previous_ns or frequency > count - seen:
            raise ValueError("latency values must strictly increase")
        previous_ns = ns
        seen += frequency
        if p99 is None and seen * 100 >= 99 * count:
            p99 = ns
    if seen != count or p99 is None:
        raise ValueError("latency histogram does not cover all completions")
    return Fraction(p99), end


def capture_identity(window, index):
    counters = 0
    for field in CAPTURE_COUNTS:
        if field in window:
            value = window[field]
            if type(value) is not int or value != 0:
                raise ValueError(f"benchmark capture requires integer zero for {field}")
            counters += 1
    fields = sum(field in window for field in CAPTURE_MARKERS)
    if fields == 0:
        return None
    if fields != len(CAPTURE_MARKERS) or counters != len(CAPTURE_COUNTS):
        raise ValueError("benchmark capture metadata is incomplete")
    run, boot = window.get("run_id"), window.get("runner_boot_id")
    plan, requests = window["plan_sha256"], window["requests_sha256"]
    if (not all(isinstance(value, str) for value in (run, boot, plan, requests))
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run)
            or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", boot)
            or not re.fullmatch(r"[a-f0-9]{64}", plan) or not re.fullmatch(r"[a-f0-9]{64}", requests)):
        raise ValueError("benchmark capture identity or source digest is invalid")
    if window["capture_complete"] is not True or window["completed"] == 0:
        raise ValueError("benchmark capture requires completion without failed requests")
    kind, mode, pair = ("latency" if index % 2 else "throughput"), "audit", 0
    if index > 2:
        group, offset = divmod(index - 3, 4)
        pair, mode = 1 + group, "baseline" if offset < 2 else "enforce"
    if (integer(window.get("window")) != index or window["kind"] != kind
            or window["mode"] != mode or window["pair"] != pair):
        raise ValueError("benchmark capture disagrees with the original window order")
    return run, boot


def read_profile(path):
    digest = hashlib.sha256()
    retained = bytearray()
    with path.open("rb") as source:
        while chunk := source.read(PROFILE_READ_CHUNK):
            digest.update(chunk)
            if retained is not None:
                if len(retained) + len(chunk) <= MAX_NATIVE_PROFILE_BYTES:
                    retained.extend(chunk)
                else:
                    retained = None
    return retained, digest.hexdigest()


def profile_workload(raw):
    if raw is None or len(raw) > MAX_NATIVE_PROFILE_BYTES:
        return None
    try:
        profile = parse_benchmark_json(raw)
    except (ValueError, RecursionError):
        return None
    return profile.get("workload") if isinstance(profile, dict) else None


def capture_workload(workload):
    if not isinstance(workload, dict):
        raise ValueError("benchmark capture requires a valid original workload profile")
    rate = integer(workload["offered_per_second"])
    concurrency = integer(workload["concurrency"])
    if rate > 2000 or concurrency > 128:
        raise ValueError("benchmark capture requires valid load settings in the original workload profile")
    return {"latency": rate, "throughput": concurrency}


def compare(records, profile_raw=b""):
    if not isinstance(records, list) or len(records) != 22:
        raise ValueError("expected baseline and enforce for five pairs plus audit")
    profile = records[0]["profile_sha256"]
    if not isinstance(profile, str) or not re.fullmatch(r"[a-f0-9]{64}", profile):
        raise ValueError("invalid SHA-256 profile identifier")
    workload = {}
    measurements = {}
    previous_end = 0
    capture = None
    pinned_workload = None
    for index, r in enumerate(records, start=1):
        pair = integer(r["pair"], 0)
        mode = r["mode"]
        if mode not in ("baseline", "audit", "enforce") or pair > 5 or (pair == 0) != (mode == "audit"):
            raise ValueError("invalid pair or mode")
        kind = r["kind"]
        if r["profile_sha256"] != profile:
            raise ValueError("profile changed during the run")
        setting = integer(r["offered_per_second"] if kind == "latency" else r["concurrency"])
        if workload.setdefault(kind, setting) != setting:
            raise ValueError("offered load or concurrency changed during the run")
        key = (pair, mode, kind)
        if key in measurements:
            raise ValueError("duplicate measurement")
        measurements[key], previous_end = measure(r, previous_end)
        identity = capture_identity(r, index)
        if index == 1:
            capture = identity
            workload_profile = profile_workload(profile_raw)
            if capture is None:
                if isinstance(workload_profile, dict) and workload_profile.keys() == NATIVE_WORKLOAD_FIELDS:
                    raise ValueError("benchmark capture metadata is required by the original workload profile")
            else:
                pinned_workload = capture_workload(workload_profile)
        if identity != capture:
            raise ValueError("benchmark capture format, run or runner boot changed")
        if pinned_workload is not None:
            if setting != pinned_workload[kind]:
                raise ValueError("benchmark capture differs from the original workload setting")
            # Sample timestamps can include drain after the fixed scheduling interval.
            if kind == "latency" and r["completed"] != NATIVE_SAMPLE_SECONDS * setting:
                raise ValueError("benchmark capture completion count differs from the original latency schedule")
    for kind in ("latency", "throughput"):
        order = [(r["pair"], r["mode"]) for r in records if r["pair"] and r["kind"] == kind]
        expected = [(p, mode) for p in range(1, 6) for mode in ("baseline", "enforce")]
        if order != expected:
            raise ValueError("expected alternating baseline and enforce measurements in pair order")
    rows = []
    for p in range(1, 6):
        b_latency = measurements[p, "baseline", "latency"]
        b_rate = measurements[p, "baseline", "throughput"]
        latency = measurements[p, "enforce", "latency"] / b_latency - 1
        loss = 1 - measurements[p, "enforce", "throughput"] / b_rate
        rows.append({"pair": p, "baseline_p99_ns": int(b_latency),
                     "enforce_p99_ns": int(measurements[p, "enforce", "latency"]),
                     "baseline_ops_per_second": float(b_rate),
                     "enforce_ops_per_second": float(measurements[p, "enforce", "throughput"]),
                     "latency_overhead_pct": float(latency * 100),
                     "throughput_loss_pct": float(loss * 100),
                     "within_limits": max(latency, loss) <= Fraction(1, 20)})
    return {"profile_sha256": profile, "pairs": rows,
            "audit_p99_ns": int(measurements[0, "audit", "latency"]),
            "audit_ops_per_second": float(measurements[0, "audit", "throughput"]),
            "all_pairs_within_limits": all(row["within_limits"] for row in rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path, help="original pinned workload and build manifest")
    parser.add_argument("windows", type=Path)
    args = parser.parse_args()
    try:
        raw, records = read_windows(args.windows)
        profile_raw, profile_digest = read_profile(args.profile)
        result = compare(records, profile_raw)
        if profile_digest != result["profile_sha256"]:
            raise ValueError("profile digest differs from the original manifest")
    except (KeyError, TypeError, IndexError, ValueError, OSError, RecursionError) as exc:
        parser.exit(2, f"invalid benchmark input: {exc}\n")
    result["windows_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["all_pairs_within_limits"] else 1


if __name__ == "__main__":
    sys.exit(main())
