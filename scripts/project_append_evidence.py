"""Project private source append measurements into the pinned G5 append trace."""

import argparse
from calendar import timegm
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

if __package__:
    from .compare_benchmark import unique_keys
else:
    from compare_benchmark import unique_keys


NANOSECOND = 10**9
MAX_PLAN_BYTES = 1 << 20
MAX_LINE_BYTES = 8192
MAX_UNCERTAINTY = 366 * 24 * 60 * 60 * NANOSECOND
UTC = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", re.ASCII)
DIGEST = re.compile(r"[a-f0-9]{64}")
EVENT = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
IDENTITY = ("sequence", "eventID", "digest", "nativeSHA256")
CAPTURE_FIELDS = {*IDENTITY, "stream", "startedAt", "completedAt", "elapsedNs"}
HEADER = ("version", "profileDigest", "phase", "environmentId", "clockId")
STREAM_IDS = ("TenantID", "ClusterUID", "NodeUID", "BootID", "AgentInstanceID")
STREAM_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def checked_stream(stream):
    if (not isinstance(stream, dict) or set(stream) != {*STREAM_IDS, "Epoch"}
            or type(stream["Epoch"]) is not int or not 1 <= stream["Epoch"] < 2**64
            or any(not isinstance(stream[key], str) or not STREAM_ID.fullmatch(stream[key]) for key in STREAM_IDS)):
        raise ValueError("invalid delivery stream identity")
    return stream


def utc_ns(stamp):
    match = UTC.fullmatch(stamp)
    if not match:
        raise ValueError("use UTC timestamps ending in Z with up to nine fractional digits")
    whole, fractional = match.groups()
    return timegm(datetime.fromisoformat(whole).timetuple()) * NANOSECOND + int((fractional or "").ljust(9, "0"))


def project(plan_raw, capture, clock_error):
    if not 0 < len(plan_raw) <= MAX_PLAN_BYTES:
        raise ValueError("operations plan exceeds its size bound or is empty")
    plan = json.loads(plan_raw, object_pairs_hook=unique_keys)
    delivery = plan["delivery"]
    enrolled_stream = checked_stream(delivery["stream"])
    uncertainty = plan["clockUncertaintyNs"]
    first, count = delivery["firstSequence"], delivery["count"]
    if (type(uncertainty) is not int or not 0 <= clock_error < uncertainty <= MAX_UNCERTAINTY
            or type(count) is not int or not 1 <= count <= 20_000
            or type(first) is not int or not 1 <= first <= 2**64 - count):
        raise ValueError("invalid pinned uncertainty or delivery population")
    budget = uncertainty - clock_error
    healthy_from = utc_ns(delivery["healthyStart"]) + clock_error
    healthy_through = utc_ns(delivery["healthyEnd"]) - clock_error
    if healthy_from >= healthy_through:
        raise ValueError("clock bound leaves no usable healthy window")
    header = {key: plan[key] for key in HEADER}
    header["planDigest"] = "sha256:" + hashlib.sha256(plan_raw).hexdigest()

    seen, rows = set(), []
    while line := capture.readline(MAX_LINE_BYTES + 1):
        if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
            raise ValueError("incomplete or oversized source capture line")
        row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_keys)
        if not isinstance(row, dict) or set(row) != CAPTURE_FIELDS:
            raise ValueError("invalid source capture fields")
        sequence, elapsed = row["sequence"], row["elapsedNs"]
        started, completed = utc_ns(row["startedAt"]), utc_ns(row["completedAt"])
        if (checked_stream(row["stream"]) != enrolled_stream or type(sequence) is not int
                or not first <= sequence < first + count or sequence in seen
                or not EVENT.fullmatch(row["eventID"])
                or not DIGEST.fullmatch(row["digest"]) or not DIGEST.fullmatch(row["nativeSHA256"])
                or type(elapsed) is not int or elapsed <= 0
                or not healthy_from <= started <= completed <= healthy_through
                or max(elapsed, completed - started) > budget):
            raise ValueError("append capture disagrees with the enrolled stream, population or clock bound")
        seen.add(sequence)
        rows.append({**{key: row[key] for key in IDENTITY}, "appendedAt": row["completedAt"]})
    return header, rows, count - len(seen)


def publish(path, header, rows):
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        staged = Path(stage) / "trace"
        with os.fdopen(os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as output:
            for row in (header, *rows):
                output.write(json.dumps(row, separators=(",", ":")) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.link(staged, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--clock-error-ns", type=int, required=True, help="independently calibrated clock error bound")
    args = parser.parse_args()
    try:
        with args.plan.open("rb") as plan, args.capture.open("rb") as capture:
            header, rows, missing = project(plan.read(MAX_PLAN_BYTES + 1), capture, args.clock_error_ns)
        publish(args.output, header, rows)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        parser.exit(2, f"invalid append measurement: {exc}\n")
    print(f"{missing} planned sequences lack append timing", file=sys.stderr)


if __name__ == "__main__":
    main()
