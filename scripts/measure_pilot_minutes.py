"""Reconcile observed whole-minute evidence against an independently fixed pilot roster."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if __package__:
    from .compare_benchmark import unique_keys
else:
    from compare_benchmark import unique_keys


MINUTE = 60
WEEK = 7 * 24 * 60
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
STATES = ("CURRENT", "FAILED", "UNKNOWN")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected integer between {low} and {high}")
    return value


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def valid_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def roster_inputs(raw):
    roster = decode(raw)
    if not isinstance(roster, dict) or set(roster) != {"profileDigest", "effect", "startUnixSeconds", "minutes", "members"}:
        raise ValueError("invalid pilot roster")
    if roster["effect"] not in ("DENY_OPERATION", "DENY_PREREQUISITE", "CONTAIN", "REPLACE_CODE"):
        raise ValueError("confirmed enforcement requires an exact enforcement effect")
    start = integer(roster["startUnixSeconds"], 0, 253402300799)
    minutes = integer(roster["minutes"], WEEK, 366 * 24 * 60)
    if not valid_digest(roster["profileDigest"]) or start % MINUTE:
        raise ValueError("invalid qualification profile digest or unaligned UTC start")
    members = roster["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= 10000:
        raise ValueError("expected a nonempty fixed list of member identity digests")
    if any(not valid_digest(m) for m in members) or len(set(members)) != len(members):
        raise ValueError("duplicate or invalid roster member identity")
    return start, minutes, members, roster["effect"]


def measure(roster_raw, rows, observed_until):
    start, minutes, members, effect = roster_inputs(roster_raw)
    end = start + minutes * MINUTE
    if integer(observed_until, 0, 253402300799) < end:
        raise ValueError("the fixed pilot interval has not elapsed")
    roster_hash = digest(roster_raw)
    by_member = {member: [] for member in members}
    source_hash = hashlib.sha256()
    size = 0
    for line_no, raw in enumerate(rows, 1):
        size += len(raw)
        if size > 256 << 20 or len(raw) > 8192 or line_no > 1_000_000:
            raise ValueError("measurement exceeds the supported input limits")
        source_hash.update(raw)
        row = decode(raw)
        if not isinstance(row, dict) or set(row) != {"rosterDigest", "member", "fromMinute", "untilMinute",
                                                     "state", "reportDigest"}:
            raise ValueError(f"invalid interval at line {line_no}")
        if row["rosterDigest"] != roster_hash or row["member"] not in by_member:
            raise ValueError(f"roster or member mismatch at line {line_no}")
        lo = integer(row["fromMinute"], 0, minutes - 1)
        hi = integer(row["untilMinute"], lo + 1, minutes)
        if row["state"] not in STATES or not valid_digest(row["reportDigest"]):
            raise ValueError(f"invalid evidence state or report digest at line {line_no}")
        by_member[row["member"]].append((lo, hi, row["state"], row["reportDigest"]))

    totals = dict.fromkeys(STATES, 0)
    missing = 0
    for intervals in by_member.values():
        cursor = 0
        previous = None
        for item in sorted(intervals):
            if item == previous:
                continue
            lo, hi, state, _ = item
            if lo < cursor:
                raise ValueError("ambiguous overlapping intervals for one roster member")
            missing += lo - cursor
            totals[state] += hi - lo
            cursor = hi
            previous = item
        missing += minutes - cursor
    denominator = len(members) * minutes
    return {"rosterDigest": roster_hash, "intervalsDigest": "sha256:" + source_hash.hexdigest(),
            "effect": effect, "startUnixSeconds": start, "endUnixSeconds": end, "observedUntil": observed_until,
            "expectedTargetMinutes": denominator, "currentTargetMinutes": totals["CURRENT"],
            "failedTargetMinutes": totals["FAILED"], "unknownTargetMinutes": totals["UNKNOWN"],
            "missingTargetMinutes": missing, "thresholdMet": totals["CURRENT"] * 1000 >= denominator * 999}


def lines(source):
    while raw := source.readline(8193):
        yield raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roster", type=Path)
    parser.add_argument("intervals", type=Path)
    parser.add_argument("--observed-until", type=int, required=True,
                        help="independently recorded UTC Unix seconds at end of observation")
    args = parser.parse_args()
    try:
        with args.roster.open("rb") as source:
            roster = source.read((1 << 20) + 1)
        if len(roster) > 1 << 20:
            raise ValueError("roster exceeds 1 MiB")
        with args.intervals.open("rb") as source:
            result = measure(roster, lines(source), args.observed_until)
    except (OSError, ValueError, TypeError, RecursionError) as err:
        parser.exit(2, f"invalid pilot evidence: {err}\n")
    print(json.dumps(result, indent=2))
    return 0 if result["thresholdMet"] else 1


if __name__ == "__main__":
    sys.exit(main())
