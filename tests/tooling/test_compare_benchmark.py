import base64
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.compare_benchmark import compare, read_profile


ROOT = Path(__file__).resolve().parents[2]
PROFILE = b"synthetic test workload"


def windows():
    rows = []
    start = 0
    for pair in range(6):
        for mode in (("audit",) if pair == 0 else ("baseline", "enforce")):
            for kind in ("latency", "throughput"):
                row = {"pair": pair, "mode": mode, "kind": kind,
                       "profile_sha256": hashlib.sha256(PROFILE).hexdigest(),
                       "warmup_start_ns": start, "sample_start_ns": start + 60 * 10**9,
                       "sample_end_ns": start + 360 * 10**9, "completed": 100_000}
                if kind == "latency":
                    row.update(offered_per_second=500,
                               latency_ns_counts=[[80, 98_999], [100, 1], [300, 1000]])
                    if mode == "enforce":
                        row["latency_ns_counts"][1][0] = 105
                else:
                    row["concurrency"] = 32
                    if mode == "enforce":
                        row["completed"] = 95_000
                rows.append(row)
                start = row["sample_end_ns"]
    return rows


class CompareBenchmarkTest(unittest.TestCase):
    def test_packed_latency_golden_windows(self):
        source = ROOT / "tests/qualification/testdata/benchmark-packed.json"
        for case in json.loads(source.read_text()):
            with self.subTest(case=case["name"]):
                rows = windows()
                audit = rows[0]
                wire = case["wire"]
                if "repeat" in case:
                    wire = base64.b64encode(base64.b64decode(wire) * case["repeat"]).decode("ascii")
                del audit["latency_ns_counts"]
                audit["completed"] = case["completed"]
                audit["latency_ns_counts_uvarint_v1"] = wire
                if case.get("also_array"):
                    audit["latency_ns_counts"] = [[100, 100000]]
                if case.get("also_null"):
                    audit["latency_ns_counts"] = None
                if "p99" in case:
                    result = compare(rows)
                    self.assertEqual(result["audit_p99_ns"], case["p99"])
                    self.assertTrue(result["all_pairs_within_limits"])
                else:
                    with self.assertRaises((KeyError, ValueError, TypeError)):
                        compare(rows)

    def test_exact_threshold_and_nearest_rank(self):
        result = compare(windows())
        self.assertTrue(result["all_pairs_within_limits"])
        self.assertEqual(len(result["pairs"]), 5)
        for pair in result["pairs"]:
            self.assertEqual(pair["latency_overhead_pct"], 5)
            self.assertEqual(pair["throughput_loss_pct"], 5)

    def test_keeps_one_failing_pair(self):
        rows = windows()
        rows[-1]["completed"] -= 1
        result = compare(rows)
        self.assertFalse(result["all_pairs_within_limits"])
        self.assertEqual([r["pair"] for r in result["pairs"] if not r["within_limits"]], [5])

    def test_invalid_or_incomparable_windows(self):
        for index, key, value in ((-1, "concurrency", 64), (0, "profile_sha256", "0" * 64),
                                  (0, "offered_per_second", 501), (0, "completed", 99_999),
                                  (0, "latency_ns_counts", [[100, 100_001]]),
                                  (0, "sample_start_ns", 1), (0, "sample_end_ns", 100),
                                  (-1, "warmup_start_ns", 0), (1, "kind", "latency"),
                                  (2, "mode", "enforce"), (-1, "pair", False)):
            with self.subTest(key=key):
                rows = windows()
                rows[index][key] = value
                with self.assertRaises((ValueError, KeyError)):
                    compare(rows)

    def test_cli_binds_original_files_and_refuses_replaced_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            measurements = Path(tmp) / "windows.json"
            profile.write_bytes(PROFILE)
            measurements.write_text(json.dumps(windows()))
            command = [sys.executable, ROOT / "scripts/compare_benchmark.py", profile, measurements]
            result = subprocess.run(command, capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout)["windows_sha256"],
                             hashlib.sha256(measurements.read_bytes()).hexdigest())
            profile.write_bytes(b"replaced")
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")

    def test_profile_reader_bounds_reads_and_retention(self):
        class BoundedSource(io.BytesIO):
            def open(self, mode):
                return self

            def read(self, size=-1):
                if not 0 < size <= 1 << 20:
                    raise AssertionError("profile reads must be bounded")
                return super().read(size)

        at_limit = b"x" * (1 << 20)
        for profile in (at_limit, at_limit + b"y"):
            with self.subTest(length=len(profile)):
                retained, digest = read_profile(BoundedSource(profile))
                self.assertEqual(digest, hashlib.sha256(profile).hexdigest())
                self.assertEqual(retained, profile if profile == at_limit else None)

    def test_cli_hashes_large_opaque_profile_through_its_last_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            measurements = Path(tmp) / "windows.json"
            original = b"\xff" * (2 << 20) + b"x"
            profile.write_bytes(original)
            rows = windows()
            for row in rows:
                row["profile_sha256"] = hashlib.sha256(original).hexdigest()
            measurements.write_text(json.dumps(rows))
            command = [sys.executable, ROOT / "scripts/compare_benchmark.py", profile, measurements]
            result = subprocess.run(command, capture_output=True, check=True)
            self.assertTrue(json.loads(result.stdout)["all_pairs_within_limits"])
            profile.write_bytes(original[:-1] + b"y")
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")

    def test_cli_zero_completions_in_a_valid_throughput_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            windows_file = Path(tmp) / "windows.json"
            profile.write_bytes(PROFILE)
            command = [sys.executable, ROOT / "scripts/compare_benchmark.py", profile, windows_file]
            rows = windows()
            rows[-1]["completed"] = rows[1]["completed"] = 0
            windows_file.write_text(json.dumps(rows))
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 1)
            report = json.loads(result.stdout)
            self.assertEqual(len(report["pairs"]), 5)
            self.assertEqual(report["pairs"][-1]["throughput_loss_pct"], 100)
            self.assertEqual(report["audit_ops_per_second"], 0)
            rows[-3]["completed"] = 0
            windows_file.write_text(json.dumps(rows))
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
