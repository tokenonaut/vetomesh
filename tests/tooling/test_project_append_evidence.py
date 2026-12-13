import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.project_append_evidence import project, publish


ROOT = Path(__file__).resolve().parents[2]
FIRST = 2**53 + 1
START = "2026-01-01T10:00:00.000000003Z"
END = "2026-01-01T10:00:00.000000011Z"
STREAM = {"TenantID": "owner", "ClusterUID": "lab", "NodeUID": "node", "BootID": "boot", "AgentInstanceID": "source", "Epoch": 1}
PLAN = json.dumps({
    "version": "v1alpha1", "profileDigest": "sha256:" + "1" * 64, "phase": "implementation",
    "environmentId": "source", "clockId": "utc", "clockUncertaintyNs": 11,
    "delivery": {"stream": STREAM, "firstSequence": FIRST, "count": 2,
                 "healthyStart": "2026-01-01T10:00:00Z", "healthyEnd": "2026-01-01T10:00:00.000000014Z"},
}).encode() + b"\n"


def capture(**overrides):
    row = {"stream": STREAM, "sequence": FIRST, "eventID": "01234567-89ab-8cde-8fed-0123456789ab",
           "digest": "2" * 64, "nativeSHA256": "3" * 64, "startedAt": START, "completedAt": END, "elapsedNs": 8}
    return json.dumps({**row, **overrides}).encode() + b"\n"


class ProjectAppendEvidenceTest(unittest.TestCase):
    def test_exact_nanosecond_and_missing_population(self):
        header, rows, missing = project(PLAN, io.BytesIO(capture()), 3)
        self.assertEqual(header["planDigest"], "sha256:" + hashlib.sha256(PLAN).hexdigest())
        self.assertEqual(missing, 1)
        row, = rows
        self.assertEqual(row["sequence"], FIRST)
        self.assertEqual(row["appendedAt"], END)
        self.assertEqual(set(row), {"sequence", "eventID", "digest", "nativeSHA256", "appendedAt"})

    def test_rejects_bad_rows_without_changing_population(self):
        for raw in (
            capture(elapsedNs=9),  # Monotonic width exceeds the budget even though wall time fits.
            capture(startedAt="2026-01-01T10:00:00.000000002Z"),  # The entire bracket must fit.
            capture(completedAt="2026-01-01T10:00:00.000000002Z"),
            capture(completedAt="2026-01-01T10:00:00.00000001\u0661Z"),
            capture(sequence=FIRST + 2), capture(stream={**STREAM, "Epoch": 2}),
            capture() + capture(), capture()[:-1],
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                project(PLAN, io.BytesIO(raw), 3)

    def test_requires_exact_stream_types_before_projection(self):
        for overrides in ({"Epoch": True}, {"Epoch": 1.0}, {"Epoch": 0}, {"Epoch": 2**64},
                          {"TenantID": False}, {"NodeUID": "invalid node"}, {"extra": "owner"}):
            stream = {**STREAM, **overrides}
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    project(PLAN, io.BytesIO(capture(stream=stream)), 3)
                plan = json.loads(PLAN)
                plan["delivery"]["stream"] = stream
                with self.assertRaises(ValueError):
                    project(json.dumps(plan).encode(), io.BytesIO(), 3)

    def test_failed_publication_leaves_destination_available_for_retry(self):
        header, rows, _ = project(PLAN, io.BytesIO(capture()), 3)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "appends.ndjson"
            with patch("scripts.project_append_evidence.os.fsync", side_effect=OSError), self.assertRaises(OSError):
                publish(path, header, rows)
            self.assertEqual(list(Path(tmp).iterdir()), [])
            publish(path, header, rows)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                publish(path, header, [])
            self.assertEqual(path.read_bytes(), original)

    def test_cli_writes_new_private_trace_and_reports_omission(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan, raw, output = (Path(tmp) / name for name in ("plan.json", "capture.ndjson", "appends.ndjson"))
            plan.write_bytes(PLAN)
            raw.write_bytes(capture(elapsedNs=9))
            command = [sys.executable, "-B", ROOT / "scripts/project_append_evidence.py",
                       plan, raw, output, "--clock-error-ns", "3"]
            rejected = subprocess.run(command, capture_output=True)
            self.assertEqual(rejected.returncode, 2)
            self.assertFalse(output.exists())
            raw.write_bytes(capture())
            accepted = subprocess.run(command, capture_output=True, check=True)
            self.assertIn(b"1 planned sequences lack append timing", accepted.stderr)
            self.assertEqual(len(output.read_bytes().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
