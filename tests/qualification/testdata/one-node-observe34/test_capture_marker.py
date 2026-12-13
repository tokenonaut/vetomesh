"""Verify the optional private handoff using only an inert JSON fixture."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("capture_marker", Path(__file__).with_name("capture-marker.py"))
capture_marker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture_marker)


class SpoolCaptureTest(unittest.TestCase):
    def test_requires_birth_time_mask(self):
        lib = mock.Mock()
        lib.statx.return_value = 0
        with mock.patch.object(capture_marker.ctypes, "CDLL", return_value=lib):
            with self.assertRaisesRegex(ValueError, "birth time unavailable"):
                capture_marker.birth_time(7)

    def test_exact_hash_and_private_report(self):
        marker = "vm34-0123456789abcdef01234567"
        cid = "containerd://" + "a" * 64
        line = (
            ' {"process_exec":{"process":{"binary":"/bin/echo","arguments":'
            f'"{marker}","pod":{{"namespace":"vm34","name":"vm34-observer","uid":"pod",'
            f'"container":{{"id":"{cid}","name":"target"}}}}}}}},"node_name":"vm34-node",'
            '"time":"2026-01-01T10:00:00Z"} \n'
        ).encode()
        identity = ("node", "boot", "pod", "target", cid)
        with tempfile.TemporaryDirectory() as work:
            previous = os.getcwd()
            try:
                os.chdir(work)
                export = Path("filtered.ndjson")
                export.write_bytes(line)
                with export.open("rb") as stream:
                    export.unlink()
                    identity_stat = os.fstat(stream.fileno())
                    birth = capture_marker.birth_time(stream.fileno())
                    self.assertGreater(birth[0], 0)
                    self.assertIn(birth[1], range(1_000_000_000))
                file_identity = (identity_stat.st_dev, identity_stat.st_ino, *birth)
                for bad in (line.replace(b'"binary":', b'"cwd":"/private","binary":', 1),
                            line.replace(b'"binary":', b'"binary":"/bin/cat","binary":', 1)):
                    with self.assertRaises(ValueError):
                        capture_marker.spool_capture(json.loads(bad), bad, marker, identity, {}, (*file_identity, 0, len(bad)))
                    self.assertFalse(Path("spool-capture.json").exists())
                capture_marker.spool_capture(json.loads(line), line, marker, identity, {}, (*file_identity, 0, len(line)))
                report = Path("spool-capture.json")
                self.assertEqual(report.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(report.read_bytes())["source"], {
                    "marker": marker, "nodeUID": "node", "bootID": "boot", "podUID": "pod", "containerID": cid,
                    "device": identity_stat.st_dev, "inode": identity_stat.st_ino,
                    "birthSecond": birth[0], "birthNano": birth[1], "start": 0, "end": len(line),
                    "nativeSHA256": hashlib.sha256(line[:-1]).hexdigest(),
                })
                self.assertEqual([p.name for p in Path.cwd().iterdir()], ["spool-capture.json"])
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
