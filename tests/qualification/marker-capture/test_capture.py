"""Local synthetic acquisition checks. No Kubernetes or container runtime access."""

import copy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import capture


MARKER = {"Node": "lab-worker", "Namespace": "lab", "Pod": "marker", "Slot": "target",
          "Marker": "vetomesh-0123456789abcdef01234567"}
ENROLLED = {"NodeUID": "fixture-node", "BootID": "fixture-boot", "PodUID": "fixture-pod",
            "ContainerID": "containerd://" + "7" * 64}
EVENT_TIME = "2026-12-06T12:00:00.123456789Z"
EVENT_NS = 1_796_558_400_123_456_789
EVENT = {"process_exec": {"process": {"binary": "/bin/echo", "arguments": MARKER["Marker"],
                                      "pod": {"namespace": "lab", "name": "marker", "uid": "fixture-pod",
                                              "container": {"id": "7" * 64, "name": "target"}}}},
         "node_name": "lab-worker", "time": EVENT_TIME, "node_labels": {"example.invalid/fixture": "synthetic"}}
NODE = {"metadata": {"name": "lab-worker", "uid": "fixture-node", "labels": {"fixture": "synthetic"}},
        "status": {"nodeInfo": {"bootID": "fixture-boot"}}}
POD = {"metadata": {"namespace": "lab", "name": "marker", "uid": "fixture-pod"},
       "spec": {"nodeName": "lab-worker", "containers": [{"name": "target"}]},
       "status": {"phase": "Running", "containerStatuses": [{"name": "target", "state": {"running": {}},
                                                             "containerID": ENROLLED["ContainerID"]}]}}


def frame(event):
    # Use noncanonical whitespace so hashing reserialized JSON would fail the fixture.
    return b" " + json.dumps(event).encode() + b" \n"


def report(raw, event_ns=EVENT_NS):
    before = {"startNs": 1_796_558_400_000_000_000, "finishNs": 1_796_558_400_100_000_000,
              "criStartMs": 1_796_558_400_000, "criFinishMs": 1_796_558_400_025}
    after = {"startNs": 1_796_558_400_400_000_000, "finishNs": 1_796_558_400_700_000_000,
             "criStartMs": 1_796_558_400_401, "criFinishMs": 1_796_558_400_405}
    return capture.report_for(raw, (8, 41, 1_796_558_390, 0, 98), before, event_ns - 1, EVENT_NS + 1,
                              after, EVENT_NS + 1_000_000_000, EVENT_NS - 1_000_000_000, MARKER, ENROLLED)


class CaptureTest(unittest.TestCase):
    def test_scoped_api_token_cannot_select_an_executable_or_different_origin(self):
        cfg = {"apiVersion": "v1", "kind": "Config", "current-context": "lab",
               "contexts": [{"name": "lab", "context": {"cluster": "c", "user": "u"}}],
               "clusters": [{"name": "c", "cluster": {"server": "https://local.invalid", "certificate-authority-data": "Y2E="}}],
               "users": [{"name": "u", "user": {"token": "test-token"}}]}
        def verify(current):
            capture.check_kubeconfig(json.dumps(current).encode(), "lab", "https://local.invalid",
                                     capture.hashlib.sha256(b"ca").hexdigest())
        verify(cfg)
        for field in ("exec", "tokenFile", "auth-provider"):
            altered = copy.deepcopy(cfg)
            altered["users"][0]["user"][field] = {}
            with self.assertRaises(ValueError):
                verify(altered)
        cfg["clusters"][0]["cluster"]["server"] = "https://other.invalid"
        with self.assertRaises(ValueError):
            verify(cfg)

    @unittest.skipUnless(sys.platform == "linux", "Linux subprocess pipes required")
    def test_subprocess_output_limit(self):
        with self.assertRaisesRegex(ValueError, "exceeded bounds"):
            capture.run([sys.executable, "-c", "print('x' * 8192)"], time.monotonic() + 2, "CRI sample")

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "root and distinct UID required")
    def test_published_report_is_read_only_for_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chown(tmp, 0, 65534)
            os.chmod(tmp, 0o750)
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                capture.publish(directory, "report", {"ok": True}, 65534)
            finally:
                os.close(directory)
            file = Path(tmp) / "report"
            child = os.fork()
            if child == 0:
                try:
                    os.setgroups([])
                    os.setgid(65534)
                    os.setuid(65534)
                    if json.loads(file.read_bytes()) != {"ok": True}:
                        os._exit(2)
                    try:
                        file.write_bytes(b"changed")
                    except PermissionError:
                        os._exit(0)
                finally:
                    os._exit(1)
            self.assertEqual(os.waitpid(child, 0)[1], 0)

    def test_exact_framing_keeps_label_values_outside_the_report(self):
        proof = report(frame(EVENT))
        self.assertEqual(proof["source"], {
            "marker": MARKER["Marker"], "nodeUID": "fixture-node", "bootID": "fixture-boot",
            "podUID": "fixture-pod", "containerID": ENROLLED["ContainerID"], "device": 8, "inode": 41,
            "birthSecond": 1_796_558_390, "birthNano": 0, "start": 98, "end": 507,
            "nativeSHA256": "44c515e8bca3a949271ecbdaaaec6dfd51d361040070f7c33711d7f08384d927",
        })
        self.assertEqual(proof["eventUTC"], EVENT_TIME)
        self.assertNotIn("synthetic", json.dumps(proof))

    def test_rejects_missing_and_invalid_labels_unapproved_fields_and_stale_event(self):
        for field in (None, {}, {"fixture": None}, {"fixture": "a" * 64}, {"fixture": "\ud800"}):
            with self.subTest(field=field):
                attempt = dict(EVENT, node_labels=field)
                with self.assertRaises((ValueError, UnicodeError)):
                    report(frame(attempt))
        with self.assertRaises(ValueError):
            report(frame(EVENT).replace(b'"node_name"', b'"node_name":"other", "node_name"'))
        with self.assertRaises(ValueError):
            report(frame(dict(EVENT, secret="unexpected")))
        with self.assertRaises(ValueError):
            report(frame(EVENT), EVENT_NS + 2)

    def test_changed_boot_pod_or_container_fails(self):
        capture.check_kubernetes(NODE, POD, MARKER, ENROLLED)
        node, pod = copy.deepcopy(NODE), copy.deepcopy(POD)
        node["status"]["nodeInfo"]["bootID"] = "new-boot"
        pod["status"]["containerStatuses"][0]["containerID"] = "replacement"
        with self.assertRaises(ValueError):
            capture.check_kubernetes(node, POD, MARKER, ENROLLED)
        with self.assertRaises(ValueError):
            capture.check_kubernetes(NODE, pod, MARKER, ENROLLED)

    @unittest.skipUnless(sys.platform == "linux", "Linux statx and renameat2 required")
    def test_shares_same_live_file_and_publishes_once_at_mode_0640(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export = root / "events.jsonl"
            old = frame(EVENT)
            export.write_bytes(old)
            with export.open("rb") as reader, export.open("ab", buffering=0) as writer:
                identity, cut = capture.file_identity(reader.fileno())
                self.assertEqual((identity[0], identity[1], cut), (export.stat().st_dev, export.stat().st_ino, len(old)))
                writer.write(b"noise\n" + frame(EVENT))
                raw, offset = capture.read_marker(reader, cut, identity, MARKER["Marker"].encode(), time.monotonic() + 1)
                self.assertEqual((raw, offset), (frame(EVENT), len(old) + 6))
                self.assertEqual(os.pread(reader.fileno(), len(raw), offset), raw)
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                proof = report(raw)
                capture.publish(fd, "capture.json", proof, os.getegid())
                with self.assertRaises(OSError):
                    capture.publish(fd, "capture.json", {"replacement": True}, os.getegid())
                result = root / "capture.json"
                self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o640)
                self.assertEqual(result.stat().st_uid, os.geteuid())
                self.assertEqual(result.stat().st_nlink, 1)
                self.assertEqual(json.loads(result.read_bytes()), proof)
                self.assertEqual(sorted(os.listdir(root)), ["capture.json", "events.jsonl"])
            finally:
                os.close(fd)

    @unittest.skipUnless(sys.platform == "linux", "Linux export checks required")
    def test_refuses_symlink_and_in_place_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "events.jsonl"
            export.write_bytes(b"existing\n")
            link = export.with_suffix(".link")
            link.symlink_to(export)
            with self.assertRaises(OSError):
                capture.trusted_open(str(link), os.geteuid())
            with export.open("rb") as reader:
                identity, cut = capture.file_identity(reader.fileno())
                export.write_bytes(b"")
                with self.assertRaisesRegex(ValueError, "truncated"):
                    capture.read_marker(reader, cut, identity, MARKER["Marker"].encode(), time.monotonic() + 1)

    def test_sampling_checks_scope_before_reading_kubernetes(self):
        with patch.object(capture, "run", side_effect=[b"", json.dumps(NODE).encode(), json.dumps(POD).encode()]) as run:
            capture.sample(["kubectl"], ["scoped-reader"], b"{}", MARKER, ENROLLED, time.monotonic() + 1)
        self.assertEqual([x.args[0] for x in run.call_args_list], [
            ["scoped-reader"], ["kubectl", "get", "node", "lab-worker", "-o", "json"],
            ["kubectl", "-n", "lab", "get", "pod", "marker", "-o", "json"],
        ])


if __name__ == "__main__":
    unittest.main()
