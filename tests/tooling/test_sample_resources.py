import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest

from scripts import sample_resources as sampler


@unittest.skipUnless(sys.platform == "linux", "requires Linux proc directory handles")
class ResourceSamples(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fixture()

    def fixture(self):
        self.proc = self.root / "proc"
        self.group = self.root / "cgroups"
        self.proc.joinpath("sys/kernel/random").mkdir(parents=True)
        self.boot = "57384281-d132-408c-a093-15a5b7232ce3"
        self.proc.joinpath("sys/kernel/random/boot_id").write_text(self.boot)
        self.cg = self.group / "sensors"
        self.cg.mkdir(parents=True)
        self.group.joinpath("cgroup.controllers").write_text("cpu memory")
        self.cg.joinpath("memory.stat").write_text("anon 999\nfile 777\n")
        self.proc.joinpath("12/fdinfo").mkdir(parents=True)
        self.proc.joinpath("12/exe").write_bytes(b"fixture executable")
        exe = self.proc.joinpath("12/exe").stat()
        self.proc.joinpath("12/status").write_text("Tgid:\t12\n")
        self.proc.joinpath("12/cgroup").write_text("0::/sensors\n")
        self.proc.joinpath("12/smaps_rollup").write_text("Rss: 7 kB\n")
        self.proc.joinpath("12/fdinfo/3").write_text("map_type:\t2\nmap_id:\t42\nmemlock:\t5000\n")
        self.stat(10, 5)
        self.profile = b"fixture profile"
        self.e = {"version": 1, "run_id": "test-run", "boot_id": self.boot,
                  "profile_sha256": hashlib.sha256(self.profile).hexdigest(),
                  "processes": [{"pid": 12, "start_ticks": 123, "cgroup": "/sensors",
                                 "exe_device": exe.st_dev, "exe_inode": exe.st_ino}],
                  "cgroups": [{"path": "/sensors", "device": self.cg.stat().st_dev, "inode": self.cg.stat().st_ino,
                               "measure_file_cache": True}],
                  "bpf_maps": [{"pid": 12, "fd": 3, "map_id": 42}]}

    def stat(self, user, system, start=123):
        fields = ["S"] + ["0"] * 21
        fields[11], fields[12], fields[19] = map(str, (user, system, start))
        self.proc.joinpath("12/stat").write_text("12 (a ) proc) " + " ".join(fields) + "\n")

    def capture(self, hook=lambda: None):
        clock = iter([100, 110, 1100, 1110, 2100, 2110, 3100, 3110])
        return sampler.capture(self.e, 4, 1000, proc=self.proc, cgroups=self.group,
                               now=lambda: next(clock), sleep=lambda _: hook(), ticks=100)

    def test_scoped_gauges_and_counter_bounds(self):
        raw = self.capture(lambda: self.stat(13, 7))
        self.assertEqual(raw["samples"][0]["process"], [[10, 5, 7168]])
        report = sampler.summarize(self.e, raw)
        self.assertFalse(any(key.startswith("combined_io_") for key in report))
        self.assertEqual(report["max_sampled_combined_rss_bytes"], 7168)
        self.assertEqual(report["max_sampled_cgroup_file_bytes"], 777)
        self.assertEqual(report["max_sampled_bpf_map_memlock_bytes"], 5000)
        self.assertEqual(report["cpu_ticks_delta"], 5)
        self.assertEqual(report["elapsed_lower_ns"], 2990)
        self.assertEqual(report["elapsed_upper_ns"], 3010)
        self.e["bpf_maps"] = []
        self.e["cgroups"][0]["measure_file_cache"] = False
        report = sampler.summarize(self.e, self.capture())
        self.assertNotIn("max_sampled_bpf_map_memlock_bytes", report)
        self.assertNotIn("max_sampled_cgroup_file_bytes", report)
        self.assertEqual(report["cpu_ticks_delta"], 0)

    def test_enrolled_process_io(self):
        self.e["processes"][0]["measure_io"] = True
        path = self.proc / "12/io"
        path.write_text("rchar: 17\nread_bytes: 3\nwrite_bytes: 9\ncancelled_write_bytes: 1\n")
        raw = self.capture(lambda: path.write_text("read_bytes: 13\nwrite_bytes: 11\ncancelled_write_bytes: 5\n"))
        self.assertEqual(raw["samples"][0]["process"], [[10, 5, 7168, 3, 9, 1]])
        report = sampler.summarize(self.e, raw)
        self.assertEqual(report["combined_io_read_bytes_delta"], 10)
        self.assertEqual(report["combined_io_write_bytes_delta"], 2)
        self.assertEqual(report["combined_io_cancelled_write_bytes_delta"], 4)

    def test_io_requires_explicit_boolean_enrollment(self):
        process = self.e["processes"][0]
        process["measure_io"] = False
        raw = self.capture()
        self.assertNotIn("combined_io_read_bytes_delta", sampler.summarize(self.e, raw))
        for value in (0, 1, None, "false"):
            process["measure_io"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                sampler.enrollment(self.e)

    def test_io_capture_rejects_missing_ambiguous_invalid_or_decreasing_counts(self):
        self.e["processes"][0]["measure_io"] = True
        path = self.proc / "12/io"
        with self.assertRaises(FileNotFoundError):
            self.capture()
        valid = "read_bytes: 10\nwrite_bytes: 20\ncancelled_write_bytes: 5\n"
        for changed in (valid.split("cancelled")[0], valid + "write_bytes: invalid\n", valid + "read_bytes:1\n",
                        valid.replace("10", "-1"), valid.replace("10", str(2**64)),
                        valid.replace("10", "9").replace("20", "100")):
            path.write_text(valid)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.capture(lambda: path.write_text(changed))

    def test_io_window_sums_only_enrolled_processes_and_inner_deltas(self):
        raw = self.capture()
        self.e["processes"].extend(dict(self.e["processes"][0], pid=pid, measure_io=True) for pid in (13, 14))
        first = [[0, 0, 0], [9, 20, 1], [10, 25, 4], [99, 99, 99]]
        second = [[0, 0, 0], [7, 12, 4], [16, 20, 8], [99, 99, 99]]
        for row, a, b in zip(raw["samples"], first, second, strict=True):
            row["process"].extend([[0, 0, 500, *a], [0, 0, 600, *b]])
        window = {"runner_boot_id": self.boot, "run_id": "test-run", "profile_sha256": self.e["profile_sha256"],
                  "capture_complete": True, "sample_start_ns": 200, "sample_end_ns": 3000}
        report = sampler.summarize(self.e, raw, window)
        self.assertEqual(report["combined_io_read_bytes_delta"], 10)
        self.assertEqual(report["combined_io_write_bytes_delta"], 13)
        self.assertEqual(report["combined_io_cancelled_write_bytes_delta"], 7)
        for invalid in ([], [99, 99], [99, 99, 99, 99], [True, 99, 99], [99, 2**64, 99],
                        [99, 99, -1], [99, 24, 99], [99, 99, 3]):
            raw["samples"][-1]["process"][1][3:] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                sampler.summarize(self.e, raw, window)
        raw["samples"][-1]["process"][1][3:] = [99, 99, 99]
        raw["samples"][0]["process"][0].extend([0, 0, 0])
        with self.assertRaises(ValueError):
            sampler.summarize(self.e, raw, window)

    def test_reject_replacement_and_rollback(self):
        for name, change in (
            ("process", lambda: self.stat(11, 6, 124)),
            ("user counter", lambda: self.stat(9, 8)),
            ("boot", lambda: self.proc.joinpath("sys/kernel/random/boot_id").write_text("rebooted")),
            ("cgroup membership", lambda: self.proc.joinpath("12/cgroup").write_text("0::/other\n")),
            ("changed executable", lambda: self.proc.joinpath("12/status").replace(self.proc.joinpath("12/exe"))),
            ("thread", lambda: self.proc.joinpath("12/status").write_text("Tgid:\t999\n")),
            ("cgroup directory", lambda: self.cg.rename(self.cg.with_name("old"))),
            ("map", lambda: self.proc.joinpath("12/fdinfo/3").write_text("map_type: 2\nmap_id: 43\nmemlock: 5000")),
            ("missing RSS", lambda: self.proc.joinpath("12/smaps_rollup").write_text("Pss: 7 kB")),
        ):
            with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                self.capture(change)
            shutil.rmtree(self.proc)
            shutil.rmtree(self.group)
            self.fixture()

    def test_original_window_requires_enclosing_samples_and_identity(self):
        raw = self.capture()
        w = {"runner_boot_id": self.boot, "run_id": "test-run", "profile_sha256": self.e["profile_sha256"],
             "capture_complete": True, "sample_start_ns": 200, "sample_end_ns": 3000, "window": 2}
        report = sampler.summarize(self.e, raw, w)
        self.assertEqual(report["samples"], 2)
        for change in ({"sample_start_ns": 50}, {"sample_end_ns": 4000}, {"runner_boot_id": "foreign"},
                       {"run_id": "other"}, {"profile_sha256": "0"*64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                sampler.summarize(self.e, raw, w | change)

    def test_enrolled_gauges_require_unambiguous_values(self):
        for text in ("map_type: 2\nmap_id: 42\n", "map_type: 2\nmap_id: 42\nmemlock: 21\nmemlock: invalid\n"):
            self.proc.joinpath("12/fdinfo/3").write_text(text)
            with self.assertRaises(ValueError):
                self.capture()
        self.e["bpf_maps"] = []
        self.cg.joinpath("memory.stat").write_text("anon 20\n")
        with self.assertRaises(ValueError):
            self.capture()

    def test_partial_sweeps_and_enrollment_aliases_fail(self):
        raw = self.capture()
        raw["samples"][2]["process"] = []
        with self.assertRaises(ValueError):
            sampler.summarize(self.e, raw)
        raw = self.capture()
        raw["samples"][2]["begin_ns"] += 3000
        with self.assertRaises(ValueError):
            sampler.summarize(self.e, raw)
        self.e["bpf_maps"] *= 2
        with self.assertRaises(ValueError):
            sampler.enrollment(self.e)

    def test_combined_peak_uses_each_sweep(self):
        from copy import deepcopy
        raw = self.capture()
        self.e["processes"].append(dict(self.e["processes"][0], pid=13))
        for index, row in enumerate(raw["samples"]):
            extra = deepcopy(row["process"][0])
            row["process"][0][2], extra[2] = ((1000, 1) if index % 2 else (1, 2000))
            row["process"].append(extra)
        self.assertEqual(sampler.summarize(self.e, raw)["max_sampled_combined_rss_bytes"], 2001)


# The child enrolls its own identity, then execs the normal CLI with unchanged
# PID and start ticks. No access to another process's smaps is needed.
SELF_CHECK = """
import hashlib, json, os, sys
from pathlib import Path
out, cli = map(Path, sys.argv[1:])
proc = Path('/proc/self')
pid = os.getpid()
exe = (proc/"exe").stat()
start = int((proc/'stat').read_bytes().rpartition(b') ')[2].split()[19])
group, = [l[3:] for l in (proc/'cgroup').read_text().splitlines() if l.startswith('0::')]
cg = Path('/sys/fs/cgroup') / group.lstrip('/')
st = cg.stat()
profile = b'sampler process control'
(out/'profile').write_bytes(profile)
e = {"version":1,"run_id":"local-control","boot_id":Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
     "profile_sha256":hashlib.sha256(profile).hexdigest(),
     "processes":[{"pid":pid,"start_ticks":start,"cgroup":group,"exe_device":exe.st_dev,"exe_inode":exe.st_ino}],
     "cgroups":[{"path":group,"device":st.st_dev,"inode":st.st_ino,"measure_file_cache":(cg/'memory.stat').is_file()}],
     "bpf_maps":[]}
if (proc/'io').is_file():
    e["processes"][0]["measure_io"] = True
raw = json.dumps(e).encode()
(out/'cohort').write_bytes(raw)
os.execv(sys.executable,[sys.executable,'-B',str(cli),'capture',str(out/'cohort'),str(out/'profile'),str(out/'raw'),
                         '--enrollment-sha256',hashlib.sha256(raw).hexdigest(),'--samples','4','--interval-ms','50'])
"""


@unittest.skipUnless(sys.platform == "linux" and Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "requires Linux cgroup v2")
class LocalProcessCapture(unittest.TestCase):
    def test_real_cli_and_pinned_window_readback(self):
        group, = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
        if ".." in Path(group).parts or not (Path("/sys/fs/cgroup") / group.lstrip("/")).is_dir():
            self.skipTest("local cgroup namespace does not expose its original path")
        cli = Path(sampler.__file__)
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory)
            capture = subprocess.run([sys.executable, "-B", "-c", SELF_CHECK, directory, str(cli)], capture_output=True)
            self.assertEqual(capture.returncode, 0, capture.stderr.decode())
            report = json.loads(capture.stdout)
            self.assertGreater(report["max_sampled_combined_rss_bytes"], 0)
            self.assertNotIn("max_sampled_bpf_map_memlock_bytes", report)
            path = dest / "raw"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), report["raw_sha256"])
            raw = json.loads(path.read_bytes())["capture"]
            e = json.loads((dest / "cohort").read_bytes())
            windows = [{"run_id": e["run_id"], "window": 1, "runner_boot_id": e["boot_id"], "profile_sha256": e["profile_sha256"],
                        "capture_complete": True, "sample_start_ns": raw["samples"][0]["end_ns"],
                        "sample_end_ns": raw["samples"][-1]["begin_ns"]}]
            wpath = dest / "windows"
            wpath.write_text(json.dumps(windows))
            args = [sys.executable, "-B", str(cli), "window", str(dest / "cohort"), str(dest / "profile"), str(path),
                    "--enrollment-sha256", report["enrollment_sha256"], "--raw-sha256", report["raw_sha256"],
                    "--windows", str(wpath), "--window", "1"]
            selected = subprocess.run(args, capture_output=True)
            self.assertEqual(selected.returncode, 0, selected.stderr.decode())
            result = json.loads(selected.stdout)
            self.assertEqual(result["windows_sha256"], hashlib.sha256(wpath.read_bytes()).hexdigest())
            self.assertEqual(result["samples"], 2)
            if e["processes"][0].get("measure_io"):
                for key in ("combined_io_read_bytes_delta", "combined_io_write_bytes_delta",
                            "combined_io_cancelled_write_bytes_delta"):
                    self.assertGreaterEqual(result[key], 0)
                    self.assertLessEqual(result[key], report[key])
            wrong_pin = args.copy()
            wrong_pin[wrong_pin.index(report["enrollment_sha256"])] = "0"*64
            rejected = subprocess.run(wrong_pin, capture_output=True)
            self.assertEqual((rejected.returncode, rejected.stdout), (2, b""))
            with self.assertRaises(FileExistsError):
                sampler.publish(path, b"replacement")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), report["raw_sha256"])
            path.write_bytes(path.read_bytes() + b" ")
            altered = subprocess.run(args, capture_output=True)
            self.assertEqual(altered.returncode, 2)
            self.assertEqual(altered.stdout, b"")
            self.assertIn(b"digest mismatch", altered.stderr)
