"""Exercise read-only formatting, generation drift and download integrity gates."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from scripts.check_generated import compare_trees
from scripts.check_go import check_format
from scripts.tools.install import install_archives, verified_archive
from scripts.tools.toolchain import (
    BUILD_MODULE, ROOT, ensure_build_boundary, go_environment, pins, verify_go,
)


class GenerationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.actual = self.root / "actual"
        self.expected = self.root / "expected"
        for directory in (self.actual, self.expected):
            directory.mkdir()
            (directory / "contract.pb.go").write_bytes(b"package contract\n")

    def test_equal_bindings_pass(self):
        self.assertEqual(compare_trees(self.actual, self.expected), 1)

    def test_changed_binding_fails_without_repair(self):
        path = self.actual / "contract.pb.go"
        path.write_bytes(b"package stale\n")
        with self.assertRaisesRegex(ValueError, "contract.pb.go"):
            compare_trees(self.actual, self.expected)
        self.assertEqual(path.read_bytes(), b"package stale\n")

    def test_missing_binding_fails_without_creating_it(self):
        path = self.actual / "contract.pb.go"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "contract.pb.go"):
            compare_trees(self.actual, self.expected)
        self.assertFalse(path.exists())

    def test_obsolete_binding_fails_without_deleting_it(self):
        path = self.actual / "obsolete.pb.go"
        path.write_bytes(b"package obsolete\n")
        with self.assertRaisesRegex(ValueError, "obsolete.pb.go"):
            compare_trees(self.actual, self.expected)
        self.assertTrue(path.exists())


class ToolIntegrityTests(unittest.TestCase):
    def test_missing_or_changed_build_boundary_fails_without_repair(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "build/go.mod"
            with self.assertRaisesRegex(ValueError, "missing build/go.mod.*make tools"):
                verify_go(root)
            self.assertFalse(marker.exists())
            marker.parent.mkdir()
            marker.write_bytes(b"incorrect boundary\n")
            with self.assertRaisesRegex(ValueError, "invalid build/go.mod.*make tools"):
                verify_go(root)
            self.assertEqual(marker.read_bytes(), b"incorrect boundary\n")

    def test_install_boundary_repairs_marker_without_removing_cached_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = root / "build/tools/cache"
            cache.parent.mkdir(parents=True)
            cache.write_bytes(b"preserved cache\n")
            marker = root / "build/go.mod"
            marker.write_bytes(b"incorrect boundary\n")
            ensure_build_boundary(root)
            self.assertEqual(marker.read_bytes(), BUILD_MODULE)
            self.assertEqual(cache.read_bytes(), b"preserved cache\n")

    def test_clean_install_excludes_tools_and_review_sources_from_parent_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts/tools").mkdir(parents=True)
            shutil.copyfile(ROOT / "scripts/tools/versions.json", root / "scripts/tools/versions.json")
            (root / "go.mod").write_text(f"module example.com/fixture\n\ngo {pins()['go']['version']}\n")
            (root / "fixture.go").write_text("package fixture\n")
            tools = root / "build/tools"
            tools.mkdir(parents=True)
            for name in ("go", "protoc"):
                archive = pins()[name]["url"].rsplit("/", 1)[1]
                shutil.copyfile(ROOT / "build/tools" / archive, tools / archive)
            review = root / "build/reviews/source"
            review.mkdir(parents=True)
            invalid = review / "old.go"
            invalid.write_text('package old\nimport _ "./missing"\n')
            install_archives(root)
            go = verify_go(root)
            before = (root / "go.mod").read_bytes()
            for arguments in (["list", "./..."], ["mod", "tidy", "-diff"]):
                result = subprocess.run([str(go), *arguments], cwd=root, env=go_environment(root),
                                        text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr[:1000])
                if arguments[0] == "list":
                    self.assertEqual(result.stdout.strip(), "example.com/fixture")
            self.assertEqual((root / "go.mod").read_bytes(), before)
            self.assertEqual(invalid.read_text(), 'package old\nimport _ "./missing"\n')

    def test_rejects_bad_archive_before_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "tool.tar.gz"
            archive.write_bytes(b"modified download")
            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                verified_archive({"url": "https://example.invalid/tool.tar.gz", "sha256": "0" * 64}, root)
            self.assertEqual(list(root.iterdir()), [archive])

    def test_rejects_toolchain_pin_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build/tools").mkdir(parents=True)
            (root / "build/tools/go").symlink_to(ROOT / "build/tools/go", target_is_directory=True)
            (root / "scripts/tools").mkdir(parents=True)
            (root / "scripts/tools/versions.json").write_text(json.dumps({"go": {"version": "0.0.0"}}))
            ensure_build_boundary(root)
            with self.assertRaisesRegex(ValueError, "Go version mismatch"):
                verify_go(root)

    def test_format_drift_fails_without_changing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "example.go"
            source = b"package example\nfunc Value( ) int{return 1}\n"
            path.write_bytes(source)
            with self.assertRaisesRegex(ValueError, "example.go"):
                check_format(root, ROOT / "build/tools/go/bin/go")
            self.assertEqual(path.read_bytes(), source)


if __name__ == "__main__":
    unittest.main()
