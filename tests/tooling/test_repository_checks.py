"""Verify failures with controlled files, without executing imported skills."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from scripts.checklib import ROOT, CheckFailure


class ContractCommandTests(unittest.TestCase):
    def test_optimized_python_still_rejects_an_invalid_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "docs/spec", root / "docs/spec")
            fixture = root / "docs/spec/contracts/scenario.example.yaml"
            text = fixture.read_text(encoding="utf-8")
            fixture.write_text(text.replace("enabled: false", "enabled: true"), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", "-O", str(ROOT / "scripts/verify_contracts.py"), "--root", str(root)],
                cwd=directory, text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("invalid disabled example", result.stderr)

    def test_checker_runs_from_another_directory_without_writes(self):
        paths = sorted((ROOT / "docs/spec").rglob("*"))
        before = {path: path.read_bytes() for path in paths if path.is_file()}
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/verify_contracts.py")],
                cwd=directory, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertEqual(paths, sorted((ROOT / "docs/spec").rglob("*")))
        self.assertFalse(json.loads(result.stdout)["runtime_tests_executed"])


class SkillIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.skill = self.root / ".agents/skills/example/SKILL.md"
        self.skill.parent.mkdir(parents=True)
        self.skill.write_text("---\nname: example\ndescription: An example skill.\n---\n\nExample.\n", encoding="utf-8")
        self.skill.chmod(0o644)
        source = self.root / "third_party/skills/example"
        source.mkdir(parents=True)
        license_path = source / "LICENSE"
        license_path.write_text("Example license\n", encoding="utf-8")
        license_path.chmod(0o644)
        self.manifest_path = source / "manifest.json"
        self.manifest = {
            "schema_version": 1, "repository": "https://github.com/example/skills",
            "revision": "1" * 40, "revision_date": "2026-01-01T00:00:00Z",
            "retrieved_date": "2026-01-02", "license": "MIT",
            "license_paths": ["third_party/skills/example/LICENSE"],
            "selected_skills": [{"name": "example", "upstream_path": "skills/example",
                                 "local_path": ".agents/skills/example"}],
            "files": [],
        }
        for path, upstream in ((self.skill, "skills/example/SKILL.md"), (license_path, "LICENSE")):
            data = path.read_bytes()
            self.manifest["files"].append({
                "local_path": path.relative_to(self.root).as_posix(), "upstream_path": upstream,
                "sha256": hashlib.sha256(data).hexdigest(),
                "git_blob_sha1": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
                "size": len(data), "mode": "100644",
            })
        self.write_manifest()
        aliases = self.root / ".claude/skills"
        aliases.mkdir(parents=True)
        (aliases / "example").symlink_to("../../.agents/skills/example", target_is_directory=True)

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def verify(self):
        from scripts.verify_skills import verify
        return verify(self.root)

    def test_accepts_unchanged_files_and_safe_aliases(self):
        self.assertEqual(self.verify()["skills"], 1)

    def test_rejects_changed_content(self):
        self.skill.write_text(self.skill.read_text() + "changed\n", encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "size|hash"):
            self.verify()

    def test_rejects_unmanifested_skill_file(self):
        (self.skill.parent / "surprise.py").write_text("print('unexpected')\n", encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "unmanifested|file set"):
            self.verify()

    def test_rejects_path_escape(self):
        self.manifest["files"][0]["local_path"] = "../outside"
        self.write_manifest()
        with self.assertRaisesRegex(CheckFailure, "path"):
            self.verify()

    def test_rejects_executable_mode_drift(self):
        self.skill.chmod(0o755)
        with self.assertRaisesRegex(CheckFailure, "mode"):
            self.verify()

    def test_rejects_missing_license(self):
        (self.root / "third_party/skills/example/LICENSE").unlink()
        with self.assertRaises((CheckFailure, OSError)):
            self.verify()

    def test_rejects_alias_outside_canonical_skills(self):
        alias = self.root / ".claude/skills/example"
        alias.unlink()
        alias.symlink_to("../../../outside", target_is_directory=True)
        with self.assertRaisesRegex(CheckFailure, "alias"):
            self.verify()


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        shutil.copytree(ROOT / "docs", self.root / "docs")
        shutil.copyfile(ROOT / "AGENTS.md", self.root / "AGENTS.md")

    def verify(self):
        from scripts.verify_spec import verify
        return verify(self.root)

    def test_accepts_consistent_design_catalog(self):
        self.assertEqual(self.verify()["cases"], 22)

    def test_rejects_unearned_protection_claim(self):
        path = self.root / "docs/spec/coverage.json"
        value = json.loads(path.read_text())
        value["cases"][0]["protectionClaim"] = "PROTECTED"
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "protection|untested"):
            self.verify()

    def test_rejects_boundary_changed_in_only_one_format(self):
        path = self.root / "docs/spec/coverage.json"
        value = json.loads(path.read_text())
        value["cases"][0]["protectedBoundary"] = "Changed boundary, absent from Markdown."
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "boundary|Markdown"):
            self.verify()

    def test_rejects_unknown_source(self):
        path = self.root / "docs/spec/coverage.json"
        value = json.loads(path.read_text())
        value["cases"][0]["sourceIds"] = ["S999"]
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "source"):
            self.verify()

    def test_rejects_markdown_evidence_drift(self):
        path = self.root / "docs/spec/COVERAGE.md"
        original = path.read_text(encoding="utf-8")
        mutations = (
            ("DESIGN_ONLY for sources", "DOCUMENTED_MECHANISM for sources"),
            ("DESIGN_ONLY for our proposal", "PUBLIC_POC for our proposal"),
            ("UNTESTED locally.", "PASSED locally."),
        )
        for before, after in mutations:
            with self.subTest(after=after):
                path.write_text(original.replace(before, after, 1), encoding="utf-8")
                with self.assertRaisesRegex(CheckFailure, "evidence"):
                    self.verify()


if __name__ == "__main__":
    unittest.main()
