"""Regressions for native profile files, without launching agent clients."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.checklib import ROOT, CheckFailure
from scripts.render_agents import render
from scripts.verify_agents import verify


class AgentProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.write("AGENTS.md", "# Project instructions\n")
        self.write("docs/agents/WORKFLOW.md", "# Development workflow\n")
        self.team = {"schema_version": 1, "shared_instructions": "docs/agents/WORKFLOW.md", "roles": []}
        for suffix, kind in (("coordinator", "coordinator"), ("developer", "writer"), ("reviewer", "reviewer")):
            name = f"vetomesh-{suffix}"
            role_file = f".agents/roles/{name}.md"
            self.write(role_file, f'# Role {suffix}\nPreserve literal \\n, """ and Unicode punctuation like an ellipsis ….\n')
            self.team["roles"].append({
                "name": name, "display_name": f"Role {suffix}", "description": f"Project {suffix}.",
                "kind": kind, "role_file": role_file, "skills": ["example"], "optional_skills": ["audit"],
            })
        selected = []
        for name in ("example", "audit"):
            self.write(f".agents/skills/{name}/SKILL.md", f"---\nname: {name}\ndescription: Example.\n---\n\nInstructions.\n")
            selected.append({"name": name, "local_path": f".agents/skills/{name}"})
        # Full manifest integrity belongs to verify_skills and its own fixtures.
        self.write("third_party/skills/example/manifest.json", json.dumps({"selected_skills": selected}))
        self.write_team()
        render(self.root, write=True)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_team(self):
        self.write(".agents/team.json", json.dumps(self.team))

    def snapshot(self):
        result = {}
        for path in self.root.rglob("*"):
            name = path.relative_to(self.root).as_posix()
            if path.is_symlink():
                result[name] = ("symlink", os.readlink(path))
            elif path.is_file():
                result[name] = ("file", path.read_bytes())
            else:
                result[name] = ("directory", None)
        return result

    def test_valid_profiles_and_default_command_do_not_write(self):
        self.team["roles"][1]["description"] = "Unicode: \x7f, \x85, \u2028, \u2029, 🚀."
        self.write_team()
        render(self.root, write=True)
        self.assertEqual(verify(self.root)["roles"], 3)
        before = self.snapshot()
        with tempfile.TemporaryDirectory() as working:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/render_agents.py"), "--root", str(self.root)],
                cwd=working, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["profiles_written"], 0)
        self.assertFalse(report["client_runtime_tests_executed"])
        self.assertEqual(before, self.snapshot())

    def test_rejects_unknown_or_unmanifested_skill_references(self):
        for skill in ("missing", "unmanifested"):
            with self.subTest(skill=skill):
                if skill == "unmanifested":
                    self.write(f".agents/skills/{skill}/SKILL.md", "# Not selected upstream\n")
                self.team["roles"][0]["skills"] = [skill]
                self.write_team()
                with self.assertRaisesRegex(CheckFailure, "unknown vendored skill"):
                    verify(self.root)

    def test_rejects_duplicate_native_keys(self):
        mutations = (
            (".claude/agents/vetomesh-reviewer.md", "---\n", '---\nname: "vetomesh-reviewer"\n'),
            (".codex/agents/vetomesh-reviewer.toml", 'name = "vetomesh-reviewer"\n',
             'name = "vetomesh-reviewer"\nname = "vetomesh-reviewer"\n'),
        )
        for relative, old, new in mutations:
            with self.subTest(relative=relative):
                path = self.root / relative
                original = path.read_text(encoding="utf-8")
                path.write_text(original.replace(old, new, 1), encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify(self.root)
                path.write_text(original, encoding="utf-8")

    def test_rejects_missing_role_or_native_profile(self):
        for relative in (".agents/roles/vetomesh-reviewer.md", ".codex/agents/vetomesh-reviewer.toml",
                         ".claude/agents/vetomesh-reviewer.md"):
            with self.subTest(relative=relative):
                path = self.root / relative
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(CheckFailure, "missing"):
                    verify(self.root)
                path.write_bytes(original)

    def test_unknown_output_stops_all_writes_and_is_preserved(self):
        self.write(".codex/agents/vetomesh-developer.toml", "stale profile\n")
        self.write(".claude/agents/user-owned.md", "# Preserve this profile\n")
        before = self.snapshot()
        with self.assertRaisesRegex(CheckFailure, "unexpected agent profiles"):
            render(self.root, write=True)
        self.assertEqual(before, self.snapshot())

    def test_rejects_source_path_escape_and_symlink(self):
        self.team["shared_instructions"] = "../outside.md"
        self.write_team()
        with self.assertRaisesRegex(CheckFailure, "unsafe agent path"):
            render(self.root, write=True)
        self.team["shared_instructions"] = "docs/agents/WORKFLOW.md"
        self.write_team()
        role = self.root / ".agents/roles/vetomesh-reviewer.md"
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "role.md"
            target.write_bytes(role.read_bytes())
            role.unlink()
            role.symlink_to(target)
            with self.assertRaisesRegex(CheckFailure, "symlink"):
                render(self.root, write=True)

    def test_unsafe_output_links_stop_before_writing_other_profiles(self):
        self.write(".codex/agents/vetomesh-developer.toml", "stale profile\n")
        linked_profile = self.root / ".codex/agents/vetomesh-reviewer.toml"
        original = linked_profile.read_bytes()
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "preserve.txt"
            target.write_bytes(b"USER DATA\n")
            linked_profile.unlink()
            os.link(target, linked_profile)
            before = self.snapshot()
            with self.assertRaisesRegex(CheckFailure, "hardlink"):
                render(self.root, write=True)
            self.assertEqual(before, self.snapshot())
            self.assertEqual(target.read_bytes(), b"USER DATA\n")
            linked_profile.unlink()
        linked_profile.write_bytes(original)
        directory = self.root / ".claude/agents"
        directory.rename(self.root / ".claude/saved-agents")
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside)
            marker = target / "keep.txt"
            marker.write_text("unchanged\n", encoding="utf-8")
            directory.symlink_to(target, target_is_directory=True)
            before = self.snapshot()
            with self.assertRaisesRegex(CheckFailure, "symlink"):
                render(self.root, write=True)
            self.assertEqual(before, self.snapshot())
            self.assertEqual(marker.read_text(encoding="utf-8"), "unchanged\n")
            self.assertEqual({path.name for path in target.iterdir()}, {"keep.txt"})

    def test_rejects_reviewer_and_delegation_permission_expansion(self):
        for index, kind in ((2, "writer"), (1, "coordinator")):
            with self.subTest(role=self.team["roles"][index]["name"]):
                original_kind = self.team["roles"][index]["kind"]
                self.team["roles"][index]["kind"] = kind
                self.write_team()
                with self.assertRaisesRegex(CheckFailure, "role kind"):
                    render(self.root, write=True)
                self.team["roles"][index]["kind"] = original_kind
                self.write_team()
        path = self.root / ".claude/agents/vetomesh-reviewer.md"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("tools: Read, Grep, Glob", "tools: Read, Grep, Glob, Bash"), encoding="utf-8")
        with self.assertRaisesRegex(CheckFailure, "reviewer tool allowlist"):
            verify(self.root)

    def test_rejects_unsupported_native_fields(self):
        for relative, extra in (
            (".codex/agents/vetomesh-reviewer.toml", '\nsandbox_mode = "read-only"\n'),
            (".claude/agents/vetomesh-reviewer.md", "permissionMode: plan\n"),
        ):
            with self.subTest(relative=relative):
                path = self.root / relative
                original = path.read_text(encoding="utf-8")
                changed = original + extra if relative.endswith(".toml") else original.replace("---\n", "---\n" + extra, 1)
                path.write_text(changed, encoding="utf-8")
                with self.assertRaisesRegex(CheckFailure, "profile fields"):
                    verify(self.root)
                path.write_text(original, encoding="utf-8")

    def test_changed_source_requires_explicit_regeneration(self):
        self.write(".agents/roles/vetomesh-developer.md", "# Developer\nNew acceptance criterion.\n")
        original_description = self.team["roles"][2]["description"]
        self.team["roles"][2]["description"] = "Lone surrogate: \ud800"
        self.write_team()
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            render(self.root, write=True)
        self.assertEqual(before, self.snapshot())
        self.team["roles"][2]["description"] = original_description
        self.write_team()
        before = self.snapshot()
        with self.assertRaisesRegex(CheckFailure, "generated agent profile differs"):
            render(self.root)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(render(self.root, write=True)["profiles_written"], 2)
        self.assertEqual(verify(self.root)["profiles"], 6)
        self.assertEqual(render(self.root, write=True)["profiles_written"], 0)


if __name__ == "__main__":
    unittest.main()
