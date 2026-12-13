"""Verify pinned local skill snapshots. Never execute vendored skill scripts.

Hashes confirm equality with the reviewed manifests. They do not authenticate
an upstream commit independently; provenance changes require source review.
"""

import hashlib
import os
import re
import sys
from datetime import date, datetime
from pathlib import Path, PurePosixPath

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import yaml

from scripts.checklib import cli, read_json, require

MANIFEST_KEYS = {"schema_version", "repository", "revision", "revision_date", "retrieved_date",
                 "license", "license_paths", "selected_skills", "files"}
FILE_KEYS = {"local_path", "upstream_path", "git_blob_sha1", "sha256", "size", "mode"}


def relative_path(value):
    require(isinstance(value, str) and value and "\\" not in value, "invalid manifest path")
    path = PurePosixPath(value)
    require(not path.is_absolute() and all(part not in ("", ".", "..") for part in value.split("/")),
            f"unsafe manifest path: {value}")
    return path


def regular_file(root, value):
    relative = relative_path(value)
    path = root.joinpath(*relative.parts)
    for candidate in (path, *path.parents):
        if candidate == root:
            break
        require(not candidate.is_symlink(), f"symlink in manifest path: {value}")
    require(path.is_file() and path.resolve().is_relative_to(root.resolve()),
            f"missing or unsafe manifest file: {value}")
    return path


def tree_files(directory, root):
    require(directory.is_dir() and not directory.is_symlink(), f"missing or unsafe directory: {directory}")
    files = set()
    for path in directory.rglob("*"):
        require(not path.is_symlink(), f"unexpected symlink: {path.relative_to(root)}")
        if path.is_file():
            files.add(path.relative_to(root).as_posix())
    return files


def verify(root):
    base = root / "third_party/skills"
    source_dirs = sorted(path for path in base.iterdir() if path.is_dir())
    require(bool(source_dirs), "no skill manifests")
    expected_files = set()
    skills = {}
    count = 0
    for source in source_dirs:
        require(not source.is_symlink(), f"unsafe source directory: {source.name}")
        manifest_path = regular_file(root, f"third_party/skills/{source.name}/manifest.json")
        manifest = read_json(manifest_path)
        require(set(manifest) == MANIFEST_KEYS and manifest["schema_version"] == 1,
                f"unsupported manifest format: {source.name}")
        require(re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", manifest["repository"]),
                f"invalid repository URL: {source.name}")
        require(re.fullmatch(r"[0-9a-f]{40}", manifest["revision"]), f"unpinned revision: {source.name}")
        revision_date = datetime.fromisoformat(manifest["revision_date"].replace("Z", "+00:00"))
        require(revision_date.tzinfo is not None, f"revision date needs timezone: {source.name}")
        require(revision_date.date() <= date.fromisoformat(manifest["retrieved_date"]),
                f"retrieval predates revision: {source.name}")
        require(isinstance(manifest["license"], str) and manifest["license"].strip(), f"missing license: {source.name}")
        require(bool(manifest["selected_skills"]), f"no selected skills: {source.name}")
        source_skills = {}
        for skill in manifest["selected_skills"]:
            require(set(skill) == {"name", "upstream_path", "local_path"}, "unsupported skill entry")
            name = skill["name"]
            require(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name), f"invalid skill name: {name}")
            require(name not in skills, f"duplicate skill: {name}")
            require(skill["local_path"] == f".agents/skills/{name}", f"invalid skill path: {name}")
            relative_path(skill["upstream_path"])
            skills[name] = skill
            source_skills[name] = skill
        source_files = set()
        for entry in manifest["files"]:
            require(set(entry) == FILE_KEYS, f"unsupported file entry: {source.name}")
            local = entry["local_path"]
            relative_path(local)
            relative_path(entry["upstream_path"])
            require(local not in expected_files, f"duplicate manifest path: {local}")
            owner = next((skill for skill in source_skills.values()
                          if local.startswith(skill["local_path"] + "/")), None)
            if owner:
                suffix = local[len(owner["local_path"]):]
                require(entry["upstream_path"] == owner["upstream_path"] + suffix,
                        f"inconsistent upstream path: {local}")
            else:
                require(local.startswith(f"third_party/skills/{source.name}/"),
                        f"manifest path outside selected skills/source: {local}")
                require(Path(local).name not in ("manifest.json", "NOTES.md"),
                        f"generated file must not be upstream evidence: {local}")
            path = regular_file(root, local)
            data = path.read_bytes()
            require(type(entry["size"]) is int and len(data) == entry["size"], f"size mismatch: {local}")
            require(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), f"invalid sha256: {local}")
            require(hashlib.sha256(data).hexdigest() == entry["sha256"], f"sha256 hash mismatch: {local}")
            blob = b"blob " + str(len(data)).encode("ascii") + b"\0" + data
            require(re.fullmatch(r"[0-9a-f]{40}", entry["git_blob_sha1"]), f"invalid blob SHA: {local}")
            require(hashlib.sha1(blob, usedforsecurity=False).hexdigest() == entry["git_blob_sha1"],
                    f"Git blob hash mismatch: {local}")
            mode = "100755" if path.stat().st_mode & 0o111 else "100644"
            require(entry["mode"] in ("100644", "100755") and mode == entry["mode"], f"mode mismatch: {local}")
            expected_files.add(local)
            source_files.add(local)
            count += 1
        require(bool(manifest["license_paths"]) and set(manifest["license_paths"]) <= source_files,
                f"license files missing from manifest: {source.name}")
        for local in manifest["license_paths"]:
            require(regular_file(root, local).stat().st_size > 0, f"empty license: {local}")
        for name, skill in source_skills.items():
            local = skill["local_path"] + "/SKILL.md"
            require(local in source_files, f"SKILL.md missing from manifest: {name}")
            text = regular_file(root, local).read_text(encoding="utf-8")
            match = re.match(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", text, re.DOTALL)
            require(match is not None, f"missing skill frontmatter: {name}")
            frontmatter = yaml.safe_load(match[1])
            require(isinstance(frontmatter, dict) and frontmatter.get("name") == name
                    and isinstance(frontmatter.get("description"), str) and frontmatter["description"].strip(),
                    f"invalid skill frontmatter: {name}")
        actual_source = tree_files(source, root)
        generated = {f"third_party/skills/{source.name}/manifest.json", f"third_party/skills/{source.name}/NOTES.md"}
        expected_source = {path for path in source_files if path.startswith(f"third_party/skills/{source.name}/")}
        require(actual_source - generated == expected_source, f"unmanifested source file set: {source.name}")
    actual_skills = tree_files(root / ".agents/skills", root) - {".agents/skills/README.md"}
    expected_skills = {path for path in expected_files if path.startswith(".agents/skills/")}
    require(actual_skills == expected_skills,
            f"unmanifested skill file set: missing={sorted(expected_skills - actual_skills)}, extra={sorted(actual_skills - expected_skills)}")
    aliases = root / ".claude/skills"
    require(aliases.is_dir() and not aliases.is_symlink(), "missing canonical skill aliases directory")
    require({path.name for path in aliases.iterdir()} == set(skills), "skill alias names do not match selected skills")
    for name, skill in skills.items():
        alias = aliases / name
        require(alias.is_symlink() and os.readlink(alias) == f"../../{skill['local_path']}"
                and alias.resolve() == (root / skill["local_path"]).resolve(), f"unsafe skill alias: {name}")
    return {"scope": "vendored_skill_integrity", "sources": len(source_dirs), "skills": len(skills),
            "files": count, "skill_scripts_executed": False}


if __name__ == "__main__":
    raise SystemExit(cli(verify, "Check skill manifests, exact file bytes/modes, licenses and aliases (read-only)."))
