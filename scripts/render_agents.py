"""Render project-owned native profiles without running either agent client.

The registry owns only the two native agent directories. Unknown files stop
rendering; they are never removed. Vendored skill integrity has its own check.
"""

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path, PurePosixPath

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.checklib import MAX_INPUT_BYTES, ROOT, require, strict_json, strict_yaml

TEAM_FILE = ".agents/team.json"
TEAM_KEYS = {"schema_version", "shared_instructions", "roles"}
ROLE_KEYS = {"name", "display_name", "description", "kind", "role_file", "skills", "optional_skills"}
SKILL_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
ROLE_NAME = re.compile(r"vetomesh-[a-z0-9]+(?:-[a-z0-9]+)*\Z")
CLAUDE_TOOLS = {
    "reviewer": "Read, Grep, Glob",
    "writer": "Read, Grep, Glob, Bash, Write, Edit, WebSearch, WebFetch",
    "coordinator": "Read, Grep, Glob, Bash, Write, Edit, WebSearch, WebFetch, Agent",
}
OUTPUT_DIRS = (".codex/agents", ".claude/agents")


def safe_path(root, value):
    """Resolve an ordinary relative path without following any symlink."""
    require(isinstance(value, str) and value and "\\" not in value, "invalid agent path")
    relative = PurePosixPath(value)
    require(not relative.is_absolute() and all(part not in ("", ".", "..") for part in value.split("/")),
            f"unsafe agent path: {value}")
    path = root
    for index, part in enumerate(relative.parts):
        path = path / part
        require(not path.is_symlink(), f"symlink in agent path: {value}")
        if index < len(relative.parts) - 1 and path.exists():
            require(path.is_dir(), f"non-directory in agent path: {value}")
    require(path.resolve().is_relative_to(root.resolve()), f"agent path leaves repository: {value}")
    return path


def read_text(root, value):
    path = safe_path(root, value)
    require(path.is_file(), f"missing or non-regular agent source: {value}")
    data = path.read_bytes()
    require(len(data) <= MAX_INPUT_BYTES, f"agent file exceeds 1 MiB: {value}")
    text = data.decode("utf-8")
    require(bool(text.strip()), f"empty agent file: {value}")
    return text


def directory_files(root, value, allow_missing=False):
    path = safe_path(root, value)
    if allow_missing and not path.exists():
        return set()
    require(path.is_dir(), f"missing or non-directory agent directory: {value}")
    result = set()
    for entry in path.iterdir():
        require(not entry.is_symlink() and entry.is_file(), f"non-regular agent file: {value}/{entry.name}")
        result.add(entry.name)
    return result


def vendored_skills(root):
    """Read selected skill names; verify_skills owns hashes and provenance."""
    base = safe_path(root, "third_party/skills")
    require(base.is_dir(), "missing vendored skill manifests")
    manifests = sorted(base.glob("*/manifest.json"))
    require(bool(manifests), "no vendored skill manifests")
    names = set()
    for path in manifests:
        relative = path.relative_to(root).as_posix()
        manifest = strict_json(read_text(root, relative))
        require(isinstance(manifest, dict) and isinstance(manifest.get("selected_skills"), list),
                f"invalid selected skills: {relative}")
        for skill in manifest["selected_skills"]:
            require(isinstance(skill, dict), f"invalid selected skill: {relative}")
            name = skill.get("name")
            require(isinstance(name, str) and SKILL_NAME.fullmatch(name), f"invalid selected skill name: {relative}")
            require(name not in names, f"duplicate selected skill: {name}")
            require(skill.get("local_path") == f".agents/skills/{name}", f"invalid selected skill path: {name}")
            read_text(root, f".agents/skills/{name}/SKILL.md")
            names.add(name)
    require(bool(names), "no selected vendored skills")
    return names


def load_team(root):
    team = strict_json(read_text(root, TEAM_FILE))
    require(isinstance(team, dict) and set(team) == TEAM_KEYS
            and type(team["schema_version"]) is int and team["schema_version"] == 1,
            "unsupported agent registry format")
    read_text(root, "AGENTS.md")
    read_text(root, team["shared_instructions"])
    require(isinstance(team["roles"], list) and bool(team["roles"]), "no agent roles")
    known_skills = vendored_skills(root)
    names = set()
    role_files = set()
    bodies = {}
    for role in team["roles"]:
        require(isinstance(role, dict) and set(role) == ROLE_KEYS, "unsupported agent role format")
        name = role["name"]
        require(isinstance(name, str) and ROLE_NAME.fullmatch(name), "invalid agent role name")
        require(name not in names, f"duplicate agent role: {name}")
        names.add(name)
        for field in ("display_name", "description"):
            require(isinstance(role[field], str) and role[field].strip(), f"missing {field}: {name}")
        require(isinstance(role["kind"], str) and role["kind"] in CLAUDE_TOOLS, f"unsupported role kind: {name}")
        expected_kind = "coordinator" if name == "vetomesh-coordinator" else "reviewer" if name.endswith("-reviewer") else "writer"
        require(role["kind"] == expected_kind, f"role kind does not match reserved name: {name}")
        require(role["role_file"] == f".agents/roles/{name}.md", f"invalid role file: {name}")
        bodies[name] = read_text(root, role["role_file"]).strip()
        role_files.add(f"{name}.md")
        selected = set()
        for field in ("skills", "optional_skills"):
            values = role[field]
            require(isinstance(values, list), f"invalid {field}: {name}")
            for skill in values:
                require(isinstance(skill, str) and skill in known_skills, f"unknown vendored skill for {name}: {skill}")
                require(skill not in selected, f"duplicate skill for {name}: {skill}")
                selected.add(skill)
        require(bool(role["skills"]), f"no primary skills: {name}")
    require("vetomesh-coordinator" in names, "missing agent coordinator")
    actual_roles = directory_files(root, ".agents/roles")
    require(actual_roles == role_files,
            f"agent role file set differs: missing={sorted(role_files - actual_roles)}, extra={sorted(actual_roles - role_files)}")
    return team, bodies


def instructions(team, role, body):
    lines = [
        f"# {role['display_name']}", "",
        f"Before starting, read `AGENTS.md` and `{team['shared_instructions']}`.",
        "Follow the user's assignment and project boundaries.", "",
        "## Skills for this task", "",
        "Read SKILL.md only for a skill needed by the current task.",
        "Listing the following paths does not load the skills automatically.", "",
        "Primary skills:", "",
    ]
    lines.extend(f"- `.agents/skills/{name}/SKILL.md`" for name in role["skills"])
    if role["optional_skills"]:
        lines.extend(["", "Optional skills:", ""])
        lines.extend(f"- `.agents/skills/{name}/SKILL.md`" for name in role["optional_skills"])
    lines.extend(["", "## Role assignment", "", body, ""])
    return "\n".join(lines)


def rendered_profiles(team, bodies):
    result = {}
    for role in sorted(team["roles"], key=lambda value: value["name"]):
        name = role["name"]
        description = toml_quoted(role["description"])
        prompt = instructions(team, role, bodies[name])
        # Escape each line independently to retain literal backslashes and quotes.
        escaped = "\n".join(toml_quoted(line)[1:-1] for line in prompt.split("\n"))
        result[f".codex/agents/{name}.toml"] = (
            "# Generated by scripts/render_agents.py. Edit .agents/team.json or the role source.\n"
            f"name = {json.dumps(name)}\n"
            f"description = {description}\n"
            f'developer_instructions = """\n{escaped}"""\n'
        )
        metadata = yaml.safe_dump({"name": name, "description": role["description"], "tools": CLAUDE_TOOLS[role["kind"]]},
                                  allow_unicode=True, sort_keys=False, width=1000)
        result[f".claude/agents/{name}.md"] = (
            "---\n"
            "# Generated by scripts/render_agents.py. Edit .agents/team.json or the role source.\n"
            f"{metadata}"
            f"---\n\n{prompt}"
        )
    return result


def toml_quoted(value):
    # TOML allows Unicode scalars, but unlike JSON also forbids literal DEL.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def validate_native_profiles(team, bodies, profiles):
    """Check every serialized profile and its UTF-8 bytes before any write."""
    encoded = {}
    for relative, text in profiles.items():
        try:
            encoded[relative] = text.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError(f"invalid UTF-8 agent profile: {relative}") from error
        require(len(encoded[relative]) <= MAX_INPUT_BYTES, f"agent profile exceeds 1 MiB: {relative}")
    for role in team["roles"]:
        name = role["name"]
        prompt = instructions(team, role, bodies[name])
        codex = tomllib.loads(profiles[f".codex/agents/{name}.toml"])
        require(set(codex) == {"name", "description", "developer_instructions"}
                and all(isinstance(value, str) and value.strip() for value in codex.values()),
                f"invalid Codex profile fields: {name}")
        require(codex["name"] == name and codex["description"] == role["description"],
                f"inconsistent Codex profile identity: {name}")
        require(codex["developer_instructions"] == prompt, f"inconsistent Codex instructions: {name}")
        match = re.match(r"\A---\r?\n(.*?)\r?\n---\r?\n(.*)\Z", profiles[f".claude/agents/{name}.md"], re.DOTALL)
        require(match is not None, f"missing Claude frontmatter or body: {name}")
        metadata = strict_yaml(match[1])
        require(isinstance(metadata, dict) and set(metadata) == {"name", "description", "tools"}
                and all(isinstance(value, str) and value.strip() for value in metadata.values()),
                f"invalid Claude profile fields: {name}")
        require(metadata["name"] == name and metadata["description"] == role["description"],
                f"inconsistent Claude profile identity: {name}")
        require(metadata["tools"] == CLAUDE_TOOLS[role["kind"]],
                f"invalid Claude {role['kind']} tool allowlist: {name}")
        require(match[2] == "\n" + prompt, f"inconsistent Claude instructions: {name}")
    return encoded


def check_output_paths(root, profiles, allow_missing=False):
    """Preflight both complete output sets before any directory or file write."""
    for directory in OUTPUT_DIRS:
        expected = {PurePosixPath(path).name for path in profiles if path.startswith(directory + "/")}
        actual = directory_files(root, directory, allow_missing=allow_missing)
        require(actual <= expected, f"unexpected agent profiles in {directory}: {sorted(actual - expected)}")
        for name in actual:
            require(safe_path(root, f"{directory}/{name}").stat().st_nlink == 1,
                    f"hardlink in agent output: {directory}/{name}")
        if not allow_missing:
            require(actual == expected, f"missing agent profiles in {directory}: {sorted(expected - actual)}")


def check_generated_bytes(root, profiles):
    for relative, expected in profiles.items():
        path = safe_path(root, relative)
        require(path.is_file() and path.read_bytes() == expected.encode("utf-8"),
                f"generated agent profile differs: {relative}; run make sync-agents")


def render(root, write=False):
    root = root.resolve()
    team, bodies = load_team(root)
    profiles = rendered_profiles(team, bodies)
    encoded = validate_native_profiles(team, bodies, profiles)
    check_output_paths(root, profiles, allow_missing=write)
    written = 0
    if write:
        for relative, data in encoded.items():
            path = safe_path(root, relative)
            if not path.exists() or path.read_bytes() != data:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                written += 1
    else:
        check_generated_bytes(root, profiles)
    return {"scope": "generated_agent_profiles", "roles": len(team["roles"]),
            "profiles": len(profiles), "profiles_written": written, "client_runtime_tests_executed": False}


def main():
    parser = argparse.ArgumentParser(description="Check generated native profiles; --write explicitly updates known profiles.")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: script location)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare generated profiles without writes (default)")
    mode.add_argument("--write", action="store_true", help="write profiles after validating all sources and output paths")
    args = parser.parse_args()
    try:
        result = render(args.root, write=args.write)
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"status": "PASS", **result}, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
