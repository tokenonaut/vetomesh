"""Check Go source formatting, dependency pins, build, vet and tests without edits."""

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.tools.toolchain import ROOT, go_environment, pins, run, verify_go


def check_format(root, go):
    files = run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "*.go"], root)
    paths = sorted(set(path for path in files.split("\0") if path))
    if not paths:
        raise ValueError("no Go source files")
    gofmt = go.parent / "gofmt"
    unformatted = run([gofmt, "-l", *paths], root)
    if unformatted:
        raise ValueError(f"Go files require gofmt:\n{unformatted}")
    return len(paths)


def verify(root=ROOT, race=False):
    go = verify_go(root)
    env = go_environment(root)
    version = pins(root)["go"]["version"]
    module = json.loads(run([go, "mod", "edit", "-json"], root, env))
    if module.get("Go") != version:
        raise ValueError(f"go.mod must pin go {version}")
    files = check_format(root, go)
    run([go, "mod", "tidy", "-diff"], root, env)
    run([go, "mod", "verify"], root, env)
    for command in (["build", "./..."], ["vet", "./..."], ["test", "-count=1", "./..."]):
        output = run([go, *command], root, env)
        if output:
            print(output)
    if race:
        race_env = {**env, "CGO_ENABLED": "1"}
        print(run([go, "test", "-race", "-count=1", "./..."], root, race_env))
    return {"status": "PASS", "go_version": version, "go_files": files,
            "build": "PASS", "vet": "PASS", "tests": "PASS",
            "race": "PASS" if race else "NOT_RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--race", action="store_true", help="also require cgo race tests")
    args = parser.parse_args()
    try:
        result = verify(args.root.resolve(), args.race)
    except (ValueError, OSError, KeyError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
