"""Parse owned Python and workflow YAML without executing vendored scripts."""

import ast
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.checklib import cli, require, strict_yaml


def verify(root):
    paths = sorted((root / "scripts").glob("*.py"))
    paths += sorted((root / "tests/tooling").glob("test_*.py"))
    require(bool(paths), "no owned Python tooling")
    for path in paths:
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as error:
            raise ValueError(f"Python syntax error: {error}") from error
    workflows = sorted((root / ".github/workflows").glob("*.yml"))
    workflows += sorted((root / ".github/workflows").glob("*.yaml"))
    require(bool(workflows), "no CI workflow")
    for path in workflows:
        workflow = strict_yaml(path.read_text(encoding="utf-8"))
        require(isinstance(workflow, dict) and isinstance(workflow.get("jobs"), dict),
                f"invalid workflow YAML: {path.name}")
        require("on" in workflow, f"missing workflow triggers: {path.name}")
    return {"scope": "owned_tooling_syntax", "python_files": len(paths), "workflow_files": len(workflows)}


if __name__ == "__main__":
    raise SystemExit(cli(verify, "Parse owned Python and CI YAML without creating bytecode."))
