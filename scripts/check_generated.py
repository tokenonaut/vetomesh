"""Regenerate pinned Go protobuf bindings in a temporary directory, then compare."""

import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.tools.toolchain import ROOT, pins, run


def compare_trees(actual, expected):
    actual_files = {p.relative_to(actual): p.read_bytes() for p in actual.rglob("*.pb.go")}
    expected_files = {p.relative_to(expected): p.read_bytes() for p in expected.rglob("*.pb.go")}
    changed = sorted(str(path) for path in actual_files.keys() | expected_files.keys()
                     if actual_files.get(path) != expected_files.get(path))
    if changed:
        raise ValueError("generated Go bindings differ; run make generate:\n" + "\n".join(changed))
    if not expected_files:
        raise ValueError("protobuf generation produced no Go files")
    return len(expected_files)


def generate(root, output):
    versions = pins(root)
    tools = root / "build/tools"
    protoc = tools / "protoc/bin/protoc"
    actual = run([protoc, "--version"], root)
    expected = "libprotoc " + versions["protoc"]["version"]
    if actual != expected:
        raise ValueError(f"protoc version mismatch: expected {expected}, found {actual}")
    plugins = []
    for name, config in versions["generators"].items():
        binary = tools / "bin" / name
        actual = run([binary, "--version"], root).split()[-1].removeprefix("v")
        if actual != config["version"].removeprefix("v"):
            raise ValueError(f"{name} version mismatch; run make tools")
        plugins.append(f"--plugin={name}={binary}")
    proto_root = root / "api/proto"
    sources = sorted(path.relative_to(proto_root).as_posix() for path in proto_root.rglob("*.proto"))
    if not sources:
        raise ValueError("no protobuf source files")
    run([protoc, f"--proto_path={proto_root}", f"--proto_path={tools / 'protoc/include'}",
         *plugins, f"--go_out={output}", "--go_opt=paths=source_relative",
         f"--go-grpc_out={output}", "--go-grpc_opt=paths=source_relative", *sources], root)


def verify(root=ROOT, write=False):
    with tempfile.TemporaryDirectory(prefix="vetomesh-proto-") as directory:
        expected = Path(directory)
        generate(root, expected)
        actual = root / "api/gen"
        if write:
            actual.mkdir(parents=True, exist_ok=True)
            generated = {p.relative_to(expected) for p in expected.rglob("*.go")}
            for path in actual.rglob("*.pb.go"):
                if path.relative_to(actual) not in generated:
                    path.unlink()
            for path in generated:
                target = actual / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(expected / path, target)
        count = compare_trees(actual, expected)
    return {"status": "PASS", "generated_go_files": count, "write": write}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--write", action="store_true", help="update owned api/gen protobuf bindings")
    args = parser.parse_args()
    try:
        result = verify(args.root.resolve(), args.write)
    except (ValueError, OSError, KeyError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
