"""Package the Linux amd64 tools for local inspection or a GitHub Release."""

import argparse
import gzip
import hashlib
from pathlib import Path
import re
import sys
import tarfile
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.tools.toolchain import ROOT, go_environment, run, verify_go

COMMANDS = ("vetomesh", "vetomesh-catalog", "vetomesh-collector", "vetomesh-operator",
            "vetomesh-node-spool", "vetomesh-console", "vetomesh-host-report")


def write_archive(output, version, files):
    name = f"vetomesh-{version}-linux-amd64"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as directory:
        archive = Path(directory) / f"{name}.tar.gz"
        with gzip.GzipFile(archive, "wb", mtime=0, compresslevel=6) as stream:
            with tarfile.open(fileobj=stream, mode="w") as package:
                for member, source in sorted(files.items()):
                    info = tarfile.TarInfo(f"{name}/{member}")
                    info.size = source.stat().st_size
                    info.mode = 0o755 if member in COMMANDS else 0o644
                    with source.open("rb") as data:
                        package.addfile(info, data)
        with archive.open("rb") as data:
            digest = hashlib.file_digest(data, "sha256").hexdigest()
        sums = Path(directory) / "SHA256SUMS"
        sums.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
        archive.replace(output / archive.name)
        sums.replace(output / sums.name)


def dependency_notices(go, env, commands):
    # A vendored package can have its own license between the package and module roots.
    template = ("{{if or .Standard (not .Module.Main)}}"
                "{{if .Standard}}go{{else}}{{.Module.Path}}@{{.Module.Version}}{{end}}"
                "\t{{.Root}}\t{{.Dir}}{{end}}")
    goroot = run([go, "env", "GOROOT"], env=env)
    packages = run([go, "list", "-deps", "-f", template, *commands], env=env)
    files = {}
    for line in packages.splitlines():
        module, root, directory = line.split("\t")
        # Go may report the external module root for its own vendored packages.
        if module == "go":
            root = goroot
        relative = Path(directory).relative_to(root)
        for folder in (relative, *relative.parents):
            for notice in ("LICENSE", "LICENSE.libyaml", "NOTICE", "NOTICE.txt", "PATENTS"):
                path = Path(root) / folder / notice
                if (notice == "LICENSE" and folder == Path(".")) or path.is_file():
                    files[f"licenses/{module}/{folder / notice}"] = path
    return files


def package(version, output=None):
    go = verify_go()
    env = go_environment()
    env.update(GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0", GOEXPERIMENT="")
    commands = [f"./cmd/{name}" for name in COMMANDS]
    files = {
        "LICENSE": ROOT / "LICENSE",
        "THIRD_PARTY_NOTICES.md": ROOT / "THIRD_PARTY_NOTICES.md",
        "scenario.example.yaml": ROOT / "docs/spec/contracts/scenario.example.yaml",
        "console-postgres.sql": ROOT / "internal/console/ledger/postgres.sql",
    }
    files.update(dependency_notices(go, env, commands))
    if output is None:
        output = ROOT / "build/release" / version
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        run([go, "build", "-trimpath", "-buildvcs=false", "-o", directory, *commands], env=env)
        files.update({name: Path(directory) / name for name in COMMANDS})
        write_archive(output, version, files)
    print(f"Built {output.relative_to(ROOT)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-version", action="store_true")
    parser.add_argument("version")
    args = parser.parse_args()
    number = r"(?:0|[1-9][0-9]*)"
    if not re.fullmatch(rf"v{number}\.{number}\.{number}(?:-rc\.[1-9][0-9]*)?", args.version):
        parser.error("expected vX.Y.Z or vX.Y.Z-rc.N with positive N and no leading zeros")
    if args.check_version:
        return 0
    try:
        package(args.version)
    except (ValueError, KeyError, OSError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
