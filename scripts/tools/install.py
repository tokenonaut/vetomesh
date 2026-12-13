"""Install checksum-verified Linux amd64 tools inside build/tools only."""

import hashlib
from pathlib import Path
import platform
import shutil
import sys
import tarfile
import tempfile
from urllib.request import urlopen
import zipfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools.toolchain import ROOT, ensure_build_boundary, go_environment, pins, run, verify_go


def verified_archive(spec, directory):
    target = directory / spec["url"].rsplit("/", 1)[1]
    if not target.exists():
        temporary = target.with_suffix(target.suffix + ".download")
        try:
            with urlopen(spec["url"], timeout=60) as response, temporary.open("wb") as output:
                shutil.copyfileobj(response, output)
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
    with target.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    if actual != spec["sha256"]:
        raise ValueError(f"SHA256 mismatch for {target.name}; remove this cached archive and retry")
    return target


def install_archives(root=ROOT):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise ValueError("pinned tool archives require Linux amd64 (including WSL)")
    ensure_build_boundary(root)
    destination = root / "build/tools"
    destination.mkdir(parents=True, exist_ok=True)
    versions = pins(root)
    go_archive = verified_archive(versions["go"], destination)
    protoc_archive = verified_archive(versions["protoc"], destination)
    expected = {
        "go": ("version", f"go version go{versions['go']['version']} linux/amd64"),
        "protoc": ("--version", f"libprotoc {versions['protoc']['version']}"),
    }
    needed = []
    for name, (argument, version) in expected.items():
        try:
            current = run([destination / name / "bin" / name, argument], root, go_environment(root))
        except (ValueError, OSError):
            current = None
        if current != version:
            needed.append(name)
    if not needed:
        return destination
    with tempfile.TemporaryDirectory(prefix="extract-", dir=destination) as directory:
        staging = Path(directory)
        with tarfile.open(go_archive) as archive:
            archive.extractall(staging, filter="data")
        with zipfile.ZipFile(protoc_archive) as archive:
            archive.extractall(staging / "protoc")
        (staging / "protoc/bin/protoc").chmod(0o755)
        for name in needed:
            if (destination / name).exists():
                shutil.rmtree(destination / name)
            shutil.move(staging / name, destination / name)
    return destination


def main():
    try:
        destination = install_archives()
        go = verify_go()
        env = go_environment()
        generators = pins()["generators"]
        run([go, "install", *(item["module"] for item in generators.values())], env=env)
        print(run([go, "version"], env=env))
        print(run([destination / "protoc/bin/protoc", "--version"]))
        for name, config in generators.items():
            version = run([destination / "bin" / name, "--version"])
            if version.split()[-1].removeprefix("v") != config["version"].removeprefix("v"):
                raise ValueError(f"{name} version differs from scripts/tools/versions.json")
            print(version)
    except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
