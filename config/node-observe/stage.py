"""Stage an opt-in Linux node profile into a new directory. No host installation."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
GUEST = Path("opt/vetomesh/observe-root")
PROFILES = {
    "vm37": ("vetomesh", ("broker-init.service", "broker.service", "supervisor.service",
                         "binding-producer.service", "capability-producer.service",
                         "approval.service", "approval-supply@.service")),
    "vm34-marker": ("vetomesh-node-source", ("marker-init.service", "marker-source.service")),
    "enrolled-worker": ("vetomesh", ("worker-broker-init.service", "worker-broker.service",
                                    "worker-binding-producer.service", "worker-capability-producer.service",
                                    "worker-sensor-proof.service", "worker-offline-recovery.service",
                                    "worker-supervisor.service")),
}


def install(source, dest, mode):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)
    dest.chmod(mode)


def verify_binary(path, binary, digest):
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("supply the independently approved lowercase SHA-256 digest")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("binary digest differs from the approved build")
    build = subprocess.check_output(["go", "version", "-m", str(path)], text=True)
    lines = {line.strip() for line in build.splitlines()}
    required = {f"path\tgithub.com/tokenonaut/vetomesh/cmd/{binary}", "build\tCGO_ENABLED=0",
                "build\tGOOS=linux", "build\tGOARCH=amd64"}
    if not required <= lines:
        raise ValueError("wrong command package or target; build static Linux amd64")
    headers = subprocess.check_output(["readelf", "-lW", str(path)], text=True)
    if re.search(r"^\s*INTERP\s", headers, re.MULTILINE):
        raise ValueError("the isolated root requires a binary without a dynamic interpreter")


def verify_units(tree, binary):
    # systemd-analyze searches its verification root's /usr/bin for ExecStart.
    # Mirror the actual staged binary there only in a disposable verifier tree.
    units = tree / "usr/lib/systemd/system"
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        shutil.copytree(units, root / "usr/lib/systemd/system")
        install(tree / GUEST / "usr/bin" / binary, root / "usr/bin" / binary, 0o755)
        subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no",
                        f"--root={root}", *sorted(unit.name for unit in units.iterdir())], check=True)


def stage(profile, source, digest, output):
    if output.exists() or output.is_symlink():
        raise ValueError("choose a new staging directory")
    binary, names = PROFILES[profile]
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        tree = Path(temp) / "tree"
        guest = tree / GUEST
        for directory in ("dev", "proc", "sys", "run", "etc/vetomesh", "var/lib/vetomesh",
                          "usr/bin", "usr/local/bin", "var/log"):
            (guest / directory).mkdir(parents=True, exist_ok=True)
        if profile != "enrolled-worker":
            (guest / "opt/vm37").mkdir(parents=True)
        executable = guest / "usr/bin" / binary
        install(source, executable, 0o755)
        verify_binary(executable, binary, digest)
        units = tree / "usr/lib/systemd/system"
        for name in names:
            unit = "vetomesh-observe-" + name
            install(HERE / unit, units / unit, 0o644)
        if profile == "vm37":
            unit = "vetomesh-observe.target"
            install(HERE / unit, units / unit, 0o644)
        if profile != "vm34-marker":
            install(HERE / "sysusers.conf", tree / "usr/lib/sysusers.d/vetomesh-observe.conf", 0o644)
        if profile == "enrolled-worker":
            install(HERE / "sensor-proof-sysusers.conf", tree / "usr/lib/sysusers.d/vetomesh-sensor-proof.conf", 0o644)
        tmpfiles = {"vm37": "tmpfiles.conf", "vm34-marker": "marker-tmpfiles.conf",
                    "enrolled-worker": "worker-tmpfiles.conf"}[profile]
        install(HERE / tmpfiles, tree / "usr/lib/tmpfiles.d" / f"vetomesh-{profile}.conf", 0o644)
        for directory in (tree, *tree.rglob("*")):
            if directory.is_dir():
                directory.chmod(0o755)
        verify_units(tree, binary)
        tree.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        stage(args.profile, args.binary, args.sha256, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"staging failed: {err}\n")


if __name__ == "__main__":
    main()
