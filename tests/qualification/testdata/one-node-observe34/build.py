"""Build the guest-only binding harness from the current checkout."""

import json
import os
from pathlib import Path
import shutil
import subprocess


def main():
    root = Path.cwd()
    source = Path(__file__).resolve().parent
    package = root / "internal" / "observation"
    if not (package / "binding_publication.go").is_file():
        raise SystemExit("Run this script from the VetoMesh repository root.")
    if not (root / "go.mod").is_file():
        raise SystemExit("Missing VetoMesh module.")
    out = root / "build" / "issue34" / "guest-bundle"
    out.mkdir(parents=True, exist_ok=True)
    overlay = out.parent / "overlay.json"
    # The publisher and enrollments are process-private. Add only a test
    # entry point. Production files remain the bytes from the fixed revision.
    target = package / "vm34_live_test.go"
    overlay.write_text(json.dumps({"Replace": {str(target): str(source / "live_test.go")}}))
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0", GOTOOLCHAIN="local")
    go = os.environ.get("GO", "go")
    subprocess.run([go, "test", "-c", "-mod=readonly", "-trimpath", "-ldflags=-s -w",
                    "-overlay", str(overlay), "-o", str(out / "livecheck.test"),
                    "./internal/observation"], env=env, check=True)
    for name in ("producer.py", "run-live.sh", "check_rbac.py"):
        shutil.copyfile(source / name, out / name)
    print(out)


if __name__ == "__main__":
    main()
