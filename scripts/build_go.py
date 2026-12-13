"""Build the local validator, console and Linux host reporter."""

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.tools.toolchain import ROOT, go_environment, run, verify_go


def main():
    try:
        go = verify_go()
        output = ROOT / "build"
        output.mkdir(exist_ok=True)
        run([go, "build", "-trimpath", "-o", output, "./cmd/vetomesh", "./cmd/vetomesh-console",
             "./cmd/vetomesh-host-report"], env=go_environment())
        print("Built build/vetomesh, build/vetomesh-console and build/vetomesh-host-report")
    except (ValueError, OSError, KeyError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
