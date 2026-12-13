"""Update Go module files explicitly, with the pinned checkout-local toolchain."""

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools.toolchain import go_environment, run, verify_go


def main():
    try:
        go = verify_go()
        env = {**go_environment(), "GOFLAGS": ""}
        output = run([go, "mod", "tidy"], env=env)
        if output:
            print(output)
        print("Updated go.mod/go.sum; review the diff before committing")
    except (ValueError, OSError, KeyError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
