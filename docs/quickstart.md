# Validate your first scenario

Start with the disabled example in the repository. You can inspect its structure locally without a cluster, a running service or root access. The first build downloads the pinned tools and modules.

## Build the CLI

Use Linux amd64 or WSL amd64 with Git, GNU Make and Python 3.12 including `venv`. If you already have the [release archive](releases.md), use its bundled binary and example instead.

```bash
git clone https://github.com/tokenonaut/vetomesh.git
cd vetomesh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
make tools PYTHON=.venv/bin/python
make build PYTHON=.venv/bin/python
```

The installer verifies the [toolchain](development/toolchain.md) inside `build/tools`. The output is a single executable at `build/vetomesh`.

## Inspect the result

Check [scenario.example.yaml](spec/contracts/scenario.example.yaml) against the embedded schema and static relationships.

```bash
./build/vetomesh validate docs/spec/contracts/scenario.example.yaml
```

The command exits with code 0 and prints one JSON object.

```json
{"scope":"CONTRACT_ONLY","valid":true,"activationAuthorized":false,"violations":[]}
```

The file declares `designOnly: true`, `enabled: false` and `mode: DISABLED`. A valid document can still describe a scenario that has never been tested. Nothing was installed or activated.

## Try a negative control

Remove the required API version from a temporary copy. Keep the original file unchanged.

```bash
mkdir -p build
sed '/^apiVersion:/d' docs/spec/contracts/scenario.example.yaml > build/invalid.yaml
./build/vetomesh validate build/invalid.yaml
```

Expect a nonzero exit code, `valid: false` and a violation. If you see a file error instead, check that you ran the command from the repository root.

## Where to go next

- Follow a policy through the [architecture](architecture.md) to see who can authorize it.
- Read about [signed OCI verification](development/trust.md) before evaluating a policy artifact.
- Explore the [release evidence](evidence/release-index.md) to see which paths have been exercised.
