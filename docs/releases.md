# Binary releases

[GitHub Releases](https://github.com/tokenonaut/vetomesh/releases) distributes Linux amd64 tools for evaluation. The current archive includes `vetomesh`, `vetomesh-catalog`, `vetomesh-operator`, `vetomesh-collector`, `vetomesh-node-spool`, `vetomesh-host-report` and the [local console](console.md). It includes the optional `console-postgres.sql` schema, a disabled example, the project license, third-party notices and Go dependency licenses. Earlier archives can omit the host reporter, console or schema.

A binary release grants no permission to activate a scenario. CVE scenarios remain `UNTESTED`. See the [component reference](reference.md) for process boundaries.

## Download and verify

Choose an existing tag on the release page. The version below illustrates the naming convention. If there are no releases yet, use the [source quick start](quickstart.md).

In an empty directory on Linux amd64, use Bash, the GitHub CLI, GNU coreutils and tar. Replace the sample tag before running the commands.

```bash
set -euo pipefail
version=v0.1.0-rc.1
name="vetomesh-$version-linux-amd64"
gh release download "$version" --repo tokenonaut/vetomesh \
  --pattern "$name.tar.gz" --pattern SHA256SUMS
sha256sum "$name.tar.gz" | cmp - SHA256SUMS
tar -xzf "$name.tar.gz"
"./$name/vetomesh" validate "$name/scenario.example.yaml"
```

A successful comparison prints nothing. Stop on any mismatch. The validator should report `"valid":true` and `"activationAuthorized":false` without cluster access.

The checksum detects corruption. Anyone who can replace both assets can change it. For independent verification, rebuild from a trusted copy of the exact source revision and compare digests. The [signed OCI verification path](development/trust.md) applies to scenario artifacts separately.

## Build locally

Follow the [contributor setup](../CONTRIBUTING.md) to install Python 3.12 and the [pinned Go toolchain](development/toolchain.md). From a clean checkout of the chosen revision, run the following commands.

```bash
make release PYTHON=.venv/bin/python VERSION=v0.1.0-rc.1
(cd build/release/v0.1.0-rc.1 && sha256sum --check --strict SHA256SUMS)
```

The target writes the archive and `SHA256SUMS` under `build/release/<version>/`. Rebuilding replaces those two local files. It creates no tag and publishes nothing. The version names the package. Local builds use the current source tree.

The [packager](../scripts/release.py) disables cgo and VCS stamping, trims build paths, and fixes the archive order, permissions, ownership and timestamps. For byte comparisons use the same source, tag, toolchain, Python and zlib versions.

## Publish from a reviewed commit

1. Restrict creation of `v*` tags to release maintainers. Block tag updates and deletions. Protect `main` and review workflow changes. GitHub loads the workflow from the tagged revision, so repository rules matter.
2. Select a reviewed commit on `main`. Check the [evidence index](evidence/release-index.md) and outstanding [qualification gates](spec/VALIDATION.md#8-release-gates). Record the commit and the scope of any claims. Run `make check PYTHON=.venv/bin/python GO_CHECK_FLAGS=--race` and inspect a local package.
3. When authorized to publish, push one new tag for that commit. Use `vX.Y.Z` or `vX.Y.Z-rc.N` with decimal components, no leading zeros and a positive candidate number. GitHub marks candidates as prereleases and excludes them from Latest.
4. Follow the [release workflow](../.github/workflows/release.yml) in Actions. It verifies ancestry, calls [repository CI](../.github/workflows/ci.yml) including race and PostgreSQL checks, then builds and exercises the archived validator. Only the final job has `contents: write`. It checks the archive digest and current tag target before creating the release.
5. Verify the published download against the local package. Retain the tag, source commit, archive digest and workflow run URL with the release record.

If checks fail, inspect the first failing job. Retry transient failures on the same revision. The publisher refuses an existing release or draft. Inspect partial uploads before proceeding. Ship corrections under a new tag and preserve the original evidence.

The workflow performs no deployment, changes no trust roots and supplies no runtime qualification. Production claims require separate evidence for the exact build, profile and effect.
