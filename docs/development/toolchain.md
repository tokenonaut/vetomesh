# Go toolchain and contract generation

## Pinned versions

Versions and primary sources were checked on December 4, 2026 (Europe/Moscow).
The toolchain targets Linux amd64, including WSL. CI uses Ubuntu 24.04 amd64.
Other platforms are outside the verified matrix.

| Component | Version | Purpose | Source |
|---|---|---|---|
| Go | 1.27.4 | Compiler, gofmt, build, vet, tests | [Downloads](https://go.dev/dl/), [release history](https://go.dev/doc/devel/release#go1.27.4) |
| protoc | 36.2 | Protobuf compiler | [Official release](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2) |
| protoc-gen-go | v1.36.12 | Go messages | [Official release](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12) |
| protoc-gen-go-grpc | v1.6.2 | Go gRPC clients and server interfaces | [Official release](https://github.com/grpc/grpc-go/releases/tag/cmd/protoc-gen-go-grpc/v1.6.2) |
| google.golang.org/protobuf | v1.36.12 | Protobuf runtime | [Official release](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12) |
| google.golang.org/grpc | v1.85.0 | gRPC runtime | [Official release](https://github.com/grpc/grpc-go/releases/tag/v1.85.0) |
| k8s.io/apimachinery | v0.37.3 | Kubernetes API types | [Module source](https://github.com/kubernetes/apimachinery/tree/v0.37.3) |
| github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | JSON Schema validation | [Official release](https://github.com/santhosh-tekuri/jsonschema/releases/tag/v6.0.3) |
| go.yaml.in/yaml/v3 | v3.0.6 | YAML Node parser | [Module source](https://github.com/yaml/go-yaml/tree/v3.0.6) |
| github.com/dlclark/regexp2 | v1.12.0 | Schema regular expressions with lookahead | [Module source](https://github.com/dlclark/regexp2/tree/v1.12.0) |

YAML v3 retains the stable Node API and receives security fixes.
Upstream develops new features in v4. See the [upstream policy](https://github.com/yaml/go-yaml#version-intentions).
The apimachinery pin fixes the client API library version and does not establish cluster compatibility.

Tools are pinned in `scripts/tools/versions.json`. Go modules and generator dependencies are pinned in `go.mod` and `go.sum`.
The `tool` directive preserves generator dependencies during `go mod tidy`.
Go authenticates module downloads through the `sum.golang.org` checksum database.
See the [Go modules reference](https://go.dev/ref/mod#authenticating).

## Checksums

The installer verifies SHA-256 before extracting archives.
Go checksums come from the [official JSON](https://go.dev/dl/?mode=json).
The protoc checksum comes from the release asset digest in the [GitHub API](https://api.github.com/repos/protocolbuffers/protobuf/releases/tags/v36.2).

| Archive | SHA-256 |
|---|---|
| go1.27.4.linux-amd64.tar.gz | `7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840` |
| protoc-36.2-linux-x86_64.zip | `121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278` |

## Installation

Prerequisites: Python 3.12, GNU Make, Git, and access to official download endpoints.
Install Python check dependencies as described in [CONTRIBUTING](../../CONTRIBUTING.md).
Install a C compiler through your system package manager for race tests.

1. Install from the checkout root.

   ```bash
   make tools PYTHON=.venv/bin/python
   ```

   Expect exit code `0` and the four tool versions from the table.

2. Check the compiler.

   ```bash
   build/tools/go/bin/go version
   ```

   Expect `go version go1.27.4 linux/amd64`.

3. Run the full check.

   ```bash
   make check PYTHON=.venv/bin/python
   ```

   Expect exit code `0` without changes to source files.

4. Run checks with the race detector.

   ```bash
   make check PYTHON=.venv/bin/python GO_CHECK_FLAGS=--race
   ```

   Expect exit code `0` and `race: PASS` in the Go checker's JSON report.
   A missing C compiler fails the command rather than skipping race tests.

The installer keeps Go, protoc, generators, and caches under `build/tools/`.
Before invoking Go, it creates `build/go.mod` as a separate module boundary.
This excludes toolchain sources, caches, and review snapshots from the parent module.
Go package discovery does not use `.gitignore`; ignoring `build/` in Git is insufficient.
Checks require the exact module marker. Run `make tools` if it is missing or changed.
Reinstallation restores the marker without clearing caches.
These commands do not change system Go, your shell profile, or global Go environment settings.
Go checks use `GOTOOLCHAIN=local`, `GOWORK=off`, `GOENV=off`, and `GOFLAGS=-mod=readonly`.
Module downloads use `https://proxy.golang.org` and `sum.golang.org`.
The first run requires network access. Later runs may use a populated cache.

## Protobuf generation

Sources are in `api/proto/`; generated bindings are in `api/gen/`.
Protobuf imports are relative to `api/proto/`.
Both generators use `paths=source_relative`.

After changing a proto file, run:

```bash
make generate PYTHON=.venv/bin/python
```

This updates bindings and removes obsolete `*.pb.go` files under `api/gen/`.
Review the diff before committing.

To verify without modifying source files, run:

```bash
make check-generated PYTHON=.venv/bin/python
```

Expect exit code `0` when all binding names and bytes match.
Regeneration takes place in a temporary directory. A mismatch fails the check.

## CLI build

After installing the tools, run:

```bash
make build PYTHON=.venv/bin/python
```

The target uses the pinned compiler and `go build -trimpath`.
Expect the executable `build/vetomesh`.

Validate the inert scenario fixture:

```bash
./build/vetomesh validate docs/spec/contracts/scenario.example.yaml
```

Expect exit code `0` and successful structural validation.
This is offline validation. It does not activate a policy.

## Go checks

| Check | Command or tool | Pass condition |
|---|---|---|
| Version | `go env GOVERSION` | Matches the pin and corresponding `go` directive |
| Format | `gofmt -l` | Empty file list |
| Module files | `go mod tidy -diff` | No changes needed |
| Module cache | `go mod verify` | Checksums match |
| Build | `go build ./...` | Exit code `0` |
| Vet | `go vet ./...` | Exit code `0` |
| Tests | `go test -count=1 ./...` | Exit code `0` |
| Race, with `--race` | `go test -race -count=1 ./...` | Exit code `0` with `CGO_ENABLED=1` |

`go mod tidy -diff` reports needed changes without writing module files.
See the [official documentation](https://go.dev/ref/mod#go-mod-tidy).
The race detector requires a C compiler and detects races only on executed paths.
See the [race detector requirements](https://go.dev/doc/articles/race_detector#Requirements).

CI uses `permissions: contents: read` and `persist-credentials: false`.
After checks, CI verifies that tracked sources are unchanged and no untracked files were added.
Git ignores build caches.

## Troubleshooting

| Symptom | Cause | Action | Expected result |
|---|---|---|---|
| `SHA256 mismatch` | Downloaded archive differs from the pin | Remove the named archive under `build/tools/` and rerun `make tools` | SHA-256 matches |
| `Go version mismatch` | Checkout compiler differs from the pin | Rerun `make tools` | Version matches |
| `missing/invalid build/go.mod isolation marker` | Build output has no expected module boundary | Rerun `make tools` | `build/` is excluded from `./...` and `go mod tidy` |
| `Go files require gofmt` | Go source format differs | Run `build/tools/go/bin/gofmt -w` on listed files | `make check-go` passes the format gate |
| `generated Go bindings differ` | Proto files and stored bindings differ | Run `make generate` | `make check-generated` exits `0` |
| `go mod tidy -diff` reports a diff | Imports changed | Run `make tidy` and review the module diff | A second check reports no diff |
| Race test cannot find the compiler | C compiler is missing or `CC` is wrong | Install a C compiler or fix `CC` | Race tests run |

If reinstallation reports the same checksum mismatch, stop and check the upstream release asset.
Do not replace a pin with the checksum of an unverified file.
If Go tests fail, fix the reported failure before publishing.

`make tidy` uses the same checkout-local environment and explicitly updates `go.mod` and `go.sum`.
This target is not part of `make check`.

## Verification boundary

Builds and tests cover contracts, parsers, development tooling, and verification of signed OCI releases.
Runtime enforcement, CVE protection, kernel compatibility, and performance require separate lab tests.
