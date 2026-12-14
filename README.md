<p align="center">
  <img src="docs/assets/mark.svg" width="72" alt="">
</p>

# VetoMesh

**Runtime mitigation management for Kubernetes, written in Go.**

VetoMesh helps platform engineers answer three questions about a runtime policy. Who signed it? Which workloads does it apply to? What evidence shows that it took effect on a particular node?

[Quick start](docs/quickstart.md) · [Architecture](docs/architecture.md) · [Reference](docs/reference.md) · [Releases](docs/releases.md) · [Contributing](CONTRIBUTING.md)

> **Developer preview.** The current Linux profile uses Tetragon in `OBSERVE` mode. It records selected operations while they proceed normally. All candidate CVE scenarios remain `UNTESTED`. See the [evidence index](docs/evidence/release-index.md) before evaluating a deployment.

The public history starts with a source snapshot. Earlier issue numbers, pull requests and revision IDs in the documentation refer to the private development archive. See the [evidence index](docs/evidence/release-index.md) for the scope of each trial.

## Try it without a cluster

Use Linux amd64 or WSL amd64 with Git, GNU Make and Python 3.12 including `venv`. The first build downloads the pinned Go and Protobuf tools into `build/tools/`.

```bash
git clone https://github.com/tokenonaut/vetomesh.git
cd vetomesh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
make tools PYTHON=.venv/bin/python
make build PYTHON=.venv/bin/python
./build/vetomesh validate docs/spec/contracts/scenario.example.yaml
```

The disabled [example](docs/spec/contracts/scenario.example.yaml) passes the structural checks and grants no activation authority.

```json
{"scope":"CONTRACT_ONLY","valid":true,"activationAuthorized":false,"violations":[]}
```

Try a [negative control](docs/quickstart.md#try-a-negative-control) or [verify a binary download](docs/releases.md#download-and-verify) from [GitHub Releases](https://github.com/tokenonaut/vetomesh/releases).

## How it works

The operator selects a signed OCI release for a specific workload. A separately enrolled node verifies the plan and requires a signed grant before applying an observation policy. A collector can acknowledge durable storage of an event. That receipt alone cannot establish that the policy stopped an operation.

[![Architecture diagram showing the Kubernetes operator, enrolled Linux broker and separate event delivery path](docs/assets/architecture.svg)](docs/architecture.md)

The [policy ownership trial](docs/evidence/observation-owner.md) and [durable receipt trial](docs/evidence/one-node-durable-receipt.md) used different events. The [architecture guide](docs/architecture.md) explains the gap and how the system handles stale or missing evidence.

Trace a [policy from approval to withdrawal](docs/development/policy-lifecycle.md), follow an [event through replay](docs/development/event-delivery.md), or [calculate coverage for twelve targets](docs/development/coverage-example.md).

| If you want to… | Start here |
|---|---|
| Understand the components | [Command and API reference](docs/reference.md) · [Detailed design](docs/development/vetomesh-architecture.md) |
| Inspect approved Linux and Kubernetes snapshots | [Local inventory console](docs/console.md) |
| Evaluate the control plane | [Central services](config/central/README.md) · [Release trust](docs/development/trust.md) |
| Understand node enrollment | [Planning](docs/development/node-planning.md) · [Runtime and recovery](docs/development/node-runtime.md) · [Operations](docs/runbooks/operations.md) |
| Build an extension | [Go SDK](pkg/plugin) · [Plugin contract](docs/spec/contracts/plugin-api.md) |
| Check project maturity | [Implementation status](docs/development/implementation.md) · [Validation gates](docs/spec/VALIDATION.md) · [Roadmap](https://github.com/tokenonaut/vetomesh/blob/main/docs/spec/IMPLEMENTATION_PLAN.md) |

## Documentation and development

Read the [guides on GitHub](docs/quickstart.md) or build the [GitHub Pages site](docs/publishing.md) locally. From the checkout root after setup, run the following commands.

```bash
make docs PYTHON=.venv/bin/python
.venv/bin/python -m http.server 3000 --bind 127.0.0.1 --directory build/site
```

Visit [localhost:3000](http://127.0.0.1:3000/). The default public site address after [deployment](docs/publishing.md#prepare-the-first-public-deployment) is [tokenonaut.github.io/vetomesh](https://tokenonaut.github.io/vetomesh/).

Read the [contribution guide](CONTRIBUTING.md) for a first change, local checks and review. Run `make check PYTHON=.venv/bin/python` before opening a PR. The [CI workflow](.github/workflows/ci.yml) also runs the Go race detector and PostgreSQL integration checks. See [the specification](docs/spec/README.md) for design requirements and [the toolchain guide](docs/development/toolchain.md) for pinned versions.

Report suspected vulnerabilities privately through the [security policy](SECURITY.md).

## License

[Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for dependency and vendored material attribution.
