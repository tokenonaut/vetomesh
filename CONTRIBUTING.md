# Contributing to VetoMesh

A clearer example, a reproducible bug report, or a regression test makes a useful first contribution. You can try the CLI and run the local checks without a Kubernetes cluster or elevated privileges.

## Choose a change

- **Report a bug or propose a feature.** Search [GitHub Issues](https://github.com/tokenonaut/vetomesh/issues) first. If you find a match, add what you learned. Otherwise, [open an issue](https://github.com/tokenonaut/vetomesh/issues/new/choose) with a small example and the result you expected.
- **Report a possible vulnerability privately.** Follow the [security policy](SECURITY.md) before sharing details.
- **Pick up planned work.** Check [GitHub issue tracker](https://github.com/tokenonaut/vetomesh/issues) and the [implementation status](docs/development/implementation.md). For a larger change, discuss the scope and acceptance criteria on the issue first. Link the relevant [implementation plan](docs/spec/IMPLEMENTATION_PLAN.md) task.

## Set up a branch

[Fork VetoMesh](https://github.com/tokenonaut/vetomesh/fork) and clone your fork. Replace `YOUR-USERNAME` with your GitHub username. Start from the current upstream `main` unless the task names another base.

```bash
git clone https://github.com/YOUR-USERNAME/vetomesh.git
cd vetomesh
git remote add upstream https://github.com/tokenonaut/vetomesh.git
git fetch upstream
git switch -c docs/validator-example upstream/main
```

## Set up the tools

Use Linux amd64 or WSL amd64 with Git, GNU Make, and Python 3.12 with `venv`. The first run needs access to a trusted Python package index and the tool and module download sites. Run these commands from the checkout root.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
make tools PYTHON=.venv/bin/python
make check PYTHON=.venv/bin/python
```

`make tools` installs Go 1.27.4, protoc 36.2, and pinned generators under `build/tools/`. The installer verifies archive and module checksums. Expect `make check` to exit with code 0 without rewriting source files. See the [toolchain guide](docs/development/toolchain.md) for installation and troubleshooting.

## Try a first contribution

Run the offline validator on the disabled example.

```bash
make build PYTHON=.venv/bin/python
./build/vetomesh validate docs/spec/contracts/scenario.example.yaml
```

Expect exit code 0 and this JSON output.

```json
{"scope":"CONTRACT_ONLY","valid":true,"activationAuthorized":false,"violations":[]}
```

For a small documentation change, add a worked example to the [contract guide](docs/development/contracts.md). Explain why `valid` can be true while `activationAuthorized` stays false. The validator checks structure and static relationships. It cannot authorize activation or prove CVE protection.

Check your wording against `TestDisabledExampleIsOnlyContractValid` in [the validator tests](internal/scenario/validate_test.go). Keep the example disabled.

## Make and test the change

Keep each pull request focused on one outcome. Write documentation in English. Use Go for product code and Python for development tooling. Preserve the [plugin contract](docs/spec/contracts/plugin-api.md) or document the version change and migration. For behavior changes, test the observable result. Include failure cases at trust and recovery boundaries.

Use synthetic fixtures. Store temporary reports and build output under `build/`. Keep credentials, `.env` files, kubeconfigs, private reports, and exploit material out of commits, issues, and logs.

| Change | Local checks from the checkout root |
|---|---|
| Documentation | `make docs PYTHON=.venv/bin/python` builds `build/site/`. Run `make check-docs PYTHON=.venv/bin/python` to check the site. |
| Schemas, examples, or case catalog | `make check-contracts check-spec PYTHON=.venv/bin/python` checks fixtures, catalog consistency, and specification links. |
| Go code | `make check-go PYTHON=.venv/bin/python` checks formatting, modules, build, vet, and tests. Use `make tidy PYTHON=.venv/bin/python` only for intentional module updates. |
| Protobuf | Run `make generate PYTHON=.venv/bin/python` and then `make check-generated PYTHON=.venv/bin/python`. Review the generated diff in `api/gen/`. |
| Python tooling | `make test PYTHON=.venv/bin/python` runs the tooling regression suite. |
| Race detection | `make check PYTHON=.venv/bin/python GO_CHECK_FLAGS=--race` requires a C compiler and runs in Linux amd64 CI. |

`make check` also covers negative parser fixtures, Ed25519 signatures, DSSE attestations, OCI release integrity, vendored skills, and agent profiles. It compares regenerated Protobuf bindings byte for byte. CI adds PostgreSQL tests. Changes to certain paths trigger separate Kubernetes admission or downstream integration checks.

Kernel behavior, enforcement, and performance require separate [validation](docs/spec/VALIDATION.md). Use only an explicitly authorized, isolated lab with pinned backend and cluster versions. Never run exploits or change production for a routine check.

## Open a pull request

1. Run `make check PYTHON=.venv/bin/python` again. Inspect `git status` and `git diff`, then run `git diff --check`. Review new files and staged changes too.
2. Commit your changes and push your topic branch to your fork with `git push -u origin HEAD`. Open a pull request against `tokenonaut/vetomesh` on `main` unless the task specifies another branch.
3. Link the issue if applicable. Describe the old and new behavior, compatibility impact, and any remaining limits. List the revision, commands, results, and checks you could not run.
4. Request independent review. Address feedback on the same branch and rerun affected checks. Security-sensitive changes need independent security review. Authors do not approve their own changes.

Maintainers can follow the guides for [publishing the documentation site](docs/publishing.md) and [preparing a release](docs/releases.md).

## Working with development agents

You can contribute without an AI client. For agent-assisted work, read [AGENTS.md](AGENTS.md), the [agent catalog](docs/agents/README.md), and the [workflow](docs/agents/WORKFLOW.md). The coordinator records scope and file ownership, arranges independent QA and separate Standards and Spec reviews on a fixed revision, and handles authorized publication.

For autonomous work, give `vetomesh-coordinator` a bounded assignment, an observable acceptance check and the permitted write paths. The [project skill catalog](.agents/skills/README.md) includes ECC and Superpowers for Codex and Claude Code. The [agent guide](docs/agents/README.md) includes an example. No global installation is required.

**Changing a profile.** Edit the relevant sources in `.agents/team.json`, `.agents/roles/`, or `docs/agents/WORKFLOW.md`. Preserve role boundaries. Generate and check the native profiles together.

```bash
make sync-agents PYTHON=.venv/bin/python
make check-agents PYTHON=.venv/bin/python
```

Review both source and generated diffs. Static checks cannot confirm client behavior. Verify native setting changes against official client documentation.

**Updating a vendored skill.** Follow the [skill catalog](.agents/skills/README.md). Verify the upstream license and pin a full commit SHA. Preserve the complete skill, references, scripts, assets, and license. Regenerate its manifest under `third_party/skills/` and run `make check PYTHON=.venv/bin/python`. Investigate unexplained hash changes. Skip third-party installers during Markdown updates.
