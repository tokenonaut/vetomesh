# VetoMesh: Instructions for AI Agents

## Project status

The repository contains specifications, development skills, Go contracts, a plugin SDK, and offline checks for contracts and signed OCI releases. See `docs/development/implementation.md` for current implementation status and evidence. The Kubernetes operator and Linux node runtime have scoped observation implementations. CVE mitigation scenarios remain `UNTESTED`. Do not present schema validation as a runtime test or evidence of protection.

Write repository-owned content in English, with short sentences and precise technical terminology. Preserve API names, file paths, and identifiers.

## Before editing

1. Read `README.md` and `CONTRIBUTING.md`.
2. Read the relevant section of `docs/spec/SPEC.md`.
3. For API work, read `docs/spec/contracts/plugin-api.md` and `extension-api.md`.
4. Select an implementation task from `docs/spec/IMPLEMENTATION_PLAN.md`.
5. Check the current diff and preserve other contributors' changes.

The specification defines target behavior. A comment about a future component does not mean the component exists. Explicitly describe any discrepancy between code and specification before correcting it.

## Safety invariants

1. Keep `OBSERVE`, `DENY_OPERATION`, `DENY_PREREQUISITE`, `CONTAIN`, and `REPLACE_CODE` distinct.
2. Do not substitute a weaker effect without an explicit user decision.
3. Do not count `SIGKILL` as proof that an operation was denied before a side effect.
4. Do not permit enforcement for `UNTESTED`, `UNKNOWN`, or `DESIGN_ONLY`.
5. Verify applicability, capabilities, OCI digest, attestation, authorization, lease, and recovery epoch before activation.
6. Keep one owner per policy. Do not manage a single policy through both CRD and gRPC.
7. Separate unprivileged plugins from the privileged broker.
8. Preserve idempotency, generation CAS, fencing, and an independent recovery path.
9. Keep the registry, collector, and LLM out of the synchronous kernel decision path.
10. Keep `MATCHED`, `DENY_RETURNED`, `OPERATION_DENIED`, and `RECEIVED_DURABLY` distinct.
11. Account for duplicate delivery, event loss, and process identity reuse.
12. Do not claim universal protection from a CVE without a verified scenario and an explicit guarantee boundary.

## Code changes

Go is the implementation language for VetoMesh, including the CLI, SDK, and inventory. Follow the [implementation plan](docs/spec/IMPLEMENTATION_PLAN.md) for component boundaries. Kernel instrumentation stays in the upstream Tetragon backend; this repository does not add its own kernel-side implementation. Python supports development tools, generation, and document checks. Do not add services, dependencies, or abstractions that the current task does not require.

For behavior changes, add a test of the observable result. Test negative cases at trust and recovery boundaries, not only the current implementation details. Do not run working exploits, production mutations, or privileged kernel tests as part of normal repository checks.

## Skills

`.agents/skills/README.md` lists skills and sources. Choose relevant skills; do not load them all. User requirements and project invariants take precedence over general skill suggestions.

For autonomous development, start with the `vetomesh-coordinator` profile and the bounded workflow in `docs/agents/WORKFLOW.md`. Use the project copy of ECC's `continuous-agent-loop` for the assigned work. Keep client settings, permissions and verification requirements intact.

Keep third-party sources in `.agents/skills/<name>/` unchanged locally. To update a skill, pin a new upstream commit and update the corresponding manifest. Edit this file or `CONTRIBUTING.md` for project workflow changes. A skill mentioning an installer, hook, or publication command is not permission to run it. Do not publish issues, messages, or comments on the user's behalf without authorization.

## Agent skills

Before multi-agent work, read `docs/agents/README.md` and `docs/agents/WORKFLOW.md`. Select the assigned profile in `.agents/team.json` and use the task brief. The coordinator, implementer, QA, and reviewers have separate responsibilities. Native profiles are generated from the registry and `.agents/roles/`; do not edit generated files directly.

### Issue tracker

GitHub Issues are the active delivery tracker. Before using the ticket workflow, read `docs/agents/issue-tracker.md`.

### Triage labels

Record roles in GitHub issues. Before triage, read `docs/agents/triage-labels.md`.

### Domain docs

The project has one domain context. Read `docs/agents/domain.md` before designing changes.

## Checks and reporting

Run:

```bash
make check PYTHON=.venv/bin/python
```

For another environment, supply the path to Python with `requirements-dev.txt` installed. Inspect the diff after checking and run `git diff --check`. Report the actual checks, results, and unverified properties. Do not claim a Go build, CVE test, kernel compatibility check, or benchmark passed without running it.

For Protobuf changes, run `make generate` and then `make check-generated`. `make tidy` edits module files; `make check` checks them without writing.

## Git and data

Follow the user's specified branch and scope. Do not force-push or remove others' changes. Before publishing, recheck the remote head and account for concurrent changes. Do not add credentials, kubeconfig files, private reports, payloads, or personal links from the research environment. Preserve original licenses and third-party attribution.
