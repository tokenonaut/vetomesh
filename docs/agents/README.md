# VetoMesh development agents

Updated December 12, 2026.

VetoMesh defines eight roles for development and independent review. Start with a specific assignment in a trusted checkout. See [implementation status](../development/implementation.md) for completed work.

The [skill catalog](../../.agents/skills/README.md) includes selected material from Matt Pocock, Anthropic, Ponytail, ECC, and Superpowers. The `vetomesh-*` names below are native Codex and Claude Code profiles. Vendored skills provide instructions. They do not install plugins, register ECC commands, enable hooks, or start background workers.

For the full local development assignment, use the [autonomous development prompt](AUTONOMOUS.md) in a trusted checkout. It covers both the initial Git update and resuming from a checkpoint.

## Team

| Profile | Responsibility | Primary skills |
|---|---|---|
| [vetomesh-coordinator](../../.agents/roles/vetomesh-coordinator.md) | Assignments, dependencies, evidence, and integration | implement-spec, ask-matt |
| [vetomesh-architect](../../.agents/roles/vetomesh-architect.md) | Interfaces, domain terms, and invariants | domain-modeling, codebase-design |
| [vetomesh-go-engineer](../../.agents/roles/vetomesh-go-engineer.md) | Go controller, agent, SDK, storage, and telemetry | implement, tdd, ponytail |
| [vetomesh-runtime-engineer](../../.agents/roles/vetomesh-runtime-engineer.md) | Tetragon adapters and enforcement boundaries | implement, tdd, ponytail |
| [vetomesh-platform-engineer](../../.agents/roles/vetomesh-platform-engineer.md) | Toolchain, CI, packaging, lab, and runbooks | implement, ponytail |
| [vetomesh-qa-engineer](../../.agents/roles/vetomesh-qa-engineer.md) | Acceptance criteria, fixtures, and independent checks | tdd, diagnosing-bugs |
| [vetomesh-code-reviewer](../../.agents/roles/vetomesh-code-reviewer.md) | Conformance to specifications and standards | code-review, ponytail-review |
| [vetomesh-security-reviewer](../../.agents/roles/vetomesh-security-reviewer.md) | Trust boundaries, privileges, and enforcement guarantees | ponytail-review |

See the [role registry](../../.agents/team.json) for additional skills. Use research for a specific question. Use Anthropic UI and MCP skills only for separately assigned, relevant work. The upstream collections do not include a VetoMesh-specific auditor; its checks come from the project specification.

## Workflow

```mermaid
flowchart TD
  C["Coordinator"] --> B["Assignment and criteria"]
  B --> A["Architect when needed"]
  B --> I["Assigned engineer"]
  A --> I
  I --> V["Fixed revision"]
  V --> Q["QA"]
  V --> R["Code review: Standards and Spec"]
  V --> S["Security review when required"]
  Q --> G["Evidence check"]
  R --> G
  S --> G
  G -->|"Blocking finding"| I
  G -->|"Criteria met"| D["Coordinator integrates"]
```

[WORKFLOW.md](WORKFLOW.md) contains the mandatory rules. [TASK_TEMPLATE.md](TASK_TEMPLATE.md) defines assignment and reporting formats.

The coordinator limits parallel work to available slots and distinct file owners. Authors do not approve their own changes. Review applies to a fixed revision. An outstanding required test remains `NOT_RUN` or `BLOCKED`.

## Try a local assignment

After [setup](../../CONTRIBUTING.md#set-up-the-tools), start Codex or Claude Code on a topic branch. Paste this prompt to exercise the [local workflow](WORKFLOW.md#local-autonomous-work) with an existing [T01 fixture](../../tests/fixtures/scenario/multiple-documents.yaml).

```text
Use vetomesh-coordinator. Stay on the current branch and record HEAD.
Delegate one T01 regression test to vetomesh-go-engineer.
In cmd/vetomesh/main_test.go, extend TestCLIValidateReportsContractOnly
to cover validate on ../../tests/fixtures/scenario/multiple-documents.yaml.
Expect exit 1, INVALID_ARGUMENT, scope CONTRACT_ONLY, valid false,
and activationAuthorized false. Keep the fixture and product code unchanged.
Allow only that test file and local build/ outputs. Record progress in
build/reviews/t01-cli/progress.md. Allow at most two correction rounds.
Run make check PYTHON=.venv/bin/python and git diff --check.
Arrange independent QA, Standards, Spec, and Security reviews.
Return the reviewed tree, results, blockers, and remaining work.
Do not commit, publish, update issues, or run privileged checks.
```

## Configuration sources

```text
.agents/team.json                 role and skill registry
.agents/roles/*.md                canonical role instructions
docs/agents/WORKFLOW.md           shared rules
.codex/agents/*.toml              generated Codex profiles
.claude/agents/*.md               generated Claude Code profiles
```

Edit the registry and role instructions. Generate native profiles rather than editing them by hand. This is a local VetoMesh format for maintaining two clients. Each client reads only its own native files and the project instructions.

After changing a source, run:

```bash
make sync-agents PYTHON=.venv/bin/python
make check-agents PYTHON=.venv/bin/python
make check PYTHON=.venv/bin/python
```

The first command updates native profiles. The checks do not modify files. They detect inconsistencies among sources, profiles, skill references, and tool allowlists. They do not run models or verify agent behavior in a native client.

## Codex

Ask Codex to use the named profile in the [local assignment](#try-a-local-assignment).

For a separate review session, the CLI supports a read-only sandbox:

```bash
codex --sandbox read-only
```

Give that session the reviewer name and the review packet. A custom profile does not select a separate sandbox. Global trust and permissions do not change. The local CLI help checked during setup did not show a `codex --agent` flag.

## Claude Code

Start in the checkout root and select the coordinator as the main role:

```bash
claude --agent vetomesh-coordinator
```

You can also ask an active session to delegate to a named profile. Use the client command below to list available subagents:

```text
/agents
```

Reviewer profiles allow only `Read`, `Grep`, and `Glob`. The coordinator passes the diff and relevant files in the review packet. QA runs test commands. Reviewers report findings and leave the code unchanged.

Profiles do not pin models or permission modes. The client applies its inheritance settings. Read skills from their exact project paths as needed. Do not load all skill content through the frontmatter `skills` field.

## Compatibility and verification limits

Formats were checked against official documentation on December 4, 2026. Setup checked the local help for Codex CLI `0.172.0-alpha.2`. Claude CLI was not available in that environment. Static profile checks do not prove execution in a native client.

Profiles do not install Go, Tetragon, Kubernetes, Playwright, or external MCP servers. Add dependencies only for an assigned task and verify them separately. Product CVE scenarios remain `UNTESTED`.

## Primary sources

Links were checked on December 4, 2026.

- [Codex: Subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents) for standalone TOML profiles and permission inheritance.
- [Codex: Configuration basics](https://learn.chatgpt.com/docs/config-file/config-basic) for trusted project configuration.
- [Claude Code: Custom subagents](https://code.claude.com/docs/en/sub-agents) for YAML frontmatter and tool allowlists.
- [Claude Code: CLI reference](https://code.claude.com/docs/en/cli-reference) for selecting the main agent.
- [Claude Code: Memory](https://code.claude.com/docs/en/memory) for importing project instructions.
