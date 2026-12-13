# VetoMesh skills

Updated December 12, 2026. The project includes **47 skills**.

This catalog includes selected skills from five upstream repositories. Source files, support files, and licenses are preserved unchanged. [AGENTS.md](../../AGENTS.md) sets VetoMesh requirements. The [agent catalog](../../docs/agents/README.md) maps skills to roles.

## Sources

| Source | Commit | Skills | License |
|---|---|---:|---|
| [mattpocock/skills](https://github.com/mattpocock/skills) | `58af1d77d729302e277e034758973e42561a63f8` | 27 | MIT |
| [anthropics/skills](https://github.com/anthropics/skills) | `6e83444ffacecd38b93d1be8381967de84a427f6` | 4 | Apache-2.0 for the selected skills |
| [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10` | 4 | MIT |
| [affaan-m/ECC](https://github.com/affaan-m/ECC) | `4adeee6732a12d1540f49a4d50a38ce8c97f9a53` | 8 | MIT |
| [obra/superpowers](https://github.com/obra/superpowers) | `522986dabe61efd8bee711a6ffe30df679cf6195` | 4 | MIT |

View the manifests for [Matt Pocock](../../third_party/skills/mattpocock/manifest.json), [Anthropic](../../third_party/skills/anthropic/manifest.json), [Ponytail](../../third_party/skills/ponytail/manifest.json), [ECC](../../third_party/skills/ecc/manifest.json) and [Superpowers](../../third_party/skills/superpowers/manifest.json).

Each record maps a local file to its upstream path, Git blob SHA-1, SHA-256, size, and mode. The root project license does not replace the [skill licenses](../../THIRD_PARTY_NOTICES.md).

## Autonomous development

Start with the [local assignment example](../../docs/agents/README.md#try-a-local-assignment) and the [coordinator workflow](../../docs/agents/WORKFLOW.md#local-autonomous-work). The coordinator selects only the skills needed for the current assignment. The [role registry](../team.json) controls which paths appear in the generated profiles.

### ECC

| Skill | When to use it |
|---|---|
| [agentic-engineering](agentic-engineering/SKILL.md) | Split an assignment into units with observable acceptance checks. |
| [continuous-agent-loop](continuous-agent-loop/SKILL.md) | Track progress, verify each result and recover after an interruption. |
| [loop-design-check](loop-design-check/SKILL.md) | Check the stopping rule and identify retries that cannot make progress. |
| [parallel-execution-optimizer](parallel-execution-optimizer/SKILL.md) | Identify shared prerequisites and independent work. |
| [iterative-retrieval](iterative-retrieval/SKILL.md) | Find missing context for a specific handoff. |
| [architecture-decision-records](architecture-decision-records/SKILL.md) | Record a material design decision and its alternatives. |
| [golang-patterns](golang-patterns/SKILL.md) | Check Go interface, error and concurrency patterns. |
| [golang-testing](golang-testing/SKILL.md) | Design tests, benchmarks and negative controls for Go packages. |

ECC recommends `continuous-agent-loop` in place of its older `autonomous-loops` entry. See the [ECC import notes](../../third_party/skills/ecc/NOTES.md) for scope and client requirements.

### Superpowers

| Skill | When to use it |
|---|---|
| [dispatching-parallel-agents](dispatching-parallel-agents/SKILL.md) | Give each independent task a focused brief and one owner. |
| [using-git-worktrees](using-git-worktrees/SKILL.md) | Isolate work on authorized branches when separate checkouts are appropriate. |
| [receiving-code-review](receiving-code-review/SKILL.md) | Verify a finding against the code and requirements before editing. |
| [verification-before-completion](verification-before-completion/SKILL.md) | Check results on the exact revision before reporting success. |

See the [Superpowers import notes](../../third_party/skills/superpowers/NOTES.md) for boundaries.

## Matt Pocock

All 20 `engineering` and all seven `productivity` skills are included from the pinned revision. This preserves dependencies between engineering workflows and shared skills.

| Group | Skills |
|---|---|
| Navigation and setup | [ask-matt](ask-matt/SKILL.md), [setup-matt-pocock-skills](setup-matt-pocock-skills/SKILL.md) |
| Requirements clarification | [grill-me](grill-me/SKILL.md), [grill-with-docs](grill-with-docs/SKILL.md), [grilling](grilling/SKILL.md), [to-questionnaire](to-questionnaire/SKILL.md) |
| Design | [domain-modeling](domain-modeling/SKILL.md), [codebase-design](codebase-design/SKILL.md), [wayfinder](wayfinder/SKILL.md), [prototype](prototype/SKILL.md) |
| Specifications and tickets | [to-spec](to-spec/SKILL.md), [to-tickets](to-tickets/SKILL.md), [triage](triage/SKILL.md) |
| Implementation | [implement](implement/SKILL.md), [implement-spec](implement-spec/SKILL.md), [tdd](tdd/SKILL.md) |
| Diagnosis and review | [diagnosing-bugs](diagnosing-bugs/SKILL.md), [code-review](code-review/SKILL.md), [improve-codebase-architecture](improve-codebase-architecture/SKILL.md), [pr](pr/SKILL.md) |
| Research and handoff | [research](research/SKILL.md), [handoff](handoff/SKILL.md), [retro](retro/SKILL.md) |
| Documentation and help | [writing-for-agents](writing-for-agents/SKILL.md), [teach](teach/SKILL.md), [wait-what](wait-what/SKILL.md), [wizard](wizard/SKILL.md) |

Project settings for engineering workflows are under [docs/agents](../../docs/agents/issue-tracker.md). GitHub Issues is the active tracker. Local work can use a private task brief without publishing an issue.

## Anthropic

| Skill | Use |
|---|---|
| [skill-creator](skill-creator/SKILL.md) | Create, update, and evaluate skills |
| [mcp-builder](mcp-builder/SKILL.md) | Design MCP servers |
| [frontend-design](frontend-design/SKILL.md) | Future user interfaces |
| [webapp-testing](webapp-testing/SKILL.md) | Test a future web UI with Playwright |

This collection does not add an MCP server or web UI to the product. Additional dependencies are needed only when running the relevant scripts. See the [upstream notes](../../third_party/skills/anthropic/NOTES.md).

## Ponytail

| Skill | Use |
|---|---|
| [ponytail](ponytail/SKILL.md) | Make a focused change that fully solves the assigned task |
| [ponytail-review](ponytail-review/SKILL.md) | Review a change and related code |
| [ponytail-audit](ponytail-audit/SKILL.md) | Audit the repository without changing code |
| [ponytail-debt](ponytail-debt/SKILL.md) | Find documented technical debt |

`ponytail-help` describes a native plugin and global settings that are not installed here. `ponytail-gain` describes the upstream author's benchmark, not VetoMesh measurements. Both skills are excluded. See the [notes](../../third_party/skills/ponytail/NOTES.md).

## Usage

Ask the agent to apply a specific skill to a task, such as “Use ponytail-review for the current diff” or “Use tdd for T01”. `AGENTS.md` and the user's current assignment still apply.

Codex uses `.agents/skills/`. Claude Code uses project entries in `.claude/skills/`; each entry is a symlink to its canonical directory. The checkout requires Git and filesystem symlink support.

Official discovery guidance was checked on December 4, 2026:

- [Codex: Where Codex loads local skills](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills).
- [Claude Code: Choose where skills load](https://code.claude.com/docs/en/skills#choose-where-skills-load).

A Git import does not install personal ChatGPT skills or enable native plugins or hooks. Execute scripts only when the assigned task requires them. Some workflows have client dependencies, such as Claude CLI, Playwright, or external APIs.

## Updates

1. Select the full commit SHA from the official upstream repository.
2. Verify the license and diff for the selected skills.
3. Copy complete skill directories without changing source bytes.
4. Update the source manifest and discovery links if the inventory changes.
5. Run `make check` from the project root.
6. Inspect the final diff before publication.

For local project settings, edit `AGENTS.md` or `docs/agents/`. Preserved upstream README files describe their original projects, not VetoMesh instructions.
