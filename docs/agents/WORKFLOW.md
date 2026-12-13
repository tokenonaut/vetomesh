# VetoMesh agent workflow

## Scope

This document defines the development workflow. Product invariants are in [AGENTS.md](../../AGENTS.md) and the [specification](../spec/SPEC.md). Agent profiles are not VetoMesh runtime plugins. Their presence does not start background work or authorize the entire roadmap.

The user’s assignment defines the task, branch, and permitted external actions. Honor accepted decisions. Ask again only when a material requirement is missing. Roles and skills do not expand authorization.

## Assignment

Use the [assignment template](TASK_TEMPLATE.md) to record the result, acceptance criteria, dependencies, base commit, owner, and authorized write paths. Profile paths are relative to the checkout root.

1. Read the assignment and relevant documents.
2. Check that blocking tasks are complete.
3. Assign one owner for every file that will change.
4. Record interfaces and observable acceptance criteria.
5. Assign an implementer and independent reviewers.

Include only the assigned part of the [implementation plan](../spec/IMPLEMENTATION_PLAN.md) in a task brief. A task identifier alone does not establish readiness. Mark a missing prerequisite `BLOCKED` and explain why.

## Local autonomous work

For a [local assignment](README.md#try-a-local-assignment), `vetomesh-coordinator` can carry the agreed work through independent review in the active session. Use ECC’s `loop-design-check` to define stopping conditions and `continuous-agent-loop` for recovery when needed.

1. **Set limits.** Record the branch, base SHA, existing changes, allowed paths, expected results, and a finite correction budget before delegating. Keep the brief local unless publication is authorized.
2. **Check progress.** After each handoff, record the revision, owners, check results, open findings, remaining attempts, and next action. Use the agreed local path, such as `build/reviews/<task>/progress.md`, or return the checkpoint in the session. Keep private data out.
3. **Correct and verify.** Give the author the smallest failing case. Retry only with new evidence or a changed approach. Count each correction against the budget. Preserve acceptance criteria and existing checks. Repeat affected checks and independent reviews on the updated tree.
4. **Stop or resume.** Stop on success. If progress stalls, a required role or permission is missing, or the budget runs out, report the blocker and the next step. After an interruption, compare the checkpoint with the current branch, HEAD, and diff including new files. Reconcile changes, discard stale results, and resume the first unfinished step with the remaining budget.

Local work ends with a report. A skill cannot authorize additional tasks, privileged operations, scheduled runs, commits, or publication.

## Divide the work

The coordinator delegates work. Other roles return results or ask the coordinator for a separate assignment. Limit concurrency to available slots and independent file ownership. Eight profiles do not require eight parallel sessions.

Use separate worktrees or disjoint paths for parallel writes. Run overlapping tasks in sequence. A worktree separates file changes; it does not isolate network access, credentials, or external clusters.

Authors change only assigned files and necessary tests. Before changing a shared signature, inspect callers and coordinate with the owners of related files. QA may add assigned tests; return product fixes to the author. Architects should change contracts only when the task requires it, not to justify an existing implementation.

## Skills and project constraints

Open the relevant `SKILL.md` at the exact vendored path in the profile. Read a skill only when the task calls for it. Exact paths prevent accidental selection of a same-named personal skill.

| Skill | VetoMesh usage |
|---|---|
| agentic-engineering, iterative-retrieval | Define the task and retrieve only the context needed for each handoff. |
| parallel-execution-optimizer, dispatching-parallel-agents, using-git-worktrees | The coordinator separates independent work. Respect assigned branches and file ownership. |
| architecture-decision-records | Follow the [domain guidance](domain.md) for material decisions. |
| golang-patterns, golang-testing | Follow existing Go interfaces and test observable behavior with the pinned toolchain. |
| receiving-code-review, verification-before-completion | Check findings against the specification and run fresh checks before reporting success. |
| implement-spec | Use only for the assigned set of tasks. |
| implement | Implement the task without closing the ticket or publishing changes independently. |
| tdd | Use the accepted interfaces and criteria; do not reopen decisions about established interfaces. |
| code-review | Run distinct Standards and Spec reviews on the same revision. |
| ponytail-review | Report specific defects without changing the code. |
| ponytail-audit | Use only for a separately assigned audit of a selected scope. |
| to-spec, to-tickets, triage | Use the active GitHub tracker within the user-authorized repository. Do not publish outside the assigned scope. |
| research | Work on a specific question. Request additional delegation from the coordinator. |
| handoff | Save the result to the agreed path without private conversations or credentials. |
| mcp-builder | Use only for a separately assigned MCP server, not the VetoMesh gRPC or plugin ABI. |
| frontend-design, webapp-testing | Use only for separately assigned UI work. |
| wizard | Use for genuinely manual steps within an authorized task. |

Leave skill source files unchanged. Project roles refine how skills are used without altering upstream implementations. If a skill calls for a commit, push, or new branch, apply the current assignment’s constraints first.

## Checks and evidence

Authors run targeted behavioral checks. QA compares outputs to independent expectations from the specification. Tests should not derive the expected output using the same algorithm they test.

For each command, record its working directory, exact invocation, exit code, relevant output, and revision. Use `PASS`, `FAIL`, `BLOCKED`, and `NOT_RUN`. The latter two do not satisfy a mandatory acceptance criterion.

Check the current checkout with:

```bash
make check PYTHON=.venv/bin/python
```

This checks developer tooling, documentation, fixtures, skills, and agent profiles. Go tests also cover contracts and signed OCI releases. Runtime enforcement, kernel compatibility, and performance need separate checks. Use [VALIDATION.md](../spec/VALIDATION.md) for product acceptance criteria.

Privileged kernel tests require an assigned lab profile and explicit authorization. Installing profiles gives no authorization to run working exploits, change production, or modify external credentials.

## Independent review

Authors do not approve their own changes. Review in a session or context independent from the author. Provide requirements and artifacts; the author’s conclusion is not evidence.

Record the base commit and reviewed commit or Git tree. Uncommitted changes also require a tree identifier and full file list, including new files. Changed bytes invalidate the reviews of the affected properties.

For reviewers without shell access, prepare a packet under `build/reviews/<task>/<revision>/`:

- Task brief and acceptance criteria.
- Complete diff, including additions, deletions, renames, file modes, and symlinks.
- Base commit, target commit or tree, file list, and checksums.
- Relevant source, callers, contracts, and tests.
- Check results and their revision.

Build the packet from fixed Git objects or a checkout held unchanged during review. Do not substitute current mutable files for the declared revision. A reviewer returns `BLOCKED` if the packet is incomplete or the revision cannot be established. The packet and its hashes alone do not authenticate its origin.

Code review yields separate `Standards` and `Spec` reports. The coordinator assigns a separate reviewer for each on the same revision. Reviewers do not delegate further, even if a general skill suggests it. Security-sensitive behavior also requires independent security review.

Security-sensitive areas include parsing, identity, trust, broker behavior, privileges, enforcement, applicability, lifecycle, recovery, response, telemetry guarantees, and CI permissions. For other changes, the coordinator may record `NOT_APPLICABLE` with a reason; this cannot replace a required review.

Each finding names the input or state, file and location, observable consequence, violated requirement, and smallest fix. Distinguish defects from style preferences. Review verdicts are `PASS`, `CHANGES_REQUIRED`, and `BLOCKED`. A clean review does not prove that no vulnerabilities exist.

## Integration and closure

1. The author returns the change and evidence to the coordinator.
2. QA and reviewers check the fixed revision.
3. The author addresses blocking findings.
4. Reviewers recheck affected properties in the new revision.
5. The coordinator verifies the integrated tree.
6. The coordinator closes the ticket only after mandatory criteria pass.

[issue-tracker.md](issue-tracker.md) defines the tracker fields. Only the coordinator sets `Lifecycle: resolved`. Partially complete work stays open or blocked with an explanation.

Only the coordinator commits and publishes within the user’s authorization. Preserve the chosen branch. Write directly to `main` only when explicitly authorized. Recheck the remote head before publication and account for concurrent changes. Integrated changes require a new check of affected properties.

## Native profile limits

Claude reviewers have only `Read`, `Grep`, and `Glob`. They read the review packet and return a report. QA executes checks. Other Claude profiles can use their assigned tools within the role and user settings.

A Codex profile does not select a separate sandbox or approval policy. The reviewer instruction not to change files is a workflow rule. You can choose the CLI `read-only` sandbox for a dedicated review session. The client controls connectors and external services separately.

Task brief write paths are not filesystem ACLs. Native profiles and static checkers do not prove that a model honored ownership. The user controls model settings, account permissions, and global project trust.
