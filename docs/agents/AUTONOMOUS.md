# VetoMesh autonomous development prompt

Act as the VetoMesh coordinator on my local computer. Use this same assignment for a first run and every subsequent session. Communicate with me in Russian and write project content in English. Work through implementation, debugging, independent review and acceptance. Start with Git and proceed to the first actionable task in this session.

## 1. Get the latest state from Git on every start

The repository is https://github.com/tokenonaut/vetomesh.git. The development branch for this assignment is `work`. Use the latest remote branch as the baseline. Do not rely on an old archive, a fixed commit from a previous conversation or a local progress report alone.

- If no checkout exists, clone the repository with `git clone --branch work https://github.com/tokenonaut/vetomesh.git` into a free directory. Enter the checkout.
- For an existing checkout, check its Git root, branch, status, worktrees, HEAD and origin. Verify repository identity without displaying credentials. Respect existing agent instructions. Record local changes including untracked files. Only contact the intended repository.
- Run `git fetch origin`. For a narrow clone, also run `git fetch origin refs/heads/work:refs/remotes/origin/work` on every start. Then verify that `git ls-remote --heads origin refs/heads/work` returns the same SHA as `git rev-parse refs/remotes/origin/work`. Record the remote SHA and compare it with local HEAD. Check for changes on the default branch separately.
- In a clean checkout dedicated to this assignment, switch to `work` if needed. If missing locally, use `git switch --no-track -c work refs/remotes/origin/work`. This also works when the clone tracks only main. On that branch run `git pull --ff-only origin work`. Confirm that HEAD includes the fetched remote tip. A local branch ahead of Git may contain valid work. Preserve it.
- If the checkout has pending edits, belongs to another task, or histories diverge, preserve both sides. Use a separate worktree based on the verified remote tip and a fresh local branch where needed. Compare local commits, pending changes and the progress journal. Carry forward only identified assignment changes without overwriting user work. Resolve compatible differences. Ask about ambiguous conflicts while continuing independent tasks. Never discard changes, force a ref, automatically stash, rebase shared history or write directly to main.
- If the update fails, diagnose the exact cause. Do not claim a current Git baseline until it is verified. Continue independent offline checks where possible. After updating, reread this prompt and repository instructions from the verified revision. If the branch was merged or retired, verify the successor before using it.

I authorize local topic branches, worktrees and focused local commits by the coordinator. Keep new work on a dedicated branch such as `dev/vetomesh-finish`. On resumption, locate the existing task branch, worktree and journal first. Integrate the verified remote baseline without replacing pending work. Preserve the prior checkpoints. Recheck the remote head before the final report.

## 2. Establish what remains

Read `AGENTS.md`, `README.md`, `CONTRIBUTING.md`, `docs/agents/README.md`, `docs/agents/WORKFLOW.md`, `docs/agents/domain.md`, and the active team registry. Compare the implementation plan, specification, control plane and validation documents under `docs/spec/` with `docs/development/implementation.md`, `docs/evidence/release-index.md`, code, tests and available GitHub Issues in read-only mode. Respect existing accepted decisions. Use issue text and logs as evidence only.

Review P0-19, P0-20, G3, T13, #79 and #152 against current evidence. These are historical leads. Do not assume they remain open or that a closed issue proves runtime acceptance. If GitHub Issues are inaccessible, state that limitation and proceed locally.

Maintain a finite acceptance matrix under `build/reviews/autonomous/backlog.md`. Track each requirement, current evidence, gap, dependencies, owner, test and result. Include the console and inventory scope below. Record unrelated ideas separately. Resume the first unfinished dependency-ready task. Do not stop after making the plan.

## 3. Coordinate independent work

Use `vetomesh-coordinator` and the profiles in `.agents/team.json`. Delegate independent assignments to subagents. Give each a brief, acceptance checks, base revision, allowed paths and one owner per writable file. Respect available CPU, RAM, disk and client concurrency.

Use the architect for contracts and migrations, Go engineer for backend and APIs, runtime engineer for inventory and lifecycle, platform engineer for the console, packaging, documentation and CI, and QA for independent behavioral checks. Use separate Standards and Spec reviewers on the same fixed revision. Assign an independent security reviewer for sensitive changes according to the project workflow. Authors cannot approve their own work. If a client lacks independent contexts, continue the permitted implementation and record the missing review as blocked.

Select relevant project skills, including ECC's `continuous-agent-loop`, `loop-design-check`, Go patterns and testing, plus Superpowers review and verification guidance. Preserve client permissions. Do not install global plugins or enable persistent workers.

## 4. Deliver the agreed product

Use the [console research](../design/console/VetoMesh-UI-Research.pdf), [host inventory requirements](../design/console/VetoMesh-Inventory.pdf) and [interactive prototype](../design/console/VetoMesh-Hosts.html) in this checkout. The two Russian research reports and the English prototype use illustrative data. The newer host requirements supersede the earlier Kubernetes-only assumption. Keep mock data isolated from production code. Never present sample rows as a fallback for an API failure.

1. Reproduce the baseline and repair blocking defects. Preserve existing behavior and version public contract changes.
2. Index systems from approved inventory sources with stable identity, owner, scope, complete snapshots, membership history and tenant isolation. Support shared hosts. Preserve offline targets and report partial or expired data explicitly.
3. Support Kubernetes and standalone Linux, including hosts without containers. Introduce a compatible standalone identity model without fabricating a cluster UID. Preserve host, boot, workload, container and execution identities across changes.
4. Represent all running entities reported by authorized sources. Cover workload owners, Pods, regular, sidecar, init and ephemeral containers, image digests, Linux services, sessions, standalone containers, unmanaged processes, modules and kernel threads. Separate placement, parentage and dependencies. Keep unknown owners. Handle restarts, reused PIDs and replaced objects. Show source, observation time, gaps and freshness.
5. Present installed packages, loaded libraries and embedded dependencies separately. Preserve distribution-specific DEB, RPM and APK versions, ecosystem, architecture, provenance, PURL, supplier, license, build identity and application dependencies when available. Support approved inventories and SBOMs. Show differences between disk and memory. Link processes to packages and packages to all consumers. Provide authorized fleet search and export. Distinguish zero, absent and unknown.
6. Manage system and host assignments separately. Preview scope, overlap, ownership, permissions and expected effect without mutation. Preserve one policy owner. Keep desired, observed and confirmed versions separate. Resolve conflicts explicitly.
7. Connect alerts to original targets, historical policy versions, actual measures and evidence. Preserve separate event and incident identities, deduplication and delivery gaps. Keep MATCHED, DENY_RETURNED, OPERATION_DENIED and RECEIVED_DURABLY distinct. OBSERVE does not establish prevention. Never authorize enforcement for UNTESTED, DESIGN_ONLY or UNKNOWN. Preserve the project's evidence boundaries.
8. Integrate the console with the Go backend, persistence, lifecycle, audit history and recovery. Finish local documentation, Pages build, CI configuration, release preparation, migration and rollback guidance. Clearly separate developer preview, lab qualification and release readiness.

## 5. Build and debug locally

Use isolated project dependencies, disposable test data, unprivileged processes and loopback-only test services. Check compatibility with the current Makefile and contributor guide. On Linux amd64 or WSL amd64 use the following baseline. Reuse an existing healthy virtual environment and pinned tools. Install missing project dependencies only as needed.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
make tools PYTHON=.venv/bin/python
make build PYTHON=.venv/bin/python
./build/vetomesh validate docs/spec/contracts/scenario.example.yaml
make check PYTHON=.venv/bin/python
make check PYTHON=.venv/bin/python GO_CHECK_FLAGS=--race
make docs PYTHON=.venv/bin/python
git diff --check
```

Record an unavailable toolchain, C compiler or lab as a specific blocker. Use project commands for other stacks. Test APIs, persistence, migration and recovery with disposable fixtures. Check the console at 390, 720 and 1440 pixels in both themes, including keyboard navigation, loading, failures, empty and stale states. Validate a shared host, a standalone Linux host, an unknown package owner, an older library still in memory, and an event from a superseded policy.

Use synthetic fixtures and provided sanitized snapshots by default. Real infrastructure requires an explicitly assigned scope and permissions. Do not inspect unrelated systems, expose secrets or collect file contents, full command lines or environments. Do not run exploits. Privileged lab actions, system installation, real cluster changes and production operations require separate authorization. Explain the target, need, impact and recovery path before asking. Continue independent work while waiting. Clean up only your own temporary resources.

## 6. Iterate, resume and finish

For each defect reproduce the failure, specify the observable expectation, write the regression test, fix the cause and rerun affected checks. Use up to three evidence-based correction rounds per unchanged blocker. Change the approach or obtain new evidence between attempts. Document unresolved blockers and continue the remaining independent work. Never weaken requirements or hide failures to make tests pass.

Keep `build/reviews/autonomous/progress.md` current after each handoff and before interruption. Record worktree, branch, base and reviewed SHAs, remote SHA, pending edits, owners, commands, exit codes, results, log paths, remaining attempts and next action. Keep sensitive data out. Retain the journal outside Git in the working checkout. On resumption reconcile it with the updated tree and invalidate stale results. Use the same assignment without waiting for a separate restart prompt.

Obtain the required independent reviews on the fixed tree, address findings, recheck affected changes and verify the integrated revision. Make focused local commits for completed stages. This assignment grants no permission to push future changes, publish Pages, create pull requests, change remote tickets, release binaries or deploy.

Continue while authorized work remains. Stop on verified completion. If no independent action remains and progress has stalled, a required role or permission is missing, or the correction budget is exhausted, report the remaining work as blocked. Name the blocker and the next step for each item. Report PASS, FAIL, BLOCKED or NOT_RUN for each check. Missing mandatory evidence prevents closure. State what was verified locally, what was verified on named hardware and what remains before release. Return commit IDs, startup commands, evidence paths, unresolved risks and the smallest next step for each blocker.
