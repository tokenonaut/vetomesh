# Agent assignment template

Copy the template into the assigned GitHub issue. Fill in the placeholders with actual values before assignment. Do not invent commit SHAs, test results, or permissions.

```text
Task: <identifier and title>
Status: ready-for-agent
Lifecycle: open
Plan reference: <path and section>
Goal: <observable result>
Acceptance criteria:
  - <testable condition>
Dependencies: <blocking tasks and their required gates, or none>
Base commit: <full SHA>
Target branch: <branch authorized by the assignment>
Allowed write paths:
  - <path or bounded directory>
Assigned author: <profile and separate session>
Assigned reviewers:
  - <profile, session, Standards or Spec lens>
Public interfaces under test: <interfaces and observable effects>
Required checks:
  - <command or test criterion>
Lab profile: <exact profile or NOT_APPLICABLE>
Publication authorization: <instruction and allowed scope, or absent>
Forbidden actions: <assignment constraints>
Review packet: <path, completed after implementation>
```

## Author or QA result

```text
Task: <identifier>
Role/session: <profile and session>
Revision: <commit SHA or Git tree SHA>
Changed paths: <list>
Acceptance results:
  - <criterion>: PASS | FAIL | BLOCKED | NOT_RUN
Commands:
  - cwd: <directory>
    command: <exact command>
    exit_code: <code>
    evidence: <path or relevant output>
Unverified properties: <list>
Blocking findings: <list or none>
Next action: <specific action>
```

## Reviewer result

```text
Task: <identifier>
Reviewer/session: <independent session>
Base commit: <full SHA>
Reviewed revision: <commit SHA or Git tree SHA>
Lens: Standards | Spec | Security
Scope read: <packet and additional files>
Findings:
  - severity: blocking | nonblocking
    location: <path and section>
    condition: <specific input or state>
    consequence: <observable violation>
    requirement: <source of the requirement>
    fix: <minimal correction>
Verdict: PASS | CHANGES_REQUIRED | BLOCKED
Not checked: <material limitations>
```

The saved report applies only to its named revision. When bytes change, the coordinator assigns a new review of the affected properties.
