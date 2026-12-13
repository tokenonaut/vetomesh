# Matt Pocock skills

Source: <https://github.com/mattpocock/skills>.

This snapshot vendors the 20 `skills/engineering` skills and the 7 `skills/productivity` skills at the revision recorded in `manifest.json`. Directories are flattened into `.agents/skills/<name>` for project discovery. All upstream bytes, relative supporting paths, and executable modes remain unchanged.

Both stable groups are retained because engineering workflows invoke productivity skills such as `grilling` and `writing-for-agents`. The `ask-matt` router also references the stable productivity workflows. The original root `README.md` and MIT `LICENSE` are retained in this directory. The category READMEs from `skills/engineering/README.md` and `skills/productivity/README.md` are retained as `engineering-README.md` and `productivity-README.md`.

## Omitted skills

The experimental `skills/in-progress` group is omitted: `chief-of-staff`, `claude-handoff`, `loop-me`, `perfect-docs`, `setup-ts-deep-modules`, `software-factory`, `writing-beats`, `writing-fragments`, and `writing-shape`.

The optional `skills/misc` group is omitted: `git-guardrails-claude-code`, `migrate-to-shoehorn`, `scaffold-exercises`, and `setup-pre-commit`. These are outside this project's selected development workflow.

Upstream plugin descriptors, repository automation, and unrelated project files are omitted. No per-skill license exception appears in the pinned source tree. The retained root MIT license applies to this selected snapshot.

## Project use

Use the project specification, repository instructions, and existing toolchain when applying these language-neutral workflows. TypeScript examples do not select the implementation language for VetoMesh. Preserve the upstream skill names because skills refer to each other by name.

Some orchestration skills can create commits, branches, tickets, or comments when invoked. Vendoring these files does not execute those workflows or grant additional permission. Project instructions and the user's current task control their scope.

`manifest.json` records every copied upstream file, including this directory's upstream README and license. Generated `manifest.json` and `NOTES.md` are excluded from its file hashes.
