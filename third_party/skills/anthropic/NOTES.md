# Anthropic skills

Source: <https://github.com/anthropics/skills>.

This snapshot vendors four development skills at the revision recorded in `manifest.json`: `frontend-design`, `webapp-testing`, `skill-creator`, and `mcp-builder`. Complete skill directories are retained at `.agents/skills/<name>`. All upstream bytes, relative supporting paths, and executable modes remain unchanged.

Each selected skill includes its own Apache-2.0 `LICENSE.txt`. The original root `THIRD_PARTY_NOTICES.md` is retained in this directory. The root README is referenced at the upstream repository URL instead of copied because the repository has no root license. The root notice identifies separate licenses for other upstream assets and dependencies. It does not replace the selected skills' individual license files.

## Omitted skills

The following skills are outside this project's selected development scope: `academy-guide`, `algorithmic-art`, `brand-guidelines`, `canvas-design`, `claude-api`, `discernment-nudge`, `docx`, `internal-comms`, `pdf`, `pptx`, `slack-gif-creator`, `theme-factory`, `web-artifacts-builder`, and `xlsx`.

`doc-coauthoring` and `template/SKILL.md` are also omitted. The pinned tree contains no root license and no license file in either directory. Their SKILL.md files do not declare a license. The inspected files therefore do not establish reuse terms for those two paths.

At this pinned revision, all 18 per-skill `LICENSE.txt` files contain Apache-2.0, including the omitted document skills. Older search results that show restrictive document-skill licenses do not describe this snapshot. No document-skill assets or bundled fonts are included here.

Upstream plugin descriptors, repository automation, and unrelated project files are omitted.

## Optional runtime dependencies

`frontend-design` contains instructions only. `webapp-testing` uses Python and Playwright. Its server helper launches commands supplied to it.

`skill-creator` uses Python and PyYAML for validation and packaging. Its optional evaluation and description loops invoke the Claude CLI. `mcp-builder` provides Python and TypeScript MCP guidance. Its optional evaluator requires the `anthropic` and `mcp` Python packages.

These optional tools are separate from VetoMesh's Go build. Vendoring the skills does not install dependencies, execute scripts, or select a different application language. Project instructions and the user's current task control any later execution.

`manifest.json` records every copied upstream file, including this directory's upstream notices. Generated `manifest.json` and `NOTES.md` are excluded from its file hashes.
