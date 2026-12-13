# Ponytail source notes

## Source

- Repository: https://github.com/DietrichGebert/ponytail
- Revision: `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`
- Package version at this revision: `5.3.3`
- License: MIT. The original copyright and permission notice are preserved in `LICENSE`.
- `manifest.json` records the upstream paths, Git blob hashes, SHA-256 hashes, sizes, and modes.

## Included skills

The project vendors four instruction-only skills:

- `ponytail`: complete changes with the least necessary new code.
- `ponytail-review`: review a change and the connected code.
- `ponytail-audit`: audit a repository and rank concrete findings.
- `ponytail-debt`: report deliberate shortcuts recorded in code comments.

Each upstream skill contains only its `SKILL.md`. These files are preserved byte for byte.

## Excluded skills

- `ponytail-help` describes the full plugin, including plugin namespaces, global configuration, automatic session activation, and the Claude Code band. Those features are not included in this project-local copy.
- `ponytail-gain` displays the author's published benchmark. It does not measure this project's code, cost, or execution time.

## Installation scope

The files under `.agents/skills/` provide Markdown instructions to compatible agents. Vendoring these files does not install or enable the native plugin, lifecycle hooks, the band, global configuration, or automatic plugin updates.

No upstream installers or executable adapters are included. Project requirements and instructions remain authoritative. The generic skills do not supply Go, eBPF, or Kubernetes-specific correctness rules.

## Preserved documentation

`README.md` is an unmodified upstream snapshot for provenance. Its plugin installation instructions describe the upstream product, not this vendored installation. Its relative links refer to files in the upstream repository.

Generated `NOTES.md` and `manifest.json` are project metadata. They are excluded from the upstream file hash inventory.
