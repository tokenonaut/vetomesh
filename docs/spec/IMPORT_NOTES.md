# VetoMesh specification import

**Imported:** December 4, 2026.
**Source:** Runtime Mitigation Platform 0.1.0, December 3, 2026.

## Changes during import

1. Renamed the project to VetoMesh.
2. Replaced project identifiers prefixed with `rmp.*` with `vetomesh.*`.
3. Changed the proposed Protobuf namespace from `rmp` to `vetomesh`.
4. Replaced the private report link with a description of source R0.
5. Directed implementation agents to repository `AGENTS.md`.
6. Moved checks into portable scripts and CI.

The `vetomesh.security.example/v1alpha1` group uses a reserved domain. Replace it with a domain the team controls before real deployment. The research date is unchanged. Import does not mean all sources were checked again.

## Historical results

The original ZIP's saved checksums, summaries, and JSON PASS reports are not included as current results. Renamed files and paths are not byte-identical to the source artifact.

Run `make check` from the repository root. These checks do not establish future agent behavior, CVE protection, or SLOs. The proposed CVE scenarios remain `UNTESTED`.
