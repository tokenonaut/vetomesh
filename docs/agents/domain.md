# Domain documents

VetoMesh uses one domain context. Current definitions are in the [specification](../spec/SPEC.md) and [plugin contract](../spec/contracts/plugin-api.md). The implementation plan is in [IMPLEMENTATION_PLAN.md](../spec/IMPLEMENTATION_PLAN.md).

If a root `GLOSSARY.md` exists, read it before changing terminology. If `docs/adr/` exists, read the decisions relevant to the task. Add glossary entries and ADRs only for newly defined terms and material decisions. Do not create empty documents just to fill out the structure.

Use effect and evidence identifiers exactly as specified. A plugin is a VetoMesh extension point. A backend is an external engine such as Tetragon. A scenario is a mitigation variant with prerequisites and a verifiable guarantee boundary. Do not use “patch” to imply that all variants of a CVE have been fixed.

If a new decision conflicts with the specification, state the conflict and update the affected documents consistently.
