# VetoMesh specification 0.1.0

**Date:** December 3, 2026. **Status:** implementation design.

VetoMesh uses Go for the control plane, node agent, and SDK. Tetragon is the first planned enforcement backend. Additional enforcement, detection, and application mechanisms must conform to the plugin contracts.

The design includes the cases in the original research. It does not claim that eBPF can universally prevent exploitation.

## Reading order

1. [SPEC.md](SPEC.md): architecture, requirements, and limits.
2. [CONTROL_PLANE.md](CONTROL_PLANE.md): resources, ownership, release channels, responsibilities, and data.
3. [COVERAGE.md](COVERAGE.md): 22 cases, including 15 distinct CVEs.
4. [plugin-api.md](contracts/plugin-api.md): interfaces, types, lifecycle, and transaction semantics.
5. [extension-api.md](contracts/extension-api.md): other extension messages.
6. [scenario.schema.json](contracts/scenario.schema.json): structural JSON Schema Draft 2020-12.
7. [scenario.example.yaml](contracts/scenario.example.yaml): disabled example with no active policy.
8. [VALIDATION.md](VALIDATION.md): P0 invariants, evidence, and acceptance criteria.
9. [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md): tasks and dependency order.
10. [SOURCES.md](SOURCES.md): 48 sources, dates, and known discrepancies.

[coverage.json](coverage.json) contains the machine-readable design matrix. Run `make check` from the repository root. [IMPORT_NOTES.md](IMPORT_NOTES.md) records the source import.

## Verification status

T01 established the Go contracts, generated gRPC bindings, and offline validator. T02 added [signed OCI release verification](../development/trust.md). See the [implementation status](../development/implementation.md) for subsequent work, supported claims, and pending gates.

Documentation and offline tests do not establish deployment, runtime protection, or measured SLOs. All candidate CVE scenarios remain `localValidation=UNTESTED`. Numerical SLOs are design targets.

## Interpretation rules

`OBSERVE`, `DENY_OPERATION`, `DENY_PREREQUISITE`, `CONTAIN`, and `REPLACE_CODE` are distinct commitments. Never substitute one automatically for another.

`vetomesh.security.example/v1alpha1` is a proposed API group with a reserved domain. Adapter and resource names can describe planned components.

`UNSUPPORTED`, `UNKNOWN`, and stale evidence are visible outcomes, not confirmed protection.
