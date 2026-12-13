Task: T01-A. Domain, Protobuf, and Kubernetes contracts
Status: ready-for-agent
Lifecycle: resolved
Plan reference: docs/spec/IMPLEMENTATION_PLAN.md, T01
Goal: compiled types and lifecycle contract without runtime mutation.
Dependencies: accepted SPEC and plugin-api.md.
Base commit: 231f143f231756f6164c5119decb38d0e20ad2c2
Target branch: main
Assigned author: vetomesh-go-engineer / implementation_contracts
Allowed write paths:
  - internal/domain/types.go
  - internal/domain/types_test.go
  - internal/domain/context.go
  - internal/domain/context_test.go
  - api/proto/
  - api/gen/
  - api/kubernetes/
  - pkg/plugin/
  - scripts/generate-proto.sh
  - docs/development/contracts.md
Acceptance criteria:
  - Closed enums, fail-closed zero values, and stable ABI names.
  - Nullable OperationContext fields and JSON UInt64 string mapping follow the contract.
  - Lifecycle and NativeEnvelope have actual .proto definitions and generated Go bindings.
  - Kubernetes resources implement DeepCopy/runtime.Object and separate spec from status.
  - Typed domain contracts do not authorize enforcement from self-asserted evidence.
  - SDK extension points can be registered; unimplemented methods return explicit UNSUPPORTED.
Required checks:
  - go test ./internal/domain ./api/... ./pkg/plugin/... -count=1
  - protobuf regeneration comparison
Lab profile: NOT_APPLICABLE
Publication authorization: coordinator only, main.
Forbidden actions: shared go.mod/go.sum edits, parser ownership, external mutations, privileged tests.
Interface coordination: the parser owns internal/domain/contract*.go and internal/scenario/; agree on Document/ValidationResult before writing.
Reviewed implementation tree: 200d517c7a71575c8a21b2a117ccac273bee4e00
Review verdicts: Standards PASS; Spec PASS; Security PASS.
Evidence: [T01](../../../docs/evidence/T01.md)
Closure owner: vetomesh-coordinator
Closed: 2026-12-04
