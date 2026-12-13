Task: T01-B. Strict parser and ValidateContract
Status: ready-for-agent
Lifecycle: resolved
Plan reference: docs/spec/IMPLEMENTATION_PLAN.md, T01; plugin-api.md, parser and semantic gate.
Goal: safely read ScenarioBundle JSON/YAML and validate its structure and semantics without activation.
Dependencies: accepted schema; coordinate T01-A interfaces through the coordinator.
Base commit: 231f143f231756f6164c5119decb38d0e20ad2c2
Target branch: main
Assigned author: vetomesh-go-engineer / implementation_parser
Allowed write paths:
  - internal/domain/contract.go
  - internal/domain/contract_test.go
  - internal/scenario/
  - cmd/vetomesh/
  - tests/fixtures/scenario/
  - docs/spec/contracts/schema.go
  - docs/spec/contracts/schema_test.go
Acceptance criteria:
  - The Go JSON/YAML parser bounds input size, nesting, collections, and numbers; rejects duplicate keys, aliases/tags, unknown fields, and invalid UTF-8.
  - ValidateContract(Document) returns violations. Unknown mandatory effects or schemas are rejected.
  - WORKLOAD_RECREATE requires requiresRestart=true; designOnly requires DISABLED and UNTESTED.
  - Validation uses one pinned schema. Check references, unique IDs, and timestamps separately.
  - PASSED in a manifest never creates a VerifiedBundle or permission to enforce.
  - vetomesh validate FILE returns machine-readable output and a nonzero exit code on rejection.
  - Tests cover the disabled example and safe negative fixtures.
Required checks:
  - go test ./internal/domain ./internal/scenario ./cmd/vetomesh -count=1
  - CLI valid/invalid integration checks
Lab profile: NOT_APPLICABLE
Publication authorization: coordinator only, main.
Forbidden actions: shared go.mod/go.sum edits, uncoordinated schema changes, activation, kernel tests.
Interface coordination: agree on Document/ValidationResult with T01-A. Send dependency requests to the platform owner.
Reviewed implementation tree: 200d517c7a71575c8a21b2a117ccac273bee4e00
Review verdicts: Standards PASS; Spec PASS; Security PASS.
Evidence: [T01](../../../docs/evidence/T01.md)
Closure owner: vetomesh-coordinator
Closed: 2026-12-04
