Task: T01-C. Go toolchain and CI
Status: ready-for-agent
Lifecycle: resolved
Plan reference: docs/spec/IMPLEMENTATION_PLAN.md, T01.
Goal: reproducible Go build, test, and generation checks alongside existing checks.
Dependencies: none, toolchain preparation parallel with T01-A/B.
Base commit: 231f143f231756f6164c5119decb38d0e20ad2c2
Target branch: main
Assigned author: vetomesh-platform-engineer / implementation_toolchain
Allowed write paths:
  - go.mod
  - go.sum
  - Makefile
  - .github/workflows/ci.yml
  - CONTRIBUTING.md
  - .gitignore
  - scripts/check_go.py
  - scripts/check_generated.py
  - scripts/build_go.py
  - scripts/tools/
  - docs/development/toolchain.md
  - tests/tooling/test_go_checks.py
Acceptance criteria:
  - A verified Go compiler is installed locally in scratch; /usr/bin/go did not provide the compiler.
  - Go and generator versions and dependency pins were verified against primary sources on the research date.
  - go.mod uses github.com/tokenonaut/vetomesh.
  - CI checks Go build, tests, vet, formatting, and Protobuf regeneration with read-only permissions and unchanged sources.
  - One go.mod/go.sum owner integrates the T01-A/B dependencies.
Required checks:
  - go version
  - make check PYTHON=/tmp/vetomesh-bootstrap-venv/bin/python
Lab profile: NOT_APPLICABLE
Publication authorization: coordinator only, main.
Forbidden actions: credentials/global environment modifications, unverified installers, product package writes.
Reviewed implementation tree: 200d517c7a71575c8a21b2a117ccac273bee4e00
Review verdicts: Standards PASS; Spec PASS; Security PASS.
Evidence: [T01](../../../docs/evidence/T01.md)
Closure owner: vetomesh-coordinator
Closed: 2026-12-04
