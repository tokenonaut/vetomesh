PYTHON ?= python3
GO_CHECK_FLAGS ?=

.DEFAULT_GOAL := help
.PHONY: help check check-syntax check-contracts check-spec check-skills check-agents sync-agents test tools build tidy check-go check-generated generate

help:
	@printf '%s\n' \
	  'make check PYTHON=.venv/bin/python  Run all read-only repository checks' \
	  'make tools                         Install pinned Linux amd64 Go and protobuf tools' \
	  'make build                         Build the validator, console and Linux host reporter' \
	  'make tidy                          Update go.mod/go.sum after dependency changes' \
	  'make check-go                      Check Go format, dependencies, build, vet and tests' \
	  'make check GO_CHECK_FLAGS=--race    Also require Go race tests (C compiler required)' \
	  'make check-generated               Compare regenerated protobuf bindings without writes' \
	  'make generate                      Regenerate owned api/gen protobuf bindings' \
	  'make check-contracts               Check schema and disabled fixtures' \
	  'make check-spec                    Check design catalog and local links' \
	  'make docs                          Build the GitHub Pages site in build/site' \
	  'make check-docs                    Validate rendered documentation and links' \
	  'make release VERSION=v0.1.0-rc.1  Package a local Linux amd64 release' \
	  'make check-skills                  Check skill snapshots and aliases' \
	  'make check-agents                  Check native agent profiles and skill references' \
	  'make sync-agents                   Regenerate known native agent profiles' \
	  'make test                          Run tooling regression tests'

check: check-syntax check-docs check-contracts check-spec check-skills check-agents test check-generated check-go

tools:
	$(PYTHON) -B scripts/tools/install.py

build:
	$(PYTHON) -B scripts/build_go.py

tidy:
	$(PYTHON) -B scripts/tools/tidy.py

check-go:
	$(PYTHON) -B scripts/check_go.py $(GO_CHECK_FLAGS)

check-generated:
	$(PYTHON) -B scripts/check_generated.py

generate:
	$(PYTHON) -B scripts/check_generated.py --write

check-syntax:
	$(PYTHON) -B scripts/check_syntax.py

check-contracts:
	$(PYTHON) -B scripts/verify_contracts.py

check-spec:
	$(PYTHON) -B scripts/verify_spec.py

check-skills:
	$(PYTHON) -B scripts/verify_skills.py

check-agents:
	$(PYTHON) -B scripts/verify_agents.py

sync-agents:
	$(PYTHON) -B scripts/render_agents.py --write

test:
	$(PYTHON) -B -m unittest discover -s tests/tooling -p 'test_*.py' -v

.PHONY: docs check-docs release

docs:
	$(PYTHON) -B scripts/build_docs.py

check-docs:
	$(PYTHON) -B scripts/build_docs.py --check

override export RELEASE_VERSION := $(value VERSION)
unexport VERSION
release:
	$(PYTHON) -B scripts/release.py "$${RELEASE_VERSION}"
