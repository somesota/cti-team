# Setup of cti-team and of one workspace. Run `make` for the list. Nothing here deletes data.
#   make install WORKSPACE=~/lab ORG=myorg
#   GHIDRA=<dir> GHIDRA_EXTENSION=<dir> build the Ghidra image from local folders instead of the download
#   REPYTHONNET=<dir> build the RePythonNET image from your checkout instead of the fetch
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
WORKSPACE ?= $(HOME)/lab
ORG ?=
EXTRAS ?= [hunt]
GHIDRA ?=
GHIDRA_EXTENSION ?=
REPYTHONNET ?=
SAMPLES = $(abspath $(WORKSPACE))/samples
IN_WORKSPACE = cd "$(WORKSPACE)" &&

# Targets run in the order written, also under make -j: install depends on it.
.NOTPARALLEL:
.PHONY: help install tool workspace sandbox stix ghidra repythonnet doctor mount test lint

help: ## this list
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  make %-11s %s\n", $$1, $$2}'
	@echo "  variables: WORKSPACE=$(WORKSPACE)  ORG=$(ORG)  GHIDRA=$(GHIDRA)  GHIDRA_EXTENSION=$(GHIDRA_EXTENSION)  REPYTHONNET=$(REPYTHONNET)"

install: tool workspace sandbox stix ghidra repythonnet doctor ## full setup, in order; safe to run again after a failure

tool: ## install the cti-team command with uv (EXTRAS= leaves out the hunt providers)
	uv tool install --editable '.$(EXTRAS)'

workspace: ## create the workspace (never overwrites); ORG is required the first time
	@if [ -f "$(WORKSPACE)/cti-team.toml" ]; then echo "kept     $(WORKSPACE)"; \
	elif [ -z "$(ORG)" ]; then echo "error: ORG is required to create a workspace: make install WORKSPACE=<folder> ORG=<name>" >&2; exit 2; \
	else cti-team init "$(WORKSPACE)" --org "$(ORG)"; fi

sandbox: ## build the sandbox image from the workspace's sandbox-env/ (needs Docker and the package index)
	$(IN_WORKSPACE) cti-team sandbox build

stix: ## build the venv of the STIX scripts (/stix), if missing
	@if [ -f "$(WORKSPACE)/sandbox-env/stix/.venv/pyvenv.cfg" ]; then echo "kept     sandbox-env/stix/.venv"; \
	else "$(WORKSPACE)/sandbox-env/install.sh"; fi

ghidra: ## build the Ghidra image if missing: downloads Ghidra and GhidrAssistMCP (600 MB), or uses GHIDRA and GHIDRA_EXTENSION
	@if docker image inspect local/ghidra-headless-mcp >/dev/null 2>&1 && [ -z "$(GHIDRA)" ]; then \
	  echo "kept     local/ghidra-headless-mcp"; \
	else $(IN_WORKSPACE) cti-team ghidra build $(if $(GHIDRA),--ghidra "$(GHIDRA)" --extension "$(GHIDRA_EXTENSION)"); fi

repythonnet: ## build the RePythonNET image if missing: fetches SEKOIA-IO/RePythonNET-MCP at the pinned commit, or uses REPYTHONNET
	@if ! grep -Eq '^dotnet *= *"repythonnet"' "$(WORKSPACE)/cti-team.toml"; then \
	  echo "skipped  the dotnet slot of $(WORKSPACE) is not filled by repythonnet"; \
	elif docker image inspect local/repythonnet-mcp:1056cfd >/dev/null 2>&1 && [ -z "$(REPYTHONNET)" ]; then \
	  echo "kept     local/repythonnet-mcp:1056cfd"; \
	else $(IN_WORKSPACE) cti-team repythonnet build $(if $(REPYTHONNET),--source "$(REPYTHONNET)"); fi

doctor: ## state of the workspace and of the tools; a FAIL line names what is left to do
	@$(IN_WORKSPACE) cti-team doctor || true

mount: ## put samples/ on a noexec mount (uses sudo; lasts until reboot, /etc/fstab makes it permanent)
	@if findmnt -n -o OPTIONS --target "$(SAMPLES)" | grep -qw noexec; then echo "kept     $(SAMPLES) is noexec"; \
	else sudo mount --bind "$(SAMPLES)" "$(SAMPLES)" && sudo mount -o remount,bind,noexec,nosuid,nodev "$(SAMPLES)" \
	  && echo "mounted  $(SAMPLES) noexec"; fi

test: ## run the test suite (offline, no key, no sample)
	uv run --with pytest pytest -q

lint: ## check the Python code with ruff (settings in pyproject.toml); FIX=1 applies the fixes
	uvx ruff check $(if $(FIX),--fix) cli tests
