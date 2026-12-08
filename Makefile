# StarHard developer tasks.  make help
SCRIPTS := StarHard.sh starhard-scan starhard-status starhard-notify tools/build.sh tools/embed.sh tools/release.sh tools/gen-docs.sh \
           tests/checks.sh tests/run-matrix.sh tests/systemd-checks.sh tests/run-systemd.sh tests/run-unit.sh
ENGINE  ?= $(shell command -v podman || command -v docker)

help:
	@echo "make build    rebuild StarHard.sh from src/ and the helpers (run after editing either)"
	@echo "make docs     regenerate docs/CHECKS.md from the --audit checks and docs/controls.tsv"
	@echo "make lint     bash -n + ShellCheck (local shellcheck, else Debian's package in a container)"
	@echo "make test     run tests/checks.sh in a container per distro family (IMAGES='a b' to choose)"
	@echo "make unit     bats unit tests: parsers, persistence diff, AIDE refresh (tests/unit/)"
	@echo "make systemd  boot a systemd container and test timers, path units, interrupted runs"
	@echo "make check    embed --check + lint + unit + test + systemd   (what CI runs)"
	@echo "make release  dist/ with the scripts, SHA256SUMS and a signature (see tools/release.sh)"

build:
	tools/build.sh

embed: build

docs:
	tools/gen-docs.sh

lint:
	@for f in $(SCRIPTS) src/*.sh src/sections/*.sh; do bash -n $$f || { echo "syntax error: $$f"; exit 1; }; done; sh -n tests/in-container.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning $(SCRIPTS); \
	else $(ENGINE) run --rm -v "$(CURDIR):/src:ro" -w /src docker.io/library/debian:12 sh -c \
	  'apt-get update -qq >/dev/null && apt-get install -y -qq shellcheck >/dev/null 2>&1 && shellcheck -S warning $(SCRIPTS)'; fi
	@echo "lint: ok"

test:
	tests/run-matrix.sh $(IMAGES)

unit:
	tests/run-unit.sh

systemd:
	tests/run-systemd.sh

check:
	tools/build.sh --check
	tools/gen-docs.sh --check
	$(MAKE) lint
	$(MAKE) unit
	$(MAKE) test
	$(MAKE) systemd

release:
	tools/release.sh

.PHONY: help build embed docs lint test unit systemd check release
