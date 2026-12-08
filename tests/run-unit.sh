#!/usr/bin/env bash
# tests/run-unit.sh — bats unit tests (tests/unit/*.bats). Uses a local bats if there is one,
# otherwise a throw-away Debian container with bats, dpkg and dotlockfile (runs as root there,
# so the tests that need root run too).
set -u
cd "$(dirname "$0")/.." || exit 2
if command -v bats >/dev/null 2>&1 && [[ "${UNIT_IN_CONTAINER:-0}" != 1 ]]; then
    exec bats tests/unit
fi
ENGINE="${ENGINE:-$(command -v podman || command -v docker || true)}"
[[ -n "$ENGINE" ]] || { echo "run-unit: needs bats, or podman/docker"; exit 2; }
exec "$ENGINE" run --rm -v "$PWD:/src:ro" -w /src docker.io/library/debian:13 sh -c '
    apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bats liblockfile-bin procps >/dev/null 2>&1 &&
    bats tests/unit'
