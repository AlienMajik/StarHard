#!/usr/bin/env bash
# tests/run-systemd.sh [image]
# Boots a throw-away container with systemd as PID 1 and runs tests/systemd-checks.sh in it:
# timers, path units, service results and interrupted runs — what tests/checks.sh cannot see.
# Needs podman (rootless is fine). Log: tests/logs/systemd-<image>.log
set -u
cd "$(dirname "$0")/.." || exit 2
IMG="${1:-docker.io/library/debian:13}"
ENGINE="${ENGINE:-$(command -v podman || true)}"
[[ -n "$ENGINE" ]] || { echo "run-systemd: needs podman (systemd containers)"; exit 2; }
name="starhard-sd-$$"
log="tests/logs/systemd-$(basename "$IMG" | tr ':/' '--').log"
mkdir -p tests/logs
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1; }
trap cleanup EXIT

echo ">>> $IMG (systemd)"
# Install systemd and the tools the checks use, then hand PID 1 to systemd.
"$ENGINE" run -d --name "$name" --systemd=always -v "$PWD:/src:ro" "$IMG" sh -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null &&
    apt-get install -y -qq systemd systemd-sysv dbus aide iproute2 procps python3 util-linux kmod >/dev/null 2>&1 &&
    exec /sbin/init' >/dev/null || { echo "FAIL  could not start the container"; exit 1; }
# wait for systemd to come up (package install happens first)
for _ in $(seq 1 300); do
    s="$("$ENGINE" exec "$name" systemctl is-system-running 2>/dev/null)"
    [[ "$s" == running || "$s" == degraded ]] && break
    sleep 2
done
[[ "$s" == running || "$s" == degraded ]] || { echo "FAIL  systemd did not start ($s)"; "$ENGINE" logs "$name" | tail -20; exit 1; }

if "$ENGINE" exec "$name" bash /src/tests/systemd-checks.sh > "$log" 2>&1; then
    echo "PASS  $IMG (systemd)"; rc=0
else
    echo "FAIL  $IMG (systemd) — $log"; grep -E 'FAIL' "$log" | head -20; rc=1
fi
exit $rc
