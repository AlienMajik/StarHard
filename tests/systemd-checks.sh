#!/usr/bin/env bash
# StarHard checks that need a real systemd (PID 1): timers, path units, service results, stopping a
# unit part-way. Runs inside a container booted with systemd — see tests/run-systemd.sh.
# The container checks (tests/checks.sh) cannot see any of this: without systemd these take skip paths.
set -u
FAILS=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS+1)); }
step() { echo; echo "=== $*"; }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi; }
wait_for() {
    # wait_for <seconds> <command...> — poll until the command succeeds
    local n="$1"; shift
    while [[ $n -gt 0 ]]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; n=$((n-1)); done
    return 1
}
latest() { ls -t "$@" 2>/dev/null | head -1; }

SH="bash /src/StarHard.sh"
mkdir -p /var/log/starhard

step "apply sections 10 (AIDE) and 11 (scanners, timers, helpers)"
if $SH -y --sections 10,11 > /tmp/apply.log 2>&1; then ok "apply exits 0"; else fail "apply exit code $?"; tail -20 /tmp/apply.log; fi
check "AIDE baseline exists"                  test -s /var/lib/aide/aide.db
for t in starhard-scan.timer starhard-notify.timer starhard-persist.timer; do
    check "$t enabled and active"             bash -c "systemctl is-enabled -q $t && systemctl is-active -q $t"
done
check "starhard-aide-refresh.path armed"      systemctl is-active -q starhard-aide-refresh.path
check "volatile-path exclusions installed"    test -s /etc/aide/aide.conf.d/90_starhard_volatile
check "local exclusion file created"          test -e /etc/aide/aide.conf.d/91_starhard_local
check "persistence snapshot taken after the run" test -s /var/lib/starhard/persist.snapshot

step "AIDE rules: churn excluded, persistence spots still watched"
aide_watches() { aide -c /etc/aide/aide.conf -p "f:$1" 2>/dev/null | grep -q '^\[x\]'; }
aide_skips()   { aide -c /etc/aide/aide.conf -p "f:$1" 2>/dev/null | grep -q '^\[ \]'; }
for p in /root/.cache/x /home/u/Downloads/a.iso /home/u/.config/BraveSoftware/Brave-Browser/Default/Cache/y \
         /tmp/x /var/lib/flatpak/repo/objects/ab/cd; do
    check "not watched: $p"                   aide_skips "$p"
done
for p in /home/u/.bashrc /home/u/.config/autostart/a.desktop /home/u/.ssh/authorized_keys /usr/bin/sudo \
         /home/u/.config/BraveSoftware/Brave-Browser/Default/Extensions/x/manifest.json /var/lib/flatpak/app/x; do
    check "watched: $p"                       aide_watches "$p"
done

step "AIDE refresh: stopped part-way (shutdown, reboot) must not drop the refresh"
systemctl stop starhard-aide-refresh.path
rm -f /var/lib/starhard/aide-refresh-needed
sum0="$(sha256sum /var/lib/aide/aide.db | cut -c1-64)"
systemd-run --unit=t-refresh --quiet /usr/local/sbin/starhard-aide-refresh
if wait_for 30 pgrep -x aide; then ok "refresh started aide"; else fail "aide never started"; fi
systemctl stop t-refresh
check "flag restored after the stop"          test -e /var/lib/starhard/aide-refresh-needed
check "report says INTERRUPTED"               bash -c "tail -1 '$(latest /var/log/starhard/aideupd-*.log)' | grep -q INTERRUPTED"
check "old baseline kept"                     bash -c "[ \"\$(sha256sum /var/lib/aide/aide.db | cut -c1-64)\" = '$sum0' ]"
check "AIDE lock released"                    test ! -e /run/aide/dailyaidecheck.lock
check "no aide left running"                  bash -c '! pgrep -x aide'
systemctl reset-failed t-refresh 2>/dev/null

step "AIDE refresh: a completed run replaces the baseline"
rm -f /var/lib/starhard/aide-refresh-needed
if /usr/local/sbin/starhard-aide-refresh; then ok "refresh exits 0"; else fail "refresh exit code $?"; fi
check "report says baseline replaced"         bash -c "tail -1 '$(latest /var/log/starhard/aideupd-*.log)' | grep -qx 'StarHard: baseline replaced'"
check "baseline changed"                      bash -c "[ \"\$(sha256sum /var/lib/aide/aide.db | cut -c1-64)\" != '$sum0' ]"
id _aide >/dev/null 2>&1 && check "baseline owned by _aide (Debian's daily check user)" bash -c '[ "$(stat -c %U /var/lib/aide/aide.db)" = _aide ]'
check "flag cleared"                          test ! -e /var/lib/starhard/aide-refresh-needed

step "AIDE refresh: a stale aide.db.new is never promoted"
cp /var/lib/aide/aide.db /tmp/db.before
echo junk > /var/lib/aide/aide.db.new; touch -d '2 hours ago' /var/lib/aide/aide.db.new
mkdir -p /tmp/fakebin; printf '#!/bin/sh\nexit 0\n' > /tmp/fakebin/aide; chmod +x /tmp/fakebin/aide
if PATH="/tmp/fakebin:$PATH" /usr/local/sbin/starhard-aide-refresh; then fail "refresh claimed success without a new database"; else ok "refresh fails when aide writes nothing"; fi
check "baseline untouched"                    cmp /tmp/db.before /var/lib/aide/aide.db
rm -f /var/lib/aide/aide.db.new
systemctl start starhard-aide-refresh.path

step "persistence sweep through its timer's service"
echo '* * * * * root /tmp/.x/run' > /etc/cron.d/zz-planted
useradd -m pu 2>/dev/null; mkdir -p /home/pu/.config/autostart
printf '[Desktop Entry]\nExec=/home/pu/.u\n' > /home/pu/.config/autostart/upd.desktop
if systemctl start starhard-persist.service; then ok "starhard-persist.service succeeds"; else fail "starhard-persist.service failed"; fi
plog="$(latest /var/log/starhard/persist-*.log)"
check "planted cron job reported as alert"    grep -qP '^NEW\tcron\t/etc/cron.d/zz-planted\talert' "$plog"
check "planted autostart reported as alert"   grep -qP '^NEW\tautostart\t/home/pu/.config/autostart/upd.desktop\talert' "$plog"
/usr/local/sbin/starhard-status > /tmp/st1.txt 2>&1; rc=$?
check "status flags the persistence changes"  grep -q "change(s) where malware persists" /tmp/st1.txt
[ $rc -eq 1 ] && ok "status exit code 1" || fail "status exit code $rc"
/usr/local/sbin/starhard-scan --persist-ack >/dev/null
/usr/local/sbin/starhard-status > /tmp/st2.txt 2>&1
check "after --persist-ack the changes are no longer flagged" bash -c '! grep -q "change(s) where malware persists" /tmp/st2.txt'
systemctl start starhard-persist.service
check "unchanged system: sweep writes no new report" bash -c "[ '$(latest /var/log/starhard/persist-*.log)' = '$plog' ] || ! grep -q '^NEW' '$(latest /var/log/starhard/persist-*.log)'"

step "job health in starhard-status"
systemctl start starhard-notify.service
/usr/local/sbin/starhard-status > /tmp/st3.txt 2>&1
check "a finished run is reported with its age" grep -Eq 'Daily alerting: last run [0-9]+h ago, succeeded' /tmp/st3.txt
mkdir -p /etc/systemd/system/starhard-persist.service.d
printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > /etc/systemd/system/starhard-persist.service.d/zz-break.conf
systemctl daemon-reload; systemctl start starhard-persist.service 2>/dev/null
/usr/local/sbin/starhard-status > /tmp/st4.txt 2>&1
check "a failed run is flagged"               grep -Eq '!!.*Daily persistence sweep: last run .*FAILED' /tmp/st4.txt
rm -rf /etc/systemd/system/starhard-persist.service.d; systemctl daemon-reload; systemctl reset-failed starhard-persist.service
echo 'Daily persistence sweep' > /etc/starhard/status-accept
systemctl start starhard-persist.service
/usr/local/sbin/starhard-status --json > /tmp/st5.json 2>&1
check "status --json still valid"             python3 -c 'import json; json.load(open("/tmp/st5.json"))'
rm -f /etc/starhard/status-accept

step "status sections present"
for h in "StarHard jobs" "Persistence" "Kernel modules" "Network exposure" "Boot chain"; do
    check "section: $h"                       grep -q "== $h" /tmp/st3.txt
done
if grep -nE 'unbound variable|command not found|syntax error' /tmp/st*.txt; then fail "shell errors in status output"; else ok "no shell errors in status output"; fi

echo
if [ $FAILS -eq 0 ]; then echo "RESULT: all systemd checks passed"; else echo "RESULT: $FAILS systemd check(s) FAILED"; fi
exit $(( FAILS > 0 ))
