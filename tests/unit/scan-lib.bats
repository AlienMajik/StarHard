#!/usr/bin/env bats
# Persistence sweep logic inside starhard-scan, loaded with STARHARD_SCAN_LIB=1.

setup() {
    set --; STARHARD_SCAN_LIB=1 source "$BATS_TEST_DIRNAME/../../starhard-scan"
    T="$BATS_TEST_TMPDIR"
}

@test "pkg_verify is identical in starhard-scan and starhard-status" {
    a="$(STARHARD_SCAN_LIB=1 bash -c 'f=$1; set --; source "$f"; declare -f pkg_verify' _ "$BATS_TEST_DIRNAME/../../starhard-scan")"
    b="$(STARHARD_STATUS_LIB=1 bash -c 'f=$1; set --; source "$f"; declare -f pkg_verify' _ "$BATS_TEST_DIRNAME/../../starhard-status")"
    [ -n "$a" ] && [ "$a" = "$b" ]
}

@test "persist_diff: NEW, CHANGED (content or mode), GONE; unchanged rows are silent" {
    printf '%s\n' $'cron\t/etc/cron.d/a\taaa\t0:0:644' $'cron\t/etc/cron.d/b\tbbb\t0:0:644' \
                  $'suid\t/usr/bin/x\txxx\t0:0:4755' $'shell\t/root/.bashrc\tsss\t0:0:644' > "$T/old"
    printf '%s\n' $'cron\t/etc/cron.d/a\taaa\t0:0:644' $'cron\t/etc/cron.d/b\tBBB\t0:0:644' \
                  $'suid\t/usr/bin/x\txxx\t0:0:6755' $'cron\t/etc/cron.d/new\tnnn\t0:0:644' > "$T/new"
    run persist_diff "$T/old" "$T/new"
    [ "$status" -eq 0 ]
    printf '%s\n' "${lines[@]}" > "$T/out"
    grep -qx $'CHANGED\tcron\t/etc/cron.d/b\tBBB' "$T/out"
    grep -qx $'NEW\tcron\t/etc/cron.d/new\tnnn' "$T/out"
    grep -qx $'CHANGED\tsuid\t/usr/bin/x\txxx' "$T/out"
    grep -qx $'GONE\tshell\t/root/.bashrc\t-' "$T/out"
    ! grep -q '/etc/cron.d/a' "$T/out"
    [ "${#lines[@]}" -eq 4 ]
}

@test "persist_verdict: systemd links into packaged dirs are info, elsewhere alert" {
    run persist_verdict NEW systemd /etc/systemd/system/multi-user.target.wants/a.service '->/usr/lib/systemd/system/a.service'
    [[ "$output" == info* ]]
    run persist_verdict NEW systemd /etc/systemd/system/b.service '->/dev/null'
    [[ "$output" == $'info\tunit masked' ]]
    run persist_verdict NEW systemd /etc/systemd/system/multi-user.target.wants/c.service '->/opt/evil/c.service'
    [[ "$output" == alert* ]]
    run persist_verdict NEW systemd /etc/systemd/system/multi-user.target.wants/d.service '->/home/u/d.service'
    [[ "$output" == alert* ]]
    run persist_verdict GONE cron /etc/cron.d/x -
    [[ "$output" == info* ]]
}

@test "persist_verdict: unowned file is an alert; packaged file matching its package is info" {
    command -v dpkg-query >/dev/null || skip "needs dpkg"
    echo x > "$T/evil"
    run persist_verdict NEW cron "$T/evil" abc
    [[ "$output" == $'alert\tnot from any package' ]]
    run persist_verdict CHANGED suid /usr/bin/passwd abc
    [[ "$output" == info* ]]
}

@test "persist_report with a fixed verdict marks every row as info (re-baseline)" {
    printf '%s\n' $'cron\t/etc/cron.d/a\taaa\t0:0:644' > "$T/old"
    printf '%s\n' $'cron\t/etc/cron.d/a\tzzz\t0:0:644' > "$T/new"
    run persist_report "$T/old" "$T/new" "re-baselined after a StarHard run"
    [ "$output" = $'CHANGED\tcron\t/etc/cron.d/a\tinfo\tre-baselined after a StarHard run' ]
}

@test "persist_inventory: rows have 4 fields, links keep their target, files get a sha256" {
    [ "$(id -u)" -eq 0 ] || skip "reads root-only files"
    run persist_inventory
    [ "$status" -eq 0 ]
    printf '%s\n' "${lines[@]}" | awk -F'\t' 'NF != 4 {bad++} END {exit bad > 0}'
    printf '%s\n' "${lines[@]}" | grep -qP '^pam\t/etc/pam.d/[^\t]+\t[0-9a-f]{64}\t'
}
