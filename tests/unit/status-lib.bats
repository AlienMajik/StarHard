#!/usr/bin/env bats
# Parsers inside starhard-status, loaded with STARHARD_STATUS_LIB=1 (stops before any check runs).

setup() {
    set --; STARHARD_STATUS_LIB=1 source "$BATS_TEST_DIRNAME/../../starhard-status"
    T="$BATS_TEST_TMPDIR"
}

@test "aide_entries: added, removed, changed; detail headers ignored" {
    printf '%s\n' 'f++++++++++++++++++: /etc/ssh/new_key' 'f------------------: /tmp/gone' \
        'f   ...    .C... : /usr/bin/ls' 'd   ...    ..... : /etc' 'Directory: /etc/x' 'File: /etc/y' \
        'l   ...    .C... : /etc/alternatives/z' 'Entry /x in databases has different attributes: +l' > "$T/aide.log"
    run aide_entries "$T/aide.log"
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = $'added\tf\t/etc/ssh/new_key' ]
    [ "${lines[1]}" = $'removed\tf\t/tmp/gone' ]
    [ "${lines[2]}" = $'changed\tf\t/usr/bin/ls' ]
    [ "${lines[3]}" = $'changed\td\t/etc' ]
    [ "${lines[4]}" = $'changed\tl\t/etc/alternatives/z' ]
    [ "${#lines[@]}" -eq 5 ]
}

@test "SENSITIVE_RE: matches auth/boot/binary paths, not ordinary ones" {
    for p in /etc/shadow /etc/sudoers.d/x /etc/ssh/sshd_config /usr/bin/sudo /usr/local/sbin/x \
             /usr/lib/x86_64-linux-gnu/security/pam_unix.so /boot/vmlinuz /home/a/.ssh/authorized_keys; do
        [[ "$p" =~ $SENSITIVE_RE ]] || { echo "missed $p"; false; }
    done
    for p in /etc/hostname /var/log/syslog /home/a/notes.txt /usr/share/doc/x; do
        ! [[ "$p" =~ $SENSITIVE_RE ]] || { echo "false hit $p"; false; }
    done
}

@test "addr_scope classifies loopback, tailnet, wildcard and LAN" {
    [ "$(addr_scope 127.0.0.1)" = loop ];   [ "$(addr_scope '127.0.0.53%lo')" = loop ];  [ "$(addr_scope '[::1]')" = loop ]
    [ "$(addr_scope '100.67.166.59%tailscale0')" = tailnet ]; [ "$(addr_scope 100.101.1.1)" = tailnet ]
    [ "$(addr_scope '[fd7a:115c:a1e0::1]%tailscale0')" = tailnet ]
    [ "$(addr_scope 100.20.1.1)" = lan ]    # outside 100.64.0.0/10
    [ "$(addr_scope 0.0.0.0)" = any ];      [ "$(addr_scope '*')" = any ];  [ "$(addr_scope '[::]')" = any ]
    [ "$(addr_scope 192.168.1.4)" = lan ]
}

@test "listeners parses ss output (process name and pid)" {
    ss() { cat <<'OUT'
tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))
udp   UNCONN 0 0   *:1716     *:*       users:(("kdeconnectd",pid=37711,fd=20),("kdeconnectd",pid=37711,fd=21))
tcp   LISTEN 0 4096 [::1]:631 [::]:*
OUT
    }
    run listeners
    [ "${lines[0]}" = $'tcp\t0.0.0.0\t22\tsshd\t812' ]
    [ "${lines[1]}" = $'udp\t*\t1716\tkdeconnectd\t37711' ]
    [ "${lines[2]}" = $'tcp\t[::1]\t631\t?\t' ]
}

@test "fw_rules (ufw): ports, ranges, protocols, interface rules, app profiles" {
    ufw() {
        case "$*" in
            "status verbose") printf 'Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n' ;;
            status) cat <<'OUT'
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
Anywhere on tailscale0     ALLOW       Anywhere
60000:61000/udp            ALLOW       Anywhere
53 on eth0                 ALLOW IN    192.168.0.0/16
OpenSSH                    LIMIT       Anywhere
443/tcp                    DENY        Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)
OUT
            ;;
            "app info OpenSSH") printf 'Profile: OpenSSH\nTitle: Secure shell server\n\nPort:\n  22/tcp\n' ;;
        esac
    }
    fw_rules > "$T/rules"
    grep -qx $'tcp\t22\t22\tAnywhere\t-' "$T/rules"
    grep -qx $'any\t1\t65535\tAnywhere\ttailscale0' "$T/rules"
    grep -qx $'udp\t60000\t61000\tAnywhere\t-' "$T/rules"
    grep -qx $'any\t53\t53\t192.168.0.0/16\teth0' "$T/rules"
    ! grep -q $'\t443\t' "$T/rules"                       # DENY is not an allow rule
    ! grep -q '^default' "$T/rules"                       # inbound default is deny
    [ "$(fw_verdict tcp 22 "$T/rules")" = "open Anywhere" ]
    [ "$(fw_verdict udp 60500 "$T/rules")" = "open Anywhere" ]
    [ "$(fw_verdict udp 53 "$T/rules")" = "open-on eth0" ]
    [ "$(fw_verdict tcp 1716 "$T/rules")" = "open-on tailscale0" ]
    # 443 has only a DENY rule: reachable solely through the tailscale0-wide allow
    [ "$(fw_verdict tcp 443 "$T/rules")" = "open-on tailscale0" ]
    grep -v tailscale0 "$T/rules" > "$T/rules2"
    [ "$(fw_verdict tcp 443 "$T/rules2")" = "blocked" ]
}

@test "fw_verdict: no firewall means everything is reachable" {
    printf 'default\tallow\n' > "$T/rules"
    [ "$(fw_verdict tcp 8080 "$T/rules")" = "open Anywhere" ]
}

@test "taint_letters decodes the flags that matter" {
    [ "$(taint_letters 0)" = "" ]
    [ "$(taint_letters 12801)" = "POE" ]     # proprietary + out-of-tree + unsigned (+ warning, ignored)
    [ "$(taint_letters 2)" = "F" ]
    [ "$(taint_letters 8)" = "R" ]
}

@test "pkg_verify: packaged file ok, edited packaged file modified, unknown file unowned" {
    command -v dpkg-query >/dev/null || skip "needs dpkg"
    run pkg_verify /usr/bin/ls
    [[ "$output" == "ok coreutils" ]]
    run pkg_verify "$T"
    [ "$output" = unowned ]
    # a copy of a packaged file at its real path is what an attacker's replacement looks like
    [ "$(id -u)" -eq 0 ] || skip "needs root to modify a packaged file"
    cp /usr/bin/ls "$T/ls.bak"; echo x >> /usr/bin/ls
    run pkg_verify /usr/bin/ls
    cp "$T/ls.bak" /usr/bin/ls
    [ "$output" = "modified coreutils" ]
}
