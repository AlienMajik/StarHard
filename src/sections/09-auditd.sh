#===============================================================================
# 9. auditd
#===============================================================================
audit_dedupe() {
    # audit_dedupe <our-file>  — stdin: our rules; stdout: our rules minus any watch path or
    # syscall rule already present in ANOTHER file under /etc/audit/rules.d/. auditctl aborts the
    # whole load on the first duplicate ("Rule exists"), which then fails audit-rules.service and auditd.
    local ours="$1" other
    local -a others=()
    for other in /etc/audit/rules.d/*.rules; do
        [[ -f "$other" && "$other" != "$ours" ]] && others+=("$other")
    done
    if [[ ${#others[@]} -eq 0 ]]; then cat; return 0; fi
    awk -v ourfile="$ours" '
        function norm(l) { gsub(/[ \t]+/, " ", l); sub(/^ /, "", l); sub(/ $/, "", l); return l }
        FILENAME != "-" {
            line = norm($0)
            if (line ~ /^-w /) { split(line, f, " "); paths[f[2]] = FILENAME }
            else if (line ~ /^-a /) { sub(/ -k [^ ]+$/, "", line); rules[line] = FILENAME }
            next
        }
        {
            line = norm($0)
            if (line ~ /^-w /) {
                split(line, f, " ")
                if (f[2] in paths) { print "# skipped (already watched in " paths[f[2]] "): " $0; next }
            } else if (line ~ /^-a /) {
                key = line; sub(/ -k [^ ]+$/, "", key)
                if (key in rules) { print "# skipped (already in " rules[key] "): " $0; next }
            }
            print
        }' "${others[@]}" -
}

audit_conf_raise() {
    # audit_conf_raise <key> <minimum> — set a numeric auditd.conf value unless it is already higher
    local f=/etc/audit/auditd.conf cur
    cur="$(awk -F= -v k="$1" '{key=$1; gsub(/[[:space:]]/,"",key)} key==k {v=$2; gsub(/[[:space:]]/,"",v); print v; exit}' "$f")"
    if [[ "$cur" =~ ^[0-9]+$ ]]; then
        [[ "$cur" -ge "$2" ]] && return 0
        sed -i -E "s/^[[:space:]]*$1[[:space:]]*=.*/$1 = $2/" "$f"
    else
        echo "$1 = $2" >> "$f"
    fi
}

sec_auditd() {
    command -v auditctl >/dev/null 2>&1 || { info "auditd not installed — skipping"; return 0; }
    local arches="b64"
    [[ "$ARCH" == "x86_64" ]] && arches="b64 b32"
    # aarch64/riscv64 have no legacy unlink/rename/chmod/chown/lchown syscalls — only the *at variants.
    # auditctl aborts the whole rule load on an unknown syscall name.
    local sc_delete="unlinkat,renameat,renameat2" sc_perm="fchmod,fchmodat,fchown,fchownat" sc_open="openat,openat2"
    if [[ "$ARCH" == "x86_64" ]]; then
        sc_delete="unlink,unlinkat,rename,renameat,renameat2"
        sc_perm="chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown"
        sc_open="open,openat,openat2"
    fi
    {
        cat <<'EOF'
-D
-b 8192
-f 1

# Identity files
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# Logins
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock/ -p wa -k logins

# Privilege escalation
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /bin/su -p x -k privileged
-w /usr/bin/sudo -p x -k privileged
-w /var/log/sudo.log -p wa -k sudo_log

# System configuration
-w /etc/systemd/ -p wa -k systemd
-w /etc/cron.d/ -p wa -k cron
-w /etc/crontab -p wa -k cron
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /etc/pam.d/ -p wa -k pam
-w /etc/security/ -p wa -k pam
-w /etc/apparmor/ -p wa -k mac
-w /etc/apparmor.d/ -p wa -k mac
-w /etc/selinux/ -p wa -k mac

# Library preloading (classic userland keylogger / rootkit hook point)
-w /etc/ld.so.preload -p wa -k preload
-w /etc/ld.so.conf.d/ -p wa -k preload
EOF
        if [[ $IS_PI -eq 1 && -n "$PI_BOOT" ]]; then
            cat <<EOF

# Raspberry Pi boot configuration (FAT partition — permissions can't be tightened, so watch it)
-w $PI_BOOT/config.txt -p wa -k pi_boot
-w $PI_BOOT/cmdline.txt -p wa -k pi_boot
-w /etc/default/rpi-eeprom-update -p wa -k pi_boot
EOF
        fi
        local a
        for a in $arches; do
            cat <<EOF

# Syscall rules ($a)
-a always,exit -F arch=$a -S setuid,setgid,setreuid,setregid -F auid>=1000 -F auid!=unset -k priv_esc
-a always,exit -F arch=$a -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=$a -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=$a -S mount -F auid>=1000 -F auid!=unset -k mounts
EOF
            if [[ "$PROFILE" == "server" ]]; then
                cat <<EOF
# Every deletion and permission change by a logged-in user (server: few interactive users)
-a always,exit -F arch=$a -S $sc_delete -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=$a -S $sc_perm -F auid>=1000 -F auid!=unset -k perm_mod
EOF
            else
                # On a desktop the two rules above fire for every cache file a browser deletes and
                # rotate the audit log away within hours. Watch only the places where it means something.
                cat <<EOF
# Deletions under /var/log by a logged-in user (covering tracks) and under /etc
-a always,exit -F arch=$a -S $sc_delete -F dir=/var/log -F auid>=1000 -F auid!=unset -k log_tamper
-a always,exit -F arch=$a -S $sc_delete -F dir=/etc -F auid>=1000 -F auid!=unset -k delete
# Permission / ownership changes on system paths
-a always,exit -F arch=$a -S $sc_perm -F dir=/etc -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=$a -S $sc_perm -F dir=/usr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=$a -S $sc_perm -F dir=/boot -F auid>=1000 -F auid!=unset -k perm_mod
EOF
            fi
            cat <<EOF
# Opens of keyboard/mouse devices by a logged-in user (incl. via sudo) — userland keylogger indicator.
# Boot-time daemons (logind, display manager) have auid unset and are excluded.
-a always,exit -F arch=$a -S $sc_open -F dir=/dev/input -F auid>=1000 -F auid!=unset -k input_dev
EOF
        done
        cat <<'EOF'

# Uncomment to log every command run by a real user (very noisy; useful on servers with a log shipper)
#-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec

# Make configuration immutable (requires reboot to change rules)
-e 2
EOF
    } | audit_dedupe /etc/audit/rules.d/50-hardening.rules | write_file /etc/audit/rules.d/50-hardening.rules 640

    if [[ $DRY_RUN -eq 0 ]]; then
        local skipped
        skipped="$(grep -c '^# skipped' /etc/audit/rules.d/50-hardening.rules 2>/dev/null || true)"
        [[ "${skipped:-0}" -gt 0 ]] && info "$skipped rule(s) already defined by other files in /etc/audit/rules.d/ — left to those files"
        if auditctl -s 2>/dev/null | grep -q '^enabled 2'; then
            warn "audit is in immutable mode (-e 2) — new rules load on next reboot"
        else
            if augenrules --load >> "$LOG_FILE" 2>&1; then
                log "audit rules loaded"
            else
                warn "augenrules --load reported errors: $(grep -iE 'syscall|error|invalid' "$LOG_FILE" | tail -1)"
            fi
        fi
    fi
    # Retention: the stock 5 x 8 MB is gone in hours on a busy box, and starhard-status looks back a week.
    # Values are only ever raised, never lowered.
    if [[ -f /etc/audit/auditd.conf ]]; then
        backup_file /etc/audit/auditd.conf
        if [[ $DRY_RUN -eq 0 ]]; then
            audit_conf_raise max_log_file 50
            audit_conf_raise num_logs 10
            pkill -HUP -x auditd 2>/dev/null || true
            log "auditd retention: at least 10 logs of 50 MB"
        else
            info "DRY-RUN: would raise auditd log retention (num_logs >= 10, max_log_file >= 50)"
        fi
    fi
    svc_enable auditd

    # sysstat (sar) — Lynis ACCT-9626
    if ! command -v sar >/dev/null 2>&1; then pkg_install sysstat; fi
    if [[ -f /etc/default/sysstat ]]; then
        backup_file /etc/default/sysstat
        [[ $DRY_RUN -eq 0 ]] && sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
    fi
    has_systemd && unit_exists sysstat.service && svc_enable sysstat

    # Process accounting
    if command -v accton >/dev/null 2>&1; then
        if has_systemd; then
            unit_exists acct.service && svc_enable acct
            unit_exists psacct.service && svc_enable psacct
        fi
    fi
    return 0
}

