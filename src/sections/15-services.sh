#===============================================================================
# 15. Services, mounts, journald
#===============================================================================
remount_with() {
    # remount_with <mountpoint> <opts>  — only if it is actually a mount
    findmnt -n "$1" >/dev/null 2>&1 || return 1
    run "remount $1 with $2" mount -o "remount,$2" "$1"
}

sec_services() {
    if has_systemd; then
        svc_mask ctrl-alt-del.target

        write_file /etc/systemd/journald.conf.d/50-hardening.conf 644 <<'EOF'
[Journal]
Storage=persistent
Compress=yes
SystemMaxUse=500M
ForwardToSyslog=yes
EOF
        if [[ $DRY_RUN -eq 0 ]]; then
            mkdir -p /var/log/journal
            systemctl restart systemd-journald >> "$LOG_FILE" 2>&1 || true
        fi
    fi

    # /dev/shm: nodev,nosuid,noexec (safe on desktop and server)
    if [[ -f /etc/fstab ]] && ! grep -Eq '^\S+\s+/dev/shm\s' /etc/fstab; then
        backup_file /etc/fstab
        if [[ $DRY_RUN -eq 0 ]]; then
            echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab
            log "Added hardened /dev/shm entry to fstab"
        else
            info "DRY-RUN: would add /dev/shm entry to fstab"
        fi
    fi
    remount_with /dev/shm nodev,nosuid,noexec || true

    if [[ "$PROFILE" == "server" ]]; then
        # /tmp: noexec via tmp.mount drop-in where tmp.mount is in use, else live remount if separate
        if has_systemd && unit_exists tmp.mount && systemctl is-enabled -q tmp.mount 2>/dev/null; then
            write_file /etc/systemd/system/tmp.mount.d/50-hardening.conf 644 <<'EOF'
[Mount]
Options=mode=1777,strictatime,nosuid,nodev,noexec
EOF
            [[ $DRY_RUN -eq 0 ]] && systemctl daemon-reload
        fi
        remount_with /tmp nosuid,nodev,noexec || info "/tmp is not a separate mount — consider 'systemctl enable tmp.mount' or an fstab entry"
        remount_with /var/tmp nosuid,nodev,noexec || info "/var/tmp is not a separate mount — skipped"

        proc_hidepid

        # Unneeded network services
        local s
        for s in avahi-daemon.socket avahi-daemon.service cups.socket cups.service cups-browsed.service bluetooth.service; do
            svc_mask "$s"
        done

    fi
    return 0
}

proc_hidepid() {
    # /proc with hidepid: users see only their own processes (no reading other users' command lines,
    # environment or open files). systemd-logind runs without CAP_SYS_PTRACE, so it gets the exempt
    # group; polkit too. Takes full effect after a reboot (logind picks up its group then).
    has_systemd || { info "hidepid: needs systemd (for the logind exemption) — skipped"; return 0; }
    if proc_hidepid_on; then info "/proc already hides other users' processes"; return 0; fi
    local hp=invisible gid u
    printf '%s\n%s\n' 5.8 "$(uname -r | cut -d- -f1)" | sort -V -C || hp=2   # "invisible" needs Linux 5.8+
    if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would mount /proc with hidepid=$hp and exempt group 'proc' (logind, polkit)"; return 0; fi
    if ! getent group proc >/dev/null; then
        groupadd -r proc && rb "groupdel proc 2>/dev/null || true"
    fi
    gid="$(getent group proc | cut -d: -f3)"
    [[ "$gid" =~ ^[0-9]+$ ]] || { warn "Could not create group 'proc' — hidepid skipped"; return 0; }
    for u in polkitd polkit _polkitd; do
        if id "$u" >/dev/null 2>&1 && ! id -nG "$u" | grep -qw proc; then
            usermod -aG proc "$u" && rb "gpasswd -d '$u' proc >/dev/null 2>&1 || true"
        fi
    done
    write_file /etc/systemd/system/systemd-logind.service.d/50-starhard-hidepid.conf 644 <<'EOF'
# StarHard: logind must see every process to track sessions while /proc uses hidepid
[Service]
SupplementaryGroups=proc
EOF
    systemctl daemon-reload
    backup_file /etc/fstab
    # the proc filesystem only understands a numeric gid
    if grep -Eq '^\S+\s+/proc\s' /etc/fstab; then
        sed -i -E "s|^(\S+\s+/proc\s+proc\s+)\S+|\1defaults,hidepid=$hp,gid=$gid|" /etc/fstab
    else
        echo "proc /proc proc defaults,hidepid=$hp,gid=$gid 0 0" >> /etc/fstab
    fi
    rb "mount -o remount,hidepid=0 /proc 2>/dev/null || true"
    run "remount /proc with hidepid=$hp (group proc exempt)" mount -o "remount,hidepid=$hp,gid=$gid" /proc
    info "hidepid is live; reboot so systemd-logind runs with the exempt group"
}

