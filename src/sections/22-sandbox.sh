#===============================================================================
# 22. systemd sandboxing for network-facing daemons (opt-in: --sandbox-services)
#===============================================================================
# Units left alone: they need kernel/device/namespace access, manage the network or clock, or are
# the way you log in. Everything else that listens on the network is offered the baseline below.
SANDBOX_SKIP_RE='^(ssh|sshd|ssh@.*|systemd-.*|user@.*|dbus.*|NetworkManager.*|wpa_supplicant.*|iwd|docker|containerd|podman.*|libvirtd|virt.*|tailscaled|wg-quick@.*|openvpn.*|strongswan.*|crowdsec.*|fail2ban|usbguard|auditd|rsyslog|pihole-FTL|cups.*|avahi-daemon|gdm.*|sddm|lightdm|display-manager|getty@.*|polkit|snapd.*|k3s.*|kubelet|lxd.*|incus.*|chrony|chronyd|ntp.*|rpcbind|nfs-.*|firewalld|ufw|nftables|iptables.*)\.service$'

sandbox_exposure() { systemd-analyze security "$1" 2>/dev/null | tail -1 | grep -oE '[0-9]+\.[0-9]+ [A-Z]+' | head -1; }

sec_sandbox() {
    if ! has_systemd; then info "Service sandboxing needs systemd — skipped"; return 0; fi
    # systemd units that own a listening socket on a non-loopback address
    local pid cg u units=""
    for pid in $(ss -H -tulnp 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|::1)/' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -un); do
        cg="$(awk -F: '$1=="0" {print $3; exit}' "/proc/$pid/cgroup" 2>/dev/null)"
        [[ "$cg" == /system.slice/* ]] || continue
        u="${cg##*/}"
        [[ "$u" == *.service && " $units " != *" $u "* ]] && units+=" $u"
    done
    if [[ -z "${units// /}" ]]; then info "No systemd service is listening on the network — nothing to sandbox"; return 0; fi

    local dropin before after skipped="" done_n=0
    for u in $units; do
        if [[ "$u" =~ $SANDBOX_SKIP_RE ]]; then skipped+=" ${u%.service}"; continue; fi
        dropin="/etc/systemd/system/$u.d/50-starhard-sandbox.conf"
        before="$(sandbox_exposure "$u")"
        if [[ -f "$dropin" ]]; then info "$u already sandboxed (exposure ${before:-?})"; continue; fi
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would sandbox $u (exposure now ${before:-?}) and restart it"; continue; fi
        ask "Sandbox $u (exposure now ${before:-?})? The service is restarted; the change is undone if it does not come back." || continue
        write_file "$dropin" 644 <<'EOF'
# StarHard section 22: baseline sandbox. None of these take anything a network daemon normally needs.
# Remove this file, then: systemctl daemon-reload && systemctl restart <unit>
[Service]
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
EOF
        systemctl daemon-reload
        if systemctl restart "$u" >> "$LOG_FILE" 2>&1 && sleep 3 && systemctl is-active -q "$u"; then
            after="$(sandbox_exposure "$u")"
            log "$u sandboxed and running — exposure ${before:-?} -> ${after:-?}"
            done_n=$((done_n+1))
        else
            err "$u did not come back with the sandbox — removing the drop-in and restarting it as before"
            rm -f "$dropin"; rmdir "/etc/systemd/system/$u.d" 2>/dev/null
            systemctl daemon-reload
            systemctl restart "$u" >> "$LOG_FILE" 2>&1 || err "$u is still failing — check: journalctl -u $u -e"
        fi
    done
    [[ -n "$skipped" ]] && info "Left alone (need kernel, device or namespace access, or are your way in):$skipped"
    [[ $done_n -gt 0 ]] && info "A restart only proves the service starts. Use it for a day; to go further: systemd-analyze security <unit>"
    return 0
}

