save_config() {
    # Remember the options for re-runs, --audit and the helpers
    [[ $DRY_RUN -eq 0 ]] || return 0
    mkdir -p "$(dirname "$CONF_FILE")"
    [[ -e "$CONF_FILE" ]] || record_rm "$CONF_FILE"
    cat > "$CONF_FILE" <<EOF
# StarHard: options used on the last run ($TS, v$VERSION). Later runs and --audit default to
# these; command-line flags override them. One KEY=value per line; unknown lines are ignored.
PROFILE=$PROFILE
IDS=$IDS
PIHOLE_LAN=$PIHOLE_LAN
PI_DISABLE_WIFI=$PI_DISABLE_WIFI
PI_DISABLE_BT=$PI_DISABLE_BT
BOOT_PARAMS=$BOOT_PARAMS
BOOT_LOCKDOWN=$BOOT_LOCKDOWN
SANDBOX=$SANDBOX
DOCKER_HARDEN=$DOCKER_HARDEN
SECURE_DNS=$SECURE_DNS
SECURE_TIME=$SECURE_TIME
EGRESS=$EGRESS
EGRESS_ALLOW=$EGRESS_ALLOW
EOF
    chmod 644 "$CONF_FILE"
}

#===============================================================================
# Audit mode dispatch (all functions are defined by this point)
#===============================================================================
if [[ $AUDIT -eq 1 ]]; then
    do_audit; rc=$?
    if should_run 18 && command -v lynis >/dev/null 2>&1; then
        info "Lynis report will be written under $LOG_DIR (no system changes)"
        run_lynis audit
    fi
    exit $rc
fi

#===============================================================================
# Run sections
#===============================================================================
# Persistence sweep around the run: report what changed BEFORE StarHard touches anything (so nothing
# slips in under its changes), then take a fresh snapshot afterwards so StarHard's own files do not alert.
persist_helper_ok() { [[ -x /usr/local/sbin/starhard-scan ]] && grep -q -- '--persist-rebase' /usr/local/sbin/starhard-scan; }
if [[ $DRY_RUN -eq 0 ]] && persist_helper_ok && [[ -s "$STATE_DIR/persist.snapshot" ]]; then
    info "Persistence sweep before changing anything (starhard-status lists any unexplained change)"
    /usr/local/sbin/starhard-scan --persist --quiet < /dev/null >> "$LOG_FILE" 2>&1 || true
fi
section 1  "packages"                          sec_packages
section 2  "sysctl hardening"                  sec_sysctl
section 3  "kernel module blacklist"           sec_modules
section 4  "authentication policy"             sec_auth
section 5  "disable core dumps"                sec_coredump
section 6  "SSH hardening"                     sec_ssh
section 7  "firewall"                          sec_firewall
section 8  "intrusion prevention ($IDS)"      sec_ips
section 9  "auditd + process accounting"       sec_auditd
section 10 "AIDE integrity baseline + timer"   sec_aide
section 11 "malware/rootkit scanning"          sec_scanners
section 12 "automatic security updates"        sec_autoupdate
section 13 "banners, permissions, sudo"        sec_perms
section 14 "mandatory access control"          sec_mac
section 15 "services, mounts, journald"        sec_services
section 16 "cleanup"                           sec_cleanup
section 17 "GRUB password"                     sec_grub
[[ $IS_PI -eq 1 ]] && section 19 "Raspberry Pi" sec_pi
section 20 "USB device control"                sec_usb
# Opt-in sections
[[ $BOOT_PARAMS -eq 1 ]]   && section 21 "kernel boot parameters (opt-in)"     sec_bootparams
[[ $SANDBOX -eq 1 ]]       && section 22 "service sandboxing (opt-in)"         sec_sandbox
[[ $DOCKER_HARDEN -eq 1 ]] && section 23 "Docker daemon (opt-in)"              sec_docker
[[ -n "$SECURE_DNS" || $SECURE_TIME -eq 1 ]] && section 24 "encrypted DNS / authenticated time (opt-in)" sec_secure_net
[[ $EGRESS -eq 1 ]]        && section 25 "outbound filtering (opt-in)"          sec_egress
section 26 "boot chain & disk encryption (report)" sec_bootchain
section 18 "Lynis audit + report analysis"     sec_lynis

#===============================================================================
# Finish rollback script
#===============================================================================
if [[ $DRY_RUN -eq 0 ]]; then
    {
        echo
        if [[ ${#NEW_PKGS[@]} -gt 0 ]]; then
            echo "# Packages installed by this run (not removed automatically; uncomment to remove):"
            echo "# ${NEW_PKGS[*]}"
        fi
        echo "systemctl daemon-reload 2>/dev/null || true"
        echo "sysctl -e --system >/dev/null 2>&1 || true"
        echo "command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --reload 2>/dev/null || true"
        echo "echo 'Rollback of run $TS complete — reboot now. Audit rules in immutable mode reset on reboot.'"
    } >> "$ROLLBACK"
    save_config
    write_original_rollback
    if persist_helper_ok; then
        info "Persistence snapshot refreshed (StarHard's own changes are not reported as findings)"
        /usr/local/sbin/starhard-scan --persist-rebase --quiet < /dev/null >> "$LOG_FILE" 2>&1 || true
    fi
fi

#===============================================================================
# Summary
#===============================================================================
echo
echo "==============================================================="
log "Hardening complete ($([[ $DRY_RUN -eq 1 ]] && echo 'DRY RUN — nothing changed' || echo 'applied'))"
echo
echo "Sections:"
echo "  1  Security packages ($PKG) — Lynis, ClamAV, unhide, AIDE, auditd"
echo "  2  Kernel/sysctl hardening (incl. IPv6, io_uring, userfaultfd)"
echo "  3  Kernel module blacklist (loaded modules unloaded)"
echo "  4  Password policy, yescrypt/SHA512, umask 027, pwquality, faillock, cron lockdown"
echo "  5  Core dumps disabled"
echo "  6  SSH hardening (validated; Banner; profile-aware forwarding rules)"
echo "  7  Firewall (ufw/firewalld; SSH preserved when run over SSH)"
echo "  8  Intrusion prevention: $IDS$( [[ "$IDS" == "crowdsec" ]] && echo ' + firewall bouncer (fail2ban disabled)')"
echo "  9  auditd rules + retention + process accounting"
echo "  10 AIDE baseline + daily check timer + refresh after package changes"
echo "  11 Weekly starhard-scan: ClamAV, unhide, package integrity, Lynis; daily persistence sweep + starhard-notify"
echo "  12 Automatic security updates"
echo "  13 Banners, permissions (tighten-only), sudo use_pty/logfile"
echo "  14 AppArmor enforce / SELinux status"
echo "  15 ctrl-alt-del masked, persistent journald, /dev/shm noexec$( [[ "$PROFILE" == "server" ]] && echo ', /tmp noexec, /proc hidepid, avahi/cups/bt masked')"
echo "  16 Cleanup: legacy packages, residuals, old kernels, docker (opt-in)"
echo "  17 GRUB password (interactive)"
echo "  18 Lynis audit run, warnings/suggestions mapped to sections, index tracked in $STATE_DIR/lynis-index"
echo "  20 USBGuard: $( [[ "$PROFILE" == "server" ]] && echo 'block unknown devices' || echo 'audit mode + block USB-network/HID-hub + block every new device while locked' ) — authorise: starhard-usb-allow <id>"
[[ $IS_PI -eq 1 ]] && echo "  19 Raspberry Pi: EEPROM, boot-config auditing, Pi update origin, radios$( [[ "$PROFILE" == "server" ]] && echo ', serial console')"
[[ $BOOT_PARAMS -eq 1 ]]   && echo "  21 Kernel boot parameters: $(boot_param_list)"
[[ $SANDBOX -eq 1 ]]       && echo "  22 systemd sandbox drop-ins for network-facing services"
[[ $DOCKER_HARDEN -eq 1 ]] && echo "  23 Docker daemon.json hardening"
[[ $EGRESS -eq 1 ]]        && echo "  25 Outbound default-deny (ufw): $(egress_ports)"
echo "  26 Boot chain & disk encryption: reported above (never changed)"
[[ -n "$SECURE_DNS" || $SECURE_TIME -eq 1 ]] && echo "  24$( [[ -n "$SECURE_DNS" ]] && echo " DNS-over-TLS ($SECURE_DNS)")$( [[ $SECURE_TIME -eq 1 ]] && echo ' NTS time (chrony)')"
[[ $BOOT_PARAMS -eq 0 || $SANDBOX -eq 0 || $DOCKER_HARDEN -eq 0 || $EGRESS -eq 0 ]] && echo "  Opt-in extras not used: see --help (--boot-params, --sandbox-services, --docker-harden, --secure-dns, --secure-time, --egress-filter)"
echo
echo "Backups + rollback script: $BACKUP_DIR"
echo "Log: $LOG_FILE"
echo
echo "Next steps:"
echo "  1. Reboot"
echo "  2. Verify:  sudo $0 --audit        (profile and options are remembered in $CONF_FILE)"
echo "  3. Status:  sudo starhard-status   (one-screen digest: scans, AIDE, audit, bans, updates)"
echo "  4. Scan:    sudo /usr/local/sbin/starhard-scan   (also runs weekly)"
echo "  5. Lynis:   see section 18 output above; 'lynis show details <TEST-ID>' for any item"
echo "  6. Alerts:  enable a hook in /etc/starhard/notify.d/ and test it: sudo starhard-notify --test"
echo "  7. Undo:    sudo $0 --rollback latest     (this run)"
echo "              sudo $0 --rollback original   (everything StarHard ever changed)   then reboot"
echo "==============================================================="
