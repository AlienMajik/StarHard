#===============================================================================
# 12. Automatic security updates
#===============================================================================
sec_autoupdate() {
    case "$PKG" in
        apt)
            write_file /etc/apt/apt.conf.d/20auto-upgrades 644 <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
            write_file /etc/apt/apt.conf.d/52starhard-unattended-upgrades 644 <<'EOF'
// StarHard: security updates only, clean up afterwards, never auto-reboot.
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
    "${distro_id}ESMApps:${distro_codename}-apps-security";
    "${distro_id}ESM:${distro_codename}-infra-security";
};
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::SyslogEnable "true";
EOF
            if [[ $IS_PI -eq 1 ]] || ls /etc/apt/sources.list.d/raspi.list >/dev/null 2>&1; then
                # Kernel, firmware, EEPROM and Pi-specific packages come from archive.raspberrypi.com,
                # which is NOT a -security pocket — without this the Pi never gets kernel updates.
                write_file /etc/apt/apt.conf.d/53starhard-raspberrypi 644 <<'EOF'
// StarHard: include Raspberry Pi Foundation repos in unattended upgrades
Unattended-Upgrade::Origins-Pattern {
    "origin=Raspberry Pi Foundation,codename=${distro_codename}";
    "origin=Raspbian,codename=${distro_codename},label=Raspbian";
    "origin=Debian,codename=${distro_codename},label=Debian-Security";
};
EOF
                [[ $DRY_RUN -eq 0 ]] && log "unattended-upgrades: Raspberry Pi Foundation origin added"
            fi
            if [[ $HAS_TAILSCALE -eq 1 ]]; then
                write_file /etc/apt/apt.conf.d/54starhard-tailscale 644 <<'EOF'
// StarHard: keep the Tailscale client current (it's on your network edge)
Unattended-Upgrade::Origins-Pattern { "origin=Tailscale"; };
EOF
            fi
            [[ $HAS_PIHOLE -eq 1 ]] && info "Pi-hole updates itself with 'pihole -up' (not apt) — run it regularly or cron it"
            has_systemd && unit_exists unattended-upgrades.service && svc_enable unattended-upgrades
            case "$OS_ID" in
                kali|parrot)
                    warn "Rolling distro: '${OS_ID}' has no -security pocket; unattended-upgrades will do nothing. Update manually."
                    if [[ $DRY_RUN -eq 0 && -f /etc/starhard/ignore-units ]] && ! grep -q '^suricata' /etc/starhard/ignore-units; then
                        printf '# Pentest daemons that ship unconfigured on %s and fail at every boot\nhostapd-wpe\nisc-dhcp-server\nlighttpd-maint\nsslh\nsuricata\n' "$OS_ID" >> /etc/starhard/ignore-units
                        info "starhard-status: ignoring unconfigured pentest daemons (edit /etc/starhard/ignore-units)"
                    fi
                    ;;
            esac
            ;;
        dnf)
            if [[ -f /etc/dnf/automatic.conf ]]; then
                backup_file /etc/dnf/automatic.conf
                [[ $DRY_RUN -eq 0 ]] && sed -i -e 's/^upgrade_type.*/upgrade_type = security/' -e 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
                svc_enable dnf-automatic.timer
            fi
            ;;
        zypper)
            write_timer starhard-zypper-patch "StarHard daily security patches (zypper)" daily "/usr/bin/zypper --non-interactive patch --category security"
            ;;
        pacman) info "Arch: unattended upgrades are not recommended on a rolling release — run 'pacman -Syu' regularly" ;;
        apk)    info "Alpine: schedule 'apk upgrade --available' via cron if desired" ;;
        *)      info "Automatic updates: configure manually for $PKG" ;;
    esac
}

