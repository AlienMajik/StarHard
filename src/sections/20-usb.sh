#===============================================================================
# 20. USB device control (USBGuard) — every profile
#===============================================================================
sec_usb() {
    if ! has_systemd; then info "USBGuard setup requires systemd — skipping"; return 0; fi
    if ! command -v usbguard >/dev/null 2>&1; then
        if [[ "$PKG" == "apk" ]]; then info "usbguard is not packaged for Alpine — skipping"; return 0; fi
        info "usbguard not installed — installing"
        pkg_install usbguard
        if [[ $DRY_RUN -eq 0 ]] && ! command -v usbguard >/dev/null 2>&1; then
            warn "usbguard failed to install (see $LOG_FILE) — skipping USB device control"
            return 0
        fi
        # Fresh install: the package may auto-start with an empty policy. Stop it until our policy is in place.
        [[ $DRY_RUN -eq 0 ]] && systemctl stop usbguard >/dev/null 2>&1 || true
    fi

    local rules=/etc/usbguard/rules.conf conf=/etc/usbguard/usbguard-daemon.conf
    local rulesd=/etc/usbguard/rules.d sh_rules=/etc/usbguard/rules.d/50-starhard.conf

    # Base policy: everything attached right now is allowed. Never regenerate an existing policy.
    if [[ ! -s "$rules" ]]; then
        if [[ $DRY_RUN -eq 0 ]]; then
            mkdir -p /etc/usbguard
            record_rm "$rules"
            usbguard generate-policy > "$rules" 2>>"$LOG_FILE" && chmod 600 "$rules"
            log "USBGuard: $(grep -c '^allow' "$rules") currently attached device(s) allowed"
        else
            info "DRY-RUN: would snapshot attached devices into $rules"
        fi
    else
        info "USBGuard policy already exists ($(grep -c '^allow' "$rules" 2>/dev/null || true) allow rules) — keeping it"
    fi

    # StarHard rules live in rules.d/ (usbguard RuleFolder), read AFTER rules.conf so the device
    # allow-list always wins. Kept separate because usbguard <1.1.4's postinst regenerates rules.conf
    # on upgrade (Debian #1134796) and would otherwise erase these.
    [[ -d "$rulesd" ]] || { [[ $DRY_RUN -eq 0 ]] && mkdir -p "$rulesd" && chmod 700 "$rulesd"; }
    # Migrate rules a previous StarHard run appended to rules.conf
    if [[ $DRY_RUN -eq 0 && -f "$rules" ]] && grep -q '# StarHard' "$rules"; then
        backup_file "$rules"
        sed -i '/^# StarHard/,$d' "$rules"
        info "USBGuard: moved StarHard rules out of rules.conf into $sh_rules"
    fi
    if [[ "$PROFILE" == "server" ]]; then
        write_file "$sh_rules" 600 <<'EOF'
# StarHard (server): anything not in rules.conf is blocked. Authorise with: starhard-usb-allow <id>
block
EOF
    else
        write_file "$sh_rules" 600 <<'EOF'
# StarHard (desktop): known devices are allowed by rules.conf. Two hard blocks regardless of lock state:
#  - a device that presents as a network adapter (PoisonTap / rogue USB-Ethernet)
#  - a hub that also carries a HID interface (common in keystroke-injector cables)
block with-interface one-of { 02:06:00 02:00:00 e0:01:03 ef:04:01 }
block with-interface all-of { 09:00:00 03:00:00 }
# Every new device plugged in while the screen is locked is blocked by starhard-usb-lock.service
EOF
    fi

    # Daemon config: desktop audits new devices (apply-policy but implicit target allow), server blocks.
    if [[ -f "$conf" ]]; then
        backup_file "$conf"
        if [[ $DRY_RUN -eq 0 ]]; then
            local implicit="allow"; [[ "$PROFILE" == "server" ]] && implicit="block"
            sed -i -E "s/^ImplicitPolicyTarget=.*/ImplicitPolicyTarget=$implicit/" "$conf"
            sed -i -E 's/^PresentDevicePolicy=.*/PresentDevicePolicy=apply-policy/' "$conf"
            sed -i -E 's/^PresentControllerPolicy=.*/PresentControllerPolicy=keep/' "$conf"
            sed -i -E 's/^InsertedDevicePolicy=.*/InsertedDevicePolicy=apply-policy/' "$conf"
            sed -i -E 's/^AuditBackend=.*/AuditBackend=LinuxAudit/' "$conf"
            grep -q '^AuditBackend=' "$conf" || echo 'AuditBackend=LinuxAudit' >> "$conf"
            # Read our rules from rules.d/
            if grep -q '^#*\s*RuleFolder=' "$conf"; then sed -i -E "s|^#*\s*RuleFolder=.*|RuleFolder=$rulesd/|" "$conf"; else echo "RuleFolder=$rulesd/" >> "$conf"; fi
            # IPC: root only (Debian #1134751 — plugdev granted full control). starhard-usb-allow runs as root anyway.
            sed -i -E 's/^IPCAllowedUsers=.*/IPCAllowedUsers=root/' "$conf"
            grep -q '^IPCAllowedUsers=' "$conf" || echo 'IPCAllowedUsers=root' >> "$conf"
            sed -i -E 's/^IPCAllowedGroups=.*/IPCAllowedGroups=/' "$conf"
            log "USBGuard daemon: implicit target '$implicit', rules.d enabled, IPC root-only, audit via auditd"
        fi
    fi

    # Desktop: block every NEW device (keyboards, injectors, storage ...) while the screen is locked.
    # Implemented as a logind hook that swaps the implicit policy, so nothing is lost on unlock.
    if [[ "$PROFILE" != "server" ]]; then
        write_file /usr/local/sbin/starhard-usb-lockhook 755 <<'EOF'
#!/bin/sh
# Called by starhard-usb-lock.service. lock = block every new USB device; unlock = allow again.
case "$1" in
    lock)   usbguard set-parameter ImplicitPolicyTarget block >/dev/null 2>&1 ;;
    unlock) usbguard set-parameter ImplicitPolicyTarget allow >/dev/null 2>&1 ;;
esac
EOF
        # Watcher on logind's lock state (GNOME, KDE, labwc/swaylock ... anything that sets LockedHint)
        write_file /usr/local/sbin/starhard-usb-lockwatch 755 <<'EOF'
#!/usr/bin/env bash
# Follows logind's LockedHint across all sessions and switches USBGuard's implicit policy:
# any session locked -> new devices blocked; none locked -> allowed again.
# Event-driven: reacts to logind's D-Bus signals as they happen, so there is no polling window in
# which a device plugged in right after locking is still accepted. A slow re-check runs as a safety net.
hook=/usr/local/sbin/starhard-usb-lockhook
state=""
apply() {
    local locked=0 sid
    for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do
        if [[ "$(loginctl show-session "$sid" -p LockedHint --value 2>/dev/null)" == "yes" ]]; then locked=1; break; fi
    done
    if [[ $locked -eq 1 && "$state" != "locked" ]]; then "$hook" lock && state=locked
    elif [[ $locked -eq 0 && "$state" != "unlocked" ]]; then "$hook" unlock && state=unlocked
    fi
}
apply
if ! command -v busctl >/dev/null 2>&1; then
    while :; do sleep 2; apply; done
fi
mon=(busctl monitor --system --match "type='signal',sender='org.freedesktop.login1'")
command -v stdbuf >/dev/null 2>&1 && mon=(stdbuf -oL "${mon[@]}")
while :; do
    IFS= read -r -t 10 line; rc=$?
    if [[ $rc -gt 128 ]]; then apply; continue; fi   # quiet for 10 s: safety-net re-check
    [[ $rc -ne 0 ]] && exit 1                        # monitor ended: exit, systemd restarts us
    case "$line" in
        *LockedHint*|*Member=Lock*|*Member=Unlock*|*Member=SessionNew*|*Member=SessionRemoved*) apply ;;
    esac
done < <("${mon[@]}" 2>/dev/null)
EOF
        write_file /etc/systemd/system/starhard-usb-lock.service 644 <<'EOF'
[Unit]
Description=StarHard: block new USB devices while the screen is locked
After=usbguard.service systemd-logind.service
Requires=usbguard.service
PartOf=usbguard.service

[Service]
ExecStart=/usr/local/sbin/starhard-usb-lockwatch
# Fail closed: whenever the watcher is not running, new devices are blocked
ExecStopPost=-/usr/local/sbin/starhard-usb-lockhook lock
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
        [[ $DRY_RUN -eq 0 ]] && systemctl daemon-reload
    elif [[ $DRY_RUN -eq 0 ]] && unit_exists starhard-usb-lock.service; then
        # switched from desktop to server: the watcher would re-allow devices on unlock
        systemctl disable --now starhard-usb-lock.service >> "$LOG_FILE" 2>&1 || true
        info "Server profile: lock-screen watcher from an earlier desktop run disabled (everything unknown is blocked anyway)"
    fi

    # One-command authorise helper
    write_file /usr/local/sbin/starhard-usb-allow 755 <<'EOF'
#!/usr/bin/env bash
# starhard-usb-allow [id]   — permanently allow a USB device. No id: list blocked devices.
[[ $EUID -ne 0 ]] && { echo "Run as root"; exit 1; }
if [[ -z "${1:-}" ]]; then
    echo "Blocked / rejected devices:"; usbguard list-devices -b 2>/dev/null || echo "  (none)"
    echo; echo "All devices:"; usbguard list-devices 2>/dev/null
    echo; echo "Usage: starhard-usb-allow <id>"; exit 0
fi
usbguard allow-device -p "$1" && echo "Device $1 allowed permanently (rule appended to /etc/usbguard/rules.conf)"
EOF

    svc_enable usbguard
    if [[ "$PROFILE" != "server" ]]; then
        svc_enable starhard-usb-lock.service
        # the watcher's stop action leaves "block" behind; an undo must put "allow" back
        rb "usbguard set-parameter ImplicitPolicyTarget allow 2>/dev/null || true"
        [[ $DRY_RUN -eq 0 ]] && systemctl try-restart starhard-usb-lock.service >> "$LOG_FILE" 2>&1
    fi

    if [[ "$PROFILE" == "server" ]]; then
        warn "USBGuard BLOCKS every USB device not attached right now. Authorise new ones: starhard-usb-allow <id>"
    else
        info "USBGuard: logging all attaches; USB network adapters and HID-hubs blocked; every new device blocked while the screen is locked"
    fi
    return 0
}

