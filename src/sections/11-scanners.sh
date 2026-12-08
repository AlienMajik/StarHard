#===============================================================================
# 11. Malware / rootkit scanning (replaces rkhunter + chkrootkit)
#===============================================================================
install_notify_hooks() {
    # Example hooks for starhard-notify. They are inert until copied without ".example" and made
    # executable; the examples themselves are rewritten on every run, enabled copies never are.
    local d=/etc/starhard/notify.d
    if [[ $DRY_RUN -eq 0 ]]; then
        mkdir -p "$d" "$STATE_DIR"; chmod 700 "$d"
    fi
    if [[ ! -e /etc/starhard/notify.conf ]]; then
        write_file /etc/starhard/notify.conf 600 <<'EOF'
# Settings for the example hooks in /etc/starhard/notify.d/ (shell syntax; root-only, may hold tokens).
# Enable a hook:  cd /etc/starhard/notify.d && cp 20-ntfy.example 20-ntfy && chmod 700 20-ntfy
# Try it:         sudo starhard-notify --test

# 10-mail: needs a working `mail` command (bsd-mailx / s-nail with an MTA or msmtp)
MAIL_TO=""

# 20-ntfy: push to a phone. Anyone who knows a topic name on a public server can read it —
# use your own server, or a long random topic.  e.g. https://ntfy.example.org/3f9c0a...
NTFY_URL=""
NTFY_TOKEN=""

# 30-webhook: Slack / Mattermost / Discord compatible incoming-webhook URL
WEBHOOK_URL=""
EOF
    fi
    write_file "$d/10-mail.example" 600 <<'EOF'
#!/bin/sh
# Mail the digest (stdin) to MAIL_TO from /etc/starhard/notify.conf.
. /etc/starhard/notify.conf 2>/dev/null
[ -n "$MAIL_TO" ] || exit 0
exec mail -s "[StarHard] $STARHARD_SUMMARY" "$MAIL_TO"
EOF
    write_file "$d/20-ntfy.example" 600 <<'EOF'
#!/bin/sh
# Push to an ntfy topic (NTFY_URL, optional NTFY_TOKEN in /etc/starhard/notify.conf).
# Only the "!!" lines are sent, not the whole digest.
. /etc/starhard/notify.conf 2>/dev/null
[ -n "$NTFY_URL" ] || exit 0
prio=high; tag=warning
[ "$STARHARD_STATE" = "resolved" ] && { prio=default; tag=white_check_mark; }
[ "$STARHARD_STATE" = "test" ] && { prio=low; tag=test_tube; }
if [ -n "$NTFY_TOKEN" ]; then
    exec curl -fsS -m 30 -H "Authorization: Bearer $NTFY_TOKEN" -H "Title: $STARHARD_SUMMARY" \
        -H "Priority: $prio" -H "Tags: $tag" -d "${STARHARD_ITEMS:-Nothing needs attention.}" "$NTFY_URL"
fi
exec curl -fsS -m 30 -H "Title: $STARHARD_SUMMARY" -H "Priority: $prio" -H "Tags: $tag" \
    -d "${STARHARD_ITEMS:-Nothing needs attention.}" "$NTFY_URL"
EOF
    write_file "$d/30-webhook.example" 600 <<'EOF'
#!/bin/sh
# POST to an incoming webhook (WEBHOOK_URL in /etc/starhard/notify.conf).
# Sends both "text" (Slack, Mattermost) and "content" (Discord).
. /etc/starhard/notify.conf 2>/dev/null
[ -n "$WEBHOOK_URL" ] || exit 0
esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN{ORS="\\n"} {print}'; }
msg="$(esc "$STARHARD_SUMMARY
$STARHARD_ITEMS")"
exec curl -fsS -m 30 -H 'Content-Type: application/json' \
    -d "{\"text\":\"$msg\",\"content\":\"$msg\"}" "$WEBHOOK_URL"
EOF
    write_file "$d/40-desktop.example" 600 <<'EOF'
#!/bin/sh
# Desktop notification (notify-send) in every graphical session on this machine.
command -v notify-send >/dev/null 2>&1 || exit 0
urgency=critical; [ "$STARHARD_STATE" = "resolved" ] && urgency=normal
for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do
    [ "$(loginctl show-session "$sid" -p Type --value 2>/dev/null)" = "tty" ] && continue
    uid="$(loginctl show-session "$sid" -p User --value 2>/dev/null)"
    [ -n "$uid" ] && [ -S "/run/user/$uid/bus" ] || continue
    runuser -u "$(id -un "$uid")" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        notify-send -u "$urgency" -a StarHard "$STARHARD_SUMMARY" "${STARHARD_ITEMS:-Nothing needs attention.}"
done
exit 0
EOF
    # Login banner line (Debian/Ubuntu dynamic MOTD); starhard-notify keeps the text current
    if [[ -d /etc/update-motd.d ]]; then
        write_file /etc/update-motd.d/60-starhard 755 <<'EOF'
#!/bin/sh
[ -r /var/lib/starhard/last-status ] && printf '\nStarHard (%s)\n' "$(cat /var/lib/starhard/last-status)"
exit 0
EOF
    fi
    info "Notifications: enable a hook in $d (see /etc/starhard/notify.conf), then test with: starhard-notify --test"
}

sec_scanners() {
    # ClamAV signature updates
    if command -v freshclam >/dev/null 2>&1; then
        local u found=0
        if has_systemd; then
            for u in clamav-freshclam freshclam; do
                if unit_exists "$u.service"; then svc_enable "$u"; found=1; break; fi
            done
        elif command -v rc-update >/dev/null 2>&1 && [[ -f /etc/init.d/freshclam ]]; then
            svc_enable freshclam; found=1
        fi
        [[ $found -eq 0 ]] && warn "No freshclam service unit found — schedule 'freshclam' manually"
        if [[ $DRY_RUN -eq 0 ]] && ! clam_db; then
            info "Downloading ClamAV signatures (first run, may take a few minutes)"
            freshclam >> "$LOG_FILE" 2>&1 || warn "freshclam initial download failed (see log); the service will retry"
        fi
    else
        warn "clamav not installed — skipping signature setup"
    fi

    # Weekly scan: ClamAV + unhide + package integrity + Lynis
    write_file /usr/local/sbin/starhard-scan 755 <<'__STARHARD_SCAN__'
__STARHARD_SCAN__
    local scan_exec=/usr/local/sbin/starhard-scan
    if command -v systemd-inhibit >/dev/null 2>&1; then
        # Laptops suspend mid-scan otherwise; this holds idle-suspend while it runs (lid close still wins)
        scan_exec="/usr/bin/systemd-inhibit --what=sleep:idle --who=StarHard --why=weekly-security-scan /usr/local/sbin/starhard-scan"
    fi
    write_timer starhard-scan "StarHard weekly malware/rootkit/integrity scan" weekly "$scan_exec"
    if [[ $DRY_RUN -eq 0 && ! -e /etc/starhard/ignore-units ]]; then
        mkdir -p /etc/starhard
        record_rm /etc/starhard/ignore-units
        printf '# starhard-status: failed units to ignore, one per line (e.g. suricata, hostapd-wpe)\n' > /etc/starhard/ignore-units
    fi
    if [[ $DRY_RUN -eq 0 && -f /etc/starhard/clamav-exclude ]] && grep -qx '/\\.msf4/' /etc/starhard/clamav-exclude; then
        # v1.2 defaults with unbounded patterns: rewrite only the default lines, keep user additions
        backup_file /etc/starhard/clamav-exclude
        sed -i -E -e '\|^/\\\.msf4/$|d' -e '\|^\^/root/\\\.msf$|d' \
            -e 's#^(\^/(etc|usr|var|opt)/[^( ]+)$#\1(/|$)#' /etc/starhard/clamav-exclude
        echo '^/(root|home/[^/]+)/\.msf4(/|$)' >> /etc/starhard/clamav-exclude
        info "ClamAV exclude list: tightened default patterns (anchored, bounded)"
    fi
    if [[ $DRY_RUN -eq 0 && ! -e /etc/starhard/clamav-exclude ]]; then
        mkdir -p /etc/starhard
        record_rm /etc/starhard/clamav-exclude
        {
            echo '# starhard-scan: paths ClamAV should skip, one extended regex per line (matched against the full path).'
            echo '# Add directories that legitimately contain exploit code, scanner payloads or detection rules.'
            case "$OS_ID" in
                kali|parrot|blackarch)
                    echo "# Defaults for $OS_ID — security tooling that ClamAV mistakes for malware:"
                    # Every pattern is anchored at the start and bounded at the end with (/|$), so
                    # ^/usr/share/set(/|$) cannot swallow /usr/share/setuptools and a .msf4 dir only
                    # counts under a real home directory, not /tmp/x/.msf4.
                    printf '%s\n' '^/etc/unicornscan(/|$)' '^/usr/share/unicornscan(/|$)' '^/usr/share/metasploit-framework(/|$)' \
                        '^/usr/share/exploitdb(/|$)' '^/usr/share/set(/|$)' '^/usr/share/beef-xss(/|$)' '^/usr/share/webshells(/|$)' \
                        '^/usr/share/windows-resources(/|$)' '^/usr/share/wordlists(/|$)' '^/usr/share/seclists(/|$)' \
                        '^/usr/share/nmap/scripts(/|$)' '^/usr/share/sqlmap(/|$)' '^/usr/share/responder(/|$)' \
                        '^/etc/suricata/rules(/|$)' '^/var/lib/suricata(/|$)' '^/etc/snort(/|$)' '^/usr/share/doc/suricata(/|$)' \
                        '^/opt/metasploit(/|$)' '^/(root|home/[^/]+)/\.msf4(/|$)' ;;
                *) echo '# (none by default on this distro)' ;;
            esac
        } > /etc/starhard/clamav-exclude
        [[ "$OS_ID" =~ ^(kali|parrot|blackarch)$ ]] && info "ClamAV: pentest-tool directories excluded from the weekly scan (edit /etc/starhard/clamav-exclude)"
    fi


    # One-screen security digest
    write_file /usr/local/sbin/starhard-status 755 <<'__STARHARD_STATUS__'
__STARHARD_STATUS__

    # Daily check that pushes a notification only when the picture changes
    write_file /usr/local/sbin/starhard-notify 755 <<'__STARHARD_NOTIFY__'
__STARHARD_NOTIFY__
    write_timer starhard-notify "StarHard daily status check (notifies on change)" daily /usr/local/sbin/starhard-notify
    # Daily persistence sweep: autostart, cron, units, SSH keys, SUID, PAM, hooks, kernel modules
    write_timer starhard-persist "StarHard daily persistence sweep" daily "/usr/local/sbin/starhard-scan --persist"
    install_notify_hooks

    # Retire rkhunter/chkrootkit if a previous version installed them
    if pkg_installed rkhunter || pkg_installed chkrootkit; then
        if ask "Remove legacy rkhunter/chkrootkit (unmaintained; replaced by ClamAV+unhide+Lynis)?"; then
            pkg_remove rkhunter chkrootkit
        fi
    fi
    return 0
}

