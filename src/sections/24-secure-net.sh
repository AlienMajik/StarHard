#===============================================================================
# 24. Encrypted DNS and authenticated time (opt-in: --secure-dns <provider>, --secure-time)
#===============================================================================
sec_secure_dns() {
    if [[ $HAS_PIHOLE -eq 1 ]]; then
        info "Pi-hole is this machine's resolver — encrypt its upstream there (unbound or cloudflared); DNS-over-TLS skipped"
        return 0
    fi
    if ! has_systemd || ! systemctl is-active -q systemd-resolved 2>/dev/null; then
        info "systemd-resolved is not running — DNS-over-TLS not configured (set it up in your resolver: NetworkManager, unbound ...)"
        return 0
    fi
    local servers mode="opportunistic"
    case "$SECURE_DNS" in
        quad9)      servers="9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net 2620:fe::fe#dns.quad9.net 2620:fe::9#dns.quad9.net" ;;
        cloudflare) servers="1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com 2606:4700:4700::1111#cloudflare-dns.com 2606:4700:4700::1001#cloudflare-dns.com" ;;
    esac
    # Strict mode fails closed, which is right for a server; a laptop has to get through captive portals
    [[ "$PROFILE" == "server" ]] && mode="yes"
    write_file /etc/systemd/resolved.conf.d/50-starhard.conf 644 <<EOF
# StarHard section 24: DNS-over-TLS via $SECURE_DNS. Delete this file and restart systemd-resolved to undo.
[Resolve]
DNS=$servers
DNSOverTLS=$mode
Domains=~.
EOF
    [[ $DRY_RUN -eq 1 ]] && return 0
    systemctl restart systemd-resolved >> "$LOG_FILE" 2>&1
    sleep 2
    if timeout 15 resolvectl query example.com >/dev/null 2>&1 || timeout 15 getent hosts example.com >/dev/null 2>&1; then
        log "DNS-over-TLS active ($SECURE_DNS, mode: $mode) — name resolution verified"
        info "All lookups now go to $SECURE_DNS. Names that only your router's DNS knows (printer.lan) may stop resolving."
        [[ $HAS_TAILSCALE -eq 1 ]] && info "Tailscale MagicDNS names keep working (resolved routes *.ts.net to the tailscale0 link)."
    else
        err "Name resolution failed with DNS-over-TLS — removing the configuration"
        rm -f /etc/systemd/resolved.conf.d/50-starhard.conf
        systemctl restart systemd-resolved >> "$LOG_FILE" 2>&1
    fi
    return 0
}

sec_secure_time() {
    if ! command -v chronyd >/dev/null 2>&1; then
        info "Installing chrony (on Debian/Ubuntu it replaces systemd-timesyncd)"
        pkg_install chrony
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would add NTS time sources to chrony"; return 0; fi
        command -v chronyd >/dev/null 2>&1 || { warn "chrony could not be installed — authenticated time skipped"; return 0; }
    fi
    if ! chronyd --version 2>/dev/null | grep -q '+NTS'; then
        warn "This chrony build has no NTS support (needs chrony 4.0+) — authenticated time skipped"
        return 0
    fi
    local conf="" dir=""
    for conf in /etc/chrony/chrony.conf /etc/chrony.conf ""; do [[ -n "$conf" && -f "$conf" ]] && break; done
    if [[ -z "$conf" ]]; then warn "chrony.conf not found — authenticated time skipped"; return 0; fi
    dir="$(awk '$1=="confdir" {print $2; exit}' "$conf")"
    local body
    body='# StarHard section 24: authenticated time (NTS). With "prefer", plain NTP sources are only used
# when no authenticated source is reachable.
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ntppool1.time.nl iburst nts
authselectmode prefer'
    if [[ -n "$dir" ]]; then
        printf '%s\n' "$body" | write_file "$dir/starhard-nts.conf" 644
    elif [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would append NTS sources to $conf"; return 0
    else
        backup_file "$conf"
        sed -i '/^# >>> StarHard NTS$/,/^# <<< StarHard NTS$/d' "$conf"
        printf '# >>> StarHard NTS\n%s\n# <<< StarHard NTS\n' "$body" >> "$conf"
        log "NTS sources added to $conf"
    fi
    [[ $DRY_RUN -eq 1 ]] && return 0
    local unit=""
    for unit in chrony.service chronyd.service ""; do [[ -n "$unit" ]] && unit_exists "$unit" && break; done
    if [[ -n "$unit" ]]; then
        svc_enable "$unit"
        systemctl restart "$unit" >> "$LOG_FILE" 2>&1
        sleep 6
        if chronyc -N authdata 2>/dev/null | awk '$2=="NTS" && $4>0 {ok=1} END {exit !ok}'; then
            log "chrony: NTS key exchange succeeded — time is authenticated"
        else
            warn "chrony restarted, but no NTS session yet (outbound TCP 4460 blocked?). Check in a minute: chronyc -N authdata"
        fi
    else
        warn "No chrony service unit found — start chronyd yourself"
    fi
    return 0
}

sec_secure_net() {
    [[ -n "$SECURE_DNS" ]] && sec_secure_dns
    [[ $SECURE_TIME -eq 1 ]] && sec_secure_time
    return 0
}

