#===============================================================================
# 25. Outbound filtering (opt-in: --egress-filter / --egress-allow)
#===============================================================================
egress_ports() {
    # DNS, DNS-over-TLS, NTP, HTTP(S) for updates, DHCPv4/v6 client requests
    local p="53/udp 53/tcp 853/tcp 123/udp 80/tcp 443/tcp 67/udp 547/udp"
    # Tailscale: WireGuard and STUN to reach peers and DERP relays
    [[ $HAS_TAILSCALE -eq 1 ]] && p+=" 41641/udp 3478/udp"
    [[ -n "$EGRESS_ALLOW" ]] && p+=" ${EGRESS_ALLOW//,/ }"
    echo "$p"
}

sec_egress() {
    if ! command -v ufw >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -q 'Status: active'; then
        warn "Outbound filtering is implemented for ufw, and ufw is not active here — skipped"
        return 0
    fi
    info "Outbound default-deny; allowed out: $(egress_ports)"
    [[ "$PROFILE" == desktop ]] && warn "Desktop profile: anything on other ports stops working (games, VPNs, mail clients, SSH/git over SSH). Add ports with --egress-allow."
    info "Container traffic is forwarded, not output — Docker/Podman networks are not affected by this policy"
    if [[ $DRY_RUN -eq 0 ]]; then
        ask "Switch outgoing traffic to default-deny now?" || { info "Outbound policy unchanged"; return 0; }
    fi
    local p
    for p in $(egress_ports); do
        if ufw status 2>/dev/null | grep -Eq "^${p} +ALLOW OUT "; then continue; fi
        rb "ufw delete allow out $p >/dev/null 2>&1 || true"
        run "allow outgoing $p" ufw allow out "$p"
    done
    if [[ $HAS_TAILSCALE -eq 1 ]] && ! ufw status 2>/dev/null | grep -q 'ALLOW OUT.*on tailscale0'; then
        rb "ufw delete allow out on tailscale0 >/dev/null 2>&1 || true"
        run "allow all outgoing traffic on tailscale0" ufw allow out on tailscale0
    fi
    if egress_deny_on; then
        orig_mark "ufwdefault:outgoing"
    else
        rb "ufw default allow outgoing"
        run "outgoing default policy: deny" ufw default deny outgoing
    fi
    return 0
}

