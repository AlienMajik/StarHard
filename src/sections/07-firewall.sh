#===============================================================================
# 7. Firewall
#===============================================================================
pihole_has_lan_clients() {
    # Looks at Pi-hole's query database for clients in the last 7 days that are NOT
    # tailnet (100.64/10), loopback or the Pi itself. Returns 0 if any found.
    local db=/etc/pihole/pihole-FTL.db sq=""
    [[ -r "$db" ]] || return 1
    if command -v pihole-FTL >/dev/null 2>&1; then sq="pihole-FTL sqlite3"
    elif command -v sqlite3 >/dev/null 2>&1; then sq="sqlite3"
    else return 1; fi
    local clients
    clients="$($sq "$db" "SELECT DISTINCT client FROM queries WHERE timestamp > strftime('%s','now')-604800;" 2>/dev/null)"
    [[ -n "$clients" ]] || return 1
    local my_ips c
    my_ips="$(ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | tr '\n' ' ')"
    for c in $clients; do
        case "$c" in
            127.*|::1|100.6[4-9].*|100.[7-9]?.*|100.1[0-1]?.*|100.12[0-7].*|fd7a:115c:a1e0:*) continue ;;
        esac
        [[ " $my_ips " == *" $c "* ]] && continue
        [[ "$c" == *:* ]] && continue   # ignore other IPv6 for this decision
        return 0
    done
    return 1
}

fw_warn_stale_rules() {
    # ufw "ALLOW IN" rules for a numeric port that nothing is listening on
    command -v ufw >/dev/null 2>&1 || return 0
    local listening stale="" rule port proto
    listening="$(ss -tulnH 2>/dev/null | awk '{split($5,a,":"); print $1"/"a[length(a)]}' | sort -u)"
    while read -r rule; do
        port="${rule%%/*}"; proto="${rule#*/}"
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        case "$proto" in
            tcp|udp) echo "$listening" | grep -qx "$proto/$port" || stale+=" $rule" ;;
            *)       echo "$listening" | grep -Eq "^(tcp|udp)/$port$" || stale+=" $port" ;;
        esac
    done < <(ufw status 2>/dev/null | awk '/ALLOW IN/ && $1 !~ /^Anywhere/ {print $1}' | sed 's/ (v6)//' | sort -u)
    if [[ -n "$stale" ]]; then
        warn "ufw allows these ports but nothing is listening on them (stale? review with 'ufw status numbered'):$stale"
    fi
}

docker_published_ports() {
    # proto/port for every port Docker publishes on all interfaces (not the ones bound to 127.0.0.1)
    command -v docker >/dev/null 2>&1 || return 0
    docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | sed 's/^ *//' \
        | grep -E '^(0\.0\.0\.0|\[?::\]?):[0-9-]+->' \
        | sed -E 's/^.*:([0-9-]+)->[0-9-]+\/([a-z]+).*/\2\/\1/' | sort -u
}

fw_warn_listeners() {
    # fw_warn_listeners <ssh_port> — show non-loopback listeners the default-deny policy will block,
    # and separately the Docker-published ports it will NOT block.
    local ssh_port="$1" allowed=" $1 "
    [[ $HAS_PIHOLE -eq 1 ]] && allowed+=" 53 80 443 67 "
    [[ $HAS_TAILSCALE -eq 1 ]] && allowed+=" 41641 "
    local docker_ports others
    docker_ports="$(docker_published_ports | tr '\n' ' ')"
    others="$(ss -tulnH 2>/dev/null | awk '{split($5,a,":"); p=a[length(a)]; addr=$5; sub(":"p"$","",addr); if (addr !~ /^(127\.|\[::1\]|::1)/) print $1"/"p}' | sort -u \
        | while read -r l; do p="${l#*/}"; [[ "$allowed" == *" $p "* || " $docker_ports" == *" $l "* ]] || echo "$l"; done | tr '\n' ' ')"
    if [[ -n "$others" ]]; then
        warn "Other listening ports that the firewall will now BLOCK from the network: $others"
        warn "If any are needed, allow them: ufw allow <port>/<proto>  (or firewall-cmd --permanent --add-port=<port>/<proto>)"
    fi
    if [[ -n "$docker_ports" ]]; then
        warn "Docker publishes these ports on every interface and this firewall does NOT block them: $docker_ports"
        warn "Docker's own NAT/forward rules are evaluated before the host's input rules. To close one, publish it on"
        warn "localhost only (-p 127.0.0.1:PORT:PORT) or filter it in the DOCKER-USER chain. Section 23 (--docker-harden) helps further."
    elif command -v docker >/dev/null 2>&1; then
        info "Docker is installed: ports published with -p bypass this firewall unless bound to 127.0.0.1"
    fi
}

ufw_add() {
    # ufw_add <description> <ufw args...> — add a rule; its removal is recorded only if it was really new
    local desc="$1" out; shift
    if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would run: ufw $*"; return 0; fi
    if out="$(ufw "$@" 2>&1)"; then
        echo "$out" >> "$LOG_FILE"
        log "$desc"
        grep -qi 'skipping' <<< "$out" || rb "ufw delete $* 2>/dev/null || true"
    else
        echo "$out" >> "$LOG_FILE"
        warn "$desc failed (see $LOG_FILE) — continuing"
        return 1
    fi
}

fwd_add() {
    # fwd_add <description> <firewall-cmd --permanent args...> — same idea for firewalld
    local desc="$1" out a undo=""; shift
    if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would run: firewall-cmd --permanent $*"; return 0; fi
    if out="$(firewall-cmd --permanent "$@" 2>&1)"; then
        echo "$out" >> "$LOG_FILE"
        log "$desc"
        if ! grep -q 'ALREADY_ENABLED' <<< "$out"; then
            for a in "$@"; do undo+=" $(printf '%q' "${a/--add-/--remove-}")"; done
            rb "firewall-cmd --permanent$undo 2>/dev/null || true"
        fi
    else
        echo "$out" >> "$LOG_FILE"
        warn "$desc failed (see $LOG_FILE) — continuing"
        return 1
    fi
}

fw_nftables() {
    # fw_nftables <ssh_port> <need_ssh> <pihole_lan> <pihole_dhcp> <lan_nets>
    # Hosts with nft but neither ufw nor firewalld (Alpine, minimal installs). StarHard loads its own
    # table and never flushes the ruleset: tables that Docker, libvirt or Tailscale manage are untouched,
    # and a drop in this table is final whatever the others accept.
    local ssh_port="$1" need_ssh="$2" pihole_lan="$3" pihole_dhcp="$4" lan_nets="$5"
    local f=/etc/starhard/firewall.nft nft_bin n
    nft_bin="$(command -v nft)"
    {
        cat <<EOF
#!$nft_bin -f
# StarHard default-deny inbound firewall (generated — re-run StarHard section 7 to change it).
# Reload by hand: nft -f $f        Remove: nft delete table inet starhard
table inet starhard
delete table inet starhard
table inet starhard {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        meta l4proto icmp accept
        meta l4proto ipv6-icmp accept
        udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp dport 546 accept
EOF
        [[ "$need_ssh" == "1" ]] && echo "        tcp dport $ssh_port accept"
        if [[ $HAS_TAILSCALE -eq 1 ]]; then
            echo '        iifname "tailscale0" accept'
            echo '        udp dport 41641 accept'
        fi
        if [[ "$pihole_lan" == "1" ]]; then
            for n in $lan_nets; do
                echo "        ip saddr $n tcp dport { 53, 80, 443 } accept"
                echo "        ip saddr $n udp dport 53 accept"
            done
            [[ "$pihole_dhcp" == "1" ]] && echo "        udp dport 67 accept"
        fi
        echo "    }"
        echo "}"
    } | write_file "$f" 600
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would load the nftables table 'inet starhard' (default-deny inbound) and enable it at boot"
        return 0
    fi
    if ! nft -c -f "$f" >> "$LOG_FILE" 2>&1; then
        err "nft rejected $f (see $LOG_FILE) — firewall NOT changed"
        return 1
    fi
    if nft list table inet starhard >/dev/null 2>&1; then orig_mark "cmd:nft delete table inet starhard 2>/dev/null || true"
    else rb "nft delete table inet starhard 2>/dev/null || true"; fi
    if nft -f "$f" >> "$LOG_FILE" 2>&1; then
        log "nftables: default-deny inbound table loaded (inet starhard)"
    else
        err "Loading $f failed (see $LOG_FILE)"; return 1
    fi
    # Load it at every boot
    if has_systemd; then
        write_file /etc/systemd/system/starhard-firewall.service 644 <<EOF
[Unit]
Description=StarHard default-deny firewall (nftables)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft_bin -f $f

[Install]
WantedBy=sysinit.target
EOF
        systemctl daemon-reload
        svc_enable starhard-firewall.service
    elif command -v rc-update >/dev/null 2>&1; then
        write_file /etc/local.d/starhard-firewall.start 755 <<EOF
#!/bin/sh
# StarHard: load the default-deny firewall at boot
$nft_bin -f $f
EOF
        if rc-update show default 2>/dev/null | grep -qw local; then orig_mark "svc:local"
        else rb "rc-update del local default 2>/dev/null || true"; fi
        run "enable OpenRC 'local' service (loads the firewall at boot)" rc-update add local default
    else
        warn "No systemd or OpenRC: load the firewall at boot yourself: $nft_bin -f $f"
    fi
}

sec_firewall() {
    local ssh_port
    ssh_port="$(sshd_opt port)"; ssh_port="${ssh_port:-22}"
    local need_ssh=0
    [[ "$PROFILE" == "server" || $SSH_ACTIVE -eq 1 ]] && need_ssh=1

    # LAN subnets (CIDR) of every non-loopback, non-tailscale interface with an IPv4 address
    local lan_nets
    lan_nets="$(ip -o -4 route show scope link 2>/dev/null | awk '$3 !~ /^(lo|tailscale|docker|br-|veth)/ {print $1}' | sort -u)"

    # Pi-hole DHCP enabled?
    local pihole_dhcp=0
    if [[ $HAS_PIHOLE -eq 1 ]]; then
        if command -v pihole-FTL >/dev/null 2>&1 && pihole-FTL --config dhcp.active 2>/dev/null | grep -qi true; then pihole_dhcp=1
        elif grep -qs '^DHCP_ACTIVE=true' /etc/pihole/setupVars.conf; then pihole_dhcp=1
        fi
    fi

    # Pi-hole: open to LAN only if LAN clients actually use it
    local pihole_lan=0
    if [[ $HAS_PIHOLE -eq 1 ]]; then
        if [[ "$PIHOLE_LAN" == "1" ]]; then pihole_lan=1; info "Pi-hole: LAN rules forced on (--pihole-lan)"
        elif [[ "$PIHOLE_LAN" == "0" ]]; then info "Pi-hole: LAN rules skipped (--no-lan-dns)"
        elif pihole_has_lan_clients; then pihole_lan=1; info "Pi-hole: LAN clients seen in the query log — opening DNS/web to LAN subnets"
        elif [[ $HAS_TAILSCALE -eq 1 ]]; then info "Pi-hole: only tailnet/local clients in the query log — NOT opening DNS to the LAN (use --pihole-lan to override)"
        else pihole_lan=1; info "Pi-hole: no query history to judge from — opening DNS/web to LAN subnets (use --no-lan-dns to prevent)"
        fi
    fi

    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -q 'Status: active'; then
            info "ufw already active — existing rules are kept, only defaults + the rules below are added"
        fi
        if [[ $HAS_TAILSCALE -eq 1 ]]; then
            ufw_add "ufw: trust tailscale0" allow in on tailscale0
            ufw_add "ufw: tailscale direct connections (41641/udp)" allow 41641/udp
        fi
        if [[ $pihole_lan -eq 1 ]]; then
            local n
            for n in $lan_nets; do
                ufw_add "ufw: Pi-hole DNS (tcp) from $n" allow from "$n" to any port 53 proto tcp
                ufw_add "ufw: Pi-hole DNS (udp) from $n" allow from "$n" to any port 53 proto udp
                ufw_add "ufw: Pi-hole web from $n" allow from "$n" to any port 80 proto tcp
                ufw_add "ufw: Pi-hole web (TLS) from $n" allow from "$n" to any port 443 proto tcp
            done
            # DHCP requests come from 0.0.0.0 (the client has no address yet), so no source filter
            [[ $pihole_dhcp -eq 1 ]] && ufw_add "ufw: Pi-hole DHCP server (67/udp)" allow 67/udp
            [[ -z "$lan_nets" ]] && warn "Pi-hole detected but no LAN subnet found — allow port 53 manually: ufw allow 53"
        fi
        local was_active=0
        ufw status 2>/dev/null | grep -q 'Status: active' && was_active=1
        # Remember the defaults we are about to change
        if [[ $DRY_RUN -eq 0 && -r /etc/default/ufw ]]; then
            local dir pol
            for dir in INPUT:incoming OUTPUT:outgoing; do
                pol="$(sed -n "s/^DEFAULT_${dir%%:*}_POLICY=\"\(.*\)\"/\1/p" /etc/default/ufw | head -1)"
                case "$pol" in
                    DROP)   rb "ufw default deny ${dir##*:}" ;;
                    REJECT) rb "ufw default reject ${dir##*:}" ;;
                    ACCEPT) rb "ufw default allow ${dir##*:}" ;;
                esac
            done
        fi
        run "ufw default deny incoming" ufw default deny incoming
        run "ufw default allow outgoing" ufw default allow outgoing
        if [[ $need_ssh -eq 1 ]]; then
            ufw_add "ufw allow ssh port $ssh_port (rate-limited)" limit "$ssh_port/tcp"
        fi
        fw_warn_listeners "$ssh_port"
        fw_warn_stale_rules
        if [[ $DRY_RUN -eq 0 ]]; then
            if [[ $was_active -eq 0 ]]; then rb "ufw disable"; else orig_mark "cmd:ufw disable"; fi
            ufw --force enable >> "$LOG_FILE" 2>&1 && log "ufw enabled"
        else
            info "DRY-RUN: would enable ufw"
        fi
    elif command -v firewall-cmd >/dev/null 2>&1; then
        svc_enable firewalld
        if [[ $DRY_RUN -eq 0 ]]; then
            local old_zone
            old_zone="$(firewall-cmd --get-default-zone 2>/dev/null)"
            if [[ -n "$old_zone" && "$old_zone" != "public" ]]; then rb "firewall-cmd --set-default-zone=$old_zone"
            else orig_mark "firewalld-default-zone"; fi
        fi
        run "firewalld default zone public" firewall-cmd --set-default-zone=public
        if [[ $need_ssh -eq 1 ]]; then
            fwd_add "firewalld: allow ssh" --add-service=ssh
            [[ "$ssh_port" != "22" ]] && fwd_add "firewalld: allow ssh port $ssh_port" --add-port="$ssh_port/tcp"
        fi
        if [[ $HAS_TAILSCALE -eq 1 ]]; then
            fwd_add "firewalld: trust tailscale0" --zone=trusted --add-interface=tailscale0
            fwd_add "firewalld: tailscale 41641/udp" --add-port=41641/udp
        fi
        if [[ $pihole_lan -eq 1 ]]; then
            # Same scope as the ufw rules: LAN subnets only, never "any source"
            local n spec
            for n in $lan_nets; do
                for spec in 53/tcp 53/udp 80/tcp 443/tcp; do
                    fwd_add "firewalld: Pi-hole $spec from $n" \
                        --add-rich-rule="rule family=\"ipv4\" source address=\"$n\" port port=\"${spec%/*}\" protocol=\"${spec#*/}\" accept"
                done
            done
            [[ $pihole_dhcp -eq 1 ]] && fwd_add "firewalld: Pi-hole DHCP server" --add-service=dhcp
            [[ -z "$lan_nets" ]] && warn "Pi-hole detected but no LAN subnet found — allow DNS manually: firewall-cmd --permanent --add-service=dns"
            # StarHard <= 1.2 opened these to every source; say so rather than silently closing them
            local svc open_all=""
            for svc in dns http https; do
                firewall-cmd --permanent --query-service="$svc" >/dev/null 2>&1 && open_all+=" $svc"
            done
            if [[ -n "$open_all" && -n "$lan_nets" ]]; then
                warn "firewalld still allows these services from ANY source:$open_all (StarHard <= 1.2 added them for Pi-hole)."
                warn "The LAN-only rules above replace them. Close the wide ones: firewall-cmd --permanent$(printf ' --remove-service=%s' $open_all) && firewall-cmd --reload"
            fi
        fi
        fw_warn_listeners "$ssh_port"
        run "reload firewalld" firewall-cmd --reload
    elif command -v nft >/dev/null 2>&1; then
        fw_warn_listeners "$ssh_port"
        fw_nftables "$ssh_port" "$need_ssh" "$pihole_lan" "$pihole_dhcp" "$lan_nets"
    else
        warn "No firewall tool found — install ufw, firewalld or nftables"
    fi
}

