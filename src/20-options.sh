#------------------------------------------------------------ arg parsing -----
usage() {
    cat <<EOF
Usage: sudo $0 [options]
  --dry-run             Show what would be done without changing anything
  --audit               Report PASS/FAIL against the hardened state, change nothing
  --profile <p>         desktop (default) or server (stricter SSH/firewall/mounts/services)
  --sections a,b,c      Run only these section numbers (see --help list below)
  --exclude a,b,c       Skip these section numbers
  --ids <i>             crowdsec or fail2ban for section 8 (default: crowdsec on server, fail2ban on desktop)
  --pi-disable-wifi     Raspberry Pi: disable the on-board Wi-Fi radio (dtoverlay=disable-wifi)
  --pi-disable-bt       Raspberry Pi: disable the on-board Bluetooth radio (automatic on server profile)
  --pihole-lan          Pi-hole: always open DNS/web to LAN subnets
  --no-lan-dns          Pi-hole: never open DNS/web to LAN subnets (e.g. Tailscale-only Pi-hole)
                        (default: decided from Pi-hole's query log — LAN rules only if LAN clients query it)
  --rollback <what>     Undo: 'original' (state before StarHard first ran), 'latest' (the last run),
                        or a run timestamp from /var/backups/starhard/
  -y, --yes             Assume "yes" to optional prompts (non-interactive)
  -V, --version         Print the version
  -h, --help            This help

Opt-in hardening (off unless asked for; remembered for later runs once used):
  --boot-params         Section 21: kernel boot parameters (init_on_alloc, slab_nomerge, ...). Needs a reboot
  --boot-lockdown       Section 21: also add lockdown=integrity (blocks unsigned modules: breaks
                        VirtualBox / NVIDIA DKMS without module signing, and hibernation)
  --sandbox-services    Section 22: systemd sandboxing drop-ins for network-facing daemons; each unit is
                        restarted and the drop-in is removed again if the service does not come back
  --docker-harden       Section 23: Docker daemon.json (no-new-privileges, icc off, log limits, live-restore)
  --secure-dns <p>      Section 24: DNS-over-TLS through systemd-resolved; provider quad9 or cloudflare
  --secure-time         Section 24: authenticated time (NTS) through chrony
  --egress-filter       Section 25: outbound default-deny (ufw); allows DNS, DoT, NTP, HTTP(S), DHCP
                        (+ Tailscale when present). Meant for servers: on a desktop it breaks games,
                        VPNs, mail clients and SSH out unless you list them
  --egress-allow <l>    Section 25: extra outbound ports, e.g. 22/tcp,993/tcp,51820/udp (implies --egress-filter)

Options from the last run are stored in $CONF_FILE and used as defaults; flags override them.
Each opt-in has a --no-<name> form (e.g. --no-boot-lockdown) that stops applying and auditing it.

Sections:
   1 packages            7 firewall             13 banners/perms/sudo
   2 sysctl              8 IPS (crowdsec/fail2ban) 14 AppArmor/SELinux
   3 kernel modules      9 auditd + acct        15 services/mounts/journald
   4 auth policy        10 AIDE + timer         16 cleanup
   5 core dumps         11 malware/rootkit scan 17 GRUB password (interactive)
   6 SSH                12 automatic updates    18 Lynis audit + report analysis
                                               19 Raspberry Pi (auto-detected)
                                               20 USB device control (USBGuard)
                                               26 boot chain & disk encryption (report only)
  Opt-in: 21 boot parameters   22 service sandboxing   23 Docker daemon   24 secure DNS/time
          25 outbound filtering
EOF
    exit 0
}

load_config() {
    # Parsed, never sourced: only known keys with known-good values are accepted.
    [[ -r "$CONF_FILE" ]] || return 0
    local k v
    while IFS='=' read -r k v; do
        case "$k" in
            PROFILE)    [[ "$v" =~ ^(desktop|server)$ ]] && PROFILE="$v" ;;
            IDS)        [[ "$v" =~ ^(crowdsec|fail2ban)$ ]] && IDS="$v" ;;
            PIHOLE_LAN) [[ "$v" =~ ^[01]?$ ]] && PIHOLE_LAN="$v" ;;
            SECURE_DNS) [[ "$v" =~ ^(quad9|cloudflare)?$ ]] && SECURE_DNS="$v" ;;
            EGRESS_ALLOW) [[ "$v" =~ ^([0-9]+(:[0-9]+)?/(tcp|udp))?(,[0-9]+(:[0-9]+)?/(tcp|udp))*$ ]] && EGRESS_ALLOW="$v" ;;
            PI_DISABLE_WIFI|PI_DISABLE_BT|BOOT_PARAMS|BOOT_LOCKDOWN|SANDBOX|DOCKER_HARDEN|SECURE_TIME|EGRESS)
                        [[ "$v" =~ ^[01]$ ]] && printf -v "$k" '%s' "$v" ;;
        esac
    done < "$CONF_FILE"
    CONF_LOADED=1
    return 0
}
load_config

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)  DRY_RUN=1 ;;
        --audit)    AUDIT=1 ;;
        --profile)  PROFILE="${2:-desktop}"; shift ;;
        --sections) SECTIONS="${2:-}"; shift ;;
        --exclude)  EXCLUDE="${2:-}"; shift ;;
        --ids)      IDS="${2:-}"; shift ;;
        --pi-disable-wifi) PI_DISABLE_WIFI=1 ;;
        --pi-disable-bt)   PI_DISABLE_BT=1 ;;
        --pihole-lan)      PIHOLE_LAN=1 ;;
        --no-lan-dns)      PIHOLE_LAN=0 ;;
        --boot-params)      BOOT_PARAMS=1 ;;
        --boot-lockdown)    BOOT_PARAMS=1; BOOT_LOCKDOWN=1 ;;
        --sandbox-services) SANDBOX=1 ;;
        --docker-harden)    DOCKER_HARDEN=1 ;;
        --secure-dns)       SECURE_DNS="${2:-}"; shift ;;
        --secure-time)      SECURE_TIME=1 ;;
        --egress-filter)    EGRESS=1 ;;
        --egress-allow)     EGRESS=1; EGRESS_ALLOW="${2:-}"; shift ;;
        # stop applying/auditing a remembered opt-in (does not undo it — use --rollback for that)
        --no-boot-params)      BOOT_PARAMS=0; BOOT_LOCKDOWN=0 ;;
        --no-boot-lockdown)    BOOT_LOCKDOWN=0 ;;
        --no-sandbox-services) SANDBOX=0 ;;
        --no-docker-harden)    DOCKER_HARDEN=0 ;;
        --no-secure-dns)       SECURE_DNS="" ;;
        --no-secure-time)      SECURE_TIME=0 ;;
        --no-egress-filter)    EGRESS=0 ;;
        --rollback)         ROLLBACK_TARGET="${2:-}"; [[ -n "$ROLLBACK_TARGET" ]] || { err "--rollback needs: original, latest or a run timestamp"; exit 1; }; shift ;;
        -y|--yes)   ASSUME_YES=1 ;;
        -V|--version) echo "StarHard $VERSION"; exit 0 ;;
        -h|--help)  usage ;;
        *) err "Unknown option: $1"; usage ;;
    esac
    shift
done

[[ "$PROFILE" =~ ^(desktop|server)$ ]] || { err "Profile must be desktop or server"; exit 1; }
if [[ -z "$IDS" ]]; then
    # Prefer whatever is already installed so re-runs and --audit match the box; else profile default.
    if command -v cscli >/dev/null 2>&1; then IDS="crowdsec"
    elif command -v fail2ban-server >/dev/null 2>&1 && [[ "$PROFILE" != "server" ]]; then IDS="fail2ban"
    elif [[ "$PROFILE" == "server" ]]; then IDS="crowdsec"
    else IDS="fail2ban"
    fi
fi
[[ "$IDS" =~ ^(crowdsec|fail2ban)$ ]] || { err "--ids must be crowdsec or fail2ban"; exit 1; }
[[ -z "$SECTIONS" || "$SECTIONS" =~ ^[0-9,]+$ ]] || { err "--sections takes a comma list of numbers"; exit 1; }
[[ -z "$EXCLUDE"  || "$EXCLUDE"  =~ ^[0-9,]+$ ]] || { err "--exclude takes a comma list of numbers"; exit 1; }
[[ "$SECURE_DNS" =~ ^(quad9|cloudflare)?$ ]] || { err "--secure-dns takes quad9 or cloudflare"; exit 1; }
[[ "$EGRESS_ALLOW" =~ ^([0-9]+(:[0-9]+)?/(tcp|udp))?(,[0-9]+(:[0-9]+)?/(tcp|udp))*$ ]] \
    || { err "--egress-allow takes PORT/proto items separated by commas, e.g. 22/tcp,51820/udp"; exit 1; }
# Naming an opt-in section in --sections is asking for it
[[ ",$SECTIONS," == *",21,"* ]] && BOOT_PARAMS=1
[[ ",$SECTIONS," == *",22,"* ]] && SANDBOX=1
[[ ",$SECTIONS," == *",23,"* ]] && DOCKER_HARDEN=1
[[ ",$SECTIONS," == *",25,"* ]] && EGRESS=1
if [[ ",$SECTIONS," == *",24,"* && -z "$SECURE_DNS" && $SECURE_TIME -eq 0 ]]; then
    err "Section 24 needs --secure-dns <quad9|cloudflare> and/or --secure-time"; exit 1
fi

if [[ $EUID -ne 0 ]]; then
    err "Run as root: sudo $0"
    exit 1
fi

do_rollback() {
    local t="$ROLLBACK_TARGET" script=""
    case "$t" in
        original)
            [[ -d "$ORIG_DIR" ]] || { err "No original-state record in $ORIG_DIR (StarHard 1.3+ creates it on its first run)"; exit 1; }
            [[ $DRY_RUN -eq 0 ]] && write_original_rollback
            script="$ORIG_DIR/rollback.sh" ;;
        latest)
            script="$(ls -d /var/backups/starhard/[0-9]*-[0-9]*/ 2>/dev/null | sort | tail -1)rollback.sh" ;;
        *)
            [[ "$t" =~ ^[0-9]{8}-[0-9]{6}$ ]] || { err "--rollback takes original, latest or a timestamp like 20260101-120000"; exit 1; }
            script="/var/backups/starhard/$t/rollback.sh" ;;
    esac
    [[ -r "$script" ]] || { err "Rollback script not found: $script"; ls -d /var/backups/starhard/*/ 2>/dev/null | sed 's/^/    /'; exit 1; }
    echo "Rollback: $t"
    echo "  script:           $script"
    echo "  files restored:   $(grep -c '^cp -a ' "$script")"
    echo "  files removed:    $(grep -c '^rm -f ' "$script")"
    echo "  other steps:      $(grep -vcE '^(cp -a |rm -f |#|set -x|echo |$)' "$script")  (services, modes, firewall)"
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would run the script above. Read it first: less $script"
        exit 0
    fi
    warn "This undoes StarHard's hardening. If you are connected over SSH, the SSH and firewall settings revert too."
    ask "Run the rollback now?" || { info "Nothing changed"; exit 0; }
    bash "$script"; local rc=$?
    info "Rollback script finished (exit $rc). Reboot to finish (kernel modules, audit rules, boot parameters)."
    exit $rc
}
[[ -n "$ROLLBACK_TARGET" ]] && do_rollback

if [[ $DRY_RUN -eq 0 && $AUDIT -eq 0 ]]; then
    mkdir -p "$BACKUP_DIR" "$LOG_DIR"
    seed_original
    {
        echo "#!/usr/bin/env bash"
        echo "# Rollback for StarHard run $TS."
        echo "# Restores backed-up files, removes files StarHard created, restores"
        echo "# file modes, service and firewall state. Review before running. Reboot afterwards."
        echo "set -x"
    } > "$ROLLBACK"
    chmod 700 "$ROLLBACK"
fi

