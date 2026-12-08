#===============================================================================
# 8. fail2ban
#===============================================================================
sec_fail2ban() {
    command -v fail2ban-server >/dev/null 2>&1 || { info "fail2ban not installed — skipping"; return 0; }
    local backend="systemd"
    has_systemd || backend="auto"
    write_file /etc/fail2ban/jail.local 644 <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = $backend
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled  = true
maxretry = 4
bantime  = 2h

[recidive]
# recidive reads fail2ban's own log file, so it must not use the systemd backend
enabled  = true
backend  = auto
logpath  = /var/log/fail2ban.log
bantime  = 1w
findtime = 1d
maxretry = 3
EOF
    svc_enable fail2ban
}

#===============================================================================
# 8b. CrowdSec (alternative to fail2ban) — official repo + firewall bouncer
#===============================================================================
fetch_pinned_key() {
    # fetch_pinned_key <url> <expected primary-key fingerprint> <output file>
    # Downloads an OpenPGP key over HTTPS and accepts it only if it is exactly one key with the
    # expected fingerprint. Nothing is imported into any keyring here.
    local url="$1" want="$2" out="$3" gh fpr npub
    gh="$(mktemp -d)" || return 1
    chmod 700 "$gh"
    if ! curl -fsSL --proto '=https' --tlsv1.2 -m 60 "$url" -o "$gh/key.asc" 2>>"$LOG_FILE"; then
        rm -rf "$gh"; err "Download failed: $url"; return 1
    fi
    npub="$(GNUPGHOME="$gh" gpg --batch --show-keys --with-colons "$gh/key.asc" 2>/dev/null | grep -c '^pub:')"
    fpr="$(GNUPGHOME="$gh" gpg --batch --show-keys --with-colons "$gh/key.asc" 2>/dev/null | awk -F: '$1=="fpr" {print $10; exit}')"
    if [[ "$npub" != "1" || "${fpr^^}" != "${want^^}" ]]; then
        rm -rf "$gh"
        err "Signing key from $url does NOT match the pinned fingerprint — refusing it"
        err "  expected $want"
        err "  got      ${fpr:-nothing} ($npub key(s) in the file)"
        return 1
    fi
    cp "$gh/key.asc" "$out"
    rm -rf "$gh"
}

crowdsec_add_repo() {
    # Adds CrowdSec's packagecloud repository the way its install script does, minus the script:
    # a repo file plus signing keys that are checked against pinned fingerprints, trusted for this
    # repository only. (Previously: curl <script> | bash, as root.)
    local base="https://packagecloud.io/crowdsec/crowdsec"
    case "$PKG" in
        apt|dnf|yum) ;;
        pacman)      info "Arch: using distro 'crowdsec' package; the bouncer is AUR-only (crowdsec-firewall-bouncer)"; return 0 ;;
        zypper|apk)  info "$PKG: attempting distro packages (no official CrowdSec repo)"; return 0 ;;
    esac
    if ls /etc/apt/sources.list.d/crowdsec*.list /etc/yum.repos.d/crowdsec*.repo >/dev/null 2>&1; then
        info "CrowdSec repository already configured"
        return 0
    fi
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would add the CrowdSec repository (repo file + signing key checked against fingerprint $CROWDSEC_KEY_FPR)"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || pkg_install curl
    if ! command -v gpg >/dev/null 2>&1; then
        if [[ "$PKG" == "apt" ]]; then pkg_install gnupg; else pkg_install gnupg2; fi
    fi
    if ! command -v curl >/dev/null 2>&1 || ! command -v gpg >/dev/null 2>&1; then
        err "curl and gpg are needed to verify the CrowdSec signing key"; return 1
    fi
    local tmp
    tmp="$(mktemp -d)" || return 1
    if ! fetch_pinned_key "$base/gpgkey" "$CROWDSEC_KEY_FPR" "$tmp/repo.asc"; then rm -rf "$tmp"; return 1; fi

    if [[ "$PKG" == "apt" ]]; then
        # packagecloud path: <os>/ <codename>. Derivatives and releases it has no pocket for
        # (Kali, Parrot, a brand-new Debian) use its distribution-independent "any/any".
        local os="debian" dist=""
        if [[ "$OS_ID" == "ubuntu" || " $OS_LIKE " == *" ubuntu "* ]]; then
            os="ubuntu"; dist="$(. /etc/os-release; echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")"
        elif [[ "$OS_ID" == "raspbian" ]]; then
            os="raspbian"; dist="$(. /etc/os-release; echo "${VERSION_CODENAME:-}")"
        elif [[ "$OS_ID" == "debian" ]]; then
            dist="$(. /etc/os-release; echo "${VERSION_CODENAME:-}")"
        else
            dist="$(. /etc/os-release; echo "${DEBIAN_CODENAME:-}")"
        fi
        if [[ -z "$dist" ]] || ! curl -fsSL --proto '=https' -m 30 -o /dev/null "$base/$os/dists/$dist/InRelease" 2>/dev/null; then
            [[ -n "$dist" ]] && info "CrowdSec has no '$os/$dist' pocket — using its distribution-independent repository"
            os="any"; dist="any"
        fi
        mkdir -p /etc/apt/keyrings
        record_rm /etc/apt/keyrings/crowdsec.gpg
        if ! gpg --batch --dearmor < "$tmp/repo.asc" > /etc/apt/keyrings/crowdsec.gpg 2>>"$LOG_FILE"; then
            rm -rf "$tmp" /etc/apt/keyrings/crowdsec.gpg; err "Could not convert the CrowdSec key"; return 1
        fi
        chmod 644 /etc/apt/keyrings/crowdsec.gpg
        write_file /etc/apt/sources.list.d/crowdsec.list 644 <<EOF
# CrowdSec (added by StarHard; key pinned to $CROWDSEC_KEY_FPR)
deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] $base/$os/ $dist main
EOF
    else
        # RPM: repository metadata is signed by the repo key, packages by two CrowdSec keys
        local os="el" ver k i=0
        if [[ "$OS_ID" == "fedora" ]]; then os="fedora"; ver="$(rpm -E '%{fedora}' 2>/dev/null)"
        else ver="$(rpm -E '%{rhel}' 2>/dev/null)"; fi
        if [[ ! "$ver" =~ ^[0-9]+$ ]]; then rm -rf "$tmp"; err "Could not determine the release number for the CrowdSec repository"; return 1; fi
        local -a pkgkeys=(
            "crowdsec-crowdsec-C822EDD6B39954A1.pub.gpg:79B8CC3F94472AC862A8AD8DB06F1981145CE2F2"
            "crowdsec-crowdsec-FED78314A2468CCF.pub.gpg:9082D8CACBBEB0DAB218BAB04C3D386C3CDF0DB4"
        )
        mkdir -p /etc/pki/rpm-gpg
        local keylist="file:///etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-repo"
        for k in "${pkgkeys[@]}"; do
            i=$((i+1))
            if ! fetch_pinned_key "$base/gpgkey/${k%%:*}" "${k##*:}" "$tmp/pkg$i.asc"; then rm -rf "$tmp"; return 1; fi
            keylist+=$'\n       '"file:///etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-pkg$i"
        done
        write_file /etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-repo 644 < "$tmp/repo.asc"
        i=0
        for k in "${pkgkeys[@]}"; do
            i=$((i+1))
            write_file "/etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-pkg$i" 644 < "$tmp/pkg$i.asc"
        done
        write_file /etc/yum.repos.d/crowdsec.repo 644 <<EOF
# CrowdSec (added by StarHard; signing keys pinned by fingerprint)
[crowdsec_crowdsec]
name=CrowdSec
baseurl=$base/$os/$ver/\$basearch
repo_gpgcheck=1
gpgcheck=1
enabled=1
gpgkey=$keylist
sslverify=1
metadata_expire=300
EOF
    fi
    rm -rf "$tmp"
    log "CrowdSec repository added (signing key fingerprint verified)"
    if [[ "$PKG" == "apt" ]]; then
        pkg_update
    else
        # -y: accept the keys we just verified and wrote, for this repository only
        run "CrowdSec repository: import keys, load metadata" "$PKG" -y -q makecache --disablerepo='*' --enablerepo=crowdsec_crowdsec
    fi
    return 0
}

sec_crowdsec() {
    if ! has_systemd; then
        warn "CrowdSec setup here requires systemd — falling back to fail2ban"
        pkg_install fail2ban; sec_fail2ban; return 0
    fi

    if ! pkg_installed crowdsec; then
        crowdsec_add_repo || { warn "Falling back to fail2ban"; pkg_install fail2ban; sec_fail2ban; return 0; }
        pkg_install crowdsec
    fi
    if [[ $DRY_RUN -eq 0 ]] && ! command -v cscli >/dev/null 2>&1; then
        warn "crowdsec not installed — falling back to fail2ban"
        pkg_install fail2ban; sec_fail2ban; return 0
    fi

    # Firewall bouncer: nftables where available, else iptables. Works alongside ufw/firewalld.
    local bouncer="crowdsec-firewall-bouncer-iptables"
    command -v nft >/dev/null 2>&1 && bouncer="crowdsec-firewall-bouncer-nftables"
    [[ "$PKG" == "pacman" ]] && bouncer="crowdsec-firewall-bouncer"
    pkg_installed "$bouncer" || pkg_install "$bouncer"

    # Stop fail2ban so both don't ban/unban the same IPs
    if pkg_installed fail2ban || unit_exists fail2ban.service; then
        if [[ $DRY_RUN -eq 0 ]]; then
            if systemctl is-enabled -q fail2ban 2>/dev/null || systemctl is-active -q fail2ban 2>/dev/null; then
                rb "systemctl enable --now fail2ban 2>/dev/null || true"
                systemctl disable --now fail2ban >> "$LOG_FILE" 2>&1 && log "fail2ban stopped and disabled (CrowdSec takes over)"
                systemctl mask fail2ban >> "$LOG_FILE" 2>&1 && rb "systemctl unmask fail2ban 2>/dev/null || true"
            fi
        else
            info "DRY-RUN: would disable and mask fail2ban"
        fi
    fi

    if [[ $DRY_RUN -eq 0 ]]; then
        cscli hub update >> "$LOG_FILE" 2>&1 || true
        # Base collections: parsers + scenarios for the OS and sshd (idempotent)
        cscli collections install crowdsecurity/linux crowdsecurity/sshd >> "$LOG_FILE" 2>&1 \
            && log "CrowdSec collections: linux, sshd" \
            || warn "cscli collections install reported errors (see log)"
        # Acquisition: make sure sshd logs are read from the journal when no auth.log exists
        if [[ ! -f /var/log/auth.log && ! -f /var/log/secure ]]; then
            write_file /etc/crowdsec/acquis.d/starhard-sshd-journal.yaml 644 <<'EOF'
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
  - "_SYSTEMD_UNIT=sshd.service"
labels:
  type: syslog
EOF
        fi
        # Never ban ourselves
        write_file /etc/crowdsec/parsers/s02-enrich/starhard-whitelist.yaml 644 <<'EOF'
name: starhard/whitelists
description: "Never ban loopback"
whitelist:
  reason: "loopback"
  ip:
    - "127.0.0.1"
    - "::1"
EOF
    fi

    svc_enable crowdsec
    svc_enable crowdsec-firewall-bouncer

    if [[ $DRY_RUN -eq 0 ]]; then
        sleep 2
        if cscli bouncers list -o raw 2>/dev/null | grep -qi firewall; then
            log "Firewall bouncer registered with the local API"
        else
            warn "Bouncer not registered — run: cscli bouncers add starhard-fw && put the key in /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
        fi
        info "Optional: enrol in the free console for a dashboard — cscli console enroll <key>  (https://app.crowdsec.net)"
        info "Check activity: cscli metrics | cscli decisions list | cscli alerts list"
    fi
    return 0
}

sec_ips() {
    if [[ "$IDS" == "crowdsec" ]]; then sec_crowdsec; else sec_fail2ban; fi
}

