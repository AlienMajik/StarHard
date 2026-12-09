#===============================================================================
# 6. SSH hardening (with lockout protection)
#===============================================================================
has_authorized_keys() {
    local d
    for d in /root /home/*; do
        [[ -s "$d/.ssh/authorized_keys" ]] && return 0
    done
    return 1
}

sec_ssh() {
    if [[ ! -d /etc/ssh ]]; then info "No /etc/ssh — skipping"; return 0; fi
    # sshd keeps the FIRST value it reads for each keyword and reads sshd_config.d in name order.
    # "50-hardening.conf" lost to cloud-init's "50-cloud-init.conf" (PasswordAuthentication); "00-" wins.
    local cfg=/etc/ssh/sshd_config dropin=/etc/ssh/sshd_config.d/00-starhard.conf
    local old_dropin=/etc/ssh/sshd_config.d/50-hardening.conf
    local changed_main=0 removed_old=0

    # sshd only reads sshd_config.d if the main config includes it
    if [[ -f "$cfg" ]] && ! grep -Eq '^\s*Include\s+/etc/ssh/sshd_config\.d/' "$cfg"; then
        backup_file "$cfg"
        if [[ $DRY_RUN -eq 0 ]]; then
            sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' "$cfg"
            changed_main=1
            log "Added Include /etc/ssh/sshd_config.d/*.conf to sshd_config"
        else
            info "DRY-RUN: would add Include line to $cfg"
        fi
    fi

    local pw_line=""
    if [[ "$PROFILE" == "server" ]]; then
        if has_authorized_keys; then
            warn "Server profile: SSH password login will be DISABLED. Ensure your key works first!"
            if ask "Confirm disabling SSH password authentication?"; then
                pw_line="PasswordAuthentication no"
            else
                warn "Keeping password authentication enabled"
            fi
        else
            warn "No authorized_keys found for any user — REFUSING to disable password authentication"
        fi
        [[ $HAS_PIHOLE -eq 1 ]] && info "Server profile disables SSH port-forwarding (ssh -L to the Pi-hole UI); reach it via LAN/Tailscale IP instead"
    fi

    # Crypto + extras, added only where this sshd supports the keyword (sshd -T lists every supported one)
    local sshd_opts crypto_lines=""
    sshd_opts="$(sshd -T 2>/dev/null | awk '{print tolower($1)}')"
    has_opt() { grep -qx "$1" <<< "$sshd_opts"; }
    if has_opt kexalgorithms; then
        crypto_lines+=$'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512\n'
        crypto_lines+=$'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr\n'
        crypto_lines+=$'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com\n'
        crypto_lines+=$'HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com\n'
    fi
    has_opt requiredrsasize && crypto_lines+=$'RequiredRSASize 3072\n'
    [[ "$PKG" == "apt" ]] && crypto_lines+=$'DebianBanner no\n'
    # Restrict logins to real users who already have keys or a home dir (never lock out the invoking user)
    local allow_users="" u
    if [[ "$PROFILE" == "server" ]]; then
        for u in $(awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd); do
            [[ -s "/home/$u/.ssh/authorized_keys" ]] && allow_users+="$u "
        done
        # the person running this: sudo user, else the login user behind a su/root shell
        local inv="${SUDO_USER:-$(logname 2>/dev/null || true)}"
        [[ -n "$inv" && "$inv" != "root" && " $allow_users" != *" $inv "* ]] && allow_users+="$inv "
        [[ -n "$allow_users" ]] && crypto_lines+="AllowUsers ${allow_users% }"$'\n' && info "SSH restricted to: ${allow_users% }"
    fi

    [[ $DRY_RUN -eq 0 ]] && mkdir -p /etc/ssh/sshd_config.d
    {
        echo "# StarHard v$VERSION ($PROFILE profile). Named 00- on purpose: sshd uses the first value it reads."
        ssh_table
        [[ -n "$pw_line" ]] && echo "$pw_line"
        printf '%s' "$crypto_lines"
    } | write_file "$dropin" 600
    if [[ -e "$old_dropin" ]]; then
        if [[ $DRY_RUN -eq 0 ]]; then
            backup_file "$old_dropin"; rm -f "$old_dropin"; removed_old=1
            info "Replaced the old drop-in 50-hardening.conf with 00-starhard.conf"
        else
            info "DRY-RUN: would remove the old drop-in $old_dropin"
        fi
    fi

    if [[ $DRY_RUN -eq 0 ]] && command -v sshd >/dev/null 2>&1; then
        if sshd -t 2>>"$LOG_FILE"; then
            if has_systemd; then
                systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
            elif command -v rc-service >/dev/null 2>&1; then
                rc-service sshd reload 2>/dev/null || true
            fi
            log "sshd config validated and reloaded"
            # Did our values actually win? Ask sshd what it resolved.
            SSHD_EFFECTIVE=""
            local kw val lost=""
            while read -r kw val; do
                [[ -n "$kw" ]] || continue
                ssh_effective_is "$kw" "$val" || lost+=" $kw"
            done < <(ssh_table)
            if [[ -n "$pw_line" ]] && ! ssh_effective_is PasswordAuthentication no; then lost+=" PasswordAuthentication"; fi
            if [[ -n "$lost" ]]; then
                warn "sshd is NOT using StarHard's value for:$lost"
                warn "Another file sets it earlier (or sshd_config sets it above its Include line). Find it:"
                local lost_re="${lost# }"
                warn "  grep -rniE '^\s*(${lost_re// /|})\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/"
            else
                log "Effective sshd configuration verified with sshd -T"
            fi
        else
            err "sshd rejected new config — reverting SSH hardening"
            rm -f "$dropin"
            [[ $removed_old -eq 1 ]] && cp -a "$BACKUP_DIR$old_dropin" "$old_dropin"
            [[ $changed_main -eq 1 ]] && cp -a "$BACKUP_DIR$cfg" "$cfg"
        fi
    fi
}

