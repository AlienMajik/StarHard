#===============================================================================
# 4. Password policy, umask, hashing, account lockout, cron
#===============================================================================
sec_auth() {
    if [[ -f /etc/login.defs ]]; then
        # Prefer yescrypt when libcrypt supports it (Debian 11+, Fedora, Arch, openSUSE TW)
        local hash_block ys ys_ok=0
        # Several signals: distro default in login.defs, PAM config, an existing $y$ hash, or a libcrypt probe
        grep -Eq '^\s*ENCRYPT_METHOD\s+YESCRYPT' /etc/login.defs && ys_ok=1
        grep -qs 'yescrypt' /etc/pam.d/common-password /etc/pam.d/system-auth /etc/pam.d/password-auth && ys_ok=1
        cut -d: -f2 /etc/shadow 2>/dev/null | grep -q '^\$y\$' && ys_ok=1
        ys="$(perl -e 'print crypt("x","\$y\$j9T\$abcdefghijklmnopq\$")' 2>/dev/null || true)"
        [[ "$ys" == '$y$'* ]] && ys_ok=1
        if [[ $ys_ok -eq 1 ]]; then
            hash_block=$'ENCRYPT_METHOD  YESCRYPT\nYESCRYPT_COST_FACTOR 7'
            info "yescrypt supported — using ENCRYPT_METHOD YESCRYPT"
        else
            hash_block=$'ENCRYPT_METHOD  SHA512\nSHA_CRYPT_MIN_ROUNDS 100000\nSHA_CRYPT_MAX_ROUNDS 100000'
            info "yescrypt not available — using SHA512 with 100000 rounds"
        fi
        backup_file /etc/login.defs
        if [[ $DRY_RUN -eq 0 ]]; then
            sed -i -E '/^#?\s*(UMASK|SHA_CRYPT_MIN_ROUNDS|SHA_CRYPT_MAX_ROUNDS|YESCRYPT_COST_FACTOR|ENCRYPT_METHOD|PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)\b/d' /etc/login.defs
            sed -i '/^# === StarHard ===$/d' /etc/login.defs
            # drop trailing blank lines, or every run would leave one more behind
            sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' /etc/login.defs
            {
                echo
                echo "# === StarHard ==="
                echo "UMASK           027"
                echo "$hash_block"
                echo "PASS_MAX_DAYS   365"
                echo "PASS_MIN_DAYS   1"
                echo "PASS_WARN_AGE   14"
            } >> /etc/login.defs
            log "login.defs updated"
        else
            info "DRY-RUN: would update /etc/login.defs"
        fi
    fi

    write_file /etc/profile.d/50-umask-hardening.sh 644 <<'EOF'
umask 027
EOF

    if [[ -d /etc/security ]]; then
        write_file /etc/security/pwquality.conf.d/50-hardening.conf 644 <<'EOF'
minlen = 14
minclass = 3
maxrepeat = 3
difok = 3
enforce_for_root
EOF
        write_file /etc/security/faillock.conf 644 <<'EOF'
# StarHard: lock account after 5 failures within 15 min, unlock after 15 min
deny = 5
fail_interval = 900
unlock_time = 900
audit
even_deny_root
root_unlock_time = 60
EOF
    fi

    # Debian family PAM wiring (RHEL uses authselect below; Arch ships faillock enabled)
    if [[ -f /etc/pam.d/common-password ]] && ! grep -q pam_pwquality /etc/pam.d/common-password; then
        backup_file /etc/pam.d/common-password
        if [[ $DRY_RUN -eq 0 ]]; then
            sed -i '/pam_unix.so/i password\trequisite\t\t\tpam_pwquality.so retry=3' /etc/pam.d/common-password
            log "pam_pwquality enabled"
        fi
    fi

    if command -v authselect >/dev/null 2>&1 && authselect current >/dev/null 2>&1; then
        run "authselect: enable faillock" authselect enable-feature with-faillock
        run "authselect: apply" authselect apply-changes
    elif command -v pam-auth-update >/dev/null 2>&1 && [[ -d /usr/share/pam-configs ]]; then
        # Debian family: declare faillock as pam-auth-update profiles instead of editing common-auth.
        # pam-auth-update owns common-*; it computes the jump counts for whatever else is in the stack
        # (sssd, systemd-homed, fprintd ...) and re-applies the profiles after every PAM upgrade.
        if ! pam_module_present pam_faillock.so; then
            warn "pam_faillock.so not found — account lockout not configured"
        elif grep -ls 'pam_faillock' /usr/share/pam-configs/* 2>/dev/null | grep -qv '/starhard-faillock'; then
            info "This distro already ships a pam_faillock profile — leaving PAM wiring to it (policy: /etc/security/faillock.conf)"
        else
            # Earlier StarHard versions inserted the lines with sed. Take them out again, so the files
            # match what pam-auth-update generated and it agrees to manage them.
            if [[ ! -f /usr/share/pam-configs/starhard-faillock ]] && grep -qs 'pam_faillock' /etc/pam.d/common-auth /etc/pam.d/common-account; then
                if [[ $DRY_RUN -eq 0 ]]; then
                    backup_file /etc/pam.d/common-auth
                    backup_file /etc/pam.d/common-account
                    sed -i '/pam_faillock\.so/d' /etc/pam.d/common-auth /etc/pam.d/common-account
                    info "Removed the hand-inserted pam_faillock lines (replaced by pam-auth-update profiles)"
                else
                    info "DRY-RUN: would replace the hand-inserted pam_faillock lines with pam-auth-update profiles"
                fi
            fi
            write_file /usr/share/pam-configs/starhard-faillock 644 <<'EOF'
Name: StarHard: count failed logins and lock the account (pam_faillock)
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
            write_file /usr/share/pam-configs/starhard-faillock-notify 644 <<'EOF'
Name: StarHard: refuse locked accounts before authenticating, reset the count on success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
            if [[ $DRY_RUN -eq 0 ]]; then
                backup_file /etc/pam.d/common-auth
                backup_file /etc/pam.d/common-account
                DEBIAN_FRONTEND=noninteractive pam-auth-update --package >> "$LOG_FILE" 2>&1 || true
                rb "command -v pam-auth-update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive pam-auth-update --package 2>/dev/null || true"
                if ! grep -q 'pam_unix.so' /etc/pam.d/common-auth 2>/dev/null; then
                    err "common-auth lost pam_unix after pam-auth-update — restoring the previous PAM files"
                    cp -a "$BACKUP_DIR/etc/pam.d/common-auth" /etc/pam.d/common-auth
                    [[ -e "$BACKUP_DIR/etc/pam.d/common-account" ]] && cp -a "$BACKUP_DIR/etc/pam.d/common-account" /etc/pam.d/common-account
                    rm -f /usr/share/pam-configs/starhard-faillock /usr/share/pam-configs/starhard-faillock-notify
                elif grep -q 'pam_faillock' /etc/pam.d/common-auth; then
                    log "pam_faillock enabled through pam-auth-update profiles"
                else
                    warn "pam-auth-update did not apply the faillock profiles — /etc/pam.d/common-* carry local changes it will not overwrite."
                    warn "Review them, then run: pam-auth-update   (tick the two StarHard entries; --force discards the local changes)"
                fi
            else
                info "DRY-RUN: would run pam-auth-update to enable the faillock profiles"
            fi
        fi
    elif [[ -f /etc/pam.d/common-auth || -f /etc/pam.d/system-auth ]] && ! pam_faillock_wired; then
        warn "No authselect or pam-auth-update here — pam_faillock policy written to /etc/security/faillock.conf but not wired into PAM"
    fi

    # cron/at: root-only on servers. Desktops keep user crontabs.
    local f
    if [[ "$PROFILE" == "server" ]]; then
        for f in /etc/cron.allow /etc/at.allow; do
            write_file "$f" 600 <<'EOF'
root
EOF
        done
        if [[ $DRY_RUN -eq 0 ]]; then
            for f in /etc/cron.deny /etc/at.deny; do
                [[ -e "$f" ]] && { backup_file "$f"; rm -f "$f"; }
            done
        fi
    else
        # Undo the root-only restriction StarHard <= 1.2 applied on every profile
        local deny
        for f in /etc/cron.allow /etc/at.allow; do
            [[ -f "$f" && "$(cat "$f" 2>/dev/null)" == "root" ]] || continue
            if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would remove the root-only $f (desktop profile)"; continue; fi
            backup_file "$f"; rm -f "$f"
            deny="${f%.allow}.deny"
            if [[ ! -e "$deny" ]]; then record_rm "$deny"; : > "$deny"; chmod 644 "$deny"; fi
            info "Desktop profile: removed the root-only $f — users can use $(basename "$f" .allow) again (server profile restricts it)"
        done
    fi
    return 0
}

