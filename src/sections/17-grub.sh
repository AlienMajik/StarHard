#===============================================================================
# 17. Optional GRUB password (interactive only)
#===============================================================================
grub_regen() {
    if command -v update-grub >/dev/null 2>&1; then
        update-grub
    elif command -v grub2-mkconfig >/dev/null 2>&1; then
        local out=/boot/grub2/grub.cfg
        [[ -f "$out" ]] || out="$(ls /boot/efi/EFI/*/grub.cfg 2>/dev/null | head -1)"
        [[ -n "$out" ]] && grub2-mkconfig -o "$out"
    elif command -v grub-mkconfig >/dev/null 2>&1; then
        grub-mkconfig -o /boot/grub/grub.cfg
    fi
}

sec_grub() {
    if [[ $IS_PI -eq 1 ]]; then
        info "Raspberry Pi has no GRUB — bootloader handled in section 19"
        return 0
    fi
    if [[ $ASSUME_YES -eq 1 || $DRY_RUN -eq 1 ]]; then
        info "GRUB password is interactive-only — skipped"
        return 0
    fi
    if command -v grub2-setpassword >/dev/null 2>&1; then
        # RHEL/Fedora: handles superuser + unrestricted boot entries correctly (incl. BLS)
        if ask "Set a GRUB password (protects boot parameters; normal boot stays password-free)?"; then
            [[ -f /boot/grub2/user.cfg ]] && backup_file /boot/grub2/user.cfg
            if grub2-setpassword; then
                grub_regen >> "$LOG_FILE" 2>&1 || true
                log "GRUB password set via grub2-setpassword"
            else
                err "grub2-setpassword failed"
            fi
        fi
        return 0
    fi
    local mkpw=""
    for mkpw in grub-mkpasswd-pbkdf2 grub2-mkpasswd-pbkdf2; do
        command -v "$mkpw" >/dev/null 2>&1 && break
        mkpw=""
    done
    [[ -n "$mkpw" ]] || { info "GRUB not found — skipped"; return 0; }
    if ask "Set a GRUB password (protects boot parameters; normal boot stays password-free)?"; then
        local hash pw1 pw2
        while :; do
            read -r -s -p "  GRUB password: " pw1; echo
            read -r -s -p "  Confirm:       " pw2; echo
            [[ -z "$pw1" ]] && { err "Empty password — aborting GRUB step"; return 0; }
            [[ "$pw1" == "$pw2" ]] && break
            warn "Passwords do not match — try again"
        done
        hash="$(printf '%s\n%s\n' "$pw1" "$pw1" | "$mkpw" 2>/dev/null | grep -o 'grub\.pbkdf2\.sha512\..*' || true)"
        unset pw1 pw2
        if [[ -n "$hash" ]]; then
            if [[ -e /etc/grub.d/40_custom ]]; then backup_file /etc/grub.d/40_custom; else record_rm /etc/grub.d/40_custom; fi
            cat > /etc/grub.d/40_custom <<EOF
#!/bin/sh
exec tail -n +3 \$0
set superusers="root"
password_pbkdf2 root $hash
EOF
            chmod +x /etc/grub.d/40_custom
            if [[ -f /etc/grub.d/10_linux ]] && ! grep -q -- '--unrestricted' /etc/grub.d/10_linux; then
                backup_file /etc/grub.d/10_linux
                sed -i 's/CLASS="--class gnu-linux/CLASS="--unrestricted --class gnu-linux/' /etc/grub.d/10_linux || true
            fi
            grub_regen >> "$LOG_FILE" 2>&1 || true
            log "GRUB password set (normal boot remains unrestricted)"
        else
            err "Failed to generate GRUB hash"
        fi
    fi
    return 0
}

