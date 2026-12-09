#===============================================================================
# 21. Kernel boot parameters (opt-in: --boot-params / --boot-lockdown)
#===============================================================================
bp_missing() {
    # bp_missing <current command line> -> the parameters from boot_param_list not on it.
    # A parameter the admin already set to another value (init_on_free=0) is left alone.
    local cur=" $1 " p key out=""
    for p in $(boot_param_list); do
        key="${p%%=*}"
        [[ "$cur" == *" $key "* || "$cur" == *" $key="* ]] || out+=" $p"
    done
    echo "${out# }"
}

unsigned_modules() {
    # Loaded modules the kernel tainted as unsigned (E): lockdown=integrity refuses them at boot.
    local m t
    for m in /sys/module/*/taint; do
        t="$(cat "$m" 2>/dev/null)"
        [[ "$t" == *E* ]] && basename "$(dirname "$m")"
    done
    return 0
}

sec_bootparams() {
    local params missing unsigned
    if [[ $BOOT_LOCKDOWN -eq 1 ]]; then
        unsigned="$(unsigned_modules | tr '\n' ' ')"
        if [[ -n "$unsigned" ]]; then
            warn "lockdown=integrity will refuse these loaded, unsigned modules at the next boot: ${unsigned% }"
            warn "Sign them with a MOK key (DKMS: /var/lib/dkms/mok.pub + mokutil --import) before enabling lockdown"
            # never on -y: an unattended run must not cost the machine its Wi-Fi or GPU driver
            if [[ $ASSUME_YES -eq 1 ]] || ! ask "Add lockdown=integrity anyway (those drivers stop working)?"; then
                BOOT_LOCKDOWN=0
                info "lockdown=integrity left out; the other boot parameters still apply"
            fi
        fi
    fi
    params="$(boot_param_list)"
    info "Parameters: $params"
    if [[ $IS_PI -eq 1 ]]; then
        local cl="$PI_BOOT/cmdline.txt"
        if [[ -z "$PI_BOOT" || ! -f "$cl" ]]; then warn "cmdline.txt not found — boot parameters skipped"; return 0; fi
        missing="$(bp_missing "$(head -1 "$cl")")"
        if [[ -z "$missing" ]]; then info "Already present in $cl"; return 0; fi
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would append to $cl: $missing"; return 0; fi
        backup_file "$cl"
        sed -i "1s|[[:space:]]*\$| $missing|" "$cl"
        log "Added to $cl: $missing"
    elif command -v grubby >/dev/null 2>&1; then
        missing="$(bp_missing "$(grubby --info=DEFAULT 2>/dev/null | sed -n 's/^args="\(.*\)"/\1/p')")"
        if [[ -z "$missing" ]]; then info "Already on the kernel command line (grubby)"; return 0; fi
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would run: grubby --update-kernel=ALL --args=\"$missing\""; return 0; fi
        rb "grubby --update-kernel=ALL --remove-args='$missing' 2>/dev/null || true"
        run "grubby: add boot parameters" grubby --update-kernel=ALL --args="$missing"
    elif [[ -f /etc/default/grub ]] && command -v update-grub >/dev/null 2>&1; then
        # Debian family: grub-mkconfig reads /etc/default/grub.d/*.cfg after /etc/default/grub
        write_file /etc/default/grub.d/99-starhard.cfg 644 <<EOF
# StarHard section 21: kernel hardening parameters. Delete this file and run update-grub to undo.
GRUB_CMDLINE_LINUX="\$GRUB_CMDLINE_LINUX $params"
EOF
        if [[ $DRY_RUN -eq 0 ]]; then
            if grub_regen >> "$LOG_FILE" 2>&1; then log "GRUB configuration regenerated"; else warn "update-grub failed (see $LOG_FILE)"; fi
        fi
    elif [[ -f /etc/default/grub ]]; then
        # Other GRUB systems: /etc/default/grub is a shell fragment, so a final assignment extends it
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would append the parameters to GRUB_CMDLINE_LINUX in /etc/default/grub"; return 0; fi
        backup_file /etc/default/grub
        sed -i '/# StarHard boot parameters$/d' /etc/default/grub
        echo "GRUB_CMDLINE_LINUX=\"\${GRUB_CMDLINE_LINUX:-} $params\"  # StarHard boot parameters" >> /etc/default/grub
        if grub_regen >> "$LOG_FILE" 2>&1; then log "GRUB configuration regenerated"; else warn "grub-mkconfig failed (see $LOG_FILE)"; fi
    elif [[ -f /etc/kernel/cmdline ]]; then
        missing="$(bp_missing "$(cat /etc/kernel/cmdline)")"
        if [[ -z "$missing" ]]; then info "Already present in /etc/kernel/cmdline"; return 0; fi
        if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would append to /etc/kernel/cmdline: $missing"; return 0; fi
        backup_file /etc/kernel/cmdline
        sed -i "1s|[[:space:]]*\$| $missing|" /etc/kernel/cmdline
        log "Added to /etc/kernel/cmdline: $missing"
        warn "systemd-boot / UKI: regenerate the boot entries for this to apply (kernel-install add-all, or reinstall the kernel package)"
    else
        warn "No supported bootloader configuration found — add these to the kernel command line yourself: $params"
        return 0
    fi
    warn "Boot parameters apply after a reboot. If the machine fails to boot, edit the kernel line in the boot menu and remove them."
    [[ $BOOT_LOCKDOWN -eq 1 ]] && warn "lockdown=integrity: unsigned kernel modules (VirtualBox, NVIDIA DKMS without signing) and hibernation will stop working."
    return 0
}

