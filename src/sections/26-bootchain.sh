#===============================================================================
# 26. Boot chain & disk encryption (report only — never changed by StarHard)
#===============================================================================
sec_bootchain() {
    if [[ -d /sys/firmware/efi ]]; then
        if secure_boot_on; then log "Secure Boot is enabled"
        else warn "Secure Boot is OFF: a modified bootloader or kernel boots unnoticed. Enable it in the firmware setup (DKMS modules then need MOK signing: see mokutil --import)"; fi
    else
        info "Legacy BIOS boot — Secure Boot is not available on this machine"
    fi
    local root; root="$(mount_dev /)"
    if [[ -b "$root" ]]; then
        if root_encrypted; then
            if command -v cryptsetup >/dev/null 2>&1 && ! luks_kdf_strong; then
                warn "Root is encrypted, but with LUKS1 or a PBKDF2 key slot — weak against offline guessing. Upgrade: cryptsetup convert --type luks2, then cryptsetup luksConvertKey --pbkdf argon2id"
            else
                log "Root filesystem is encrypted"
            fi
        else
            warn "Root filesystem ($root) is NOT encrypted: whoever has the disk has everything. Encryption needs a reinstall or an offline conversion (cryptsetup reencrypt --encrypt) — plan it, back up first"
        fi
        swap_encrypted || warn "Swap is not encrypted: paged-out memory (keys, passwords) lands on disk in clear. Use zram, or encrypted swap"
    fi
    grub_cfg_private || warn "grub.cfg is readable by other users — section 17 tightens it"
    command -v fwupdmgr >/dev/null 2>&1 && info "Firmware: check for updates with: fwupdmgr refresh && fwupdmgr get-updates   (starhard-status reports pending ones)"
    info "Section 26 only reports. starhard-status repeats these checks daily; accept a finding you will live with in /etc/starhard/status-accept"
    return 0
}

