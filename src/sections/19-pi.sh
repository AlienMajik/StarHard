#===============================================================================
# 19. Raspberry Pi (runs only when a Pi is detected)
#===============================================================================
pi_default_iface() { ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}'; }

pi_add_overlay() {
    # pi_add_overlay <overlay>  — appends dtoverlay=<overlay> under an [all] section, idempotent
    local ov="$1" cfg="$PI_BOOT/config.txt"
    if grep -Eq "^\s*dtoverlay=$ov\b" "$cfg"; then
        info "dtoverlay=$ov already present"
        return 0
    fi
    if [[ $DRY_RUN -eq 1 ]]; then info "DRY-RUN: would add dtoverlay=$ov to $cfg"; return 0; fi
    backup_file "$cfg"
    {
        echo
        echo "[all]"
        echo "# StarHard"
        echo "dtoverlay=$ov"
    } >> "$cfg"
    log "Added dtoverlay=$ov to $cfg (takes effect after reboot)"
}

sec_pi() {
    if [[ $IS_PI -eq 0 ]]; then
        info "Not a Raspberry Pi — skipped"
        return 0
    fi
    log "Detected: $PI_MODEL"
    if [[ -z "$PI_BOOT" ]]; then
        warn "config.txt not found under /boot/firmware or /boot — skipping boot-config changes"
    fi

    # --- Bootloader reality check
    warn "No bootloader password exists on a Raspberry Pi. Anyone with the SD card / NVMe has full access."
    if ! lsblk -o TYPE 2>/dev/null | grep -q crypt; then
        warn "Root filesystem is not encrypted. For data at rest use LUKS on a data partition (cryptsetup), or"
        warn "an encrypted root via 'rpi-image-gen' / 'raspi-config > Advanced > Encrypt' where your OS release offers it."
    else
        log "Encrypted block device detected"
    fi

    # --- EEPROM bootloader firmware (Pi 4/5/CM4/CM5)
    if command -v rpi-eeprom-update >/dev/null 2>&1; then
        local ee
        ee="$(rpi-eeprom-update 2>/dev/null || true)"
        echo "$ee" | grep -E 'CURRENT|LATEST|RELEASE|BOOTLOADER' | sed 's/^/    /'
        if echo "$ee" | grep -q 'UPDATE AVAILABLE'; then
            if [[ $DRY_RUN -eq 1 ]]; then
                info "DRY-RUN: would stage EEPROM bootloader update (rpi-eeprom-update -a)"
            elif [[ $ASSUME_YES -eq 1 ]] || ask "EEPROM bootloader update available — stage it for next reboot?"; then
                run "stage EEPROM update" rpi-eeprom-update -a
            fi
        else
            log "EEPROM bootloader is up to date"
        fi
        has_systemd && unit_exists rpi-eeprom-update.service && svc_enable rpi-eeprom-update.service
    else
        info "rpi-eeprom-update not installed (only relevant for Pi 4/5 family) — apt install rpi-eeprom"
    fi

    # --- Radios via device-tree overlays (cuts power to the chip; cleaner than module blacklists)
    if [[ -n "$PI_BOOT" ]]; then
        if [[ $PI_DISABLE_BT -eq 1 ]]; then
            pi_add_overlay disable-bt
            has_systemd && unit_exists hciuart.service && svc_mask hciuart.service
            has_systemd && unit_exists bluetooth.service && svc_mask bluetooth.service
        fi
        if [[ $PI_DISABLE_WIFI -eq 1 ]]; then
            local dif
            dif="$(pi_default_iface)"
            if [[ "$dif" == wl* ]]; then
                err "Default route is via $dif (Wi-Fi) — REFUSING to disable Wi-Fi, you would lose the box"
            elif [[ $SSH_ACTIVE -eq 1 && "$(ip -o addr show 2>/dev/null | awk -v ip="$(echo "$SSH_CONNECTION" | awk '{print $3}')" '$4 ~ "^"ip"/" {print $2; exit}')" == wl* ]]; then
                err "This SSH session arrived over Wi-Fi — REFUSING to disable Wi-Fi"
            else
                pi_add_overlay disable-wifi
                [[ $DRY_RUN -eq 0 ]] && command -v rfkill >/dev/null 2>&1 && rfkill block wlan 2>/dev/null || true
            fi
        fi
    fi

    # --- Memory note for the weekly scan
    local mem_mb
    mem_mb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 ))
    if [[ $mem_mb -lt 3000 ]]; then
        warn "${mem_mb} MB RAM: the weekly ClamAV scan auto-skips when <1.5 GB is free. Run it manually at idle: sudo starhard-scan"
    fi

    # --- Serial console: a physical UART login bypasses everything above
    if [[ -n "$PI_BOOT" && -f "$PI_BOOT/cmdline.txt" ]] && grep -q 'console=serial0' "$PI_BOOT/cmdline.txt"; then
        if [[ "$PROFILE" == "server" ]]; then
            if [[ $DRY_RUN -eq 0 ]]; then
                backup_file "$PI_BOOT/cmdline.txt"
                sed -i 's/console=serial0,[0-9]* //' "$PI_BOOT/cmdline.txt"
                log "Serial console login removed from cmdline.txt (server profile)"
            else
                info "DRY-RUN: would remove console=serial0 from cmdline.txt"
            fi
        else
            info "Serial console login is enabled in cmdline.txt (fine for a desktop; server profile removes it)"
        fi
    fi
    return 0
}

