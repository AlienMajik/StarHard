#===============================================================================
# 14. Mandatory Access Control (AppArmor / SELinux)
#===============================================================================
sec_mac() {
    if command -v aa-status >/dev/null 2>&1; then
        svc_enable apparmor
        if aa-status --enabled 2>/dev/null; then
            log "AppArmor active"
            local do_enforce=0
            if [[ "$PROFILE" == "server" ]]; then
                do_enforce=1
            elif ask "Set all AppArmor profiles to enforce mode? (may break apps whose profiles are in complain mode)"; then
                do_enforce=1
            fi
            if [[ $do_enforce -eq 1 && $DRY_RUN -eq 0 ]] && command -v aa-enforce >/dev/null 2>&1; then
                local p n count=0
                for p in /etc/apparmor.d/*; do
                    [[ -f "$p" ]] || continue
                    n="$(basename "$p")"
                    [[ -e "/etc/apparmor.d/disable/$n" || -e "/etc/apparmor.d/force-complain/$n" ]] && continue
                    aa-enforce "$p" >> "$LOG_FILE" 2>&1 && count=$((count+1))
                done
                log "AppArmor: $count profiles set to enforce"
            fi
        else
            warn "AppArmor installed but not active (may need kernel cmdline: apparmor=1 security=apparmor)"
        fi
    elif command -v getenforce >/dev/null 2>&1; then
        local state
        state="$(getenforce 2>/dev/null || echo unknown)"
        if [[ "$state" == "Enforcing" ]]; then
            log "SELinux enforcing"
        else
            warn "SELinux is '$state'. Set SELINUX=enforcing in /etc/selinux/config after testing in permissive mode."
        fi
    else
        info "No AppArmor or SELinux tooling found"
    fi
    return 0
}

