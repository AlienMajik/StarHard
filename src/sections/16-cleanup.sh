#===============================================================================
# 16. Cleanup: insecure legacy packages, residuals, old kernels, docker
#===============================================================================
sec_cleanup() {
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would remove (if installed): rsh-client rsh-redone-client tftp atftpd tftpd-hpa talk telnetd"
    else
        pkg_remove rsh-client rsh-redone-client tftp atftpd tftpd-hpa talk telnetd
    fi

    if [[ "$PKG" == "apt" ]]; then
        local residual
        residual="$(dpkg -l 2>/dev/null | awk '/^rc/ {print $2}')"
        if [[ -n "$residual" && $DRY_RUN -eq 0 ]]; then
            # shellcheck disable=SC2086
            apt-get purge -y $residual >> "$LOG_FILE" 2>&1 && log "Residual package configs purged"
        else
            info "No residual packages (or dry-run)"
        fi
        run "autoremove old kernels + orphaned packages" env DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y
    elif [[ "$PKG" == "dnf" ]]; then
        run "autoremove orphaned packages" dnf autoremove -y
    fi

    # Docker: prune stopped containers (INTERACTIVE ONLY — deletes container filesystems)
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        local stopped
        stopped="$(docker ps -aq -f status=exited 2>/dev/null | wc -l)"
        if [[ "$stopped" -gt 0 ]]; then
            if [[ $DRY_RUN -eq 1 || $ASSUME_YES -eq 1 ]]; then
                warn "Docker: $stopped stopped container(s). Skipped (interactive-only) — run 'docker container prune' manually."
            else
                warn "Docker: $stopped stopped container(s). Pruning DELETES their filesystems and any data inside."
                if ask "Prune stopped Docker containers?"; then
                    run "docker container prune" docker container prune -f
                else
                    info "Skipped Docker prune"
                fi
            fi
        fi
    fi
    return 0
}

