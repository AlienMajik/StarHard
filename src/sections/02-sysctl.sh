#===============================================================================
# 2. Kernel / sysctl hardening
#===============================================================================
sec_sysctl() {
    [[ $HAS_TAILSCALE -eq 1 ]] && info "Tailscale detected — rp_filter set to loose (2)"
    [[ $HAS_SLAAC -eq 1 ]] && info "SLAAC IPv6 address present — leaving accept_ra unchanged"
    sysctl_table | write_file /etc/sysctl.d/99-hardening.conf 644
    # -e: keys unknown to this kernel are ignored instead of failing the whole run
    run "Apply sysctl settings" sysctl -e --system
}

