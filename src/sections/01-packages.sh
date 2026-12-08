#===============================================================================
# 1. Packages
#===============================================================================
sec_packages() {
    pkg_update
    local server_pkgs=() f2b=()
    [[ "$IDS" == "fail2ban" ]] && f2b=(fail2ban)
    [[ "$PKG" == "apt" && "$IDS" == "fail2ban" ]] && f2b+=(python3-systemd)
    case "$PKG" in
        apt)
            server_pkgs=(usbguard)
            pkg_install aide "${f2b[@]}" libpam-tmpdir needrestart \
                apt-listchanges libpam-pwquality libpam-modules auditd audispd-plugins \
                acct debsums unattended-upgrades apparmor apparmor-utils ufw \
                lynis clamav clamav-freshclam unhide sudo "${server_pkgs[@]}"
            ;;
        dnf|yum)
            if [[ "$OS_ID" != "fedora" ]] && is_family rhel; then
                pkg_installed epel-release || pkg_install epel-release
                pkg_update
            fi
            server_pkgs=(usbguard)
            pkg_install aide "${f2b[@]}" audit psacct libpwquality firewalld \
                dnf-automatic policycoreutils lynis clamav clamav-update unhide sudo \
                "${server_pkgs[@]}"
            ;;
        zypper)
            server_pkgs=(usbguard)
            pkg_install aide "${f2b[@]}" audit acct pam_pwquality firewalld lynis clamav unhide sudo \
                "${server_pkgs[@]}"
            ;;
        pacman)
            server_pkgs=(usbguard)
            pkg_install aide "${f2b[@]}" audit acct libpwquality ufw lynis clamav unhide sudo \
                "${server_pkgs[@]}"
            ;;
        apk)
            pkg_install aide "${f2b[@]}" audit lynis clamav sudo nftables
            ;;
    esac
    info "Not installed automatically (external repos): Wazuh agent (FIM/rootkit/log analysis) and Falco/Tetragon (eBPF runtime detection) are recommended on servers."
}

