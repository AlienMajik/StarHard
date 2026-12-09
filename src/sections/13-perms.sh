#===============================================================================
# 13. Legal banners, file permissions, sudo
#===============================================================================
sec_perms() {
    write_file /etc/issue 644 <<'EOF'
***********************************************************************
*  AUTHORIZED USE ONLY                                                *
*  All activity on this system is monitored and logged.               *
*  Unauthorized access is prohibited.                                 *
***********************************************************************
EOF
    if [[ $DRY_RUN -eq 0 ]]; then
        if [[ -e /etc/issue.net ]]; then backup_file /etc/issue.net; else record_rm /etc/issue.net; fi
        cp /etc/issue /etc/issue.net
    fi

    # Only ever tighten — never loosen (RHEL ships shadow as 0000)
    tighten /etc/shadow o-rwx
    tighten /etc/gshadow o-rwx
    tighten /etc/crontab 0600
    tighten /etc/ssh/sshd_config 0600
    if [[ $IS_PI -eq 0 ]]; then
        tighten /boot/grub/grub.cfg 0600
        tighten /boot/grub2/grub.cfg 0600
    fi
    local d
    for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
        [[ -d "$d" ]] && tighten "$d" 700
    done
    [[ -d /etc/sudoers.d ]] && tighten /etc/sudoers.d 750

    # Home directories: 750 (CIS) — no other-access
    for d in /home/*; do
        [[ -d "$d" ]] || continue
        tighten "$d" o-rwx
    done

    # sudo hardening. No log_input: it records everything typed inside a sudo session, including
    # passwords given to the programs run that way, in clear text under /var/log/sudo-io.
    if command -v visudo >/dev/null 2>&1; then
        write_file /etc/sudoers.d/50-starhard 440 <<'EOF'
# StarHard
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults passwd_timeout=1
EOF
        if [[ $DRY_RUN -eq 0 ]] && ! visudo -cf /etc/sudoers.d/50-starhard >> "$LOG_FILE" 2>&1; then
            err "visudo rejected /etc/sudoers.d/50-starhard — removing"
            rm -f /etc/sudoers.d/50-starhard
        fi
    fi
    return 0
}

