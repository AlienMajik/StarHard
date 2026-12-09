#===============================================================================
# AUDIT MODE
#===============================================================================
A_PASS=0; A_FAIL=0; G_PASS=0; G_FAIL=0; G_NA=0

#---------------------------------------------------------------- shared tables
# Single source of truth: the apply pass writes these, --audit verifies every line of them.
sysctl_table() {
    # rp_filter: strict (1) breaks Tailscale subnet routing/exit nodes; loose (2) keeps the anti-spoof benefit
    local rpf=1
    [[ $HAS_TAILSCALE -eq 1 ]] && rpf=2
    cat <<EOF
# === Kernel ===
dev.tty.ldisc_autoload = 0
dev.tty.legacy_tiocsti = 0
fs.protected_fifos = 2
fs.protected_regular = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
kernel.core_uses_pid = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.kexec_load_disabled = 1
kernel.perf_event_paranoid = 3
kernel.randomize_va_space = 2
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 1
kernel.io_uring_disabled = 2
vm.unprivileged_userfaultfd = 0
net.core.bpf_jit_harden = 2

# === IPv4 ===
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = $rpf
net.ipv4.conf.default.rp_filter = $rpf
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# === IPv6 ===
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
    if [[ $HAS_SLAAC -eq 1 ]]; then
        echo "# accept_ra left at default: this host has a SLAAC IPv6 address and would lose it"
    else
        echo "net.ipv6.conf.all.accept_ra = 0"
        echo "net.ipv6.conf.default.accept_ra = 0"
    fi
}

module_list() {
    local mods=(dccp sctp rds tipc cramfs freevxfs jffs2 hfs hfsplus udf)
    # Firewire doesn't exist on a Pi; Bluetooth is cut at the device-tree level in section 19
    [[ $IS_PI -eq 0 ]] && mods+=(firewire-core)
    [[ "$PROFILE" == "server" && $IS_PI -eq 0 ]] && mods+=(bluetooth btusb)
    echo "${mods[@]}"
}

ssh_table() {
    # "Keyword value" lines for the sshd drop-in (crypto lists and AllowUsers are added separately)
    cat <<'EOF'
PermitRootLogin no
LoginGraceTime 30
PermitEmptyPasswords no
IgnoreRhosts yes
HostbasedAuthentication no
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
UsePAM yes
Banner /etc/issue.net
EOF
    if [[ "$PROFILE" == "server" ]]; then
        printf '%s\n' 'MaxAuthTries 4' 'MaxSessions 4' 'AllowTcpForwarding no' 'AllowAgentForwarding no'
    else
        printf '%s\n' 'MaxAuthTries 6' 'MaxSessions 10'
    fi
}

SSHD_EFFECTIVE=""
ssh_effective_is() {
    # ssh_effective_is <Keyword> <value> — compares with what sshd actually resolved (sshd -T)
    [[ -n "$SSHD_EFFECTIVE" ]] || SSHD_EFFECTIVE="$(sshd -T 2>/dev/null)"
    local have
    have="$(awk -v k="${1,,}" 'tolower($1)==k {$1=""; sub(/^ /,""); print; exit}' <<< "$SSHD_EFFECTIVE")"
    [[ "${have,,}" == "${2,,}" ]]
}

boot_param_list() {
    # kernel command-line parameters for the opt-in section 21
    local p="init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on"
    [[ "$ARCH" == "x86_64" ]] && p+=" vsyscall=none"
    [[ $BOOT_LOCKDOWN -eq 1 ]] && p+=" lockdown=integrity"
    echo "$p"
}

chkq() {
    # chkq <section> <description> <command...> — like chk, but a PASS is only counted, not printed.
    # Close a run of chkq calls with grp_end to print one summary line.
    local n="$1" d="$2"; shift 2
    should_run "$n" || return 0
    if "$@" >/dev/null 2>&1; then
        G_PASS=$((G_PASS+1)); A_PASS=$((A_PASS+1))
    else
        echo -e "${RED}FAIL${NC} [$n] $d"; G_FAIL=$((G_FAIL+1)); A_FAIL=$((A_FAIL+1))
    fi
}

grp_end() {
    # grp_end <section> <what was checked>
    should_run "$1" || { G_PASS=0; G_FAIL=0; G_NA=0; return 0; }
    local extra=""
    [[ $G_NA -gt 0 ]] && extra=" ($G_NA not available on this kernel/system, skipped)"
    if [[ $G_FAIL -eq 0 ]]; then
        echo -e "${GREEN}PASS${NC} [$1] all $G_PASS $2 match$extra"
    else
        echo -e "${YELLOW}    ${NC} [$1] $2: $G_PASS match, $G_FAIL differ (listed above)$extra"
    fi
    G_PASS=0; G_FAIL=0; G_NA=0
}

AUDIT_LOADED=""
auditd_num_logs_ok() {
    local n
    n="$(awk -F= '/^[[:space:]]*num_logs/ {gsub(/[[:space:]]/,"",$2); print $2; exit}' /etc/audit/auditd.conf 2>/dev/null)"
    [[ "$n" =~ ^[0-9]+$ && "$n" -ge 10 ]]
}
audit_key_loaded() { grep -Eq -- "(-k |key=)$1( |\$)" <<< "$AUDIT_LOADED"; }
boot_param_active() { [[ " $(cat /proc/cmdline 2>/dev/null) " == *" $1 "* ]]; }
pam_module_present() {
    # (a plain "ls a b c" fails when any ONE path is missing, which hid the module on Debian)
    local f
    for f in /lib/security/"$1" /lib/*/security/"$1" /usr/lib/*/security/"$1" /usr/lib/security/"$1" /usr/lib64/security/"$1" /lib64/security/"$1"; do
        [[ -e "$f" ]] && return 0
    done
    return 1
}
pam_faillock_wired() { grep -qs 'pam_faillock' /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth; }

chk() {
    # chk <section> <description> <command...>
    local n="$1" d="$2"; shift 2
    should_run "$n" || return 0
    if "$@" >/dev/null 2>&1; then
        echo -e "${GREEN}PASS${NC} [$n] $d"; A_PASS=$((A_PASS+1))
    else
        echo -e "${RED}FAIL${NC} [$n] $d"; A_FAIL=$((A_FAIL+1))
    fi
}

sysctl_is() { [[ "$(sysctl -n "$1" 2>/dev/null)" == "$2" ]]; }
not_other_readable() { [[ ! -e "$1" ]] || [[ "$(stat -c '%a' "$1")" =~ [0-7][0-7]0$ ]]; }
fw_active() {
    if command -v ufw >/dev/null 2>&1; then ufw status 2>/dev/null | grep -q 'Status: active'
    elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state 2>/dev/null | grep -q running
    elif command -v nft >/dev/null 2>&1; then nft list table inet starhard 2>/dev/null | grep -q 'policy drop'
    else return 1; fi
}
svc_active() { has_systemd && systemctl is-active -q "$1" 2>/dev/null; }
mac_active() {
    if command -v aa-status >/dev/null 2>&1; then aa-status --enabled 2>/dev/null
    elif command -v getenforce >/dev/null 2>&1; then [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]
    else return 1; fi
}
scanner_present() { command -v lynis >/dev/null 2>&1 && command -v clamscan >/dev/null 2>&1; }
clam_db() { ls /var/lib/clamav/main.c[lv]d /var/lib/clamav/daily.c[lv]d >/dev/null 2>&1; }
mount_has_opt() { findmnt -no OPTIONS "$1" 2>/dev/null | grep -qw "$2"; }
autoupd_cfg() {
    case "$PKG" in
        apt) grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null ;;
        dnf) svc_active dnf-automatic.timer ;;
        zypper) svc_active starhard-zypper-patch.timer ;;
        *) return 1 ;;
    esac
}
audit_rules_loaded() { [[ "$(auditctl -l 2>/dev/null | grep -c .)" -ge 10 ]]; }
aide_scheduled() { [[ -f /etc/cron.daily/dailyaidecheck ]] || svc_active starhard-aide-check.timer || svc_active dailyaidecheck.timer; }
proc_hidepid_on() { findmnt -no OPTIONS /proc 2>/dev/null | grep -Eq 'hidepid=(2|invisible)'; }
egress_deny_on() { ufw status verbose 2>/dev/null | grep -q 'deny (outgoing)'; }

# Boot chain / disk encryption (section 26: reported by the apply run and checked by --audit, never changed)
secure_boot_on() {
    local f; f="$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1)"
    [[ -n "$f" && "$(od -An -t u1 -j4 -N1 "$f" 2>/dev/null | tr -d ' ')" == 1 ]]
}
mount_dev() { findmnt -no SOURCE "$1" 2>/dev/null | sed 's/\[.*\]$//'; }
dev_encrypted() { [[ -b "$1" ]] && lsblk -rno TYPE -s "$1" 2>/dev/null | grep -qx crypt; }
root_encrypted() { dev_encrypted "$(mount_dev /)"; }
swap_encrypted() {
    # every swap device is zram or sits on dm-crypt (no swap at all also passes)
    local sw t _ dev
    while read -r sw t _; do
        [[ "$sw" == Filename || "$sw" == /dev/zram* ]] && continue
        if [[ "$t" == file ]]; then dev="$(findmnt -no SOURCE -T "$sw" 2>/dev/null | sed 's/\[.*\]$//')"; else dev="$sw"; fi
        dev_encrypted "$dev" || return 1
    done < /proc/swaps
    return 0
}
luks_kdf_strong() {
    # the LUKS container under / is LUKS2 and no key slot uses PBKDF2
    local d; d="$(lsblk -rnpo NAME,FSTYPE -s "$(mount_dev /)" 2>/dev/null | awk '$2=="crypto_LUKS" {print $1; exit}')"
    [[ -n "$d" ]] || return 1
    cryptsetup luksDump "$d" 2>/dev/null | grep -q '^Version:[[:space:]]*2' && ! cryptsetup luksDump "$d" 2>/dev/null | grep -q 'PBKDF:[[:space:]]*pbkdf2'
}
security_tools_present() { command -v aide && command -v auditctl && command -v lynis; } >/dev/null 2>&1
grub_password_configured() { grep -qs 'password_pbkdf2' /etc/grub.d/40_custom || [[ -s /boot/grub2/user.cfg ]]; }
grub_password_active() { grep -qs 'password_pbkdf2' /boot/grub/grub.cfg /boot/grub2/grub.cfg || [[ -s /boot/grub2/user.cfg ]]; }
grub_cfg_private() {
    local g
    for g in /boot/grub/grub.cfg /boot/grub2/grub.cfg; do
        [[ -f "$g" ]] && { [[ "$(stat -c %a "$g")" =~ [0-7][0-7]0$ ]]; return; }
    done
    return 0
}

do_audit() {
    echo "==============================================================="
    echo "  StarHard v$VERSION — AUDIT (profile: $PROFILE). Nothing will change."
    echo "==============================================================="
    chk 1  "core security tools installed (AIDE, auditd, Lynis)" security_tools_present
    chk 2  "sysctl hardening file present"            test -f /etc/sysctl.d/99-hardening.conf
    local k v _eq
    while read -r k _eq v; do
        [[ -z "$k" || "$k" == \#* ]] && continue
        if ! sysctl -n "$k" >/dev/null 2>&1; then G_NA=$((G_NA+1)); continue; fi
        chkq 2 "sysctl $k is '$(sysctl -n "$k" 2>/dev/null)', expected $v" sysctl_is "$k" "$v"
    done < <(sysctl_table)
    grp_end 2 "sysctl settings"
    chk 3  "module blacklist present"                 test -f /etc/modprobe.d/hardening-blacklist.conf
    local m
    for m in $(module_list); do
        chkq 3 "module $m not blocked in hardening-blacklist.conf" grep -qx "install $m /bin/false" /etc/modprobe.d/hardening-blacklist.conf
        chkq 3 "module $m is still loaded (reboot, or it is in use)" bash -c "! lsmod | grep -q '^${m//-/_} '"
    done
    grp_end 3 "module blacklist checks"
    chk 4  "login.defs UMASK 027"                     grep -Eq '^UMASK\s+027' /etc/login.defs
    chk 4  "login.defs password hashing set (yescrypt/SHA512)" grep -Eq '^ENCRYPT_METHOD\s+(YESCRYPT|SHA512)' /etc/login.defs
    chk 4  "login.defs PASS_MAX_DAYS 365"             grep -Eq '^PASS_MAX_DAYS\s+365' /etc/login.defs
    chk 4  "pwquality policy present (minlen 14)"     grep -Eq '^minlen\s*=\s*14' /etc/security/pwquality.conf.d/50-hardening.conf
    chk 4  "faillock policy present"                  test -f /etc/security/faillock.conf
    chk 4  "pam_faillock active in the PAM stack"     pam_faillock_wired
    if [[ "$PROFILE" == "server" ]]; then
        chk 4 "cron.allow restricts to root (server)" grep -qx root /etc/cron.allow
    fi
    chk 5  "core dumps disabled (limits)"             test -f /etc/security/limits.d/50-nocoredump.conf
    [[ -d /etc/systemd ]] && \
    chk 5  "core dumps disabled (systemd-coredump)"   grep -qs '^Storage=none' /etc/systemd/coredump.conf.d/50-hardening.conf
    chk 5  "fs.suid_dumpable = 0"                     sysctl_is fs.suid_dumpable 0
    if command -v sshd >/dev/null 2>&1; then
        chk 6 "sshd drop-in is 00-starhard.conf (read first)" test -f /etc/ssh/sshd_config.d/00-starhard.conf
        chk 6 "old 50-hardening.conf drop-in is gone" test ! -e /etc/ssh/sshd_config.d/50-hardening.conf
        local kw val
        while read -r kw val; do
            [[ -n "$kw" ]] || continue
            chkq 6 "sshd effective $kw is not '$val' (another config file wins — check: sshd -T | grep -i $kw)" ssh_effective_is "$kw" "$val"
        done < <(ssh_table)
        grp_end 6 "effective sshd settings (sshd -T)"
        if [[ "$PROFILE" == "server" ]]; then
            chk 6 "sshd PasswordAuthentication no (server)" ssh_effective_is PasswordAuthentication no
        fi
    fi
    chk 7  "firewall active"                          fw_active
    if [[ $HAS_TAILSCALE -eq 1 ]] && command -v ufw >/dev/null 2>&1; then
        chk 7 "tailscale0 allowed through ufw"        bash -c 'ufw status 2>/dev/null | grep -q "on tailscale0"'
    fi
    if [[ $HAS_PIHOLE -eq 1 ]] && command -v ufw >/dev/null 2>&1; then
        if [[ "$PIHOLE_LAN" == "1" ]] || { [[ "$PIHOLE_LAN" != "0" ]] && pihole_has_lan_clients; }; then
            chk 7 "Pi-hole DNS (53) allowed from LAN"  bash -c 'ufw status 2>/dev/null | grep -Eq "^53(/(tcp|udp))? "'
        elif [[ $HAS_TAILSCALE -eq 1 ]]; then
            chk 7 "Pi-hole reachable over tailnet (100.64.0.0/10 or tailscale0 allowed)" bash -c 'ufw status 2>/dev/null | grep -Eq "100\.64\.0\.0/10|on tailscale0"'
            chk 7 "Pi-hole DNS NOT exposed to LAN (tailnet-only setup)" bash -c '! ufw status 2>/dev/null | grep -Eq "^53(/(tcp|udp))? .*(Anywhere|192\.168|10\.|172\.)"'
        fi
    fi
    if [[ $HAS_TAILSCALE -eq 1 ]]; then
        chk 2 "rp_filter loose (2) for Tailscale"     sysctl_is net.ipv4.conf.all.rp_filter 2
    fi
    if [[ "$IDS" == "crowdsec" ]]; then
        chk 8 "crowdsec running"                      svc_active crowdsec
        chk 8 "crowdsec firewall bouncer running"     svc_active crowdsec-firewall-bouncer
        chk 8 "bouncer registered with LAPI"          bash -c 'cscli bouncers list -o raw 2>/dev/null | grep -qi firewall'
        chk 8 "fail2ban not running alongside crowdsec" bash -c '! systemctl is-active -q fail2ban 2>/dev/null'
    else
        chk 8 "fail2ban running"                      svc_active fail2ban
        chk 8 "fail2ban recidive uses backend=auto"   bash -c "grep -A4 '^\[recidive\]' /etc/fail2ban/jail.local 2>/dev/null | grep -q 'backend *= *auto'"
    fi
    chk 9  "auditd running"                           svc_active auditd
    chk 9  "audit rules loaded (>=10)"                audit_rules_loaded
    if [[ -r /etc/audit/rules.d/50-hardening.rules ]] && should_run 9; then
        AUDIT_LOADED="$(auditctl -l 2>/dev/null)"
        local key
        for key in $(grep -v '^#' /etc/audit/rules.d/50-hardening.rules | grep -oE -- '-k [A-Za-z0-9_-]+' | awk '{print $2}' | sort -u); do
            chkq 9 "audit rules with key '$key' are not loaded (reboot if audit is immutable, else: augenrules --load)" audit_key_loaded "$key"
        done
        grp_end 9 "audit rule keys loaded in the kernel"
    fi
    if [[ -f /etc/audit/auditd.conf ]]; then
        chk 9 "auditd keeps >= 10 rotated logs"       auditd_num_logs_ok
    fi
    chk 10 "AIDE database exists"                     bash -c '[[ -f /var/lib/aide/aide.db || -f /var/lib/aide/aide.db.gz ]]'
    chk 10 "AIDE check scheduled"                     aide_scheduled
    if has_systemd && [[ "$PKG" =~ ^(apt|dnf|pacman)$ ]]; then
        chk 10 "AIDE baseline auto-refresh after package changes" svc_active starhard-aide-refresh.path
    fi
    chk 11 "lynis + clamav installed"                 scanner_present
    chk 11 "ClamAV signature database present"        clam_db
    chk 11 "weekly starhard-scan timer active"        svc_active starhard-scan.timer
    chk 11 "starhard-status installed"                test -x /usr/local/sbin/starhard-status
    chk 11 "starhard-notify installed"                test -x /usr/local/sbin/starhard-notify
    has_systemd && \
    chk 11 "daily persistence sweep timer active"     svc_active starhard-persist.timer
    has_systemd && \
    chk 11 "daily starhard-notify timer active"       svc_active starhard-notify.timer
    chk 12 "automatic security updates configured"    autoupd_cfg
    if grub_password_configured; then
        chk 17 "GRUB password (set by section 17) is in the generated grub.cfg" grub_password_active
    fi
    chk 13 "/etc/shadow not other-readable"           not_other_readable /etc/shadow
    chk 13 "/etc/gshadow not other-readable"          not_other_readable /etc/gshadow
    chk 13 "login banner present"                     grep -q 'AUTHORIZED USE ONLY' /etc/issue
    chk 13 "sudo hardening present (use_pty)"         grep -qs '^Defaults use_pty' /etc/sudoers.d/50-starhard
    chk 13 "sudo does not record typed input (log_input)" bash -c '! grep -rqsE "^Defaults.*\blog_input\b" /etc/sudoers.d/50-starhard'
    chk 14 "MAC (AppArmor/SELinux) enforcing"         mac_active
    chk 15 "ctrl-alt-del masked"                      bash -c 'systemctl is-enabled ctrl-alt-del.target 2>/dev/null | grep -q masked'
    chk 15 "/dev/shm mounted noexec"                  mount_has_opt /dev/shm noexec
    chk 15 "journald persistent"                      grep -rqs '^Storage=persistent' /etc/systemd/journald.conf.d/ /etc/systemd/journald.conf
    if command -v usbguard >/dev/null 2>&1; then
        chk 20 "usbguard running"                     svc_active usbguard
        chk 20 "usbguard StarHard rules in rules.d"   test -s /etc/usbguard/rules.d/50-starhard.conf
        chk 20 "usbguard RuleFolder enabled"          grep -q '^RuleFolder=/etc/usbguard/rules.d' /etc/usbguard/usbguard-daemon.conf
        chk 20 "usbguard IPC restricted to root"      grep -q '^IPCAllowedUsers=root' /etc/usbguard/usbguard-daemon.conf
        chk 20 "usbguard audit → auditd"              grep -q '^AuditBackend=LinuxAudit' /etc/usbguard/usbguard-daemon.conf
        [[ "$PROFILE" != "server" ]] && chk 20 "lock-screen HID block watcher running" svc_active starhard-usb-lock.service
        [[ "$PROFILE" == "server" ]] && chk 20 "usbguard implicit policy = block (server)" grep -q '^ImplicitPolicyTarget=block' /etc/usbguard/usbguard-daemon.conf
    fi
    if [[ "$PROFILE" == "server" ]]; then
        chk 15 "/tmp mounted noexec (server)"         mount_has_opt /tmp noexec
        has_systemd && \
        chk 15 "/proc hides other users' processes (hidepid, server)" proc_hidepid_on
        chk 15 "avahi not running (server)"           bash -c '! systemctl is-active -q avahi-daemon 2>/dev/null'
    fi
    if [[ $IS_PI -eq 1 ]]; then
        chk 19 "Pi: Raspberry Pi origin in unattended-upgrades" test -f /etc/apt/apt.conf.d/53starhard-raspberrypi
        chk 19 "Pi: auditd watching $PI_BOOT/config.txt"       bash -c "grep -q '$PI_BOOT/config.txt' /etc/audit/rules.d/50-hardening.rules"
        command -v rpi-eeprom-update >/dev/null 2>&1 && \
        chk 19 "Pi: EEPROM bootloader up to date"             bash -c "! rpi-eeprom-update 2>/dev/null | grep -q 'UPDATE AVAILABLE'"
        [[ $PI_DISABLE_BT -eq 1 && -n "$PI_BOOT" ]] && \
        chk 19 "Pi: dtoverlay=disable-bt set"                 grep -Eq '^\s*dtoverlay=disable-bt' "$PI_BOOT/config.txt"
        [[ $PI_DISABLE_WIFI -eq 1 && -n "$PI_BOOT" ]] && \
        chk 19 "Pi: dtoverlay=disable-wifi set"               grep -Eq '^\s*dtoverlay=disable-wifi' "$PI_BOOT/config.txt"
        [[ "$PROFILE" == "server" && -n "$PI_BOOT" ]] && \
        chk 19 "Pi: serial console login disabled (server)"   bash -c "! grep -q 'console=serial0' '$PI_BOOT/cmdline.txt'"
    fi
    # --- opt-in sections: checked only when they were asked for (now or on an earlier run)
    if [[ $BOOT_PARAMS -eq 1 ]]; then
        local bp
        for bp in $(boot_param_list); do
            chkq 21 "boot parameter $bp not on the running kernel's command line (reboot?)" boot_param_active "$bp"
        done
        grp_end 21 "kernel boot parameters"
    fi
    if [[ $SANDBOX -eq 1 ]] && has_systemd; then
        local dropin unit
        for dropin in /etc/systemd/system/*.d/50-starhard-sandbox.conf; do
            [[ -f "$dropin" ]] || continue
            unit="$(basename "$(dirname "$dropin")" .d)"
            chk 22 "sandboxed unit $unit is running"   svc_active "$unit"
        done
    fi
    if [[ $DOCKER_HARDEN -eq 1 ]] && command -v docker >/dev/null 2>&1; then
        chk 23 "Docker: no-new-privileges set in daemon.json" grep -Eqs '"no-new-privileges"\s*:\s*true' /etc/docker/daemon.json
        chk 23 "Docker: inter-container traffic off (icc=false)" grep -Eqs '"icc"\s*:\s*false' /etc/docker/daemon.json
    fi
    if [[ -n "$SECURE_DNS" ]]; then
        chk 24 "systemd-resolved DNS-over-TLS configured" grep -Eqs '^DNSOverTLS=(yes|opportunistic)' /etc/systemd/resolved.conf.d/50-starhard.conf
    fi
    if [[ $EGRESS -eq 1 ]] && command -v ufw >/dev/null 2>&1; then
        chk 25 "outbound default-deny active (ufw)"   egress_deny_on
        chk 25 "outbound DNS allowed"                 bash -c 'ufw status 2>/dev/null | grep -Eq "^53(/udp)? +ALLOW OUT"'
    fi
    # Boot chain and disk encryption: StarHard reports these, it does not change them
    if [[ -d /sys/firmware/efi ]]; then
        chk 26 "Secure Boot enabled"                  secure_boot_on
    fi
    if [[ -b "$(mount_dev /)" ]]; then
        chk 26 "root filesystem on an encrypted (LUKS) device" root_encrypted
        root_encrypted && command -v cryptsetup >/dev/null 2>&1 && \
        chk 26 "LUKS2 with argon2 key derivation (no PBKDF2 key slot)" luks_kdf_strong
        chk 26 "swap encrypted, zram or absent"       swap_encrypted
    fi
    chk 26 "grub.cfg not readable by other users"     grub_cfg_private
    if [[ $SECURE_TIME -eq 1 ]]; then
        chk 24 "chrony has NTS time sources"          bash -c 'grep -rqsE "^(server|pool) .* nts" /etc/chrony /etc/chrony.conf /etc/chrony.d'
    fi
    echo "==============================================================="
    echo "  PASS: $A_PASS   FAIL: $A_FAIL"
    echo "==============================================================="
    [[ $A_FAIL -eq 0 ]]
}


echo "==============================================================="
echo "  StarHard v$VERSION"
echo "  OS: $OS_ID   Package manager: $PKG   Profile: $PROFILE   Arch: $ARCH   IPS: $IDS"
[[ $CONF_LOADED -eq 1 ]] && echo "  Options remembered from the last run: $CONF_FILE (flags override)"
[[ $IS_PI -eq 1 ]] && echo "  Hardware: $PI_MODEL  (boot config: ${PI_BOOT:-not found})"
[[ $HAS_TAILSCALE -eq 1 || $HAS_PIHOLE -eq 1 ]] && echo "  Services detected:$( [[ $HAS_TAILSCALE -eq 1 ]] && echo ' tailscale')$( [[ $HAS_PIHOLE -eq 1 ]] && echo ' pi-hole') — firewall/sysctl adjusted"
[[ $DRY_RUN -eq 1 ]] && echo "  MODE: DRY RUN — no changes will be made"
[[ $SSH_ACTIVE -eq 1 ]] && echo "  Running over SSH — SSH access will be preserved in firewall rules"
[[ $AUDIT -eq 0 ]] && echo "  Backups: $BACKUP_DIR"
echo "==============================================================="

