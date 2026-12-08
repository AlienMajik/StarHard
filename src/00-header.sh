#!/usr/bin/env bash
#===============================================================================
# StarHard.sh  v1.4
# Universal Linux hardening script (Debian/Ubuntu/Parrot/Kali, RHEL/Fedora/
# Rocky/Alma, openSUSE, Arch, Alpine).
#
# Built from src/ by tools/build.sh — edit the files under src/, not this one.
#
# v1.4 changes:
#   * starhard-status: job health from systemd's own record (last run, result);
#     AIDE changes triaged against packages; persistence sweep results;
#     audit-event alerts (preload, log deletion, odd module loaders); kernel
#     taint traced to package/DKMS; network exposure (listeners vs firewall,
#     new reachable services); boot chain & disk encryption; accept-list
#   * starhard-scan --persist: daily snapshot/diff of autostart, cron, units,
#     shell rc, authorized_keys, sudoers, PAM, preload, hooks, SUID, modules
#   * AIDE: resumable lock-aware refresh, volatile-path exclusions, first
#     baseline no longer silently missing on AIDE 0.19
#   * Section 21: --boot-lockdown skips lockdown while unsigned modules are
#     loaded (asks interactively; never with -y)
#   * Section 15 (server): /proc hidepid; 25 (opt-in): outbound default-deny;
#     26: boot chain & disk encryption report + --audit checks
#   * Tests: systemd container stage, bats unit tests
#
# v1.3 changes:
#   * SSH drop-in renamed 00-starhard.conf so it is read before cloud-init's
#     (sshd keeps the FIRST value it sees); effective config verified with sshd -T
#   * CrowdSec repository added from a repo file + signing key pinned by
#     fingerprint (no more "curl | bash" as root)
#   * sudo log_input removed (it wrote typed passwords to disk)
#   * Firewall: Docker-published ports are called out as bypassing ufw/firewalld;
#     firewalld gets Pi-hole rules scoped to LAN subnets; hosts with only nftables
#     (Alpine) get a real default-deny table instead of an inert example file;
#     every added rule and the previous defaults are recorded for rollback
#   * pam_faillock wired through pam-auth-update profiles (survives PAM upgrades)
#   * cron/at restricted to root on the server profile only
#   * starhard-status: exit code, --json, --quiet; starhard-notify + daily timer
#     with hooks in /etc/starhard/notify.d (mail, ntfy, webhook, desktop, MOTD);
#     repeated low-memory ClamAV skips escalate to an issue
#   * --audit verifies every sysctl, module, sshd option and audit-rule key that
#     the apply pass writes (shared tables); options persist in /etc/starhard/config
#   * --rollback original|latest|<timestamp>: the first-ever state of every file,
#     mode, service and firewall setting is kept in /var/backups/starhard/original
#   * auditd: delete/perm_mod rules narrowed on desktop, log retention raised;
#     AIDE baseline refreshed automatically after package transactions
#     (an interrupted refresh resumes after the next boot; it shares Debian's
#     dailyaidecheck lock; volatile paths — caches, Downloads, browser
#     storage, /tmp, flatpak objects — excluded via aide.conf.d/90_starhard_volatile);
#     USB lock watcher is event-driven and fails closed
#   * Opt-in sections: 21 kernel boot parameters (--boot-params), 22 systemd
#     sandboxing for network daemons (--sandbox-services), 23 Docker daemon
#     (--docker-harden), 24 DNS-over-TLS / NTS time (--secure-dns, --secure-time)
#
# v1.2 changes:
#   * rkhunter/chkrootkit replaced by Lynis, ClamAV (+freshclam), unhide,
#     debsums/rpm -V, all wired into a weekly starhard-scan timer
#   * --audit mode: report PASS/FAIL against expected state, change nothing
#   * --sections / --exclude: run only chosen sections
#   * Rollback now removes files this script created and restores prior
#     file modes, service states and firewall state
#   * SSH: refuses to disable password auth unless authorized_keys exists,
#     always allows SSH through the firewall when run over SSH, ensures the
#     sshd_config.d Include line exists, sets Banner, drops "Protocol 2";
#     TcpForwarding/AgentForwarding/MaxAuthTries only tightened on server
#   * shadow/gshadow only ever tightened (chmod o-rwx), never loosened
#   * ENCRYPT_METHOD YESCRYPT where libcrypt supports it, sane SHA512 rounds
#   * pam_faillock account lockout (authselect on RHEL, common-auth on Debian)
#   * fail2ban recidive jail fixed (backend=auto)
#   * auditd: immutable-mode detection, b32 rules on x86_64
#   * AIDE daily check timer; sshd Banner; sudo use_pty + logfile
#   * ctrl-alt-del masked; persistent journald with size cap
#   * /dev/shm nodev,nosuid,noexec; /tmp and /var/tmp tightened on server
#   * Extra sysctl: io_uring_disabled, unprivileged_userfaultfd
#   * Module blacklist: "blacklist" lines added, loaded modules unloaded
#   * AppArmor: profiles set to enforce (server auto, desktop prompted)
#   * unattended-upgrades configured (origins, unused deps); zypper timer
#   * Server profile: avahi/cups/bluetooth masked, usbguard enabled
#   * GRUB password works on RHEL/Fedora (grub2-setpassword)
#   * --ids crowdsec|fail2ban (section 8): CrowdSec + firewall bouncer from
#     the official repo, default on server; fail2ban is stopped/disabled so
#     the two never fight over bans. Desktop default stays fail2ban.
#   * Raspberry Pi detection (Pi 5 and earlier): no-GRUB warning + encryption
#     advice, auditd watches on config.txt/cmdline.txt, Raspberry Pi
#     Foundation origin for unattended-upgrades (kernel/firmware/EEPROM),
#     EEPROM bootloader update check, dtoverlay radio disable
#     (--pi-disable-wifi / --pi-disable-bt, bt automatic on server profile),
#     wifi never disabled when the box is reached over wlan, ClamAV scan
#     skipped when free RAM is short (section 19)
#   * Service awareness: Tailscale (tailscale0 trusted, UDP 41641 allowed,
#     rp_filter loose, auto-updates from Tailscale's repo) and Pi-hole (DNS,
#     web UI and DHCP allowed from LAN subnets + tailnet); other listening
#     ports that the firewall would block are listed before enabling it.
#     Pi-hole LAN rules are only added when Pi-hole's own query log shows LAN
#     clients (override: --pihole-lan / --no-lan-dns); stale ufw allow rules
#     for ports with no listener are flagged; existing rules are never removed.
#     accept_ra is left alone when the box has a SLAAC IPv6 address.
#   * starhard-status: /etc/starhard/ignore-units lists failed units to
#     ignore (e.g. unconfigured pentest daemons on Parrot/Kali); the weekly
#     scan holds off idle-suspend with systemd-inhibit so laptops finish it
#   * Section 20 USB: USBGuard on every profile. Desktop = audit mode (log all
#     attaches, block nothing) + two hard rules: new keyboards/HID while the
#     screen is locked and any USB network adapter are blocked. Server = block
#     all unknown devices. starhard-usb-allow <id> authorises a device in one
#     step; starhard-status lists attached devices, flags HID/network devices
#     not in the policy, and shows the week's attach/block events. Weekly
#     ClamAV scan now includes anything mounted under /media or /mnt.
#   * ClamAV exclusions: /etc/starhard/clamav-exclude (one regex per line).
#     Pentest distros (Parrot/Kali) get defaults for directories that contain
#     exploit code or scanner payloads by design — unicornscan, Metasploit,
#     exploitdb, Suricata/Snort rules, wordlists — so the weekly scan stops
#     flagging the tools themselves. Status shows how many paths were skipped.
#   * apt-listbugs aware: serious bugs for a package are shown as info, then
#     the install proceeds (Parrot's listbugs otherwise aborts non-interactive
#     installs). USBGuard rules live in rules.d/ so a buggy postinst that
#     regenerates rules.conf can't erase them; daemon IPC restricted to root.
#   * Keylogger indicators: auditd watches /etc/ld.so.preload and logs
#     user-initiated opens of /dev/input/ (keys preload, input_dev);
#     starhard-status lists processes holding input devices, flags any
#     running from /tmp, /home, /dev/shm or a deleted binary, checks
#     ld.so.preload / LD_PRELOAD and warns when an X11 session is active
#   * Section 18: installs/verifies Lynis, runs a full audit, summarises
#     warnings + suggestions, maps each to the StarHard section that covers
#     it, and tracks the hardening index across runs (no blind auto-fixing)
#===============================================================================

set -u
umask 077

VERSION="1.4"
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/var/backups/starhard/$TS"
LOG_DIR="/var/log/starhard"
LOG_FILE="$LOG_DIR/starhard-$TS.log"
ROLLBACK="$BACKUP_DIR/rollback.sh"
ORIG_DIR="/var/backups/starhard/original"   # first-ever state of everything StarHard touched
CONF_FILE="/etc/starhard/config"            # options from the last run (defaults for the next)
STATE_DIR="/var/lib/starhard"

DRY_RUN=0
AUDIT=0
PROFILE="desktop"
ASSUME_YES=0
SECTIONS=""
EXCLUDE=""
IDS=""
NEW_PKGS=()
ARCH="$(uname -m)"
IS_PI=0; PI_MODEL=""; PI_BOOT=""
PI_DISABLE_WIFI=0; PI_DISABLE_BT=0
PIHOLE_LAN=""   # "" = auto-detect from query log, 1 = force LAN rules, 0 = never
# Opt-in sections (21-24)
BOOT_PARAMS=0; BOOT_LOCKDOWN=0; SANDBOX=0; DOCKER_HARDEN=0; SECURE_DNS=""; SECURE_TIME=0
EGRESS=0; EGRESS_ALLOW=""   # section 25: outbound default-deny (ufw)
ROLLBACK_TARGET=""; CONF_LOADED=0
# CrowdSec packagecloud signing key (primary key fingerprint). The key is downloaded, its
# fingerprint compared with this value, and only then trusted — for this one repository.
CROWDSEC_KEY_FPR="6A89E3C2303A901A889971D3376ED5326E93CD0C"
SSH_ACTIVE=0
[[ -n "${SSH_CONNECTION:-}" ]] && SSH_ACTIVE=1
HAS_TAILSCALE=0; HAS_PIHOLE=0
command -v tailscale >/dev/null 2>&1 && HAS_TAILSCALE=1
{ command -v pihole >/dev/null 2>&1 || command -v pihole-FTL >/dev/null 2>&1 || [[ -d /etc/pihole ]]; } && HAS_PIHOLE=1
HAS_SLAAC=0
ip -6 addr show scope global 2>/dev/null | grep -q dynamic && HAS_SLAAC=1

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

