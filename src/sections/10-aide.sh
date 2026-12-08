#===============================================================================
# 10. AIDE file-integrity baseline + daily check
#===============================================================================
sec_aide() {
    command -v aide >/dev/null 2>&1 || { info "AIDE not installed — skipping"; return 0; }
    if [[ $DRY_RUN -eq 0 && ! -f /var/lib/aide/aide.db && ! -f /var/lib/aide/aide.db.gz ]]; then
        info "Building AIDE baseline (can take several minutes)"
        local aide_cfg=() ext
        [[ -f /etc/aide/aide.conf ]] && aide_cfg=(-c /etc/aide/aide.conf)
        # aideinit drops to the _aide user, which fails where capabilities cannot be set (containers);
        # then build it directly — AIDE 0.19 has no built-in config path, so always pass the config.
        if ! { command -v aideinit >/dev/null 2>&1 && aideinit --yes --force >> "$LOG_FILE" 2>&1; }; then
            aide --init "${aide_cfg[@]}" >> "$LOG_FILE" 2>&1
        fi
        for ext in "" ".gz"; do
            [[ -f "/var/lib/aide/aide.db.new$ext" ]] && mv "/var/lib/aide/aide.db.new$ext" "/var/lib/aide/aide.db$ext"
        done
        if [[ -f /var/lib/aide/aide.db || -f /var/lib/aide/aide.db.gz ]]; then
            id _aide >/dev/null 2>&1 && chown _aide:_aide /var/lib/aide/aide.db* 2>/dev/null
            log "AIDE baseline created"
        else
            err "AIDE baseline was NOT created — see $LOG_FILE (re-run section 10, or: aide --init ${aide_cfg[*]})"
        fi
    else
        info "AIDE database already exists or dry-run — skipping init"
    fi

    write_file /usr/local/sbin/starhard-aide-check 755 <<'EOF'
#!/bin/sh
# StarHard: daily AIDE integrity check. Findings go to /var/log/starhard/aide-<date>.log
mkdir -p /var/log/starhard
LOG="/var/log/starhard/aide-$(date +%F).log"
if command -v aide.wrapper >/dev/null 2>&1; then
    aide.wrapper --check > "$LOG" 2>&1
elif [ -f /etc/aide/aide.conf ]; then
    aide --check -c /etc/aide/aide.conf > "$LOG" 2>&1
else
    aide --check > "$LOG" 2>&1
fi
rc=$?
[ $rc -ne 0 ] && logger -t starhard-aide "AIDE detected changes (rc=$rc) — see $LOG"
exit 0
EOF
    if [[ -f /etc/cron.daily/dailyaidecheck ]]; then
        info "Distro already schedules a daily AIDE check (/etc/cron.daily/dailyaidecheck)"
    else
        write_timer starhard-aide-check "StarHard daily AIDE integrity check" daily /usr/local/sbin/starhard-aide-check
    fi

    # Volatile paths. Debian's aide.conf.d ends with `/ 0 Full` (99_aide_root): every cache, download
    # and temp file on the box is in the baseline, so each daily report lists tens of thousands of
    # added/removed entries and the few that matter drown. Only places that churn by design are
    # dropped; persistence spots stay monitored (dotfiles, ~/.ssh, ~/.config/autostart,
    # ~/.config/systemd, ~/.local/bin, browser Extensions, agent plugins/skills/settings).
    # Paths use [.] instead of \. so the rules read the same under every AIDE escaping convention.
    local aide_d=/etc/aide/aide.conf.d
    if [[ -d $aide_d ]] && grep -qE "^@@x?_?include[[:space:]]+$aide_d" /etc/aide/aide.conf 2>/dev/null; then
        local vol_old=""
        [[ -f $aide_d/90_starhard_volatile ]] && vol_old="$(cat "$aide_d/90_starhard_volatile")"
        write_file "$aide_d/90_starhard_volatile" 644 <<'EOF'
# StarHard: paths that change constantly by design — kept out of the AIDE baseline.
# Managed by StarHard.sh (overwritten on re-run). Your own additions: 91_starhard_local
# Test a path with:  aide -c /etc/aide/aide.conf -p f:/some/path

# per-user caches, downloads, trash (ClamAV scans ~/Downloads weekly)
!/(root|home/[^/]+)/[.]cache(/|$)
!/(root|home/[^/]+)/Downloads(/|$)
!/(root|home/[^/]+)/[.]local/share/Trash(/|$)
!/(root|home/[^/]+)/[.]npm/_(cacache|logs|npx)(/|$)
!/(root|home/[^/]+)/[.]cargo/registry(/|$)
!/(root|home/[^/]+)/go/pkg/mod(/|$)

# Chromium/Electron profile storage (Brave, Chrome, Chromium, Edge, Vivaldi, VS Code, Electron apps).
# Extensions/, Preferences and the rest of the profile stay monitored.
!/(root|home/[^/]+)/[.]config/.+/(Cache|Code.Cache|GPUCache|DawnCache|DawnGraphiteCache|DawnWebGPUCache|ShaderCache|GrShaderCache|GraphiteDawnCache|IndexedDB|Local.Storage|Session.Storage|Service.Worker|Sessions|Sessions_Encrypted|blob_storage|shared_proto_db|WebStorage|File.System|Crashpad|Crash.Reports|component_crx_cache|Safe.Browsing|Site.Characteristics.Database|Feature.Engagement.Tracker|PKIMetadata|CertificateRevocation|optimization_guide_model_store|Partitions|logs)(/|$)
# Firefox profile storage (extensions/ stays monitored)
!/(root|home/[^/]+)/[.]mozilla/firefox/[^/]+/(cache2|storage|sessionstore-backups|datareporting|saved-telemetry-pings|crashes|minidumps|startupCache|thumbnails)(/|$)

# AI coding agents: transcripts, worktrees, caches. settings, hooks, plugins and skills stay monitored.
!/(root|home/[^/]+)/[.]claude/(projects|todos|shell-snapshots|statsig|file-history|session-env|paste-cache|cache|backups|telemetry|debug|state|sessions|ide)(/|$)
!/(root|home/[^/]+)/[.]codex/(worktrees|sessions|archived_sessions|tmp|[.]tmp|cache|attachments|sqlite|log|visualizations)(/|$)

# tmpfs and scratch space: contents only (the directories themselves stay checked)
!/tmp/.
!/dev/shm/.
!/run/user/.
!/run/systemd/journal/.

# Flatpak object store is content-addressed and verified by ostree (flatpak repair).
# Installed apps/runtimes under app/ and runtime/ stay monitored.
!/var/lib/flatpak/(repo|appstream|[.]removed)(/|$)
!/(root|home/[^/]+)/[.]local/share/flatpak/(repo|appstream|[.]removed)(/|$)

# AppStream software-catalog caches, regenerated from the package lists on every refresh
!/var/lib/(swcatalog|app-info)(/|$)
!/var/cache/(swcatalog|app-info)(/|$)
EOF
        if [[ $DRY_RUN -eq 0 && ! -e $aide_d/91_starhard_local ]]; then
            record_rm "$aide_d/91_starhard_local"
            cat > "$aide_d/91_starhard_local" <<'EOF'
# StarHard: your own AIDE exclusions — never overwritten. One rule per line, e.g.
#   !/home/[^/]+/[.]config/SomeApp/cache(/|$)
# Find what churns in the daily report:  starhard-status  (AIDE section lists the top directories)
# Test a path:  aide -c /etc/aide/aide.conf -p f:/some/path
EOF
            chmod 644 "$aide_d/91_starhard_local"
        fi
        if [[ $DRY_RUN -eq 0 && "$vol_old" != "$(cat "$aide_d/90_starhard_volatile")" && -f /var/lib/aide/aide.db ]]; then
            mkdir -p "$STATE_DIR"
            touch /var/lib/starhard/aide-refresh-needed
            info "AIDE exclusions changed — baseline refresh queued (runs in the background, can take an hour or more)"
        fi
    fi

    # Baseline refresh after package transactions. Without it every upgrade turns the daily report
    # into thousands of "changed" lines and the report stops being read.
    write_file /usr/local/sbin/starhard-aide-refresh 755 <<'EOF'
#!/bin/sh
# StarHard: refresh the AIDE baseline (runs by itself a few minutes after packages change).
# `aide --update` first REPORTS every difference against the old baseline, then writes the new one,
# so nothing is absorbed silently: each report is kept as /var/log/starhard/aideupd-<timestamp>.log
#
# The last line of each report says how the run ended — starhard-status reads it:
#   "StarHard: baseline replaced" | "StarHard: refresh FAILED ..." | "StarHard: refresh INTERRUPTED ..."
FLAG=/var/lib/starhard/aide-refresh-needed
LOCKDIR=/run/aide
LOCK="$LOCKDIR/dailyaidecheck.lock"
LOG=""
LOCKED=""
mkdir -p /var/log/starhard /var/lib/starhard
mark() { [ -n "$LOG" ] && echo "StarHard: $*" >> "$LOG"; }
unlock() { [ -n "$LOCKED" ] && dotlockfile -u "$LOCK" 2>/dev/null; LOCKED=""; }
# A full scan can take hours. If it is stopped part-way (shutdown, reboot, systemctl stop), put the
# flag back so the path unit starts the refresh again after the next boot instead of dropping it.
on_signal() { touch "$FLAG"; mark "refresh INTERRUPTED — will run again after the next boot"; unlock; exit 1; }
trap on_signal TERM INT HUP
# started by the package-manager hook: let the transaction and its triggers finish first
[ "$1" = "--settle" ] && sleep 300
rm -f "$FLAG"
LOG="/var/log/starhard/aideupd-$(date +%Y%m%d-%H%M%S).log"
: > "$LOG"
# Debian's dailyaidecheck writes the same aide.db.new: take its lock so the two never run at once
# (waits for a running daily check; a daily check that starts meanwhile skips one night).
if [ -d "$LOCKDIR" ] && command -v dotlockfile >/dev/null 2>&1; then
    # -p records this script's PID (dotlockfile's parent) so a stale lock is recognised as such
    if dotlockfile -p -r 120 -l "$LOCK"; then
        LOCKED=1
    else
        mark "refresh FAILED — could not get $LOCK (daily AIDE check still running?)"
        logger -t starhard-aide "baseline refresh FAILED: AIDE lock busy — run starhard-aide-refresh later"
        exit 1
    fi
fi
# Only a database written by THIS run may become the baseline: clear any leftover output first
# (e.g. the daily check's, which it does not reuse). Safe — we hold the lock, nobody is writing it.
rm -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db.new.gz
if command -v aide.wrapper >/dev/null 2>&1; then
    aide.wrapper --update >> "$LOG" 2>&1
elif [ -f /etc/aide/aide.conf ]; then
    aide --update -c /etc/aide/aide.conf >> "$LOG" 2>&1
else
    aide --update >> "$LOG" 2>&1
fi
rc=$?
# 0-7: finished (bits say added/removed/changed). 14 and up: error — keep the old baseline.
if [ $rc -ge 14 ]; then
    unlock
    mark "refresh FAILED (aide rc=$rc) — old baseline kept"
    logger -t starhard-aide "baseline refresh FAILED (rc=$rc) — see $LOG"
    exit 1
fi
moved=0
for ext in "" ".gz"; do
    new="/var/lib/aide/aide.db.new$ext"
    if [ -f "$new" ]; then
        mv -f "$new" "/var/lib/aide/aide.db$ext" && moved=1
        # Debian runs its daily check as _aide
        id _aide >/dev/null 2>&1 && chown _aide:_aide "/var/lib/aide/aide.db$ext"
    fi
done
unlock
if [ $moved -eq 1 ]; then
    mark "baseline replaced"
    logger -t starhard-aide "baseline refreshed — the differences it absorbed are listed in $LOG"
else
    mark "refresh FAILED — aide finished (rc=$rc) but wrote no new database; old baseline kept"
    logger -t starhard-aide "baseline refresh FAILED: no new database written — see $LOG"
    exit 1
fi
# keep the last 20 refresh reports
ls -t /var/log/starhard/aideupd-*.log 2>/dev/null | tail -n +21 | xargs -r rm -f
exit 0
EOF
    if has_systemd; then
        [[ $DRY_RUN -eq 0 ]] && mkdir -p "$STATE_DIR"
        write_file /etc/systemd/system/starhard-aide-refresh.service 644 <<'EOF'
[Unit]
Description=StarHard: refresh the AIDE baseline after package changes

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/starhard-aide-refresh --settle
Nice=19
IOSchedulingClass=idle
EOF
        write_file /etc/systemd/system/starhard-aide-refresh.path 644 <<'EOF'
[Unit]
Description=StarHard: package changes flagged for an AIDE baseline refresh

[Path]
PathExists=/var/lib/starhard/aide-refresh-needed
Unit=starhard-aide-refresh.service

[Install]
WantedBy=paths.target
EOF
        [[ $DRY_RUN -eq 0 ]] && systemctl daemon-reload
        svc_enable starhard-aide-refresh.path
        # The package manager only drops a flag file; the path unit above does the work, once, afterwards.
        case "$PKG" in
            apt)
                write_file /etc/apt/apt.conf.d/99starhard-aide 644 <<'EOF'
// StarHard: flag the AIDE baseline for a refresh after packages change
DPkg::Post-Invoke { "if [ -d /var/lib/starhard ]; then touch /var/lib/starhard/aide-refresh-needed; fi"; };
EOF
                ;;
            pacman)
                write_file /etc/pacman.d/hooks/zz-starhard-aide.hook 644 <<'EOF'
[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Package
Target = *

[Action]
Description = StarHard: flagging the AIDE baseline for a refresh
When = PostTransaction
Exec = /usr/bin/touch /var/lib/starhard/aide-refresh-needed
EOF
                ;;
            dnf)
                if dnf --version 2>/dev/null | head -1 | grep -qi 'dnf5'; then
                    info "dnf5: no transaction hook installed — after upgrades run: starhard-aide-refresh"
                else
                    pkg_installed python3-dnf-plugin-post-transaction-actions || pkg_install python3-dnf-plugin-post-transaction-actions
                    if [[ -d /etc/dnf/plugins/post-transaction-actions.d || $DRY_RUN -eq 1 ]]; then
                        write_file /etc/dnf/plugins/post-transaction-actions.d/starhard-aide.action 644 <<'EOF'
# StarHard: flag the AIDE baseline for a refresh after any transaction
*:any:/usr/bin/touch /var/lib/starhard/aide-refresh-needed
EOF
                    else
                        info "dnf post-transaction plugin unavailable — after upgrades run: starhard-aide-refresh"
                    fi
                fi
                ;;
            *)  info "$PKG: no transaction hook — after upgrades run: starhard-aide-refresh" ;;
        esac
    else
        info "No systemd: the AIDE baseline is not refreshed automatically — after upgrades run: starhard-aide-refresh"
    fi
}

