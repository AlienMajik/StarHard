#---------------------------------------------------------------- helpers -----
log()  { echo -e "${GREEN}[+]${NC} $1"; _tolog "[+] $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; _tolog "[!] $1"; }
err()  { echo -e "${RED}[-]${NC} $1"; _tolog "[-] $1"; }
info() { echo -e "${BLUE}[i]${NC} $1"; _tolog "[i] $1"; }
_tolog(){ [[ $DRY_RUN -eq 0 && $AUDIT -eq 0 && -d "$LOG_DIR" ]] && { echo "$(date '+%F %T') $1" >> "$LOG_FILE"; } 2>/dev/null; return 0; }

run() {
    # run <description> <command...>
    local desc="$1"; shift
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would run: $*"
        return 0
    fi
    if "$@" >> "$LOG_FILE" 2>&1; then
        log "$desc"
    else
        warn "$desc failed (see $LOG_FILE) — continuing"
        return 1
    fi
}

# Rollback bookkeeping. Two levels:
#   per run   $BACKUP_DIR/rollback.sh          undoes THIS run (back to the state just before it)
#   original  $ORIG_DIR/{files,created,commands} the state before StarHard first touched each thing;
#             only the FIRST record for a file / mode / service / firewall setting is kept, so
#             re-running StarHard never overwrites it with already-hardened state.
_rb() {
    # append a line to this run's rollback script only
    [[ $DRY_RUN -eq 0 ]] && echo "$1" >> "$ROLLBACK"
    return 0
}

orig_key() {
    # orig_key <command> -> the thing the command restores (one original record per key)
    local c="${1//\'/}" w
    read -r -a w <<< "$c"
    case "$c" in
        "chmod "*)                     echo "mode:${w[2]:-}" ;;
        "systemctl disable --now "*|"systemctl enable --now "*) echo "svc:${w[3]:-}" ;;
        "systemctl unmask "*)          echo "mask:${w[2]:-}" ;;
        "rc-update "*)                 echo "svc:${w[2]:-}" ;;
        "ufw default "*)               echo "ufwdefault:${w[3]:-}" ;;
        "firewall-cmd --set-default-zone="*) echo "firewalld-default-zone" ;;
        *)                             echo "cmd:$c" ;;
    esac
}

orig_seen() {
    # orig_seen <key> -> 0 if the original state for this key is already on record
    grep -qxF -- "$1" "$ORIG_DIR/keys" 2>/dev/null
}

orig_mark() {
    # the thing was already in its target state when StarHard first met it: nothing to undo, ever
    [[ $DRY_RUN -eq 0 && -d "$ORIG_DIR" ]] || return 0
    orig_seen "$1" || echo "$1" >> "$ORIG_DIR/keys"
    return 0
}

orig_cmd() {
    [[ $DRY_RUN -eq 0 && -d "$ORIG_DIR" ]] || return 0
    local key; key="$(orig_key "$1")"
    orig_seen "$key" && return 0
    echo "$key" >> "$ORIG_DIR/keys"
    echo "$1" >> "$ORIG_DIR/commands"
}

rb() {
    # append a line to the rollback script (and keep the first such record as the original state)
    [[ $DRY_RUN -eq 0 ]] || return 0
    echo "$1" >> "$ROLLBACK"
    orig_cmd "$1"
    return 0
}

backup_file() {
    # backs up an existing file once per run and records its restore
    local f="$1"
    [[ -e "$f" ]] || return 0
    [[ $DRY_RUN -eq 1 ]] && { info "DRY-RUN: would back up $f"; return 0; }
    local dest="$BACKUP_DIR${f}"
    [[ -e "$dest" ]] && return 0
    mkdir -p "$(dirname "$dest")"
    cp -a "$f" "$dest"
    _rb "cp -a '$dest' '$f'"
    # first time StarHard touches this file, and StarHard did not create it: this IS the original
    if [[ -d "$ORIG_DIR" && ! -e "$ORIG_DIR/files$f" ]] && ! grep -qxF -- "$f" "$ORIG_DIR/created" 2>/dev/null; then
        mkdir -p "$(dirname "$ORIG_DIR/files$f")"
        cp -a "$f" "$ORIG_DIR/files$f"
    fi
    return 0
}

record_rm() {
    # file created by this run -> rollback removes it
    _rb "rm -f '$1'"
    [[ $DRY_RUN -eq 0 && -d "$ORIG_DIR" ]] || return 0
    if [[ ! -e "$ORIG_DIR/files$1" ]] && ! grep -qxF -- "$1" "$ORIG_DIR/created" 2>/dev/null; then
        echo "$1" >> "$ORIG_DIR/created"
    fi
    return 0
}

seed_original() {
    # First 1.3 run on a box that earlier versions already hardened: rebuild the original state
    # from the per-run backups, oldest first (the oldest copy of a file is the pristine one).
    [[ -d "$ORIG_DIR" ]] && return 0
    mkdir -p "$ORIG_DIR/files"
    : > "$ORIG_DIR/created"; : > "$ORIG_DIR/commands"; : > "$ORIG_DIR/keys"
    chmod 700 "$ORIG_DIR"
    local d f rel line seeded=0
    while IFS= read -r d; do
        d="${d%/}"
        [[ "$d" == "$BACKUP_DIR" || ! -d "$d" ]] && continue
        seeded=$((seeded+1))
        while IFS= read -r -d '' f; do
            rel="${f#"$d"}"
            [[ "$rel" == "/rollback.sh" || -e "$ORIG_DIR/files$rel" ]] && continue
            grep -qxF -- "$rel" "$ORIG_DIR/created" && continue
            mkdir -p "$(dirname "$ORIG_DIR/files$rel")"
            cp -a "$f" "$ORIG_DIR/files$rel"
        done < <(find "$d" \( -type f -o -type l \) -print0 2>/dev/null)
        [[ -r "$d/rollback.sh" ]] || continue
        while IFS= read -r line; do
            case "$line" in
                "rm -f '"*"'")
                    rel="${line#rm -f \'}"; rel="${rel%\'}"
                    if [[ "$rel" != *"'"* ]]; then
                        [[ -e "$ORIG_DIR/files$rel" ]] || grep -qxF -- "$rel" "$ORIG_DIR/created" || echo "$rel" >> "$ORIG_DIR/created"
                    else
                        orig_cmd "$line"
                    fi ;;
                "cp -a "*|"#"*|"set -x"|""|"echo "*|"systemctl daemon-reload"*|"sysctl -e --system"*) ;;
                *) orig_cmd "$line" ;;
            esac
        done < "$d/rollback.sh"
    done < <(ls -d /var/backups/starhard/[0-9]*-[0-9]*/ 2>/dev/null | sort)
    if [[ $seeded -gt 0 ]]; then
        info "Original-state record created in $ORIG_DIR (rebuilt from $seeded earlier run(s))"
    fi
    return 0
}

write_original_rollback() {
    # (re)generate $ORIG_DIR/rollback.sh from the original-state record
    [[ -d "$ORIG_DIR" ]] || return 1
    local out="$ORIG_DIR/rollback.sh" f rel
    {
        echo "#!/usr/bin/env bash"
        echo "# StarHard: return to the state before StarHard FIRST ran on this machine."
        echo "# Generated $(date '+%F %T') — regenerated on every run. Review before running. Reboot afterwards."
        echo "set -x"
        echo "# --- services, file modes, firewall rules"
        cat "$ORIG_DIR/commands" 2>/dev/null
        echo "# --- files as they were"
        while IFS= read -r -d '' f; do
            rel="${f#"$ORIG_DIR/files"}"
            echo "cp -a '$f' '$rel'"
        done < <(find "$ORIG_DIR/files" \( -type f -o -type l \) -print0 2>/dev/null | sort -z)
        echo "# --- files StarHard created"
        while IFS= read -r rel; do
            [[ -n "$rel" ]] && echo "rm -f '$rel'"
        done < "$ORIG_DIR/created"
        echo "command -v pam-auth-update >/dev/null 2>&1 && pam-auth-update --package 2>/dev/null || true"
        echo "systemctl daemon-reload 2>/dev/null || true"
        echo "sysctl -e --system >/dev/null 2>&1 || true"
        echo "command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --reload 2>/dev/null || true"
        echo "echo 'Rollback to the original state complete — reboot now. Installed packages are left in place.'"
    } > "$out"
    chmod 700 "$out"
}

record_mode() {
    # record current mode so rollback can restore it
    local f="$1"
    [[ -e "$f" && $DRY_RUN -eq 0 ]] || return 0
    rb "chmod $(stat -c '%a' "$f") '$f'"
}

write_file() {
    # write_file <path> <mode> ; content on stdin
    local f="$1" mode="${2:-644}"
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would write $f"
        cat > /dev/null
        return 0
    fi
    if [[ -e "$f" ]]; then backup_file "$f"; else record_rm "$f"; fi
    mkdir -p "$(dirname "$f")"
    cat > "$f"
    chmod "$mode" "$f"
    log "Wrote $f"
}

tighten() {
    # tighten <file> <mode>  (mode may be symbolic, e.g. o-rwx)
    [[ -e "$1" ]] || return 0
    record_mode "$1"
    run "chmod $2 $1" chmod "$2" "$1"
}

ask() {
    # ask "question" -> 0 yes / 1 no ; auto-yes with -y, auto-no in dry-run
    [[ $DRY_RUN -eq 1 ]] && { info "DRY-RUN: would ask: $1 (assuming no)"; return 1; }
    [[ $ASSUME_YES -eq 1 ]] && return 0
    local reply
    read -r -p "$(echo -e "${YELLOW}[?]${NC} $1 (y/N): ")" reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

has_systemd() { command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; }

unit_exists() { systemctl list-unit-files "$1" 2>/dev/null | grep -q "^$1"; }

svc_enable() {
    local s="$1"
    if has_systemd; then
        if [[ $DRY_RUN -eq 0 ]]; then
            if systemctl is-enabled -q "$s" 2>/dev/null; then orig_mark "svc:$s"
            else rb "systemctl disable --now '$s' 2>/dev/null || true"; fi
        fi
        run "enable service $s" systemctl enable --now "$s"
    elif command -v rc-update >/dev/null 2>&1; then
        rb "rc-update del '$s' default 2>/dev/null; rc-service '$s' stop 2>/dev/null || true"
        run "enable service $s" rc-update add "$s" default
        run "start service $s" rc-service "$s" start
    fi
}

svc_mask() {
    local s="$1"
    has_systemd || return 0
    unit_exists "$s" || return 0
    if [[ $DRY_RUN -eq 0 ]]; then
        if systemctl is-enabled "$s" 2>/dev/null | grep -q masked; then orig_mark "mask:$s"
        else rb "systemctl unmask '$s' 2>/dev/null || true"; fi
    fi
    run "mask $s" systemctl mask --now "$s"
}

write_timer() {
    # write_timer <name> <description> <OnCalendar> <ExecStart>
    has_systemd || { info "No systemd — skipping timer $1"; return 0; }
    local n="$1" d="$2" cal="$3" ex="$4"
    write_file "/etc/systemd/system/$n.service" 644 <<EOF
[Unit]
Description=$d

[Service]
Type=oneshot
ExecStart=$ex
Nice=19
IOSchedulingClass=idle
EOF
    write_file "/etc/systemd/system/$n.timer" 644 <<EOF
[Unit]
Description=$d (timer)

[Timer]
OnCalendar=$cal
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
    [[ $DRY_RUN -eq 0 ]] && systemctl daemon-reload
    svc_enable "$n.timer"
}

should_run() {
    local n="$1"
    if [[ -n "$SECTIONS" ]]; then
        [[ ",$SECTIONS," == *",$n,"* ]] || return 1
    fi
    [[ ",$EXCLUDE," == *",$n,"* ]] && return 1
    return 0
}

section() {
    # section <number> <name> <function>
    local n="$1" name="$2" fn="$3"
    if ! should_run "$n"; then
        [[ -z "$SECTIONS" ]] && info "Section $n ($name) skipped by --exclude"
        return 0
    fi
    echo
    log "Section $n: $name"
    "$fn"
}

sshd_opt() { sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1)==k {print $2; exit}'; }

