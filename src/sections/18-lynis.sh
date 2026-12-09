#===============================================================================
# 18. Lynis audit + report analysis
#===============================================================================
# Lynis test-ID prefix/ID -> StarHard section that addresses it
lynis_section_for() {
    case "$1" in
        KRNL-5820|KRNL-6000|KRNL-5830) echo 2 ;;
        STRG-1840|STRG-1846|NETW-3200|FILE-6430) echo 3 ;;
        AUTH-9228|AUTH-9229|AUTH-9230|AUTH-9262|AUTH-9286|AUTH-9328|AUTH-9408|SCHD-7704) echo 4 ;;
        SSH-*) echo 6 ;;
        FIRE-4508|FIRE-4512|FIRE-4534) echo 7 ;;
        ACCT-*) echo 9 ;;
        FINT-*) echo 10 ;;
        MALW-*) echo 11 ;;
        PKGS-7390|PKGS-7398|PKGS-7420|DEB-0810|DEB-0880) echo 12 ;;
        BANN-*|FILE-7524) echo 13 ;;
        MACF-*) echo 14 ;;
        FILE-6336|FILE-6344|LOGG-2138) echo 15 ;;
        PKGS-7346|PKGS-7382) echo 16 ;;
        BOOT-5122) echo 17 ;;
        *) echo "" ;;
    esac
}

lynis_summary() {
    # lynis_summary <report.dat>
    local rep="$1"
    [[ -r "$rep" ]] || { warn "Lynis report not found: $rep"; return 1; }
    local idx warnings suggestions
    idx="$(grep -m1 '^hardening_index=' "$rep" | cut -d= -f2)"
    warnings="$(grep -c '^warning\[\]=' "$rep")"
    suggestions="$(grep -c '^suggestion\[\]=' "$rep")"

    echo
    echo "---------------- Lynis results ----------------"
    echo "Hardening index: ${idx:-?}/100   Warnings: $warnings   Suggestions: $suggestions"

    # Track index across runs
    if [[ $DRY_RUN -eq 0 && -n "$idx" ]]; then
        mkdir -p "$STATE_DIR"
        local prev=""
        [[ -f "$STATE_DIR/lynis-index" ]] && prev="$(tail -n1 "$STATE_DIR/lynis-index" | cut -d' ' -f2)"
        echo "$TS $idx" >> "$STATE_DIR/lynis-index"
        [[ -n "$prev" ]] && echo "Previous run: $prev  ->  now: $idx  (change: $((idx - prev)))"
    fi

    local line id desc detail sec
    if [[ "$warnings" -gt 0 ]]; then
        echo
        echo "WARNINGS (fix these first):"
        while IFS= read -r line; do
            IFS='|' read -r id desc detail _ <<< "${line#warning[]=}"
            sec="$(lynis_section_for "$id")"
            printf '  %-10s %s' "$id" "$desc"
            [[ -n "$detail" && "$detail" != "-" ]] && printf ' [%s]' "$detail"
            if [[ "$id" == "NETW-3015" && "$desc$detail" =~ (tailscale|wg[0-9]|tun[0-9]|zt[a-z0-9]+|nebula) ]]; then
                printf '  -> n/a (VPN tunnel interface; expected)'
            elif [[ "$id" == "NETW-3015" ]]; then
                printf '  -> check: bridge link; ss -0lp  (bridge member or packet sniffer?)'
            elif [[ -n "$sec" ]]; then
                printf '  -> StarHard section %s' "$sec"
            fi
            echo
        done < <(grep '^warning\[\]=' "$rep")
    fi

    if [[ "$suggestions" -gt 0 ]]; then
        echo
        echo "SUGGESTIONS:"
        local covered=0 manual=0
        while IFS= read -r line; do
            IFS='|' read -r id desc detail _ <<< "${line#suggestion[]=}"
            sec="$(lynis_section_for "$id")"
            if [[ "$id" == "AUTH-9230" ]] && grep -Eq '^\s*ENCRYPT_METHOD\s+YESCRYPT' /etc/login.defs 2>/dev/null; then
                printf '  %-10s %s  -> n/a (yescrypt in use; SHA rounds do not apply)\n' "$id" "$desc"
                continue
            fi
            printf '  %-10s %s' "$id" "$desc"
            [[ -n "$detail" && "$detail" != "-" ]] && printf ' [%s]' "$detail"
            if [[ -n "$sec" ]]; then
                printf '  -> section %s' "$sec"; covered=$((covered+1))
            else
                printf '  -> manual'; manual=$((manual+1))
            fi
            echo
        done < <(grep '^suggestion\[\]=' "$rep")
        echo
        echo "  $covered suggestion(s) map to a StarHard section (re-run with --sections N if still flagged),"
        echo "  $manual need a manual decision. Details on any test: lynis show details <TEST-ID>"
    fi
    echo "Full report: $rep"
    echo "-----------------------------------------------"
    return 0
}

ensure_lynis() {
    command -v lynis >/dev/null 2>&1 && return 0
    info "Lynis not installed — installing"
    if [[ "$PKG" =~ ^(dnf|yum)$ && "$OS_ID" != "fedora" ]] && is_family rhel; then
        pkg_installed epel-release || pkg_install epel-release
    fi
    pkg_install lynis
    command -v lynis >/dev/null 2>&1
}

run_lynis() {
    # run_lynis <tag>  -> writes /var/log/starhard/lynis-<tag>-$TS.dat, prints summary
    local tag="$1"
    local rep="$LOG_DIR/lynis-report-$tag-$TS.dat" lg="$LOG_DIR/lynis-$tag-$TS.log"
    mkdir -p "$LOG_DIR"
    info "Running Lynis audit ($tag) — usually 1-3 minutes"
    lynis audit system --quick --quiet --no-colors --report-file "$rep" --log-file "$lg" >/dev/null 2>&1 \
        || warn "Lynis exited non-zero (normal when warnings are found)"
    lynis_summary "$rep"
}

sec_lynis() {
    if [[ $DRY_RUN -eq 1 ]]; then
        info "DRY-RUN: would run 'lynis audit system' and summarise the report"
        return 0
    fi
    ensure_lynis || { warn "Lynis unavailable — skipping audit"; return 0; }
    run_lynis post
}

