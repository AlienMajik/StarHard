#-------------------------------------------------------- distro detection ----
OS_ID="unknown"; OS_LIKE=""; PKG=""
if [[ -r /etc/os-release ]]; then
    # sourced in a subshell so os-release's VERSION/ID don't clobber ours
    OS_ID="$(. /etc/os-release; echo "${ID:-unknown}")"
    OS_LIKE="$(. /etc/os-release; echo "${ID_LIKE:-}")"
fi

is_family() { [[ "$OS_ID" == "$1" || " $OS_LIKE " == *" $1 "* ]]; }

# Raspberry Pi detection
if [[ -r /proc/device-tree/model ]]; then
    PI_MODEL="$(tr -d '\0' < /proc/device-tree/model 2>/dev/null)"
    [[ "$PI_MODEL" == *"Raspberry Pi"* ]] && IS_PI=1
fi
if [[ $IS_PI -eq 1 ]]; then
    if [[ -f /boot/firmware/config.txt ]]; then PI_BOOT=/boot/firmware
    elif [[ -f /boot/config.txt ]]; then PI_BOOT=/boot
    fi
    [[ "$PROFILE" == "server" ]] && PI_DISABLE_BT=1
fi

if command -v apt-get >/dev/null 2>&1 && (is_family debian || is_family ubuntu); then
    PKG="apt"
elif command -v dnf >/dev/null 2>&1; then
    PKG="dnf"
elif command -v yum >/dev/null 2>&1; then
    PKG="yum"
elif command -v zypper >/dev/null 2>&1; then
    PKG="zypper"
elif command -v pacman >/dev/null 2>&1; then
    PKG="pacman"
elif command -v apk >/dev/null 2>&1; then
    PKG="apk"
else
    err "No supported package manager found (apt/dnf/yum/zypper/pacman/apk)."
    exit 1
fi

pkg_installed() {
    case "$PKG" in
        apt)            dpkg -s "$1" >/dev/null 2>&1 ;;
        dnf|yum|zypper) rpm -q "$1" >/dev/null 2>&1 ;;
        pacman)         pacman -Qi "$1" >/dev/null 2>&1 ;;
        apk)            apk info -e "$1" >/dev/null 2>&1 ;;
    esac
}

pkg_update() {
    case "$PKG" in
        apt)    run "apt update" env DEBIAN_FRONTEND=noninteractive apt-get update -qq ;;
        dnf)    run "dnf metadata refresh" dnf -q makecache ;;
        yum)    run "yum metadata refresh" yum -q makecache ;;
        zypper) run "zypper refresh" zypper -q refresh ;;
        pacman) run "pacman -Sy" pacman -Sy --noconfirm ;;
        apk)    run "apk update" apk update -q ;;
    esac
}

pkg_install() {
    # installs each package individually so one missing package doesn't kill the rest;
    # tracks newly installed packages for the rollback script
    local p was
    for p in "$@"; do
        was=1; pkg_installed "$p" && was=0
        case "$PKG" in
            apt)
                if command -v apt-listbugs >/dev/null 2>&1 && [[ $DRY_RUN -eq 0 ]]; then
                    local bugs
                    bugs="$(APT_LISTBUGS_FRONTEND=none apt-listbugs -s serious list "$p" 2>/dev/null | grep -E '^ *b[0-9]+ - #' | sed 's/^ *//' | head -3)"
                    [[ -n "$bugs" ]] && info "apt-listbugs: $p has open serious bug(s) — installing anyway:" && echo "$bugs" | sed 's/^/      /'
                fi
                # A previously aborted install may have left a -30000 pin from apt-listbugs, which makes apt
                # report "no installation candidate". Lift it for this package before trying.
                if [[ $DRY_RUN -eq 0 && -f /etc/apt/preferences.d/apt-listbugs ]] && grep -qx "Package: $p" /etc/apt/preferences.d/apt-listbugs; then
                    backup_file /etc/apt/preferences.d/apt-listbugs
                    # drop the stanza (Explanation..Pin-Priority block) that names this package
                    local lb_tmp
                    lb_tmp="$(mktemp)" || lb_tmp=""
                    if [[ -n "$lb_tmp" ]]; then
                        awk -v pkg="$p" 'BEGIN{RS="";ORS="\n\n"} $0 !~ ("\nPackage: " pkg "\n")' /etc/apt/preferences.d/apt-listbugs > "$lb_tmp" \
                            && cat "$lb_tmp" > /etc/apt/preferences.d/apt-listbugs
                        rm -f "$lb_tmp"
                    fi
                    info "apt-listbugs had pinned $p as uninstallable (left over from an aborted install) — pin removed"
                fi
                run "install $p" env DEBIAN_FRONTEND=noninteractive APT_LISTBUGS_FRONTEND=none apt-get install -y -qq "$p" ;;
            dnf)    run "install $p" dnf install -y -q "$p" ;;
            yum)    run "install $p" yum install -y -q "$p" ;;
            zypper) run "install $p" zypper -q install -y "$p" ;;
            pacman) run "install $p" pacman -S --noconfirm --needed "$p" ;;
            apk)    run "install $p" apk add -q "$p" ;;
        esac
        [[ $was -eq 1 && $DRY_RUN -eq 0 ]] && pkg_installed "$p" && NEW_PKGS+=("$p")
    done
    return 0
}

pkg_remove() {
    local p
    for p in "$@"; do
        pkg_installed "$p" || continue
        case "$PKG" in
            apt)    run "purge $p" env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq "$p" ;;
            dnf)    run "remove $p" dnf remove -y -q "$p" ;;
            yum)    run "remove $p" yum remove -y -q "$p" ;;
            zypper) run "remove $p" zypper -q remove -y "$p" ;;
            pacman) run "remove $p" pacman -R --noconfirm "$p" ;;
            apk)    run "remove $p" apk del -q "$p" ;;
        esac
    done
    return 0
}

