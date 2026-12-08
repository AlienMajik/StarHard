#===============================================================================
# 3. Blacklist rarely-used kernel modules
#===============================================================================
sec_modules() {
    local -a mods
    read -r -a mods <<< "$(module_list)"
    {
        echo "# StarHard — 'install' blocks explicit loading, 'blacklist' blocks autoloading"
        local m
        for m in "${mods[@]}"; do
            printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m"
        done
    } | write_file /etc/modprobe.d/hardening-blacklist.conf 644

    # Unload anything already loaded (fails harmlessly if in use)
    local m
    for m in "${mods[@]}"; do
        if lsmod 2>/dev/null | grep -q "^${m//-/_} "; then
            run "unload module $m" modprobe -r "$m" || warn "$m is in use — will be blocked after reboot"
        fi
    done
}

