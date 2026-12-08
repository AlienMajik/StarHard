#===============================================================================
# 5. Core dumps off
#===============================================================================
sec_coredump() {
    write_file /etc/security/limits.d/50-nocoredump.conf 644 <<'EOF'
* hard core 0
* soft core 0
EOF
    if [[ -d /etc/systemd ]]; then
        write_file /etc/systemd/coredump.conf.d/50-hardening.conf 644 <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
    fi
}

