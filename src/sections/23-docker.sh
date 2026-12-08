#===============================================================================
# 23. Docker daemon (opt-in: --docker-harden)
#===============================================================================
sec_docker() {
    if ! command -v docker >/dev/null 2>&1; then info "Docker not installed — skipped"; return 0; fi
    local f=/etc/docker/daemon.json lr=true new=""
    # live-restore keeps containers running across daemon restarts, but the daemon refuses to start with it in swarm mode
    [[ "$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)" == "active" ]] && lr=false
    if [[ -s "$f" ]]; then
        if command -v jq >/dev/null 2>&1; then
            new="$(jq --argjson lr "$lr" '. + {"no-new-privileges": true, "icc": false}
                    + (if $lr then {"live-restore": true} else {} end)
                    + (if has("log-driver") then {} else {"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}} end)' "$f" 2>>"${LOG_FILE:-/dev/null}")"
        elif command -v python3 >/dev/null 2>&1; then
            new="$(LR="$lr" python3 - "$f" <<'PY' 2>>"${LOG_FILE:-/dev/null}"
import json, os, sys
with open(sys.argv[1]) as fh:
    cfg = json.load(fh)
cfg["no-new-privileges"] = True
cfg["icc"] = False
if os.environ.get("LR") == "true":
    cfg["live-restore"] = True
if "log-driver" not in cfg:
    cfg["log-driver"] = "json-file"
    cfg["log-opts"] = {"max-size": "10m", "max-file": "3"}
print(json.dumps(cfg, indent=2))
PY
)"
        else
            warn "Neither jq nor python3 is available to merge $f — add by hand: \"no-new-privileges\": true, \"icc\": false, \"live-restore\": true"
            return 0
        fi
        if [[ -z "$new" ]]; then err "$f is not valid JSON — left untouched"; return 0; fi
    else
        new='{
  "no-new-privileges": true,
  "icc": false,'
        [[ "$lr" == "true" ]] && new+='
  "live-restore": true,'
        new+='
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}'
    fi
    printf '%s\n' "$new" | write_file "$f" 644
    info "Docker: no-new-privileges (setuid binaries inside containers cannot escalate), icc=false (containers on the"
    info "default bridge cannot reach each other; user-defined/compose networks are unaffected), log size capped$( [[ "$lr" == "true" ]] && echo ', live-restore')"
    info "Not applied: userns-remap (changes the ownership of existing volumes — enable it deliberately)"

    if [[ $DRY_RUN -eq 0 ]]; then
        if command -v dockerd >/dev/null 2>&1 && dockerd --help 2>&1 | grep -q -- '--validate'; then
            if ! dockerd --validate --config-file "$f" >> "$LOG_FILE" 2>&1; then
                err "dockerd rejected the new daemon.json — restoring the previous one"
                if [[ -e "$BACKUP_DIR$f" ]]; then cp -a "$BACKUP_DIR$f" "$f"; else rm -f "$f"; fi
                return 0
            fi
        fi
        # Containers that already hold the keys to the host
        local risky
        risky="$(docker ps -q 2>/dev/null | xargs -r docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} {{range .Mounts}}{{.Source}} {{end}}' 2>/dev/null \
            | awk '/privileged=true/ {print "    " $1 "  (--privileged)"} /docker\.sock/ {print "    " $1 "  (mounts docker.sock = root on the host)"}')"
        [[ -n "$risky" ]] && { warn "Containers with host-level access (review whether each needs it):"; echo "$risky"; }
        if [[ $ASSUME_YES -eq 1 ]]; then
            warn "Docker NOT restarted (-y). The settings apply on the next daemon restart: systemctl restart docker"
        elif ask "Restart Docker now to apply? Running containers stop and come back per their restart policy."; then
            if systemctl restart docker >> "$LOG_FILE" 2>&1 && docker info >/dev/null 2>&1; then
                log "Docker restarted with the hardened configuration"
            else
                err "Docker did not start — restoring the previous daemon.json"
                if [[ -e "$BACKUP_DIR$f" ]]; then cp -a "$BACKUP_DIR$f" "$f"; else rm -f "$f"; fi
                systemctl restart docker >> "$LOG_FILE" 2>&1 || err "Docker still failing — check: journalctl -u docker -e"
            fi
        else
            info "Apply later with: systemctl restart docker"
        fi
    fi
    return 0
}

