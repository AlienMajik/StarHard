#!/usr/bin/env bats
# starhard-aide-refresh (embedded in StarHard.sh), extracted and pointed at a scratch tree.
# A fake `aide` stands in for the real one; paths are rewritten so nothing outside $T is touched.

setup() {
    T="$BATS_TEST_TMPDIR"
    mkdir -p "$T/bin" "$T/lib/aide" "$T/run/aide" "$T/state" "$T/log"
    awk '/write_file \/usr\/local\/sbin\/starhard-aide-refresh/ {f=1; next} f && /^EOF$/ {exit} f' \
        "$BATS_TEST_DIRNAME/../../StarHard.sh" \
        | sed -e "s#/var/lib/starhard#$T/state#g; s#/var/log/starhard#$T/log#g; s#/var/lib/aide#$T/lib/aide#g" \
              -e "s#/run/aide#$T/run/aide#g; s#/etc/aide/aide.conf#$T/no-such-conf#g" > "$T/refresh.sh"
    cat > "$T/bin/aide" <<FAKE
#!/bin/sh
echo "fake aide \$*"
sleep \${AIDE_SLEEP:-0}
[ -n "\$AIDE_NOWRITE" ] || echo new > "$T/lib/aide/aide.db.new"
exit \${AIDE_RC:-5}
FAKE
    printf '#!/bin/sh\nexit 0\n' > "$T/bin/logger"
    printf '#!/bin/sh\nexit 1\n' > "$T/bin/id"          # no _aide user: skip the chown
    chmod +x "$T/bin/"*
    export PATH="$T/bin:$PATH"
    echo old > "$T/lib/aide/aide.db"
}

last_report() { tail -n 1 "$(ls -t "$T"/log/aideupd-*.log | head -1)"; }

@test "the extracted script is valid sh" {
    sh -n "$T/refresh.sh"
}

@test "success: new database promoted, outcome recorded, flag gone" {
    touch "$T/state/aide-refresh-needed"
    run sh "$T/refresh.sh"
    [ "$status" -eq 0 ]
    [ "$(cat "$T/lib/aide/aide.db")" = new ]
    [ "$(last_report)" = "StarHard: baseline replaced" ]
    [ ! -e "$T/state/aide-refresh-needed" ]
}

@test "a stale aide.db.new is never promoted (cleared before the run)" {
    echo stale > "$T/lib/aide/aide.db.new"; touch -d '1 hour ago' "$T/lib/aide/aide.db.new"
    AIDE_NOWRITE=1 run sh "$T/refresh.sh"
    [ "$status" -eq 1 ]
    [ "$(cat "$T/lib/aide/aide.db")" = old ]
    [[ "$(last_report)" == "StarHard: refresh FAILED"* ]]
}

@test "aide error (rc >= 14) keeps the old baseline" {
    AIDE_RC=17 run sh "$T/refresh.sh"
    [ "$status" -eq 1 ]
    [ "$(cat "$T/lib/aide/aide.db")" = old ]
    [[ "$(last_report)" == *"aide rc=17"* ]]
}

@test "stopped during the scan: flag restored, old baseline kept, marked INTERRUPTED" {
    AIDE_SLEEP=20 sh "$T/refresh.sh" & pid=$!
    for _ in $(seq 1 50); do pgrep -P "$pid" >/dev/null && break; sleep 0.1; done
    kill -TERM "$pid" $(pgrep -P "$pid"); wait "$pid" || true
    [ -e "$T/state/aide-refresh-needed" ]
    [ "$(cat "$T/lib/aide/aide.db")" = old ]
    [[ "$(last_report)" == *INTERRUPTED* ]]
}

@test "stopped during the settle wait: flag restored" {
    sh "$T/refresh.sh" --settle & pid=$!
    sleep 0.5; kill -TERM "$pid" $(pgrep -P "$pid"); wait "$pid" || true
    [ -e "$T/state/aide-refresh-needed" ]
}

@test "the AIDE lock is taken during the run and released after" {
    command -v dotlockfile >/dev/null || skip "needs dotlockfile (liblockfile-bin)"
    AIDE_SLEEP=2 sh "$T/refresh.sh" & pid=$!
    sleep 1; [ -e "$T/run/aide/dailyaidecheck.lock" ]; held=$?
    wait "$pid"
    [ "$held" -eq 0 ]
    [ ! -e "$T/run/aide/dailyaidecheck.lock" ]
}
