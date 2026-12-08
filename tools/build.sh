#!/usr/bin/env bash
# tools/build.sh [--check]
# StarHard.sh is a single self-contained file built from:
#   src/ORDER          the source files, in order (header, helpers, options, platform, audit,
#                      one file per section under src/sections/, run + summary)
#   starhard-scan, starhard-status, starhard-notify
#                      the helpers, embedded into the here-documents of src/sections/11-scanners.sh
# Edit those, then run this (make build). --check: change nothing, exit 1 if StarHard.sh is stale (CI).
set -euo pipefail
cd "$(dirname "$0")/.."
check=0; [[ "${1:-}" == "--check" ]] && check=1
tmp="$(mktemp)"; trap 'rm -f "$tmp" "$tmp.new"' EXIT

: > "$tmp"
while IFS= read -r f; do
    [[ -z "$f" || "$f" == \#* ]] && continue
    [[ -f "src/$f" ]] || { echo "build: src/$f is listed in src/ORDER but missing" >&2; exit 1; }
    cat "src/$f" >> "$tmp"
done < src/ORDER
# every source file must be listed: a file that is not would silently drop out of the build
while IFS= read -r f; do
    grep -qxF "${f#src/}" src/ORDER || { echo "build: $f is not listed in src/ORDER" >&2; exit 1; }
done < <(find src -name '*.sh' | sort)

for name in starhard-scan starhard-status starhard-notify; do
    tag="__$(printf '%s' "$name" | tr 'a-z-' 'A-Z_')__"
    [[ "$(grep -c "<<'$tag'\$" "$tmp")" == "1" ]] || { echo "build: expected exactly one <<'$tag' marker" >&2; exit 1; }
    if grep -qx "$tag" "$name"; then echo "build: $name contains the delimiter line $tag" >&2; exit 1; fi
    bash -n "$name"
    awk -v tag="$tag" -v src="$name" '
        skip && $0 == tag { skip = 0; print; next }
        skip { next }
        { print }
        $0 ~ ("<<\047" tag "\047$") { while ((getline line < src) > 0) print line; close(src); skip = 1 }
    ' "$tmp" > "$tmp.new"
    mv "$tmp.new" "$tmp"
done
bash -n "$tmp"
if cmp -s "$tmp" StarHard.sh; then
    echo "build: StarHard.sh is up to date"
elif [[ $check -eq 1 ]]; then
    echo "build: StarHard.sh does not match src/ and the helpers — run: make build" >&2
    exit 1
else
    cat "$tmp" > StarHard.sh
    echo "build: StarHard.sh rebuilt"
fi
