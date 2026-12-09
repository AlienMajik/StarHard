#!/usr/bin/env bash
# tools/embed.sh [--check] — kept for habit: StarHard.sh is now built from src/ plus the helpers,
# and embedding the helpers is one step of that build. See tools/build.sh.
exec "$(dirname "$0")/build.sh" "$@"
