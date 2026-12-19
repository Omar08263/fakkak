#!/usr/bin/env bash
# Run a command under the Fakkak Evolve lock so two evolve runs never overlap.
# If another run holds the lock, this one SKIPS (exit 0, prints a note) instead of waiting.
#
#   scripts/evolve_lock.sh <command> [args...]
#   scripts/evolve_lock.sh scripts/evolve_baseline.sh
#
# Lock file: $FAKKAK_EVOLVE_LOCK, default
#   /workspace/projects/6c49b0ae-eed4-445d-ae4e-2476347e4023/work/evolve.lock
# Uses flock(1); the lock is released automatically when the command exits (even on crash).
set -euo pipefail
LOCK="${FAKKAK_EVOLVE_LOCK:-/workspace/projects/6c49b0ae-eed4-445d-ae4e-2476347e4023/work/evolve.lock}"
if [ "$#" -eq 0 ]; then
  echo "usage: $0 <command> [args...]" >&2
  exit 2
fi
mkdir -p "$(dirname "$LOCK")"
exec 9>>"$LOCK"
if ! flock -n 9; then
  echo "evolve_lock: another evolve run holds $LOCK ($(cat "$LOCK.owner" 2>/dev/null || echo unknown)); skipping." >&2
  exit 0
fi
echo "pid $$ since $(date -u +%Y-%m-%dT%H:%M:%SZ): $*" > "$LOCK.owner"
trap 'rm -f "$LOCK.owner"' EXIT
"$@"
