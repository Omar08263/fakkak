#!/usr/bin/env bash
# One full Evolve baseline: pytest + classic hidden bench + FakkakBench-Hard. Prints wall time per step.
# Run it under the lock:  scripts/evolve_lock.sh scripts/evolve_baseline.sh [OUT_PREFIX]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-runs/evolve}"
t0=$(date +%s)
python3 -m pytest -q
t1=$(date +%s)
python3 -m fakkak bench --per-level 15 --seed 777 --out "$OUT-classic"
t2=$(date +%s)
python3 -m fakkak bench --suite hard --per-level 15 --seed 777 --out "$OUT-hard"
t3=$(date +%s)
echo "timing: pytest $((t1-t0))s, classic bench $((t2-t1))s, hard bench $((t3-t2))s, total $((t3-t0))s"
