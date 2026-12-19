"""Fixed benchmark: N challenges per level with a fixed seed, so seekers are comparable."""
from __future__ import annotations

import json
import os

from .arena import Arena
from .levels import LEVELS, SUITES


def run_bench(seeker, per_level: int = 10, seed: int = 0, outdir: str = "runs/bench",
              levels=None) -> list:
    """levels: iterable of level indices; default is the frozen classic suite (L0-L6), so the
    original numbers stay comparable. Each level's seed is seed*1000+index, independent of the set."""
    rows = []
    levels = SUITES["classic"] if levels is None else tuple(levels)
    os.makedirs(outdir, exist_ok=True)
    for L in (LEVELS[i] for i in levels):
        a = Arena(seeker, seed=seed * 1000 + L.index, outdir=os.path.join(outdir, f"L{L.index}"))
        recs = [a.episode(L.index) for _ in range(per_level)]
        wins = sum(r["win"] for r in recs)
        gave_up = sum(r["recovered"] is None for r in recs)
        rows.append({
            "level": L.index, "name": L.name, "opts": "/".join(L.opts),
            "strip": L.strip, "n": per_level, "wins": wins,
            "win_rate": round(wins / per_level, 3),
            "mean_test_pass": round(sum(r["score"] for r in recs) / per_level, 3),
            "gave_up": gave_up,
            "median_bloat": (sorted(b)[len(b) // 2] if (b := [r["bloat"] for r in recs if r["win"] and r["bloat"]]) else None),
        })
    with open(os.path.join(outdir, "bench.json"), "w") as f:
        json.dump(rows, f, indent=2)
    return rows


def to_markdown(rows: list, seeker_name: str) -> str:
    out = [f"| Level | Family | gcc | Stripped | N | Seeker `{seeker_name}` wins | Win rate | Mean test pass | Gave up | Median bloat (wins) |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['level']} | {r['name']} | {r['opts']} | {'yes' if r['strip'] else 'no'} | {r['n']} | "
                   f"{r['wins']} | {r['win_rate']:.0%} | {r['mean_test_pass']:.0%} | {r['gave_up']} | "
                   f"{'-' if r['median_bloat'] is None else str(r['median_bloat']) + 'x'} |")
    tot = sum(r["wins"] for r in rows), sum(r["n"] for r in rows)
    out.append(f"| **all** | | | | {tot[1]} | {tot[0]} | {tot[0] / tot[1]:.0%} | | | |")
    return "\n".join(out)
