"""The Self-Play Arena loop: Hider vs Seeker, refereed by the Judge.

Curriculum: the Hider starts at level 0 and is promoted when the Seeker wins
`promote_wins` of the last `window` episodes at the current level (AlphaZero-style
"keep the opponent at the edge of its ability"). Every episode is written to
episodes.jsonl: hidden source, disassembly, recovered code and verdict. That file
is the ground-truth dataset for training a specialised RE model later.
"""
from __future__ import annotations

import json
import os
import time
from collections import deque
from dataclasses import asdict

from .binary import Binary
from .hider import Hider
from .judge import Judge
from .levels import LEVELS, get_level
from .metrics import bloat
from .seeker import Seeker


class Arena:
    def __init__(self, seeker: Seeker, seed: int = 0, outdir: str = "runs/latest",
                 window: int = 4, promote_wins: int = 3, n_tests: int = 256):
        self.seeker = seeker
        self.outdir = outdir
        os.makedirs(outdir, exist_ok=True)
        self.hider = Hider(seed=seed, workdir=os.path.join(outdir, "challenges"))
        self.judge = Judge(n_tests=n_tests, seed=seed)
        self.window, self.promote_wins = window, promote_wins
        self.log_path = os.path.join(outdir, "episodes.jsonl")

    def episode(self, level_idx: int) -> dict:
        level = get_level(level_idx)
        ch = self.hider.make(level)
        t0 = time.time()
        att = self.seeker.solve(ch.binary)
        dt = time.time() - t0
        if att.source:
            v = self.judge.verify(ch.binary, att.source,
                                  workdir=os.path.dirname(ch.binary), salt=ch.id)
        else:
            from .judge import Verdict
            v = Verdict(0, self.judge.n_tests, False, att.note)
        try:
            asm = Binary(ch.binary).target_func().text()
        except Exception:  # noqa: BLE001
            asm = ""
        rec = {
            "id": ch.id, "level": level.index, "level_name": level.name, "opt": ch.opt,
            "stripped": ch.stripped, "hidden_target": ch.target_src, "asm": asm,
            "seeker": att.seeker, "recovered": att.source, "note": att.note,
            "passed": v.passed, "total": v.total, "score": round(v.score, 4), "win": v.win,
            "compiled": v.compiled, "error": v.error, "counterexample": v.counterexample,
            "seek_seconds": round(dt, 3), "bloat": bloat(att.source, ch.target_src),
        }
        with open(self.log_path, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def run(self, rounds: int = 30, start_level: int = 0, verbose: bool = True) -> list:
        level = start_level
        hist = deque(maxlen=self.window)
        records = []
        for r in range(rounds):
            rec = self.episode(level)
            records.append(rec)
            hist.append(rec["win"])
            if verbose:
                mark = "WIN " if rec["win"] else "LOSS"
                print(f"[{r + 1:3d}] L{level} {rec['opt']:4s} {mark} {rec['passed']:3d}/{rec['total']} "
                      f"{rec['note'][:60]}")
            if len(hist) >= self.promote_wins and sum(hist) >= self.promote_wins \
                    and level < len(LEVELS) - 1:
                level += 1
                hist.clear()
                if verbose:
                    print(f"      -> Hider escalates to level {level} ({get_level(level).name})")
        return records
