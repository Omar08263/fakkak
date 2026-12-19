"""Data factory: turn the Hider into an unlimited source of verified training pairs.

Each sample = what the Seeker sees (disassembly + referenced data) -> the hidden C source.
The pair is verified by the Judge (the ground-truth source, rebuilt, must match the
challenge binary on every test), deduplicated by assembly, and split so that no
assembly in the test split appears in train. Seeds start at 1000 so the factory never
overlaps the benchmark (seed 0).

Output (chat format, ready for QLoRA with TRL / Unsloth / axolotl):
    <out>/train.jsonl, <out>/test.jsonl, <out>/stats.json
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

from .hider import Hider
from .judge import Judge
from .levels import LEVELS, SUITES, get_level
from .seeker import PROMPT, SIG, seeker_view

SYSTEM = "You are Fakkak, an expert reverse engineer. You recover exact C source from x86-64 binaries."


def _one(args):
    level_idx, seed = args
    work = tempfile.mkdtemp(prefix="fkf_")
    try:
        ch = Hider(seed=seed, workdir=work).make(get_level(level_idx))
        view = seeker_view(ch.binary)
        target = ch.clean_src or ch.target_src   # L5: teach de-obfuscation, not copying the bloat
        v = Judge(n_tests=64, seed=seed).verify(ch.binary, target, workdir=work)
        if not v.win:
            return None
        user = PROMPT.format(sig=SIG, asm=view, extra="").strip()
        return {
            "id": f"L{level_idx}_s{seed}",
            "level": level_idx,
            "family": get_level(level_idx).family,
            "opt": ch.opt,
            "asm_sha": hashlib.sha256(view.encode()).hexdigest()[:16],
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
                {"role": "assistant", "content": "```c\n" + target.strip() + "\n```"},
            ],
        }
    except Exception:  # noqa: BLE001  (a failed generation is just skipped)
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def build(per_level: int, out: str, seed0: int = 1000, test_frac: float = 0.1,
          workers: int | None = None, levels=None) -> dict:
    levels = levels if levels is not None else list(SUITES["classic"])
    jobs = [(li, seed0 + li * 1_000_000 + k) for li in levels for k in range(per_level)]
    t0 = time.time()
    seen, samples = set(), []
    with ProcessPoolExecutor(max_workers=workers or os.cpu_count()) as ex:
        for rec in ex.map(_one, jobs, chunksize=4):
            if rec and rec["asm_sha"] not in seen:
                seen.add(rec["asm_sha"])
                samples.append(rec)
    os.makedirs(out, exist_ok=True)
    # deterministic split by assembly hash -> no assembly leaks across splits
    train, test = [], []
    for r in samples:
        (test if int(r["asm_sha"], 16) % 1000 < test_frac * 1000 else train).append(r)
    for name, rows in (("train", train), ("test", test)):
        with open(os.path.join(out, f"{name}.jsonl"), "w") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    stats = {
        "requested": len(jobs), "kept": len(samples), "train": len(train), "test": len(test),
        "dropped_or_dup": len(jobs) - len(samples),
        "per_level": dict(sorted(Counter(r["level"] for r in samples).items())),
        "per_opt": dict(sorted(Counter(r["opt"] for r in samples).items())),
        "seconds": round(time.time() - t0, 1),
    }
    with open(os.path.join(out, "stats.json"), "w") as f:
        json.dump(stats, f, indent=2)
    return stats
