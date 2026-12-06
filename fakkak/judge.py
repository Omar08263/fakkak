"""Judge: verifies a recovered function by differential testing.

It compiles the Seeker's C for `target` inside the same harness, runs the original
binary and the recovered one on the same generated inputs, and compares outputs.
Inputs mix edge cases (0, 1, -1, powers of two, sign boundaries) with random values.
The test inputs are drawn by the Judge and never shown to the Seeker.
"""
from __future__ import annotations

import os
import random
import subprocess
import tempfile
import zlib
from dataclasses import dataclass, field

from . import toolchain
from .hider import compile_c, full_source

M64 = (1 << 64) - 1
EDGE = [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 255, 256, 0x7FFFFFFF, 0x80000000,
        0xFFFFFFFF, 1 << 32, (1 << 63) - 1, 1 << 63, M64, M64 - 1]


@dataclass
class Verdict:
    passed: int
    total: int
    compiled: bool
    error: str = ""
    counterexample: tuple | None = None   # (a, b, expected, got)

    @property
    def score(self) -> float:
        return self.passed / self.total if self.total else 0.0

    @property
    def win(self) -> bool:
        return self.compiled and self.total > 0 and self.passed == self.total


def gen_inputs(n: int = 256, seed: int = 0) -> list:
    rng = random.Random(seed)
    pairs = [(rng.choice(EDGE), rng.choice(EDGE)) for _ in range(n // 4)]
    while len(pairs) < n:
        r = rng.random()
        if r < 0.3:
            pairs.append((rng.randint(0, 64), rng.randint(0, 64)))
        elif r < 0.6:
            pairs.append((rng.getrandbits(32), rng.getrandbits(32)))
        else:
            pairs.append((rng.getrandbits(64), rng.getrandbits(64)))
    return pairs


def run_binary(path: str, pairs: list, timeout: float = 20.0) -> list:
    data = "".join(f"{a} {b}\n" for a, b in pairs)
    r = subprocess.run(toolchain.get().run_cmd(path), input=data, capture_output=True, text=True,
                       timeout=timeout)
    return [int(x) for x in r.stdout.split()]


class Judge:
    def __init__(self, n_tests: int = 256, seed: int = 12345):
        self.n_tests = n_tests
        self.seed = seed

    def build(self, target_src: str, workdir: str | None = None) -> str:
        d = workdir or tempfile.mkdtemp(prefix="fakkak_judge_")
        c = os.path.join(d, "recovered.c")
        b = os.path.join(d, "recovered.bin")
        with open(c, "w") as f:
            f.write(full_source(target_src))
        compile_c(c, b, "-O1")
        return b

    def verify(self, original_bin: str, recovered_src: str, workdir: str | None = None,
               salt: str = "") -> Verdict:
        pairs = gen_inputs(self.n_tests, zlib.crc32(f'{self.seed}:{salt}'.encode()))
        try:
            rb = self.build(recovered_src, workdir)
        except Exception as e:  # noqa: BLE001
            return Verdict(0, len(pairs), False, f"compile: {e}"[:500])
        try:
            want = run_binary(original_bin, pairs)
            got = run_binary(rb, pairs)
        except subprocess.TimeoutExpired:
            return Verdict(0, len(pairs), True, "timeout")
        passed, cex = 0, None
        for (a, b), w, g in zip(pairs, want, got + [None] * (len(want) - len(got))):
            if w == g:
                passed += 1
            elif cex is None:
                cex = (a, b, w, g)
        return Verdict(passed, len(pairs), True, "", cex)
