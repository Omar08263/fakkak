"""Hider: generates small C programs with known source and compiles them.

v0 is template-based and needs no LLM / API key. Every program exposes
    uint64_t target(uint64_t a, uint64_t b)
inside a fixed stdin/stdout harness, so the Judge can run it on many inputs.
All arithmetic is unsigned 64-bit, so there is no undefined behaviour.
"""
from __future__ import annotations

import os
import random
import subprocess
import tempfile
from dataclasses import dataclass

from .levels import Level
from . import toolchain

HARNESS = r'''#include <stdio.h>
#include <stdint.h>
__attribute__((noipa)) uint64_t target(uint64_t a, uint64_t b);
int main(void) {
    unsigned long long a, b;
    while (scanf("%llu %llu", &a, &b) == 2)
        printf("%llu\n", (unsigned long long)target(a, b));
    return 0;
}
'''

BIN_OPS = ["+", "-", "*", "^", "&", "|"]


@dataclass
class Challenge:
    id: str
    level: int
    opt: str
    stripped: bool
    source: str          # full C source (ground truth, hidden from Seeker)
    target_src: str      # just the target function
    binary: str          # path to compiled binary (what the Seeker sees)
    clean_src: str | None = None  # de-obfuscated equivalent (L5), the ideal recovery target


def full_source(target_src: str) -> str:
    return "#include <stdint.h>\n" + HARNESS + "\n" + target_src + "\n"


class Hider:
    def __init__(self, seed: int = 0, workdir: str | None = None):
        self.rng = random.Random(seed)
        self.workdir = workdir or tempfile.mkdtemp(prefix="fakkak_")
        self.counter = 0

    # ---------- expression generation ----------
    def _const(self) -> str:
        r = self.rng.random()
        if r < 0.5:
            return f"{self.rng.randint(1, 255)}ULL"
        if r < 0.8:
            return f"0x{self.rng.getrandbits(16):x}ULL"
        return f"0x{self.rng.getrandbits(48):x}ULL"

    def _leaf(self, vars_=("a", "b")) -> str:
        return self.rng.choice(list(vars_)) if self.rng.random() < 0.7 else self._const()

    def _expr(self, depth: int, allow_div: bool, vars_=("a", "b")) -> str:
        if depth <= 0:
            return self._leaf(vars_)
        r = self.rng.random()
        if r < 0.12:
            k = self.rng.randint(1, 31)
            return f"({self._expr(depth - 1, allow_div, vars_)} {self.rng.choice(['<<', '>>'])} {k})"
        if r < 0.18:
            return f"(~{self._expr(depth - 1, allow_div, vars_)})"
        if allow_div and r < 0.26:
            c = self.rng.choice([3, 5, 7, 10, 13, 100, 1000])
            return f"({self._expr(depth - 1, allow_div, vars_)} {self.rng.choice(['/', '%'])} {c}ULL)"
        op = self.rng.choice(BIN_OPS)
        return f"({self._expr(depth - 1, allow_div, vars_)} {op} {self._expr(depth - 1, allow_div, vars_)})"

    # ---------- obfuscation (semantics-preserving) ----------
    def _mba(self, x: str, y: str, op: str) -> str:
        if op == "+":
            return f"((({x}) ^ ({y})) + 2ULL * (({x}) & ({y})))"
        if op == "-":
            return f"((({x}) ^ ({y})) - 2ULL * ((~({x})) & ({y})))"
        if op == "^":
            return f"((({x}) | ({y})) - (({x}) & ({y})))"
        if op == "|":
            return f"((({x}) ^ ({y})) + (({x}) & ({y})))"
        return f"(({x}) {op} ({y}))"

    def _obf_expr(self, depth: int) -> str:
        return self._obf_pair(depth)[0]

    def _obf_pair(self, depth: int) -> tuple[str, str]:
        """(obfuscated, clean) forms of the same random expression; same rng draws as before."""
        if depth <= 0:
            leaf = self._leaf()
            return leaf, leaf
        op = self.rng.choice(BIN_OPS)
        lo, lc = self._obf_pair(depth - 1)
        ro, rc = self._obf_pair(depth - 1)
        return self._mba(lo, ro, op), f"({lc} {op} {rc})"

    # ---------- program families ----------
    def _gen_target(self, level: Level) -> str:
        fam = level.family
        if fam == "linear":
            c1, c2, c3 = (self.rng.randint(1, 99) for _ in range(3))
            body = f"    return a * {c1}ULL + b * {c2}ULL + {c3}ULL;"
        elif fam == "expr" and level.obfuscate:
            e, clean = self._obf_pair(level.depth)
            self._clean = "uint64_t target(uint64_t a, uint64_t b) {\n    return " + clean + ";\n}"
            # opaque predicate: x*(x+1) is always even
            body = (f"    uint64_t t = a * (a + 1ULL);\n"
                    f"    if ((t & 1ULL) == 0ULL)\n        return {e};\n"
                    f"    return a ^ b ^ 0xdeadULL;")
        elif fam == "expr":
            body = f"    return {self._expr(level.depth, level.depth >= 3)};"
        elif fam == "branch":
            cmp = self.rng.choice(["<", ">", "==", "!=", "<=", ">="])
            body = (f"    if ({self._expr(1, False)} {cmp} {self._expr(1, False)})\n"
                    f"        return {self._expr(level.depth, False)};\n"
                    f"    return {self._expr(level.depth, False)};")
        elif fam == "loop":
            body = (f"    uint64_t acc = {self._expr(1, False)};\n"
                    f"    for (uint64_t i = 0; i < (b & {self.rng.choice([7, 15, 31])}ULL); i++)\n"
                    f"        acc = (acc {self.rng.choice(['+', '^', '*', '-'])} {self._expr(2, False, vars_=('acc', 'i', 'a'))});\n"
                    f"    return acc;")
        elif fam == "table":
            vals = ", ".join(f"0x{self.rng.getrandbits(32):x}ULL" for _ in range(16))
            return (f"static const uint64_t T[16] = {{{vals}}};\n"
                    "uint64_t target(uint64_t a, uint64_t b) {\n"
                    f"    return T[{self._expr(1, False)} & 15ULL] {self.rng.choice(['+', '^', '-'])} {self._expr(level.depth, False)};\n}}")
        else:
            raise ValueError(fam)
        return "uint64_t target(uint64_t a, uint64_t b) {\n" + body + "\n}"

    def make(self, level: Level, max_tries: int = 20) -> Challenge:
        """Generate + compile, retrying until the binary really has the level's feature
        (e.g. the loop survived optimisation) so levels are not trivially folded away."""
        for _ in range(max_tries):
            ch = self._make_once(level)
            if has_feature(ch.binary, level.family):
                return ch
        return ch

    def _make_once(self, level: Level) -> Challenge:
        self.counter += 1
        cid = f"L{level.index}_{self.counter:04d}"
        opt = self.rng.choice(level.opts)
        self._clean = None
        tsrc = self._gen_target(level)
        src = full_source(tsrc)
        d = os.path.join(self.workdir, cid)
        os.makedirs(d, exist_ok=True)
        cpath = os.path.join(d, "hidden.c")
        bpath = os.path.join(d, "challenge.bin")
        with open(cpath, "w") as f:
            f.write(src)
        compile_c(cpath, bpath, opt)
        if level.strip:
            subprocess.run([toolchain.get().strip, "-s", bpath], check=True)
        return Challenge(cid, level.index, opt, level.strip, src, tsrc, bpath, self._clean)


def compile_c(cpath: str, out: str, opt: str = "-O0", timeout: int = 60) -> None:
    r = subprocess.run([toolchain.get().cc, opt, "-w", "-o", out, cpath], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed: {r.stderr[:2000]}")


def has_feature(binary: str, family: str) -> bool:
    from .binary import Binary
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM
    try:
        insns = Binary(binary).target_func().insns
    except Exception:  # noqa: BLE001
        return False
    if family == "loop":
        return any(i.mnemonic.startswith("j") and i.operands and i.operands[0].type == X86_OP_IMM
                   and i.operands[0].imm <= i.address for i in insns)
    if family == "table":
        return any(op.type == X86_OP_MEM and op.mem.index != 0 for i in insns for op in i.operands)
    if family == "branch":
        return any(i.mnemonic.startswith(("j", "cmov", "set")) and i.mnemonic != "jmp" for i in insns)
    return True
