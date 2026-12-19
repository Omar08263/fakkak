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
HARD_FAMILIES = ("switch", "nested", "recursion", "struct", "signed", "flatten")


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
        elif fam in HARD_FAMILIES:
            return getattr(self, "_gen_" + fam)(level)
        else:
            raise ValueError(fam)
        return "uint64_t target(uint64_t a, uint64_t b) {\n" + body + "\n}"

    # ---------- FakkakBench-Hard families (L7-L12) ----------
    # Only drawn by levels 7+, so levels 0-6 consume exactly the same rng stream as before.
    def _gen_switch(self, level: Level) -> str:
        n = self.rng.randint(6, 12)
        sel = self.rng.choice([f"(a & {(1 << n.bit_length()) - 1}ULL)", f"((a ^ b) % {n}ULL)",
                               f"((a >> {self.rng.randint(1, 20)}) % {n}ULL)", f"((a + b) % {n}ULL)"])
        lines = [f"    uint64_t r = {self._expr(1, False)};", f"    switch ({sel}) {{"]
        for k in range(n):
            if self.rng.random() < 0.15 and k:
                continue                                   # a hole -> default
            lines.append(f"    case {k}:")
            kind = self.rng.random()
            if kind < 0.45:
                lines.append(f"        return {self._expr(level.depth, False)};")
            elif kind < 0.8:
                lines.append(f"        r = r {self.rng.choice(['+', '^', '*', '-'])} {self._expr(level.depth, False)};")
                lines.append("        break;")
            else:                                          # fallthrough into the next case
                lines.append(f"        r {self.rng.choice(['+=', '^=', '|='])} {self._expr(1, False)};")
                lines.append("        /* fallthrough */")
        lines.append("    default:")
        lines.append(f"        r = r {self.rng.choice(['+', '^'])} {self._const()};")
        lines.append("    }")
        lines.append(f"    return r {self.rng.choice(['+', '^', '-'])} b;")
        return "uint64_t target(uint64_t a, uint64_t b) {\n" + "\n".join(lines) + "\n}"

    def _gen_nested(self, level: Level) -> str:
        n = self.rng.choice([4, 6, 8, 12, 16])
        op = lambda: self.rng.choice(['+', '^', '*', '-'])  # noqa: E731
        inner = self.rng.choice([f"{n}ULL", "i + 1ULL"])
        return ("uint64_t target(uint64_t a, uint64_t b) {\n"
                f"    uint64_t v[{n}];\n"
                f"    for (uint64_t i = 0; i < {n}ULL; i++)\n"
                f"        v[i] = {self._expr(2, False, vars_=('a', 'b', 'i'))};\n"
                f"    uint64_t acc = {self._expr(1, False)};\n"
                f"    for (uint64_t i = 0; i < (b & {self.rng.choice([3, 7, 15])}ULL); i++)\n"
                f"        for (uint64_t j = 0; j < {inner}; j++) {{\n"
                f"            acc = acc {op()} (v[j % {n}ULL] {op()} {self._expr(1, False, vars_=('i', 'j', 'a'))});\n"
                f"            v[(i + j) % {n}ULL] {self.rng.choice(['^=', '+='])} acc {self.rng.choice(['>>', '<<'])} {self.rng.randint(1, 13)};\n"
                "        }\n"
                f"    return acc {op()} v[a % {n}ULL];\n}}")

    def _gen_recursion(self, level: Level) -> str:
        kind = self.rng.choice(["fib", "gcd", "ack", "pow", "digits"])
        c = self.rng.randint(1, 99)
        mix = f"{self.rng.choice(['+', '^', '-'])} {self._expr(1, False)}"
        if kind == "fib":
            helper = ("static uint64_t rec(uint64_t n, uint64_t k) {\n"
                      f"    if (n < 2ULL) return n + k;\n"
                      f"    return rec(n - 1ULL, k) {self.rng.choice(['+', '^', '-'])} "
                      f"rec(n - 2ULL, k {self.rng.choice(['+', '^', '*'])} {c}ULL);\n}}")
            call = f"rec(a & {self.rng.choice([7, 15])}ULL, b)"
        elif kind == "gcd":
            helper = ("static uint64_t rec(uint64_t x, uint64_t y) {\n"
                      "    if (y == 0ULL) return x;\n    return rec(y, x % y);\n}")
            call = f"rec(a {self.rng.choice(['+', '^', '|'])} {c}ULL, b | 1ULL)"
        elif kind == "ack":
            helper = ("static uint64_t rec(uint64_t m, uint64_t n) {\n"
                      "    if (m == 0ULL) return n + 1ULL;\n"
                      "    if (n == 0ULL) return rec(m - 1ULL, 1ULL);\n"
                      "    return rec(m - 1ULL, rec(m, n - 1ULL));\n}")
            call = f"(rec(a % 3ULL, b & 7ULL) * {c}ULL)"
        elif kind == "pow":
            helper = ("static uint64_t rec(uint64_t x, uint64_t e) {\n"
                      "    if (e == 0ULL) return 1ULL;\n"
                      "    uint64_t h = rec(x, e >> 1);\n    h = h * h;\n"
                      f"    return (e & 1ULL) ? h * x : h {self.rng.choice(['+', '^'])} {self.rng.randint(0, 9)}ULL;\n}}")
            call = f"rec(a {self.rng.choice(['+', '^'])} {c}ULL, b & 63ULL)"
        else:
            base = self.rng.choice([10, 7, 16])
            helper = ("static uint64_t rec(uint64_t n, uint64_t acc) {\n"
                      f"    if (n < {base}ULL) return acc + n;\n"
                      f"    return rec(n / {base}ULL, acc {self.rng.choice(['+', '^', '*'])} (n % {base}ULL) + {c}ULL);\n}}")
            call = f"rec(a, b & 255ULL)"
        return (helper + "\nuint64_t target(uint64_t a, uint64_t b) {\n"
                f"    return {call} {mix};\n}}")

    def _gen_struct(self, level: Level) -> str:
        n = self.rng.choice([8, 12, 16])
        o = lambda: self.rng.choice(['+', '^', '-'])  # noqa: E731
        fields = ("struct S {\n    uint64_t x;\n    uint32_t y;\n    uint16_t z;\n    uint8_t tag;\n"
                  f"    uint8_t buf[{n}];\n    uint64_t w;\n}};")
        body_read = self.rng.choice([
            f"        acc = acc {o()} (uint64_t)p->buf[i % {n}ULL] * p->y;",
            f"        acc = (acc << 1) {o()} (p->buf[(i + p->tag) % {n}ULL] ^ p->z);",
            f"        acc = acc * 31ULL {o()} p->buf[i % {n}ULL] {o()} (p->x >> (i & 7ULL));",
        ])
        helper = (fields + "\n__attribute__((noipa)) static uint64_t process(struct S *p, uint64_t len) {\n"
                  f"    uint64_t acc = p->x {o()} p->tag;\n"
                  f"    for (uint64_t i = 0; i < (len & 15ULL); i++)\n{body_read}\n"
                  f"    p->w = acc {o()} p->z;\n"
                  f"    p->buf[len % {n}ULL] = (uint8_t)acc;\n"
                  f"    return acc {o()} p->y;\n}}")
        return (helper + "\nuint64_t target(uint64_t a, uint64_t b) {\n    struct S s;\n"
                f"    s.x = {self._expr(1, False)};\n"
                f"    s.y = (uint32_t)({self._expr(1, False)});\n"
                f"    s.z = (uint16_t)(a >> {self.rng.randint(1, 40)});\n"
                f"    s.tag = (uint8_t)b;\n"
                f"    for (int k = 0; k < {n}; k++)\n"
                f"        s.buf[k] = (uint8_t)((a >> (k * 3)) ^ (uint64_t)k * {self.rng.randint(1, 255)}ULL);\n"
                f"    s.w = {self._const()};\n"
                f"    uint64_t r = process(&s, b);\n"
                f"    return r {o()} s.w {o()} s.buf[{self.rng.randint(0, n - 1)}];\n}}")

    def _gen_signed(self, level: Level) -> str:
        # Only UB-free signed ops: division/modulo by a constant other than -1, >> (gcc: arithmetic),
        # comparisons, and products of 32-bit values that cannot overflow int64.
        sdiv = lambda: self.rng.choice([3, 5, 6, 7, 9, 10, 12, 25, 100, 1000, -3, -7, -10, 1 << 20])  # noqa: E731
        udiv = lambda: self.rng.choice([3, 7, 10, 11, 60, 1000, 3600, 86400])  # noqa: E731
        lines = ["    int64_t sa = (int64_t)(" + self._expr(1, False) + ");",
                 "    int64_t sb = (int64_t)b;",
                 "    int32_t h = (int32_t)(a >> 32);",
                 f"    uint64_t r = {self._const()};"]
        menu = [
            lambda: f"    r += (uint64_t)(sa / {sdiv()}LL);",
            lambda: f"    r ^= (uint64_t)(sb % {sdiv()}LL);",
            lambda: f"    r -= (uint64_t)(sa >> {self.rng.randint(1, 62)});",
            lambda: f"    r += a / {udiv()}ULL;",
            lambda: f"    r ^= b % {udiv()}ULL;",
            lambda: f"    r += (uint64_t)((int64_t)h * {self.rng.randint(-50000, 50000)}LL);",
            lambda: f"    r = (sa < sb) ? r * {self.rng.randint(2, 9)}ULL : r {self.rng.choice(['+', '^'])} (uint64_t)(h / {sdiv()});",
            lambda: f"    r ^= ((uint64_t)sa > b) ? (uint64_t)(int64_t)(int32_t)r : r >> {self.rng.randint(1, 31)};",
            lambda: f"    r += (uint64_t)((int64_t)(int32_t)b / {sdiv()}LL);",
        ]
        hard = [   # what real 64-bit code also does: 128-bit products, runtime division, bit scans
            lambda: f"    r += (uint64_t)(((__int128)sa * (int64_t)(b | 1ULL)) >> {self.rng.randint(3, 70)});",
            lambda: f"    r ^= (uint64_t)(((unsigned __int128)a * {self._const()}) >> {self.rng.randint(1, 63)});",
            lambda: f"    r += (uint64_t)(sa / ((int64_t)(b & {self.rng.choice(['0xffULL', '0xffffULL', '0xfffffULL'])}) + 1LL));",
            lambda: f"    r -= (uint64_t)(sb % ((int64_t)(a & 0xfffULL) + {self.rng.randint(1, 9)}LL));",
            lambda: f"    r += (uint64_t)__builtin_clzll(a | 1ULL) * {self.rng.randint(1, 999)}ULL;",
            lambda: f"    r ^= (uint64_t)__builtin_ctzll(b | 0x8000000000000000ULL) << {self.rng.randint(1, 40)};",
        ]
        picks = [(f, 0) for f in self.rng.sample(menu, self.rng.randint(2, 4))] + \
                [(f, 1) for f in self.rng.sample(hard, self.rng.randint(1, 2))]
        self.rng.shuffle(picks)
        for f, _ in picks:
            lines.append(f())
        lines.append("    return r;")
        return "uint64_t target(uint64_t a, uint64_t b) {\n" + "\n".join(lines) + "\n}"

    def _gen_flatten(self, level: Level) -> str:
        """An L3/L4-style function (loop, then if/else) rewritten as a flattened state machine,
        the way OLLVM/Tigress flatten code. The dispatcher is either a dense switch (jump table)
        or a computed-goto table (GNU C `goto *`), and every transition goes through an opaque
        zero (a*(a+1) is always even) so gcc cannot thread the dispatcher away."""
        names = ["init", "cond", "body", "inc", "after", "t", "f", "end"]
        vals = list(range(len(names)))
        self.rng.shuffle(vals)
        S = dict(zip(names, vals))
        cmp = self.rng.choice(["<", ">", "==", "!=", "<=", ">="])
        nx = lambda nm: f"st = {S[nm]}U ^ op;"  # noqa: E731
        cases = {
            "init": [f"acc = {self._expr(1, False)};", f"n = b & {self.rng.choice([7, 15])}ULL;", "i = 0;", nx("cond")],
            "cond": [f"st = (i < n) ? ({S['body']}U ^ op) : ({S['after']}U ^ op);"],
            "body": [f"acc = acc {self.rng.choice(['+', '^', '*', '-'])} {self._expr(2, False, vars_=('acc', 'i', 'a'))};",
                     nx("inc")],
            "inc": ["i++;", nx("cond")],
            "after": [f"if ({self._expr(1, False, vars_=('acc', 'a', 'b'))} {cmp} {self._expr(1, False, vars_=('acc', 'a', 'b'))})",
                      "    " + nx("t"), "else", "    " + nx("f")],
            "t": [f"acc = {self._expr(level.depth, False, vars_=('acc', 'a', 'b'))};", nx("end")],
            "f": [f"acc = {self._expr(level.depth, False, vars_=('acc', 'a', 'b'))};", nx("end")],
            "end": ["return acc;"],
        }
        order = names[:]
        self.rng.shuffle(order)
        head = ["uint64_t target(uint64_t a, uint64_t b) {",
                "    uint64_t acc = 0, i = 0, n = 0;",
                "    uint32_t op = (uint32_t)((a * (a + 1ULL)) & 1ULL);   /* always 0 */",
                f"    uint32_t st = {S['init']}U ^ op;"]
        if self.rng.random() < 0.5:     # dense switch dispatcher -> jump table
            lines = head + ["    for (;;) {", "        switch (st) {"]
            for nm in order:
                lines.append(f"        case {S[nm]}U:")
                lines += [f"            {x}" for x in cases[nm]]
                if nm != "end":
                    lines.append("            break;")
            lines += ["        default:", "            return acc ^ 0xdeadULL;", "        }", "    }", "}"]
        else:                           # computed-goto dispatcher (threaded code)
            tbl = ", ".join(f"&&s_{nm}" for nm in sorted(names, key=lambda x: S[x]))
            lines = head + [f"    static void *const disp[{len(names)}] = {{{tbl}}};",
                            "dispatch:", "    goto *disp[st & 7U];"]
            for nm in order:
                lines.append(f"s_{nm}:")
                lines += [f"    {x}" for x in cases[nm]]
                if nm != "end":
                    lines.append("    goto dispatch;")
            lines.append("}")
        return "\n".join(lines)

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
    if family == "switch":      # an indirect jump through a table
        return any(i.mnemonic in ("jmp", "notrack jmp") and i.operands and i.operands[0].type != X86_OP_IMM
                   for i in insns)
    if family == "flatten":     # the dispatcher is an indirect jump (jump table / computed goto)
        return any(i.mnemonic in ("jmp", "notrack jmp") and i.operands and i.operands[0].type != X86_OP_IMM
                   for i in insns)
    if family == "nested":      # a real loop survived (back edge)
        return any(i.mnemonic.startswith("j") and i.operands and i.operands[0].type == X86_OP_IMM
                   and i.operands[0].imm <= i.address for i in insns)
    if family in ("recursion", "struct"):  # a direct call to another function in .text (helper kept)
        b = Binary(binary)
        return any(i.mnemonic == "call" and i.operands and i.operands[0].type == X86_OP_IMM
                   and b.text_lo <= i.operands[0].imm < b.text_hi for i in insns)
    if family == "signed":      # constant division became magic-number multiplication / wide multiply
        return any(i.mnemonic in ("imul", "mul", "mulx") for i in insns)
    if family == "branch":
        return any(i.mnemonic.startswith(("j", "cmov", "set")) and i.mnemonic != "jmp" for i in insns)
    return True
