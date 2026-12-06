"""Seekers: recover `target` as C from the binary alone.

- LifterSeeker: deterministic symbolic lifter (no LLM). The v0 baseline.
- LLMSeeker: gives the disassembly to an LLM, then refines with counterexamples it
  finds itself by running the binary (dynamic analysis is fair game: the Seeker may
  execute the challenge, it just never sees the source or the Judge's tests).
- HybridSeeker: lifter first, LLM when the lifter gives up.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass

from .binary import Binary
from .lifter import LiftError, Lifter
from . import llm

SIG = "uint64_t target(uint64_t a, uint64_t b)"


@dataclass
class Attempt:
    source: str | None
    seeker: str
    note: str = ""


class Seeker:
    name = "base"

    def solve(self, binary_path: str) -> Attempt:
        raise NotImplementedError


class LifterSeeker(Seeker):
    name = "lifter"

    def solve(self, binary_path: str) -> Attempt:
        try:
            return Attempt(Lifter(Binary(binary_path)).lift(), self.name)
        except LiftError as e:
            return Attempt(None, self.name, f"gave up: {e}")
        except Exception as e:  # noqa: BLE001
            return Attempt(None, self.name, f"error: {e}")


PROMPT = """You are an expert reverse engineer. Below is x86-64 assembly (System V ABI) of a
function compiled from C. Its signature is:
    {sig}
(a in rdi, b in rsi, result in rax; all arithmetic is unsigned 64-bit).
Write an equivalent C function with exactly that signature. Use only <stdint.h> types.
Return ONLY the function in one ```c code block.
{extra}
Assembly:
{asm}
"""


def seeker_view(binary_path: str) -> str:
    """Everything a Seeker may see: the target's disassembly plus the data it reads."""
    bn = Binary(binary_path)
    fn = bn.target_func()
    asm = fn.text()
    data = bn.data_dump(fn)
    if data:
        asm += "\n\nData referenced via rip-relative addresses (little-endian uint64 words):\n" + data
    return asm


def extract_c(text: str) -> str | None:
    m = re.search(r"```(?:c|C)?\s*\n(.*?)```", text, re.S)
    code = m.group(1) if m else text
    return code.strip() if "target" in code else None


class LLMSeeker(Seeker):
    name = "llm"

    def __init__(self, rounds: int = 3, probes: int = 64, spec: str | None = None):
        self.rounds, self.probes, self.spec = rounds, probes, spec

    def solve(self, binary_path: str) -> Attempt:
        from .judge import Judge, run_binary   # local import to avoid a cycle
        try:
            asm = seeker_view(binary_path)
        except Exception as e:  # noqa: BLE001
            return Attempt(None, self.name, f"disasm failed: {e}")
        rng = random.Random(binary_path)
        probes = [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(self.probes)] + \
                 [(0, 0), (1, 2), (2 ** 64 - 1, 5), (5, 2 ** 64 - 1)]
        extra, last = "", None
        for _ in range(self.rounds):
            try:
                out = llm.complete(PROMPT.format(sig=SIG, asm=asm, extra=extra), self.spec)
            except llm.LLMUnavailable as e:
                return Attempt(None, self.name, f"llm unavailable: {e}")
            except Exception as e:  # noqa: BLE001
                return Attempt(last, self.name, f"llm error: {e}")
            code = extract_c(out)
            if not code:
                extra = "Your previous answer had no C function. Answer with the code block only."
                continue
            last = code
            # self-check against the binary on the Seeker's own probes (CEGIS-style)
            try:
                b = Judge().build(code)
                want, got = run_binary(binary_path, probes), run_binary(b, probes)
            except Exception as e:  # noqa: BLE001
                extra = f"Your previous attempt did not compile:\n{str(e)[:800]}"
                continue
            bad = [(p, w, g) for p, w, g in zip(probes, want, got) if w != g]
            if not bad:
                return Attempt(code, self.name, "self-checked")
            (a, bb), w, g = bad[0]
            extra = (f"Your previous attempt was wrong: target({a}ULL, {bb}ULL) should be {w} "
                     f"but yours returned {g}. Previous attempt:\n```c\n{code}\n```")
        return Attempt(last, self.name, "out of rounds")


class HybridSeeker(Seeker):
    name = "hybrid"

    def __init__(self, **kw):
        self.lifter, self.llm = LifterSeeker(), LLMSeeker(**kw)

    def solve(self, binary_path: str) -> Attempt:
        a = self.lifter.solve(binary_path)
        if a.source:
            a.seeker = self.name + "/lifter"
            return a
        b = self.llm.solve(binary_path)
        b.seeker = self.name + "/llm"
        b.note = f"lifter: {a.note}; llm: {b.note}"
        return b


def make_seeker(name: str) -> Seeker:
    return {"lifter": LifterSeeker, "llm": LLMSeeker, "hybrid": HybridSeeker}[name]()
