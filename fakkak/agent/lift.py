"""Lift any function (not just the arena's `target`) to C, reusing fakkak.lifter.

The symbolic lifter handles straight-line code and forward branches; it gives up
(LiftError) on loops, calls and symbolic pointer dereferences. When FAKKAK_LLM is set,
`lift_function(..., use_llm=True)` falls back to the pluggable LLM backend (Gemini free
tier, a local Ollama model, or the Fakkak fine-tuned model behind an OpenAI-compatible
server) and self-repairs with counterexamples found by executing the original.
"""
from __future__ import annotations

import os
import random
import re

from ..binary import Binary
from ..lifter import E, LiftError, Lifter, SP, State
from .elfinfo import ElfInfo, FuncInfo, disasm_lines
from .harness import c_prototype

PARAMS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]


class FuncLifter(Lifter):
    def __init__(self, path: str, info: ElfInfo, func: FuncInfo, sig: str, name: str):
        super().__init__(Binary(path))
        self.info, self.func, self.sig, self.name = info, func, sig, name

    def lift(self) -> str:
        for ins in self.info.func_insns(self.func):
            self.cache.setdefault(ins.address, ins)
        from .emu import parse_sig
        _, args = parse_sig(self.sig)
        if any(a in ("str", "buf") for a in args):
            raise LiftError("pointer parameters are not supported by the symbolic lifter")
        st = State(regs={"rsp": SP(0)})
        for i, r in enumerate(PARAMS[:len(args)]):
            st.regs[r] = E("abcdef"[i])
        for r in ("rbp", "rbx", "r12", "r13", "r14", "r15"):
            st.regs[r] = E.c(0)
        st.mem[0] = (E.c(0xDEAD0000), 8)
        body = []
        self.run(self.func.addr, st, body, "    ")
        if not body or not body[-1].startswith("    return"):
            body.append("    return 0; /* unreachable */")
        return c_prototype(self.name, self.sig) + " {\n" + "\n".join(body) + "\n}"


LLM_PROMPT = """You are an expert reverse engineer. Below is x86-64 assembly (System V ABI) of one
function. Write an equivalent C function with EXACTLY this prototype:
    {proto}
Use only <stdint.h>, <string.h>, <ctype.h>. Return ONLY the function in one ```c code block.
{extra}
Assembly:
{asm}
"""


def lift_function(path: str, info: ElfInfo, func: FuncInfo, sig: str, name: str | None = None,
                  use_llm: bool | None = None, rounds: int = 3) -> dict:
    """Returns {source, method, note}. source is None when nothing could be recovered."""
    name = name or func.name
    try:
        return {"source": FuncLifter(path, info, func, sig, name).lift(), "method": "lifter", "note": ""}
    except LiftError as e:
        note = f"lifter: {e}"
    except Exception as e:  # noqa: BLE001
        note = f"lifter error: {e}"
    if use_llm is None:
        use_llm = bool(os.environ.get("FAKKAK_LLM"))
    if not use_llm:
        return {"source": None, "method": "none", "note": note}
    from .. import llm
    from ..seeker import extract_c
    from .verify import differential
    asm = "\n".join(disasm_lines(info, info.func_insns(func)))
    extra, last = "", None
    for _ in range(rounds):
        try:
            out = llm.complete(LLM_PROMPT.format(proto=c_prototype(name, sig), asm=asm, extra=extra))
        except Exception as e:  # noqa: BLE001
            return {"source": last, "method": "llm", "note": f"{note}; llm: {e}"}
        m = re.search(r"```(?:c|C)?\s*\n(.*?)```", out, re.S)
        code = (m.group(1) if m else out).strip()
        if name not in code:
            extra = "Your previous answer had no function with that name."
            continue
        last = code
        v = differential(path, func.addr, code, name, sig, n=48, seed=random.randrange(1 << 30), info=info)
        if v["tier"] == "test_proven":
            return {"source": code, "method": "llm", "note": note + "; llm: self-checked"}
        cex = v.get("counterexample")
        extra = (f"Previous attempt was wrong: {cex}. Previous attempt:\n```c\n{code}\n```" if cex
                 else f"Previous attempt failed: {v.get('reason_en', '')[:600]}")
    return {"source": last, "method": "llm", "note": note + "; llm: out of rounds"}
