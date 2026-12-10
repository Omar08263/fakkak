"""Invention A: proof-carrying claims.

`verify` checks recovered C against the original machine code and returns a tier:
    smt_proven   - angr + z3 proved rax_original == rax_recovered for ALL inputs
                   (small leaf functions: integer args, no loops, no calls; bounded paths)
    test_proven  - differential execution agreed on N/N generated inputs
    refuted      - a concrete, replayable counterexample input exists
    unverifiable - could not be checked (compile error, unsupported libc call, ...) + why

A `Claim` is an Arabic statement + the addresses it rests on + an executable check.
Reports mark each claim ✅ مُثبت / ❌ مرفوض / ⚠️ غير مُتحقق.
"""
from __future__ import annotations

import random
import string
from dataclasses import dataclass, field
from typing import Callable

from ..judge import EDGE, gen_inputs
from .elfinfo import ElfInfo, FuncInfo
from .emu import EmuError, Emulator, RET_MASK, Unsupported, parse_sig
from .harness import CompileError, RecoveredFunction

M64 = (1 << 64) - 1
ICON = {"proven": "✅ مُثبت", "refuted": "❌ مرفوض", "unverifiable": "⚠️ غير مُتحقق"}
TIER_AR = {"smt_proven": "مُثبت رياضياً (SMT) لكل المدخلات", "test_proven": "مُثبت بالاختبار التفاضلي",
           "refuted": "مرفوض بمثال مضاد", "unverifiable": "غير مُتحقق"}


# ---------------- inputs ----------------
def gen_args(sig: str, n: int, seed: int, strings: list | None = None) -> list:
    """Argument tuples for a signature (judge-style: edge cases + random, deterministic)."""
    _, types = parse_sig(sig)
    rng = random.Random(seed)
    ints = [x for p in gen_inputs(n, seed) for x in p]
    strings = [s for s in (strings or []) if len(s) < 200]
    out = []
    for k in range(n):
        args = []
        for j, t in enumerate(types):
            if t == "u64":
                args.append(ints[(k * len(types) + j) % len(ints)] if k % 3 else rng.choice(EDGE + list(range(-8, 65))) & M64)
            elif t == "str":
                r = rng.random()
                if strings and r < 0.35:
                    s = rng.choice(strings)
                    if rng.random() < 0.5 and s:   # mutate one char
                        i = rng.randrange(len(s))
                        s = s[:i] + rng.choice(string.printable[:94]) + s[i + 1:]
                    args.append(s)
                elif r < 0.45:
                    args.append(rng.choice(["", "A", "0", "aaaa", "\x7f", "123456789"]))
                else:
                    args.append("".join(rng.choice(string.printable[:94]) for _ in range(rng.randint(0, 24))))
            elif t == "buf":
                ln = rng.choice([0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 64]) if rng.random() < 0.5 else rng.randint(0, 100)
                args.append(bytes(rng.getrandbits(8) for _ in range(ln)))
        out.append(tuple(args))
    return out


def fmt_args(args) -> str:
    def one(a):
        if isinstance(a, int):
            return str(a) if a < (1 << 63) else f"{a} (= {a - (1 << 64)})"
        if isinstance(a, bytes):
            return "bytes.fromhex('" + a.hex() + "')"
        return repr(a)
    return "(" + ", ".join(one(a) for a in args) + ")"


# ---------------- differential test tier ----------------
def differential(path: str, addr: int, c_src: str, name: str, sig: str, n: int = 256, seed: int = 12345,
                 info: ElfInfo | None = None, emu: Emulator | None = None) -> dict:
    info = info or ElfInfo(path)
    emu = emu or Emulator(path, info)
    try:
        rec = RecoveredFunction(c_src, name, sig)
    except CompileError as e:
        return {"tier": "unverifiable", "passed": 0, "total": 0,
                "reason_ar": "الكود المسترجع لم يُترجم", "reason_en": f"compile error: {e}"}
    except KeyError:
        return {"tier": "unverifiable", "passed": 0, "total": 0,
                "reason_ar": f"الكود لا يعرّف دالة باسم {name}", "reason_en": "function not defined"}
    passed, total = 0, 0
    for args in gen_args(sig, n, seed, [s["text"] for s in info.strings()]):
        try:
            want = emu.call(addr, list(args), sig).ret
        except Unsupported as e:
            return {"tier": "unverifiable", "passed": passed, "total": total,
                    "reason_ar": f"الدالة الأصلية بتستدعي مكتبة المحاكي لا يدعمها: {e}", "reason_en": str(e)}
        except EmuError as e:
            return {"tier": "unverifiable", "passed": passed, "total": total,
                    "reason_ar": f"تعذّر تشغيل الأصل على المدخل {fmt_args(args)}: {e}", "reason_en": str(e)}
        try:
            got = rec(*args).ret
        except EmuError as e:
            got = f"crash: {e}"
        total += 1
        if want == got:
            passed += 1
        else:
            return {"tier": "refuted", "passed": passed, "total": total,
                    "counterexample": {"input": fmt_args(args), "expected": want, "got": got},
                    "reason_ar": f"مثال مضاد: {name}{fmt_args(args)} الأصل يرجّع {want} والمسترجع يرجّع {got}",
                    "reason_en": f"{name}{fmt_args(args)}: original={want} recovered={got}"}
    return {"tier": "test_proven", "passed": passed, "total": total,
            "reason_ar": f"تطابق على {passed}/{total} مدخل مولَّد (حالات حدّية + عشوائية)",
            "reason_en": f"{passed}/{total} differential tests agree"}


# ---------------- SMT tier (angr + z3), optional ----------------
def smt_available() -> bool:
    try:
        import angr  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _angr_paths(path: str, addr: int, nargs: int, syms, max_paths: int):
    import angr
    import logging
    logging.getLogger("angr").setLevel(logging.ERROR)
    logging.getLogger("cle").setLevel(logging.ERROR)
    logging.getLogger("pyvex").setLevel(logging.ERROR)
    proj = angr.Project(path, auto_load_libs=False, main_opts={"base_addr": 0x400000} if ElfInfo(path).pie else {})
    base = 0x400000 if ElfInfo(path).pie else 0
    st = proj.factory.call_state(base + addr, *syms[:nargs], ret_addr=0xDEAD0000,
                                 add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                                              angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS})
    sm = proj.factory.simulation_manager(st)
    steps = 0
    while sm.active and steps < 400:
        sm.step()
        sm.move("active", "done", lambda s: s.addr == 0xDEAD0000)
        steps += 1
        if len(sm.active) + len(getattr(sm, "done", [])) > max_paths:
            return None
    if sm.active or sm.errored:
        return None
    return [(s.solver.constraints, s.regs.rax) for s in sm.done]


def smt_check(path: str, addr: int, rec_path: str, rec_addr: int, sig: str, info: ElfInfo,
              max_paths: int = 64, timeout_ms: int = 20000) -> dict | None:
    """Bounded equivalence proof. None = not applicable / gave up (fall back to tests)."""
    ret, types = parse_sig(sig)
    if any(t != "u64" for t in types) or ret == "void":
        return None
    f = info.resolve(addr)
    insns = info.func_insns(f)
    if info.back_edges(insns) or any(i.mnemonic == "call" for i in insns) or len(insns) > 200:
        return None
    if not smt_available():
        return None
    try:
        import claripy
    except ImportError:
        from angr import claripy  # type: ignore
    syms = [claripy.BVS(f"arg{i}", 64) for i in range(6)]
    try:
        p1 = _angr_paths(path, addr, len(types), syms, max_paths)
        p2 = _angr_paths(rec_path, rec_addr, len(types), syms, max_paths)
    except Exception:  # noqa: BLE001
        return None
    if not p1 or not p2:
        return None
    bits = {"u64": 64, "u32": 32, "u8": 8}[ret]
    for c1, r1 in p1:
        for c2, r2 in p2:
            s = claripy.Solver(timeout=timeout_ms)
            s.add(c1); s.add(c2)
            s.add(r1[bits - 1:0] != r2[bits - 1:0])
            try:
                if s.satisfiable():
                    model = tuple(s.eval(x, 1)[0] for x in syms[:len(types)])
                    return {"tier": "refuted", "counterexample": {"input": fmt_args(model)},
                            "reason_ar": f"محلل SMT وجد مدخلاً يختلف فيه الاثنان: {fmt_args(model)}",
                            "reason_en": f"SMT counterexample {model}"}
            except Exception:  # noqa: BLE001  (solver timeout etc.)
                return None
    return {"tier": "smt_proven", "paths": (len(p1), len(p2)),
            "reason_ar": f"أثبت z3 التكافؤ لكل المدخلات ({len(p1)}×{len(p2)} مسار)",
            "reason_en": f"z3 proved equivalence over all inputs ({len(p1)}x{len(p2)} path pairs)"}


def verify(path: str, func: str | int, c_src: str, sig: str | None = None, name: str | None = None,
           n: int = 256, seed: int = 12345, smt: bool = True) -> dict:
    """Recovered C vs original binary function. Returns dict with `tier` + Arabic reason."""
    info = ElfInfo(path)
    f = info.resolve(func)
    sig = sig or info.guess_signature(f)
    import re
    if name is None:   # the defined function in c_src
        m = re.search(r"\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{", c_src)
        name = m.group(1) if m else f.name
    res = differential(path, f.addr, c_src, name, sig, n, seed, info)
    res.update({"function": f.name, "addr": hex(f.addr), "sig": sig})
    if res["tier"] == "test_proven" and smt:
        try:
            rec = RecoveredFunction(c_src, name, sig)
            s = smt_check(path, f.addr, rec.path, rec.addr, sig, info)
        except Exception:  # noqa: BLE001
            s = None
        if s and s["tier"] == "smt_proven":
            res.update(tier="smt_proven", smt=s["reason_en"],
                       reason_ar=s["reason_ar"] + "؛ و" + res["reason_ar"])
        elif s and s["tier"] == "refuted":
            res.update(s)
        else:
            res["smt"] = ("angr not installed" if not smt_available()
                          else "not applicable (loops/calls/pointers) or gave up within bounds")
    res["verdict_ar"] = TIER_AR[res["tier"]]
    return res


# ---------------- claims ----------------
@dataclass
class Claim:
    statement_ar: str
    addresses: list = field(default_factory=list)
    check: Callable | None = None       # () -> dict(tier=..., reason_ar=...)
    kind: str = "behavior"
    status: str = "unverifiable"        # proven | refuted | unverifiable
    tier: str = "unverifiable"
    evidence_ar: str = ""
    replay: str = ""                    # how to re-run the check

    def evaluate(self) -> "Claim":
        if self.check is None:
            self.status, self.evidence_ar = "unverifiable", "لا يوجد فحص تنفيذي لهذا الادعاء"
            return self
        try:
            r = self.check()
        except Exception as e:  # noqa: BLE001
            r = {"tier": "unverifiable", "reason_ar": f"فشل الفحص: {e}"}
        self.tier = r.get("tier", "unverifiable")
        self.status = {"smt_proven": "proven", "test_proven": "proven", "refuted": "refuted"}.get(self.tier, "unverifiable")
        self.evidence_ar = r.get("reason_ar", "")
        return self

    def to_dict(self):
        return {"statement_ar": self.statement_ar, "addresses": [hex(a) for a in self.addresses],
                "kind": self.kind, "status": self.status, "tier": self.tier, "evidence_ar": self.evidence_ar,
                "replay": self.replay}

    def markdown(self) -> str:
        addrs = ", ".join(f"`{a:#x}`" for a in self.addresses)
        s = f"- {ICON[self.status]} {self.statement_ar}"
        if addrs:
            s += f" (الدليل: {addrs})"
        if self.evidence_ar:
            s += f"\n  - {self.evidence_ar}"
        if self.replay:
            s += f"\n  - إعادة التشغيل: `{self.replay}`"
        return s
