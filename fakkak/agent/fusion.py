"""Fakkak Fusion, phase 1: many decompilers, one verifier, keep what is PROVEN.

`fuse(binary, func)` asks every available backend for a C recovery of one function:
    lifter  - Fakkak's own symbolic lifter (fakkak/agent/lift.py)
    angr    - angr's decompiler (CFGFast + Decompiler analysis)
    retdec  - RetDec v5 `retdec-decompiler`, when found on PATH or via $FAKKAK_RETDEC
              (prebuilt x86-64 binary; runs under qemu-user on non-x86 hosts)
Third-party output is wrapped so it has exactly the prototype Fakkak verifies against
(the candidate is renamed and called from a shim with casts), then each candidate goes
through `verify` (fakkak/agent/verify.py): differential execution in the Unicorn harness,
then a bounded angr+z3 equivalence proof when the function is loop/call-free.

Selection: smt_proven > test_proven > unverifiable; a refuted candidate is never chosen.
Final stage (phase 1b): if nothing is proven, refuted candidates are repaired from their
counterexamples (fakkak/agent/repair.py); a repaired variant must itself be proven.
Ties go to the backend order in BACKENDS, then to the shorter source.
A backend that crashes, times out, or is missing just contributes no candidate.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
from contextlib import contextmanager

from .elfinfo import ElfInfo, FuncInfo
from .harness import C_TYPES, c_prototype
from .emu import parse_sig

BACKENDS = ("lifter", "angr", "retdec")
RANK = {"smt_proven": 3, "test_proven": 2, "unverifiable": 1}   # refuted: never selectable
TIMEOUT = int(os.environ.get("FAKKAK_FUSION_TIMEOUT", "90"))

# types third-party decompilers emit that the harness prelude does not define
FUSION_PRELUDE = """#include <stdbool.h>
typedef __int128 int128_t;
typedef unsigned __int128 uint128_t;
typedef long double float80_t;
typedef double float64_t;
typedef float float32_t;
"""


# ---------------- selection (pure; unit-tested) ----------------
def select(cands: list) -> dict | None:
    """cands: [{backend, tier, source, ...}]. Best proven/unverifiable candidate, never refuted."""
    best, key_best = None, None
    for c in cands:
        if c.get("source") is None or c.get("tier") not in RANK:
            continue
        b = str(c.get("backend", "")).split("+")[0]
        # repaired candidates rank after every unmodified backend output at the same tier
        pri = (BACKENDS.index(b) if b in BACKENDS else len(BACKENDS)) + \
            (len(BACKENDS) + 1 if "+repair" in str(c.get("backend", "")) else 0)
        key = (RANK[c["tier"]], -pri, -len(c["source"]))
        if key_best is None or key > key_best:
            best, key_best = c, key
    return best


# ---------------- wrapping third-party output ----------------
def _split_params(s: str) -> list:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [p.strip() for p in out if p.strip() and p.strip() != "void"]


def _param_type(p: str) -> str:
    m = re.match(r"^(.*?)\b([A-Za-z_]\w*)\s*$", p)
    return (m.group(1).strip() if m and m.group(1).strip() else p) or "int64_t"


def wrap_candidate(code: str, func_name: str, name: str, sig: str) -> str:
    """Rename `func_name` in third-party C to a private symbol and add a shim with the exact
    prototype `name(sig)` that calls it. Missing params get 0; extra ones are dropped."""
    m = re.search(rf"(^|\n)([^\n;{{}}#]*?)\b{re.escape(func_name)}\s*\(([^)]*)\)\s*\{{", code)
    if not m:
        raise ValueError(f"no definition of {func_name} in candidate")
    ret_t = m.group(2).strip() or "int"
    ptypes = [_param_type(p) for p in _split_params(m.group(3))]
    inner = f"__fk_cand_{re.sub(r'[^A-Za-z0-9_]', '_', name)}"
    body = re.sub(rf"\b{re.escape(func_name)}\b", inner, code)
    body = "\n".join(l for l in body.splitlines() if not l.lstrip().startswith("#include"))
    ret, args = parse_sig(sig)
    actual = ["abcdef"[i] for i in range(len(args))]
    call_args = ", ".join(f"({t})(uintptr_t)({actual[i] if i < len(actual) else '0'})"
                          for i, t in enumerate(ptypes))
    call = f"{inner}({call_args})"
    if ret_t == "void":
        shim = f"{c_prototype(name, sig)} {{ {call}; return 0; }}" if ret != "void" else \
               f"{c_prototype(name, sig)} {{ {call}; }}"
    elif ret == "void":
        shim = f"{c_prototype(name, sig)} {{ {call}; }}"
    else:
        shim = f"{c_prototype(name, sig)} {{ return ({C_TYPES[ret]})(uintptr_t)({call}); }}"
    return FUSION_PRELUDE + body + "\n\n" + shim + "\n"


# ---------------- backends ----------------
class BackendTimeout(Exception):
    pass


@contextmanager
def _alarm(seconds: int):
    if not hasattr(signal, "SIGALRM"):
        yield; return
    def h(*_):
        raise BackendTimeout(f"timed out after {seconds}s")
    old = signal.signal(signal.SIGALRM, h)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def backend_lifter(path: str, info: ElfInfo, f: FuncInfo, sig: str, name: str) -> dict:
    from .lift import lift_function
    r = lift_function(path, info, f, sig, name, use_llm=False)
    return {"source": r["source"], "raw": r["source"], "note": r.get("note", "")}


_ANGR = {}


def _angr_project(path: str):
    if path not in _ANGR:
        import angr
        import logging
        for n in ("angr", "cle", "pyvex", "claripy", "ailment"):
            logging.getLogger(n).setLevel(logging.CRITICAL)
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        _ANGR.clear()                       # keep memory bounded (7GB box)
        _ANGR[path] = (proj, cfg)
    return _ANGR[path]


def backend_angr(path: str, info: ElfInfo, f: FuncInfo, sig: str, name: str) -> dict:
    proj, cfg = _angr_project(path)
    addr = f.addr + (proj.loader.main_object.mapped_base if info.pie else 0)
    fn = cfg.kb.functions.get(addr) or (cfg.kb.functions.get(f.name) if f.name else None)
    if fn is None:
        raise ValueError(f"angr found no function at {addr:#x}")
    dec = proj.analyses.Decompiler(fn, cfg=cfg.model)
    if dec.codegen is None or not dec.codegen.text:
        raise ValueError("angr decompiler produced no code")
    raw = dec.codegen.text
    return {"source": wrap_candidate(raw, fn.name, name, sig), "raw": raw, "note": ""}


def retdec_path() -> str | None:
    p = os.environ.get("FAKKAK_RETDEC")
    if p and os.path.exists(p):
        return p
    return shutil.which("retdec-decompiler")


def backend_retdec(path: str, info: ElfInfo, f: FuncInfo, sig: str, name: str) -> dict:
    exe = retdec_path()
    if not exe:
        raise FileNotFoundError("retdec-decompiler not found (set FAKKAK_RETDEC or add to PATH)")
    d = tempfile.mkdtemp(prefix="fk_retdec_")
    try:
        out = os.path.join(d, "out.c")
        sel = (["--select-functions", f.name] if f.name and not f.name.startswith("sub_")
               else ["--select-ranges", f"{f.addr:#x}-{f.addr + max(f.size, 1) - 1:#x}"])
        r = subprocess.run([exe, *sel, "--cleanup", "-o", out, path], capture_output=True, text=True,
                           timeout=TIMEOUT)
        if r.returncode != 0 or not os.path.exists(out):
            raise RuntimeError(f"retdec rc={r.returncode}: {(r.stderr or r.stdout)[-300:]}")
        raw = open(out).read()
    finally:
        shutil.rmtree(d, ignore_errors=True)
    raw = raw.split("// --------------------- Meta-Information")[0]
    fname = f.name
    if not re.search(rf"\b{re.escape(fname)}\s*\([^)]*\)\s*\{{", raw):
        m = re.search(r"\n[^\n;{}#/]*?\b(function_[0-9a-f]+|\w+)\s*\([^)]*\)\s*\{", raw)
        if not m:
            raise ValueError("retdec output has no function definition")
        fname = m.group(1)
    return {"source": wrap_candidate(raw, fname, name, sig), "raw": raw, "note": ""}


BACKEND_FNS = {"lifter": backend_lifter, "angr": backend_angr, "retdec": backend_retdec}


def available_backends() -> list:
    out = ["lifter"]
    try:
        import angr  # noqa: F401
        out.append("angr")
    except Exception:  # noqa: BLE001
        pass
    if retdec_path():
        out.append("retdec")
    return out


# ---------------- fusion ----------------
def fuse(binary: str, func: str | int, sig: str | None = None, backends: list | None = None,
         n: int = 256, smt: bool = True, keep_raw: bool = False, repair: bool = True,
         repair_seconds: float | None = None, llm_hook="default") -> dict:
    """Run every backend on one function, verify each candidate, return the proven best.

    Final stage (`repair=True`): if no candidate is proven, refuted candidates go through
    counterexample-driven repair (fakkak/agent/repair.py) in backend order; the first
    variant that reaches smt_proven/test_proven is added as candidate "<backend>+repair"
    with the mutation(s) that fixed it. Repair never yields a refuted/unverifiable result.

    Returns {function, addr, sig, best: candidate|None, tier, candidates: [{backend, tier,
    reason_en, source?...}], table: {backend: tier}, repair: {...}|None}."""
    from .verify import verify
    info = ElfInfo(binary)
    f = info.resolve(func)
    sig = sig or info.guess_signature(f)
    name = f.name if f.name and re.match(r"^[A-Za-z_]\w*$", f.name) else f"fn_{f.addr:x}"
    cands = []
    for b in backends or available_backends():
        c = {"backend": b, "source": None, "tier": "unavailable"}
        try:
            with _alarm(TIMEOUT):
                r = BACKEND_FNS[b](binary, info, f, sig, name)
            c.update(source=r["source"], note=r.get("note", ""))
            if keep_raw:
                c["raw"] = r.get("raw")
        except Exception as e:  # noqa: BLE001  (a failing backend only drops its candidate)
            c.update(tier="no_output", reason_en=f"{type(e).__name__}: {str(e)[:300]}")
            cands.append(c)
            continue
        if c["source"] is None:
            c.update(tier="no_output", reason_en=c.get("note") or "backend gave no source")
            cands.append(c)
            continue
        try:
            v = verify(binary, f.addr, c["source"], sig=sig, name=name, n=n, smt=smt)
            c.update(tier=v["tier"], reason_en=v.get("reason_en", ""), reason_ar=v.get("reason_ar", ""),
                     counterexample=v.get("counterexample"))
        except Exception as e:  # noqa: BLE001
            c.update(tier="unverifiable", reason_en=f"verify error: {type(e).__name__}: {str(e)[:300]}")
        cands.append(c)
    best = select(cands)
    rep_info = None
    if repair and (best is None or best["tier"] not in ("smt_proven", "test_proven")):
        import time
        from . import repair as rp
        hook = rp.default_llm_hook if llm_hook == "default" else llm_hook
        deadline = time.time() + (repair_seconds if repair_seconds is not None else rp.DEADLINE)
        rep_info = {"attempts": []}
        for c in cands:
            if c["tier"] != "refuted" or not c.get("source") or time.time() > deadline:
                continue
            r = rp.repair(binary, f.addr, c["source"], sig, name, c.get("counterexample"), n=n, smt=smt,
                          deadline=deadline, llm_hook=hook)
            rep_info["attempts"].append({"backend": c["backend"], "ok": r.ok, "tier": r.tier,
                                         "mutations": r.mutations, "tried": r.tried,
                                         "full_verifies": r.full_verifies, "seconds": r.seconds,
                                         "reason_en": r.reason_en})
            if r.ok:
                cands.append({"backend": f"{c['backend']}+repair", "source": r.source, "tier": r.tier,
                              "repaired_from": c["backend"], "mutations": r.mutations,
                              "reason_en": r.reason_en + " | repaired by " + "; ".join(r.mutations),
                              "reason_ar": r.reason_ar})
                rep_info.update(fixed_by=c["backend"], mutations=r.mutations, tier=r.tier)
                break
        best = select(cands) or best
    return {"function": f.name, "addr": hex(f.addr), "sig": sig, "best": best,
            "tier": best["tier"] if best else "none", "winner": best["backend"] if best else None,
            "candidates": cands, "table": {c["backend"]: c["tier"] for c in cands}, "repair": rep_info}
