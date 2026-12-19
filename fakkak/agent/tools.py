"""The agent's tool surface. Every tool takes JSON-able arguments and returns a JSON-able dict
with an Arabic `summary_ar`. The MCP server and the CLI both call these, and a future
`ask` (Interrogator) layer sits on top of `call`, `verify` and `search_input`.
"""
from __future__ import annotations

import os
from functools import lru_cache

from .elfinfo import ElfInfo, disasm_lines
from .emu import EmuError, Emulator, parse_sig

MAX_LINES = 400


@lru_cache(maxsize=16)
def _info(path: str, mtime: float) -> ElfInfo:
    return ElfInfo(path)


def info_for(path: str) -> ElfInfo:
    path = os.path.abspath(path)
    if not os.path.exists(path):
        raise FileNotFoundError(f"الملف غير موجود: {path}")
    return _info(path, os.path.getmtime(path))


def _parse_arg(a, t):
    if t == "u64":
        return int(a, 0) & ((1 << 64) - 1) if isinstance(a, str) else int(a) & ((1 << 64) - 1)
    if t == "buf":
        if isinstance(a, str) and a.startswith("hex:"):
            return bytes.fromhex(a[4:])
        return a.encode("latin1") if isinstance(a, str) else bytes(a)
    return a if isinstance(a, str) else bytes(a).decode("latin1")


def parse_args(sig: str, args: list) -> list:
    _, types = parse_sig(sig)
    types = [t for t in types if t != "len"]
    if len(args) != len(types):
        raise ValueError(f"التوقيع {sig} يحتاج {len(types)} مدخل، وصلني {len(args)}")
    return [_parse_arg(a, t) for a, t in zip(args, types)]


# ------------------------------------------------------------------ tools
def tool_inspect(binary: str, max_strings: int = 60) -> dict:
    i = info_for(binary)
    secs = [{"name": s.name, "addr": hex(s["sh_addr"]), "size": s["sh_size"], "type": s["sh_type"]}
            for s in i.elf.iter_sections() if s.name]
    imports = sorted(set(i.imports().values()))
    syms = [s for s in i.symbols() if s["defined"] and s["type"] == "func"]
    strs = i.strings()
    return {
        "path": os.path.abspath(binary), "format": "ELF64", "arch": "x86-64",
        "type": i.elf["e_type"], "pie": i.pie, "entry": hex(i.elf["e_entry"]), "stripped": i.stripped(),
        "sections": secs, "imports": imports,
        "symbols": [{"name": s["name"], "addr": hex(s["addr"]), "size": s["size"]} for s in syms][:200],
        "strings": [{"addr": hex(s["addr"]), "section": s["section"], "text": s["text"]} for s in strs[:max_strings]],
        "summary_ar": (f"ملف ELF 64-بت لمعمارية x86-64، {'PIE (موضع مستقل)' if i.pie else 'عنوان ثابت'}، "
                       f"{'بدون رموز (stripped)' if i.stripped() else 'بالرموز'}؛ {len(secs)} قسم، {len(imports)} دالة "
                       f"مستوردة ({', '.join(imports[:8])}{'…' if len(imports) > 8 else ''})، {len(strs)} نص مقروء."),
    }


def tool_functions(binary: str) -> dict:
    i = info_for(binary)
    fs = []
    for f in i.functions():
        d = f.to_dict()
        d["user"] = f in i.user_functions()
        try:
            d["signature_guess"] = i.guess_signature(f) if d["user"] else None
        except Exception:  # noqa: BLE001
            d["signature_guess"] = None
        fs.append(d)
    how = "من جدول الرموز" if not i.stripped() else "باستكشاف أهداف call وبدايات الدوال (الملف بدون رموز)"
    return {"functions": fs, "summary_ar": f"{len(fs)} دالة {how}؛ منها {sum(x['user'] for x in fs)} دالة للمستخدم."}


def tool_disasm(binary: str, function: str | None = None, start: str | None = None, count: int = 120) -> dict:
    i = info_for(binary)
    if function:
        f = i.resolve(function)
        insns = i.func_insns(f)
        title = f"{f.name} @ {f.addr:#x}"
    else:
        if start is None:
            raise ValueError("حدد function أو start")
        a = int(start, 0) if isinstance(start, str) else int(start)
        insns = list(i.md.disasm(i.bytes_at(a, count * 15), a))[:count]
        title = f"{a:#x}"
    lines = disasm_lines(i, insns[:MAX_LINES])
    return {"title": title, "count": len(insns), "lines": lines,
            "loops": [{"from": hex(a), "to": hex(b)} for a, b in i.back_edges(insns)] if insns else [],
            "summary_ar": f"تفكيك {title}: {len(insns)} تعليمة" + (f"، فيها {len(i.back_edges(insns))} قفزة للخلف (حلقة)"
                                                                if insns and i.back_edges(insns) else "")}


def tool_xrefs(binary: str, function: str) -> dict:
    i = info_for(binary)
    x = i.xrefs(i.resolve(function))
    x["summary_ar"] = (f"{x['function']}: بتستدعي {len(x['calls'])} دالة "
                       f"({', '.join(c['name'] for c in x['calls'][:6])})، بتشير لـ {len(x['strings'])} نص، "
                       f"ومُستدعاة من {len(x['called_from'])} مكان" + ("، وفيها حلقة" if x["loops"] else ""))
    return x


def tool_lift(binary: str, function: str, sig: str | None = None, use_llm: bool | None = None) -> dict:
    from .lift import lift_function
    i = info_for(binary)
    f = i.resolve(function)
    sig = sig or i.guess_signature(f)
    r = lift_function(binary, i, f, sig, use_llm=use_llm)
    r.update({"function": f.name, "addr": hex(f.addr), "sig": sig})
    r["summary_ar"] = (f"اتسترجع C للدالة {f.name} بطريقة {r['method']} (لسه محتاج verify)" if r["source"]
                       else f"تعذّر الاسترجاع التلقائي للدالة {f.name}: {r['note']}")
    return r


def tool_call(binary: str, function: str, args: list, sig: str | None = None, trace: bool = False) -> dict:
    i = info_for(binary)
    f = i.resolve(function)
    sig = sig or i.guess_signature(f)
    emu = Emulator(os.path.abspath(binary), i)
    vals = parse_args(sig, args)
    try:
        r = emu.call(f.addr, vals, sig, trace=trace)
    except EmuError as e:
        return {"ok": False, "error": str(e), "summary_ar": f"فشل تشغيل {f.name}: {e}"}
    return {"ok": True, "function": f.name, "sig": sig, "args": [repr(v) for v in vals], "ret": r.ret,
            "ret_signed": r.ret - (1 << {"u64": 64, "u32": 32, "u8": 8}.get(parse_sig(sig)[0], 64))
            if r.ret >> ({"u64": 64, "u32": 32, "u8": 8}.get(parse_sig(sig)[0], 64) - 1) else r.ret,
            "libc_calls": r.libc_calls, "max_loop_iterations": r.max_block_hits if trace else None,
            "summary_ar": f"{f.name}({', '.join(repr(v) for v in vals)}) = {r.ret}"}


def tool_verify(binary: str, function: str, c_source: str, sig: str | None = None, n: int = 256,
                smt: bool = True, remember: bool = True, description_ar: str = "") -> dict:
    from .verify import verify
    i = info_for(binary)
    f = i.resolve(function)
    r = verify(os.path.abspath(binary), f.addr, c_source, sig, n=n, smt=smt)
    if remember and r["tier"] in ("smt_proven", "test_proven"):
        from .memory import FunctionMemory
        r["memory_id"] = FunctionMemory().store(i, f, r["sig"], c_source, r["tier"], description_ar,
                                                {"passed": r.get("passed"), "total": r.get("total")})
    icon = {"smt_proven": "✅", "test_proven": "✅", "refuted": "❌", "unverifiable": "⚠️"}[r["tier"]]
    r["summary_ar"] = f"{icon} {r['verdict_ar']}: {r['reason_ar']}"
    return r


def tool_mine_spec(binary: str, function: str, sig: str | None = None) -> dict:
    from .specmine import mine
    i = info_for(binary)
    f = i.resolve(function)
    sig = sig or i.guess_signature(f)
    r = mine(Emulator(os.path.abspath(binary), i), i, f, sig)
    facts = {k: v for k, v in r["facts"].items() if k not in ("fsm",)}
    if "fsm" in r["facts"]:
        facts["fsm"] = {str(s): {str(x): y for x, y in row.items()} for s, row in r["facts"]["fsm"].items()}
    if "segments" in facts:
        facts["segments"] = [list(s) for s in facts["segments"]]
    claims = [c.to_dict() for c in r["claims"]]
    ok = sum(c["status"] == "proven" for c in claims)
    return {"function": f.name, "sig": sig, "facts": facts, "claims": claims,
            "summary_ar": f"مواصفة سلوك {f.name}: {len(claims)} ادعاء، {ok} مُثبت، "
                          f"{sum(c['status'] == 'refuted' for c in claims)} مرفوض"}


def tool_recall(binary: str, function: str, reverify: bool = True) -> dict:
    from .memory import FunctionMemory
    from .harness import rename_function
    from .verify import verify
    i = info_for(binary)
    f = i.resolve(function)
    mem = FunctionMemory()
    hits = mem.recall(i, f)
    for h in hits:
        src = rename_function(h["c_source"], h["name"], f.name)
        h["c_source"] = src
        if reverify:
            v = verify(os.path.abspath(binary), f.addr, src, h["sig"], name=f.name, n=96, smt=False)
            h["reverified"] = v["tier"]
    best = hits[0] if hits else None
    return {"function": f.name, "matches": hits, "memory_size": mem.count(),
            "summary_ar": (f"لقيت {len(hits)} تطابق في الذاكرة (أفضلها {best['match']} بتشابه {best['similarity']}، "
                           f"وإعادة التحقق: {best.get('reverified')})" if best
                           else f"مفيش تطابق في الذاكرة ({mem.count()} دالة محفوظة)")}


def tool_ask(binary: str, function: str, returns: int | None = None, returns_not: int | None = None,
             sig: str | None = None, budget: int = 6000) -> dict:
    """Interrogator stub, one pattern: 'which input makes F return R (or anything but R)?'."""
    from .specmine import search_input
    from .verify import fmt_args
    i = info_for(binary)
    f = i.resolve(function)
    sig = sig or i.guess_signature(f)
    emu = Emulator(os.path.abspath(binary), i)
    if returns is None and returns_not is None:
        raise ValueError("حدد returns أو returns_not")
    goal = (lambda r: r == returns) if returns is not None else (lambda r: r != returns_not)
    seeds = [s["text"] for s in i.xrefs(f)["strings"]]
    r = search_input(emu, f.addr, sig, goal, budget=budget, seeds=seeds)
    want = f"= {returns}" if returns is not None else f"≠ {returns_not}"
    if r["found"]:
        got = emu.call(f.addr, list(r["args"]), sig).ret     # replay before answering
        r["replayed_ret"] = got
        r["args"] = [a.hex() if isinstance(a, bytes) else a for a in r["args"]]
        r["answer"] = "counterexample" if goal(got) else "unknown"
        r["summary_ar"] = (f"✅ وجدت مدخلاً: {f.name}{fmt_args(tuple(r['args']))} يرجّع {got} ({want})، "
                           f"وأُعيد تشغيله للتأكد. الطريقة: {r['method']} بعد {r['tried']} تجربة.")
    else:
        r["answer"] = "unknown"
        r["summary_ar"] = (f"⚠️ لا أعرف: لم أجد مدخلاً يجعل {f.name} يرجّع {want} خلال {r['tried']} تجربة "
                           f"({r['method']}{', المجال ' + r['domain'] if 'domain' in r else ''}). "
                           f"هذا ليس برهاناً على الاستحالة.")
    return r


def tool_investigate(binary: str, question: str = "", out: str | None = None, max_functions: int = 8) -> dict:
    from .investigate import investigate
    return investigate(binary, question, out=out, max_functions=max_functions)


def tool_crypto(binary: str) -> dict:
    from .crypto import scan
    return scan(info_for(binary))


def tool_capabilities(binary: str) -> dict:
    from .capabilities import scan
    return scan(info_for(binary))


TOOLS = {
    "inspect": (tool_inspect, "ELF header, arch, sections, symbols, imports and strings with addresses. فحص عام للملف.",
                {"binary": ("string", "path to the ELF binary", True), "max_strings": ("integer", "max strings", False)}),
    "functions": (tool_functions, "List functions (symbols, or call-target/prologue scan when stripped) with a guessed signature.",
                  {"binary": ("string", "path", True)}),
    "disasm": (tool_disasm, "Disassemble a function (name/0xaddr/sub_xxx) or an address range, annotated with strings/calls.",
               {"binary": ("string", "path", True), "function": ("string", "function name or address", False),
                "start": ("string", "start address (hex) when no function", False), "count": ("integer", "insn count", False)}),
    "xrefs": (tool_xrefs, "Calls, referenced strings/data, callers and loops of a function.",
              {"binary": ("string", "path", True), "function": ("string", "function", True)}),
    "lift": (tool_lift, "Recover C for a function (symbolic lifter; optional LLM via FAKKAK_LLM). Unverified until `verify`.",
             {"binary": ("string", "path", True), "function": ("string", "function", True),
              "sig": ("string", "signature 'ret:args', e.g. 'u32:u64,u64', 'u32:str', 'u32:buf,len'", False)}),
    "call": (tool_call, "Execute one function of the binary on given args in the Unicorn harness (any host).",
             {"binary": ("string", "path", True), "function": ("string", "function", True),
              "args": ("array", "args; ints, strings, or 'hex:..' for buf", True), "sig": ("string", "signature", False),
              "trace": ("boolean", "count loop iterations", False)}),
    "verify": (tool_verify, "Prove recovered C equals the binary function: tier smt_proven | test_proven | refuted (with counterexample) | unverifiable.",
               {"binary": ("string", "path", True), "function": ("string", "function", True),
                "c_source": ("string", "recovered C defining the function", True), "sig": ("string", "signature", False),
                "n": ("integer", "number of differential tests", False), "smt": ("boolean", "try angr/z3 proof", False),
                "description_ar": ("string", "Arabic description stored in memory if proven", False)}),
    "mine_spec": (tool_mine_spec, "Behaviour spec mining: probe the function, induce hypotheses, verify each on a wider domain (Arabic claims).",
                  {"binary": ("string", "path", True), "function": ("string", "function", True), "sig": ("string", "signature", False)}),
    "recall": (tool_recall, "Look up verified function memory (exact normalised-instruction hash or n-gram near match), re-verified on this binary.",
               {"binary": ("string", "path", True), "function": ("string", "function", True)}),
    "ask": (tool_ask, "Interrogator stub: find an input that makes function F return R (or != R); replayable answer or 'unknown'.",
            {"binary": ("string", "path", True), "function": ("string", "function", True),
             "returns": ("integer", "target return value", False), "returns_not": ("integer", "any value but this", False),
             "sig": ("string", "signature", False), "budget": ("integer", "max executions", False)}),
    "crypto": (tool_crypto, "Crypto/hash/CRC constant detector (MD5, SHA-1/2, CRC-32/32C/64/16, AES, ChaCha, TEA, FNV, Murmur, xxHash...) with addresses and the functions using them. بصمات التشفير.",
               {"binary": ("string", "path", True)}),
    "capabilities": (tool_capabilities, "capa-style capability tags (network, process, file, anti-debug, crypto...) from Fakkak's own YAML rules, Arabic, with evidence addresses. قدرات البرنامج.",
                     {"binary": ("string", "path", True)}),
    "investigate": (tool_investigate, "Full pipeline: binary + Arabic question -> Arabic Markdown report with evidence, recovered C, verified claims, limitations.",
                    {"binary": ("string", "path", True), "question": ("string", "question (Arabic ok)", False),
                     "out": ("string", "write report to this .md path", False), "max_functions": ("integer", "cap", False)}),
}


def json_schema(params: dict) -> dict:
    props, req = {}, []
    for k, (t, d, required) in params.items():
        props[k] = {"type": t, "description": d}
        if t == "array":
            props[k]["items"] = {}
        if required:
            req.append(k)
    return {"type": "object", "properties": props, "required": req}


def run_tool(name: str, arguments: dict) -> dict:
    fn = TOOLS[name][0]
    return fn(**arguments)
