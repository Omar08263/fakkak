"""`investigate`: binary + Arabic question -> Arabic Markdown report.

Pipeline per user function: xrefs -> recall (verified memory) -> lift -> verify (SMT/tests)
-> spec mining -> claims. Every claim in the report carries its addresses and the outcome
of its executable check. Nothing in the report is a guess unless it is marked ⚠️.
"""
from __future__ import annotations

import os
import re
import time

from .elfinfo import ElfInfo, disasm_lines
from .emu import Emulator, parse_sig
from .verify import ICON, TIER_AR, Claim, smt_available

ARG_AR = {"u64": "عدد صحيح", "str": "نص (char*)", "buf": "مؤشر لبيانات", "len": "طول البيانات"}
KEYWORDS = {
    "validator": r"مفتاح|ترخيص|سيريال|كلمة ?(السر|المرور)|باسورد|key|licen[cs]e|serial|password|valid|تحقق|فحص",
    "hash": r"checksum|هاش|hash|مجموع|تجزئة|crc|بصمة",
    "fsm": r"حال(ة|ات)|state|آلة|machine|بروتوكول|protocol",
}


def describe(name: str, sig: str, x: dict, facts: dict) -> tuple[str, str]:
    """(role, Arabic description) from evidence only."""
    ret, args = parse_sig(sig)
    parts = []
    shown = [ARG_AR[a] for a in args if a != "len"]
    parts.append(f"بتاخد {'، '.join(shown) if shown else 'لا شيء'}"
                 f"{' + طوله' if 'len' in args else ''} وبترجع قيمة {ret}")
    calls = [c["name"].replace("@plt", "") for c in x["calls"]]
    if calls:
        parts.append(f"بتستدعي {', '.join(dict.fromkeys(calls))}")
    if x["strings"]:
        parts.append("بتشير للنصوص " + "، ".join(f'"{s["text"]}"' for s in x["strings"][:4]))
    if x["loops"]:
        parts.append(f"فيها {len(x['loops'])} حلقة")
    role = "عامة"
    if facts.get("accepting_input") is not None or (facts.get("boolean_on_probes") and "str" in args):
        role = "validator"
        parts.append("**الدور المرجّح: دالة فحص/تحقق من مدخل نصي** (بترجع قيمة مختلفة لمدخلات معيّنة فقط)")
    elif facts.get("recurrence"):
        r = facts["recurrence"]
        role = "hash"
        parts.append(f"**الدور المرجّح: هاش/checksum تراكمي**" + (f" ({r['known']})" if r.get("known") else ""))
    elif facts.get("fsm"):
        role = "fsm"
        parts.append("**الدور المرجّح: دالة انتقال لآلة حالات**")
    elif facts.get("segments") and facts.get("range"):
        role = "clamp"
        parts.append(f"**الدور المرجّح: تقييد قيمة داخل المدى {list(facts['range'])} (clamp)**")
    elif facts.get("affine"):
        role = "arith"
        parts.append(f"**الدور المرجّح: معادلة خطية {facts['affine']}**")
    elif facts.get("boolean"):
        role = "predicate"
        parts.append("**الدور المرجّح: شرط منطقي (predicate)**")
    elif facts.get("constant") is not None:
        role = "constant"
    return role, "؛ ".join(parts) + "."


def _focus(question: str, info: ElfInfo, funcs: list) -> list:
    named = [f for f in funcs if re.search(rf"\b{re.escape(f.name)}\b", question or "")]
    return named


def _fsm_table(fsm: dict) -> str:
    states = sorted(fsm)
    syms = sorted(next(iter(fsm.values())).keys()) if fsm else []
    head = "| الحالة \\ الرمز | " + " | ".join(str(s) for s in syms) + " |"
    sep = "|---|" + "---|" * len(syms)
    rows = [f"| {s} | " + " | ".join(str(fsm[s][x]) for x in syms) + " |" for s in states]
    return "\n".join([head, sep, *rows])


def investigate(binary: str, question: str = "", out: str | None = None, max_functions: int = 8,
                use_memory: bool = True, smt: bool = True, seed: int = 7) -> dict:
    from .lift import lift_function
    from .memory import FunctionMemory
    from .harness import rename_function
    from .specmine import mine
    from .verify import verify
    t0 = time.time()
    path = os.path.abspath(binary)
    info = ElfInfo(path)
    emu = Emulator(path, info)
    mem = FunctionMemory() if use_memory else None
    funcs = [f for f in info.user_functions() if f.name != "main"]
    from . import capabilities as _caps, crypto as _crypto
    try:
        crypto_res = _crypto.scan(info)
    except Exception as e:  # noqa: BLE001 - a scan failure must not sink the report
        crypto_res = {"findings": [], "summary_ar": f"تعذّر فحص بصمات التشفير ({e})"}
    try:
        caps_res = _caps.scan(info, functions=info.user_functions(), crypto_res=crypto_res)
    except Exception as e:  # noqa: BLE001
        caps_res = {"capabilities": [], "rules": 0, "summary_ar": f"تعذّر فحص القدرات ({e})"}
    focus = _focus(question, info, funcs)
    order = focus + [f for f in funcs if f not in focus]
    order = order[:max_functions]
    results, all_claims = [], []
    for f in order:
        try:
            sig = info.guess_signature(f)
        except Exception:  # noqa: BLE001
            sig = "u64:u64"
        x = info.xrefs(f)
        insns = info.func_insns(f)
        fr = {"func": f, "sig": sig, "xrefs": x, "insns": insns, "claims": [], "recovered": None,
              "verdict": None, "memory": None, "spec": None, "lift_note": ""}
        # 1) verified memory
        src, method = None, None
        if mem:
            hits = mem.recall(info, f)
            if hits:
                h = hits[0]
                cand = rename_function(h["c_source"], h["name"], f.name)
                fr["memory"] = {"match": h["match"], "similarity": h["similarity"], "origin": h["origin"],
                                "tier": h["tier"]}
                src, method = cand, f"memory ({h['match']}, {h['similarity']})"
                sig = h["sig"] or sig
                fr["sig"] = sig
        # 2) lift
        if src is None:
            lr = lift_function(path, info, f, sig)
            src, method, fr["lift_note"] = lr["source"], lr["method"], lr["note"]
        # 3) verify recovered C (proof-carrying)
        if src:
            fr["recovered"], fr["method"] = src, method
            v = verify(path, f.addr, src, sig, name=f.name, smt=smt)
            fr["verdict"] = v
            c = Claim(f"الكود C المسترجع للدالة `{f.name}` (بطريقة {method}) مكافئ للكود الأصلي",
                      [f.addr], lambda v=v: v, "equivalence",
                      replay=f"python -m fakkak agent verify {os.path.basename(path)} {f.name} recovered.c")
            c.evaluate()
            fr["claims"].append(c)
            if mem and v["tier"] in ("smt_proven", "test_proven") and not (fr["memory"] and fr["memory"]["match"] == "exact"):
                mem.store(info, f, sig, src, v["tier"], "", {"passed": v.get("passed"), "total": v.get("total")})
        # 4) behaviour spec
        try:
            sp = mine(emu, info, f, sig, seed=seed)
        except Exception as e:  # noqa: BLE001 - a wrong guessed signature can crash the probe run
            sp = {"claims": [], "facts": {}, "table": None, "error": str(e)}
        fr["spec"] = sp
        fr["claims"].extend(sp["claims"])
        fr["role"], fr["desc"] = describe(f.name, sig, x, sp["facts"])
        cnames = [c["name"] for c in crypto_res["findings"] if f.name in c["functions"]]
        if cnames:
            fr["desc"] = fr["desc"][:-1] + f"؛ فيها/بتشير لثوابت {'، '.join(cnames)} (بصمات تشفير/تجزئة)."
        all_claims.extend(fr["claims"])
        results.append(fr)

    # ---------- short answer ----------
    answer = []
    want = [k for k, rx in KEYWORDS.items() if re.search(rx, question or "", re.I)]
    ranked = sorted(results, key=lambda r: (0 if r["func"] in focus else 1, 0 if r["role"] in want else 1))
    for r in ranked[:3]:
        f, facts = r["func"], r["spec"]["facts"]
        line = f"- `{f.name}` (`{f.addr:#x}`): {r['desc']}"
        if facts.get("accepting_input") is not None:
            line += f" مدخل مقبول وجدناه وأعدنا تشغيله: `{facts['accepting_input']}`."
        if r["verdict"]:
            line += f" الكود المسترجع: {ICON['proven' if r['verdict']['tier'] in ('smt_proven', 'test_proven') else ('refuted' if r['verdict']['tier'] == 'refuted' else 'unverifiable')]} ({TIER_AR[r['verdict']['tier']]})."
        answer.append(line)
    if crypto_res["findings"]:
        answer.append("- " + crypto_res["summary_ar"] + ".")
    if caps_res["capabilities"]:
        answer.append("- " + caps_res["summary_ar"] + ".")

    # ---------- markdown ----------
    n_ok = sum(c.status == "proven" for c in all_claims)
    n_bad = sum(c.status == "refuted" for c in all_claims)
    n_unk = sum(c.status == "unverifiable" for c in all_claims)
    imports = sorted(set(info.imports().values()))
    md = [f"# تقرير فكّك: `{os.path.basename(path)}`", ""]
    if question:
        md += [f"**السؤال:** {question}", ""]
    md += ["## الإجابة المختصرة", "", *answer, "",
           f"**الادعاءات:** {n_ok} ✅ مُثبت، {n_bad} ❌ مرفوض، {n_unk} ⚠️ غير مُتحقق — "
           f"كل ادعاء معه عناوينه وفحص قابل لإعادة التشغيل."
           + (" (المرفوض = فرضيات استقرأها الوكيل من عيّنة صغيرة ثم كسرها التحقق بمثال مضاد على مجال أوسع؛ "
              "لم تُستخدم في الاستنتاج.)" if n_bad else ""), "",
           "## نظرة عامة على الملف", "",
           f"- الصيغة: ELF64 x86-64، {'PIE' if info.pie else 'عنوان ثابت'}، "
           f"{'بدون رموز (stripped)' if info.stripped() else 'بالرموز'}، نقطة الدخول `{info.elf['e_entry']:#x}`",
           f"- الدوال المستوردة: {', '.join(f'`{x}`' for x in imports) or 'لا يوجد'}",
           f"- عدد الدوال المكتشفة: {len(info.functions())} (منها {len(funcs)} دالة للمستخدم غير main)",
           "- نصوص لافتة: " + ("، ".join(f"`{s['text'][:40]}` @ `{s['addr']:#x}`" for s in
                                   [x for x in info.strings(3) if x["section"] in (".rodata", ".data")][:10]) or "لا يوجد"), "",
           *_crypto.markdown(crypto_res), *_caps.markdown(caps_res),
           "## جدول الدوال", "", "| الدالة | العنوان | الحجم | التوقيع المستنتج | حلقات | الدور المرجّح | C مُثبت؟ |",
           "|---|---|---|---|---|---|---|"]
    for r in results:
        f = r["func"]
        vt = r["verdict"]["tier"] if r["verdict"] else "—"
        md.append(f"| `{f.name}` | `{f.addr:#x}` | {f.size} | `{r['sig']}` | {len(r['xrefs']['loops'])} | {r['role']} | {vt} |")
    md.append("")
    md += ["## تحليل كل دالة", ""]
    for r in results:
        f, x = r["func"], r["xrefs"]
        md += [f"### `{f.name}` @ `{f.addr:#x}`", "", r["desc"], ""]
        ev = []
        for c in x["calls"]:
            ev.append(f"- `{c['at']}`: call → `{c['name']}`")
        for s in x["strings"]:
            ev.append(f"- `{s['at']}`: مرجع للنص `\"{s['text']}\"` في `{s['addr']}`")
        for lp in x["loops"]:
            ev.append(f"- `{lp['from']}` → `{lp['to']}`: قفزة للخلف (حلقة)")
        for c in x["called_from"]:
            ev.append(f"- مُستدعاة من `{c['from']}` عند `{c['at']}`")
        if ev:
            md += ["**الأدلة (عناوين):**", "", *ev, ""]
        lines = disasm_lines(info, r["insns"])
        md += ["<details><summary>التفكيك (assembly)</summary>", "", "```asm", *lines[:60],
               *(["; ... (" + str(len(lines) - 60) + " تعليمة أخرى)"] if len(lines) > 60 else []), "```", "</details>", ""]
        if r["memory"]:
            m = r["memory"]
            md += [f"**من الذاكرة المُثبتة:** تطابق {m['match']} (تشابه {m['similarity']}) مع دالة سبق إثباتها من `{m['origin']}`، "
                   "وأُعيد التحقق منها هنا.", ""]
        if r["recovered"]:
            v = r["verdict"]
            md += [f"**الكود المسترجع** (بطريقة {r['method']}):", "", "```c", r["recovered"], "```", "",
                   f"**التحقق:** {TIER_AR[v['tier']]} — {v['reason_ar']}", ""]
        else:
            md += [f"**الكود المسترجع:** ⚠️ لم يُسترجع تلقائياً ({r['lift_note']}). "
                   "البديل: مواصفة سلوك مُثبتة بالتنفيذ بالأسفل، ويمكن تمرير C من نموذج لغوي إلى `verify`.", ""]
        facts = r["spec"]["facts"]
        if facts.get("fsm"):
            md += ["**جدول الانتقالات المستخرج (شامل على المجال المفحوص):**", "", _fsm_table(facts["fsm"]), ""]
        tbl = r["spec"].get("table")
        if tbl and not facts.get("fsm") and len(tbl) > 1:
            sample = list(tbl.items())[:12]
            md += ["**عيّنة مدخل → مخرج:**", "", "| المدخل | المخرج |", "|---|---|",
                   *[f"| {a} | {o} |" for a, o in sample], ""]
        if r["claims"]:
            md += ["**الادعاءات:**", "", *[c.markdown() for c in r["claims"]], ""]
    md += ["## الحدود (بصراحة)", "",
           "- الصيغ المدعومة الآن: ELF x86-64 فقط (لا Mach-O ولا PE ولا .NET ولا JavaScript/ويب بعد).",
           "- الاسترجاع الرمزي التلقائي يغطي الكود المستقيم والتفرعات للأعداد الصحيحة؛ الحلقات والمؤشرات تحتاج نموذجاً لغوياً "
           "(FAKKAK_LLM) أو كوداً يكتبه المحلل، ثم يمر على `verify`.",
           "- \"مُثبت بالاختبار\" يعني تطابقاً على كل المدخلات المولّدة، وليس برهاناً لكل المدخلات؛ "
           "\"مُثبت رياضياً (SMT)\" فقط للدوال الصغيرة بلا حلقات ولا استدعاءات"
           + ("" if smt_available() else " (angr غير مثبّت على هذا الجهاز، فالطبقة دي اتعطلت)") + ".",
           "- المحاكي ينفّذ دالة واحدة مع libc مصغّرة (نصوص، ذاكرة، ctype)؛ أي استدعاء نظام أو مكتبة غير مدعومة يجعل الادعاء ⚠️.",
           "- اكتشاف الدوال في الملفات بدون رموز تقريبي (أهداف call + بدايات بعد المحاذاة)، والتوقيع المستنتج heuristic "
           "ويمكن تحديده يدوياً بـ `sig`.",
           "- النطاق القانوني: برامج كتبتها، أو مفتوحة المصدر، أو مرخّصة لك فقط.", "",
           f"_وقت التحليل: {time.time() - t0:.1f} ث • {sum(1 for _ in all_claims)} ادعاء • فكّك Agent v0_", ""]
    report = "\n".join(md)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w") as fh:
            fh.write(report)
    return {"report_md": report, "out": out, "claims": {"proven": n_ok, "refuted": n_bad, "unverifiable": n_unk},
            "functions": [{"name": r["func"].name, "addr": hex(r["func"].addr), "sig": r["sig"], "role": r["role"],
                           "recovered_tier": r["verdict"]["tier"] if r["verdict"] else None} for r in results],
            "crypto": crypto_res["findings"], "capabilities": caps_res["capabilities"],
            "summary_ar": f"اتحللت {len(results)} دالة: {n_ok} ادعاء مُثبت، {n_bad} مرفوض، {n_unk} غير مُتحقق."}
