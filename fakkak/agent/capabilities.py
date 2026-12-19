"""قدرات البرنامج — capa-style capability tagging with Fakkak's own YAML rules.

Answers "what CAN this binary / this function do?" (talks to the network, runs other
programs, hashes data, checks for a debugger, ...) in Arabic, every tag with the
addresses that triggered it. The rule format is inspired by Mandiant capa (Apache-2.0);
the rules in rules/capabilities.yml are written for Fakkak and no capa rule is copied.

Features per function: imports it calls (PLT names), strings it references, mnemonics,
crypto findings (crypto.py) in or referenced by it, and structural characteristics
(indirect-jump, jump-table, threaded-dispatch, loop, syscall-insn). File scope = the union over the binary.
"""
from __future__ import annotations

import os
import re

from capstone.x86 import X86_OP_MEM, X86_OP_REG

RULES_PATH = os.path.join(os.path.dirname(__file__), "rules", "capabilities.yml")


def load_rules(path: str | None = None) -> list:
    import yaml
    with open(path or RULES_PATH, encoding="utf-8") as fh:
        rules = yaml.safe_load(fh)
    for r in rules:
        for k in ("id", "name_ar", "namespace", "scope", "match"):
            if k not in r:
                raise ValueError(f"capability rule missing {k}: {r}")
        r.setdefault("confidence", "عالية")
    return rules


class Feats:
    """Evidence bag: feature -> list of addresses."""

    def __init__(self):
        self.imports, self.strings, self.mnemonics, self.crypto, self.chars = {}, {}, {}, {}, {}

    def merge(self, o: "Feats"):
        for name in ("imports", "strings", "mnemonics", "crypto", "chars"):
            d = getattr(self, name)
            for k, v in getattr(o, name).items():
                d.setdefault(k, []).extend(v)


def _rx(pat: str):
    """'/re/flags' -> compiled regex; plain text -> exact match."""
    if isinstance(pat, str) and pat.startswith("/") and pat.rfind("/") > 0:
        end = pat.rfind("/")
        flags = re.I if "i" in pat[end + 1:] else 0
        return re.compile(pat[1:end], flags)
    return re.compile("^" + re.escape(str(pat)) + "$")


def _match_bag(bag: dict, pat) -> list:
    rx = _rx(pat)
    ev = []
    for k, addrs in bag.items():
        if rx.search(str(k)):
            ev += [(k, a) for a in addrs[:3]]
    return ev


def evaluate(node, f: Feats):
    """-> (matched, evidence list of (feature, address))."""
    if isinstance(node, list):
        node = {"all": node}
    (key, val), = node.items()
    if key == "all":
        evs = []
        for sub in val:
            ok, ev = evaluate(sub, f)
            if not ok:
                return False, []
            evs += ev
        return True, evs
    if key == "any":
        evs, ok_any = [], False
        for sub in val:
            ok, ev = evaluate(sub, f)
            if ok:
                ok_any = True
                evs += ev
        return ok_any, evs
    if key == "not":
        ok, _ = evaluate(val, f)
        return (not ok), []
    if key == "n":
        evs, k = [], 0
        for sub in val["of"]:
            ok, ev = evaluate(sub, f)
            if ok:
                k += 1
                evs += ev
        return k >= int(val["count"]), evs
    bag = {"import": f.imports, "string": f.strings, "mnemonic": f.mnemonics,
           "crypto": f.crypto, "characteristic": f.chars}.get(key)
    if bag is None:
        raise ValueError(f"unknown capability feature {key}")
    ev = _match_bag(bag, val)
    return bool(ev), ev


def function_feats(info, fn, crypto_res) -> Feats:
    F = Feats()
    x = info.xrefs(fn)
    for c in x["calls"]:
        F.imports.setdefault(c["name"].replace("@plt", ""), []).append(c["at"])
    for s in x["strings"]:
        F.strings.setdefault(s["text"], []).append(s["at"])
    if x["loops"]:
        F.chars["loop"] = [lp["from"] for lp in x["loops"]]
    insns = info.func_insns(fn)
    rodata_leas = False
    for ins in insns:
        F.mnemonics.setdefault(ins.mnemonic, []).append(hex(ins.address))
        if ins.mnemonic == "syscall":
            F.chars.setdefault("syscall-insn", []).append(hex(ins.address))
        if ins.mnemonic == "lea" and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base \
                and ins.reg_name(ins.operands[1].mem.base) == "rip":
            t = ins.address + ins.size + ins.operands[1].mem.disp
            if info.section_of(t) in (".rodata", ".data.rel.ro"):
                rodata_leas = True
        if ins.mnemonic in ("jmp", "notrack jmp") and ins.operands:
            op = ins.operands[0]
            indirect = op.type == X86_OP_REG or (op.type == X86_OP_MEM and not (
                op.mem.base and ins.reg_name(op.mem.base) == "rip"))
            if indirect:
                F.chars.setdefault("indirect-jump", []).append(hex(ins.address))
                if rodata_leas or op.type == X86_OP_MEM:
                    F.chars.setdefault("jump-table", []).append(hex(ins.address))
    if len(F.chars.get("indirect-jump", [])) >= 2:      # several computed jumps: threaded dispatch
        F.chars["threaded-dispatch"] = list(F.chars["indirect-jump"])
    for cf in crypto_res["findings"]:
        if fn.name in cf["functions"]:
            addrs = [h["addr"] for h in cf["evidence"]]
            F.crypto.setdefault(cf["id"], []).extend(addrs)
            F.crypto.setdefault("family:" + cf["family"], []).extend(addrs)
    return F


def scan(info, functions=None, crypto_res=None, rules=None) -> dict:
    from . import crypto as _crypto
    rules = rules or load_rules()
    crypto_res = crypto_res or _crypto.scan(info)
    crt = info.crt_addrs() if hasattr(info, "crt_addrs") else set()
    funcs = functions if functions is not None else [f for f in info.functions()
                                                     if f.addr not in crt and not f.name.startswith("_")]
    file_f = Feats()
    per_func = {}
    for fn in funcs:
        try:
            F = function_feats(info, fn, crypto_res)
        except Exception:  # noqa: BLE001 - one undecodable function must not sink the scan
            continue
        per_func[fn.name] = (fn, F)
        file_f.merge(F)
    # file scope also sees every string and import in the binary, and every crypto finding
    for s in info.strings(4):
        file_f.strings.setdefault(s["text"], []).append(hex(s["addr"]))
    for name in set(info.imports().values()):
        file_f.imports.setdefault(name, [])
    for cf in crypto_res["findings"]:
        addrs = [h["addr"] for h in cf["evidence"]]
        file_f.crypto.setdefault(cf["id"], []).extend(addrs)
        file_f.crypto.setdefault("family:" + cf["family"], []).extend(addrs)
    caps = []
    for r in rules:
        hits = []
        if r["scope"] == "function":
            for name, (fn, F) in per_func.items():
                ok, ev = evaluate(r["match"], F)
                if ok:
                    hits.append({"function": name, "addr": hex(fn.addr),
                                 "evidence": [{"feature": str(k), "at": a} for k, a in ev][:6]})
        else:
            ok, ev = evaluate(r["match"], file_f)
            if ok:
                hits.append({"function": None, "addr": None,
                             "evidence": [{"feature": str(k), "at": a} for k, a in ev][:6]})
        if hits:
            caps.append({"id": r["id"], "name_ar": r["name_ar"], "namespace": r["namespace"],
                         "scope": r["scope"], "confidence": r["confidence"], "matches": hits})
    summ = ("قدرات البرنامج: " + "؛ ".join(c["name_ar"] for c in caps)) if caps else "مفيش قدرات لافتة اتلقطت بقواعد فكّك."
    return {"capabilities": caps, "rules": len(rules), "summary_ar": summ}


def markdown(res: dict) -> list:
    md = ["## قدرات البرنامج (بأسلوب capa، بقواعد فكّك)", ""]
    if not res["capabilities"]:
        return md + [f"لم تنطبق أي قاعدة من {res['rules']} قاعدة.", ""]
    md += ["| القدرة | التصنيف | الثقة | أين | الدليل |", "|---|---|---|---|---|"]
    for c in res["capabilities"]:
        for m in c["matches"][:4]:
            where = f"`{m['function']}` @ `{m['addr']}`" if m["function"] else "الملف كله"
            ev = "، ".join(f"`{e['feature'][:30]}`" + (f" @ `{e['at']}`" if e["at"] else "") for e in m["evidence"][:3])
            md.append(f"| {c['name_ar']} | `{c['namespace']}` | {c['confidence']} | {where} | {ev or '—'} |")
    md += ["", f"_القواعد: {res['rules']} قاعدة YAML خاصة بفكّك (`fakkak/agent/rules/capabilities.yml`)، "
               "الصيغة مستوحاة من Mandiant capa. القدرة = «البرنامج يقدر يعمل كذا» وليست اتهاماً بنيّة._", ""]
    return md
