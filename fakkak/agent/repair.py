"""Fakkak Fusion, phase 1b: counterexample-driven repair (no LLM required).

When `verify` refutes a candidate it hands back a concrete counterexample. Decompilers
are very often *almost* right: the classic misses are a lost signedness (`char` where the
binary does `movzx`, i.e. `unsigned char`), a lost width, an unsigned comparison printed
as a signed one, an off-by-one relational operator, or a constant off by one.

`repair(binary, func, source, ...)` searches a bounded set of deterministic source
mutations of that kind, breadth-first (single mutations first, then pairs of the
most promising singles):

    sign      signedness flip of one type occurrence     char -> unsigned char, int <-> unsigned int, int64_t <-> uint64_t ...
    sign_all  the same flip applied to every occurrence of that spelling
    ret_sign  signedness flip of the candidate's return type
    width     integer width change                       int <-> long long, int32_t <-> int64_t ...
    cmp_sign  make one relational comparison unsigned (32- or 64-bit) or signed
    cmp_op    relational off-by-one                       <  <-> <=,  >  <-> >=
    const     integer literal +-1

Counterexample-guided (CEGIS-style): every counterexample seen so far is replayed on a
variant first (one cheap emulated call each); only variants that pass all of them get a
full `verify`, and every new refutation adds its counterexample to the set.

Soundness rules:
  * a variant is accepted only if `verify` returns smt_proven or test_proven - never an
    unverifiable or refuted one;
  * because searching ~200 variants against one fixed test set invites overfitting, a
    test_proven variant must also pass a held-out confirmation run (fresh seed, 4x inputs)
    before it is accepted.

Bounds: `max_variants` (default 200) per candidate, `deadline` (wall clock, default 60 s
per function, shared across that function's candidates by `fuse`).

Optional LLM hook: `llm_hook(source, counterexamples, sig) -> [c_source, ...]` is asked for
extra variants after the deterministic search fails. The default hook is a no-op unless
FAKKAK_REPAIR_LLM=1 and an LLM is configured (FAKKAK_LLM, see fakkak/llm.py); repair
never depends on it.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field

PROVEN = ("smt_proven", "test_proven")
MAX_VARIANTS = int(os.environ.get("FAKKAK_REPAIR_MAX_VARIANTS", "200"))
DEADLINE = float(os.environ.get("FAKKAK_REPAIR_SECONDS", "60"))

# ---------------- tokenizer ----------------
_TOK = re.compile(r"""
    (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<pp>^[ \t]*\#[^\n]*)
  | (?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
  | (?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)
  | (?P<id>[A-Za-z_]\w*)
  | (?P<op><<=|>>=|->|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^!~<>=?:;,.(){}\[\]])
  | (?P<ws>\s+)
  | (?P<other>.)
""", re.X | re.S | re.M)


@dataclass
class Tok:
    kind: str
    text: str


def tokenize(src: str) -> list:
    return [Tok(m.lastgroup, m.group()) for m in _TOK.finditer(src)]


def detok(toks: list) -> str:
    return "".join(t.text for t in toks)


# ---------------- type spellings ----------------
# a "type phrase" is a maximal run of these keywords (whitespace between them allowed)
_TYPE_KW = {"signed", "unsigned", "char", "short", "int", "long"}
_SIGN_FIX = {  # canonical phrase -> its signedness flip
    "char": "unsigned char", "signed char": "unsigned char", "unsigned char": "signed char",
    "short": "unsigned short", "unsigned short": "short", "int": "unsigned int", "signed": "unsigned",
    "unsigned": "int", "unsigned int": "int", "signed int": "unsigned int",
    "long": "unsigned long", "unsigned long": "long", "long long": "unsigned long long",
    "unsigned long long": "long long", "long int": "unsigned long", "unsigned long int": "long",
    "long long int": "unsigned long long", "unsigned long long int": "long long",
    "short int": "unsigned short", "unsigned short int": "short",
}
_WIDTH_FIX = {
    "int": "long long", "unsigned int": "unsigned long long", "unsigned": "unsigned long long",
    "long": "int", "unsigned long": "unsigned int", "long long": "int", "unsigned long long": "unsigned int",
    "short": "int", "unsigned short": "unsigned int",
}
_STDINT = re.compile(r"^(u?)int(8|16|32|64)_t$")


def _sign_stdint(t: str) -> str | None:
    m = _STDINT.match(t)
    if not m:
        return None
    return (f"int{m.group(2)}_t" if m.group(1) else f"uint{m.group(2)}_t")


def _width_stdint(t: str) -> str | None:
    m = _STDINT.match(t)
    if not m:
        return None
    w = {"8": None, "16": "32", "32": "64", "64": "32"}[m.group(2)]
    return f"{m.group(1)}int{w}_t" if w else None


@dataclass
class Mutation:
    kind: str
    desc: str
    span: tuple          # (start_tok, end_tok) replaced, end exclusive
    repl: str
    group: str = ""      # for sign_all: the spelling being flipped
    prio: int = 0

    def label(self) -> str:
        return f"{self.kind}: {self.desc}"


def _region(toks: list) -> tuple:
    """Token range that belongs to the candidate's own code: skip the fusion prelude
    (typedefs) and the one-line prototype shim that fusion.wrap_candidate appends."""
    src = detok(toks)
    if "__fk_cand_" not in src:
        return 0, len(toks)
    from .fusion import FUSION_PRELUDE
    lo_c = len(FUSION_PRELUDE) if src.startswith(FUSION_PRELUDE) else 0
    body = src.rstrip()
    hi_c = body.rfind("\n") + 1
    last = body[hi_c:]
    if not ("__fk_cand_" in last and not re.match(r"[^(]*__fk_cand_", last)):
        hi_c = len(src)
    lo = hi = None
    pos = 0
    for i, t in enumerate(toks):
        if lo is None and pos >= lo_c:
            lo = i
        if hi is None and pos >= hi_c:
            hi = i
        pos += len(t.text)
    return lo or 0, hi if hi is not None else len(toks)


def _ret_type_span(toks: list, lo: int, hi: int) -> tuple | None:
    """Span of the return type phrase of the candidate's main definition."""
    for i in range(lo, hi):
        t = toks[i]
        if t.kind == "id" and t.text.startswith("__fk_cand_"):
            k = i + 1
            while k < hi and toks[k].kind == "ws":
                k += 1
            if k >= hi or toks[k].text != "(":
                continue
            depth, m = 0, k
            while m < hi:
                if toks[m].text == "(":
                    depth += 1
                elif toks[m].text == ")":
                    depth -= 1
                    if depth == 0:
                        break
                m += 1
            m += 1
            while m < hi and toks[m].kind == "ws":
                m += 1
            if m >= hi or toks[m].text != "{":
                continue
            j = i - 1
            while j >= lo and (toks[j].kind == "ws" or toks[j].text == "*"):
                j -= 1
            end = j + 1
            while j >= lo and (toks[j].kind == "ws" or (toks[j].kind == "id" and
                               (toks[j].text in _TYPE_KW or _STDINT.match(toks[j].text)))):
                j -= 1
            start = j + 1
            while start < end and toks[start].kind == "ws":
                start += 1
            return (start, end) if start < end else None
    return None


def _type_phrases(toks: list, lo: int, hi: int) -> list:
    """[(start, end, canonical_text)] for every integer type phrase in the region."""
    out, i = [], lo
    while i < hi:
        t = toks[i]
        if t.kind == "id" and (t.text in _TYPE_KW or _STDINT.match(t.text)):
            if _STDINT.match(t.text):
                out.append((i, i + 1, t.text)); i += 1; continue
            j, words, last = i, [], i
            while j < hi and (toks[j].kind == "ws" or (toks[j].kind == "id" and toks[j].text in _TYPE_KW)):
                if toks[j].kind == "id":
                    words.append(toks[j].text); last = j
                j += 1
            out.append((i, last + 1, " ".join(words)))
            i = last + 1
            continue
        i += 1
    return out


_REL = {"<": "<=", "<=": "<", ">": ">=", ">=": ">"}
# tokens that end an operand of a relational operator (lower precedence or delimiters)
_STOP = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ",", ";", "?", ":",
         "&&", "||", "==", "!=", "&", "|", "^", "<", "<=", ">", ">=", "{", "}"}
_STOP_ID = {"return", "if", "while", "for", "case", "else", "do"}


def _operand(toks: list, i: int, step: int, lo: int, hi: int) -> int | None:
    """Index just past the operand that starts next to relational op at i (step=-1: left)."""
    j, depth, last = i + step, 0, None
    while lo <= j < hi:
        t = toks[j]
        if t.kind in ("ws", "comment"):
            j += step; continue
        opening, closing = ("(", "[") if step > 0 else (")", "]"), (")", "]") if step > 0 else ("(", "[")
        if t.text in opening:
            depth += 1
        elif t.text in closing:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (t.text in _STOP or (t.kind == "id" and t.text in _STOP_ID)):
            break
        last = j
        j += step
    return last


def _is_relational(toks: list, i: int) -> bool:
    t = toks[i]
    if t.kind != "op" or t.text not in _REL:
        return False
    # skip template-ish / include contexts (none in C); skip "->" (tokenized separately)
    return True


def mutations(src: str) -> tuple:
    """(tokens, [Mutation]) for a candidate source, ordered by prior."""
    toks = tokenize(src)
    lo, hi = _region(toks)
    muts: list = []
    rspan = _ret_type_span(toks, lo, hi)
    phrases = _type_phrases(toks, lo, hi)
    seen_groups = {}
    for (s, e, txt) in phrases:
        flip = _sign_fix(txt)
        if flip:
            is_ret = rspan is not None and s == rspan[0]
            muts.append(Mutation("ret_sign" if is_ret else "sign", f"`{txt}` -> `{flip}` (token {s})",
                                 (s, e), flip, txt, 1 if is_ret else 2))
            seen_groups.setdefault(txt, flip)
        w = _width_fix(txt)
        if w:
            muts.append(Mutation("width", f"`{txt}` -> `{w}` (token {s})", (s, e), w, txt, 5))
    for txt, flip in seen_groups.items():
        n = sum(1 for p in phrases if p[2] == txt)
        if n > 1:
            muts.append(Mutation("sign_all", f"all {n}x `{txt}` -> `{flip}`", (-1, -1), flip, txt, 0))
    for i in range(lo, hi):
        if not _is_relational(toks, i):
            continue
        L, R = _operand(toks, i, -1, lo, hi), _operand(toks, i, +1, lo, hi)
        op = toks[i].text
        muts.append(Mutation("cmp_op", f"`{op}` -> `{_REL[op]}` (token {i})", (i, i + 1), _REL[op], prio=6))
        if L is not None and R is not None:
            left, right = detok(toks[L:i]).strip(), detok(toks[i + 1:R + 1]).strip()
            for ct, pr in (("unsigned int", 3), ("unsigned long long", 3), ("long long", 4)):
                muts.append(Mutation("cmp_sign", f"`{left} {op} {right}` compared as {ct}", (L, R + 1),
                                     f"(({ct})({left}) {op} ({ct})({right}))", prio=pr))
    for i in range(lo, hi):
        t = toks[i]
        if t.kind != "num":
            continue
        m = re.match(r"^(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)$", t.text)
        if not m:
            continue
        v = int(m.group(1), 0)
        for d in (1, -1):
            nv = v + d
            if nv < 0:
                continue
            txt = (hex(nv) if m.group(1).lower().startswith("0x") else str(nv)) + m.group(2)
            muts.append(Mutation("const", f"`{t.text}` -> `{txt}` (token {i})", (i, i + 1), txt, prio=7))
    muts.sort(key=lambda m: m.prio)       # stable: source order within a priority
    return toks, muts


def _sign_fix(txt: str) -> str | None:
    return _SIGN_FIX.get(txt) or _sign_stdint(txt)


def _width_fix(txt: str) -> str | None:
    return _WIDTH_FIX.get(txt) or _width_stdint(txt)


def apply(toks: list, muts: list, src_phrases: list | None = None) -> str | None:
    """Apply non-overlapping mutations to the token stream. None if they overlap."""
    edits = []
    for m in muts:
        if m.kind == "sign_all":
            lo, hi = _region(toks)
            for (s, e, txt) in (src_phrases or _type_phrases(toks, lo, hi)):
                if txt == m.group:
                    edits.append((s, e, m.repl))
        else:
            edits.append((m.span[0], m.span[1], m.repl))
    edits.sort()
    for a, b in zip(edits, edits[1:]):
        if a[1] > b[0]:
            return None
    out, pos = [], 0
    for s, e, r in edits:
        out.append(detok(toks[pos:s])); out.append(r); pos = e
    out.append(detok(toks[pos:]))
    return "".join(out)


def variants(src: str, max_variants: int = MAX_VARIANTS, pair_pool: int = 14):
    """Yield (labels, source) breadth-first: singles, then pairs of the top singles."""
    toks, muts = mutations(src)
    seen = {src}
    n = 0
    for m in muts:
        v = apply(toks, [m])
        if v is None or v in seen:
            continue
        seen.add(v); n += 1
        yield [m.label()], v
        if n >= max_variants:
            return
    pool = muts[:pair_pool]
    for i in range(len(pool)):
        for j in range(i + 1, len(pool)):
            v = apply(toks, [pool[i], pool[j]])
            if v is None or v in seen:
                continue
            seen.add(v); n += 1
            yield [pool[i].label(), pool[j].label()], v
            if n >= max_variants:
                return


def drop_forward_decls(src: str) -> str:
    """Remove `T __fk_cand_x(...);` prototypes when the definition is present, so a
    return/parameter type mutation on the definition cannot conflict with them."""
    for m in re.finditer(r"\b(__fk_cand_\w+)\s*\(", src):
        nm = m.group(1)
        if re.search(rf"\b{nm}\s*\([^;{{}}]*\)\s*\{{", src):
            src = re.sub(rf"(?m)^[^\n;{{}}]*\b{nm}\s*\([^;{{}}]*\)\s*;[ \t]*\n", "", src)
            break
    return src


# ---------------- counterexamples ----------------
def parse_args(s: str):
    """Inverse of verify.fmt_args: '(1, 2 (= -3), bytes.fromhex('00'), 'x')' -> tuple."""
    s = re.sub(r"(\d+) \(= -\d+\)", r"\1", s)
    v = eval(s, {"__builtins__": {}}, {"bytes": bytes})   # our own formatter's output only
    return v if isinstance(v, tuple) else (v,)


def _replay_ok(src: str, name: str, sig: str, ces: list) -> bool | None:
    """Variant agrees with the original on every known counterexample? None = can't build."""
    from .harness import CompileError, RecoveredFunction
    from .emu import EmuError
    try:
        rec = RecoveredFunction(src, name, sig)
    except (CompileError, KeyError, Exception):  # noqa: BLE001
        return None
    for args, want in ces:
        try:
            got = rec(*args).ret
        except EmuError:
            return False
        except Exception:  # noqa: BLE001
            return False
        if got != want:
            return False
    return True


# ---------------- optional LLM hook ----------------
def default_llm_hook(source: str, ces: list, sig: str) -> list:
    """No-op unless FAKKAK_REPAIR_LLM=1 and an LLM is configured. Returns [] on any problem."""
    if os.environ.get("FAKKAK_REPAIR_LLM") != "1" or not os.environ.get("FAKKAK_LLM"):
        return []
    try:
        from ..llm import complete
        ce_txt = "\n".join(f"input {a!r}: expected {w}" for a, w in ces[:5])
        txt = complete("This decompiled C function is wrong on these inputs (original binary outputs "
                       f"shown):\n{ce_txt}\n\nFix it. Keep the same function name and parameters. "
                       f"Reply with only C code.\n\n```c\n{source}\n```")
        m = re.search(r"```(?:c)?\n(.*?)```", txt, re.S)
        return [m.group(1) if m else txt]
    except Exception:  # noqa: BLE001
        return []


# ---------------- driver ----------------
@dataclass
class RepairResult:
    ok: bool
    tier: str = "none"
    source: str | None = None
    mutations: list = field(default_factory=list)
    tried: int = 0
    full_verifies: int = 0
    seconds: float = 0.0
    reason_en: str = ""
    reason_ar: str = ""

    def to_dict(self):
        return dict(self.__dict__)


def repair(binary: str, func, source: str, sig: str, name: str, counterexample: dict | None = None,
           n: int = 256, smt: bool = True, max_variants: int = MAX_VARIANTS,
           deadline: float | None = None, llm_hook=default_llm_hook, confirm: bool = True) -> RepairResult:
    """Search mutations of a refuted candidate for one that verifies. `deadline` = absolute
    time.time() bound (default now + FAKKAK_REPAIR_SECONDS)."""
    from .verify import verify
    t0 = time.time()
    deadline = deadline or (t0 + DEADLINE)
    ces = []
    if counterexample and counterexample.get("input") and "expected" in counterexample:
        try:
            ces.append((parse_args(counterexample["input"]), counterexample["expected"]))
        except Exception:  # noqa: BLE001
            pass
    res = RepairResult(ok=False)
    source = drop_forward_decls(source)

    def try_one(labels, v) -> bool:
        res.tried += 1
        if ces:
            ok = _replay_ok(v, name, sig, ces)
            if not ok:
                return False
        res.full_verifies += 1
        try:
            r = verify(binary, func, v, sig=sig, name=name, n=n, smt=smt)
        except Exception:  # noqa: BLE001
            return False
        if r["tier"] == "refuted":
            ce = r.get("counterexample") or {}
            if ce.get("input") and "expected" in ce:
                try:
                    ces.append((parse_args(ce["input"]), ce["expected"]))
                except Exception:  # noqa: BLE001
                    pass
            return False
        if r["tier"] not in PROVEN:
            return False                                  # never accept unverifiable
        if r["tier"] == "test_proven" and confirm:          # held-out check against overfitting
            r2 = verify(binary, func, v, sig=sig, name=name, n=4 * n, seed=20261210, smt=False)
            if r2["tier"] not in PROVEN:
                ce = r2.get("counterexample") or {}
                if ce.get("input") and "expected" in ce:
                    try:
                        ces.append((parse_args(ce["input"]), ce["expected"]))
                    except Exception:  # noqa: BLE001
                        pass
                return False
            r["reason_en"] += f"; held-out {r2.get('reason_en', '')}"
            r["reason_ar"] = r.get("reason_ar", "") + f"؛ وتأكيد بمدخلات جديدة: {r2.get('reason_ar', '')}"
        res.ok, res.tier, res.source, res.mutations = True, r["tier"], v, labels
        res.reason_en, res.reason_ar = r.get("reason_en", ""), r.get("reason_ar", "")
        return True

    for labels, v in variants(source, max_variants):
        if time.time() > deadline:
            res.reason_en = "deadline reached"
            break
        if try_one(labels, v):
            break
    if not res.ok and llm_hook and time.time() < deadline:
        for v in (llm_hook(source, ces, sig) or [])[:3]:
            if time.time() > deadline:
                break
            if try_one(["llm"], v):
                break
    res.seconds = round(time.time() - t0, 1)
    if not res.ok and not res.reason_en:
        res.reason_en = f"no verified variant among {res.tried} tried"
    if not res.ok:
        res.reason_ar = f"لم ينجح أي تعديل من {res.tried} في الوصول لكود مُثبت"
    return res
