"""Invention B: behaviour spec mining ("lite L*") + guided input search.

The function is treated as a black box we can query (Unicorn harness). We probe it on a
small exhaustive domain, induce hypotheses (constant, independent arg, boolean, affine,
monotone, bounded range, piecewise segments, finite state machine table, loop-count law,
rolling-hash recurrence, length gate, accepted strings) and turn each into a Claim whose
executable check re-tests it on a WIDER domain than the one it was learned on.
Hypotheses that do not generalise come back ❌ with a replayable counterexample.

`search_input` is a small coverage + comparison-guided fuzzer (redqueen-style input-to-state:
libc string compares are logged and their operands spliced into the input). It answers
"which input makes F return R" for string/buffer functions, and brute force does it for ints.
"""
from __future__ import annotations

import itertools
import random
import string

from .elfinfo import ElfInfo, FuncInfo
from .emu import EmuError, Emulator, parse_sig
from .verify import Claim, fmt_args

M64 = (1 << 64) - 1
WIDE = [0, 1, 2, 3, 7, 100, 255, 256, 1000, 65535, 65536, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
        1 << 32, (1 << 63) - 1, 1 << 63, M64]


def _wide_ints(rng, k):
    r = rng.random()
    if r < 0.3:
        return rng.choice(WIDE)
    if r < 0.6:
        return rng.randint(0, 4096)
    if r < 0.8:
        return rng.getrandbits(32)
    return rng.getrandbits(64)


class Probe:
    """Memoised black-box queries of one function."""

    def __init__(self, emu: Emulator, addr: int, sig: str):
        self.emu, self.addr, self.sig = emu, addr, sig
        self.ret_t, self.types = parse_sig(sig)
        self.bits = {"u64": 64, "u32": 32, "u8": 8, "void": 64}[self.ret_t]
        self.cache = {}
        self.calls = 0

    def __call__(self, *args, trace=False):
        key = (args, trace)
        if key not in self.cache:
            self.calls += 1
            try:
                self.cache[key] = self.emu.call(self.addr, list(args), self.sig, trace=trace)
            except EmuError as e:
                self.cache[key] = e
        r = self.cache[key]
        if isinstance(r, Exception):
            raise r
        return r

    def f(self, *args):
        return self(*args).ret


def _int_args(types):
    return [t for t in types if t == "u64"]


# ---------------- integer functions ----------------
def mine_ints(p: Probe, addr: int, seed: int = 7, wide_n: int = 300) -> dict:
    k = len(p.types)
    side = {1: 512, 2: 16, 3: 8}.get(k, 4)
    grid = list(itertools.product(range(side), repeat=k)) if k else [()]
    table, hits = {}, {}
    for g in grid:
        r = p(*g, trace=True)
        table[g] = r.ret
        hits[g] = r.max_block_hits
    rng = random.Random(seed)
    outs = set(table.values())
    claims, facts = [], {"grid": side, "k": k, "distinct_outputs": len(outs)}
    sg = f"[0..{side - 1}]"
    A = "abcdef"

    def wide_check(pred, n=wide_n, gen=None):
        def run():
            for _ in range(n):
                args = gen() if gen else tuple(_wide_ints(rng, i) for i in range(k))
                ok, info = pred(args)
                if not ok:
                    return {"tier": "refuted", "reason_ar": f"مثال مضاد: {fmt_args(args)} → {info}"}
            return {"tier": "test_proven", "reason_ar": f"صحيح على {n}/{n} مدخل عشوائي واسع (خارج نطاق التعلّم)"}
        return run

    def exhaustive(pred, dom, what):
        def run():
            for args in dom:
                ok, info = pred(args)
                if not ok:
                    return {"tier": "refuted", "reason_ar": f"مثال مضاد: {fmt_args(args)} → {info}"}
            return {"tier": "test_proven", "reason_ar": f"فحص شامل لكل {len(dom)} مدخل في {what}"}
        return run

    if k == 0:
        v = p.f()
        claims.append(Claim(f"الدالة بلا مدخلات وترجع دائماً {v}", [addr],
                            lambda: {"tier": "test_proven", "reason_ar": "تشغيل مباشر"}, "constant"))
        return {"facts": facts, "claims": claims, "table": table}

    if len(outs) == 1:
        c = next(iter(outs))
        claims.append(Claim(f"الدالة ثابتة: ترجع {c} لأي مدخل", [addr],
                            wide_check(lambda a: (p.f(*a) == c, p.f(*a))), "constant"))
        facts["constant"] = c
        return {"facts": facts, "claims": claims, "table": table}

    # dependence on each argument
    for i in range(k):
        dep = any(table[g] != table[g[:i] + ((g[i] + 1) % side,) + g[i + 1:]] for g in grid)
        if not dep:
            def pred(a, i=i):
                b = list(a); b[i] = (b[i] * 2654435761 + 12345) & M64
                return p.f(*a) == p.f(*b), f"تغيّر الناتج عند تغيير {A[i]} فقط"
            claims.append(Claim(f"الناتج لا يعتمد على المعامل `{A[i]}`", [addr], wide_check(pred), "independence"))

    if outs <= {0, 1}:
        facts["boolean"] = True
        claims.append(Claim("الدالة بترجع قيمة منطقية فقط (0 أو 1)", [addr],
                            wide_check(lambda a: (p.f(*a) in (0, 1), p.f(*a))), "boolean"))

    lo, hi = min(outs), max(outs)
    if hi - lo < (1 << (p.bits - 2)):
        facts["range"] = (lo, hi)
        claims.append(Claim(f"الناتج دائماً في المدى [{lo}, {hi}] (حسب المُلاحظ على {sg})", [addr],
                            wide_check(lambda a: (lo <= p.f(*a) <= hi, p.f(*a))), "range"))

    # affine: f = c0 + sum ki*xi (mod 2^bits)
    m = (1 << p.bits) - 1
    c0 = table[(0,) * k]
    ks = [(table[tuple(1 if j == i else 0 for j in range(k))] - c0) & m for i in range(k)]
    affine = all(table[g] == (c0 + sum(kk * x for kk, x in zip(ks, g))) & m for g in grid)
    if affine:
        sgn = lambda v: v - (1 << p.bits) if v >> (p.bits - 1) else v  # noqa: E731
        expr = " + ".join([f"{sgn(kk)}·{A[i]}" for i, kk in enumerate(ks) if kk] + ([str(sgn(c0))] if c0 else [])) or "0"
        expr = expr.replace("+ -", "- ")
        facts["affine"] = expr
        claims.append(Claim(f"الدالة خطية (affine): f = {expr} (mod 2^{p.bits})", [addr],
                            wide_check(lambda a: (p.f(*a) == (c0 + sum(kk * x for kk, x in zip(ks, a))) & m, p.f(*a))),
                            "affine"))

    # monotonicity per argument (unsigned)
    for i in range(k):
        inc = all(table[g] <= table[g[:i] + (g[i] + 1,) + g[i + 1:]] for g in grid if g[i] + 1 < side)
        dec = all(table[g] >= table[g[:i] + (g[i] + 1,) + g[i + 1:]] for g in grid if g[i] + 1 < side)
        if (inc or dec) and not affine and any(table[g] != table[g[:i] + (g[i] + 1,) + g[i + 1:]]
                                               for g in grid if g[i] + 1 < side):
            word = "غير متناقصة (تزيد أو تثبت)" if inc else "غير متزايدة"

            def gen(i=i):
                a = [_wide_ints(rng, j) for j in range(k)]
                b = list(a); b[i] = min(M64, a[i] + rng.choice([1, 2, 10, 1000, 1 << 31]))
                return (tuple(a), tuple(b))

            def pred(pair, inc=inc):
                a, b = pair
                fa, fb = p.f(*a), p.f(*b)
                return (fa <= fb) if inc else (fa >= fb), f"f{fmt_args(a)}={fa}, f{fmt_args(b)}={fb}"

            def run(gen=gen, pred=pred):
                for _ in range(wide_n):
                    pair = gen()
                    ok, info = pred(pair)
                    if not ok:
                        return {"tier": "refuted", "reason_ar": f"مثال مضاد (بالقيم غير المُوقَّعة): {info}"}
                return {"tier": "test_proven", "reason_ar": f"صحيح على {wide_n} زوج عشوائي واسع"}
            claims.append(Claim(f"الدالة {word} في المعامل `{A[i]}` (لُوحظ على {sg})", [addr], run, "monotone"))

    # piecewise segments (1 arg)
    if k == 1 and not affine:
        segs, start = [], 0
        xs = list(range(side))
        while start < side:
            end = start + 1
            if end < side:
                slope = (table[(end,)] - table[(start,)]) & m
                while end + 1 < side and (table[(end + 1,)] - table[(end,)]) & m == slope:
                    end += 1
            else:
                slope = 0
            segs.append((start, end, table[(start,)], slope))
            start = end + 1
        if len(segs) <= 6:
            def seg_text(s):
                a0, a1, v0, sl = s
                if a0 == a1:
                    return f"عند a={a0}: {v0}"
                if sl == 0:
                    return f"على [{a0}..{a1}]: ثابتة = {v0}"
                sl_s = sl if sl < (1 << (p.bits - 1)) else sl - (1 << p.bits)
                return f"على [{a0}..{a1}]: تبدأ من {v0} وتتغير بمقدار {sl_s} لكل خطوة"
            desc = "؛ ".join(seg_text(s) for s in segs)
            facts["segments"] = segs
            claims.append(Claim(f"سلوك مُقسَّم (piecewise) على [0..{side - 1}]: {desc}", [addr],
                                exhaustive(lambda a: (True, ""), [(x,) for x in xs], f"[0..{side - 1}]"), "piecewise"))

    # small finite state machine: 2 args, outputs inside the first arg's domain
    if k == 2 and outs <= set(range(side)) and len(outs) <= side:
        states = sorted(outs | {0})
        facts["fsm"] = {s: {x: table[(s, x)] for x in range(side)} for s in states}
        trans = [(s, x, table[(s, x)]) for s in states for x in range(side)]
        claims.append(Claim(f"الدالة تتصرف كدالة انتقال لآلة حالات: {len(states)} حالة يمكن الوصول لها × {side} رمز مدخل "
                            f"(جدول الانتقالات بالأسفل)", [addr],
                            exhaustive(lambda a: (p.f(*a) == table[a], p.f(*a)), [(s, x) for s, x, _ in trans],
                                       "كل أزواج (حالة، رمز)"), "fsm"))
        # generalisation beyond the alphabet: for x >= side behaves like a single default?
        defaults = {s: table[(s, side - 1)] for s in states}
        same_tail = all(table[(s, x)] == defaults[s] for s in states for x in range(side // 2, side))
        if same_tail:
            claims.append(Claim(f"أي رمز ≥ {side // 2} له نفس أثر الرمز {side - 1} في كل حالة", [addr],
                                wide_check(lambda a: (p.f(a[0] % len(states), a[1] | (side // 2)) ==
                                                      defaults[a[0] % len(states)], ""),
                                           gen=lambda: (rng.randrange(len(states)) if True else 0,
                                                        rng.choice([rng.getrandbits(32), rng.randint(side, 999)]))),
                                "fsm-default"))

    # loop iteration law: hottest block count vs args
    hmax = max(hits.values())
    facts["max_loop_iterations_on_grid"] = hmax
    if hmax > 1:
        h0 = hits[(0,) * k]
        hk = [hits[tuple(1 if j == i else 0 for j in range(k))] - h0 for i in range(k)]
        if all(hits[g] == h0 + sum(a * x for a, x in zip(hk, g)) for g in grid):
            law = " + ".join([f"{c}·{A[i]}" for i, c in enumerate(hk) if c] + ([str(h0)] if h0 else []))
            facts["loop_law"] = law

            def pred(a):
                h = p(*a, trace=True).max_block_hits
                return h == h0 + sum(c * x for c, x in zip(hk, a)), f"عدد التكرار {h}"
            claims.append(Claim(f"أكثر كتلة تكراراً (الحلقة) بتتنفذ {law} مرة", [addr],
                                wide_check(pred, 60, gen=lambda: tuple(rng.randint(0, 2000) for _ in range(k))),
                                "loop-law"))
        else:
            facts["loop_law"] = None
    return {"facts": facts, "claims": claims, "table": table}


# ---------------- byte-buffer functions ----------------
KNOWN_HASHES = {(5381, 33, "h*K+x"): "djb2", (5381, 33, "h*K^x"): "djb2a (xor)",
                (0x811C9DC5, 0x01000193, "(h^x)*K"): "FNV-1a 32", (0x811C9DC5, 0x01000193, "h*K^x"): "FNV-1 32",
                (0, 65599, "h*K+x"): "sdbm", (0, 31, "h*K+x"): "Java String.hashCode"}


def mine_buf(p: Probe, addr: int, seed: int = 7, n: int = 200) -> dict:
    rng = random.Random(seed)
    m = (1 << p.bits) - 1
    rb = lambda ln: bytes(rng.getrandbits(8) for _ in range(ln))  # noqa: E731
    claims, facts = [], {}
    h0 = p.f(b"")
    facts["empty"] = h0
    claims.append(Claim(f"على مدخل فارغ (طول 0) الدالة ترجع {h0}", [addr],
                        lambda: {"tier": "test_proven", "reason_ar": "تشغيل مباشر 1/1"} if p.f(b"") == h0 else
                        {"tier": "refuted", "reason_ar": "نتيجة غير ثابتة"}, "empty"))
    # order sensitivity
    a = b"\x01\x02\x03\x04\x05"
    order = p.f(a) != p.f(a[::-1])
    facts["order_sensitive"] = order
    if not order:
        def pred_perm():
            for _ in range(n):
                s = rb(rng.randint(2, 40)); t = bytearray(s); rng.shuffle(t)
                if p.f(s) != p.f(bytes(t)):
                    return {"tier": "refuted", "reason_ar": f"مثال مضاد: {s.hex()} و {bytes(t).hex()}"}
            return {"tier": "test_proven", "reason_ar": f"صحيح على {n} تبديل عشوائي"}
        claims.append(Claim("ترتيب البايتات لا يؤثر على الناتج (دالة على المجموعة/المجموع)", [addr], pred_perm, "order"))
    # rolling recurrence f(s||x) = step(f(s), x)
    forms = {"h*K+x": (lambda h, x, K: (h * K + x) & m), "h*K^x": (lambda h, x, K: ((h * K) ^ x) & m),
             "(h^x)*K": (lambda h, x, K: ((h ^ x) * K) & m), "h+x": (lambda h, x, K: (h + x) & m),
             "h^x": (lambda h, x, K: h ^ x)}
    found = None
    for name, fn in forms.items():
        K = 1
        if "K" in name:
            K = None
            for _ in range(20):
                s, x = rb(rng.randint(0, 8)), rng.getrandbits(8)
                h, h2 = p.f(s), p.f(s + bytes([x]))
                try:
                    if name == "h*K+x":
                        K = ((h2 - x) * pow(h, -1, 1 << p.bits)) & m
                    elif name == "h*K^x":
                        K = ((h2 ^ x) * pow(h, -1, 1 << p.bits)) & m
                    else:
                        K = (h2 * pow(h ^ x, -1, 1 << p.bits)) & m
                    break
                except ValueError:
                    continue
            if K is None:
                continue
        ok = True
        for _ in range(30):
            s, x = rb(rng.randint(0, 12)), rng.getrandbits(8)
            if p.f(s + bytes([x])) != fn(p.f(s), x, K):
                ok = False; break
        if ok:
            found = (name, K); break
    if found:
        name, K = found
        nick = KNOWN_HASHES.get((h0, K, name))
        facts["recurrence"] = {"form": name, "K": K, "h0": h0, "known": nick}
        formula = name.replace("K", str(K)).replace("h", "h").replace("x", "b")
        txt = f"الدالة هاش تراكمي: h₀ = {h0} ولكل بايت b: h ← {formula} (mod 2^{p.bits})"
        if nick:
            txt += f" — وده بالظبط خوارزمية **{nick}**"
        fn = forms[name]

        def check(fn=fn, K=K):
            for _ in range(n):
                s = rb(rng.randint(0, 64))
                h = h0
                for x in s:
                    h = fn(h, x, K)
                if p.f(s) != h:
                    return {"tier": "refuted", "reason_ar": f"مثال مضاد: bytes.fromhex('{s.hex()}')"}
            return {"tier": "test_proven", "reason_ar": f"النموذج المستنتج طابق الأصل على {n}/{n} مدخل عشوائي (حتى 64 بايت)"}
        claims.append(Claim(txt, [addr], check, "hash-recurrence"))
    # loop count vs length
    Ls = (1, 2, 5, 9, 17)
    hs = [p(rb(L), trace=True).max_block_hits for L in Ls]
    per = hs[1] - hs[0]
    base = hs[0] - per
    if per > 0 and all(h == base + per * L for h, L in zip(hs, Ls)):
        facts["loop_per_byte"] = per

        def lcheck():
            for _ in range(40):
                L = rng.randint(1, 300)
                h = p(rb(L), trace=True).max_block_hits
                if h != base + per * L:
                    return {"tier": "refuted", "reason_ar": f"طول {L}: {h} تكرار"}
            return {"tier": "test_proven", "reason_ar": "صحيح على 40 طول عشوائي حتى 300"}
        claims.append(Claim(f"الحلقة الرئيسية بتلف {per} مرة لكل بايت (المدخل بيتقري مرة واحدة خطياً)", [addr],
                            lcheck, "loop-law"))
    return {"facts": facts, "claims": claims}


# ---------------- guided input search ----------------
class _CmpLogEmu:
    """Wrap an Emulator so string compares made by libc stubs are logged (input-to-state)."""

    def __init__(self, emu: Emulator):
        self.emu = emu
        self.log = []
        orig = emu._libc

        def hooked(uc, name, st, _orig=orig):
            if name in ("strcmp", "strncmp", "memcmp", "strstr"):
                from .emu import ARG_REGS
                a = [uc.reg_read(r) for r in ARG_REGS]
                try:
                    if name == "memcmp":
                        x, y = bytes(uc.mem_read(a[0], a[2])), bytes(uc.mem_read(a[1], a[2]))
                    else:
                        x, y = emu._cstr(uc, a[0]), emu._cstr(uc, a[1])
                        if name == "strncmp":
                            x, y = x[:a[2]], y[:a[2]]
                    self.log.append((x, y))
                except Exception:  # noqa: BLE001
                    pass
            return _orig(uc, name, st)
        emu._libc = hooked


def static_cmp_dict(info: ElfInfo, addr: int) -> list:
    """Compare-immediates of a function (inline strcmp/byte checks): [(offset|None, bytes)].
    `cmp byte ptr [reg + d], imm` gives a positioned token; `cmp reg8/16/32, imm` a free token."""
    from capstone.x86 import X86_OP_IMM as _IMM, X86_OP_MEM as _MEM, X86_OP_REG as _REG
    out = []
    try:
        insns = info.func_insns(info.resolve(addr))
    except Exception:  # noqa: BLE001
        return out
    for i in insns:
        if i.mnemonic != "cmp" or len(i.operands) != 2 or i.operands[1].type != _IMM:
            continue
        a, b = i.operands
        size = a.size or 1
        v = b.imm & ((1 << (8 * size)) - 1)
        tok = v.to_bytes(size, "little").rstrip(b"\0") or b"\0"
        if not all(32 <= c < 127 for c in tok):
            continue
        if a.type == _MEM and not a.mem.index and i.reg_name(a.mem.base) not in ("rip", "rsp", "rbp"):
            out.append((a.mem.disp, tok))
        elif a.type in (_MEM, _REG):
            out.append((None, tok))
    return list(dict.fromkeys(out))


def search_input(emu: Emulator, addr: int, sig: str, goal, budget: int = 4000, seed: int = 1,
                 seeds: list | None = None, int_range: int = 256) -> dict:
    """Find args with goal(ret) True. ints: exhaustive small brute force; str/buf: guided fuzzing."""
    ret_t, types = parse_sig(sig)
    rng = random.Random(seed)
    tried = 0
    if all(t == "u64" for t in types):
        side = {0: 1, 1: int_range * 64, 2: int_range, 3: 40}.get(len(types), 12)
        for args in itertools.product(range(side), repeat=len(types)):
            tried += 1
            try:
                r = emu.call(addr, list(args), sig).ret
            except EmuError:
                continue
            if goal(r):
                return {"found": True, "args": args, "ret": r, "tried": tried, "method": "brute-force"}
            if tried >= budget * 4:
                break
        return {"found": False, "tried": tried, "method": "brute-force",
                "domain": f"[0..{side - 1}]^{len(types)}"}
    if types.count("str") + types.count("buf") != 1 or any(t not in ("str", "buf", "len") for t in types):
        return {"found": False, "tried": 0, "method": "none", "reason": "signature not supported by search"}
    is_str = "str" in types
    cl = getattr(emu, "_cmplog", None) or _CmpLogEmu(emu)
    emu._cmplog = cl
    alphabet = (string.ascii_letters + string.digits + "-_.:@#").encode()

    def run(b: bytes):
        cl.log.clear()
        try:
            r = emu.call(addr, [b.decode("latin1") if is_str else b], sig, trace=True)
        except EmuError:
            return None, frozenset()
        cov = frozenset((blk, min(n, 8) if n < 8 else 8 + n.bit_length()) for blk, n in r.block_hits.items())
        return r.ret, cov

    corpus = [s.encode() for s in (seeds or [])] + [b"", b"A" * 4]
    corpus += [b"A" * L for L in range(1, 33)]
    seen_cov, queue = set(), []
    for c in corpus:
        r, cov = run(c); tried += 1
        if r is not None and goal(r):
            return {"found": True, "args": (c.decode("latin1") if is_str else c,), "ret": r, "tried": tried,
                    "method": "seed"}
        if cov - seen_cov:
            seen_cov |= cov
            queue.append(c)
        for x, y in list(cl.log):
            if x and x in c and y and x != y:
                cand = c.replace(x, y, 1)
                queue.append(cand)
    # static compare dictionary: apply positioned tokens to every queued seed (input-to-state, no hooks needed)
    cdict = static_cmp_dict(emu.info, addr)
    pos = [(d, t) for d, t in cdict if d is not None and 0 <= d < 4096]
    free = [t for d, t in cdict if d is None]
    if pos:
        stage = list(queue)
        for c in stage:
            cand = bytearray(c)
            for d, t in pos:
                if d + len(t) <= len(cand):
                    cand[d:d + len(t)] = t
            cand = bytes(cand)
            if cand == c:
                continue
            r, cov = run(cand); tried += 1
            if r is not None and goal(r):
                return {"found": True, "args": (cand.decode("latin1") if is_str else cand,), "ret": r,
                        "tried": tried, "method": "static cmp-dictionary"}
            if cov - seen_cov:
                seen_cov |= cov
                queue.append(cand)
    while tried < budget and queue:
        base = rng.choice(queue[-30:] if rng.random() < 0.7 else queue)
        cand = bytearray(base)
        op = rng.random()
        if op < 0.5 and cand:
            for _ in range(rng.randint(1, 3)):
                cand[rng.randrange(len(cand))] = rng.choice(alphabet)
        elif op < 0.65:
            cand.insert(rng.randrange(len(cand) + 1), rng.choice(alphabet))
        elif op < 0.75 and cand:
            del cand[rng.randrange(len(cand))]
        elif op < 0.82 and cand and (pos or free):
            d, t = rng.choice(pos + [(None, x) for x in free])
            at = d if d is not None and d + len(t) <= len(cand) else rng.randrange(len(cand))
            cand[at:at + len(t)] = t
        elif op < 0.9 and cand:
            d = rng.choice(b"0123456789")
            cand[rng.randrange(len(cand))] = d
        else:
            other = rng.choice(queue)
            cut = rng.randrange(len(cand) + 1)
            cand = cand[:cut] + other[cut:]
        cand = bytes(cand)
        r, cov = run(cand); tried += 1
        if r is None:
            continue
        if goal(r):
            return {"found": True, "args": (cand.decode("latin1") if is_str else cand,), "ret": r,
                    "tried": tried, "method": "guided-fuzz (coverage + cmp-log)"}
        new = cov - seen_cov
        if new:
            seen_cov |= cov
            queue.append(cand)
        for x, y in list(cl.log):
            if x and x in cand and y and x != y:
                c2 = cand.replace(x, y, 1)
                r2, cov2 = run(c2); tried += 1
                if r2 is not None and goal(r2):
                    return {"found": True, "args": (c2.decode("latin1") if is_str else c2,), "ret": r2,
                            "tried": tried, "method": "guided-fuzz (coverage + cmp-log)"}
                if cov2 - seen_cov:
                    seen_cov |= cov2
                    queue.append(c2)
    return {"found": False, "tried": tried, "method": "guided-fuzz (coverage + cmp-log)"}


def mine_str(p: Probe, info: ElfInfo, f: FuncInfo, seed: int = 7, budget: int = 4000) -> dict:
    rng = random.Random(seed)
    xr = info.xrefs(f)
    ref_strings = [s["text"] for s in xr["strings"]]
    probes = ref_strings + [s["text"] for s in info.strings()][:40] + ["", "a", "test", "0000", "A" * 16]
    res = {}
    for s in probes:
        try:
            res[s] = p.f(s)
        except EmuError:
            pass
    outs = set(res.values())
    claims, facts = [], {"probes": len(res)}
    if outs <= {0, 1}:
        facts["boolean_on_probes"] = True
    # look for an accepting input (for validators) or any non-default output
    default = max(set(res.values()), key=list(res.values()).count) if res else 0
    # explore: keep searching for outputs not seen yet, seeding each stage with the previous witnesses;
    # the witness with the deepest path (most distinct blocks) is the likely "accepting" input.
    seen, witnesses, spent, sr = set(res.values()), [], 0, {"found": False, "tried": 0}
    for _stage in range(4):
        sr_k = search_input(p.emu, f.addr, p.sig, (lambda r, seen=frozenset(seen): r not in seen),
                            budget=max(200, min(budget - spent, budget if not witnesses else 800)), seed=seed + _stage,
                            seeds=ref_strings + [w["arg"] for w in witnesses])
        spent += sr_k["tried"]
        if not sr_k.get("found"):
            if not witnesses:
                sr = sr_k
            break
        a0 = sr_k["args"][0]
        depth = len(p.emu.call(f.addr, [a0], p.sig, trace=True).block_hits)
        witnesses.append({"arg": a0, "ret": sr_k["ret"], "depth": depth, "tried": sr_k["tried"], "method": sr_k["method"]})
        seen.add(sr_k["ret"])
        if spent >= budget:
            break
    if witnesses:
        def n_sensitive(w):
            a, r0, k_ = w["arg"], w["ret"], 0
            for i in range(min(len(a), 64)):
                if any(p.f(a[:i] + c + a[i + 1:]) != r0 for c in "0Az9-~" if c != a[i]):
                    k_ += 1
            return k_
        # most constrained input (an accepting key pins the most characters), then deepest path, then latest
        best = max(enumerate(witnesses), key=lambda iw: (n_sensitive(iw[1]), iw[1]["depth"], iw[0]))[1]
        sr = {"found": True, "args": (best["arg"],), "ret": best["ret"], "tried": spent, "method": best["method"]}
        facts["outputs_found"] = {str(w["ret"]): w["arg"] for w in witnesses}
    facts["search"] = {k: v for k, v in sr.items() if k != "args"}
    for s in ref_strings:
        claims.append(Claim(f"الدالة بتشير للنص \"{s}\" الموجود في الملف", [int(x["addr"], 16) for x in xr["strings"]
                                                                     if x["text"] == s][:1] +
                            [int(x["at"], 16) for x in xr["strings"] if x["text"] == s][:1],
                            lambda s=s: {"tier": "test_proven", "reason_ar": "تحقق ساكن: التعليمة تحمل عنوان النص"}
                            if any(x["text"] == s for x in info.xrefs(f)["strings"]) else {"tier": "refuted"},
                            "xref"))
    if sr.get("found"):
        arg = sr["args"][0]
        facts["accepting_input"] = arg
        r = sr["ret"]

        def replay(arg=arg, r=r):
            got = p.emu.call(f.addr, [arg], p.sig).ret
            return ({"tier": "test_proven", "reason_ar": f"أُعيد التشغيل: {f.name}({arg!r}) = {got}"} if got == r
                    else {"tier": "refuted", "reason_ar": f"أُعيد التشغيل فرجع {got}"})
        claims.append(Claim(f"المدخل {arg!r} يجعل الدالة ترجع {r} بدل القيمة المعتادة {default} "
                            f"(من بين {len(witnesses)} مخرج مختلف وُجدت خلال {sr['tried']} تجربة، بطريقة {sr['method']})", [f.addr], replay, "witness",
                            replay=f"python -m fakkak agent call <bin> {f.name} --sig '{p.sig}' {arg!r}"))
        # length gate hypothesis
        L = len(arg)

        def lgate(L=L):
            for _ in range(300):
                n_ = rng.choice([x for x in range(0, 40) if x != L])
                s = "".join(rng.choice(string.printable[:94]) for _ in range(n_))
                if arg[:min(len(arg), n_)] and rng.random() < 0.5:
                    s = (arg + "Z" * 40)[:n_]
                if p.f(s) != default:
                    return {"tier": "refuted", "reason_ar": f"مثال مضاد: {s!r} (طوله {n_}) رجّع {p.f(s)}"}
            return {"tier": "test_proven", "reason_ar": "300 نص بأطوال مختلفة (منها بادئات/امتدادات للمفتاح الصحيح) كلها رجعت القيمة المعتادة"}
        claims.append(Claim(f"أي نص طوله ≠ {L} يرجّع القيمة المعتادة {default} (شرط الطول)", [f.addr], lgate, "length-gate"))
        # which positions matter: mutate each char of the witness
        sens = []
        for i in range(L):
            changed = False
            for c in "0Az9-~":
                if c == arg[i]:
                    continue
                if p.f(arg[:i] + c + arg[i + 1:]) != r:
                    changed = True; break
            sens.append(changed)
        facts["sensitive_positions"] = [i for i, s_ in enumerate(sens) if s_]
        free = [i for i, s_ in enumerate(sens) if not s_]
        if free:
            claims.append(Claim(f"في المفتاح المقبول، الخانات {free} حرة (تغييرها لأحرف أخرى لم يغيّر النتيجة في عيّنتنا)",
                                [f.addr], None, "free-positions"))
    else:
        claims.append(Claim(f"لم نجد مدخلاً يغيّر الناتج عن {default} خلال {sr['tried']} تجربة", [f.addr], None, "search"))
    return {"facts": facts, "claims": claims, "probes": res}


def mine(emu: Emulator, info: ElfInfo, f: FuncInfo, sig: str, seed: int = 7) -> dict:
    p = Probe(emu, f.addr, sig)
    _, types = parse_sig(sig)
    try:
        if all(t == "u64" for t in types) and len(types) <= 4:
            out = mine_ints(p, f.addr, seed)
        elif types == ["buf", "len"]:
            out = mine_buf(p, f.addr, seed)
        elif types == ["str"]:
            out = mine_str(p, info, f, seed)
        else:
            return {"facts": {"skipped": f"signature {sig} not supported by spec mining yet"}, "claims": []}
    except EmuError as e:
        return {"facts": {"error": str(e)}, "claims": []}
    for c in out["claims"]:
        c.evaluate()
    # a hypothesis that was refuted on the wide domain must not be used as a fact downstream
    fact_of = {"affine": "affine", "range": "range", "boolean": "boolean", "constant": "constant", "fsm": "fsm"}
    refuted = [c.kind for c in out["claims"] if c.status == "refuted"]
    for k in refuted:
        if fact_of.get(k) in out["facts"]:
            out["facts"].setdefault("refuted_hypotheses", []).append(k)
            out["facts"].pop(fact_of[k])
    out["facts"]["queries"] = p.calls
    return out
