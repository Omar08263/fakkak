"""A tiny symbolic x86-64 lifter: binary -> C.

The baseline (no-LLM) Seeker. It symbolically executes `target` from its entry,
forks on every conditional jump (acyclic paths only), and emits C with one fresh
temporary per computed value, so the output stays linear in size.

What it handles: integer ALU ops, lea, shifts, mul/div (incl. the multiply-high
trick gcc uses for division by constants), cmov/setcc, stack slots at -O0,
constant loads from .rodata, table lookups (constant .rodata base + symbolic index,
recovered as a C byte array), forward branches (emitted as if/else), and gcc's
relative jump tables for dense `switch` (the `jmp reg` is resolved: the bound comes
from the dominating `cmp/ja` or an `and` mask, each case is lifted as its own path).
What it does NOT handle (and says so): loops (back-edges), calls, pointer
dereferences of symbolic values, SIMD. Those are exactly the levels where the
Hider beats it and the LLM Seeker has to take over.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from .binary import Binary

M64 = (1 << 64) - 1
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: M64}
SINT = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}
UINT = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}


class LiftError(Exception):
    pass


def _regtable():
    t = {}
    for base in "abcd":
        t[f"r{base}x"] = (f"r{base}x", 8); t[f"e{base}x"] = (f"r{base}x", 4)
        t[f"{base}x"] = (f"r{base}x", 2); t[f"{base}l"] = (f"r{base}x", 1)
    for n in ("si", "di", "bp", "sp"):
        t[f"r{n}"] = (f"r{n}", 8); t[f"e{n}"] = (f"r{n}", 4)
        t[n] = (f"r{n}", 2); t[f"{n}l"] = (f"r{n}", 1)
    for i in range(8, 16):
        t[f"r{i}"] = (f"r{i}", 8); t[f"r{i}d"] = (f"r{i}", 4)
        t[f"r{i}w"] = (f"r{i}", 2); t[f"r{i}b"] = (f"r{i}", 1)
    return t


REGS = _regtable()
HIGH8 = {"ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx"}   # bits 8..15 of the base register


@dataclass(frozen=True)
class E:
    """A 64-bit symbolic value: C expression text, or a known constant."""
    s: str
    const: int | None = None

    @staticmethod
    def c(v: int) -> "E":
        v &= M64
        return E(f"0x{v:x}ULL" if v > 9 else f"{v}ULL", v)


@dataclass(frozen=True)
class SP:
    """A stack pointer value: entry rsp + off."""
    off: int


@dataclass
class State:
    regs: dict = field(default_factory=dict)
    mem: dict = field(default_factory=dict)     # stack offset -> (value, size)
    flags: tuple | None = None
    visited: frozenset = frozenset()
    bounds: dict = field(default_factory=dict)  # expr text -> inclusive unsigned max on this path


class Lifter:
    def __init__(self, binary: Binary, max_steps: int = 4000):
        self.bin = binary
        self.max_steps = max_steps
        self.steps = 0
        self.ntemp = 0
        self.cache = {}
        self.tables = {}
        self.globals = []
        self._out, self._ind = [], "    "
        self.defs = {}      # temp name -> defining expression text
        self.treads = {}    # temp name -> (table base, offset expr, size) for .rodata reads
        self.jump_tables = []   # (jmp address, table base, n entries) resolved

    # ---------------- helpers ----------------
    def insn_at(self, addr):
        if addr not in self.cache:
            for ins in self.bin.disasm(addr, 64, stop_at_ret=False):
                self.cache.setdefault(ins.address, ins)
        if addr not in self.cache:
            raise LiftError(f"cannot decode at {addr:#x}")
        return self.cache[addr]

    def temp(self, e: E, out: list, ind: str) -> E:
        if e.const is not None or e.s.isidentifier():
            return e
        self.ntemp += 1
        name = f"t{self.ntemp}"
        out.append(f"{ind}uint64_t {name} = {e.s};")
        self.defs[name] = e.s
        return E(name)

    @staticmethod
    def mask(e: E, size: int) -> E:
        if size == 8:
            return e
        if e.const is not None:
            return E.c(e.const & MASK[size])
        return E(f"(({e.s}) & 0x{MASK[size]:x}ULL)")

    @staticmethod
    def sx(e: E, size: int) -> str:
        """signed C view of the low `size` bytes."""
        if size == 8:
            return f"(int64_t)({e.s})"
        return f"(int64_t)({SINT[size]})({UINT[size]})({e.s})"

    def binop(self, op, a: E, b: E, size: int) -> E:
        if a.const is not None and b.const is not None:
            A, B = a.const, b.const
            v = {"+": A + B, "-": A - B, "*": A * B, "^": A ^ B, "&": A & B, "|": A | B}[op]
            return E.c(v & MASK[size])
        return self.mask(E(f"({a.s} {op} {b.s})"), size)

    # ---------------- operands ----------------
    def addr_of(self, ins, op, st):
        m = op.mem
        disp = m.disp
        base = ins.reg_name(m.base) if m.base else None
        index = ins.reg_name(m.index) if m.index else None
        if base == "rip":
            return ("abs", ins.address + ins.size + disp)
        bval = self.get_reg(base, st) if base else None
        ival = self.get_reg(index, st) if index else None
        if isinstance(bval, SP):
            if ival is not None:
                raise LiftError("indexed stack access")
            return ("stack", bval.off + disp)
        terms = []
        cpart = disp
        if bval is not None:
            if bval.const is not None:
                cpart += bval.const
            else:
                terms.append(bval.s)
        if ival is not None:
            if isinstance(ival, SP):
                raise LiftError("sp as index")
            if ival.const is not None:
                cpart += ival.const * m.scale
            else:
                terms.append(f"{ival.s} * {m.scale}ULL" if m.scale != 1 else ival.s)
        if not terms:
            return ("abs", cpart & M64)
        sym = E("(" + " + ".join(terms) + ")")
        if self._data_section(cpart & M64) is not None:
            # constant base inside a data section + symbolic offset: a table lookup
            return ("table", (cpart & M64, sym))
        e = E(f"({sym.s} + 0x{cpart & M64:x}ULL)") if cpart else sym
        return ("sym", E(f"({e.s})"))

    def _data_section(self, addr):
        """(start, end) of the read-only/data section holding addr, if any."""
        for sec in self.bin.elf.iter_sections():
            name = sec.name
            if name not in (".rodata", ".data", ".data.rel.ro") or sec["sh_type"] == "SHT_NOBITS":
                continue
            lo = sec["sh_addr"]
            if lo <= addr < lo + sec["sh_size"]:
                return lo, lo + sec["sh_size"]
        return None

    def table_read(self, base, off: E, size, out, ind) -> E:
        """Recover a lookup table: dump the section bytes from `base` to the section's end
        as a C array and index it with the symbolic offset."""
        if base not in self.tables:
            lo, hi = self._data_section(base)
            raw = self.bin._bytes_at(base, min(hi - base, 4096))
            name = f"D{len(self.tables)}"
            self.tables[base] = name
            self.globals.append(f"static const unsigned char {name}[{len(raw) + 8}] = {{"
                                + ", ".join(str(x) for x in raw) + "};")
        name = self.tables[base]
        self.ntemp += 1
        t = f"t{self.ntemp}"
        out.append(f"{ind}uint64_t {t} = 0; __builtin_memcpy(&{t}, {name} + ({off.s}), {size});")
        self.treads[t] = (base, off, size)
        return E(t)

    def get_reg(self, name, st):
        if name in HIGH8:
            v = st.regs.get(HIGH8[name])
            if v is None or isinstance(v, SP):
                raise LiftError(f"read of undefined register {name}")
            if v.const is not None:
                return E.c((v.const >> 8) & 0xFF)
            return E(f"((({v.s}) >> 8) & 0xffULL)")
        base, size = REGS[name]
        v = st.regs.get(base)
        if v is None:
            raise LiftError(f"read of undefined register {base}")
        if isinstance(v, SP):
            if size != 8:
                raise LiftError("partial sp read")
            return v
        return self.mask(v, size)

    def read(self, ins, op, st, size=None):
        size = size or op.size
        if op.type == X86_OP_IMM:
            return self.mask(E.c(op.imm), size)
        if op.type == X86_OP_REG:
            return self.get_reg(ins.reg_name(op.reg), st)
        if op.type == X86_OP_MEM:
            kind, a = self.addr_of(ins, op, st)
            if kind == "stack":
                if a not in st.mem:
                    raise LiftError(f"read of uninitialised stack slot {a}")
                v, s = st.mem[a]
                return v if isinstance(v, SP) else self.mask(v, min(size, s))
            if kind == "abs":
                try:
                    raw = self.bin._bytes_at(a, size)
                except ValueError as ex:
                    raise LiftError(str(ex))
                return E.c(int.from_bytes(raw[:size], "little"))
            if kind == "table":
                return self.table_read(a[0], a[1], size, self._out, self._ind)
            raise LiftError("load through symbolic pointer")
        raise LiftError("bad operand")

    def write(self, ins, op, st, val, out, ind):
        size = op.size
        if op.type == X86_OP_REG and ins.reg_name(op.reg) in HIGH8:
            base = HIGH8[ins.reg_name(op.reg)]
            old = st.regs.get(base, E.c(0))
            if isinstance(old, SP):
                raise LiftError("partial write to sp")
            st.regs[base] = self.temp(
                E(f"(({old.s} & 0xffffffffffff00ffULL) | (({val.s} & 0xffULL) << 8))"), out, ind)
            return
        if op.type == X86_OP_REG:
            base, _ = REGS[ins.reg_name(op.reg)]
            if isinstance(val, SP):
                st.regs[base] = val
                return
            if size == 8:
                st.regs[base] = self.temp(val, out, ind)
            elif size == 4:
                st.regs[base] = self.temp(self.mask(val, 4), out, ind)
            else:
                old = st.regs.get(base, E.c(0))
                if isinstance(old, SP):
                    raise LiftError("partial write to sp")
                m = MASK[size]
                st.regs[base] = self.temp(
                    E(f"(({old.s} & 0x{(~m) & M64:x}ULL) | ({val.s} & 0x{m:x}ULL))"), out, ind)
            return
        if op.type == X86_OP_MEM:
            kind, a = self.addr_of(ins, op, st)
            if kind != "stack":
                raise LiftError("store outside the stack")
            st.mem[a] = (val if isinstance(val, SP) else self.temp(val, out, ind), size)
            return
        raise LiftError("bad destination")

    # ---------------- flags / conditions ----------------
    def cond(self, cc, st) -> str:
        f = st.flags
        if f is None:
            raise LiftError("condition with unknown flags")
        kind, a, b, s = f
        if kind == "cmp":
            ua, ub = a.s, b.s
            sa, sb = self.sx(a, s), self.sx(b, s)
            table = {"e": f"{ua} == {ub}", "ne": f"{ua} != {ub}", "a": f"{ua} > {ub}",
                     "ae": f"{ua} >= {ub}", "b": f"{ua} < {ub}", "be": f"{ua} <= {ub}",
                     "g": f"{sa} > {sb}", "ge": f"{sa} >= {sb}", "l": f"{sa} < {sb}",
                     "le": f"{sa} <= {sb}",
                     "s": f"{self.sx(self.binop('-', a, b, s), s)} < 0",
                     "ns": f"{self.sx(self.binop('-', a, b, s), s)} >= 0"}
        else:  # result-based flags (test / logic ops / arithmetic)
            r = a
            sr = self.sx(r, s)
            table = {"e": f"{r.s} == 0", "ne": f"{r.s} != 0", "s": f"{sr} < 0", "ns": f"{sr} >= 0"}
            if kind == "logic":   # CF = OF = 0
                table.update({"g": f"{sr} > 0", "ge": f"{sr} >= 0", "l": f"{sr} < 0",
                              "le": f"{sr} <= 0", "a": f"{r.s} != 0", "ae": "1",
                              "b": "0", "be": f"{r.s} == 0"})
        alias = {"z": "e", "nz": "ne", "nae": "b", "c": "b", "nc": "ae", "nb": "ae", "na": "be",
                 "nbe": "a", "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}
        cc = alias.get(cc, cc)
        if cc not in table:
            raise LiftError(f"unsupported condition {cc} after {kind}")
        return f"({table[cc]})"

    # ---------------- execution ----------------
    def run(self, addr, st: State, out: list, ind: str):
        while True:
            self.steps += 1
            if self.steps > self.max_steps:
                raise LiftError("path explosion")
            if addr in st.visited:
                raise LiftError("loop (back-edge) not supported")
            st.visited = st.visited | {addr}
            ins = self.insn_at(addr)
            nxt = ins.address + ins.size
            mn = ins.mnemonic
            ops = ins.operands
            if mn in ("nop", "endbr64") or mn.startswith("nop"):
                addr = nxt; continue
            if mn == "ret":
                rax = st.regs.get("rax")
                if rax is None or isinstance(rax, SP):
                    raise LiftError("return value undefined")
                out.append(f"{ind}return {rax.s};")
                return
            if mn == "jmp":
                if ops[0].type != X86_OP_IMM:
                    self.jump_table(ins, st, out, ind)
                    return
                addr = ops[0].imm; continue
            if mn.startswith("j"):
                c = self.cond(mn[1:], st)
                if ops[0].type != X86_OP_IMM:
                    raise LiftError("indirect jcc")
                taken, fall = copy.deepcopy(st), st
                self._learn_bound(mn[1:], taken, fall)
                out.append(f"{ind}if {c} {{")
                self.run(ops[0].imm, taken, out, ind + "    ")
                out.append(f"{ind}}}")
                addr = nxt; continue
            self.step(ins, st, out, ind)
            addr = nxt

    # ---------------- jump tables ----------------
    def _learn_bound(self, cc, taken, fall):
        """Record `x <= C` (unsigned) on whichever side of a cmp-with-constant branch implies it."""
        f = taken.flags
        if not f or f[0] != "cmp" or f[2] is None or f[2].const is None or f[1].const is not None:
            return
        x, c = f[1].s, f[2].const
        cc = {"nbe": "a", "na": "be", "nae": "b", "c": "b", "nb": "ae", "nc": "ae"}.get(cc, cc)
        side = {"a": (fall, c), "be": (taken, c), "b": (taken, c - 1), "ae": (fall, c - 1)}.get(cc)
        if side and side[1] >= 0:
            side[0].bounds[x] = min(side[1], side[0].bounds.get(x, M64))

    def _names(self, text, depth=6):
        """Temp names reachable from an expression through their definitions."""
        import re
        seen, todo = [], re.findall(r"\bt\d+\b", text)
        while todo and depth:
            nxt = []
            for n in todo:
                if n not in seen:
                    seen.append(n)
                    nxt += re.findall(r"\bt\d+\b", self.defs.get(n, ""))
            todo, depth = nxt, depth - 1
        return seen

    def _index_bound(self, off: E, st, scale: int):
        """How many table entries can the offset reach on this path? From a dominating
        unsigned compare on the index, or from an `& (2^k-1)` mask on it."""
        import re
        cands = [off.s] + self._names(off.s)
        for n in cands:
            if n in st.bounds:
                return st.bounds[n] + 1
        best = None
        for n in cands:      # an `& (2^k-1)` mask on the index (top-level of its definition)
            d = self.defs.get(n, n)
            for m in re.finditer(r"& (0x[0-9a-f]+|\d+)ULL\)", d):
                v = int(m.group(1), 0)
                if v and v & (v + 1) == 0 and v < 4096:
                    best = v + 1 if best is None else min(best, v + 1)
            if best is not None:
                return best
        return None

    def jump_table(self, ins, st, out, ind):
        """Resolve gcc's PIC jump table: target = T + sext32(T[idx])."""
        tgt = self.read(ins, ins.operands[0], st, 8)
        if isinstance(tgt, SP) or tgt.const is not None:
            raise LiftError("indirect jump")
        reads = [n for n in self._names(tgt.s) if n in self.treads and self.treads[n][2] == 4]
        if not reads:
            raise LiftError("indirect jump (not a jump table)")
        base, off, _ = self.treads[reads[0]]
        n = self._index_bound(off, st, 4)
        text_lo, text_hi = self.bin.text_lo, self.bin.text_hi
        targets = []
        for k in range(n if n is not None else 512):
            try:
                raw = self.bin._bytes_at(base + 4 * k, 4)
            except ValueError:
                break
            t = (base + int.from_bytes(raw, "little", signed=True)) & M64
            if not text_lo <= t < text_hi:
                if n is not None:
                    raise LiftError("jump-table entry outside .text")
                break
            targets.append(t)
        if not targets:
            raise LiftError("empty jump table")
        self.jump_tables.append((ins.address, base, len(targets)))
        # Same target for several indices (holes -> default) are merged into one case.
        groups = {}
        for k, t in enumerate(targets):
            groups.setdefault(t, []).append(k)
        for t, ks in groups.items():
            conds = " || ".join(f"{off.s} == {4 * k}ULL" for k in ks)
            out.append(f"{ind}if ({conds}) {{")
            self.run(t, copy.deepcopy(st), out, ind + "    ")
            out.append(f"{ind}}}")
        out.append(f"{ind}return 0; /* jump table index out of range: unreachable */")

    def step(self, ins, st, out, ind):
        mn, ops = ins.mnemonic, ins.operands
        self._out, self._ind = out, ind
        R = lambda i, size=None: self.read(ins, ops[i], st, size)
        W = lambda v, i=0: self.write(ins, ops[i], st, v, out, ind)
        s = ops[0].size if ops else 8

        if mn in ("mov", "movabs"):
            W(R(1, s)); return
        if mn == "movzx":
            W(R(1)); return
        if mn in ("movsx", "movsxd"):
            W(self.mask(E(f"(uint64_t){self.sx(R(1), ops[1].size)}"), s)); return
        if mn == "lea":
            kind, a = self.addr_of(ins, ops[1], st)
            if kind == "stack":
                W(SP(a)); return
            if kind == "abs":
                W(E.c(a)); return
            if kind == "table":
                a = E(f"({a[1].s} + 0x{a[0]:x}ULL)")
            W(self.mask(a, s)); return
        if mn == "push":
            v = R(0, 8)
            sp = st.regs["rsp"]; sp = SP(sp.off - 8); st.regs["rsp"] = sp
            st.mem[sp.off] = (v, 8); return
        if mn == "pop":
            sp = st.regs["rsp"]; v, _ = st.mem[sp.off]
            st.regs["rsp"] = SP(sp.off + 8)
            W(v); return
        if mn == "leave":
            st.regs["rsp"] = st.regs["rbp"]
            sp = st.regs["rsp"]; v, _ = st.mem[sp.off]
            st.regs["rbp"] = v; st.regs["rsp"] = SP(sp.off + 8); return
        if mn in ("add", "sub") and ops[0].type == X86_OP_REG and isinstance(st.regs.get(REGS.get(ins.reg_name(ops[0].reg), (None, 0))[0]), SP):
            sp = st.regs[REGS[ins.reg_name(ops[0].reg)][0]]
            d = R(1).const
            if d is None:
                raise LiftError("symbolic sp arithmetic")
            W(SP(sp.off + d if mn == "add" else sp.off - d)); return
        if mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
                and ops[0].reg == ops[1].reg:
            W(E.c(0)); st.flags = ("logic", E.c(0), None, s); return
        if mn in ("add", "sub", "and", "or", "xor"):
            a, b = R(0), R(1, s)
            op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}[mn]
            r = self.temp(self.binop(op, a, b, s), out, ind)
            W(r)
            st.flags = ("cmp", a, b, s) if mn == "sub" else (("logic" if op in "&|^" else "arith"), r, None, s)
            return
        if mn == "imul" and len(ops) >= 2:
            a, b = (R(1), R(2, s)) if len(ops) == 3 else (R(0), R(1, s))
            W(self.binop("*", a, b, s)); st.flags = None; return
        if mn in ("mul", "imul") and len(ops) == 1:
            if s != 8:
                raise LiftError("narrow one-operand mul")
            a, b = self.get_reg("rax", st), R(0)
            if mn == "mul":
                prod = f"((unsigned __int128)({a.s}) * (unsigned __int128)({b.s}))"
            else:
                prod = f"((__int128)(int64_t)({a.s}) * (__int128)(int64_t)({b.s}))"
            hi = self.temp(E(f"(uint64_t)({prod} >> 64)"), out, ind)
            lo = self.temp(self.binop("*", a, b, 8), out, ind)
            st.regs["rax"], st.regs["rdx"] = lo, hi; st.flags = None; return
        if mn == "div":
            rdx = st.regs.get("rdx")
            if not (isinstance(rdx, E) and self.mask(rdx, s).const == 0):
                raise LiftError("div with non-zero high half")
            a, b = self.get_reg({8: "rax", 4: "eax"}.get(s, "rax"), st), R(0)
            q = self.temp(E(f"({a.s} / {b.s})"), out, ind)
            r = self.temp(E(f"({a.s} % {b.s})"), out, ind)
            st.regs["rax"], st.regs["rdx"] = q, r; st.flags = None; return
        if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
            a = R(0)
            if len(ops) == 1:
                k = E.c(1)
            else:
                k = R(1)
            bits = s * 8
            kk = E(f"({k.s} & {bits - 1})") if k.const is None else E.c(k.const & (bits - 1))
            if kk.const == 0:
                return
            if mn in ("shl", "sal"):
                r = self.mask(E(f"({a.s} << {kk.s})"), s)
            elif mn == "shr":
                r = E(f"({a.s} >> {kk.s})")
            elif mn == "sar":
                r = self.mask(E(f"(uint64_t)({self.sx(a, s)} >> {kk.s})"), s)
            elif mn == "rol":
                r = self.mask(E(f"(({a.s} << {kk.s}) | ({a.s} >> ({bits} - {kk.s})))"), s)
            else:
                r = self.mask(E(f"(({a.s} >> {kk.s}) | ({a.s} << ({bits} - {kk.s})))"), s)
            r = self.temp(r, out, ind)
            W(r); st.flags = ("arith", r, None, s); return
        if mn == "not":
            W(self.mask(E(f"(~{R(0).s})"), s)); return
        if mn == "neg":
            r = self.temp(self.mask(E(f"(0ULL - {R(0).s})"), s), out, ind)
            W(r); st.flags = ("arith", r, None, s); return
        if mn in ("inc", "dec"):
            r = self.temp(self.binop("+" if mn == "inc" else "-", R(0), E.c(1), s), out, ind)
            W(r); st.flags = ("arith", r, None, s); return
        if mn == "cmp":
            st.flags = ("cmp", R(0), R(1, s), s); return
        if mn == "test":
            st.flags = ("logic", self.temp(self.binop("&", R(0), R(1, s), s), out, ind), None, s); return
        if mn.startswith("cmov"):
            c = self.cond(mn[4:], st)
            W(E(f"({c} ? {R(1).s} : {R(0).s})")); return
        if mn.startswith("set"):
            c = self.cond(mn[3:], st)
            W(E(f"({c} ? 1ULL : 0ULL)")); return
        if mn == "cdqe":
            st.regs["rax"] = self.temp(E(f"(uint64_t){self.sx(self.get_reg('eax', st), 4)}"), out, ind); return
        if mn == "cqo":
            st.regs["rdx"] = self.temp(E(f"({self.sx(self.get_reg('rax', st), 8)} < 0 ? 0xffffffffffffffffULL : 0ULL)"), out, ind); return
        if mn == "cdq":
            st.regs["rdx"] = self.temp(E(f"({self.sx(self.get_reg('eax', st), 4)} < 0 ? 0xffffffffULL : 0ULL)"), out, ind); return
        if mn == "call":
            raise LiftError("calls not supported")
        raise LiftError(f"unsupported instruction: {mn} {ins.op_str}")

    def lift(self) -> str:
        func = self.bin.target_func()
        for ins in func.insns:
            self.cache.setdefault(ins.address, ins)
        st = State(regs={"rdi": E("a"), "rsi": E("b"), "rsp": SP(0)})
        for r in ("rbp", "rbx", "r12", "r13", "r14", "r15"):   # callee-saved: opaque, only saved/restored
            st.regs[r] = E.c(0)
        st.mem[0] = (E.c(0xDEAD0000), 8)  # return address
        body = []
        try:
            self.run(func.addr, st, body, "    ")
        except LiftError as e:
            if "loop" not in str(e):
                raise
            from .looplift import lift_loops
            return lift_loops(func, binary=self.bin)
        if not body[-1].startswith("    return"):
            body.append("    return 0; /* unreachable */")
        pre = "".join(g + "\n" for g in self.globals)
        return (pre + "uint64_t target(uint64_t a, uint64_t b) {\n" + "\n".join(body) + "\n}")


def lift_binary(path: str) -> str:
    return Lifter(Binary(path)).lift()
