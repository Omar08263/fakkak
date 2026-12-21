"""Loop-capable fallback lifter: x86-64 -> C with gotos.

The symbolic lifter (lifter.py) rejects back-edges. This fallback keeps every
register as a C variable and the four condition flags as C variables, and turns
each jump target into a label. The output is flat but exact; it is used only when
the acyclic lifter hits a loop. Memory operands (other than lea) and calls are
not supported (LiftError).
"""
from __future__ import annotations

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from .lifter import MASK, M64, REGS, LiftError

_ALL = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15"]
_SIGNED = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}


def _cond(cc):
    alias = {"z": "e", "nz": "ne", "nae": "b", "c": "b", "nc": "ae", "nb": "ae", "na": "be",
             "nbe": "a", "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}
    cc = alias.get(cc, cc)
    t = {"e": "zf", "ne": "!zf", "s": "sf", "ns": "!sf", "l": "(sf != of)", "ge": "(sf == of)",
         "le": "(zf || sf != of)", "g": "(!zf && sf == of)", "b": "cf", "ae": "!cf",
         "be": "(cf || zf)", "a": "(!cf && !zf)", "o": "of", "no": "!of"}
    if cc not in t:
        raise LiftError(f"unsupported condition {cc}")
    return t[cc]


def lift_loops(func, max_insns: int = 400, binary=None) -> str:
    insns = list(func.insns)
    if len(insns) > max_insns:
        raise LiftError("function too large for loop lifter")
    by_addr = {i.address: i for i in insns}
    targets = set()
    for i in insns:
        if (i.mnemonic == "jmp" or i.mnemonic.startswith("j")) and i.operands \
                and i.operands[0].type == X86_OP_IMM:
            if i.operands[0].imm not in by_addr:
                raise LiftError("jump outside function")
            targets.add(i.operands[0].imm)
        elif i.mnemonic == "jmp" or i.mnemonic.startswith("j"):
            if not (i.mnemonic == "jmp" and i.operands and i.operands[0].type == X86_OP_REG
                    and binary is not None):
                raise LiftError("indirect jump")
    out = []
    emit = out.append
    # ---- static facts: rip-relative lea constants, stack-pointer deltas ----
    consts = {}      # reg -> absolute address from `lea reg, [rip+d]`
    delta, rsp_at, rbp_delta = 0, {}, None
    for i in insns:
        rsp_at[i.address] = delta
        mn, ops = i.mnemonic, i.operands
        if mn == "push":
            delta -= 8
        elif mn == "pop":
            delta += 8
        elif mn in ("sub", "add") and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == "rsp" \
                and ops[1].type == X86_OP_IMM:
            delta += -ops[1].imm if mn == "sub" else ops[1].imm
        elif mn == "mov" and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == "rbp" \
                and ops[1].type == X86_OP_REG and i.reg_name(ops[1].reg) == "rsp":
            rbp_delta = delta
        elif mn == "lea" and ops[1].type == X86_OP_MEM and ops[1].mem.base and \
                i.reg_name(ops[1].mem.base) == "rip" and ops[0].size == 8:
            consts.setdefault(i.reg_name(ops[0].reg), i.address + i.size + ops[1].mem.disp)
    tables = {}      # base addr -> list of int32 entries
    jump_targets = []
    uses_stk = [False]

    def table_entries(base):
        if base not in tables:
            ents = []
            for k in range(256):
                try:
                    raw = binary._bytes_at(base + 4 * k, 4)
                except ValueError:
                    break
                v = int.from_bytes(raw, "little", signed=True)
                if (base + v) not in by_addr:
                    break
                ents.append(v)
            if not ents:
                raise LiftError("empty jump table")
            tables[base] = ents
            for v in ents:
                targets.add(base + v)
                jump_targets.append(base + v)
        return tables[base]

    def stk_index(ins, op):
        mo = op.mem
        if mo.index or mo.segment or not mo.base:
            return None
        b = ins.reg_name(mo.base)
        if b == "rsp":
            d = rsp_at[ins.address]
        elif b == "rbp" and rbp_delta is not None:
            d = rbp_delta
        else:
            return None
        return 4096 + d + mo.disp

    def rd(ins, op, size=None):
        size = size or op.size
        if op.type == X86_OP_IMM:
            return f"0x{op.imm & MASK[size]:x}ULL"
        if op.type == X86_OP_REG:
            base, s = REGS[ins.reg_name(op.reg)]
            return base if s == 8 else f"({base} & 0x{MASK[s]:x}ULL)"
        if op.type == X86_OP_MEM:
            mo = op.mem
            if mo.base and mo.index and not mo.segment and size == 4 and mo.scale == 4:
                bn = ins.reg_name(mo.base)
                if bn in consts and not mo.disp:
                    ents = table_entries(consts[bn])
                    return (f"((uint64_t)(uint32_t)T_{consts[bn]:x}[(({rd(ins, type('o', (), {'type': X86_OP_REG, 'reg': mo.index, 'size': 8})())}) % {len(ents)}ULL)])")
            si = stk_index(ins, op)
            if si is not None and 0 <= si < 8192 and size in (1, 2, 4, 8):
                uses_stk[0] = True
                return f"ld{size}({si})"
        raise LiftError("memory operand not supported")

    def wr(ins, op, val):
        if op.type == X86_OP_MEM:
            si = stk_index(ins, op)
            if si is not None and 0 <= si < 8192 and op.size in (1, 2, 4, 8):
                uses_stk[0] = True
                emit(f"st{op.size}({si}, {val});")
                return
        if op.type != X86_OP_REG:
            raise LiftError("store not supported")
        base, s = REGS[ins.reg_name(op.reg)]
        if s == 8:
            emit(f"{base} = {val};")
        elif s == 4:
            emit(f"{base} = ({val}) & 0xffffffffULL;")
        else:
            m = MASK[s]
            emit(f"{base} = ({base} & 0x{(~m) & M64:x}ULL) | (({val}) & 0x{m:x}ULL);")

    def zs(r, s):
        emit(f"zf = ({r} == 0); sf = (({r} >> {s * 8 - 1}) & 1);")

    for ins in insns:
        if ins.address in targets:
            emit(f"L_{ins.address:x}:;")
        mn, ops = ins.mnemonic, ins.operands
        s = ops[0].size if ops else 8
        m = f"0x{MASK[s]:x}ULL"
        msb = f"0x{1 << (s * 8 - 1):x}ULL"
        if mn.startswith("nop") or mn in ("endbr64",):
            continue
        if mn == "leave":
            continue
        if mn in ("sub", "add", "mov") and ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) in ("rsp",):
            continue
        if mn == "mov" and ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) == "rbp" \
                and ops[1].type == X86_OP_REG and ins.reg_name(ops[1].reg) == "rsp":
            continue
        if mn == "lea" and ops[1].type == X86_OP_MEM and ops[1].mem.base and ins.reg_name(ops[1].mem.base) == "rip":
            wr(ins, ops[0], f"0x{ins.address + ins.size + ops[1].mem.disp:x}ULL"); continue
        if mn == "jmp" and ops[0].type == X86_OP_REG:
            r = rd(ins, ops[0])
            bases = [b for b, e in tables.items()]
            if not bases:
                raise LiftError("indirect jump (not a jump table)")
            seen = set()
            for b in bases:
                for v in tables[b]:
                    t = (b + v) & M64
                    if t not in seen:
                        seen.add(t)
                        emit(f"if ({r} == 0x{t:x}ULL) goto L_{t:x};")
            emit("return 0; /* unreachable */"); continue
        if mn == "notrack":
            continue
        if mn in ("push", "pop"):
            if ops[0].type == X86_OP_REG and REGS[ins.reg_name(ops[0].reg)][0] in \
                    ("rbx", "rbp", "r12", "r13", "r14", "r15"):
                continue
            raise LiftError("push/pop of non callee-saved")
        if mn == "ret":
            emit("return rax;"); continue
        if mn == "jmp":
            emit(f"goto L_{ops[0].imm:x};"); continue
        if mn.startswith("j"):
            emit(f"if ({_cond(mn[1:])}) goto L_{ops[0].imm:x};"); continue
        if mn in ("mov", "movabs"):
            wr(ins, ops[0], rd(ins, ops[1], s)); continue
        if mn == "movzx":
            wr(ins, ops[0], rd(ins, ops[1])); continue
        if mn in ("movsx", "movsxd"):
            wr(ins, ops[0], f"((uint64_t)(int64_t)({_SIGNED[ops[1].size]})({rd(ins, ops[1])}) & {m})"); continue
        if mn == "lea":
            mo = ops[1].mem
            if mo.segment:
                raise LiftError("segment lea")
            e = []
            if mo.base:
                e.append(rd(ins, type("o", (), {"type": X86_OP_REG, "reg": mo.base, "size": 8})()))
            if mo.index:
                idx = rd(ins, type("o", (), {"type": X86_OP_REG, "reg": mo.index, "size": 8})())
                e.append(f"({idx} * {mo.scale}ULL)")
            if mo.disp or not e:
                e.append(f"0x{mo.disp & M64:x}ULL")
            wr(ins, ops[0], f"(({' + '.join(e)}) & {m})"); continue
        if mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == ops[1].type == X86_OP_REG \
                and ops[0].reg == ops[1].reg:
            wr(ins, ops[0], "0ULL"); emit("zf = 1; sf = 0; cf = 0; of = 0;"); continue
        if mn in ("add", "sub", "and", "or", "xor", "cmp"):
            a, b = rd(ins, ops[0]), rd(ins, ops[1], s)
            emit(f"{{ uint64_t a_ = {a}, b_ = {b};")
            if mn == "add":
                emit(f"uint64_t r_ = (a_ + b_) & {m}; cf = r_ < a_; of = (((a_ ^ r_) & (b_ ^ r_) & {msb}) != 0);")
            elif mn in ("sub", "cmp"):
                emit(f"uint64_t r_ = (a_ - b_) & {m}; cf = a_ < b_; of = (((a_ ^ b_) & (a_ ^ r_) & {msb}) != 0);")
            else:
                op = {"and": "&", "or": "|", "xor": "^"}[mn]
                emit(f"uint64_t r_ = (a_ {op} b_) & {m}; cf = 0; of = 0;")
            zs("r_", s)
            if mn != "cmp":
                wr(ins, ops[0], "r_")
            emit("}"); continue
        if mn == "test":
            emit(f"{{ uint64_t r_ = ({rd(ins, ops[0])} & {rd(ins, ops[1], s)}) & {m}; cf = 0; of = 0;")
            zs("r_", s); emit("}"); continue
        if mn == "imul" and len(ops) >= 2:
            a, b = (rd(ins, ops[1]), rd(ins, ops[2], s)) if len(ops) == 3 else (rd(ins, ops[0]), rd(ins, ops[1], s))
            wr(ins, ops[0], f"(({a}) * ({b}) & {m})"); continue
        if mn in ("shl", "sal", "shr", "sar"):
            k = "1" if len(ops) == 1 else rd(ins, ops[1], 1)
            kk = f"(({k}) & {s * 8 - 1})"
            a = rd(ins, ops[0])
            if mn in ("shl", "sal"):
                v = f"(({a} << {kk}) & {m})"
            elif mn == "shr":
                v = f"({a} >> {kk})"
            else:
                v = f"((uint64_t)((int64_t)(({_SIGNED[s]}){a}) >> {kk}) & {m})"
            emit(f"if ({kk} != 0) {{ uint64_t r_ = {v};")
            wr(ins, ops[0], "r_"); zs("r_", s); emit("}"); continue
        if mn == "not":
            wr(ins, ops[0], f"((~{rd(ins, ops[0])}) & {m})"); continue
        if mn == "neg":
            emit(f"{{ uint64_t a_ = {rd(ins, ops[0])}; uint64_t r_ = (0ULL - a_) & {m}; cf = (a_ != 0); of = ((a_ & r_ & {msb}) != 0);")
            zs("r_", s); wr(ins, ops[0], "r_"); emit("}"); continue
        if mn in ("inc", "dec"):
            d = "+" if mn == "inc" else "-"
            emit(f"{{ uint64_t a_ = {rd(ins, ops[0])}; uint64_t r_ = (a_ {d} 1ULL) & {m};")
            emit(f"of = (r_ == {msb}) == {1 if mn == 'inc' else 0} && a_ != r_ ? ((a_ ^ r_) & {msb}) != 0 : 0;")
            zs("r_", s); wr(ins, ops[0], "r_"); emit("}"); continue
        if mn.startswith("cmov"):
            wr(ins, ops[0], f"({_cond(mn[4:])} ? {rd(ins, ops[1], s)} : {rd(ins, ops[0])})"); continue
        if mn.startswith("set"):
            wr(ins, ops[0], f"({_cond(mn[3:])} ? 1ULL : 0ULL)"); continue
        raise LiftError(f"loop lifter: unsupported instruction {mn} {ins.op_str}")
    emit("return rax;")
    pre = ""
    for b, ents in tables.items():
        pre += f"static const int32_t T_{b:x}[] = {{" + ", ".join(str(v) for v in ents) + "};\n"
    if uses_stk[0]:
        pre += ("static uint8_t stk[8192];\n#include <string.h>\n"
                + "".join(f"static uint64_t ld{n}(int o) {{ uint64_t v = 0; memcpy(&v, stk + o, {n}); return v; }}\n"
                          f"static void st{n}(int o, uint64_t v) {{ memcpy(stk + o, &v, {n}); }}\n" for n in (1, 2, 4, 8)))
    decl = "    uint64_t " + " = 0, ".join(_ALL) + " = 0;\n    int zf = 0, sf = 0, cf = 0, of = 0;\n"
    decl += "    rdi = a; rsi = b; (void)rbx; (void)rbp; (void)r8; (void)r9; (void)r10; (void)r11;\n"
    decl = decl.replace("rdi = 0", "rdi = 0").replace("rsi = 0", "rsi = 0")
    body = "\n".join("    " + l for l in out)
    return pre + "uint64_t target(uint64_t a, uint64_t b) {\n" + decl + body + "\n}"
