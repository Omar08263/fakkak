"""Static ELF view for the agent: header, sections, symbols, imports, strings, functions,
disassembly and cross references. Pure Python (pyelftools + capstone), no network.

Addresses are always the file's own virtual addresses (as a disassembler shows them),
even for PIE binaries; the emulator rebases internally.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

CRT_NAMES = {
    "_start", "_init", "_fini", "deregister_tm_clones", "register_tm_clones",
    "__do_global_dtors_aux", "frame_dummy", "__libc_csu_init", "__libc_csu_fini",
    "_dl_relocate_static_pie", "__x86.get_pc_thunk.bx",
}
STR_RE = re.compile(rb"[\x20-\x7e]{4,}")


@dataclass
class FuncInfo:
    addr: int
    name: str
    size: int = 0          # bytes (0 = unknown, use sweep)
    source: str = "symbol"  # symbol | call-target | entry | main

    def to_dict(self):
        return {"addr": hex(self.addr), "name": self.name, "size": self.size, "source": self.source}


class ElfInfo:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        if self.data[:4] != b"\x7fELF":
            raise ValueError("ليس ملف ELF (not an ELF file); Mach-O/PE/.NET غير مدعومة بعد")
        self.elf = ELFFile(io.BytesIO(self.data))
        if self.elf["e_machine"] != "EM_X86_64":
            raise ValueError(f"المعمارية {self.elf['e_machine']} غير مدعومة بعد (x86-64 only)")
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.pie = self.elf["e_type"] == "ET_DYN"
        self._imports = None
        self._plt = None
        self._funcs = None
        self._strings = None

    # ---------- raw access ----------
    def bytes_at(self, addr: int, n: int) -> bytes:
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            lo = seg["p_vaddr"]
            if lo <= addr < lo + seg["p_filesz"]:
                off = seg["p_offset"] + (addr - lo)
                return self.data[off: off + min(n, lo + seg["p_filesz"] - addr)]
        raise ValueError(f"العنوان {addr:#x} غير موجود في الملف")

    def section_of(self, addr: int):
        for s in self.elf.iter_sections():
            if s["sh_addr"] and s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]:
                return s.name
        return None

    def text_range(self):
        t = self.elf.get_section_by_name(".text")
        return t["sh_addr"], t["sh_addr"] + t["sh_size"]

    # ---------- symbols / imports ----------
    def symbols(self):
        out = []
        for secname in (".symtab", ".dynsym"):
            s = self.elf.get_section_by_name(secname)
            if s is None:
                continue
            for sym in s.iter_symbols():
                if sym.name and sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                    out.append({"name": sym.name, "addr": sym["st_value"], "size": sym["st_size"],
                                "type": sym["st_info"]["type"][4:].lower(), "table": secname,
                                "defined": sym["st_shndx"] != "SHN_UNDEF"})
        return out

    def stripped(self) -> bool:
        return self.elf.get_section_by_name(".symtab") is None

    def imports(self) -> dict:
        """GOT slot address -> imported symbol name (from .rela.plt / .rela.dyn)."""
        if self._imports is None:
            self._imports = {}
            for s in self.elf.iter_sections():
                if not isinstance(s, RelocationSection):
                    continue
                symtab = self.elf.get_section(s["sh_link"]) if s["sh_link"] else None
                for r in s.iter_relocations():
                    if r["r_info_sym"] and symtab is not None:
                        name = symtab.get_symbol(r["r_info_sym"]).name
                        if name:
                            self._imports[r["r_offset"]] = name
        return self._imports

    def plt_map(self) -> dict:
        """PLT stub address -> imported function name (by decoding `jmp [rip+GOT]`)."""
        if self._plt is None:
            self._plt = {}
            imps = self.imports()
            for name in (".plt", ".plt.sec", ".plt.got"):
                s = self.elf.get_section_by_name(name)
                if s is None:
                    continue
                code, base = s.data(), s["sh_addr"]
                entry = 16
                for off in range(0, len(code), entry):
                    for ins in self.md.disasm(code[off:off + entry], base + off):
                        if ins.mnemonic in ("jmp", "bnd jmp") and ins.operands and ins.operands[0].type == X86_OP_MEM \
                                and ins.operands[0].mem.base and ins.reg_name(ins.operands[0].mem.base) == "rip":
                            got = ins.address + ins.size + ins.operands[0].mem.disp
                            if got in imps:
                                self._plt[base + off] = imps[got]
                            break
        return self._plt

    # ---------- strings ----------
    def strings(self, min_len: int = 4) -> list:
        if self._strings is None:
            out = []
            for s in self.elf.iter_sections():
                if s["sh_type"] == "SHT_NOBITS" or not s["sh_addr"] or s["sh_flags"] & 0x4:  # skip exec
                    continue
                if s.name in (".dynstr", ".interp", ".gnu.version", ".note.gnu.build-id", ".comment"):
                    continue
                if not (s["sh_flags"] & 0x2):  # not ALLOC
                    continue
                d = s.data()
                for m in STR_RE.finditer(d):
                    end = m.end()
                    if end < len(d) and d[end] != 0:
                        continue
                    out.append({"addr": s["sh_addr"] + m.start(), "section": s.name,
                                "text": m.group().decode("ascii")})
            self._strings = out
        return [x for x in self._strings if len(x["text"]) >= min_len]

    def string_at(self, addr: int):
        for s in self.strings(1):
            if s["addr"] <= addr < s["addr"] + len(s["text"]):
                return s["text"][addr - s["addr"]:]
        try:
            raw = self.bytes_at(addr, 128)
        except ValueError:
            return None
        z = raw.find(b"\0")
        if z >= 3 and all(0x20 <= c < 0x7f for c in raw[:z]):
            return raw[:z].decode()
        return None

    # ---------- functions ----------
    def find_main(self):
        for sym in self.symbols():
            if sym["name"] == "main" and sym["defined"]:
                return sym["addr"]
        for ins in self.md.disasm(self.bytes_at(self.elf["e_entry"], 200), self.elf["e_entry"]):
            if ins.mnemonic == "lea" and ins.op_str.startswith("rdi"):
                op = ins.operands[1]
                if op.type == X86_OP_MEM and op.mem.base and ins.reg_name(op.mem.base) == "rip":
                    return ins.address + ins.size + op.mem.disp
            if ins.mnemonic == "mov" and ins.op_str.startswith("rdi") and ins.operands[1].type == X86_OP_IMM:
                return ins.operands[1].imm
            if ins.mnemonic == "hlt":
                break
        return None

    def functions(self) -> list:
        if self._funcs is not None:
            return self._funcs
        lo, hi = self.text_range()
        found = {}
        for sym in self.symbols():
            if sym["type"] == "func" and sym["defined"] and lo <= sym["addr"] < hi:
                found.setdefault(sym["addr"], FuncInfo(sym["addr"], sym["name"], sym["size"], "symbol"))
        if not found:  # stripped: entry, main, and every direct call target inside .text
            e = self.elf["e_entry"]
            found[e] = FuncInfo(e, "_start", 0, "entry")
            m = self.find_main()
            if m:
                found[m] = FuncInfo(m, "main", 0, "main")
            code = self.bytes_at(lo, hi - lo)
            insns = list(self.md.disasm(code, lo))
            jtargets = set()
            for ins in insns:
                if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM:
                    t = ins.operands[0].imm
                    if lo <= t < hi and t not in found:
                        found[t] = FuncInfo(t, f"sub_{t:x}", 0, "call-target")
                elif ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                    jtargets.add(ins.operands[0].imm)
            # prologue heuristic: first real instruction after ret + alignment padding,
            # on a 16-byte boundary, that no jump inside .text targets
            after_ret = False
            for ins in insns:
                if ins.mnemonic in ("ret", "jmp", "hlt"):
                    after_ret = True
                    continue
                if ins.mnemonic.startswith("nop") or ins.mnemonic in ("int3", "xchg ax, ax"):
                    continue
                if after_ret and ins.address % 16 == 0 and ins.address not in jtargets \
                        and ins.address not in found:
                    found[ins.address] = FuncInfo(ins.address, f"sub_{ins.address:x}", 0, "prologue")
                after_ret = False
        funcs = sorted(found.values(), key=lambda f: f.addr)
        for i, f in enumerate(funcs):   # size from next start when unknown
            if not f.size:
                nxt = funcs[i + 1].addr if i + 1 < len(funcs) else hi
                f.size = nxt - f.addr
        self._funcs = funcs
        return funcs

    def crt_addrs(self) -> set:
        """Compiler/libc startup glue in a stripped binary: .init_array/.fini_array entries
        (frame_dummy, __do_global_dtors_aux) plus the functions they call or tail-jump to
        (register_tm_clones, deregister_tm_clones)."""
        if getattr(self, "_crt", None) is not None:
            return self._crt
        crt = set()
        for name in (".init_array", ".fini_array"):
            sec = self.elf.get_section_by_name(name)
            if sec is None:
                continue
            d = sec.data()
            if sec["sh_type"] == "SHT_NOBITS" or not d:
                continue
            for k in range(0, len(d) - 7, 8):
                v = int.from_bytes(d[k:k + 8], "little")
                if v:
                    crt.add(v)
            # PIE: the array holds 0 and the value lives in a RELATIVE relocation
            for rs in self.elf.iter_sections():
                if rs["sh_type"] not in ("SHT_RELA",):
                    continue
                for r in rs.iter_relocations():
                    if sec["sh_addr"] <= r["r_offset"] < sec["sh_addr"] + sec["sh_size"] and r["r_info_type"] == 8:
                        crt.add(r["r_addend"])
        funcs = {f.addr: f for f in self.functions()}
        for a in list(crt):
            if a not in funcs:
                continue
            for ins in self.func_insns(funcs[a], limit=200):
                if ins.mnemonic in ("call", "jmp") and ins.operands and ins.operands[0].type == X86_OP_IMM \
                        and ins.operands[0].imm in funcs and ins.operands[0].imm != a:
                    crt.add(ins.operands[0].imm)
        self._crt = crt
        return crt

    def user_functions(self) -> list:
        crt = self.crt_addrs() if self.stripped() else set()
        return [f for f in self.functions() if f.name not in CRT_NAMES and not f.name.startswith("_")
                and f.addr not in crt]

    def resolve(self, ref) -> FuncInfo:
        """ref = name, 'sub_401000', '0x401000' or int."""
        if isinstance(ref, int):
            addr = ref
        else:
            ref = str(ref).strip()
            for f in self.functions():
                if f.name == ref:
                    return f
            try:
                addr = int(ref.replace("sub_", "0x") if ref.startswith("sub_") else ref, 0)
            except ValueError:
                raise KeyError(f"الدالة '{ref}' غير موجودة") from None
        for f in self.functions():
            if f.addr <= addr < f.addr + max(f.size, 1):
                return f if f.addr == addr else FuncInfo(addr, f"sub_{addr:x}", f.addr + f.size - addr, "address")
        return FuncInfo(addr, f"sub_{addr:x}", 0, "address")

    def func_insns(self, f: FuncInfo, limit: int = 2000) -> list:
        """Instructions of a function: its symbol/next-function bounds, else a ret-aware sweep."""
        size = f.size or 4096
        code = self.bytes_at(f.addr, size)
        out, pending = [], f.addr
        for ins in self.md.disasm(code, f.addr):
            out.append(ins)
            if ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                pending = max(pending, ins.operands[0].imm)
            if len(out) >= limit:
                break
            if not f.size and ins.mnemonic == "ret" and ins.address >= pending:
                break
        # trim trailing padding after last ret
        while out and out[-1].mnemonic in ("nop", "int3", "hlt") and len(out) > 1:
            out.pop()
        return out

    # ---------- analysis helpers ----------
    def name_of(self, addr: int):
        plt = self.plt_map()
        if addr in plt:
            return plt[addr] + "@plt"
        for f in self.functions():
            if f.addr == addr:
                return f.name
        return None

    def mem_target(self, ins):
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base and ins.reg_name(op.mem.base) == "rip":
                return ins.address + ins.size + op.mem.disp
        return None

    def annotate(self, ins) -> str:
        if ins.mnemonic in ("call", "jmp") and ins.operands and ins.operands[0].type == X86_OP_IMM:
            n = self.name_of(ins.operands[0].imm)
            return f"<{n}>" if n else ""
        t = self.mem_target(ins)
        if t is not None:
            s = self.string_at(t)
            if s is not None:
                return f'"{s[:60]}"'
            imp = self.imports().get(t)
            if imp:
                return f"[GOT {imp}]"
            sec = self.section_of(t)
            return f"[{sec} {t:#x}]" if sec else ""
        return ""

    def back_edges(self, insns) -> list:
        """Backward jumps that really close a cycle: the jump target can reach the jump again
        (an O2 backward jump into a shared `return` epilogue is not a loop)."""
        if not insns:
            return []
        idx = {i.address: k for k, i in enumerate(insns)}

        def succ(k):
            i = insns[k]
            out = []
            if i.mnemonic.startswith("ret") or i.mnemonic in ("hlt", "ud2"):
                return out
            if i.mnemonic.startswith("j"):
                if i.operands and i.operands[0].type == X86_OP_IMM and i.operands[0].imm in idx:
                    out.append(idx[i.operands[0].imm])
                if i.mnemonic == "jmp":
                    return out
            if k + 1 < len(insns):
                out.append(k + 1)
            return out

        res = []
        for k, i in enumerate(insns):
            if not (i.mnemonic.startswith("j") and i.operands and i.operands[0].type == X86_OP_IMM):
                continue
            t = i.operands[0].imm
            if not (insns[0].address <= t <= i.address) or t not in idx:
                continue
            seen, stack = set(), [idx[t]]
            while stack:
                n = stack.pop()
                if n == k:
                    res.append((i.address, t))
                    break
                if n in seen:
                    continue
                seen.add(n)
                stack.extend(succ(n))
        return res

    def xrefs(self, f: FuncInfo) -> dict:
        insns = self.func_insns(f)
        calls, strs, data = [], [], []
        for ins in insns:
            if ins.mnemonic == "call":
                op = ins.operands[0] if ins.operands else None
                if op is not None and op.type == X86_OP_IMM:
                    calls.append({"at": hex(ins.address), "target": hex(op.imm),
                                  "name": self.name_of(op.imm) or f"sub_{op.imm:x}"})
                else:
                    t = self.mem_target(ins)
                    calls.append({"at": hex(ins.address), "target": "indirect",
                                  "name": (self.imports().get(t) if t else None) or ins.op_str})
            t = self.mem_target(ins)
            if t is not None and ins.mnemonic != "call":
                s = self.string_at(t)
                if s is not None:
                    strs.append({"at": hex(ins.address), "addr": hex(t), "text": s})
                else:
                    data.append({"at": hex(ins.address), "addr": hex(t), "section": self.section_of(t)})
        callers = []
        for g in self.functions():
            if g.addr == f.addr:
                continue
            try:
                for ins in self.func_insns(g):
                    if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM \
                            and ins.operands[0].imm == f.addr:
                        callers.append({"at": hex(ins.address), "from": g.name})
            except ValueError:
                pass
        return {"function": f.name, "addr": hex(f.addr), "calls": calls, "strings": strs,
                "data": data, "called_from": callers,
                "loops": [{"from": hex(a), "to": hex(b)} for a, b in self.back_edges(insns)]}

    STR_FUNCS = {"strlen", "strcmp", "strncmp", "strchr", "strrchr", "strcpy", "strstr", "atoi",
                 "strtol", "strtoul", "puts", "strdup"}
    BUF_FUNCS = {"memcmp", "memcpy", "memset", "memchr"}

    def guess_signature(self, f: FuncInfo) -> str:
        """Heuristic signature 'ret:args' via a linear taint pass. Args read before written are
        parameters; one whose taint reaches a memory base (or a str*/mem* libc call) is a pointer.
        A pointer followed by an int is buf+len, a lone pointer is a NUL-terminated str."""
        from fakkak.lifter import REGS
        order = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]

        def full(r):
            return REGS.get(r, (r, 8))[0]
        insns = self.func_insns(f, 400)
        taint = {r: {r} for r in order}
        written, used, ptr, slot = set(), [], set(), {}
        plt = self.plt_map()
        for ins in insns:
            if ins.mnemonic == "call":
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    callee = plt.get(ins.operands[0].imm, "")
                    for k, kind in ((self.STR_FUNCS, "str"), (self.BUF_FUNCS, "buf")):
                        if callee in k:
                            for a in taint.get("rdi", set()) | (taint.get("rsi", set()) if callee in
                                                                 ("strcmp", "strncmp", "memcmp", "strstr") else set()):
                                ptr.add(a)
                for r in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                    taint[r] = set(); written.add(r)
                continue
            try:
                rd, wr = ins.regs_access()
            except Exception:  # noqa: BLE001
                continue
            rd = [full(ins.reg_name(r)) for r in rd]
            wr = [full(ins.reg_name(r)) for r in wr]
            zero = ins.mnemonic in ("xor", "sub", "pxor") and len(ins.operands) == 2 and \
                ins.operands[0].type == ins.operands[1].type and ins.op_str.split(",")[0].strip() == \
                ins.op_str.split(",")[1].strip()
            if zero:
                rd = []
            for r in rd:
                if r in order and r not in written and r not in used:
                    used.append(r)
            src_taint, loads = set(), False
            for r in rd:
                src_taint |= taint.get(r, set())
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    base = full(ins.reg_name(op.mem.base)) if op.mem.base else None
                    if ins.mnemonic != "lea" and base and base not in ("rsp", "rbp", "rip"):
                        for a in taint.get(base, set()):
                            ptr.add(a)
                    if base in ("rsp", "rbp") and ins.mnemonic != "lea":
                        if op is ins.operands[0] and len(ins.operands) == 2 and ins.mnemonic.startswith("mov"):
                            slot[op.mem.disp] = set().union(*[taint.get(full(ins.reg_name(o.reg)), set())
                                                             for o in ins.operands[1:] if o.type != X86_OP_MEM and o.type != X86_OP_IMM] or [set()])
                        else:
                            src_taint = src_taint | slot.get(op.mem.disp, set())
                            loads = True
                    elif ins.mnemonic != "lea" and op is not ins.operands[0]:
                        loads = True
            if loads and not any(o.type == X86_OP_MEM and o.mem.base and
                                 full(ins.reg_name(o.mem.base)) in ("rsp", "rbp") for o in ins.operands):
                src_taint = set()
            for r in wr:
                if r in ("rflags", "rip", "rsp"):
                    continue
                taint[r] = set(src_taint) if not zero else set()
                written.add(r)
        nargs = max([order.index(r) + 1 for r in used] or [0])
        args, i = [], 0
        while i < nargs:
            r = order[i]
            if r in ptr and i + 1 < nargs and order[i + 1] not in ptr:
                args += ["buf", "len"]; i += 2
            elif r in ptr:
                args.append("str"); i += 1
            else:
                args.append("u64"); i += 1
        ret = "u64"
        for ins in reversed(insns):
            if ins.mnemonic in ("ret", "nop") or ins.mnemonic.startswith("j"):
                continue
            try:
                _, wr = ins.regs_access()
            except Exception:  # noqa: BLE001
                continue
            names = [ins.reg_name(r) for r in wr]
            if "eax" in names or "al" in names:
                ret = "u32"; break
            if "rax" in names:
                break
        return f"{ret}:{','.join(args) or 'void'}"


def disasm_lines(info: ElfInfo, insns) -> list:
    out = []
    for i in insns:
        note = info.annotate(i)
        out.append(f"{i.address:#x}: {i.bytes.hex():<20} {i.mnemonic} {i.op_str}".rstrip()
                   + (f"    ; {note}" if note else ""))
    return out
