"""Binary loading helpers: find `target` in a (possibly stripped) ELF and disassemble it.

The Seeker only ever gets the binary path. Locating the function works on stripped
binaries: entry point -> `lea rdi, [rip+main]` in _start -> the single direct call
from main into .text (calls into the PLT are libc).
"""
from __future__ import annotations

from dataclasses import dataclass

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile


@dataclass
class Func:
    addr: int
    insns: list          # capstone instructions (linear sweep until first ret / limit)

    def text(self) -> str:
        return "\n".join(f"{i.address:#x}: {i.mnemonic} {i.op_str}".rstrip() for i in self.insns)


class Binary:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            data = f.read()
        import io
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        text = self.elf.get_section_by_name(".text")
        self.text_lo = text["sh_addr"]
        self.text_hi = self.text_lo + text["sh_size"]

    def _bytes_at(self, addr: int, n: int) -> bytes:
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            lo = seg["p_vaddr"]
            if lo <= addr < lo + seg["p_filesz"]:
                off = seg["p_offset"] + (addr - lo)
                return self.data[off: off + min(n, lo + seg["p_filesz"] - addr)]
        raise ValueError(f"address {addr:#x} not mapped")

    def disasm(self, addr: int, limit: int = 400, stop_at_ret: bool = True) -> list:
        out = []
        for ins in self.md.disasm(self._bytes_at(addr, limit * 15), addr):
            out.append(ins)
            if len(out) >= limit or (stop_at_ret and ins.mnemonic in ("ret", "jmp") and ins.mnemonic == "ret"):
                break
        return out

    def symbol(self, name: str):
        s = self.elf.get_section_by_name(".symtab")
        if s is None:
            return None
        for sym in s.iter_symbols():
            if sym.name == name and sym["st_value"]:
                return sym["st_value"]
        return None

    def find_main(self) -> int:
        a = self.symbol("main")
        if a:
            return a
        for ins in self.disasm(self.elf["e_entry"], 40):
            if ins.mnemonic == "lea" and ins.op_str.startswith("rdi"):
                op = ins.operands[1]
                if op.type == X86_OP_MEM and op.mem.base and ins.reg_name(op.mem.base) == "rip":
                    return ins.address + ins.size + op.mem.disp
            if ins.mnemonic == "mov" and ins.op_str.startswith("rdi") and ins.operands[1].type == X86_OP_IMM:
                return ins.operands[1].imm
        raise RuntimeError("could not locate main")

    def find_target(self) -> int:
        a = self.symbol("target")
        if a:
            return a
        main = self.find_main()
        for ins in self.disasm(main, 200, stop_at_ret=False):
            if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                t = ins.operands[0].imm
                if self.text_lo <= t < self.text_hi and t != main:
                    return t
        raise RuntimeError("could not locate target")

    def target_func(self) -> Func:
        """Disassemble target. Follows a CFG-ish sweep: keeps going past ret while
        jump targets beyond the current point are still pending (for branchy code)."""
        start = self.find_target()
        insns = self.disasm(start, 600, stop_at_ret=False)
        pending_max = start
        out = []
        for ins in insns:
            out.append(ins)
            if ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                pending_max = max(pending_max, ins.operands[0].imm)
            if ins.mnemonic == "ret" and ins.address >= pending_max:
                break
        return Func(start, out)
