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

    def rip_refs(self) -> list:
        """Absolute addresses of rip-relative memory operands (constants, tables)."""
        from capstone.x86 import X86_OP_MEM
        out = []
        for i in self.insns:
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base and i.reg_name(op.mem.base) == "rip":
                    out.append(i.address + i.size + op.mem.disp)
            if i.mnemonic == "lea" and "rip" in i.op_str:
                pass
        return sorted(set(out))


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

    def data_dump(self, func: "Func", qwords: int = 32) -> str:
        """Show the data a function reads through rip-relative addresses, as uint64 words,
        so a Seeker can recover lookup tables (reading .rodata is fair: it is in the binary)."""
        lines = []
        for a in func.rip_refs():
            try:
                raw = self._bytes_at(a, qwords * 8)
            except ValueError:
                continue
            words = [int.from_bytes(raw[k:k + 8], "little") for k in range(0, len(raw) - 7, 8)]
            lines.append(f"{a:#x}: " + ", ".join(f"0x{w:x}" for w in words))
        return "\n".join(lines)

    def target_func(self) -> Func:
        """Disassemble target. Follows a CFG-ish sweep: keeps going past ret while
        jump targets beyond the current point are still pending (for branchy code)."""
        start = self.find_target()
        insns = self.disasm(start, 600, stop_at_ret=False)
        pending_max = start
        out = []
        lea_consts = []
        for ins in insns:
            out.append(ins)
            if ins.mnemonic == "lea" and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.base \
                    and ins.reg_name(ins.operands[1].mem.base) == "rip":
                lea_consts.append(ins.address + ins.size + ins.operands[1].mem.disp)
            if ins.mnemonic == "jmp" and ins.operands and ins.operands[0].type != X86_OP_IMM:
                # indirect jump: the PIC jump-table entries are code too; keep sweeping to them
                for base in lea_consts:
                    for k in range(256):
                        try:
                            v = int.from_bytes(self._bytes_at(base + 4 * k, 4), "little", signed=True)
                        except ValueError:
                            break
                        t = base + v
                        if not start <= t < start + 0x3000:
                            break
                        pending_max = max(pending_max, t)
            if ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == X86_OP_IMM:
                pending_max = max(pending_max, ins.operands[0].imm)
            if ins.address >= pending_max and (ins.mnemonic == "ret" or (
                    ins.mnemonic == "jmp" and ins.operands
                    and ins.operands[0].type == X86_OP_IMM)):
                break   # block end with no forward jump pending (also a trailing backward jmp)
        return Func(start, out)
