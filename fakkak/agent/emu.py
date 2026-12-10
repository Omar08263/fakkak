"""Call one function of an x86-64 ELF directly, on any host, with Unicorn.

This is the agent's execution harness: no main(), no stdin protocol, no qemu needed.
It maps the PT_LOAD segments (rebasing PIE), applies RELATIVE relocations, points every
imported symbol at a stub that runs a small pure-Python libc (strlen, strcmp, memcmp,
ctype tables, ...), sets up a stack + TLS canary, and runs until the function returns.

Arguments follow the signature string 'ret:args', args from {u64, str, buf, len}:
    u64  -> integer in the next arg register
    str  -> bytes placed in memory, NUL-terminated, pointer passed
    buf  -> bytes placed in memory, pointer passed; the following 'len' gets len(bytes)
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from elftools.elf.relocation import RelocationSection
from unicorn import UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_64, Uc, UcError
from unicorn import UC_PROT_ALL
from unicorn.x86_const import (UC_X86_REG_FS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX,
                               UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI,
                               UC_X86_REG_RSP)

from .elfinfo import ElfInfo

ARG_REGS = [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9]
PIE_BASE = 0x10000000
STUB_BASE = 0x70000000
STACK_TOP = 0x7FF00000
STACK_SIZE = 0x100000
ARGS_BASE = 0x60000000
HEAP_BASE = 0x61000000
TLS_BASE = 0x6F000000
RET_SENTINEL = 0x6E000000
M64 = (1 << 64) - 1
PAGE = 0x1000


class EmuError(Exception):
    pass


class Unsupported(EmuError):
    pass


def parse_sig(sig: str):
    ret, _, args = sig.partition(":")
    args = [a.strip() for a in args.split(",") if a.strip() and a.strip() != "void"]
    for a in args:
        if a not in ("u64", "str", "buf", "len"):
            raise ValueError(f"unknown arg type {a}")
    if ret not in ("u64", "u32", "u8", "void"):
        raise ValueError(f"unknown return type {ret}")
    return ret, args


RET_MASK = {"u64": M64, "u32": 0xFFFFFFFF, "u8": 0xFF, "void": 0}


def _ctype_tables():
    """glibc little-endian ctype bit layout (for __ctype_b_loc)."""
    bits = {"upper": 0x100, "lower": 0x200, "alpha": 0x400, "digit": 0x800, "xdigit": 0x1000,
            "space": 0x2000, "print": 0x4000, "graph": 0x8000, "blank": 0x1, "cntrl": 0x2,
            "punct": 0x4, "alnum": 0x8}
    b = []
    for c in range(-128, 256):
        if c < 0:
            b.append(0); continue
        ch = chr(c) if c < 128 else ""
        v = 0
        if ch:
            if ch.isupper(): v |= bits["upper"]
            if ch.islower(): v |= bits["lower"]
            if ch.isalpha(): v |= bits["alpha"]
            if ch.isdigit(): v |= bits["digit"]
            if ch in "0123456789abcdefABCDEF": v |= bits["xdigit"]
            if ch in " \t\n\v\f\r": v |= bits["space"]
            if 32 <= c < 127: v |= bits["print"]
            if 33 <= c < 127: v |= bits["graph"]
            if ch in " \t": v |= bits["blank"]
            if c < 32 or c == 127: v |= bits["cntrl"]
            if 33 <= c < 127 and not ch.isalnum(): v |= bits["punct"]
            if ch.isalnum(): v |= bits["alnum"]
        b.append(v)
    up = [(c - 32 if 97 <= c <= 122 else c) for c in range(-128, 256)]
    lo = [(c + 32 if 65 <= c <= 90 else c) for c in range(-128, 256)]
    return b, up, lo


@dataclass
class CallResult:
    ret: int
    insns: int = 0
    max_block_hits: int = 0          # how many times the hottest block ran (loop iterations)
    block_hits: dict = field(default_factory=dict)
    libc_calls: list = field(default_factory=list)
    output: str = ""


class Emulator:
    def __init__(self, path: str, info: ElfInfo | None = None, max_insns: int = 2_000_000):
        self.info = info or ElfInfo(path)
        self.base = PIE_BASE if self.info.pie else 0
        self.max_insns = max_insns
        self.stubs = {}           # stub addr -> import name
        self._image = None

    # ---------- memory image (built once, cloned per call) ----------
    def _build(self, uc: Uc):
        elf = self.info.elf
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            lo = (self.base + seg["p_vaddr"]) & ~(PAGE - 1)
            hi = (self.base + seg["p_vaddr"] + seg["p_memsz"] + PAGE - 1) & ~(PAGE - 1)
            try:
                uc.mem_map(lo, hi - lo, UC_PROT_ALL)
            except UcError:   # overlapping page with previous segment
                for p in range(lo, hi, PAGE):
                    try:
                        uc.mem_map(p, PAGE, UC_PROT_ALL)
                    except UcError:
                        pass
            uc.mem_write(self.base + seg["p_vaddr"], seg.data())
        uc.mem_map(STUB_BASE, 0x10000, UC_PROT_ALL)
        uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, UC_PROT_ALL)
        uc.mem_map(ARGS_BASE, 0x100000, UC_PROT_ALL)
        uc.mem_map(HEAP_BASE, 0x100000, UC_PROT_ALL)
        uc.mem_map(TLS_BASE, 0x10000, UC_PROT_ALL)
        uc.mem_map(RET_SENTINEL, PAGE, UC_PROT_ALL)
        uc.mem_write(RET_SENTINEL, b"\xf4")
        uc.mem_write(TLS_BASE + 0x8000 + 0x28, struct.pack("<Q", 0x5AFE_C0DE_F00D_1234))
        uc.mem_write(TLS_BASE + 0x8000, struct.pack("<Q", TLS_BASE + 0x8000))
        # ctype tables
        b, up, lo = _ctype_tables()
        self.ctype_b = HEAP_BASE + 0xF0000
        uc.mem_write(self.ctype_b, struct.pack("<384H", *b))
        self.ctype_up = HEAP_BASE + 0xF0400
        uc.mem_write(self.ctype_up, struct.pack("<384i", *up))
        self.ctype_lo = HEAP_BASE + 0xF0A00
        uc.mem_write(self.ctype_lo, struct.pack("<384i", *lo))
        self.ctype_ptrs = HEAP_BASE + 0xF1000
        uc.mem_write(self.ctype_ptrs, struct.pack("<3Q", self.ctype_b + 256, self.ctype_up + 512,
                                                  self.ctype_lo + 512))
        # relocations
        names = {}
        for s in elf.iter_sections():
            if not isinstance(s, RelocationSection):
                continue
            symtab = elf.get_section(s["sh_link"]) if s["sh_link"] else None
            for r in s.iter_relocations():
                where = self.base + r["r_offset"]
                t = r["r_info_type"]
                if t == 8:   # R_X86_64_RELATIVE
                    uc.mem_write(where, struct.pack("<Q", (self.base + r["r_addend"]) & M64))
                elif t in (1, 6, 7) and symtab is not None and r["r_info_sym"]:
                    sym = symtab.get_symbol(r["r_info_sym"])
                    if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                        uc.mem_write(where, struct.pack("<Q", self.base + sym["st_value"] + (r["r_addend"] if t == 1 else 0)))
                        continue
                    name = sym.name
                    if name not in names:
                        stub = STUB_BASE + 16 * len(names)
                        names[name] = stub
                        uc.mem_write(stub, b"\xc3")
                        self.stubs[stub] = name
                    uc.mem_write(where, struct.pack("<Q", names[name]))

    # ---------- tiny libc ----------
    def _cstr(self, uc, p, limit=1 << 16):
        out = bytearray()
        while len(out) < limit:
            chunk = bytes(uc.mem_read(p + len(out), 64))
            z = chunk.find(b"\0")
            if z >= 0:
                out += chunk[:z]
                return bytes(out)
            out += chunk
        raise EmuError("unterminated string")

    def _libc(self, uc, name, st: CallResult):
        a = [uc.reg_read(r) for r in ARG_REGS]
        st.libc_calls.append(name)
        s32 = lambda v: v - (1 << 32) if v & 0x80000000 else v  # noqa: E731

        def cmp(x, y):
            return 0 if x == y else (-1 if x < y else 1)
        if name == "strlen":
            r = len(self._cstr(uc, a[0]))
        elif name == "strcmp":
            r = cmp(self._cstr(uc, a[0]), self._cstr(uc, a[1]))
        elif name == "strncmp":
            r = cmp(self._cstr(uc, a[0])[:a[2]], self._cstr(uc, a[1])[:a[2]])
        elif name == "memcmp":
            r = cmp(bytes(uc.mem_read(a[0], a[2])), bytes(uc.mem_read(a[1], a[2])))
        elif name in ("memcpy", "memmove"):
            uc.mem_write(a[0], bytes(uc.mem_read(a[1], a[2]))); r = a[0]
        elif name == "memset":
            uc.mem_write(a[0], bytes([a[1] & 0xFF]) * a[2]); r = a[0]
        elif name == "strchr":
            s = self._cstr(uc, a[0]); c = a[1] & 0xFF
            i = len(s) if c == 0 else s.find(bytes([c]))
            r = 0 if i < 0 else a[0] + i
        elif name == "__ctype_b_loc":
            r = self.ctype_ptrs
        elif name == "__ctype_toupper_loc":
            r = self.ctype_ptrs + 8
        elif name == "__ctype_tolower_loc":
            r = self.ctype_ptrs + 16
        elif name in ("toupper", "tolower"):
            c = s32(a[0] & 0xFFFFFFFF)
            r = (c - 32 if 97 <= c <= 122 else c) if name == "toupper" else (c + 32 if 65 <= c <= 90 else c)
            r &= 0xFFFFFFFF
        elif name in ("isdigit", "isalpha", "isalnum", "isupper", "islower", "isspace", "isxdigit"):
            c = a[0] & 0xFF
            ch = chr(c) if c < 128 else ""
            r = int(bool(ch) and {"isdigit": ch.isdigit(), "isalpha": ch.isalpha(), "isalnum": ch.isalnum(),
                                 "isupper": ch.isupper(), "islower": ch.islower(), "isspace": ch in " \t\n\v\f\r",
                                 "isxdigit": ch in "0123456789abcdefABCDEF"}[name])
        elif name in ("abs", "labs"):
            v = a[0] if name == "labs" else s32(a[0] & 0xFFFFFFFF)
            r = abs(v - (1 << 64) if name == "labs" and v >> 63 else v) & M64
        elif name in ("puts", "printf", "putchar", "fflush", "fputs"):
            if name == "puts":
                st.output += self._cstr(uc, a[0]).decode("latin1") + "\n"
            elif name == "printf":
                st.output += self._cstr(uc, a[0]).decode("latin1")
            r = 0
        elif name == "__stack_chk_fail":
            raise EmuError("stack smashing detected (__stack_chk_fail)")
        else:
            raise Unsupported(f"استدعاء مكتبة غير مدعوم في المحاكي: {name}")
        uc.reg_write(UC_X86_REG_RAX, r & M64)

    # ---------- call ----------
    def call(self, addr: int, args: list, sig: str = "u64:u64", trace: bool = False) -> CallResult:
        """addr is the file's vaddr. args: ints for u64, bytes/str for str/buf ('len' auto)."""
        ret_t, types = parse_sig(sig)
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self._build(uc)
        st = CallResult(0)
        # marshal args
        regs, cursor, it = [], ARGS_BASE, iter(args)
        last_len = 0
        for t in types:
            if t == "len":
                regs.append(last_len)
                continue
            v = next(it)
            if t == "u64":
                regs.append(int(v) & M64)
            else:
                b = v.encode("latin1") if isinstance(v, str) else bytes(v)
                uc.mem_write(cursor, b + b"\0")
                regs.append(cursor)
                last_len = len(b)
                cursor += (len(b) + 0x40) & ~0xF
        for r, v in zip(ARG_REGS, regs):
            uc.reg_write(r, v)
        rsp = STACK_TOP - 0x1000
        uc.mem_write(rsp, struct.pack("<Q", RET_SENTINEL))
        uc.reg_write(UC_X86_REG_RSP, rsp)
        uc.reg_write(UC_X86_REG_FS_BASE, TLS_BASE + 0x8000)
        err = []

        def on_stub(uc_, address, size, _):
            name = self.stubs.get(address)
            if name is None:
                return
            try:
                self._libc(uc_, name, st)
            except Exception as e:  # noqa: BLE001
                err.append(e)
                uc_.emu_stop()
        uc.hook_add(UC_HOOK_CODE, on_stub, begin=STUB_BASE, end=STUB_BASE + 0x10000)
        counter = {"n": 0}

        def on_block(uc_, address, size, _):
            counter["n"] += size
            if trace:
                st.block_hits[address] = st.block_hits.get(address, 0) + 1
            if counter["n"] > self.max_insns * 4:
                err.append(EmuError("تجاوز حد التعليمات (حلقة لا نهائية؟)"))
                uc_.emu_stop()
        uc.hook_add(UC_HOOK_BLOCK, on_block)
        try:
            uc.emu_start(self.base + addr, RET_SENTINEL, count=self.max_insns)
        except UcError as e:
            raise EmuError(f"خطأ أثناء المحاكاة: {e} عند {uc.reg_read(UC_X86_REG_RIP) - self.base:#x}") from None
        if err:
            raise err[0]
        pc = uc.reg_read(UC_X86_REG_RIP)
        if pc != RET_SENTINEL:
            raise EmuError("الدالة لم ترجع خلال حد التعليمات")
        st.ret = uc.reg_read(UC_X86_REG_RAX) & RET_MASK[ret_t]
        st.insns = counter["n"]
        if trace and st.block_hits:
            st.block_hits = {a - self.base: n for a, n in st.block_hits.items() if a < STUB_BASE}
            st.max_block_hits = max(st.block_hits.values(), default=0)
        return st
