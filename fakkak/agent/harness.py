"""Compile recovered C so it can be executed side by side with the original function.

The recovered function is linked into a tiny static, libc-free x86-64 ELF (with a small
freestanding shim for the string/ctype functions recovered code tends to use) and then
run through the same Unicorn harness as the original. Same loader, same argument
marshalling, same libc semantics: only the code under test differs.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile

from .. import toolchain
from .emu import Emulator, _ctype_tables, parse_sig

CACHE = os.path.join(tempfile.gettempdir(), "fakkak_agent_build")

C_TYPES = {"u64": "uint64_t", "u32": "uint32_t", "u8": "uint8_t", "void": "void",
           "str": "const char *", "buf": "const uint8_t *", "len": "uint64_t"}


def c_prototype(name: str, sig: str) -> str:
    ret, args = parse_sig(sig)
    names = "abcdef"
    params = ", ".join(f"{C_TYPES[t]} {names[i]}" for i, t in enumerate(args)) or "void"
    return f"{C_TYPES[ret]} {name}({params})"


def _shim() -> str:
    b, up, lo = _ctype_tables()
    arr = lambda xs: ",".join(str(x) for x in xs)  # noqa: E731
    return r'''
#include <stddef.h>
#include <stdint.h>
static const unsigned short fk_b[384] = {''' + arr(b) + r'''};
static const int fk_up[384] = {''' + arr(up) + r'''};
static const int fk_lo[384] = {''' + arr(lo) + r'''};
static const unsigned short *fk_bp = fk_b + 128;
static const int *fk_upp = fk_up + 128, *fk_lop = fk_lo + 128;
const unsigned short **__ctype_b_loc(void) { return &fk_bp; }
const int **__ctype_toupper_loc(void) { return &fk_upp; }
const int **__ctype_tolower_loc(void) { return &fk_lop; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
int strncmp(const char *a, const char *b, size_t n) { for (; n; n--, a++, b++) { if (*a != *b) return (unsigned char)*a - (unsigned char)*b; if (!*a) return 0; } return 0; }
int memcmp(const void *x, const void *y, size_t n) { const unsigned char *a = x, *b = y; for (; n; n--, a++, b++) if (*a != *b) return *a - *b; return 0; }
void *memcpy(void *d, const void *s, size_t n) { unsigned char *o = d; const unsigned char *i = s; while (n--) *o++ = *i++; return d; }
void *memmove(void *d, const void *s, size_t n) { unsigned char *o = d; const unsigned char *i = s; if (o < i) while (n--) *o++ = *i++; else while (n--) o[n] = i[n]; return d; }
void *memset(void *d, int c, size_t n) { unsigned char *o = d; while (n--) *o++ = (unsigned char)c; return d; }
char *strchr(const char *s, int c) { for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return 0; } }
int toupper(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }
int tolower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
int isdigit(int c) { return c >= '0' && c <= '9'; }
int isalpha(int c) { return (c | 32) >= 'a' && (c | 32) <= 'z'; }
int isalnum(int c) { return isdigit(c) || isalpha(c); }
int isupper(int c) { return c >= 'A' && c <= 'Z'; }
int islower(int c) { return c >= 'a' && c <= 'z'; }
int isspace(int c) { return c == ' ' || (c >= 9 && c <= 13); }
int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
'''


PRELUDE = "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include <ctype.h>\n#include <stdlib.h>\n"


class CompileError(Exception):
    pass


def build_recovered(c_src: str, name: str, opt: str = "-O1") -> str:
    """Compile recovered C (must define `name`) into a static libc-free ELF; cached by hash."""
    os.makedirs(CACHE, exist_ok=True)
    src = PRELUDE + c_src
    h = hashlib.sha1((src + name + opt).encode()).hexdigest()[:16]
    out = os.path.join(CACHE, f"rec_{h}.elf")
    if os.path.exists(out):
        return out
    d = tempfile.mkdtemp(prefix="fk_rec_", dir=CACHE)
    cpath, spath = os.path.join(d, "rec.c"), os.path.join(d, "shim.c")
    with open(cpath, "w") as f:
        f.write(src)
    with open(spath, "w") as f:
        f.write(_shim())
    cmd = [toolchain.get().cc, opt, "-w", "-static", "-nostdlib", "-fno-pie", "-no-pie",
           "-fno-stack-protector", "-fno-builtin", "-fno-tree-loop-distribute-patterns",
           f"-Wl,-e,{name}", "-o", out, cpath, spath]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        msg = re.sub(r"/[^\s:]*/(rec|shim)\.c", r"\1.c", r.stderr)
        raise CompileError(msg[:1500])
    return out


class RecoveredFunction:
    """A compiled recovered function you can call like the original."""

    def __init__(self, c_src: str, name: str, sig: str):
        self.path = build_recovered(c_src, name)
        self.emu = Emulator(self.path)
        self.addr = self.emu.info.resolve(name).addr
        self.sig = sig

    def __call__(self, *args, trace: bool = False):
        return self.emu.call(self.addr, list(args), self.sig, trace=trace)


def rename_function(c_src: str, old: str, new: str) -> str:
    return re.sub(rf"\b{re.escape(old)}\b", new, c_src)
