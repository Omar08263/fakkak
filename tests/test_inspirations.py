"""Ideas absorbed from other RE tools (docs/INSPIRATIONS_AR.md):
jump-table resolution in the lifter, crypto-constant detector, capa-style capability tags."""
import os
import shutil
import subprocess

import pytest

CC = shutil.which("x86_64-linux-gnu-gcc") or (shutil.which("gcc") if os.uname().machine == "x86_64" else None)
STRIP = shutil.which("x86_64-linux-gnu-strip") or (shutil.which("strip") if os.uname().machine == "x86_64" else None)
needs_cc = pytest.mark.skipif(CC is None, reason="needs an x86-64 C compiler")

SRC = r"""
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
static const uint32_t K[8]={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5};
static const unsigned char sbox[16]={0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76};
uint32_t crc32(const unsigned char*p,uint64_t n){ uint32_t c=0xFFFFFFFF; for(uint64_t i=0;i<n;i++){c^=p[i]; for(int k=0;k<8;k++) c=(c>>1)^(0xEDB88320&-(c&1));} return ~c; }
uint32_t fnv1a(const char*s){ uint32_t h=0x811C9DC5; while(*s){h^=(unsigned char)*s++; h*=0x01000193;} return h; }
uint32_t kmix(uint32_t x){ return x ^ K[x&7] ^ sbox[x&15]; }
uint64_t tick(void){ uint32_t lo,hi; __asm__ volatile("rdtsc":"=a"(lo),"=d"(hi)); return ((uint64_t)hi<<32)|lo; }
int dial(void){ int s=socket(AF_INET,SOCK_STREAM,0); struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; return connect(s,(struct sockaddr*)&a,sizeof a); }
int check(const char*k){ return strcmp(k,"license-OK-42")==0; }
int main(int c,char**v){ if(c>1){ printf("%u %u %u %d\n",crc32((unsigned char*)v[1],strlen(v[1])),fnv1a(v[1]),kmix(c),check(v[1]));
  if(getenv("X")) dial(); printf("%lu\n",tick()); system("true"); } return 0; }
"""
PLAIN = "#include <stdio.h>\nint add(int a,int b){return a+b;}\nint main(int c,char**v){printf(\"%d\\n\",add(c,2));return 0;}\n"


@pytest.fixture(scope="module")
def bins(tmp_path_factory):
    d = tmp_path_factory.mktemp("insp")
    out = {}
    for name, src in (("crypto", SRC), ("plain", PLAIN)):
        (d / f"{name}.c").write_text(src)
        b = d / name
        subprocess.run([CC, "-O2", "-fno-inline", "-o", str(b), str(d / f"{name}.c")], check=True)
        out[name] = str(b)
        if STRIP:
            subprocess.run([STRIP, "-o", str(b) + "_s", str(b)], check=True)
            out[name + "_s"] = str(b) + "_s"
    return out


def test_constants_derived_from_specs():
    from fakkak.agent import crypto as c
    assert c.SHA256_H[0] == 0x6A09E667 and c.SHA256_K[0] == 0x428A2F98 and c.SHA256_K[63] == 0xC67178F2
    assert c.SHA512_H[0] == 0x6A09E667F3BCC908 and c.SHA512_K[79] == 0x6C44198C4A475817
    assert c.MD5_T[0] == 0xD76AA478 and c.MD5_T[63] == 0xEB86D391
    assert c.CRC32_TAB[1] == 0x77073096 and c.CRC32C_TAB[1] == 0xF26B8303
    assert c.CRC64_ECMA_TAB[1] == 0xB32E4CBE03A75F6F and c.CRC16_ARC_TAB[1] == 0xC0C1
    assert bytes(c._SBOX[:4]) == bytes([0x63, 0x7C, 0x77, 0x7B]) and bytes(c._ISBOX[:4]) == bytes([0x52, 0x09, 0x6A, 0xD5])
    import zlib
    crc = 0xFFFFFFFF                     # the derived table really computes zlib's CRC-32
    for ch in b"fakkak":
        crc = (crc >> 8) ^ c.CRC32_TAB[(crc ^ ch) & 0xFF]
    assert crc ^ 0xFFFFFFFF == zlib.crc32(b"fakkak")


@needs_cc
@pytest.mark.parametrize("which", ["crypto", "crypto_s"])
def test_crypto_scan_finds_and_attributes(bins, which):
    if which not in bins:
        pytest.skip("no strip")
    from fakkak.agent.elfinfo import ElfInfo
    from fakkak.agent.crypto import scan
    r = scan(ElfInfo(bins[which]))
    got = {f["id"]: f for f in r["findings"]}
    assert {"crc32", "fnv32", "sha256", "aes"} <= set(got)
    assert not {"md5", "sha1", "chacha"} & set(got)
    if which == "crypto":
        assert got["crc32"]["functions"] == ["crc32"]
        assert got["fnv32"]["functions"] == ["fnv1a"]
        assert "kmix" in got["sha256"]["functions"] and "kmix" in got["aes"]["functions"]
    assert all(f["evidence"] for f in r["findings"])


@needs_cc
def test_crypto_no_false_positive_on_plain(bins):
    from fakkak.agent.elfinfo import ElfInfo
    from fakkak.agent.crypto import scan
    assert scan(ElfInfo(bins["plain"]))["findings"] == []


@needs_cc
def test_capabilities(bins):
    from fakkak.agent.elfinfo import ElfInfo
    from fakkak.agent.capabilities import scan, load_rules
    assert len(load_rules()) >= 20
    caps = {c["id"]: c for c in scan(ElfInfo(bins["crypto"]))["capabilities"]}
    assert {"net-client", "run-program", "timing-check", "env-vars", "hash-data", "encrypt-data", "secret-compare"} <= set(caps)
    assert [m["function"] for m in caps["timing-check"]["matches"]] == ["tick"]
    assert [m["function"] for m in caps["secret-compare"]["matches"]] == ["check"]
    plain = {c["id"] for c in scan(ElfInfo(bins["plain"]))["capabilities"]}
    assert not plain & {"net-client", "run-program", "hash-data", "encrypt-data", "timing-check"}


def test_capability_rule_logic():
    from fakkak.agent.capabilities import Feats, evaluate
    f = Feats()
    f.imports = {"socket": ["0x1"], "connect": ["0x2"]}
    f.strings = {"Enter KEY": ["0x3"]}
    assert evaluate({"all": [{"import": "socket"}, {"any": [{"import": "/^conn/"}, {"import": "send"}]}]}, f)[0]
    assert not evaluate({"not": {"import": "socket"}}, f)[0]
    assert evaluate({"string": "/key/i"}, f)[0] and not evaluate({"string": "/key/"}, f)[0]
    assert evaluate({"n": {"count": 2, "of": [{"import": "socket"}, {"import": "connect"}, {"import": "bind"}]}}, f)[0]


@needs_cc
def test_investigate_report_has_new_sections(bins, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKKAK_MEMORY", str(tmp_path / "m.sqlite"))
    from fakkak.agent.tools import run_tool
    r = run_tool("investigate", {"binary": bins["crypto"], "question": "بيحسب هاش؟", "max_functions": 3})
    assert "## بصمات التشفير والتجزئة" in r["report_md"] and "## قدرات البرنامج" in r["report_md"]
    assert any(f["id"] == "crc32" for f in r["crypto"]) and r["capabilities"]
    assert run_tool("crypto", {"binary": bins["crypto"]})["summary_ar"]
    assert run_tool("capabilities", {"binary": bins["crypto"]})["summary_ar"]


@needs_cc
@pytest.mark.parametrize("seed", [777, 3])
def test_lifter_resolves_jump_tables(tmp_path, seed):
    """FakkakBench-Hard L7 (dense switch -> jump table), all gcc levels: the lifter recovers judge-passing C."""
    from fakkak.binary import Binary
    from fakkak.hider import Hider
    from fakkak.judge import Judge
    from fakkak.levels import LEVELS
    from fakkak.lifter import Lifter
    h = Hider(seed=seed, workdir=str(tmp_path))
    j = Judge(seed=seed)
    wins = 0
    for _ in range(6):
        ch = h.make(LEVELS[7])
        lf = Lifter(Binary(ch.binary))
        src = lf.lift()
        assert lf.jump_tables, "jump table not resolved"
        wins += j.verify(ch.binary, src, workdir=str(tmp_path)).win
    assert wins == 6


def test_lifter_high_byte_registers():
    from fakkak.lifter import HIGH8, Lifter, State, E, SP
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
    lf = Lifter.__new__(Lifter); lf.ntemp = 0; lf.defs = {}
    st = State(regs={"rax": E.c(0x1234), "rsp": SP(0)})
    ins = next(md.disasm(bytes.fromhex("80f477"), 0))          # xor ah, 0x77
    assert HIGH8["ah"] == "rax" and lf.get_reg("ah", st).const == 0x12
    out = []
    lf.step(ins, st, out, "")
    code = "\n".join(out)
    env = {}
    exec(code.replace("uint64_t ", "").replace("ULL", "").replace(";", ""), {}, env)
    assert env[st.regs["rax"].s] == 0x1234 ^ (0x77 << 8)
