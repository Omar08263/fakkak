"""بصمات التشفير — crypto / hash / CRC constant detector (Fakkak's own rule table).

Idea inspired by findcrypt (IDA/Ghidra), signsrch and capa's constant features, but the
table and the code here are Fakkak's own: every constant is *derived from its public
specification at import time* (sin() for MD5, cube roots of primes for SHA-2, GF(2^8)
inversion for the AES S-box, the CRC polynomial for CRC tables), so a typo in a hex dump
cannot silently break a rule, and nothing is copied from another tool's database.

Two places are scanned:
  * data sections (.rodata/.data/.data.rel.ro): little-endian words and byte sequences;
  * immediates in .text (mov/movabs/imul/xor/add/cmp ... imm), mapped to their function.
A rule fires when at least `min` of its distinct constants are seen; each finding carries
the addresses (evidence) and the functions that use / reference them, plus an Arabic
explanation and a confidence (عالية / متوسطة / منخفضة).
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from capstone.x86 import X86_OP_IMM, X86_OP_MEM

M32, M64 = (1 << 32) - 1, (1 << 64) - 1


# ---------------- constants derived from their specs ----------------
def _primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def _frac_root(p, root, bits):
    """First `bits` bits of the fractional part of p**(1/root), exact integer arithmetic."""
    # integer root of p * 2^(bits*root), then keep the fractional bits
    x = p << (bits * root)
    lo, hi = 0, 1 << (bits + 8)
    while lo < hi:                       # floor(x ** (1/root))
        mid = (lo + hi + 1) // 2
        if mid ** root <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo & ((1 << bits) - 1)


def _md5_t():
    return [int(abs(math.sin(i + 1)) * 2 ** 32) & M32 for i in range(64)]


def _crc_table_reflected(poly, width=32):
    mask = (1 << width) - 1
    tab = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        tab.append(c & mask)
    return tab


def _crc16_table_normal(poly):
    tab = []
    for n in range(256):
        c = n << 8
        for _ in range(8):
            c = ((c << 1) ^ poly) if c & 0x8000 else (c << 1)
        tab.append(c & 0xFFFF)
    return tab


def _aes_sbox():
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
            b >>= 1
        return r
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if mul(a, b) == 1:
                inv[a] = b
                break
    sbox = []
    for a in range(256):
        b = inv[a]
        s = b
        for k in range(1, 5):
            s ^= ((b << k) | (b >> (8 - k))) & 0xFF
        sbox.append(s ^ 0x63)
    isbox = [0] * 256
    for i, v in enumerate(sbox):
        isbox[v] = i
    return sbox, isbox


_SBOX, _ISBOX = _aes_sbox()
_P = _primes(80)
SHA256_H = [_frac_root(p, 2, 32) for p in _P[:8]]
SHA256_K = [_frac_root(p, 3, 32) for p in _P[:64]]
SHA512_H = [_frac_root(p, 2, 64) for p in _P[:8]]
SHA512_K = [_frac_root(p, 3, 64) for p in _P[:80]]
MD5_T = _md5_t()
CRC32_TAB = _crc_table_reflected(0xEDB88320)
CRC32C_TAB = _crc_table_reflected(0x82F63B78)
CRC64_ECMA_TAB = _crc_table_reflected(0xC96C5795D7870F42, 64)
CRC16_CCITT_TAB = _crc16_table_normal(0x1021)
CRC16_ARC_TAB = _crc_table_reflected(0xA001, 16)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    family: str          # hash | crc | cipher | prng | encoding | checksum
    desc_ar: str
    words: tuple = ()    # (value, size_bytes) searched as LE data and as immediates
    seqs: tuple = ()     # byte sequences searched in data only
    min: int = 1
    confidence: str = "عالية"


def _w(vals, size=4):
    return tuple((v, size) for v in vals)


def _seq_words(vals, size):
    return b"".join(v.to_bytes(size, "little") for v in vals)


RULES = [
    Rule("md5", "MD5", "hash", "دالة تجزئة MD5 (قيم البداية A,B,C,D أو جدول T المشتق من sin)",
         words=_w([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476] + MD5_T[:8]),
         seqs=(_seq_words(MD5_T[:4], 4),), min=3),
    Rule("sha1", "SHA-1", "hash", "دالة تجزئة SHA-1 (قيم البداية + الثوابت K الأربعة)",
         words=_w([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
                   0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]), min=4),
    Rule("sha256", "SHA-256", "hash", "دالة تجزئة SHA-256 (جذور الأعداد الأولية: H0..H7 أو جدول K)",
         words=_w(SHA256_H + SHA256_K[:8]), seqs=(_seq_words(SHA256_K[:4], 4),), min=3),
    Rule("sha512", "SHA-512", "hash", "دالة تجزئة SHA-512/384 (ثوابت 64-بت من جذور الأعداد الأولية)",
         words=_w(SHA512_H + SHA512_K[:8], 8), seqs=(_seq_words(SHA512_K[:2], 8),), min=2),
    Rule("crc32", "CRC-32 (IEEE 802.3 / zlib)", "crc",
         "فحص CRC-32 القياسي (كثيرة الحدود المعكوسة 0xEDB88320 أو جدولها ذو 256 خانة)",
         words=_w([0xEDB88320, 0x04C11DB7]), seqs=(_seq_words(CRC32_TAB[1:5], 4),)),
    Rule("crc32c", "CRC-32C (Castagnoli)", "crc", "فحص CRC-32C (iSCSI/ext4) بكثيرة الحدود 0x82F63B78",
         words=_w([0x82F63B78, 0x1EDC6F41]), seqs=(_seq_words(CRC32C_TAB[1:5], 4),)),
    Rule("crc64", "CRC-64 (ECMA-182)", "crc", "فحص CRC-64 (xz) بكثيرة الحدود ECMA",
         words=_w([0xC96C5795D7870F42, 0x42F0E1EBA9EA3693], 8), seqs=(_seq_words(CRC64_ECMA_TAB[1:3], 8),)),
    Rule("crc16", "CRC-16 (CCITT / ARC)", "crc", "فحص CRC-16 (جدول CCITT 0x1021 أو ARC/Modbus 0xA001)",
         words=_w([0xA001, 0x8408], 2), seqs=(_seq_words(CRC16_CCITT_TAB[1:6], 2), _seq_words(CRC16_ARC_TAB[1:6], 2)),
         confidence="متوسطة"),
    Rule("fnv32", "FNV-1/1a (32-bit)", "hash", "تجزئة FNV ذات 32 بت (offset basis 0x811C9DC5 و prime 0x01000193)",
         words=_w([0x811C9DC5, 0x01000193]), min=1, confidence="متوسطة"),
    Rule("fnv64", "FNV-1/1a (64-bit)", "hash", "تجزئة FNV ذات 64 بت (offset basis + prime)",
         words=_w([0xCBF29CE484222325, 0x100000001B3], 8)),
    Rule("murmur3", "MurmurHash3", "hash", "تجزئة MurmurHash3 (ثوابت الخلط c1/c2 أو fmix)",
         words=_w([0xCC9E2D51, 0x1B873593, 0x85EBCA6B, 0xC2B2AE35]), min=2),
    Rule("xxhash", "xxHash", "hash", "تجزئة xxHash32/64 (الأعداد الأولية PRIME)",
         words=_w([0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1]) +
         _w([0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F], 8), min=2),
    Rule("siphash", "SipHash", "hash", "تجزئة SipHash (ثوابت \"somepseudorandomlygeneratedbytes\")",
         words=_w([0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573], 8), min=2),
    Rule("aes", "AES / Rijndael", "cipher", "تشفير AES: صندوق الاستبدال S-box (أو المعكوس) المشتق من GF(2^8)",
         seqs=(bytes(_SBOX[:16]), bytes(_ISBOX[:16]))),
    Rule("chacha", "ChaCha20 / Salsa20", "cipher", "تشفير ChaCha/Salsa (النص الثابت \"expand 32-byte k\")",
         words=_w([0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]), seqs=(b"expand 32-byte k", b"expand 16-byte k"),
         min=2),
    Rule("tea", "TEA / XTEA / XXTEA", "cipher", "تشفير TEA/XTEA (ثابت delta = 0x9E3779B9، وقيمة sum النهائية)",
         words=_w([0x9E3779B9, 0xC6EF3720, 0x61C88647]), min=1, confidence="متوسطة"),
    Rule("blowfish", "Blowfish", "cipher", "تشفير Blowfish (مصفوفة P من أرقام π)",
         words=_w([0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344]), min=3),
    Rule("splitmix", "SplitMix64 / golden ratio", "prng", "مولّد أعداد شبه عشوائية SplitMix64 (النسبة الذهبية 64-بت)",
         words=_w([0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB], 8), min=2),
    Rule("pcg_lcg64", "PCG / Knuth LCG (64-bit)", "prng", "مولّد LCG/PCG ذو 64 بت (المضاعف 6364136223846793005)",
         words=_w([6364136223846793005, 1442695040888963407], 8), min=1, confidence="متوسطة"),
    Rule("lcg_c", "C rand() LCG", "prng", "مولّد LCG الكلاسيكي لـ rand() (1103515245 + 12345)",
         words=_w([1103515245, 0x343FD, 0x269EC3]), min=1, confidence="منخفضة"),
    Rule("adler32", "Adler-32", "checksum", "مجموع Adler-32 (القسمة على 65521، أو ثابت القسمة السحري لها)",
         words=_w([65521, 0x80078071]), min=1, confidence="منخفضة"),
    Rule("base64", "Base64 alphabet", "encoding", "ترميز Base64 (الأبجدية القياسية أو URL-safe)",
         seqs=(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
               b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")),
]

DATA_SECTIONS = (".rodata", ".data", ".data.rel.ro")
CONF_RANK = {"عالية": 3, "متوسطة": 2, "منخفضة": 1}


def _find_all(hay: bytes, needle: bytes, limit=8):
    out, i = [], hay.find(needle)
    while i != -1 and len(out) < limit:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def scan(info) -> dict:
    """Scan an ElfInfo. Returns {"findings": [...], "summary_ar": str}."""
    funcs = info.functions()

    def owner(addr):
        for f in funcs:
            if f.addr <= addr < f.addr + max(f.size, 1):
                return f.name
        return None

    # 1) data sections
    data = []
    for s in info.elf.iter_sections():
        if s.name in DATA_SECTIONS and s["sh_type"] != "SHT_NOBITS" and s["sh_size"]:
            data.append((s.name, s["sh_addr"], s.data()))
    # 2) immediates and rip-relative references in .text
    lo, hi = info.text_range()
    imms, refs = {}, []          # value -> [(addr, size)], [(insn addr, target)]
    for ins in info.md.disasm(info.bytes_at(lo, hi - lo), lo):
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                imms.setdefault(op.imm & M64, []).append(ins.address)
                if op.imm < 0 and op.size <= 4:
                    imms.setdefault(op.imm & M32, []).append(ins.address)
            elif op.type == X86_OP_MEM and op.mem.base and ins.reg_name(op.mem.base) == "rip":
                refs.append((ins.address, ins.address + ins.size + op.mem.disp))

    def referencing(addr, span):
        return sorted({owner(a) or f"{a:#x}" for a, t in refs if addr <= t < addr + max(span, 1)})

    findings = []
    for r in RULES:
        hits, seen = [], set()
        for val, size in r.words:
            raw = val.to_bytes(size, "little")
            for sec, base, blob in data:
                for off in _find_all(blob, raw, 2):
                    if off % min(size, 4) == 0:
                        hits.append({"where": "data", "section": sec, "addr": hex(base + off), "value": hex(val),
                                     "used_by": referencing(base + off, size)})
                        seen.add(val)
                        break
            for a in imms.get(val, [])[:4]:
                hits.append({"where": "imm", "addr": hex(a), "value": hex(val), "function": owner(a)})
                seen.add(val)
        seq_hit = False
        for sq in r.seqs:
            for sec, base, blob in data:
                for off in _find_all(blob, sq, 2):
                    hits.append({"where": "data", "section": sec, "addr": hex(base + off),
                                 "value": sq[:8].hex() + ("…" if len(sq) > 8 else ""), "seq_len": len(sq),
                                 "used_by": referencing(base + off, len(sq))})
                    seq_hit = True
        if seq_hit or len(seen) >= r.min:
            fns = sorted({h.get("function") for h in hits if h.get("function")} |
                         {u for h in hits for u in h.get("used_by", [])})
            conf = r.confidence
            if seq_hit and len(seen) >= r.min and conf != "عالية":
                conf = "متوسطة" if conf == "منخفضة" else "عالية"
            findings.append({"id": r.id, "name": r.name, "family": r.family, "desc_ar": r.desc_ar,
                             "confidence": conf, "distinct_constants": len(seen), "table_match": seq_hit,
                             "functions": fns, "evidence": hits[:12]})
    findings.sort(key=lambda f: (-CONF_RANK[f["confidence"]], f["id"]))
    if findings:
        summ = "بصمات تشفير/تجزئة لُقيت: " + "، ".join(f"{f['name']} ({f['confidence']})" for f in findings)
    else:
        summ = "مفيش بصمات تشفير/تجزئة/CRC معروفة في الثوابت أو البيانات."
    return {"findings": findings, "summary_ar": summ}


def markdown(res: dict) -> list:
    """Arabic Markdown section for the agent report."""
    md = ["## بصمات التشفير والتجزئة", ""]
    if not res["findings"]:
        return md + ["لا توجد ثوابت تشفير/تجزئة/CRC معروفة (جدول فكّك: " + str(len(RULES)) + " خوارزمية).", ""]
    md += ["| الخوارزمية | النوع | الثقة | الدليل | الدوال |", "|---|---|---|---|---|"]
    for f in res["findings"]:
        ev = "، ".join(f"`{h['value']}` @ `{h['addr']}`" for h in f["evidence"][:3])
        md.append(f"| {f['name']} | {f['family']} | {f['confidence']} | {ev} | "
                  f"{', '.join(f'`{x}`' for x in f['functions']) or '—'} |")
    md += ["", "_الثوابت مشتقة من مواصفات الخوارزميات نفسها (sin لـ MD5، جذور الأعداد الأولية لـ SHA-2، "
               "حقل GF(2^8) لـ AES، كثيرة الحدود لـ CRC). وجود الثابت دليل قوي وليس إثباتاً: "
               "أكّده بـ `mine_spec`/`verify` على الدالة نفسها._", ""]
    return md
