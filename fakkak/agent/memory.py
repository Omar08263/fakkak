"""Invention C: verified function memory.

A local SQLite store of functions whose recovered C was PROVEN (smt_proven / test_proven)
against real machine code. Key = sha256 of the normalised instruction stream:
addresses, rip-relative displacements, call/jump targets and large immediates are masked,
so the same function at another address / in another binary hashes the same.
`recall` returns exact hash hits, else near matches by Jaccard similarity of instruction
3-grams. A recalled function is re-verified on the new binary before it is trusted.

Default DB: $FAKKAK_MEMORY or ~/.fakkak/memory.sqlite
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time

from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from .elfinfo import ElfInfo, FuncInfo

SCHEMA = """
CREATE TABLE IF NOT EXISTS functions (
    id INTEGER PRIMARY KEY,
    norm_hash TEXT NOT NULL,
    ngrams TEXT NOT NULL,
    n_insns INTEGER,
    name TEXT,
    sig TEXT,
    c_source TEXT NOT NULL,
    description_ar TEXT,
    tier TEXT,
    evidence TEXT,
    origin TEXT,
    created REAL
);
CREATE INDEX IF NOT EXISTS idx_hash ON functions(norm_hash);
"""


def default_path() -> str:
    return os.environ.get("FAKKAK_MEMORY") or os.path.join(os.path.expanduser("~"), ".fakkak", "memory.sqlite")


def normalise(info: ElfInfo, insns) -> list:
    out = []
    for i in insns:
        if i.mnemonic.startswith("nop") or i.mnemonic == "endbr64":
            continue
        ops = i.op_str
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            if i.operands and i.operands[0].type == X86_OP_IMM:
                tgt = i.operands[0].imm
                plt = info.plt_map().get(tgt)
                ops = f"<{plt}>" if plt else ("LOC" if i.mnemonic != "call" else "FUNC")
        else:
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base and i.reg_name(op.mem.base) == "rip":
                    ops = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "[rip+DATA]", ops)
            ops = re.sub(r"0x[0-9a-f]{5,}", "IMM", ops)
        out.append(f"{i.mnemonic} {ops}".strip())
    return out


def fingerprint(info: ElfInfo, f: FuncInfo) -> dict:
    norm = normalise(info, info.func_insns(f))
    grams = sorted({"|".join(norm[k:k + 3]) for k in range(max(1, len(norm) - 2))})
    return {"hash": hashlib.sha256("\n".join(norm).encode()).hexdigest(), "ngrams": grams, "n": len(norm)}


def jaccard(a, b) -> float:
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a | b else 0.0


class FunctionMemory:
    def __init__(self, path: str | None = None):
        self.path = path or default_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)

    def store(self, info: ElfInfo, f: FuncInfo, sig: str, c_source: str, tier: str,
              description_ar: str = "", evidence: dict | None = None) -> int | None:
        if tier not in ("smt_proven", "test_proven"):
            return None     # only proven code is remembered
        fp = fingerprint(info, f)
        row = self.db.execute("SELECT id FROM functions WHERE norm_hash=? AND c_source=?",
                              (fp["hash"], c_source)).fetchone()
        if row:
            if tier == "smt_proven":
                self.db.execute("UPDATE functions SET tier=? WHERE id=?", (tier, row[0]))
                self.db.commit()
            return row[0]
        cur = self.db.execute(
            "INSERT INTO functions(norm_hash, ngrams, n_insns, name, sig, c_source, description_ar, tier, evidence,"
            " origin, created) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (fp["hash"], json.dumps(fp["ngrams"]), fp["n"], f.name, sig, c_source, description_ar, tier,
             json.dumps(evidence or {}, ensure_ascii=False), f"{os.path.basename(info.path)}@{f.addr:#x}", time.time()))
        self.db.commit()
        return cur.lastrowid

    def recall(self, info: ElfInfo, f: FuncInfo, min_sim: float = 0.6, limit: int = 3) -> list:
        fp = fingerprint(info, f)
        out = []
        for r in self.db.execute("SELECT id, name, sig, c_source, description_ar, tier, origin FROM functions "
                                 "WHERE norm_hash=?", (fp["hash"],)):
            out.append({"id": r[0], "match": "exact", "similarity": 1.0, "name": r[1], "sig": r[2],
                        "c_source": r[3], "description_ar": r[4], "tier": r[5], "origin": r[6]})
        if out:
            return out[:limit]
        grams = set(fp["ngrams"])
        near = []
        for r in self.db.execute("SELECT id, name, sig, c_source, description_ar, tier, origin, ngrams, n_insns "
                                 "FROM functions"):
            if r[8] and not (0.5 * fp["n"] <= r[8] <= 2 * fp["n"] + 2):
                continue
            s = jaccard(grams, json.loads(r[7]))
            if s >= min_sim:
                near.append({"id": r[0], "match": "near", "similarity": round(s, 3), "name": r[1], "sig": r[2],
                             "c_source": r[3], "description_ar": r[4], "tier": r[5], "origin": r[6]})
        near.sort(key=lambda x: -x["similarity"])
        return near[:limit]

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
