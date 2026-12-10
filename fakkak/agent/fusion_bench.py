"""Fusion benchmark (phase 1): each backend alone vs the fused, proof-selected result.

Builds a small self-written x86-64 program (12 functions: arithmetic, clamp/min/max,
hashing, branches, loops over integers and over buffers/strings) at -O0 and -O2, then for
every function runs each backend alone and `fuse`, and counts how many functions each
one gets PROVEN (smt_proven or test_proven) vs fusion.

    python -m fakkak fusion-bench --out results/fusion_p1
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from .. import toolchain

SRC = r"""
#include <stdint.h>
#include <string.h>
#include <stdio.h>
uint64_t mix(uint64_t a, uint64_t b){ return (a ^ (b << 3)) + 0x9e37u; }
uint64_t clamp(uint64_t x){ int64_t v=(int64_t)x; if(v<0) return 0; if(v>255) return 255; return v; }
uint64_t min3(uint64_t a, uint64_t b, uint64_t c){ int64_t x=a,y=b,z=c; int64_t m=x<y?x:y; return m<z?m:z; }
uint64_t absdiff(uint64_t a, uint64_t b){ int64_t d=(int64_t)a-(int64_t)b; return d<0?-d:d; }
uint64_t fmix(uint64_t k){ k^=k>>33; k*=0xff51afd7ed558ccdULL; k^=k>>33; k*=0xc4ceb9fe1a85ec53ULL; k^=k>>33; return k; }
uint64_t sign3(uint64_t x){ int64_t v=(int64_t)x; return v>0?1:(v<0?(uint64_t)-1:0); }
uint64_t bucket(uint64_t x){ if(x<10) return 1; if(x<100) return 2; if(x<1000) return 3; if(x<100000) return 4; return 5; }
uint64_t popcnt(uint64_t x){ uint64_t c=0; while(x){ x&=x-1; c++; } return c; }
uint64_t gcd(uint64_t a, uint64_t b){ while(b){ uint64_t t=a%b; a=b; b=t; } return a; }
uint32_t checksum(const unsigned char *p, uint64_t n){ uint32_t h=0; for(uint64_t i=0;i<n;i++) h=h*31+p[i]; return h; }
uint32_t fnv1a(const char *s){ uint32_t h=2166136261u; while(*s){ h^=(unsigned char)*s++; h*=16777619u; } return h; }
uint32_t count_digits(const char *s){ uint32_t n=0; for(;*s;s++) if(*s>='0'&&*s<='9') n++; return n; }
int main(int c, char **v){
  uint64_t x=(uint64_t)c; const char *s=c>1?v[1]:"x";
  printf("%lu %lu %lu %lu %lu %lu %lu %lu %lu\n", mix(x,2), clamp(x), min3(x,2,3), absdiff(x,9), fmix(x),
         sign3(x), bucket(x), popcnt(x), gcd(x,12));
  printf("%u %u %u\n", checksum((const unsigned char*)s, strlen(s)), fnv1a(s), count_digits(s));
  return 0; }
"""

FUNCS = [  # (name, signature, kind)
    ("mix", "u64:u64,u64", "arith"), ("clamp", "u64:u64", "clamp"), ("min3", "u64:u64,u64,u64", "min/max"),
    ("absdiff", "u64:u64,u64", "branch"), ("fmix", "u64:u64", "hash"), ("sign3", "u64:u64", "branch"),
    ("bucket", "u64:u64", "branch"), ("popcnt", "u64:u64", "loop"), ("gcd", "u64:u64,u64", "loop"),
    ("checksum", "u32:buf,len", "checksum/loop+ptr"), ("fnv1a", "u32:str", "hash/loop+ptr"),
    ("count_digits", "u32:str", "loop+ptr"),
]
OPTS = ("-O0", "-O2")
PROVEN = ("smt_proven", "test_proven")


def build(outdir: str) -> dict:
    os.makedirs(outdir, exist_ok=True)
    src = os.path.join(outdir, "fusion_targets.c")
    with open(src, "w") as f:
        f.write(SRC)
    out = {}
    for o in OPTS:
        b = os.path.join(outdir, f"fusion_targets{o}")
        subprocess.run([toolchain.get().cc, o, "-fno-inline", "-o", b, src], check=True)
        out[o] = b
    return out


def run(out_prefix: str = "results/fusion_p1", funcs=FUNCS, n: int = 256) -> dict:
    from .fusion import available_backends, fuse
    backends = available_backends()
    bins = build(tempfile.mkdtemp(prefix="fk_fusion_"))
    rows = []
    for opt, path in bins.items():
        for name, sig, kind in funcs:
            t = time.time()
            r = fuse(path, name, sig=sig, backends=backends, n=n)
            rows.append({"function": name, "opt": opt, "kind": kind, "sig": sig,
                         "tiers": r["table"], "fused": r["tier"], "winner": r["winner"],
                         "notes": {c["backend"]: c.get("reason_en", "")[:200] for c in r["candidates"]},
                         "seconds": round(time.time() - t, 1)})
            print(f"{name:13s} {opt}  " + "  ".join(f"{b}={r['table'].get(b)}" for b in backends)
                  + f"  -> fused={r['tier']} ({r['winner']})", flush=True)
    totals = {b: {"proven": sum(r["tiers"].get(b) in PROVEN for r in rows),
                  "smt_proven": sum(r["tiers"].get(b) == "smt_proven" for r in rows),
                  "refuted": sum(r["tiers"].get(b) == "refuted" for r in rows)} for b in backends}
    totals["fused"] = {"proven": sum(r["fused"] in PROVEN for r in rows),
                       "smt_proven": sum(r["fused"] == "smt_proven" for r in rows), "refuted": 0}
    best_single = max(backends, key=lambda b: totals[b]["proven"])
    res = {"backends": backends, "n_cases": len(rows), "n_tests": n, "rows": rows, "totals": totals,
           "best_single": best_single,
           "fused_minus_best_single": totals["fused"]["proven"] - totals[best_single]["proven"]}
    if out_prefix:
        os.makedirs(os.path.dirname(out_prefix) or ".", exist_ok=True)
        with open(out_prefix + ".json", "w") as f:
            json.dump(res, f, indent=2, ensure_ascii=False)
        with open(out_prefix + ".md", "w") as f:
            f.write(to_markdown(res))
    return res


SHORT = {"smt_proven": "SMT ✅", "test_proven": "test ✅", "refuted": "refuted ❌", "unverifiable": "unverif ⚠️",
         "no_output": "—", "none": "none", "unavailable": "n/a"}


def to_markdown(res: dict) -> str:
    bs = res["backends"]
    L = ["# Fakkak Fusion phase 1 — each decompiler alone vs proof-selected fusion", "",
         f"{len(res['rows']) // len(OPTS)} self-written x86-64 functions × {len(OPTS)} opt levels "
         f"(gcc {', '.join(OPTS)}, -fno-inline) = {res['n_cases']} cases. Verifier: "
         f"`fakkak/agent/verify.py` ({res['n_tests']} differential inputs in Unicorn, then angr+z3 "
         "equivalence for loop/call-free functions). Proven = smt_proven or test_proven. "
         "`—` = backend produced no code.", "",
         "| Function | Opt | Kind | " + " | ".join(bs) + " | **Fused** (winner) |",
         "|---|---|---|" + "---|" * len(bs) + "---|"]
    for r in res["rows"]:
        L.append(f"| {r['function']} | {r['opt']} | {r['kind']} | "
                 + " | ".join(SHORT.get(r["tiers"].get(b), r["tiers"].get(b) or "") for b in bs)
                 + f" | **{SHORT.get(r['fused'], r['fused'])}** ({r['winner'] or '-'}) |")
    t = res["totals"]
    L += ["", "## Totals", "", "| | " + " | ".join(bs) + " | **Fused** |", "|---|" + "---|" * (len(bs) + 1),
          f"| Proven (of {res['n_cases']}) | " + " | ".join(str(t[b]["proven"]) for b in bs)
          + f" | **{t['fused']['proven']}** |",
          "| of which SMT-proven | " + " | ".join(str(t[b]["smt_proven"]) for b in bs)
          + f" | **{t['fused']['smt_proven']}** |",
          "| Refuted (wrong code caught) | " + " | ".join(str(t[b]["refuted"]) for b in bs) + " | 0 |", "",
          f"Best single backend: **{res['best_single']}** ({t[res['best_single']]['proven']}/{res['n_cases']}). "
          f"Fusion: **{t['fused']['proven']}/{res['n_cases']}** "
          f"(+{res['fused_minus_best_single']} over the best single tool).", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="fakkak fusion-bench")
    p.add_argument("--out", default="results/fusion_p1")
    p.add_argument("--n", type=int, default=256, help="differential inputs per candidate")
    a = p.parse_args(argv)
    res = run(a.out, n=a.n)
    print(to_markdown(res))
    return 0
