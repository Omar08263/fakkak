"""Fakkak Fusion phase 1b: counterexample-driven repair."""
import os
import shutil
import subprocess

import pytest

from fakkak.agent.repair import apply, mutations, parse_args, variants, drop_forward_decls
from fakkak.agent.verify import fmt_args

SIGNED_CHECKSUM = """unsigned int __fk_cand_checksum(char *a0, unsigned long long a1)
{
    unsigned int h = 0;
    for (unsigned long long i = 0; i < a1; i++)
        h = h * 31 + a0[i];
    return h;
}
"""


# ---------------- pure ----------------
def test_mutations_cover_signedness_and_comparisons():
    _, muts = mutations(SIGNED_CHECKSUM)
    labels = [m.label() for m in muts]
    assert any("`char` -> `unsigned char`" in l for l in labels)
    assert any(l.startswith("ret_sign: `unsigned int` -> `int`") for l in labels)
    assert any(l.startswith("cmp_op: `<` -> `<=`") for l in labels)
    assert any(l.startswith("cmp_sign:") for l in labels)
    assert any(l.startswith("const: `31` -> `32`") for l in labels)


def test_variants_bounded_and_distinct():
    vs = list(variants(SIGNED_CHECKSUM, max_variants=25))
    assert 0 < len(vs) <= 25
    srcs = [v for _, v in vs]
    assert len(set(srcs)) == len(srcs) and SIGNED_CHECKSUM not in srcs


def test_overlapping_mutations_rejected():
    toks, muts = mutations(SIGNED_CHECKSUM)
    m = next(m for m in muts if m.kind == "ret_sign")
    assert apply(toks, [m, m]) is None


def test_comments_and_strings_untouched():
    src = 'int __fk_cand_f(int a) { /* char < 3 */ const char *s = "int < 1"; return a < 3; }'
    for _, v in variants(src, max_variants=200):
        assert "/* char < 3 */" in v and '"int < 1"' in v


def test_counterexample_roundtrip():
    for args in [(1, (1 << 64) - 3), (b"\x00\xff",), ("ab'c",)]:
        assert parse_args(fmt_args(args)) == args


def test_forward_decl_dropped():
    src = "int64_t __fk_cand_g(int64_t a1);\nint64_t __fk_cand_g(int64_t a1) {\n return a1;\n}\n"
    out = drop_forward_decls(src)
    assert out.count("__fk_cand_g") == 1 and "{" in out


# ---------------- end to end (needs an x86-64 compiler + unicorn) ----------------
pytest.importorskip("unicorn")
CC = shutil.which("x86_64-linux-gnu-gcc") or (shutil.which("gcc") if os.uname().machine == "x86_64" else None)
needs_cc = pytest.mark.skipif(CC is None, reason="needs an x86-64 C compiler")

TARGETS = r"""
#include <stdint.h>
uint32_t checksum(const unsigned char *p, uint64_t n){ uint32_t h=0; for(uint64_t i=0;i<n;i++) h=h*31+p[i]; return h; }
uint64_t mix(uint64_t a, uint64_t b){ return (a ^ (b << 3)) + 0x9e37u; }
int main(){ return 0; }
"""


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    d = tmp_path_factory.mktemp("rep")
    (d / "t.c").write_text(TARGETS)
    b = str(d / "t")
    subprocess.run([CC, "-O2", "-fno-inline", "-o", b, str(d / "t.c")], check=True)
    return b


def _wrapped(code, fname, name, sig):
    from fakkak.agent.fusion import wrap_candidate
    return wrap_candidate(code, fname, name, sig)


@needs_cc
def test_signed_char_checksum_repaired_to_unsigned(binary):
    from fakkak.agent.repair import repair
    from fakkak.agent.verify import verify
    src = _wrapped(SIGNED_CHECKSUM.replace("__fk_cand_checksum", "checksum"), "checksum", "checksum", "u32:buf,len")
    v = verify(binary, "checksum", src, sig="u32:buf,len", name="checksum", n=256, smt=False)
    assert v["tier"] == "refuted"
    r = repair(binary, "checksum", src, "u32:buf,len", "checksum", v["counterexample"], n=256, smt=False,
               llm_hook=None)
    assert r.ok and r.tier in ("smt_proven", "test_proven")
    assert any("unsigned char" in m for m in r.mutations)
    assert verify(binary, "checksum", r.source, sig="u32:buf,len", name="checksum", n=512, seed=7,
                  smt=False)["tier"] == "test_proven"


@needs_cc
def test_repair_never_returns_refuted_or_unverified(binary):
    from fakkak.agent.repair import repair
    hopeless = _wrapped("unsigned int checksum(char *p, unsigned long long n) { return 12345; }",
                        "checksum", "checksum", "u32:buf,len")
    calls = []

    def bad_llm(source, ces, sig):          # an LLM hook that proposes wrong / broken code
        calls.append(1)
        return [hopeless, "this is not C"]
    r = repair(binary, "checksum", hopeless, "u32:buf,len", "checksum", None, n=64, smt=False,
               llm_hook=bad_llm, max_variants=40)
    assert not r.ok and r.source is None and r.tier == "none" and calls


@needs_cc
def test_llm_hook_result_must_verify(binary):
    from fakkak.agent.repair import repair
    hopeless = _wrapped("unsigned int checksum(char *p, unsigned long long n) { return 12345; }",
                        "checksum", "checksum", "u32:buf,len")
    good = _wrapped("unsigned int checksum(unsigned char *p, unsigned long long n) { unsigned int h=0;"
                    " for (unsigned long long i=0;i<n;i++) h=h*31+p[i]; return h; }",
                    "checksum", "checksum", "u32:buf,len")
    r = repair(binary, "checksum", hopeless, "u32:buf,len", "checksum", None, n=64, smt=False,
               llm_hook=lambda s, c, g: [good], max_variants=5)
    assert r.ok and r.mutations == ["llm"]


@needs_cc
def test_fuse_repair_stage_fixes_constant(binary, monkeypatch):
    from fakkak.agent import fusion
    bad = "int64_t mix(int64_t a1, int64_t a2) { return (a1 ^ (a2 << 2)) + 0x9e37; }"
    monkeypatch.setitem(fusion.BACKEND_FNS, "bad",
                        lambda p, i, f, s, n: {"source": fusion.wrap_candidate(bad, "mix", n, s)})
    off = fusion.fuse(binary, "mix", sig="u64:u64,u64", backends=["bad"], n=64, smt=False, repair=False)
    assert off["tier"] == "none" and off["repair"] is None
    on = fusion.fuse(binary, "mix", sig="u64:u64,u64", backends=["bad"], n=64, smt=True, llm_hook=None)
    assert on["winner"] == "bad+repair" and on["tier"] in ("smt_proven", "test_proven")
    assert on["table"]["bad"] == "refuted"
    assert any("`2` -> `3`" in m for m in on["best"]["mutations"])
