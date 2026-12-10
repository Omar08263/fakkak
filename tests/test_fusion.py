"""Fakkak Fusion phase 1: proof-based selection between decompiler candidates."""
import os
import shutil
import subprocess

import pytest

from fakkak.agent.fusion import select, wrap_candidate


def c(backend, tier, src="x"):
    return {"backend": backend, "tier": tier, "source": src}


def test_proven_beats_unverifiable():
    assert select([c("lifter", "unverifiable"), c("angr", "test_proven")])["backend"] == "angr"
    assert select([c("angr", "test_proven"), c("retdec", "smt_proven")])["backend"] == "retdec"


def test_refuted_never_chosen():
    assert select([c("lifter", "refuted"), c("angr", "refuted")]) is None
    assert select([c("angr", "refuted"), c("retdec", "unverifiable")])["backend"] == "retdec"
    assert select([c("angr", "refuted", "short"), c("lifter", "no_output", None)]) is None


def test_tie_break_backend_order_then_length():
    assert select([c("retdec", "smt_proven"), c("lifter", "smt_proven")])["backend"] == "lifter"
    a, b = c("x", "test_proven", "long source"), c("y", "test_proven", "short")
    assert select([a, b]) is b


def test_wrap_candidate_prototype():
    raw = "int64_t mix(int64_t a1, int64_t a2, int64_t a3) {\n    return (8 * a2 ^ a1) + 0x9e37;\n}\n"
    w = wrap_candidate(raw, "mix", "mix", "u64:u64,u64")
    assert "uint64_t mix(uint64_t a, uint64_t b)" in w and "__fk_cand_mix" in w
    assert "(int64_t)(uintptr_t)(0)" in w        # missing 3rd param gets 0


pytest.importorskip("unicorn")
CC = shutil.which("x86_64-linux-gnu-gcc") or (shutil.which("gcc") if os.uname().machine == "x86_64" else None)


@pytest.mark.skipif(CC is None, reason="needs an x86-64 C compiler")
def test_fuse_rejects_wrong_candidate(tmp_path, monkeypatch):
    from fakkak.agent import fusion
    (tmp_path / "t.c").write_text("#include <stdint.h>\nuint64_t mix(uint64_t a, uint64_t b)"
                                  "{ return (a ^ (b << 3)) + 0x9e37u; }\nint main(){return 0;}\n")
    b = str(tmp_path / "t")
    subprocess.run([CC, "-O2", "-fno-inline", "-o", b, str(tmp_path / "t.c")], check=True)
    bad = "int64_t mix(int64_t a1, int64_t a2) { return (4 * a2 ^ a1) + 0x9e37; }"
    good = "int64_t mix(int64_t a1, int64_t a2) { return (8 * a2 ^ a1) + 0x9e37; }"
    monkeypatch.setitem(fusion.BACKEND_FNS, "bad", lambda p, i, f, s, n: {"source": wrap_candidate(bad, "mix", n, s)})
    monkeypatch.setitem(fusion.BACKEND_FNS, "good", lambda p, i, f, s, n: {"source": wrap_candidate(good, "mix", n, s)})
    r = fusion.fuse(b, "mix", sig="u64:u64,u64", backends=["bad", "good"], n=64, smt=False)
    assert r["table"] == {"bad": "refuted", "good": "test_proven"}
    assert r["winner"] == "good"
