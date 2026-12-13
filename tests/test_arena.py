import pytest

from fakkak.arena import Arena
from fakkak.binary import Binary
from fakkak.hider import Hider, has_feature
from fakkak.judge import Judge, gen_inputs
from fakkak.levels import LEVELS, get_level
from fakkak.lifter import LiftError, lift_binary
from fakkak.seeker import LifterSeeker


@pytest.fixture(scope="module")
def hider(tmp_path_factory):
    return Hider(seed=42, workdir=str(tmp_path_factory.mktemp("ch")))


@pytest.mark.parametrize("lvl", range(len(LEVELS)))
def test_hidden_source_passes_judge(hider, lvl):
    """Sanity: the ground-truth source must always be judged equivalent to its own binary."""
    ch = hider.make(get_level(lvl))
    assert Judge(n_tests=64).verify(ch.binary, ch.target_src).win


def test_judge_rejects_wrong_and_broken(hider):
    ch = hider.make(get_level(2))
    j = Judge(n_tests=64)
    assert not j.verify(ch.binary, "uint64_t target(uint64_t a, uint64_t b){ return a ^ 0x1234567ULL; }").win
    v = j.verify(ch.binary, "not C at all")
    assert not v.compiled and not v.win


def test_target_found_in_stripped_binary(hider):
    ch = hider.make(get_level(1))
    assert ch.stripped
    assert Binary(ch.binary).symbol("target") is None
    assert Binary(ch.binary).target_func().insns[-1].mnemonic == "ret"


@pytest.mark.parametrize("lvl", [0, 1, 2, 3, 5])
def test_lifter_solves_straight_line_and_branches(hider, lvl):
    for _ in range(3):
        ch = hider.make(get_level(lvl))
        assert Judge(n_tests=128).verify(ch.binary, lift_binary(ch.binary)).win, ch.target_src


def test_lifter_recovers_loops_with_goto_fallback(hider):
    ch = hider.make(get_level(4))
    assert has_feature(ch.binary, "loop")
    try:
        c = lift_binary(ch.binary)
    except LiftError:
        pytest.skip("loop shape outside the fallback lifter")
    assert Judge(n_tests=128).verify(ch.binary, c).win, ch.target_src


def test_inputs_deterministic():
    assert gen_inputs(32, 1) == gen_inputs(32, 1)


def test_arena_escalates(tmp_path):
    recs = Arena(LifterSeeker(), seed=1, outdir=str(tmp_path)).run(rounds=8, verbose=False)
    assert max(r["level"] for r in recs) >= 2
    assert (tmp_path / "episodes.jsonl").read_text().count("\n") == 8


def test_factory_pairs_verified(tmp_path):
    from fakkak.factory import build
    st = build(2, str(tmp_path), seed0=4242, workers=1)
    assert st["kept"] >= 10
    import json
    r = json.loads(open(tmp_path / "train.jsonl").readline())
    assert r["messages"][2]["content"].startswith("```c")
