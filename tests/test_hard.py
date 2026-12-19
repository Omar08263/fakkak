"""FakkakBench-Hard (L7-L12): deterministic generation, solvable in principle, classic suite frozen."""
import hashlib

import pytest

from fakkak.bench import run_bench
from fakkak.hider import Hider, has_feature
from fakkak.judge import Judge
from fakkak.levels import LEVELS, SUITES, get_level, parse_levels
from fakkak.seeker import LifterSeeker

HARD = list(SUITES["hard"])


@pytest.mark.parametrize("lvl", HARD)
def test_hard_generation_deterministic(tmp_path, lvl):
    a = Hider(seed=777000 + lvl, workdir=str(tmp_path / "a"))
    b = Hider(seed=777000 + lvl, workdir=str(tmp_path / "b"))
    for _ in range(3):
        ca, cb = a.make(get_level(lvl)), b.make(get_level(lvl))
        assert ca.target_src == cb.target_src and ca.opt == cb.opt


@pytest.mark.parametrize("lvl", HARD)
def test_hard_ground_truth_passes_judge_and_has_feature(tmp_path, lvl):
    """Each hard level is solvable in principle: its own source is judged equivalent."""
    h = Hider(seed=4242 + lvl, workdir=str(tmp_path))
    for _ in range(3):
        ch = h.make(get_level(lvl))
        assert has_feature(ch.binary, get_level(lvl).family), ch.target_src
        v = Judge(n_tests=128).verify(ch.binary, ch.target_src, salt=ch.id)
        assert v.win, (ch.opt, ch.target_src, v.error, v.counterexample)


def test_classic_levels_frozen(tmp_path):
    """Levels 0-6 must generate byte-identical programs to the pre-Hard code (seed 777 bench seeds)."""
    h = hashlib.sha256()
    for lvl in SUITES["classic"]:
        hd = Hider(seed=777000 + lvl, workdir=str(tmp_path / str(lvl)))
        for _ in range(3):
            h.update(hd.make(get_level(lvl)).target_src.encode())
    assert h.hexdigest() == "2860abfe4100542511260be5f29426a50b4bb743d0212bfdf21abf22d4cbe16e"


def test_level_selection():
    assert len(LEVELS) == 13
    assert parse_levels(None) == tuple(range(7))
    assert parse_levels("hard") == parse_levels("7-12") == tuple(range(7, 13))
    assert parse_levels("0,3,8-9") == (0, 3, 8, 9)
    with pytest.raises(ValueError):
        parse_levels("13")


def test_bench_runs_selected_levels(tmp_path):
    rows = run_bench(LifterSeeker(), per_level=1, seed=777, outdir=str(tmp_path), levels=[7, 12])
    assert [r["level"] for r in rows] == [7, 12]
