"""Difficulty levels for the Self-Play Arena.

Each level tells the Hider which program family to draw from, which gcc
optimisation levels to compile with, and whether to strip / obfuscate.
The Arena promotes the Hider to the next level when the Seeker keeps winning.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Level:
    index: int
    name: str
    family: str                 # program family the Hider draws from
    opts: tuple                 # gcc optimisation flags to sample from
    strip: bool = True
    depth: int = 2              # expression-tree depth
    obfuscate: bool = False     # source-level MBA + opaque predicates
    description: str = ""


LEVELS = [
    Level(0, "linear", "linear", ("-O0",), strip=False, depth=1,
          description="a*c1 + b*c2 + c3, no optimisation, symbols kept"),
    Level(1, "expr", "expr", ("-O1",), depth=2,
          description="small arithmetic/bitwise expression, -O1, stripped"),
    Level(2, "deep-expr", "expr", ("-O2", "-O3", "-Os"), depth=4,
          description="deeper expressions incl. constant div/mod, -O2/-O3/-Os"),
    Level(3, "branch", "branch", ("-O0", "-O1", "-O2"), depth=2,
          description="if/else on a comparison (cmov or real branches)"),
    Level(4, "loop", "loop", ("-O1", "-O2"), depth=2,
          description="bounded loop accumulating a value"),
    Level(5, "obfuscated", "expr", ("-O0", "-O1", "-O2", "-O3"), depth=3, obfuscate=True,
          description="mixed boolean-arithmetic rewriting + opaque predicates"),
    Level(6, "table", "table", ("-O1", "-O2"), depth=2,
          description="lookup table in .rodata indexed by input (symbolic memory)"),
    # ---- FakkakBench-Hard (added 2026-12-20). Levels 0-6 above are frozen so old numbers stay comparable.
    Level(7, "switch", "switch", ("-O0", "-O1", "-O2", "-O3"), depth=2,
          description="dense switch compiled to an indirect jump table"),
    Level(8, "nested", "nested", ("-O0", "-O1", "-O2", "-O3"), depth=2,
          description="nested loops over a stack array"),
    Level(9, "recursion", "recursion", ("-O0", "-O1", "-O2", "-O3"), depth=2,
          description="recursive helper (fib-like / gcd / ackermann-lite / fast power / digit sum)"),
    Level(10, "struct", "struct", ("-O0", "-O1", "-O2", "-O3"), depth=2,
          description="struct built on the stack, passed by pointer to a non-inlined helper that reads and writes it"),
    Level(11, "signed", "signed", ("-O1", "-O2", "-O3"), depth=2,
          description="mixed signed/unsigned 64-bit arithmetic, arithmetic shifts, magic-number division"),
    Level(12, "flattened", "flatten", ("-O0", "-O1", "-O2", "-O3"), depth=2,
          description="control-flow flattening: state-machine dispatcher over a branch+loop function"),
]

# Named level sets for the benchmark. "classic" is the original FakkakBench (frozen).
SUITES = {
    "classic": tuple(range(0, 7)),
    "hard": tuple(range(7, 13)),
    "all": tuple(range(0, 13)),
}


def parse_levels(spec: str | None) -> tuple:
    """'7-12', '0,3,7-9', or a suite name ('classic', 'hard', 'all') -> level indices."""
    if not spec:
        return SUITES["classic"]
    if spec in SUITES:
        return SUITES[spec]
    out = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            out.extend(range(int(lo), int(hi) + 1))
        elif part:
            out.append(int(part))
    bad = [i for i in out if not 0 <= i < len(LEVELS)]
    if bad:
        raise ValueError(f"unknown levels: {bad}")
    return tuple(out)


def get_level(i: int) -> Level:
    return LEVELS[max(0, min(i, len(LEVELS) - 1))]
