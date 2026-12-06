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
]


def get_level(i: int) -> Level:
    return LEVELS[max(0, min(i, len(LEVELS) - 1))]
