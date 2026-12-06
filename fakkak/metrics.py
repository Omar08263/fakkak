"""Readability metrics. Equivalence alone is not enough: a lifter that copies every
instruction is 'correct' but unreadable. bloat = tokens(recovered) / tokens(hidden)."""
import re

TOK = re.compile(r"0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|<<|>>|[-+*/%^&|~<>=!?:]")
IGNORE = {"uint64_t", "ULL", "return", "target", "a", "b", "int64_t", "uint32_t", "int32_t"}


def tokens(src: str) -> int:
    body = src.split("{", 1)[-1] if "{" in src else src
    return sum(1 for t in TOK.findall(body) if t not in IGNORE and not re.fullmatch(r"t\d+", t))


def bloat(recovered: str | None, hidden: str) -> float | None:
    if not recovered:
        return None
    return round(tokens(recovered) / max(1, tokens(hidden)), 2)
