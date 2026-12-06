"""Command line: python -m fakkak {arena,bench,show}"""
from __future__ import annotations

import argparse

from .arena import Arena
from .bench import run_bench, to_markdown
from .seeker import make_seeker


def main(argv=None):
    p = argparse.ArgumentParser(prog="fakkak", description="فكّك — Self-Play Arena for reverse engineering")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("arena", help="run the self-play loop with curriculum")
    a.add_argument("--rounds", type=int, default=30)
    a.add_argument("--seed", type=int, default=0)
    a.add_argument("--seeker", default="lifter", choices=["lifter", "llm", "hybrid"])
    a.add_argument("--out", default="runs/arena")
    b = sub.add_parser("bench", help="fixed benchmark across all levels")
    b.add_argument("--per-level", type=int, default=10)
    b.add_argument("--seed", type=int, default=0)
    b.add_argument("--seeker", default="lifter", choices=["lifter", "llm", "hybrid"])
    b.add_argument("--out", default="runs/bench")
    args = p.parse_args(argv)
    seeker = make_seeker(args.seeker)
    if args.cmd == "arena":
        recs = Arena(seeker, seed=args.seed, outdir=args.out).run(args.rounds)
        print(f"\nwins: {sum(r['win'] for r in recs)}/{len(recs)}  max level reached: "
              f"{max(r['level'] for r in recs)}  dataset: {args.out}/episodes.jsonl")
    elif args.cmd == "bench":
        rows = run_bench(seeker, args.per_level, args.seed, args.out)
        print(to_markdown(rows, args.seeker))


if __name__ == "__main__":
    main()
