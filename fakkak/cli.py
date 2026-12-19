"""Command line: python -m fakkak {arena,bench,factory,agent}

    fakkak agent BINARY "سؤال بالعربي" [--out report.md] [--max-functions N] [--no-smt] [--no-memory]
    fakkak agent call BINARY FUNC [ARGS...] [--sig u32:str]
    fakkak agent verify BINARY FUNC recovered.c [--sig ...]
    fakkak agent {inspect,functions,disasm,xrefs,lift,mine_spec,recall,ask} BINARY [FUNC] ...
    fakkak agent mcp            # MCP server on stdio
"""
from __future__ import annotations

import argparse
import json

from .arena import Arena
from .bench import run_bench, to_markdown
from .seeker import make_seeker


def _int_or_str(x: str):
    try:
        return int(x, 0)
    except ValueError:
        return x


def agent_main(argv: list) -> int:
    """`fakkak agent ...`: investigate a binary, or run a single agent tool."""
    from .agent.tools import TOOLS, run_tool
    if argv and argv[0] == "mcp":
        from .agent.mcp_server import main as mcp_main
        mcp_main(argv[1:])
        return 0
    if argv and argv[0] in TOOLS and argv[0] != "investigate":
        tool = argv[0]
        p = argparse.ArgumentParser(prog=f"fakkak agent {tool}")
        p.add_argument("binary")
        p.add_argument("function", nargs="?")
        p.add_argument("rest", nargs="*", help="call: args; verify: path to recovered C file")
        p.add_argument("--sig")
        p.add_argument("--returns", type=lambda x: int(x, 0))
        p.add_argument("--returns-not", type=lambda x: int(x, 0))
        p.add_argument("--json", action="store_true", help="print the full JSON result")
        a = p.parse_args(argv[1:])
        kw = {"binary": a.binary}
        if a.function:
            kw["function"] = a.function
        if a.sig:
            kw["sig"] = a.sig
        if tool == "call":
            kw["args"] = [_int_or_str(x) for x in a.rest]
        elif tool == "verify":
            if not a.rest:
                p.error("verify needs a C file (or '-' for stdin)")
            import sys
            kw["c_source"] = sys.stdin.read() if a.rest[0] == "-" else open(a.rest[0]).read()
        elif tool == "ask":
            if a.returns is not None:
                kw["returns"] = a.returns
            if a.returns_not is not None:
                kw["returns_not"] = a.returns_not
        r = run_tool(tool, kw)
        if a.json:
            print(json.dumps(r, ensure_ascii=False, indent=2, default=str))
        else:
            if tool == "disasm":
                print("\n".join(r["lines"]))
            elif tool == "lift" and r.get("source"):
                print(r["source"])
            print(r.get("summary_ar", ""))
        return 0 if r.get("tier", "") != "refuted" else 1
    p = argparse.ArgumentParser(prog="fakkak agent", description="فكّك Agent: ملف تنفيذي + سؤال -> تقرير عربي بأدلة مُتحقق منها")
    p.add_argument("binary")
    p.add_argument("question", nargs="?", default="")
    p.add_argument("--out", help="write the Markdown report here too")
    p.add_argument("--max-functions", type=int, default=8)
    p.add_argument("--no-smt", action="store_true")
    p.add_argument("--no-memory", action="store_true")
    a = p.parse_args(argv[1:] if argv and argv[0] == "investigate" else argv)
    from .agent.investigate import investigate
    r = investigate(a.binary, a.question, out=a.out, max_functions=a.max_functions,
                    use_memory=not a.no_memory, smt=not a.no_smt)
    print(r["report_md"])
    return 0


def main(argv=None):
    import sys
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "agent":
        raise SystemExit(agent_main(argv[1:]))
    if argv and argv[0] == "fusion-bench":
        from .agent.fusion_bench import main as fusion_bench_main
        raise SystemExit(fusion_bench_main(argv[1:]))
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
    b.add_argument("--levels", default=None,
                   help="level set: '7-12', '0,3,8-9' (default: classic suite 0-6)")
    b.add_argument("--suite", default=None, choices=["classic", "hard", "all"],
                   help="named level set: classic=0-6 (default), hard=7-12 (FakkakBench-Hard), all=0-12")
    f = sub.add_parser("factory", help="generate verified (asm -> C) training pairs")
    f.add_argument("--per-level", type=int, default=200)
    f.add_argument("--seed", type=int, default=1000)
    f.add_argument("--workers", type=int, default=None)
    f.add_argument("--out", default="data/v0")
    f.add_argument("--levels", default=None, help="comma-separated level indices, e.g. 2,4,5")
    sub.add_parser("agent", help="Fakkak Agent: binary + Arabic question -> verified Arabic report "
                                 "(fakkak agent BINARY \"سؤال\"; or a single tool: call/verify/disasm/...)")
    sub.add_parser("fusion-bench", help="Fakkak Fusion: each decompiler alone vs proof-selected fusion "
                                        "+ counterexample repair (fakkak fusion-bench [--no-repair] --out results/fusion_p1b)")
    args = p.parse_args(argv)
    if args.cmd == "factory":
        from .factory import build
        print(json.dumps(build(args.per_level, args.out, args.seed, workers=args.workers,
                                     levels=[int(x) for x in args.levels.split(',')] if args.levels else None), indent=2))
        return
    seeker = make_seeker(args.seeker)
    if args.cmd == "arena":
        recs = Arena(seeker, seed=args.seed, outdir=args.out).run(args.rounds)
        print(f"\nwins: {sum(r['win'] for r in recs)}/{len(recs)}  max level reached: "
              f"{max(r['level'] for r in recs)}  dataset: {args.out}/episodes.jsonl")
    elif args.cmd == "bench":
        from .levels import parse_levels
        if args.levels and args.suite:
            p.error("use --levels or --suite, not both")
        rows = run_bench(seeker, args.per_level, args.seed, args.out,
                         levels=parse_levels(args.levels or args.suite))
        print(to_markdown(rows, args.seeker))


if __name__ == "__main__":
    main()
