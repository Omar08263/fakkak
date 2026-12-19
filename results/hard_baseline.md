# FakkakBench-Hard — lifter baseline (2026-12-20)

The classic hidden bench (L0-L6) is saturated (105/105 at seed 777, 175/175 at seed 0), so the Evolve loop had nothing left to climb. FakkakBench-Hard adds six template-generated, LLM-free, seed-deterministic levels of legal self-written C. Levels 0-6 are frozen byte-for-byte (a test pins their generated sources), so old numbers stay comparable.

`python3 -m fakkak bench --levels 7-12 --per-level 15 --seed 777` (same as `--suite hard`), lifter seeker:

| Level | Family | gcc | Stripped | N | Seeker `lifter` wins | Win rate | Mean test pass | Gave up | Median bloat (wins) |
|---|---|---|---|---|---|---|---|---|---|
| 7 | switch | -O0/-O1/-O2/-O3 | yes | 15 | 0 | 0% | 0% | 15 | - |
| 8 | nested | -O0/-O1/-O2/-O3 | yes | 15 | 0 | 0% | 0% | 15 | - |
| 9 | recursion | -O0/-O1/-O2/-O3 | yes | 15 | 0 | 0% | 0% | 15 | - |
| 10 | struct | -O0/-O1/-O2/-O3 | yes | 15 | 0 | 0% | 0% | 15 | - |
| 11 | signed | -O1/-O2/-O3 | yes | 15 | 1 | 7% | 7% | 14 | 1.57x |
| 12 | flattened | -O0/-O1/-O2/-O3 | yes | 15 | 0 | 0% | 0% | 15 | - |
| **all** | | | | 90 | 1 | 1% | | | |

## What blocks the lifter, per level

| Level | What it is | Blockers (count of 15) |
|---|---|---|
| L7 switch | dense switch compiled to an indirect jump table | gave up: indirect jump ×15 |
| L8 nested | nested loops over a stack array | gave up: indexed stack access ×12; gave up: unsupported instruction: movq ×2; gave up: unsupported instruction: pxor ×1 |
| L9 recursion | recursive helper (fib-like / gcd / ackermann-lite / fast power / digit sum) | gave up: calls not supported ×15 |
| L10 struct | struct built on the stack, passed by pointer to a non-inlined helper that reads and writes it | gave up: store not supported ×8; gave up: indexed stack access ×4; gave up: unsupported instruction: shld ×2; gave up: unsupported instruction: movq ×1 |
| L11 signed | mixed signed/unsigned 64-bit arithmetic, arithmetic shifts, magic-number division | gave up: unsupported instruction: idiv ×6; gave up: unsupported instruction: shrd ×4; gave up: unsupported instruction: bts ×3; gave up: unsupported instruction: sbb ×1; solved ×1 |
| L12 flattened | control-flow flattening: state-machine dispatcher over a branch+loop function | gave up: indirect jump ×15 |

## Checks

- Solvable in principle: all 90 hidden sources pass the judge against their own binaries (256 differential tests each), and every binary carries its level's feature (indirect jump for L7/L12, back edge for L8, a call to a helper for L9/L10, a multiply for L11's magic division / wide products).
- Official seed 0 hard suite: 1/90. Classic suite at seed 777 still **105/105**.
- All six levels keep the uniform `uint64_t target(uint64_t a, uint64_t b)` entry point, so the judge, factory and LLM seekers work unchanged; L9/L10 put the recursion / struct-by-pointer work in a helper that `target` calls (L10's helper is `noipa`, takes `struct S *`, reads and writes it).
- One full Evolve baseline (pytest 71 tests + classic bench + hard bench) takes **~1.0 min** on the 2-core aarch64 sandbox (43 s + 13 s + 5 s); the hard bench will slow down as the lifter starts solving levels (more judge runs under qemu).

## Update 2026-12-20: jump-table resolution

The lifter now resolves gcc's relative jump tables (`jmp reg` after `movsxd [T+idx*4]; add T`): bound from the dominating `cmp/ja` (or an `& (2^k-1)` mask), one lifted path per distinct target; plus `ah/bh/ch/dh`. Same command, `--suite hard --per-level 15 --seed 777`: **16/90** (L7 switch 15/15, L11 1/15, others 0). L7 at seeds 0-3 x 30: 120/120. Classic suite: 105/105 (seed 777), 175/175 (seed 0, 25/level). See docs/INSPIRATIONS_AR.md.
