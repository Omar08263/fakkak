# Fakkak Fusion phase 1b — counterexample-driven repair

12 self-written x86-64 functions × 2 opt levels (gcc -O0, -O2, -fno-inline) = 24 cases. Verifier: `fakkak/agent/verify.py` (256 differential inputs in Unicorn, then angr+z3 equivalence for loop/call-free functions). Proven = smt_proven or test_proven. `—` = backend produced no code.

Repair (`fakkak/agent/repair.py`, no LLM): when no candidate is proven, each refuted candidate's C is mutated (signedness/width flips, comparison signedness, `<`↔`<=`, constant ±1; BFS, ≤200 variants, ≤60 s/function), every known counterexample is replayed first, and a variant is accepted only if `verify` proves it AND (for test-level proofs) it also passes a held-out run with a fresh seed and 1024 inputs.

| Function | Opt | Kind | lifter | angr | retdec | Fused (p1) | **Fused+repair** (winner) |
|---|---|---|---|---|---|---|---|
| mix | -O0 | arith | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| clamp | -O0 | clamp | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| min3 | -O0 | min/max | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| absdiff | -O0 | branch | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| fmix | -O0 | hash | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| sign3 | -O0 | branch | SMT ✅ | SMT ✅ | refuted ❌ | SMT ✅ | **SMT ✅** (lifter) |
| bucket | -O0 | branch | SMT ✅ | SMT ✅ | refuted ❌ | SMT ✅ | **SMT ✅** (lifter) |
| popcnt | -O0 | loop | — | test ✅ | test ✅ | test ✅ | **test ✅** (angr) |
| gcd | -O0 | loop | — | test ✅ | refuted ❌ | test ✅ | **test ✅** (angr) |
| checksum | -O0 | checksum/loop+ptr | — | refuted ❌ | refuted ❌ | none | **test ✅** (angr+repair) |
| fnv1a | -O0 | hash/loop+ptr | — | test ✅ | test ✅ | test ✅ | **test ✅** (angr) |
| count_digits | -O0 | loop+ptr | — | test ✅ | refuted ❌ | test ✅ | **test ✅** (angr) |
| mix | -O2 | arith | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| clamp | -O2 | clamp | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| min3 | -O2 | min/max | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| absdiff | -O2 | branch | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| fmix | -O2 | hash | SMT ✅ | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| sign3 | -O2 | branch | SMT ✅ | refuted ❌ | refuted ❌ | SMT ✅ | **SMT ✅** (lifter) |
| bucket | -O2 | branch | SMT ✅ | SMT ✅ | refuted ❌ | SMT ✅ | **SMT ✅** (lifter) |
| popcnt | -O2 | loop | — | test ✅ | test ✅ | test ✅ | **test ✅** (angr) |
| gcd | -O2 | loop | — | test ✅ | refuted ❌ | test ✅ | **test ✅** (angr) |
| checksum | -O2 | checksum/loop+ptr | — | refuted ❌ | refuted ❌ | none | **test ✅** (angr+repair) |
| fnv1a | -O2 | hash/loop+ptr | — | test ✅ | refuted ❌ | test ✅ | **test ✅** (angr) |
| count_digits | -O2 | loop+ptr | — | refuted ❌ | refuted ❌ | none | **test ✅** (angr+repair) |

## Totals

| | lifter | angr | retdec | Fused (p1) | **Fused+repair** |
|---|---|---|---|---|---|
| Proven (of 24) | 14 | 20 | 13 | 21 | 24 |
| of which SMT-proven | 14 | 13 | 10 | 14 | 14 |
| Refuted (wrong code caught) | 0 | 4 | 11 | 0 | 0 |

Best single backend: **angr** (20/24). Fusion before repair: **21/24**; with repair: **24/24**.

## Repair attempts

| Function | Opt | Result | Repaired from | Mutation(s) | Variants tried / full verifies | Seconds |
|---|---|---|---|---|---|---|
| checksum | -O0 | fixed ✅ test ✅ | angr | sign_all: all 2x `char` -> `unsigned char` | 2 / 1 | 5.6 |
| checksum | -O2 | fixed ✅ test ✅ | angr | sign_all: all 2x `char` -> `unsigned char` | 2 / 1 | 5.7 |
| count_digits | -O2 | fixed ✅ test ✅ | angr | cmp_sign: `v1 - 48 < 10` compared as unsigned int | 8 / 1 | 6.0 |
