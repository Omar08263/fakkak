# Fakkak Fusion phase 1 — each decompiler alone vs proof-selected fusion

12 self-written x86-64 functions × 2 opt levels (gcc -O0, -O2, -fno-inline) = 24 cases. Verifier: `fakkak/agent/verify.py` (256 differential inputs in Unicorn, then angr+z3 equivalence for loop/call-free functions). Proven = smt_proven or test_proven. `—` = backend produced no code.

| Function | Opt | Kind | lifter | angr | retdec | **Fused** (winner) |
|---|---|---|---|---|---|---|
| mix | -O0 | arith | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| clamp | -O0 | clamp | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| min3 | -O0 | min/max | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| absdiff | -O0 | branch | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| fmix | -O0 | hash | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| sign3 | -O0 | branch | SMT ✅ | SMT ✅ | refuted ❌ | **SMT ✅** (lifter) |
| bucket | -O0 | branch | SMT ✅ | SMT ✅ | refuted ❌ | **SMT ✅** (lifter) |
| popcnt | -O0 | loop | — | test ✅ | test ✅ | **test ✅** (angr) |
| gcd | -O0 | loop | — | test ✅ | refuted ❌ | **test ✅** (angr) |
| checksum | -O0 | checksum/loop+ptr | — | refuted ❌ | refuted ❌ | **none** (-) |
| fnv1a | -O0 | hash/loop+ptr | — | test ✅ | test ✅ | **test ✅** (angr) |
| count_digits | -O0 | loop+ptr | — | test ✅ | refuted ❌ | **test ✅** (angr) |
| mix | -O2 | arith | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| clamp | -O2 | clamp | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| min3 | -O2 | min/max | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| absdiff | -O2 | branch | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| fmix | -O2 | hash | SMT ✅ | SMT ✅ | SMT ✅ | **SMT ✅** (lifter) |
| sign3 | -O2 | branch | SMT ✅ | refuted ❌ | refuted ❌ | **SMT ✅** (lifter) |
| bucket | -O2 | branch | SMT ✅ | SMT ✅ | refuted ❌ | **SMT ✅** (lifter) |
| popcnt | -O2 | loop | — | test ✅ | test ✅ | **test ✅** (angr) |
| gcd | -O2 | loop | — | test ✅ | refuted ❌ | **test ✅** (angr) |
| checksum | -O2 | checksum/loop+ptr | — | refuted ❌ | refuted ❌ | **none** (-) |
| fnv1a | -O2 | hash/loop+ptr | — | test ✅ | refuted ❌ | **test ✅** (angr) |
| count_digits | -O2 | loop+ptr | — | refuted ❌ | refuted ❌ | **none** (-) |

## Totals

| | lifter | angr | retdec | **Fused** |
|---|---|---|---|---|
| Proven (of 24) | 14 | 20 | 13 | **21** |
| of which SMT-proven | 14 | 13 | 10 | **14** |
| Refuted (wrong code caught) | 0 | 4 | 11 | 0 |

Best single backend: **angr** (20/24). Fusion: **21/24** (+1 over the best single tool).
