# QLoRA v0 — partial checkpoint (~step 104/378, 27% of 1 epoch)

Qwen2.5-Coder-1.5B-Instruct, 4-bit, LoRA r16, trained on Colab free T4. Eval: functional equivalence (native gcc, 132 inputs) on 140 held-out problems (20/level).
Evaluated accidentally mid-training after an OOM; full-epoch result pending.

| Level | Before | After (partial) |
|---|---|---|
| L0 | 0/20 | 2/20 |
| L1 | 2/20 | 10/20 |
| L2 | 0/20 | 0/20 |
| L3 | 0/20 | 1/20 |
| L4 | 0/20 | 2/20 |
| L5 | 0/20 | 0/20 |
| L6 | 0/20 | 4/20 |
| **All** | **2/140 (1.4%)** | **19/140 (13.6%)** |

Training loss: 0.73 (step 10) → 0.22 (step 100).
