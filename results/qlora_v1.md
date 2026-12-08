# QLoRA v1 — 609 steps on data v1

Qwen2.5-Coder-1.5B-Instruct, 4-bit NF4 + LoRA r16 (alpha 32), continuing from the v0 adapter on 10,101 factory-v1 pairs (9,738 used, samples ≤1024 tokens; extra loop/L5 data). Trained on Kaggle T4 (resumed from checkpoint-280, 609/609 steps, final training loss ~0.29).

Eval: identical to v0 — same 140 held-out problems (20/level, seed 0, data/v0 test split), native-gcc functional equivalence, LoRA merged → GGUF q8_0 → llama.cpp on CPU, greedy, max 512 tokens.

| Level | Base | v0 | v1 |
|---|---|---|---|
| L0 straight-line | 0/20 | 4/20 | 6/20 |
| L1 | 3/20 | 13/20 | 11/20 |
| L2 | 0/20 | 1/20 | 4/20 |
| L3 | 0/20 | 5/20 | 6/20 |
| L4 loops | 0/20 | 2/20 | 6/20 |
| L5 | 0/20 | 0/20 | 1/20 |
| L6 tables | 0/20 | 8/20 | 10/20 |
| **All** | **3/140 (2.1%)** | **33/140 (23.6%)** | **44/140 (31.4%)** |

Per-problem results: qlora_v1.json.
