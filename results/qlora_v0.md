# QLoRA v0 — full epoch (366 steps)

Qwen2.5-Coder-1.5B-Instruct, 4-bit NF4 + LoRA r16 (alpha 32, all attention/MLP projections), lr 2e-4 cosine, 1 epoch on 6,142 verified asm→C pairs (samples ≤1024 tokens), batch 1 × grad-accum 16, Colab free T4. Training loss 0.73 → ~0.21.

Eval: the same 140 held-out problems (20/level, seed 0) as the Colab BEFORE run; functional equivalence = compile ground truth and candidate with native gcc and compare on 132 inputs (128 random + 4 edge). Greedy, max 512 new tokens.

Inference for this table: LoRA merged into the bf16 base, converted to GGUF q8_0, run with llama.cpp on a 2-core CPU (the Colab runtime disconnected before its own AFTER cell ran). The base model was evaluated the same way for a like-for-like BEFORE (3/140; the Colab NF4 run gave 2/140).

| Level | Before (base) | After (QLoRA) |
|---|---|---|
| L0 straight-line | 0/20 | 4/20 |
| L1 | 3/20 | 13/20 |
| L2 | 0/20 | 1/20 |
| L3 | 0/20 | 5/20 |
| L4 loops | 0/20 | 2/20 |
| L5 | 0/20 | 0/20 |
| L6 tables | 0/20 | 8/20 |
| **All** | **3/140 (2.1%)** | **33/140 (23.6%)** |

Partial checkpoint (~step 104, see qlora_v0_partial.md) scored 19/140, so the full epoch kept improving.
Per-problem results: qlora_v0.json.
