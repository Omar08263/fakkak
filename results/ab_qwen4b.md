<div dir="rtl">

# A/B — Qwen3.5-4B مقابل v2 (1.5B): من 57 لـ 76 من 140

QLoRA جديد (r16) على Qwen3.5-4B مضغوط 4-bit، على بيانات v1 + الـ641 حل اللي طلعوا من اللعب الذاتي (P2 جولة 1): 10,359 صف، 648/648 خطوة، إيبوك واحد، lr 1e-4، batch 1×16، طول أقصى 1024 توكن، final loss 0.2526. التدريب والتقييم مع بعض أخدوا 6 ساعات و2 دقيقة على Kaggle T4 مجاني.

**النتيجة على نفس الـ140 مسألة ونفس الحَكَم (تقييم GPU):** v2 (1.5B) = 57/140 (40.7%) ← **Qwen3.5-4B = 76/140 (54.3%)**، يعني +19، ومفيش ولا مستوى نزل.

**القرار:** الـ4B هو الأساس الجديد، والجولة الجاية من اللعب الذاتي (P2 جولة 2) هتشتغل عليه.

</div>

| Level | v2 1.5B (GPU) | Qwen3.5-4B (GPU) | Δ |
|---|---|---|---|
| L0 straight-line | 11/20 | 14/20 | +3 |
| L1 | 13/20 | 16/20 | +3 |
| L2 | 6/20 | 6/20 | 0 |
| L3 | 6/20 | 10/20 | +4 |
| L4 loops | 8/20 | 9/20 | +1 |
| L5 obfuscated | 3/20 | 6/20 | +3 |
| L6 tables | 10/20 | 15/20 | +5 |
| **All** | **57/140 (40.7%)** | **76/140 (54.3%)** | **+19** |

## English

A/B of a larger base: a fresh QLoRA (r16, alpha 32) on Qwen3.5-4B in 4-bit NF4, trained on the v1 data plus the 641 self-play solutions from P2 round 1: 10,359 rows, 648/648 steps, 1 epoch, lr 1e-4, batch 1×16 (grad accumulation), max length 1,024 tokens, final loss 0.2526. Training plus evaluation took 6 h 02 min on a free Kaggle T4 (Save & Run All, Version 2).

Same eval140 and the same native-gcc functional-equivalence judge and generation settings as P2 (greedy, 512 new tokens): **v2 (1.5B) 57/140 → Qwen3.5-4B 76/140 (54.3%), +19**, no level went down (L2 flat at 6/20; biggest gains L6 +5, L3 +4).

Decision: the 4B model is the new baseline; P2 round 2 self-play runs on it.

Notebook: https://www.kaggle.com/code/omw90op/fakkak-ab-qwen4b (Output: `ab_results.json`, `ab_eval_outputs.jsonl`, `ab_plan.json`, `out_ab/fakkak-lora-qwen35-4b` = 4B adapter). Inputs: `omw90op/fakkak-p2-r1`, `omw90op/fakkak-v1-ckpt280`, output of `omw90op/fakkak-p2-selfplay-r1`. Code: `notebooks/fakkak_ab_qwen4b_kaggle.ipynb`. Machine-readable: `results/ab_qwen4b.json`.
