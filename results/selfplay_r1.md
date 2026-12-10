<div dir="rtl">

# P2 جولة 1 — لعب ذاتي (expert iteration): من 40 لـ 57 من 140

النموذج v1 حلّ 1,992 مسألة جديدة (4 محاولات لكل مسألة)، والحَكَم (gcc) احتفظ بالحلول الصح بس: **641 مسألة اتحلّت (32%)**. المسائل اللي فشل فيها اتعلّم منها بالحل الحقيقي (hard mining، مرتين)، ومعاها 1,500 مثال قديم من v1 عشان مينساش. التدريب: 4,843 مثال (4,663 اتستخدموا ≤1024 توكن)، 292 خطوة، إيبوك واحد، lr 5e-5، مكمّل من v1. الوقت الكلي 7,559 ثانية (126 دقيقة) على Kaggle T4.

**النتيجة على نفس الـ140 مسألة (تقييم GPU):** v1 = 40/140 (28.6%) ← **v2 = 57/140 (40.7%)**، تحسّن في كل المستويات السبعة.

ملحوظة: v1 جاب 44/140 في تقييم الـCPU (llama.cpp q8_0)؛ الـ40 هنا من تقييم الـGPU (fp16). المقارنة الصح جوّه نفس طريقة التشغيل بس.

</div>

| Level | v1 (GPU) | v2 (GPU) | Δ | self-play solved / attempted |
|---|---|---|---|---|
| L0 straight-line | 5/20 | 11/20 | +6 | 83/150 |
| L1 | 11/20 | 13/20 | +2 | 82/132 |
| L2 | 3/20 | 6/20 | +3 | 36/381 |
| L3 | 5/20 | 6/20 | +1 | 52/150 |
| L4 loops | 6/20 | 8/20 | +2 | 154/392 |
| L5 | 2/20 | 3/20 | +1 | 44/387 |
| L6 tables | 8/20 | 10/20 | +2 | 190/400 |
| **All** | **40/140 (28.6%)** | **57/140 (40.7%)** | **+17** | **641/1992 (32.2%)** |

## English

Round 1 of self-play expert iteration: v1 sampled 4 solutions for each of 1,992 fresh verified problems (T=0.8); the gcc judge kept only functionally equivalent ones (641 solved, 32.2%). Failures were hard-mined with their ground-truth source (x2), plus 1,500 replay rows from v1 data: 4,843 examples, 4,663 within 1,024 tokens, 292 steps, 1 epoch, lr 5e-5, continuing from the v1 adapter. Total 7,559 s on Kaggle T4.

GPU eval on the same eval140 (HF fp16, LoRA merged, greedy, 512 new tokens, native-gcc equivalence): **v1 40/140 → v2 57/140 (+17)**, better on every level. The CPU llama.cpp q8_0 eval scored v1 at 44/140; the two backends differ, so compare within one backend only.

Self-play is weakest on L2 (36/381, 9%) and L5 (44/387, 11%): there, hard mining with ground truth supplied most of the training signal.

Notebook: https://www.kaggle.com/code/omw90op/fakkak-p2-selfplay-r1 (Output: `p2_results.json`, `selfplay_solved.jsonl`, `out_p2/fakkak-lora` = v2 adapter). Input dataset: `omw90op/fakkak-p2-r1`. Code: `notebooks/fakkak_p2_selfplay_r1_kaggle.ipynb`. Machine-readable: `results/selfplay_r1.json`.

Next: A/B of a 4B base (Qwen3.5-4B) on v1 data + these 641 self-play solutions, same eval140 and judge (`notebooks/fakkak_ab_qwen4b_kaggle.ipynb`).
