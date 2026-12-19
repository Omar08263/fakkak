<div dir="rtl">

# فكّك (Fakkak)

**نظام هندسة عكسية بالوكلاء، مفتوح المصدر، عربي أولاً.**

فكّك بيتعلّم يفكّ البرامج المترجمة (binaries) ويرجّعها لكود مفهوم، عن طريق **ملعب لعب ذاتي**: وكيل بيخبّي ووكيل بيفكّك، وحكم مبيصدّقش حد غير بالاختبارات.

## الفكرة في سطرين

- **المُخبّئ (Hider):** بيكتب برامج C صغيرة مصدرها معروف، يترجمها بمستويات تحسين مختلفة لـ gcc، ويشيل الرموز (strip) ويعمل تمويه.
- **المُفكّك (Seeker):** بيشوف الـ binary بس، ولازم يرجّع دالة C مكافئة.
- **الحكم (Judge):** بيترجم كود المُفكّك ويشغّله هو والأصلي على مدخلات بيولّدها بنفسه (حالات حدّية + عشوائي). لو كل المخرجات اتطابقت: فوز. مفيش رأي، فيه إثبات تشغيلي.
- **المنهج (Curriculum):** كل ما المُفكّك يكسب، المُخبّئ يصعّب المستوى. وكل جولة بتتسجّل كبيانات تدريب مضمونة الصحة (المصدر الحقيقي + التجميع + المحاولة + الحكم)، بلا حدود، زي فكرة AlphaZero.

## المستويات (v0)

| المستوى | العائلة | الوصف |
|---|---|---|
| 0 | linear | `a*c1 + b*c2 + c3`، بدون تحسين، بالرموز |
| 1 | expr | تعبيرات حسابية/بتية صغيرة، `-O1`، بدون رموز |
| 2 | deep-expr | تعبيرات أعمق فيها قسمة وباقي على ثوابت، `-O2/-O3/-Os` |
| 3 | branch | if/else على مقارنة (cmov أو قفزات حقيقية) |
| 4 | loop | حلقة محدودة بتجمّع قيمة |
| 5 | obfuscated | تمويه MBA (حساب بولياني مختلط) + شروط معتمة |
| 6 | table | جدول في `.rodata` بيتفهرس بالمدخل |

المُخبّئ بيتأكد إن الخاصية فعلاً موجودة في الـ binary (مثلاً إن الحلقة ما اتشالتش بالتحسين) قبل ما يقدّم التحدي.

## أول نتائج (baseline)

المُفكّك الأساسي `lifter` هو منفّذ رمزي صغير لـ x86-64 مكتوب من الصفر، **من غير أي نموذج لغوي**. 25 تحدي لكل مستوى، 256 اختبار تفاضلي لكل تحدي:

</div>

| Level | Family | gcc | Stripped | N | Wins | Win rate | Median bloat (wins) |
|---|---|---|---|---|---|---|---|
| 0 | linear | -O0 | no | 25 | 25 | 100% | 2.86x |
| 1 | expr | -O1 | yes | 25 | 25 | 100% | 1.4x |
| 2 | deep-expr | -O2/-O3/-Os | yes | 25 | 25 | 100% | 2.41x |
| 3 | branch | -O0/-O1/-O2 | yes | 25 | 25 | 100% | 1.53x |
| 4 | loop | -O1/-O2 | yes | 25 | 24 | 96% | 13.46x |
| 5 | obfuscated | -O0..-O3 | yes | 25 | 25 | 100% | 0.96x |
| 6 | table | -O1/-O2 | yes | 25 | 25 | 100% | 6.04x |
| **all** | | | | 175 | 175 | 100% | |

<div dir="rtl">

**القراءة:**
- الكود المستقيم والتفرّعات اتحلّت كلها، حتى مع `-O3` وبدون رموز.
- **جداول البحث في `.rodata` اتحلّت بالكامل (0% ← 100%)** بفضل دورة «فكّك يتطوّر» (11 ديسمبر 2026): الـlifter بيستخرج الجدول نفسه كمصفوفة C. **الحلقات اتحلّت (0% ← 96%)** في دورة التطور التانية (13 ديسمبر) بـ lifter احتياطي بـgoto (`looplift.py`)، بس الكود الناتج متضخّم (~13x): الهدف الجاي تحويله لـ`for` مقروء.
- التمويه (MBA) ما وقفش المُفكّك من ناحية الصحة، لأن الرفع الرمزي بيحافظ على المعنى حرفياً. يعني **الصحة لوحدها مقياس ناقص**: عشان كده بنقيس كمان "التضخّم" (bloat = حجم الكود المسترجع ÷ حجم الأصلي). الهدف الجاي: كود صحيح **ومقروء**.
- في حلقة اللعب الذاتي (30 جولة) المُخبّئ صعّد من المستوى 0 لـ 4 في 12 جولة، وبعدها المُفكّك وقف عند الحلقات.
- **FakkakBench-Hard (20 ديسمبر 2026):** بعد ما الـbench الكلاسيكي اتشبّع (100%)، اتضافت 6 مستويات أصعب L7–L12: `switch` بجدول قفز، حلقات متداخلة على مصفوفة في الـstack، تعاوديّة، struct بمؤشر، حساب signed/unsigned مختلط بقسمة magic-number، وتسطيح control-flow. خط الأساس للـlifter: **1/90 (1%)**، والمستويات 0–6 متجمّدة زي ما هي. `python -m fakkak bench --suite hard` — التفاصيل في [results/hard_baseline.md](results/hard_baseline.md).
- **أفكار من أدوات تانية (20 ديسمبر 2026):** حل جداول القفز في الـlifter رفع FakkakBench-Hard **من 1/90 لـ 16/90** (L7 switch: 0 ← 15/15، والكلاسيكي لسه 105/105)، واتضاف للوكيل **كاشف بصمات تشفير** (22 خوارزمية، ثوابتها مشتقة من المواصفات) و**وسم قدرات بأسلوب capa** (27 قاعدة عربية). المسح الكامل للأدوات المشابهة ورخصها والأفكار المميزة في [docs/INSPIRATIONS_AR.md](docs/INSPIRATIONS_AR.md).

## المُفكّك الذكي (hybrid + Gemini 3.5 Flash المجاني)

10 تحديات لكل مستوى، نفس البذرة:

</div>

| Level | lifter | hybrid (lifter + Gemini) |
|---|---|---|
| 0-3, 5 | 100% | 100% |
| 4 loop | 0% | **90%** |
| 6 table | 0% | 0% (*) |
| **all** | 71% | **84%** |

<div dir="rtl">

النموذج المجاني كسر الحلقات من 0% لـ 90% بتصحيح ذاتي بالأمثلة المضادة. (*) مستوى الجداول ما اتقاسش بعدل: الطلبات وقعت في حد الطبقة المجانية (429)، وكمان النموذج ماكانش شايف محتوى الجدول. الاتنين اتصلّحوا (backoff + عرض بيانات `.rodata` في الطلب) والقياس هيتعاد.

## مصنع البيانات

`python -m fakkak factory --per-level 1000 --out data/v0` بيطلّع أزواج (أسمبلي ← C الأصلي) متحقق منها بالحَكَم، بصيغة محادثة جاهزة لـ QLoRA. أول دفعة: 6,779 زوج (6,142 تدريب / 637 اختبار) في 7.7 دقيقة على نواتين.

## أول تدريب QLoRA

Qwen2.5-Coder-1.5B اتدرّب إيبوك واحد على بيانات المصنع (T4 مجاني على Colab). على 140 مسألة اختبار محجوزة: **من 3/140 (2.1%) لـ 33/140 (23.6%)**، وأكبر قفزة في مستوى الجداول (0 ← 8 من 20) اللي الـlifter بيفشل فيه. التفاصيل في `results/qlora_v0.md`.

**v1** (609 خطوة على 10,101 زوج فيها لوبات أكتر، T4 مجاني على Kaggle): **44/140 (31.4%)** على نفس المسائل؛ اللوبات (L4) من 2 لـ 6 من 20، والجداول (L6) 10 من 20، وL5 أول نجاح. التفاصيل في `results/qlora_v1.md`.

**P2 جولة 1 (لعب ذاتي):** v1 حلّ 641 من 1,992 مسألة جديدة والحَكَم احتفظ بالصح بس، والفاشلة اتعلّم منها بالحل الحقيقي. على نفس الـ140 (تقييم GPU): **من 40/140 لـ 57/140 (40.7%)**، تحسّن في كل المستويات. التفاصيل في `results/selfplay_r1.md`.

**A/B بنموذج أكبر:** QLoRA جديد على Qwen3.5-4B بنفس البيانات + حلول اللعب الذاتي: **76/140 (54.3%) مقابل 57 للـ1.5B**، ومفيش مستوى نزل. الـ4B بقى الأساس الجديد، والجولة الجاية من اللعب الذاتي عليه. التفاصيل في `results/ab_qwen4b.md`.

| النموذج (نفس الـ140 مسألة) | L0 | L1 | L2 | L3 | L4 | L5 | L6 | الكل |
|---|---|---|---|---|---|---|---|---|
| Base (CPU q8) | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 3/140 |
| v0 (CPU q8) | 4 | 13 | 1 | 5 | 2 | 0 | 8 | 33/140 |
| v1 (CPU q8) | 6 | 11 | 4 | 6 | 6 | 1 | 10 | 44/140 |
| v1 (GPU fp16) | 5 | 11 | 3 | 5 | 6 | 2 | 8 | 40/140 |
| v2 = P2 r1, 1.5B (GPU fp16) | 11 | 13 | 6 | 6 | 8 | 3 | 10 | 57/140 |
| **Qwen3.5-4B A/B (GPU)** | **14** | **16** | **6** | **10** | **9** | **6** | **15** | **76/140** |

## التشغيل

```bash
pip install -e ".[dev]"
python -m fakkak bench --per-level 10          # المعيار الثابت
python -m fakkak bench --suite hard --per-level 15   # FakkakBench-Hard (L7-L12)؛ أو --levels 7-12
python -m fakkak arena --rounds 30             # حلقة اللعب الذاتي
pytest -q
```

على جهاز x86-64 محتاج `gcc` و`binutils` بس. على ARM (لابتوب ARM، Termux، سيرفر ARM):

```bash
sudo apt install gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu qemu-user
```

### المُفكّك بالنموذج اللغوي (اختياري، مجاني)

```bash
export FAKKAK_LLM=gemini:gemini-3.5-flash GEMINI_API_KEY=...   # الطبقة المجانية
# أو محلي:  export FAKKAK_LLM=ollama:qwen2.5-coder:7b
python -m fakkak bench --seeker hybrid
```

`hybrid` بيجرّب الرافع الرمزي الأول، ولو استسلم بيدّي التجميع للنموذج، وبعدين **يصحّح نفسه بأمثلة مضادة** بيلاقيها لما يشغّل الـ binary بنفسه (حلقة CEGIS). الحكم بيستخدم مدخلات مخفية مختلفة.

## البيانات

كل جولة بتتكتب في `runs/<run>/episodes.jsonl`: المصدر المخفي، التجميع، الكود المسترجع، نتيجة الاختبارات، المثال المضاد. ده الأساس لتدريب نموذج متخصص في الهندسة العكسية (QLoRA على GPU مجاني).

## وكيل فكّك (Agent v0)

ملف تنفيذي + سؤال بالعربي ← تقرير عربي، **كل ادعاء فيه بعناوينه وبفحص قابل لإعادة التشغيل** (✅ مُثبت / ❌ مرفوض / ⚠️ غير مُتحقق):

```bash
pip install -e ".[agent]"          # unicorn + mcp + angr/z3 (طبقة البرهان الرياضي)
python -m fakkak agent ./prog "إيه مفتاح الترخيص اللي البرنامج ده بيقبله؟" --out report.md
python -m fakkak agent verify ./prog mix recovered.c     # smt_proven | test_proven | refuted | unverifiable
python -m fakkak agent mcp                               # نفس الأدوات كـ MCP server
```

- **verify**: إثبات SMT (angr + z3) للدوال الصغيرة، أو اختبار تفاضلي على N مدخل، أو رفض بمثال مضاد قابل للإعادة.
- **mine_spec**: يستقرئ فرضيات سلوك (مدى، خطية، آلة حالات، هاش معروف زي djb2/FNV-1a، شرط طول، مفتاح مقبول) ويفحص كل واحدة على مجال أوسع.
- **ذاكرة الدوال المُثبتة**: أي دالة اتثبتت تتعرف تاني في أي ملف (hash طبيعي للتعليمات) ويتعاد التحقق منها.
- كله شغّال على أي جهاز (ARM أو x86) لأن الدوال بتتنفّذ في محاكي Unicorn.

التفاصيل: [docs/AGENT.md](docs/AGENT.md) • أمثلة بتقاريرها: [docs/agent_demo/](docs/agent_demo/)

## الخطط والتصميم

- [الخطة الكبرى](docs/MASTER_PLAN_AR.md): الركائز السبع والمراحل.
- [المِصهر (Fakkak Fusion)](docs/FUSION_AR.md): صهر Ghidra/angr/RetDec/rizin/Frida والبرهان هو الحَكَم. **المرحلة 1 شغّالة:** `python -m fakkak fusion-bench` يشغّل مُرفِع فكّك + angr + RetDec على نفس الدالة ويختار المُثبت — 21/24 مُثبت مقابل 20/24 لأحسن أداة لوحدها، وصفر كود غلط ([النتائج](results/fusion_p1.md)).
- [خطط مجنونة شبه مستحيلة](docs/MOONSHOTS_AR.md): الأفكار الطموحة وبذرة كل واحدة.

## النطاق القانوني

فكّك معمول للبرامج اللي **إنت ولّدتها**، أو مفتوحة المصدر، أو عندك ترخيص بتحليلها. التحديات كلها بيولّدها المُخبّئ بنفسه.

## خارطة الطريق

شوف [docs/ROADMAP.md](docs/ROADMAP.md): المُفكّك بالنموذج، الشروحات حاملة الإثبات، استخراج المواصفات بـ L*، وذاكرة الدوال المُتحقّق منها.

</div>

---

## English summary

**Fakkak** ("take it apart" in Arabic) is an Arabic-first, open-source agentic reverse-engineering system built around a **self-play arena**:

- A **Hider** generates small C programs with known source, compiles them with varied gcc optimisation levels, strips and obfuscates them, and checks the intended feature survived compilation.
- A **Seeker** sees only the x86-64 binary and must return an equivalent C function.
- A **Judge** compiles the recovered C and runs **differential tests** (edge cases + random 64-bit inputs) against the original. Win = all outputs match.
- A **curriculum** escalates difficulty as the Seeker wins; every episode is logged as ground-truth training data.

v0 ships a from-scratch symbolic x86-64 lifter (no LLM) as the baseline Seeker. On 175 challenges it solves **100% of straight-line, branchy and MBA-obfuscated functions (even stripped, -O3)** **100% of .rodata table lookups** (added by the Fakkak Evolve loop, Dec 11 2026: the lifter dumps the table as a C array), and **100% of loops** (Evolve cycles 2-3, Dec 13/15 2026: a goto-based fallback lifter keeps registers and flags as C variables; output is bloated ~13x, so readable `for` recovery is the next goal) — overall 175/175 (100%); the LLM Seeker's frontier is now readability and unseen shapes. Because the classic bench saturated, **FakkakBench-Hard** (Dec 20 2026, `python -m fakkak bench --suite hard`) adds levels 7-12 — jump-table switches, nested loops over stack arrays, recursion, structs passed by pointer, mixed signed/unsigned 64-bit arithmetic with magic-number division, and control-flow flattening; the lifter scores 1/90 there ([results/hard_baseline.md](results/hard_baseline.md)), while levels 0-6 stay byte-identical. Previously this was the frontier for the optional LLM Seeker (Gemini free tier / Ollama / any OpenAI-compatible endpoint, with counterexample-guided self-repair). Correctness alone is not enough (MBA did not stop the lifter), so we also track **bloat** (recovered size / original size) as a readability metric.

**Fakkak Agent v0** (`python -m fakkak agent BINARY "question"`, also an MCP server) answers Arabic questions about an ELF x86-64 binary with an Arabic report in which every claim carries its addresses and a replayable check, tiered smt_proven / test_proven / refuted / unverifiable (angr+z3 proofs, differential execution in Unicorn, counterexamples), plus behaviour-spec mining and a verified function memory. See [docs/AGENT.md](docs/AGENT.md).

**Fakkak Fusion phase 1** (`python -m fakkak fusion-bench`) runs Fakkak's lifter, angr's decompiler and RetDec on the same function and keeps the candidate the verifier proves: 21/24 proven vs 20/24 for the best single tool (angr), with zero wrong outputs shipped (angr alone: 4, RetDec: 11). See [results/fusion_p1.md](results/fusion_p1.md).

**Small RE model (QLoRA, Qwen2.5-Coder-1.5B)** on the same 140 held-out problems, native-gcc functional equivalence: base 3/140 → v0 33 → v1 44 (CPU llama.cpp q8_0). **P2 self-play round 1** (v1 solves 641 of 1,992 fresh problems, judge keeps only verified ones, failures hard-mined): v1 40/140 → **v2 57/140 (40.7%)** on the GPU fp16 eval, up on every level. See [results/selfplay_r1.md](results/selfplay_r1.md). **A/B with a larger base:** a fresh QLoRA on Qwen3.5-4B (v1 data + the 641 self-play solutions) scores **76/140 (54.3%) vs 57/140** for the 1.5B v2, no level down; the 4B model is the new baseline for P2 round 2. See [results/ab_qwen4b.md](results/ab_qwen4b.md).

Runs on CPU, zero budget. MIT licensed. Roadmap: LLM Seeker, proof-carrying explanations, L*-based spec mining, collective verified function memory, a fine-tuned small RE model.
