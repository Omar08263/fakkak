# Roadmap / خارطة الطريق

## v0 (done, 2026-12-06)
- [x] Hider: 7 template families, gcc -O0..-O3/-Os, strip, MBA + opaque predicates, feature check
- [x] Seeker `lifter`: symbolic x86-64 lifter (forward branches, cmov/setcc, mul-high, div, stack, .rodata constants)
- [x] Seeker `llm` / `hybrid`: pluggable backend (Gemini, Ollama, OpenAI-compatible, LiteLLM) + CEGIS self-repair
- [x] Judge: differential testing, hidden inputs, counterexamples
- [x] Arena: curriculum (promote after 3 wins in last 4), episodes.jsonl dataset
- [x] Bench + baseline table, pytest suite, GitHub Actions CI

## v0.1 (next)
- [x] Private GitHub repo (Omar08263/fakkak); go public after table numbers
- [x] hybrid + gemini-3.5-flash: loops 0% -> 90%, overall 71% -> 84%
- [ ] Re-run level 6 (tables) after free-tier quota resets, now with .rodata dump + backoff
- [ ] Lifter: natural loops -> `while` recovery; symbolic table loads -> array recovery
- [ ] Readability: expression simplifier (fold masks, recognise MBA identities) to cut bloat
- [ ] Curriculum: occasional frontier probes so a stuck Seeker still sees higher levels

## v0.2
- [ ] Proof-carrying explanations: every claim -> address range + an executable test
- [ ] More signatures (pointers, structs, multiple args), calls between functions
- [ ] Arabic explanation layer for recovered functions

## Later
- [ ] Spec mining: LLM-guided L* active automata learning for stateful programs
- [ ] Collective verified function memory (hash of normalised asm -> verified C)
- [ ] QLoRA fine-tune of a small coder model on episodes.jsonl (Kaggle/Colab free GPU)
- [ ] Grants (TPU Research Cloud, NLnet) once the benchmark has results

- [x] Data factory v0 (`python -m fakkak factory`): 6,779 verified asm->C pairs (6,142 train / 637 test, split by assembly hash, seeds disjoint from bench), 7.7 min on 2 CPU cores
- [x] QLoRA v0: Qwen2.5-Coder-1.5B, 1 epoch on data/v0 (Colab free T4): 3/140 -> 33/140 functional equivalence (results/qlora_v0.md)
- [x] QLoRA v1: 10.1k pairs (more L4/L5), continued from v0, Kaggle free T4: 33/140 -> 44/140 (L4 2->6, L5 0->1, L6 8->10; results/qlora_v1.md)
- [ ] P2: self-play expert iteration on Kaggle (model solves fresh arena problems, judge keeps only verified-correct, retrain)
