# Roadmap / خارطة الطريق

## v0 (done, 2026-12-06)
- [x] Hider: 7 template families, gcc -O0..-O3/-Os, strip, MBA + opaque predicates, feature check
- [x] Seeker `lifter`: symbolic x86-64 lifter (forward branches, cmov/setcc, mul-high, div, stack, .rodata constants)
- [x] Seeker `llm` / `hybrid`: pluggable backend (Gemini, Ollama, OpenAI-compatible, LiteLLM) + CEGIS self-repair
- [x] Judge: differential testing, hidden inputs, counterexamples
- [x] Arena: curriculum (promote after 3 wins in last 4), episodes.jsonl dataset
- [x] Bench + baseline table, pytest suite, GitHub Actions CI

## v0.1 (next)
- [x] GitHub repo Omar08263/fakkak; public since 2026-12-11 (after the L6 table numbers)
- [x] hybrid + gemini-3.5-flash: loops 0% -> 90%, overall 71% -> 84%
- [x] Level 6 (tables): solved by the lifter itself in Evolve cycle 1 (.rodata tables recovered as C arrays, L6 0% -> 100%; docs/EVOLVE_LOG.md)
- [ ] Lifter: natural loops -> `while` recovery; symbolic table loads -> array recovery
- [ ] Readability: expression simplifier (fold masks, recognise MBA identities) to cut bloat
- [ ] Curriculum: occasional frontier probes so a stuck Seeker still sees higher levels

## Agent v0 (done, 2026-12-10)
- [x] `python -m fakkak agent BINARY "سؤال"` -> Arabic report; every claim = addresses + replayable check (docs/AGENT.md)
- [x] Tools: inspect, functions (stripped discovery, CRT glue excluded), disasm, xrefs, lift, call (Unicorn harness, any host), verify, mine_spec, recall, ask, investigate
- [x] verify tiers: smt_proven (angr+z3) | test_proven (differential) | refuted (counterexample) | unverifiable
- [x] Spec mining: range/affine/monotone/piecewise/FSM tables/known hashes/length gates; accepting inputs via coverage fuzzing + cmp-log + static compare dictionary
- [x] Verified function memory (normalised-insn hash + 3-gram near match, re-verified on recall)
- [x] MCP server (official SDK, plain JSON-RPC fallback); 3 demos in docs/agent_demo/
- [ ] Next: pointer/struct signatures, calls between functions, LLM Seeker inside investigate, PE/ARM targets, causal patch-and-run experiments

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
- [x] P2 round 1: self-play expert iteration on Kaggle T4 (v1 solved 641/1,992 fresh problems, judge kept only verified, failures hard-mined, 4,663 examples / 292 steps): GPU eval v1 40/140 -> v2 57/140, up on every level (results/selfplay_r1.md)
- [x] A/B: Qwen3.5-4B, fresh QLoRA r16 on v1 data + 641 self-play solutions (10,359 rows, 648 steps, Kaggle T4, 6 h 02 min): 76/140 vs v2 (1.5B) 57/140 on the same eval140 + judge, +19, no level down (results/ab_qwen4b.md). The 4B model is the new baseline.
- [ ] Next: P2 round 2 self-play on the Qwen3.5-4B model
