# Fakkak Agent v0 / وكيل فكّك

<div dir="rtl">

**الفكرة:** تدّي الوكيل ملف تنفيذي (ELF x86-64) وسؤال بالعربي، يرجّعلك تقرير عربي كل ادعاء فيه معاه **العناوين اللي بيستند عليها** و**فحص قابل لإعادة التشغيل** ونتيجته: ✅ مُثبت، ❌ مرفوض، ⚠️ غير مُتحقق. الوكيل مبيقولش "أظن"؛ يا إمّا أثبت، يا إمّا قال صراحةً إنه مش عارف.

</div>

```bash
python -m fakkak agent ./prog "إيه مفتاح الترخيص اللي البرنامج ده بيقبله؟" --out report.md
python -m fakkak agent call   ./prog check_key FK-abcdZ          # run one function (Unicorn)
python -m fakkak agent verify ./prog mix recovered.c --sig u64:u64,u64
python -m fakkak agent ask    ./prog check_key --returns 0       # find an input that makes it return 0
python -m fakkak agent mcp                                        # MCP server on stdio
```

Runs on any host (x86-64 or ARM): functions are executed in a Unicorn x86-64 harness with a tiny libc
(strings, memory, ctype), so no qemu is needed to analyse. A C compiler for x86-64
(`x86_64-linux-gnu-gcc` on ARM) is needed only to compile *recovered* C for verification.

## Pipeline (`investigate`)

For every user function (symbols, or call-target + prologue discovery when stripped; compiler/CRT glue
reached from `.init_array`/`.fini_array` is excluded):

1. **xrefs**: calls (PLT-resolved), referenced strings/data, callers, real loops (a backward jump counts
   as a loop only if its target can reach it again, so an `-O2` jump to a shared epilogue is not a loop).
2. **recall**: look up *verified function memory* (SQLite at `$FAKKAK_MEMORY` or `~/.fakkak/memory.sqlite`).
   Key = sha256 of the normalised instruction stream (addresses, rip-relative displacements, call/jump
   targets and large immediates masked), else Jaccard similarity of instruction 3-grams. A recalled
   function is **re-verified on the new binary** before it is trusted.
3. **lift**: symbolic x86-64 lifter (straight-line code + integer branches); optional LLM via `FAKKAK_LLM`.
4. **verify** the recovered C (tiers below). Proven code is written to memory.
5. **mine_spec** (behaviour spec mining): probe the function, *induce* hypotheses (constant, independence,
   boolean, range, affine, monotone, piecewise segments, finite-state-machine table, known hash
   recurrences such as djb2 / FNV-1a / sdbm / Java hashCode, loop-iteration laws, length gates, accepting
   inputs of validators), then *check each one on a wider domain*. A hypothesis that the wider check
   refutes is reported as ❌ with its counterexample and is **not** used for any conclusion.
6. **report**: short answer ranked by the question (keywords: key/licence/password → validators,
   hash/checksum → hashes, state/protocol → FSMs, or a function named in the question), file overview,
   function table, per-function evidence with addresses, disassembly, recovered C + its tier, mined
   claims, and an honest limitations section.

### Finding accepting inputs (validators)

`search_input` = coverage-guided fuzzing in the emulator + two input-to-state tricks:
* **cmp-log** on libc compares (`strcmp/strncmp/memcmp/strstr`): the expected operand is spliced into the input;
* a **static compare dictionary**: `cmp byte ptr [reg+d], imm` inside the function gives a *positioned*
  token (byte `imm` at offset `d`), so inlined `-O2` checks are solved in a few dozen executions.

`mine_str` keeps searching for outputs it has not seen yet, seeding each stage with earlier witnesses, and
picks as the "accepting" input the most constrained witness (most character positions that change the
result), then the deepest path. Every witness is replayed before it is reported.

## Verify tiers

| tier | meaning |
|---|---|
| `smt_proven` | angr + z3 proved `rax_original == rax_recovered` for **all** inputs (small leaf functions: integer args, no loops, no calls, bounded paths) **and** the differential tests agree |
| `test_proven` | differential execution agreed on N/N generated inputs (edge cases + random; strings mutated from the binary's own strings). Not a proof for all inputs |
| `refuted` | a concrete, replayable counterexample: `f(args)` original → X, recovered → Y |
| `unverifiable` | could not be checked (compile error, unsupported libc call, emulator fault…) + why |

Only `smt_proven` / `test_proven` code enters memory.

## Tools (CLI, Python and MCP share one registry: `fakkak/agent/tools.py::TOOLS`)

`inspect`, `functions`, `disasm`, `xrefs`, `lift`, `call`, `verify`, `mine_spec`, `recall`, `ask`, `investigate`.
Every tool takes JSON-able arguments and returns a JSON-able dict with an Arabic `summary_ar`.
`fakkak/agent/mcp_server.py` serves them over MCP: with the official `mcp` SDK (FastMCP in 1.x /
MCPServer in 2.x) when installed, otherwise a built-in JSON-RPC 2.0 stdio server generated from the same
registry + `json_schema` (`initialize`, `tools/list`, `tools/call`).

Claude Desktop / any MCP client:
```json
{"mcpServers": {"fakkak": {"command": "python", "args": ["-m", "fakkak.agent.mcp_server"]}}}
```

## The agent team (concept)

<div dir="rtl">

v0 وكيل واحد بأدوات. التصميم اللي رايحين له **فريق** بيتكلّم بلغة واحدة: ادعاءات بعناوين وفحوص.

- **المُستكشف (Scout):** `inspect/functions/xrefs` يرسم الخريطة ويحدد الدوال المهمة للسؤال.
- **المُفكّك (Seeker):** الرافع الرمزي، أو نموذج فكّك المدرّب بالـself-play، أو أي نموذج كبير؛ بيقترح C.
- **المُحقّق (Verifier):** `verify` (SMT + اختبار تفاضلي) هو الحَكَم الوحيد؛ أي اقتراح من أي وكيل لازم يعدّي عليه.
- **المُستجوِب (Interrogator):** `ask` + `mine_spec`: يحوّل سؤال عربي لخاصية قابلة للفحص ويرجّع مثال قابل للإعادة أو "مش عارف".
- **الذاكرة (Librarian):** `recall` + المخزن المُثبت؛ أي دالة اتثبتت مرة مبتتحللش تاني، وبيتعاد التحقق منها في الملف الجديد.
- **الكاتب (Reporter):** يجمّع الادعاءات في تقرير عربي، ومبيكتبش حاجة مش وراها فحص إلا وعليها ⚠️.

الأهم إن الوكلاء مبيصدّقوش بعض: الثقة بتيجي من الفحص بس. ده نفس منطق ملعب اللعب الذاتي (Hider / Seeker / Judge)،
وكل تحليل حقيقي بيكبّر الذاكرة المُثبتة وبيولّد بيانات تدريب صحيحة للنموذج.

</div>

## Demos (`docs/agent_demo/`)

| program | build | question | result |
|---|---|---|---|
| `01_license.c` | `-O2`, symbols | "إيه مفتاح الترخيص اللي البرنامج ده بيقبله؟" | validator found; accepting key `OMR-AAAAA7` replayed (→ 0); length-gate proven; `days_left` C recovered and **smt_proven** |
| `02_hashes.c` | `-O2`, **stripped** | "البرنامج ده بيحسب هاش إيه؟" | `sub_11c0` identified as **djb2**, `sub_1210` as **FNV-1a 32** (recurrence verified on random buffers); `scramble` **smt_proven** |
| `03_fsm.c` | `-O1`, symbols | "إيه حالات البروتوكول والانتقالات بينها؟" | `step` recognised as an FSM transition function; full transition table verified exhaustively; `sat_add` **smt_proven** |

Build: `x86_64-linux-gnu-gcc -O2 -fno-inline -o 01_license 01_license.c` (strip for `02`; `-O1` for `03`),
then `python -m fakkak agent ./01_license "…" --out 01_license_report.md`. Each run takes ~5 s on 2 ARM cores.

## Limits (v0)

* ELF x86-64 only (no PE / Mach-O / .NET / ARM targets yet).
* Automatic lifting covers straight-line integer code and branches; loops/pointers need an LLM (`FAKKAK_LLM`)
  or analyst-written C, which then goes through `verify`.
* SMT tier only for small loop-free, call-free leaf functions.
* One function at a time in the emulator with a mini libc; any syscall/unsupported import makes a claim ⚠️.
* Signatures are guessed (`u64`, `str`, `buf,len`); override with `--sig`.
* Spec-mining hypotheses come from small grids; they are always re-checked on a wider domain, but a
  `test_proven` hypothesis is still not a proof.
* Legal scope: programs you wrote, open source, or licensed to you for analysis.
