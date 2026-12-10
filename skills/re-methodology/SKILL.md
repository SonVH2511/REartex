---
name: re-methodology
description: "Use on local RE tasks to map what a binary does, distinguish a real decision from a decoy, judge whether a search is feasible, and determine how much VM or obfuscated code to recover."
---

# Reverse Engineering Cognitive Doctrine & Anti-Decoy Methodology

## Start with the behavior you need to explain

On an unfamiliar artifact, begin with one ordinary input, event or captured record. Follow it forward far enough to see what the program does with it. From the effect the task asks about (e.g. a record written, a stage unlocked, or a payload consumed), work backward to the last decision or write responsible. Join the two traces. If you only know the input end, leave the destination open and inspect the next consumer. If you only know the output end, inspect its last writer. Use static call sites or supplied captures when a representative run is unavailable.

Keep a short working map in the existing task notes: **input and origin → transformations and persistent state → decision → externally observable effect**. At each uncertain link record one coordinate or trace reference, what you actually saw, and what remains an inference. Include the host/guest or parent/child boundary when data crosses it. A useful map can fit in three lines. Update the first broken link when a prediction fails. A complete call graph is only useful if the question requires that coverage.

### Decide what to investigate next

| Decision | Evidence to collect | Action |
|---|---|---|
| Two paths both look like checkers | Identify who reads each return value **and** who reads memory, files or state each path writes. At their common caller or final consumer, determine whether the effects are sequential, alternatives, jointly required, or presentation only. | Keep competing roles open where an edge is unknown. Pick the cheapest observation on which the two explanations predict different outcomes. A missing xref, expensive arithmetic or familiar flag format has little power to separate them. |
| A search looks tempting | Identify the exact bytes that vary, constraints supported by the artifact, any coupling between positions, and the predicate being tested. Establish where that predicate affects the requested outcome. Estimate the remaining candidates and measure the rate of the actual test on a small representative batch. | Use estimated worst-case time = candidates / measured trials per second. Include setup and memory costs where material. If the estimate exceeds the task budget or the predicate only predicts an intermediate result, inspect the missing constraint or downstream consumer first. A bounded probe used to learn about the routine is still useful. |
| A search finds a plausible answer | Track the exact candidate through the original consumer with the required initial state. Compare a targeted control and observe the outcome the user asked for. A second copy of the solver's predicate repeats the same assumption. | If the candidate passes the local check and fails later, save both observations and follow the first divergence. Identify the proven role (e.g. banner selector or stage-one key). Keep that role available for subsequent work. |
| A VM or flattened function hides a live dependency | Name the caller-consumed value, then record its location at entry/exit and one original write that affects it. Walk backward through the handler or dispatcher edge selecting that write. Include state carried from the previous invocation if the output depends on history. | Recover enough semantics to predict a fresh input or state transition; compare with the original slice. On mismatch inspect the first differing read/write and expand there. If execution is unavailable, retain the unresolved edge and the static evidence. Extend coverage across relevant paths when the goal asks for the algorithm. |

**Worked decision.** In a local report generator, a preview prints a plausible token and a bytecode routine runs during export. Two explanations fit: preview and export may share the token, or export may consume separate state. Start at the record writer. If it reads the preview buffer, follow that buffer's last writer. If it reads a field last written by a VM handler, inspect the handler and the state that selects it. If the preview code also initializes that state, keep the initialization in the map even after ruling out the printed token as the export result. The decisive observation is the source of the bytes written to the record.

---

## 1. Frame the Exact Problem Before Reading Code

Three seemingly similar prompts require completely different effort budgets:

| Operator Goal | What Actually Solves It | What You Should **Skip** |
|---|---|---|
| **1. "Find an accepted input / flag / key"** | Any **sufficient condition** satisfying the final acceptance predicate | Full algorithm recovery over unreachable branches, unused helper math, or unknown random weights when per-term identity makes weights cancel |
| **2. "Explain why input X behaves this way"** | Concrete data-flow slice along the single path executed by X | Unreached state transitions, full CFF unflattening of untouched cases |
| **3. "Recover full algorithm / protocol / vulnerability root cause"** | Complete domain invariants, edge-case guards, signedness/width behavior, and caller-to-sink constraints | Guessing from function names or single-input coincidence |

### The Sufficient-Condition Shortcut (Flare-On Principle)
Always read the **final comparison equation** before inverting inner math:
- Suppose a checker computes `S = sum(w[i] * F(i, input[i]))` and accepts when `abs(S - sum(w[i])) < 1e-6` with non-zero weights `w[i]` seeded PRNG-style.
- **Amateur trap**: spending 40 turns reversing the PRNG seed and Taylor-series math of `F`.
- **Reverser move**: notice that if `F(i, input[i]) == 1.0` for every index `i`, then `S == sum(w[i])` **for ANY valid weights `w[i]`**! And if `input[i]` is 1 byte (`0..255`), bounded evaluation of `F(i, b)` in Unicorn (`re_python_solve`) takes `28 * 256 = 7,168` micro-runs — solving the entire target without ever reversing the PRNG or the Taylor approximation.
- **Check independence first**: this holds iff `input[i]` does not mutate state read by `F(j, input[j])` (`j > i`). Verify independence via data flow or a two-input perturbation probe.

---

## 1.5 First-Principles Discovery on Unknown Frameworks & Giant Binaries (`> 1 MiB`)

Even when `re_inspect_artifact` and `DIE` encounter an unfamiliar framework, custom game engine, C-compiled script (`Nuitka`), or bespoke packer not covered by any named playbook, two structural checks quickly narrow the search space:

1. **Prioritize Reading Order with Static Library Attribution & Entry Slicing (`entry_point_va -> main`)**:
   - Inspect `library_attribution` in `re_inspect_artifact` and check `origin_class`, `library_owner`, `origin_reason`, and `origin_confidence` on symbols and xrefs.
   - Start with `origin_class="user"` symbols, `entry_point_va -> main` (`_start` / CRT startup sliced with `llvm-objdump` in ~50ms), `.init_array` / PE `TLS` callbacks, and registered closures rather than auditing large unreferenced library bulk.
   - **Targeted-Slice Override (CRITICAL)**: Do **NOT** treat `native_lib` as an unconditional prohibition! Cluster-based attributions (`linker_cluster`, `adjacent_lib_cluster`, `std_cluster`, `confidence="derived"`) are inferred from neighboring addresses, and even directly attributed library functions can be hooked, patched, or serve as the final writer of a compared buffer. Whenever a trace, xref, or producer–consumer data flow points directly into a `native_lib`-labeled function as the producer/mutator of a caller-consumed value, read the specific slice responsible for that value; otherwise pivot back via callers (`from_origin="user"`) or callbacks.
2. **Byte-Budget & High-Entropy Pointer-Table Audit (*"Where are the megabytes hiding?"*)**:
   - Inspect section sizes and entropies. If `.rodata` / `.rdata` / `.rsrc` / EOF overlay holds megabytes of high-entropy (`6.8–8.0`) data, never guess archive magic headers blindly!
   - Instead, scan `.data.rel.ro` / `.rdata` / `.data` in `re_python_solve` for pointer/length descriptor arrays pointing into that high-entropy span, find `RIP-relative` code xrefs reading that descriptor table, and inspect that loader function (`llvm-objdump` or targeted `ida`) to see the exact decompression/decryption routine (whether Brotli, Zstd, LZ4, LZMA, RC4, or custom XOR).

---

## 2. Hard Process Prohibitions (Anti-Trap Iron Laws)

| Prohibited LLM Trap | Mandatory Reverser Action Instead |
|---|---|
| Seeing a digest (`SHA-256`, `MD5`) or cipher (`AES`) and trying to brute-force / crack an unbounded input space | Trace **backward to the buffer immediately before hashing/encryption**. Check input length, chunking, canonical serialization, endianness, or whether the hash only checks a small 2–3 byte chunk / prefix |
| Jumping straight into IDA/Ghidra function-by-function reading on a fresh or `> 5 MiB` binary | Run `re_inspect_artifact` + `re_run_static_provider(provider="die")` first. Unpack/extract embedded layers (`upx`, PyInstaller, Tauri raw-Brotli, ASAR, `.NET` resource) before decompiling. Prefer `llvm-objdump` + `re_list_xrefs` for lightweight slices, escalate to `provider="ida"` once Hex-Rays decompilation is warranted, and reserve `ghidra` for game ROMs or exotic MCU/DSP architectures IDA cannot load |
| Trusting the first `flag{...}`, `"Correct!"`, or `strcmp` you see in `.rodata` | Run the **Producer–Consumer & Decoy Protocol** (§3): verify what produces the buffer, whether a pre-main initializer/TLS/destructor/hook overwrote it, and what downstream stage consumes it |
| Renaming blocks without improving a prediction at the caller | Recheck the live-in state and caller-consumed return/writes. When a boundary probe cannot explain the effect, trace the first differing write inside the dispatcher and recover the handler that produced it. |
| Copy-pasting decompiler C expressions directly into Python/Z3 without checking assembly widths | Check assembly operand sizes (`al`/`ax`/`eax`/`rax`), signed vs logical shifts (`sar` vs `shr` -> Z3 `>>` vs `LShR`), and `movsx`/`movsxd` sign-extension |
| Treating `transform(A) == B` direction casually | Verify **which side is derived from user input**: `(1) transform(input) == stored_const` requires `inv_transform(stored_const)`; `(2) transform(stored_const) == input` means you simply run `transform(stored_const)` forward! |

---

## 3. Producer–Consumer Tracing & Decoy Elimination Protocol

Hard CTF challenges and protected binaries deliberately plant **decoys** (fake flags, dead validators, unhooked script fallbacks, partial-stage strings). Before investing in any candidate check or string:

### 3.1 Five Classic Decoy Architectures
1. **Pre-`main` / Post-`main` State Replacement**:
   - **PE**: `IMAGE_DIRECTORY_ENTRY_TLS` callbacks and `.CRT$XI*` / `.CRT$XC*` initializers run **before `main`/`WinMain`** and frequently patch global tables, XOR keys, or function pointers!
   - **ELF / Mach-O**: `.preinit_array`, `.init_array`, `__mod_init_func` run before `main`; `.fini_array`, `__cxa_atexit`, and **C++ global object destructors (`~Checker()`)** run **after `main` returns `0`**! If `main` looks trivially empty or prints `"Bye"`, check `.init_array` and destructors immediately.
2. **Host-Replaced Runtime Callbacks (JS / Python / Lua / WebView / V8)**:
   - Running extracted JS/Python with stock built-ins (`Math.min`, `String.prototype.replaceAll`, custom imports) often executes a **decoy path** because the native host replaces built-in callbacks before script load.
   - When string xrefs for a method name only hit a giant runtime symbol-name table, search instead for repeated native registration idioms (`lea rax, [handler_va]; mov [ctx + offset], rax; call register_fn`) to find the real native callbacks.
3. **Sequential Multi-Target / Fake-Success Gates**:
   - Multiple comparisons in sequence where early failures jump to fake `"Success!"` banners or corrupt the key silently instead of exiting (`flag_ok &= check_stage_k()`), or an early stage produces a plausible string that only matches **1 of N** downstream digests. Always trace **forward from your candidate** to see what consumes it next!
4. **Exception-Driven Real Control Flow (VEH / Signal Handlers / SEH)**:
   - Deliberate `int3` (`0xCC`), `ud2` (`0x0F 0x0B`), `*NULL = 0` (`SIGSEGV`), or integer `div 0` (`SIGFPE` / `STATUS_INTEGER_DIVIDE_BY_ZERO`) where the visible linear code after the fault is **dead decoy code**, and the real state transition or MBA key update happens inside `AddVectoredExceptionHandler`, `SetUnhandledExceptionFilter`, `RtlAddFunctionTable`, or `sigaction`!
5. ** Decoy Imports / Unused Crypto Constants**:
   - Authors statically link OpenSSL/AES S-boxes with **zero live xrefs from reachable paths** while encrypting the real target with 20 lines of custom XTEA/RC4. Always verify `re_list_xrefs` from entry -> caller -> primitive before assuming an S-box is active.

### 3.2 First-Probe Decision Table (When Stuck at Triage)

| Current Situation | Immediate Low-Assumption Probe |
|---|---|
| Only a binary + a target string (`"Wrong"`, `"flag{"`, UI label) | Locate string via `re_search_strings` (both ASCII & `utf16le=true`). Check `re_list_xrefs` to its `VA`. If zero direct xrefs: check **relative table offsets** (`base_va + offset_table[i]`), **stack strings** (`mov dword [rbp-0x20], 0x...`), or `.rdata`/`.rodata` encrypted string blobs decoded by an early constructor |
| Found the checker, but every test input fails immediately | Construct two inputs of identical valid length/format differing in **1 byte**, keeping outer framing (magic/length/prefix/CRC) valid. Find the **earliest branch** where they diverge or both reject: solve outer framing gates before touching inner math |
| Have function VA, but decompiler output is huge or unreadable | Ask **Caller-Demand Question** (§4): what registers/pointers go in, what buffers/return value does the caller actually inspect afterward? Probe via bounded Unicorn in `re_python_solve` |
| Two builds / two calls produce different results | Compare exact bytes at the three pipeline seams: **`parse -> compute -> serialize`**. If call #2 differs from standalone call #2, diff global/heap memory written during call #1 to isolate hidden persistent state |

---

## 4. Caller-Demand Scoping & CFF/VM 3-Question Decision Gate

Never dive into a 500-line decompiled function without first reading its **call site(s)**. When facing a large Control-Flow-Flattened (CFF) dispatcher or custom VM where deciding whether to unflatten vs emulate is non-trivial, answer three short questions from artifact data before expanding:

1. **What exact value or buffer slice does the caller consume?** (e.g., does the caller check only a single scalar return, or inspect an entire transformed buffer?)
2. **What is the cheapest probe that distinguishes the competing hypotheses?** (e.g., preserve valid outer framing, flip 1 byte across two baseline inputs — including a carry-boundary baseline — and observe right before the final comparison)
3. **What concrete observation would force reading inside the CFF/VM?** (e.g., if perturbation reveals cross-position state dependence where earlier bytes affect later outputs, trace the state-update slice inside the CFF/VM; conversely, if a sufficient condition is established and passes the target acceptance check, stop expanding)

Common caller-demand patterns:

1. **Constant / Table Builder?**: Does the function take zero user-dependent inputs and fill a buffer/table (`S-box`, key schedule, permutation, polynomial table)?
   - **Action**: Do NOT reverse its math! Emulate it once from entry to `ret` in `re_python_solve` (Unicorn) and dump the generated concrete bytes.
2. **Pure Per-Chunk / Per-Byte Evaluator?**: Did the caller mask, round, or split user input into `1-byte`, `2-byte`, or `4-byte` chunks before calling?
   - **Action**: Measure domain size (`256` for 1 byte, `65,536` for 2 bytes). Build an exact input->output lookup table using the original instructions when small.
3. **Stateful Step Function?**: Does calling `step(state, byte)` depend on history?
   - **Action**: Identify every field of `state` read by subsequent steps. When building a BFS/DFS/backtracking solver, the memoization/visited key MUST include **all live mutated state** (e.g. `(node_id, tuple(mutated_buf))`), never just `node_id`!

---

## 5. Single-Byte Perturbation & Strategy Selection

Once you locate the buffer **right before final comparison** (before `memcmp` / loop `xor-or` reduction to `0/1` — NEVER after a cryptographic hash's avalanche!):

Run two valid-framing probes in `re_python_solve`: baseline `X0`, single-byte flip `X1` (at index `k`), plus a second background `Y0`/`Y1` near carry boundaries (`0x7f -> 0x80` or `0xff -> 0x00`):

| Observed effect on the value being compared | Hypothesis | Useful next test or method | Evidence that would change the decision |
|---|---|---|---|
| Flipping `input[k]` changes **exactly 1 output position `p(k)`** | Position-independent byte substitution + optional permutation | 256-entry per-position oracle table (`256 * N` evaluations) + inverse map | Changing background `X0 -> Y0` alters `p(k)` or changes deltas at other positions |
| Flipping `input[k]` changes `output[k..N-1]` (triangular cascade) | Stream cipher feedback, CBC, rolling XOR/add/CRC, or stateful VM | Sequential prefix solver: lock `input[0]`, solve `output[0]`, advance `k = 1..N-1` (backtrack if multi-solution per byte) | Later byte `input[j]` (`j > k`) retroactively alters `output[k]` (full block diffusion) |
| `D(a ^ b) == D(a) ^ D(b)` holds across random pairs, where `D(x) = F(x) ^ F(0)` | Affine / linear map over `GF(2)` (CRC, LFSR, XOR-shift-mix network) | Probe `F(0)` and `F(1 << bit)` for each input bit -> solve `A * x = target ^ F(0)` via **GF(2) Gaussian elimination** in milliseconds | A single random pair violates `D(a ^ b) == D(a) ^ D(b)` (AND/ADD carry nonlinearity present) |
| Arithmetic and bitwise operations affect the same output | Reversible word operations, state coupling, or a lossy projection | First inspect which operands are available at the comparison. If a local ambiguity survives, model that slice with exact widths and one observation that can distinguish its predecessors. | Use another representation or trace an additional observation when the measured ambiguity or solver cost grows beyond the task budget. |
| Large integers, mixed arithmetic domains, or stateful transformations | Candidate model for the observed comparison | Follow the unknown through the value the caller retains. Use a direct inverse when justified. If multiple explanations fit, choose an input, history, or intermediate observation on which they disagree (§5A of `re-solvers-and-crypto`). | If the experiment contradicts the prediction, revise the affected step. If several inputs remain indistinguishable, determine whether the goal accepts any preimage or requires the original. |

---

## 6. Verification Ladder & Goal-Matched Completion Criteria

Never claim a task or goal is solved on a raw guess, and never apply an executable-checker rule blindly to capture-only or behavior-explanation goals. Label every result with its exact achieved tier:

1. **`Candidate`**: Suggested by static pattern, string decode, or partial mathematical model.
2. **`Routine-verified`**: Validated against an extracted or isolated sub-routine (`Unicorn` / faithful byte-exact port checked on >=2 test vectors), **not yet** confirmed end-to-end against the full checker or outer framing.
3. **`Capture / Transform-verified`**: Reproducible transformation over exact stream/offset input bytes corroborated by independent integrity constraints when present (MAC/tag, checksum/CRC, framing/schema).
4. **`Checker-verified` (+ Targeted Negative Control)**: Accepted end-to-end by the **unmodified** full checker logic (including outer framing, initializers, TLS/destructors, and all stage gates), paired with a negative control that perturbs the specific condition under test (while keeping outer framing valid) and confirms actual rejection.

### Goal-Matched Evidence Standard

| Goal Class | Required Closing Evidence | Important Caveat |
|---|---|---|
| **Find an input accepted by a checker** | Record the accepted input, unmodified checker acceptance result, and a targeted negative control touching the tested condition (with valid framing) that is actually rejected | If multiple input encodings are valid (e.g. hex case, padding, alternative valid branch), an arbitrary 1-byte flip is **not** automatically a negative control — pick a perturbation that violates the tested predicate. Partial sub-routine matches stay `Routine-verified`. |
| **Recover plaintext / payload from a capture or dump (no executable checker)** | Record exact stream or file offset, input bytes, a reproducible transform/script, and any independent integrity check in the artifact (tag/MAC, checksum/CRC, schema) | A plausible flag-like string alone is not sufficient proof; conversely, lacking an executable checker does not block completing the goal at `Capture / Transform-verified`. |
| **Explain behavior on a specific input** | Identify the concrete data-flow path or decision branch anchored to the input and exact coordinates (`VA`/`RVA`/`file_offset`) | Explicitly state scope limitations when only one input or execution path was verified. |

### ARTEX 3-Tier Tool & Decompiler Ladder
1. **Triage & Peel Containers First (~0.2s)**:
   - `re_list_artifacts` -> (`re_extract_archive` if `.7z/.zip/.rar`) -> `re_inspect_artifact` -> `re_run_static_provider(provider="die")`.
   - Extract inner layers first (`provider="upx"` or `re_python_solve` with `brotli`/`zlib`/`lief`/`unicorn` writing to `ARTEX_EXTRACT_DIR`).
2. **Tier 1 Native Reading — Exact Assembly Slicing First (~50ms, Zero Decompiler Distortion)**:
   - Locate candidate code `VA`s via `re_search_strings`, `re_read_bytes`, `re_list_xrefs`, or `re_python_solve` (`lief` RIP-relative xref scan `lea reg, [rip+disp32]`).
   - Slice exact Intel-syntax assembly using **`re_run_static_provider(provider="llvm-objdump", target_addresses="0x...,0x...")`** (or `start_address`..`stop_address`) or `capstone` inside `re_python_solve`.
3. **Tier 2 Whole-Binary Decompilation (Heuristic — Match Format, Installed Providers & Existing Index)**:
   - First check `re_inspect_artifact` (`analysis_records` / existing symbol counts) and `re_diagnose_providers` so you reuse already-indexed symbols/decompilation rather than needlessly re-running a heavy provider.
   - For native PE/ELF/Mach-O binaries: use `provider="ida"` (builds a cached `.i64` database + Hex-Rays, then query `re_get_symbol(va="0x...")`) **or** `provider="ghidra"` (equally valid for standard PE/ELF/Mach-O whenever IDA is unavailable or Ghidra is already indexed — verify critical signedness/bit-widths against assembly either way).
   - For managed/mobile bytecode where `objdump` does not apply, use `jadx` (APK/DEX) and `dnspy` (`.NET`).
4. **Tier 3 Game ROMs & Exotic Architectures (`ghidra` / `rizin`)**:
   - For game console ROMs (GBA/NDS/N64/PSX/SNES/GB) or obscure MCU/DSP ISAs (SuperH, Tricore, Xtensa, PIC, 8051) unsupported by `llvm-objdump` or `ida`, use `provider="ghidra"` (or `rizin`).
5. **Emulate, Probe & Persist**: `re_python_solve` (`unicorn`, `capstone`, `z3`, `lief`, `pefile`, `Crypto`, `brotli`) -> `record_fact(source="tool_output")` (quoting verbatim output lines in `evidence`) + `re_annotate` (`status="hypothesis"`/`"observation"` for working notes; `status="verified"` only with a traceable `evidence_ref` such as `fact:<id>`).

### Execution Flow & External-Brain Persistence Contract
- **Do not over-collapse the Execution Flow into 4–6 vague boxes**: break each distinct verified mechanism into its own framed stage (e.g., entry/parser, opaque decoy skip, PEB/anti-debug gate, eliminated honeypot branch, sleep-encryption/SMC wrapper, key/table derivation, dispatcher, core checker, final verdict) so an operator or successor can read the real runtime story at a glance.
- **Use canonical `FlowGraph` fields** (via internal `re_set_flow_graph` or external `reartex_cli.py set-flow --task <id> --file flow.json`, which defaults to `?strict=1`):
  - Top-level: `title`, `summary_bar`, `layout` (`two_row_zigzag` | `main_chain_branch` | `three_lanes`), `stages[]`, `edges[]`.
  - Stage fields: `id`, `step` (`1..N` for main-path order; `0` for side/decoy branches), `phase`, `title`, `kind` (**canonical enum**: `entry|stage|decision|hook|transform|data|real|decoy|sink`), `artifact_id`, `va` (hex string `"0x..."` or uint64), `symbol_name`, `action`, `technique`, `details` (**array of 2–3 concise technical bullet strings — NOT `summary`**), `status` (`confirmed|inferred`), `evidence_refs`.
  - Edge fields: `from`, `to`, `label`, `kind` (**canonical enum**: `flow|branch_real|decoy|hook|data_mutate|unpack|ipc`), `status` (`confirmed|inferred`), `evidence_refs`.
  - Always inspect the returned `warnings` array after saving a flow graph and fix any alias/unknown-field/provenance warnings.
- **Machine-readable facts & evidence refs**:
  - When logging `fact_type="math_model"`, always include `structured` JSON (`--structured-file`) + `model_ref`; when logging `fact_type="dead_end"`, always include `scope` JSON (`--scope-file`) with exact tested bounds/variants.
  - Prefer canonical `evidence_ref` strings returned by the API and `/brain/handoff` (`finding:<finding_id>`, `fact:<id>`, `annotation:<id>`, `activity:<id>`).
