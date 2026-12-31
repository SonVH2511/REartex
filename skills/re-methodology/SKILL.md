---
name: re-methodology
description: "Core RE cognitive doctrine: behavior-first mapping, problem framing, anti-trap rules, caller-demand scoping, goal-matched verification tiers, and ARTEX tool selection."
---

# Reverse Engineering Cognitive Doctrine & Anti-Decoy Methodology

> Load bundled references on demand via `SkillReference(skill="re-methodology", path="references/...")`:
> - `references/decoys-and-probes.md` — 5 classic decoy architectures, first-probe troubleshooting table, and sample-inference bounds (`What a sample can establish`).
> - `references/flow-and-persistence.md` — Canonical `FlowGraph` JSON schema (`re_set_flow_graph` / `set-flow --strict`) and machine-readable `math_model` / `milestone` / `dead_end` persistence contract.

---

## 1. Start with the Behavior You Need to Explain

On an unfamiliar artifact, trace one ordinary input forward and work backward from the requested effect (record written, stage unlocked, verdict emitted) to the last decision or write responsible. Join the two traces. Keep a compact 3-line working map in task notes: **input & origin → transforms & persistent state → decision → externally observable effect**, marking each uncertain link as observed vs inferred and updating the first broken link whenever a prediction fails.

| Decision | Evidence to Collect | Action |
|---|---|---|
| Two paths both look like checkers | Who reads each return value **and** each written buffer/state at the common caller or final sink? | Keep rival roles open; pick the cheapest observation on which they predict different outcomes. Missing xrefs or familiar flag formats do not separate them. |
| A search looks tempting | Exact varying bytes, artifact-supported constraints, cross-position coupling, and measured rate on a small batch. | Estimate worst-case time = `candidates / measured_rate`. If it exceeds budget or only predicts an intermediate step, inspect the missing constraint or downstream sink first. |
| A search finds a plausible answer | Replay through the unmodified consumer with real initial state plus a targeted negative control. | If local check passes and downstream fails, save both observations and trace the first divergence. |
| A VM or CFF hides a live dependency | Name the caller-consumed value, its entry/exit location, and the last write affecting it (including cross-call history). | Recover enough semantics to predict a fresh input; compare against the original slice and expand only at the first mismatch. |

---

## 2. Frame the Problem & Isolate Code First

| Operator Goal | What Actually Solves It | What You Should Skip |
|---|---|---|
| **Find an accepted input / flag / key** | One input verified against the full unmodified acceptance predicate | Uniqueness or historical origin unless requested |
| **Explain behavior on input X** | Concrete data-flow slice along X's path | Untouched branches or full unflattening of dead cases |
| **Recover full algorithm / protocol / vuln root cause** | Complete domain invariants, widths/signedness, and caller-to-sink constraints | Guessing from symbol names or single-input coincidence |

- **Sufficiency, composition & numerics**: for `sum(w[i] * F_i(x)) == sum(w[i])` in exact arithmetic, one joint input making every `F_i(x) = 1` suffices only if terms stay valid jointly (verify shared state!). For floating point, check accumulation order, intermediate precision, rounding, and tolerance.
- **Prioritized Code Isolation (`library_attribution`)**: start with `origin_class="user"`, `entry_point_va -> main`, `.init_array`/PE `TLS` callbacks, and registered closures. Never treat `native_lib` as an absolute ban — cluster tags (`linker_cluster`, `adjacent_lib_cluster`, `std_cluster`, `confidence="derived"`) are proximity heuristics, and library routines can be hooked. Whenever a trace, xref, or data flow points directly into a `native_lib` function as the writer of a compared/consumed value, inspect that targeted slice.
- **Byte-Budget Audit (*"Where are the megabytes hiding?"*)**: when `.rodata`/`.rdata`/`.rsrc`/overlay holds megabytes of high-entropy data, scan `.data.rel.ro`/`.rdata` in `re_python_solve` for pointer/length descriptor arrays referencing that span and follow code xrefs to the real loader instead of guessing archive headers.

---

## 3. Anti-Trap Iron Laws & Caller-Demand Gate

| Trap to Avoid | Mandatory Reverser Action |
|---|---|
| Brute-forcing or SAT-solving `SHA-256`/`MD5`/`AES` over unbounded inputs | Trace backward to the **pre-hash buffer**; check input length, chunking, or small-prefix hashing |
| Blindly decompiling a fresh or `> 5 MiB` binary | Run `re_inspect_artifact` + `die` first; unpack/extract containers into `ARTEX_EXTRACT_DIR` before decompiling |
| Trusting the first `flag{...}`, `"Correct!"`, or `strcmp` in `.rodata` | Verify producer → consumer (check pre-`main` TLS/`.init_array`, post-`main` destructors, host-replaced JS/script callbacks, VEH traps — see `references/decoys-and-probes.md`) |
| Copy-pasting decompiler C into Python/Z3 without verifying assembly | Check exact operand widths (`al/ax/eax/rax`), `sar` vs `shr`, and `movsx` vs `movzx` |
| Confusing `transform(input) == const` vs `transform(const) == input` | Verify which side derives from user input before inverting |

### Caller-Demand Scoping & 3-Question CFF/VM Decision Gate
Never dive into a 500-line obfuscated function without reading its call sites first. Before expanding a large CFF or VM, answer three short questions from artifact data:
1. **What exact value or buffer slice does the caller consume?**
2. **What is the cheapest discriminating probe?** (preserve outer framing, flip 1 byte across two baseline inputs including a carry boundary, inspect before the final comparison)
3. **What concrete observation forces opening the CFF/VM?** (e.g. cross-position state dependence; conversely, stop expanding once a sufficient condition passes the acceptance check)

Common caller-demand shortcuts: (1) **Constant/table builder** → emulate once in Unicorn and dump bytes; (2) **Small pure chunk evaluator (1–2 bytes)** → build exact lookup table from original code; (3) **Stateful step function** → include all live mutated state in BFS/DFS visited keys.

---

## 4. Verification Ladder & ARTEX 3-Tier Tool Selection

Label every claim honestly by achieved tier:
1. **`Candidate`**: static pattern, string decode, or unverified model.
2. **`Routine-verified`**: verified against isolated routine or independent reference (state tested inputs and source of expected values; agreement between two copies sharing the same transcription proves internal consistency only).
3. **`Capture / Transform-verified`**: reproducible transform over exact stream/offset bytes corroborated by independent integrity checks when present (MAC/tag, checksum/CRC, schema). Lacking an executable checker does not block closing capture-recovery goals here.
4. **`Checker-verified` (+ Targeted Negative Control)**: accepted end-to-end by the unmodified full checker, paired with a targeted negative control perturbing the tested predicate (keeping valid framing) that is actually rejected (note: when multiple encodings are valid, an arbitrary 1-byte flip is not automatically a negative control).

### ARTEX 3-Tier Tool Ladder (Heuristic)
1. **Triage & Peel Containers**: `re_list_artifacts` → (`re_extract_archive` if `.7z/.zip/.rar`) → `re_inspect_artifact` → `re_run_static_provider(provider="die")`. Extract inner payloads into `ARTEX_EXTRACT_DIR`.
2. **Tier 1 — Localized Native Assembly**: locate candidate VAs via `re_search_strings`, `re_read_bytes`, `re_list_xrefs`, or `lief` xref scans; inspect Intel-syntax assembly with `re_run_static_provider(provider="llvm-objdump", target_addresses="0x...")` or `capstone`.
3. **Tier 2 — Whole-Binary Decompilation**: inspect existing `analysis_records` and `re_diagnose_providers` first to reuse cached indexes. For native PE/ELF/Mach-O, use `provider="ida"` (cached `.i64` + `re_get_symbol`) **or** `provider="ghidra"` (equally valid for standard PE/ELF/Mach-O whenever IDA is unavailable or Ghidra is already indexed — cross-check critical widths/signedness against assembly). Use `jadx` for APK/DEX and `dnspy` for `.NET`.
4. **Tier 3 — Game ROMs & Exotic ISAs**: use `provider="ghidra"` or `rizin` for console ROMs and obscure MCU/DSP ISAs unsupported by `llvm-objdump`/`ida`.
5. **Emulate, Probe & Persist**: run `re_python_solve` → persist observed `record_fact(source="tool_output")`, `re_annotate` (`hypothesis`/`observation` for notes; `verified` only with traceable `evidence_ref`), and Execution Flow (`references/flow-and-persistence.md`).
6. **Housekeeping Cadence & Windows Shell Hygiene**: keep operator/challenge constraints (e.g. `"no bruteforcing needed"`, read-only boundaries) pinned across context compactions, and persist 1 REartex fact/milestone at every stage unlock or oracle build (or every ~20 local `scratch/` turns) while keeping the active `Intent` in `state="running"`. On Windows PowerShell 5.1, write non-trivial scripts to `.py` files (or pipe via `@' ... '@ | py -3.13 -B -`) instead of escaping `\"` inside `python -c` or chaining with `&&`.
