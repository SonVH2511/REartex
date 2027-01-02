# Custom VM Devirtualization Workflow, Routing & Hard Pivot Gates

Deep operational reference for `re-vm-and-bytecode` Tier 2 devirtualization (commercial protectors, LLVM IR lifting, semantic peeling, and fail-closed verification).

## 1. Mutated vs Ultra/Virtualized Routing (`deobf-kits/custom-vm-llvm/`)

Classify protected functions before choosing a lifting backend:

- **Mutated (obfuscated native x86-64 without a VM interpreter loop):**
  Lift directly via `DevirtSession.lift_function(..., mode="static_cfg")`. It auto-registers `.pdata` `.text` callees, detects Win64 leaf `.text` callees and VMP import thunks, and preserves `RAX` across MSVC `__security_check_cookie` / `__chkstk` (`returns_value=False`) with complete branch/loop coverage in milliseconds.
- **Ultra / Virtualized (acyclic or small-branch VM routines):**
  Use concolic/symbolic lifting (`mode="multi"` or `mode="auto"`) with deterministic `RDTSC` (`fixed_rdtsc="auto"` runs fast `UC_HOOK_BLOCK` per-call schedule optimization across multi-site RDTSC-salted CRC32 loops), `parallel_seeds="auto"`, and `address_mocks` / `string_decrypt_overrides` (`build_vmp_string_decrypt_mock`) to outline string decryptors and inter-Ultra callees cleanly.
- **Ultra / Virtualized (large 100K–700K+ step or cyclic Dual-VM / Multi-VIP routines):**
  Use `VIPCFGLifter` (`mode="vip_cfg"`, `allow_multi_vip=True`, `chunk_steps=4000`). It auto-detects single (`detect_vip_register`) or Dual-VM / Multi-VIP (`detect_vip_registers`, e.g., VMP 3.6+ swapping `rsi`↔`rdi` with independent per-VM rolling keys), applies **Guarded Straight-Line Fusion** (preserving sound K02 internal VIP/key guards) + **hierarchical chunked pre-optimization** (single-flight cached), records `discovered_callees`, and collapses merged stack alignments via cascading **Stack-PHI offset factorization** + multi-offset DSE + Z3 2-var flag MBA simplification.

### EP Unpacking & Packer-Protected Import Repair

- When snapshotting packed PEs via `CodeImage.from_pe_after_ep`, keep `ignore_text_code_caves=True` (default) to skip mid-`.text` non-`.pdata` stub caves and set `wait_for_crt_init=True` when CRT globals (e.g. string tables / `std::vector` headers) must initialize before snapshotting.
- When repairing packer-protected Win32 imports in `.text`, inspect both 6-byte and 7-byte REX-prefixed (`48`/`41` + `push` + `call`) callsites as well as `.text` code-cave stubs inside wiped `.pdata` spans.

### Triton/Unicorn Trace -> LLVM IR Boundary

- Keep bytecode, handler tables, and constant keys concrete; symbolize only real inputs. Emit SSA LLVM IR (`.ll`) with `alloca` slots for virtual registers/stack and optimize via `optimize_ir_fixpoint` (or `opt -passes='mem2reg,instcombine,gvn,sccp,adce,simplifycfg'` / `-O2`).
- Single-path trace lifting covers **only the executed path(s)**; recovering a full virtualized function requires multi-branch CFG lifting across conditional branches and loops.
- Always run a concrete Unicorn differential check (original VM vs simplified logic on positive + negative discriminating inputs and unseen holdouts) before claiming equivalence.

## 2. Hard Devirtualization Pivot Gates (Survive Compaction — Never Grind Blindly)

1. **Multi-Key CFG Gate:**
   Always test any lifted IR on `>= 2–4` diverse keys against Unicorn before simplifying. If keys diverge at internal `VM_JMP`s (opaque-split delta injection or real diamond branches), **STOP** patching single-trace freezes immediately — lift a true **multi-arm CFG** (across 4–8 keys) and compile a native `.dll` oracle (`0/N` exact across all keys) first.
2. **Checkpoint-Before-MBA Gate:**
   Before simplifying any IR `> 1,000` lines, linearize the DAG (`if_convert_dag_structured` / `if_convert_dag_to_1bb`) and scan for **Boolean-masked A2B/B2A shares** (Kogge-Stone `shl 1..32` carry trees & Goubin B2A pairs `s1 ^ s2`), run **slot-sensitivity X-rays** (`DEAD` / `LINEAR` / `2-adic`), and list nonlinear sinks (`lshr`/`ror`/var-`mul`). Fit algebraic relations directly between clean plaintext checkpoints; only peel MBA inside isolated `< 1,500`-line gaps.
3. **2-Round Peephole & Speed-Budget Gate:**
   Cap syntactic MBA peepholes at **2 rounds**. If IR stays `> 500` lines or any probe mismatches (`mis > 0`), pivot to semantic algebra (`Z/2^64Z` SNF linear/pair peeling, bit-diffusion matrix, 2-adic `v2` T-function probe, GCD prime-modulus probe). Separate **readability** from **invertibility**: keep an un-simplified compiled DLL `F` for single-path Feistel inversion (`<= 10^6` evals); simplify `F` *only* after proving MITM (`> 10^7` evals) is unavoidable.

## 3. Toolkit Discovery & Caching

- Check `deobf-kits/custom-vm-llvm/README.md` (bundled demo kit: `devirt_kit.py`, `vip_cfg_lifter.py`, `concolic_lifter.py`, `threaded_vm_cfg.py`, `cobra_mba.py`, `semantic_peel.py`, `pe_devirt_patcher.py`) and `ARTEX_DEOBF_DIR/INDEX.md` (if present) before writing a devirtualizer/lifter from scratch.
- Cache handler templates and trace ops (`ops_cache.pkl`) on VMs with `> 1,000` handlers.

## 4. Human-Reviewable Handoff Coverage Contract

Report exact coverage split:
- `full_cfg_recovered`: all reachable branches lifted/decompiled cleanly and differentially verified (`uncovered_bails == 0`, unseen holdouts passed).
- `trace_only_probed`: single/partial trace lifted with remaining K02 `@__artex_vm_bail` guards.
- `unresolved_stubs`: e.g. `JUMPOUT` thunks with comments only — **never** count these as recovered code.

Preserve concrete differential test results, explicitly list unrecovered handlers/ranges, mark `Artifact quality` as `Partial` when protected routines remain unresolved stubs, and close with the 5-line structured handoff summary (`Objective`, `Artifact quality`, `Human readability`, `Known limitations`, `Evidence`).

## 5. Exhaustive Recovery & Anti-Premature-Stop Discipline

Honest partial reporting exists to prevent fabrication at **genuine** toolkit or algorithmic walls — **never** as a shortcut to wrap up early while fixable harness, configuration, or batch-sweep work remains.

1. **Sweep 100% of Encrypted String / Config Callsites (No Representative Sampling)**:
   - Once a string/config decryptor pattern or VM runtime unlock works on test calls, do **not** stop after decrypting 3–5 strings to identify the sample family.
   - Enumerate every reachable decryptor callsite across `.text` / VM stubs, batch-decrypt all of them in Unicorn, persist the full recovered table, and report exact `decrypted / total_callsites` (explicitly listing any faulting sites and why).
2. **Harness-Failure Retry Discipline (`>= 2` Targeted Rounds Before Surrender)**:
   - Never classify an already-lifted routine as `unverified` or `unresolved` after a single standalone seed crash (`write unmapped`, null deref, missing stack/struct argument, unmocked string decryptor, or uninitialized global context).
   - Inspect the exact faulting VA and instruction, repair the harness (allocate valid input/output structs, populate required globals, register `string_decrypt_overrides`, pass `address_mocks` / `CalleeSummary` with accurate `arity` and `returns_value=False` for void/cookie helpers, or mark verified read-only runtime context structs with `CodeImage.ro_ranges` to eliminate spurious bail branches), and run **at least 2 targeted refinement rounds** per failure class before declaring a routine blocked.
3. **Audit & Re-Configure Before Shelving Passed or Flagged Routines**:
   - When a lifted routine passes differential verification (`N/N` including unseen holdouts) yet fails a strict patch-eligibility gate or shows a localized register/arity defect on disassembly review, inspect the IR/assembly and try the toolkit's explicit configuration hooks (explicit `CalleeSummary`, repairing missing VM import callsites into the IAT first, `CodeImage.ro_ranges` for constant context guards) before excluding it.
   - Keep zero-defect rigor: never patch a miscompiled routine — either fix the root configuration cause and re-verify on disk, or document the exact unfixable toolkit defect after explicit retry.
4. **Sweep Every Routine in Each Tier (No Small-Subset Extrapolation)**:
   - Work systematically tier by tier (`static_cfg` mutated -> small/medium Ultra -> cyclic Dual-VM). Do not benchmark 5–6 routines of a 30+ routine cohort and assume the rest behave identically — sweep the full cohort with bounded per-function timeouts so every easy/medium routine is recovered and patched.
5. **PE Patching Section Hygiene**:
   - When rebuilding an unpacked binary's IAT prior to devirtualization patching, name the rebuilt import section `.idata2` / `.iat` (never `.devirt`) so downstream devirt patchers appending `.devirt` never create duplicate section names or trigger on-disk section-VA provenance mismatches.
