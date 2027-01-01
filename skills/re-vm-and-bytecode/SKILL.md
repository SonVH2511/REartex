---
name: re-vm-and-bytecode
description: "Playbook for reversing custom virtual machines (native switch/table/RVA/exception VMs), commercial protector devirtualization routing (kuna -> custom lifter/LLVM IR), and managed bytecode/automata."
---

# Custom Virtual Machines, Bytecode Lifters & Automaton Playbook

Start where the host consumes a guest result. Identify the VM output slot or buffer and the last guest operation that writes it. Record the virtual PC, operands, state before/after, and the dispatcher edge or handler address that explains the write. Test the inferred operation on a second state; on mismatch, follow the first unexpected operand back one instruction or invocation. Expand to the workflow below when multiple guest paths or full algorithm recovery require a reusable decoder.

> For giant state-machine automata, Python bytecode (`.pyc`/PyInstaller/PyArmor), WebAssembly (`.wasm`), or JavaScript IIFE/DSL VMs, load `SkillReference(skill="re-vm-and-bytecode", path="references/bytecode-and-automata.md")`.

---

## 0. Two-Tier Devirtualization Routing (`kuna` First -> Custom VM Fallback)

Do **not** reverse commercial protector VMs by hand when an automated static devirtualizer is installed, and do **not** trust automated output without verifying it:

1. **Tier 1 — Automated Devirtualization (`provider="kuna"`)**:
   - When triage (`die` / section layout / VM entry stub) indicates VMProtect, Themida/WinLicense, or pointer-VPC virtualization, check `re_diagnose_providers` for `kuna` and run targeted devirtualization on the virtualized entry VA first:
     `re_run_static_provider(artifact_id=..., provider="kuna", target_addresses="0x...", deobfuscate="devirtualize")`.
   - **Verification & Timeout/Bloat Pivot Gate**: Inspect returned pseudocode (`re_get_symbol` / `summary`). Accept Tier 1 only when the VM dispatcher loop is collapsed and real logic (API calls, strings, branch conditions, return values) is visibly recovered. Watch out for **silent 1-line thunk output** on modern VMProtect 3.6+ (where `kuna` returns exit 0 with no bloat warning, yet emits only a 1-line tail-call stub such as `return sub_140xxxxxx();` into the VM section). If `kuna --deobfuscate` times out, emits `deobfuscation_bloat`, emits a 1-line VM thunk, or leaves the interpreter loop unsimplified (common on multi-layer CFF+MBA+junk binaries or custom VMs), **STOP retrying `kuna` with other flags** and immediately pivot to Tier 2.
2. **Tier 2 — Custom VM Lifter, Concrete Slicing & LLVM IR Simplification**:
   - Index-based VPC arrays, bespoke stack/register VMs, input-gated virtualized checks, and exception-driven VMs commonly stay as raw switches under `kuna`. Switch immediately to §1 below.
   - **Mutated vs Ultra/Virtualized Routing**: Classify protected functions before lifting. **Mutated** (obfuscated native x86-64 without a VM interpreter loop) functions can be lifted directly via `DevirtSession.lift_function(..., mode="static_cfg")` (which auto-registers `.pdata` `.text` callees and preserves `RAX` across MSVC `__security_check_cookie`/`__chkstk`) in milliseconds with complete branch/loop coverage. **Ultra / Virtualized** functions require concolic/symbolic lifting with deterministic `RDTSC` (`fixed_rdtsc="auto"` runs per-call schedule optimization across multi-site RDTSC-salted CRC32 loops) and multi-branch CFG stitching (`parallel_seeds="auto"`, `address_mocks` / `string_decrypt_overrides` for outlining string decryptors and inter-Ultra callees); for cyclic VM loops (including Dual-VM / Multi-VIP VMP 3.6+ swapping `rsi`↔`rdi`), use `VIPCFGLifter` (`mode="vip_cfg"`, `allow_multi_vip=True`). When unpacking packed PEs via `CodeImage.from_pe_after_ep`, keep `ignore_text_code_caves=True` (default) to skip mid-`.text` non-`.pdata` stubs and set `wait_for_crt_init=True` when CRT globals (e.g. string tables) must initialize before snapshotting. When repairing packer-protected Win32 imports in `.text`, inspect both 6-byte and 7-byte REX-prefixed (`48`/`41` + `push` + `call`) callsites as well as `.text` code-cave stubs inside wiped `.pdata` spans.
   - **Triton/Unicorn Trace -> LLVM IR (and Full-CFG vs Trace-Only Boundary)**: When custom VM handlers are bloated or MBA-heavy, run a bounded trace in `re_python_solve` (keep bytecode, handler tables, and constant keys concrete; symbolize only real inputs), emit SSA LLVM IR (`.ll`) with `alloca` slots for virtual registers/stack, and run LLVM `opt -passes='mem2reg,instcombine,gvn,sccp,adce,simplifycfg'` (or `-O2`). Remember that single-path trace lifting covers **only the executed path(s)**; recovering a full virtualized function requires multi-branch CFG lifting across conditional branches and loops. Always run a concrete Unicorn differential check (original VM vs simplified logic on positive + negative discriminating inputs) before claiming equivalence.
   - **Hard Devirtualization Pivot Gates (Survive Compaction — Never Grind Blindly)**:
     1. **Multi-Key CFG Gate**: Always test any lifted IR on `>= 2–4` diverse keys against Unicorn before simplifying. If keys diverge at internal `VM_JMP`s (opaque-split delta injection or real diamond branches), **STOP** patching single-trace freezes immediately — lift a true **multi-arm CFG** (across 4–8 keys) and compile a native `.dll` oracle (`0/N` exact across all keys) first.
     2. **Checkpoint-Before-MBA Gate**: Before simplifying any IR `> 1,000` lines, linearize the DAG (`if_convert_dag_structured`) and scan for **Boolean-masked A2B/B2A shares** (Kogge-Stone `shl 1..32` carry trees & Goubin B2A pairs `s1 ^ s2`), run **slot-sensitivity X-rays** (`DEAD` / `LINEAR` / `2-adic`), and list nonlinear sinks (`lshr`/`ror`/var-`mul`). Fit algebraic relations directly between clean plaintext checkpoints; only peel MBA inside isolated `< 1,500`-line gaps.
     3. **2-Round Peephole & Speed-Budget Gate**: Cap syntactic MBA peepholes at **2 rounds**. If IR stays `> 500` lines or any probe mismatches (`mis > 0`), pivot to semantic algebra (`Z/2^64Z` SNF linear/pair peeling, bit-diffusion matrix, 2-adic `v2` T-function probe, GCD prime-modulus probe). Separate **readability** from **invertibility**: keep an un-simplified compiled DLL `F` for single-path Feistel inversion (`<= 10^6` evals); simplify `F` *only* after proving MITM (`> 10^7` evals) is unavoidable.
   - **Toolkit Discovery**: Check `deobf-kits/custom-vm-llvm/README.md` (bundled demo kit: `devirt_kit.py`, `threaded_vm_cfg.py`, `cobra_mba.py`, `semantic_peel.py`, `vip_cfg_lifter.py`) and `ARTEX_DEOBF_DIR/INDEX.md` (if present) before writing a devirtualizer/lifter from scratch. Cache handler templates and trace ops (`ops_cache.pkl`) on VMs with `> 1,000` handlers.
3. **Human-Reviewable Handoff**: Report exact coverage split — `full_cfg_recovered` (all reachable branches lifted/decompiled cleanly) vs `trace_only_probed` vs `unresolved_stubs` (e.g. `JUMPOUT` thunks with comments only, which never count as recovered code) — preserve concrete differential test results, explicitly list unrecovered handlers/ranges, mark `Artifact quality` as `Partial` when protected routines remain unresolved stubs, and close with the 5-line structured handoff summary (`Objective`, `Artifact quality`, `Human readability`, `Known limitations`, `Evidence`).

---

## 1. Native Custom VM Reversing Workflow (4-Step Lifter Discipline)

### Step 1: Map the `VM_Context` Struct First
Locate the VM entry/init routine (`vm_init`/`vm_exec`) and label context offsets (`rdi`/`rcx` passed across handlers): `bytecode_ptr`/`bytecode_len`, `vip`/`vpc`, `vsp`/`vstack`, `vregs[0..N]` (check exact word width: 8/32/64-bit), `vflags`, and `vm_mem` / input buffer.

### Step 2: Identify the Dispatch Topology
| Dispatch Pattern | Signature | Extraction Strategy |
|---|---|---|
| **Classic Switch VM** | `while (running) { op = code[vip++]; switch(op) { ... } }` | Extract case values, operand byte lengths (`vip += k`), and semantics from decompilation |
| **Handler Table VM** | `call [handler_table + op * 8]` or PIC offset table | Read `handler_table` via `re_read_bytes`, resolve every handler VA, classify unique handlers |
| **Direct-Threaded RVA VM** | End of each handler does `lodsd; add rax, base; jmp rax` | Read the RVA stream; collect the small set of unique handler VAs (`<= 30–60` even on long streams) |
| **Nanomite / Signal / VEH VM** | Bytecode triggers `int3`/`ud2`/`SIGILL`/`SIGSEGV`; handler mutates `CONTEXT`/`ucontext_t` and advances `PC` | Locate `sigaction`/`AddVectoredExceptionHandler` — `PC` is `vip` and CPU regs hold VM regs |
| **Multi-Threaded / Channel VM** | Threads exchange opcodes/state over pipes, channels, or ring buffers | Separate producer thread vs executor thread before lifting |

### Step 3: Build a Strict Fail-Loudly Decoder
- **Never guess opcode lengths**: an off-by-1 width desynchronizes the entire bytecode stream.
- Make the Python disassembler **fail loudly (`raise ValueError(...)`)** on any unhandled opcode so desynchronization surfaces at the first bad byte.
- Emit readable pseudo-C (`v0 = input[3]; v0 = (v0 ^ 0x55) + v1; if (v0 != 0x9a) goto FAIL`) so downstream math solves cleanly via `re-solvers-and-crypto`.

### Step 4: Heavy-MBA Handlers — Discriminating Differential Probing
Do not reverse 40 MBA-bloated handlers by hand, and **never name an opcode from a single matching input** (e.g. `(1, 2)` yields `3` for both `ADD` and `XOR`). Run 1 dispatch cycle in Unicorn (`re_python_solve`) on vectors where competing ops disagree:
- **Carry collision (`ADD` vs `XOR` vs `OR`)**: `(1, 1)` -> `2` vs `0` vs `1`.
- **Borrow / non-commutativity (`SUB` vs `XOR` vs `ADD`)**: `(0, 1)` and `(1, 0)`.
- **Width & signedness (`SHR` vs `SAR`, 8/32/64-bit wrap)**: `(0x80000000, 1)` separates logical vs arithmetic right shift; `(0xFFFFFFFF, 1)` confirms carry width.
- **Control flow & flags**: test both zero/equal and non-zero/unequal flag states to separate `JZ`/`JNZ`/`JB`/`JL` and verify `vip` delta on both branches.
- Promote a handler label from `hypothesis` to `verified` only after rival candidates in the same arity class are falsified (or proven equivalent via Triton AST / Z3 over full bit-width). When re-emitting native code via `keystone` + `lief`, verify equivalence against the original VM in Unicorn across discriminating inputs.
