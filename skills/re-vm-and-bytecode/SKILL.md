---
name: re-vm-and-bytecode
description: "Playbook for reversing custom virtual machines (native switch/table/RVA/exception VMs), commercial protector devirtualization routing (kuna -> custom lifter/LLVM IR), and managed bytecode/automata."
---

# Custom Virtual Machines, Bytecode Lifters & Automaton Playbook

Start where the host consumes a guest result. Identify the VM output slot or buffer and the last guest operation that writes it. Record the virtual PC, operands, state before/after, and the dispatcher edge or handler address that explains the write. Test the inferred operation on a second state; on mismatch, follow the first unexpected operand back one instruction or invocation. Expand to the workflow below when multiple guest paths or full algorithm recovery require a reusable decoder.

> **Bundled References (load on demand):**
> - Deep Tier 2 devirtualization routing (Mutated `static_cfg` vs Ultra `vip_cfg`/Dual-VM, EP unpacking, 3 Hard Pivot Gates, handoff contract): `SkillReference(skill="re-vm-and-bytecode", path="references/devirt-workflow-and-gates.md")`
> - Giant state-machine automata, Python bytecode (`.pyc`/PyInstaller/PyArmor), WebAssembly (`.wasm`), or JS IIFE/DSL VMs: `SkillReference(skill="re-vm-and-bytecode", path="references/bytecode-and-automata.md")`

---

## 0. Two-Tier Devirtualization Routing (`kuna` First -> Custom VM Fallback)

Do **not** reverse commercial protector VMs by hand when an automated static devirtualizer is installed, and do **not** trust automated output without verifying it:

1. **Tier 1 — Automated Devirtualization (`provider="kuna"`)**:
   - When triage (`die` / section layout / VM entry stub) indicates VMProtect, Themida/WinLicense, or pointer-VPC virtualization, check `re_diagnose_providers` for `kuna` and run targeted devirtualization on the virtualized entry VA first:
     `re_run_static_provider(artifact_id=..., provider="kuna", target_addresses="0x...", deobfuscate="devirtualize")`.
   - **Verification & Pivot Gate**: Accept Tier 1 only when the VM dispatcher loop is collapsed and real logic (API calls, strings, branch conditions, return values) is visibly recovered. Watch out for **silent 1-line thunk output** on modern VMProtect 3.6+ (exit 0, no bloat warning, but only `return sub_140xxxxxx();` into the VM section). If `kuna` times out, emits `deobfuscation_bloat`, emits a 1-line VM thunk, or leaves the interpreter loop unsimplified, **STOP retrying `kuna` with other flags** and immediately pivot to Tier 2.
2. **Tier 2 — Custom VM Lifter, Concrete Slicing & LLVM IR Simplification**:
   - Check `deobf-kits/custom-vm-llvm/README.md` and `ARTEX_DEOBF_DIR/INDEX.md` (if present) before writing a custom lifter. Load `references/devirt-workflow-and-gates.md` for full kit parameters, EP unpacking, import repair, and §5 anti-premature-stop gates.
   - **Classify before lifting**:
     - **Mutated (obfuscated native x86-64, no VM loop):** `DevirtSession.lift_function(..., mode="static_cfg")`.
     - **Ultra / Virtualized (acyclic or small branches):** `fixed_rdtsc="auto"`, `parallel_seeds="auto"`, `address_mocks` / `string_decrypt_overrides`.
     - **Ultra / Virtualized (100K+ step or cyclic Dual-VM):** `mode="vip_cfg"`, `allow_multi_vip=True`, `chunk_steps=4000`.
     - **Bespoke switch/table/RVA/VEH VMs:** follow §1 below.
   - **3 Hard Pivot Gates (details in `references/devirt-workflow-and-gates.md`):**
     1. **Multi-Key CFG Gate:** Test IR on `>= 2–4` diverse keys against Unicorn before simplifying; on internal `VM_JMP` divergence, lift a multi-arm CFG and compile a native `.dll` oracle first.
     2. **Checkpoint-Before-MBA Gate:** On IR `> 1,000` lines, if-convert the DAG, scan A2B/B2A Boolean shares + slot sensitivity, and fit algebraic checkpoints before peeling `< 1,500`-line MBA gaps.
     3. **2-Round Peephole & Speed-Budget Gate:** Cap syntactic MBA peepholes at 2 rounds; pivot to `Z/2^64Z` SNF / 2-adic / prime-modulus algebra if IR stays `> 500` lines or `mis > 0`.
   - Always run a concrete Unicorn differential check (positive + negative discriminating inputs and unseen holdouts) before claiming equivalence.
3. **Exhaustive Coverage & Anti-Premature-Stop Gate**: Sweep 100% of reachable string-decryptor callsites and every routine tier (never stop at a sample); debug harness/mock/arity/`ro_ranges` faults for `>= 2` targeted rounds before marking a routine `unverified` or leaving a goal `open` (`references/devirt-workflow-and-gates.md` §5).
4. **Human-Reviewable Handoff**: Report exact coverage split (`full_cfg_recovered` vs `trace_only_probed` vs `unresolved_stubs` — `JUMPOUT` thunks never count), preserve differential results, mark `Artifact quality` `Partial` when stubs remain, and close with the 5-line summary (`Objective`, `Artifact quality`, `Human readability`, `Known limitations`, `Evidence`).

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
