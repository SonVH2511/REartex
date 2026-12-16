---
name: re-vm-and-bytecode
description: "Playbook for reversing custom virtual machines (native switch/table/RVA/exception VMs), state-machine automatons, Python .pyc/PyArmor bytecode, WebAssembly, and obfuscated JavaScript IIFE/DSL VMs."
---

# Custom Virtual Machines, Bytecode Lifters & Automaton Playbook

Start where the host consumes a guest result. Identify the corresponding VM output slot or buffer and the last guest operation that writes it. Record the virtual PC, operands, state before/after, and the dispatcher edge or handler address that explains the write. Test the inferred operation on a second state. If the prediction fails, follow the first unexpected operand back one instruction or one invocation. Expand to the workflow below when multiple guest paths or a request for full algorithm recovery require a reusable decoder.

---

## 1. Native Custom VM Reversing Workflow (4-Step Lifter Discipline)

### Step 1: Map the `VM_Context` Struct First
Locate the VM entry/init function (`vm_init` / `vm_exec`) and label every field offsets of the context struct (`rdi` / `rcx` pointer passed to all handlers):
- `ctx + 0x00`: `bytecode_ptr` (or embedded in `.rodata` / `.data` / resource) + `bytecode_len`
- `ctx + 0x08`: `vip` / `vpc` (virtual instruction pointer — byte index or pointer)
- `ctx + 0x10`: `vsp` (virtual stack pointer) + `vstack` buffer
- `ctx + 0x..`: `vregs[0..N]` (virtual registers — check word width: 8/32/64-bit!)
- `ctx + 0x..`: `vflags` (zero/carry/compare result bit) & `vm_mem` (virtual RAM / user input buffer!)

### Step 2: Identify the Dispatch Topology
| Dispatch Pattern | Assembly / Decompiler Signature | Extraction Strategy |
|---|---|---|
| **Classic Switch VM** | `while (running) { op = code[vip++]; switch(op) { case 0x01: ... } }` | Extract case values, instruction byte lengths (`vip += k`), and semantics directly from IDA (`provider="ida"`) |
| **Handler Table VM** | `call qword ptr [handler_table + op * 8]` (or PIC offset `lea rdx, table; movsxd rax, [rdx + op*4]; add rax, rdx; jmp rax`) | Read the entire `handler_table` array from `.rodata`/`.data.rel.ro` via `re_read_bytes`, resolve each handler `VA`, and classify all unique handlers |
| **Threaded / Direct-Threaded RVA VM** | No central loop! End of every handler executes `lodsd; add rax, image_base; jmp rax` | Read the bytecode stream of RVAs/offsets; collect the unique set of handler addresses (`<= 30–60` unique handlers even if stream has 10,000 entries!) |
| **Nanomite / Signal / VEH VM** | Bytecode triggers `int3` / `ud2` / `SIGILL` / `SIGSEGV`; registered handler reads fault `RIP` + following custom bytes, mutates `ucontext_t` / `CONTEXT` registers, and advances `RIP`! | Locate `sigaction` / `AddVectoredExceptionHandler` handler — `CONTEXT.Rip` is `vip` and `CONTEXT.Rax..R15` are the VM registers! |
| **Multi-Threaded / Channel VM** | Two+ threads communicating opcodes/values over pipes, Go channels, or shared ring buffers | Map producer thread vs executor thread before lifting |

### Step 3: Decode guest instructions strictly when walking multiple paths
- **Hard Rule**: Never guess opcode lengths! An off-by-1 operand width desynchronizes the entire bytecode stream into nonsense.
- Make your Python disassembler **fail loudly (`raise ValueError(f"Unknown opcode {op:#x} at vip={vip:#x}")`)** on any unhandled opcode so desynchronization is caught at the exact first byte!
- Print lifted output in readable pseudo-C (`v0 = input[3]`, `v0 = (v0 ^ 0x55) + v1`, `if (v0 != 0x9a) goto FAIL`). Once lifted, 90% of custom VMs collapse into simple XOR/ADD/S-box/linear equations solvable immediately with `re-solvers-and-crypto`!

### Step 4: When Handlers Are Heavy MBA — Discriminating Differential Handler Probing
If each of the 40 VM handlers is itself obfuscated with 500 lines of MBA:
- Do NOT deobfuscate all 40 handlers by hand, and **never name an opcode from a single matching input vector** (e.g. for `(v0, v1) = (1, 2)`, BOTH `ADD` and `XOR` return `3`!).
- Always pick **discriminating test vectors where competing hypotheses predict DIFFERENT outputs** in `re_python_solve` (Unicorn), running 1 dispatch cycle and comparing `after_ctx` vs `before_ctx`:
  - **Carry collision (`ADD` vs `XOR` vs `OR`)**: `(1, 1)` → `ADD = 2`, `XOR = 0`, `OR = 1` (immediately separates all three!).
  - **Borrow / non-commutativity (`SUB` vs `XOR` vs `ADD`)**: `(0, 1)` and `(1, 0)` → `SUB(0, 1) = 0xFFFFFFFF` (32-bit wrap), `SUB(1, 0) = 1`, `XOR = 1` for both.
  - **Width & signedness (`SHR` vs `SAR`, 8/32/64-bit wrap)**: `(0x80000000, 1)` separates logical `shr` (`0x40000000`) from arithmetic `sar` (`0xC0000000`); `(0xFFFFFFFF, 1)` confirms 32-bit vs 64-bit carry propagation.
  - **Control flow & flags**: probe both zero/equal and non-zero/unequal flag states to distinguish `JZ`, `JNZ`, `JB` (unsigned), and `JL` (signed), and verify `vip` delta on both taken and not-taken paths.
- Only promote a handler label from `hypothesis` to `verified` after every competing candidate in the same arity class is falsified on a concrete vector (or proven equivalent over full bit-width in Z3).

---

## 2. Giant State-Machine / Maze / Automaton VMs

When a binary contains 1,000–100,000 states (`state = next_table[state][input_byte]` or thousands of mutually tail-calling functions):
1. Extract the transition graph statically in `re_python_solve`: `(state, input_byte) -> (next_state, side_effect)`.
2. Identify `START_STATE`, `ACCEPT_STATE` (and explicit `TRAP/DEAD_STATE`!).
3. **Crucial State-Key Rule**: Check whether transitions also mutate an auxiliary accumulator/buffer read at `ACCEPT_STATE`!
   - Pure DFA/Maze: BFS over `state` finds a shortest accepting input when the reachable state graph is small.
   - Stateful transducer (`FlareCalc` pattern): BFS/Dijkstra state key MUST be `(state_id, live_buffer_tuple)`, pruning dead states.

---

## 3. Python Bytecode (`.pyc`, PyInstaller, Opcode Remapping & PyArmor)

### 3.1 PyInstaller & Packaged Python
1. Locate `MEI\x0c\x0b\x0a\x0b\x0e` cookie near EOF of PE/ELF (`re_python_solve`), parse the `CArchive` TOC, extract the main script `.pyc` and `PYZ-00.pyz` zlib entries into `ARTEX_EXTRACT_DIR`.
2. **Magic & Version Header**: Python 3.7+ `.pyc` starts with a **16-byte header** (`[magic:4][bitfield:4][timestamp/hash:8]`), followed by a `marshal`-serialized `code` object (`co_consts`, `co_names`, `co_varnames`, `co_code`). Note entry scripts inside PyInstaller CArchive often **strip the 16-byte `.pyc` header** — prepend the matching `PYZ` magic header before parsing!
3. **Safety Rule**: **NEVER `import` untrusted `.pyc` modules!** Parse serialized `marshal` structures or inspect bytecode opcodes statically in `re_python_solve`.

### 3.2 Remapped Python Opcodes (Modified CPython Interpreter)
If `libpython3.x.so` / `python3x.dll` is bundled alongside a `.pyc` whose `co_code` produces invalid instructions under stock `dis`:
- Locate `_PyEval_EvalFrameDefault` in the bundled `libpython` (`re_search_strings` for error strings like `"bad oparg"` or jump table with 256 targets) to recover the remapped `opcode -> standard CPython semantic` table!

---

## 4. WebAssembly (`.wasm`) & JavaScript Custom DSL VMs

### 4.1 WebAssembly Static Reversing
- Inspect WASM sections: `Type (1)`, `Import (2)`, `Function (3)`, `Table (4)`, `Memory (5)`, `Global (6)`, `Export (7)`, `Element (9)`, `Code (10)`, `Data (11)`.
- **Data Segments (`Section 11`)** hold initial linear-memory constants, encrypted targets, and S-boxes at explicit linear-memory offsets! Extract them directly before reading WASM stack code.
- **Shadow Stack Convention**: C/Rust/Go compiled to WASM keeps a **linear-memory stack pointer in `global[0]`** (typically `0x10000` downward) for arrays/structs/strings! Arguments may be pointers into linear memory rather than scalar `i32`/`i64` locals.

### 4.2 JavaScript Custom Opcode / DSL VMs (IIFE Switch Dispatchers)
Recognize JSVMP / custom JS virtual machines (500KB+ single-line IIFE with `<1%` null bytes, single-letter constant aliases `var E=15, l=10...`, loop `for(d[7]=entry; d[7]!==void 0;) { switch(d[7] & 31) { ... } }`, constant pool `C[9][idx]`):
1. Do NOT beautify and read 30,000 lines manually.
2. Write a 30-line regex/AST extractor in `re_python_solve` to dump:
   - Variable-to-constant alias table (`var X = <int>`).
   - Constant/string/function pool (`C[9]` or string array + rotation decoder).
   - Opcode bit-packing format (e.g. `op = insn & 31; subop = (insn >> 5) & 31; imm = insn >> 10`) and handler classification (`BRANCH`, `CALL`, `LOAD/STORE`, `ARITH`, `CMP`).
3. Instrument or emulate the bytecode trace around user-input consumption and final token/signature generation.
