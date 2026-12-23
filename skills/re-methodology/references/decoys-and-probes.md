# Decoy Architectures, First-Probe Triage & Sample Inference Bounds

## 1. Five Classic Decoy Architectures

1. **Pre-`main` / Post-`main` State Replacement**:
   - **PE**: `IMAGE_DIRECTORY_ENTRY_TLS` callbacks and `.CRT$XI*` / `.CRT$XC*` initializers run before `main`/`WinMain` and often mutate global tables, XOR keys, or function pointers.
   - **ELF / Mach-O**: `.preinit_array`, `.init_array`, `__mod_init_func` run before `main`; `.fini_array`, `__cxa_atexit`, and C++ global destructors (`~Checker()`) run **after `main` returns `0`**.
2. **Host-Replaced Runtime Callbacks (JS / Python / Lua / WebView / V8)**:
   - Running extracted scripts with stock built-ins (`Math.min`, `String.prototype.replaceAll`, custom imports) often hits a decoy path because the native host replaced built-ins before script load.
   - When method-name string xrefs only hit a giant runtime table, scan user setup code for repeated callback registrations (`lea reg, [handler_va]; call register_fn`).
3. **Sequential Multi-Target / Fake-Success Gates**:
   - Early failures may jump to fake `"Success!"` banners or corrupt key state silently (`flag_ok &= check_stage_k()`), or an early stage yields a plausible string matching only 1 of N downstream checks. Always trace forward from your candidate to its final consumer.
4. **Exception-Driven Real Control Flow (VEH / SEH / Signal Handlers)**:
   - Deliberate `int3`, `ud2`, `*NULL = 0`, or `div 0` where visible linear instructions after the trap are dead decoy bytes, while the real state transition runs inside `AddVectoredExceptionHandler`, `SetUnhandledExceptionFilter`, or `sigaction`.
5. **Decoy Imports / Unused Crypto Constants**:
   - Statically linked OpenSSL/AES S-boxes with zero reachable xrefs while real encryption uses a tiny custom cipher. Always verify live xrefs from entry before trusting an S-box.

---

## 2. First-Probe Decision Table (When Stuck at Triage)

| Situation | Immediate Low-Assumption Probe |
|---|---|
| Only a binary + target string (`"Wrong"`, `"flag{"`, UI label) | Search ASCII & `utf16le=true` via `re_search_strings` → `re_list_xrefs`. If zero direct xrefs: check relative offset tables (`base_va + offset[i]`), stack strings, or constructor-decrypted `.rdata`/`.rodata` blobs |
| Found checker, but every test input fails immediately | Construct two valid-length inputs differing in **1 byte** while keeping outer framing (magic/length/prefix/CRC) valid. Find the earliest branch where they diverge or both reject; solve outer framing before inner math |
| Have function VA, but decompilation is huge or messy | Apply Caller-Demand scoping (`SKILL.md` §3): check caller inputs/consumed outputs and probe via bounded Unicorn in `re_python_solve` |
| Two builds or two consecutive calls behave differently | Diff exact bytes at the three pipeline seams: **`parse -> compute -> serialize`**. If call #2 differs from standalone call #2, diff global/heap memory written by call #1 to isolate persistent state |

---

## 3. What a Sample Can Establish

Read each row as a hypothesis about a fixed function and domain. Keep three claims strictly separate: (a) a sample fits a model, (b) a candidate satisfies the original comparison, (c) a global claim holds across the full domain (requires algebraic derivation or exhaustive check).

| Observation | Hypothesis | Prediction | What Refutes It |
|---|---|---|---|
| Changing 1 input byte changes 1 output position | Output depends only on that input byte | Value stays fixed when that byte is held constant and all others vary | Any differing output value or position |
| A change affects only a suffix | Output prefix depends only on input prefix | Equal input prefixes produce equal output prefixes from the same start state (enables sequential prefix search + full replay) | One differing prefix |
| Sampled pairs satisfy `D(a ^ b) == D(a) ^ D(b)` for `D(x) = F(x) ^ F(0)` | `F` may be affine over `GF(2)` | Holds for every pair on the bit-vector space | One valid counterexample refutes global affineness (see `re-solvers-and-crypto` §3) |
| Arithmetic and bitwise ops touch the same output | Two inputs may collide at an intermediate step | Both predict the same retained observation | A second observation separating them resolves that pair only |
| Multiple explanations fit an observed sequence | Next value depends on history | Varying history with current input fixed changes the prediction under one explanation | Report ambiguity if every available observation agrees |
