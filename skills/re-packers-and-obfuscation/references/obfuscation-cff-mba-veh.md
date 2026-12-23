# OLLVM, CFF, MBA, Indirect-Jump & Polymorphic VEH Deobfuscation

## 4.1 Modern Obfuscator Variants & Traps

- **Classic OLLVM (`fla` + `bcf` + `sub`)**: central `switch(state_var)` dispatcher; bogus branches guarded by algebraic tautologies (`x * (x + 1) % 2 == 0`, `y >= 10 || x*x >= 0`).
- **Pluto / Polaris (`Trap Angr` + Constant Encryption)**: plants input-dependent symbolic-execution bombs that hang `angr`/SMT. Never throw raw symbolic execution at flattened code; evaluate concrete constants via Unicorn first.
- **Indirect-Jump CFF (`br x8` / `jmp reg` via offset tables)**: computes `target = table[idx] + base` from a `.data`/`.rdata` table so IDA/Ghidra drops the switch CFG. Read table bytes directly via `re_read_bytes` (in static artifacts those slots hold initial constants).

## 4.2 Bounded Emulation as a CFF Oracle (Do Not Unflatten Blindly)

Control-flow flattening destroys visual readability, **not** execution speed:
1. Check whether the flattened routine simply builds a constant table/S-box or evaluates a small-domain pure function.
2. Map segments in `unicorn` (`re_python_solve`) at exact linked `VA`s, zero-fill `BSS`, apply required PIE relative relocations, align `RSP` (`(RSP - 8) % 16 == 0` at x86-64 `call` entry), push a sentinel return address (`0xDEAD0000`), and bound instruction count.
3. Never stub the actual check/crypto core, and never silently map zero pages on `UC_ERR_READ_UNMAPPED` without identifying the missing pointer/argument (blind zero pages divert execution into decoy/error branches).

## 4.3 Common MBA Algebraic Identities

### 4.3 Common MBA Algebraic Identities
```text
(x ^ y) + 2 * (x & y)          ==  x + y
(x | y) + (x & y)              ==  x + y
(x | y) - (x & y)              ==  x ^ y
(x + y) - 2 * (x & y)          ==  x ^ y
x + (~y) + 1                   ==  x - y
(x ^ (~y)) + 2 * (x & (~y)) + 1 ==  x - y
~(~x & ~y)                     ==  x | y
```
*(Note the `&` vs `|` trap: `(x ^ (~y)) + 2 * (x | y) + 1 == x + y`, **not** `x - y`.)*
Verify any suspected simplification `cand(x, y)` against obfuscated expression `obf(x, y)` at full bit-width in `z3`: `s.add(obf(x, y) != cand(x, y))` → `unsat` proves exact equivalence across all inputs.

## 4.4 Triton AST/MBA, PyVEX, Patching & Multi-Layer ROI Gate

Check `solver_env` before selecting an engine (native `python` or `wsl_python`):
- **Triton (`triton-library`)**: lift obfuscated bytes into `triton.TritonContext`, symbolize registers/inputs, taint state variables, slice only instructions reaching the output/dispatcher, and fold opaque predicates/dead stores/MBA via AST simplification + Z3 check.
- **PyVEX / Bounded `angr`**: use `pyvex.lift(raw_bytes, va, arch)` for architecture-neutral VEX IR lifting of flattened blocks or VM handlers; restrict `angr` strictly to concrete-seeded bounded slicing.
- **Verified Offline Patching (`capstone` + `keystone` + `lief`/`pefile`)**: assemble verified replacements, patch an **offline copy** written to `ARTEX_EXTRACT_DIR` (never mutating the original artifact), and re-index.
- **IDA Hex-Rays Goomba note**: Goomba (`cfg/goomba.cfg`) is disabled for auto-run by default (`MBA_RUN_AUTOMATICALLY = NO`); never assume IDA simplified MBA unless verified on the output.
- **Multi-Layer Obfuscation ROI Gate**: when MBA is combined with CFF, opaque junk loops, and injected parameter noise, standalone algebraic simplifiers and repeated `kuna --deobfuscate` retries rarely pay off. On `kuna` timeout or `deobfuscation_bloat`, immediately pivot to bounded Unicorn/Triton concrete I/O slicing from caller input to sink, reserving Z3 strictly for the surviving mathematical core.

## 4.5 Computed Indirect Jumps, Anti-Disassembly & Polymorphic VEH

Before writing a bespoke deobfuscator, inspect `ARTEX_DEOBF_DIR/INDEX.md` (if present) for a matching local kit.

- **Computed Indirect-Jump CFF (`jmp reg` via jump tables + base register)**:
  1. Identify base register, index/flag calculation (`setcc`, `cmovcc`, offset), and target table bytes.
  2. Resolve executable branch targets via bounded emulation or backward dataflow slicing (reject out-of-section / non-executable targets).
  3. **Prefer non-destructive recovery first** when `.text` self-hashing/CRC checks may exist: use Hex-Rays microcode hooks / xrefs, or pass resolved targets via `re_run_static_provider(provider="kuna", target_addresses="0x...", assertions=["jumptable 0x<jmp_va> 0x<t1> 0x<t2> ..."])`. Patch an offline copy in `ARTEX_EXTRACT_DIR` only when downstream analyzers require a cleaned binary, recording resolved/unresolved counts.
- **Anti-Disassembly, Rogue Jumps & Broken `makefunc`**:
  - Opaque `jcc` pairs (`jz/jnz` to the same target), forced-flag jumps (`clc; jnc`, `xor reg, reg; jz`), junk bytes after unconditional jumps, and self-overlapping instructions (`EB FF`) break IDA function creation and F5.
  - Clean the CFG (zero-patch microcode/xrefs first, or verified offline copy repair), and use `re_capture_poc(mode="va_range", language="asm" | "hexdump")` for raw stub evidence.
- **Polymorphic VEH Obfuscation (Exception-Driven Control Flow)**:
  - **Recognition**: `AddVectoredExceptionHandler` / `RtlAddVectoredExceptionHandler` paired with intentional hardware traps (`#BP`/`INT3`, `#DB`/`SINGLE_STEP` via Trap Flag manipulation, `#UD`, `#GP`/privileged instructions, or intentional low-address access violations) where linear disassembly breaks immediately after each fault because the VEH computes the next `EIP`/`RIP` from `ExceptionRecord->ExceptionAddress` and per-build deltas/keys.
  - **VEH Handler as Unicorn Oracle (Multi-Path BFS — Zero Host Execution)**:
    1. Do **not** hardcode static delta formulas from old writeups and do **not** rely on a single linear trace. Map the code region **RX-only** (`UC_PROT_READ|UC_PROT_EXEC`) in Unicorn with hardware debug registers zeroed, save/restore clean emulator context (`context_save`/`context_restore`) per basic block in a **multi-path worklist BFS**, ignore stray segment-register mutations, and pre-fill synthetic stack/context buffers with a valid writable dummy pointer so uninitialized dereferences do not trigger false access violations.
    2. Invoke the sample's **actual VEH handler** inside Unicorn on every trap to collect exact `(fault_va -> target_va)` edges; filter access-violation traps to match the handler's real address/access guard, record Trap-Flag setup/clear bounds for single-step traps, and guard far-jump / architecture-transition stubs (e.g. WoW64 transitions) so emulation stays inside valid image bounds.
    3. **Statically Verify Opaque State Slots**: never hardcode "always-zero context slots" across builds (newer builds reuse slots for live state). Prove statically across reachable code that a slot is never written non-zero before folding dead conditional jumps.
    4. **Inline String / Key Builder Emulation**: run builder/decryptor call triples inside Unicorn with the VEH oracle active to recover encrypted strings, URLs, and stage keys statically.
    5. **Offline Clean RX Wrapper vs Zero-Patch IDA Mode**: for self-contained multi-tool ingestion, wrap the cleaned offline copy with an **RX-only code section** at exact original VA and NOP/JMP-bridge solved traps; when binary bytes must remain 100% untouched (anti-CRC / `0xCC` self-check / live debugging), apply zero-patch IDA `IDP_Hooks` (`ev_ana_insn`/`ev_emu_insn`) + `Hexrays_Hooks.microcode` driven by the solved edge map.
    6. **`FUNC_NORET` Tail-Callee Trap**: never mark a returning tail-called helper (e.g. inline-data trampoline target) as `FUNC_NORET`, or Hex-Rays propagates `__noreturn` upward and silently truncates callers. Always verify 1–2 core decompiled functions immediately after cleanup.
