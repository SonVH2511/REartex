---
name: re-packers-and-obfuscation
description: "Tactical router for packed, protected, and obfuscated binaries: triage gate, static/Unicorn unpacking with IAT rebuild, passive Stage-N staging, CFF/MBA/indirect-jump/VEH deobfuscation gates, and anti-analysis recognition."
---

# Packers, Unpacking, Deobfuscation & Anti-Analysis Playbook

When a binary is packed, virtualized, or heavily obfuscated, **static decompilation of the outer image only reverses the wrapper**. Follow this triage router and load **only** the matching reference file via `SkillReference(skill="re-packers-and-obfuscation", path="references/...")`.

> **Optional Local Toolkit Discovery**: Before writing a complex deobfuscator from scratch, check whether `ARTEX_DEOBF_DIR/INDEX.md` (or local `deobf-kits/INDEX.md`) is available and inspect any matching family kit.

---

## 1. Mandatory Packer & Container Triage Gate

Run `re_inspect_artifact` and `re_run_static_provider(provider="die")` **before** running whole-binary `ida`/`ghidra`:

| Observed Signal | Diagnosis | Immediate Next Step |
|---|---|---|
| Embedded runtime marker (`tauri`, `v8-embedded`, `electron`, `wails`, `pyinstaller`, `node-sea`, `.NET single-file`) | **Packaged runtime bundle** (most bytes are engine bulk) | Load `re-platforms-and-runtimes` (`references/webview-tauri-js.md` or `references/android-dotnet.md`) and extract embedded assets into `ARTEX_EXTRACT_DIR` before targeted native inspection |
| Section entropy `>= 7.2`, `VirtualSize >> SizeOfRawData`, or tiny IAT (`LoadLibrary` + `GetProcAddress` + `VirtualProtect`/`VirtualAlloc` only) | **Packed / encrypted image** | Mark raw IAT as `unreadable_packed` (never claim "no network/crypto APIs" from a packed IAT). Read `references/unpacking-and-iat.md` |
| High-entropy `.rsrc` (`RT_RCDATA`), `.data` blob, or EOF overlay; or dropper fetching remote Stage-N | **Multi-stage loader / remote stager** | Extract local encrypted blobs via `re_python_solve`; for remote Stage-N retrieval read `references/remote-stagers.md` (strictly zero execution) |
| Zero/minimal imports + `gs:[0x60]` / `fs:[0x30]` PEB walk | **Dynamic API hashing** | Read `references/unpacking-and-iat.md` (§3 API hashing) |
| Star-shaped `while(1) { switch(state) ... }`, deep bitwise/arithmetic MBA, computed `jmp reg`, rogue jumps, or `AddVectoredExceptionHandler` + intentional faults | **Control-flow / data / exception obfuscation** | Read `references/obfuscation-cff-mba-veh.md` |
| Anti-debug checks (`ptrace`, `IsDebuggerPresent`, `NtQueryInformationProcess`, `rdtsc`, `.text` CRC / `0xCC` scan) | **Anti-analysis traps** | Read `references/anti-debug.md` (check whether return values feed keys before NOPing!) |

---

## 2. Core Operating Gates (Always Active)

1. **Zero Host Execution**: Never run target binaries or auto-load fetched payloads into memory (`IEX`, `eval`, `exec`, `Assembly.Load`, `LoadLibrary`, `VirtualAlloc` + `CreateThread`). Unpack/emulate statically in `re_python_solve` (`unicorn`, `triton`, `capstone`, `pefile`, `lief`) and save outputs to `ARTEX_EXTRACT_DIR`.
2. **Complete Unpacked Reconstruction (No Broken-IAT Stopping)**: Do not stop at a raw decrypted `.text` dump when OEP, Import Directory/IAT, and packer-redirected API wrappers are statically recoverable (`references/unpacking-and-iat.md` §2C.1). Watch for premature stop traps when emulating packer entry stubs (e.g. a coarse stop-on-`.text` trigger hitting a `.text` code-cave trampoline before the stub finishes decrypting sections, relocating imports, or initializing CRT state) — verify the true OEP and decrypted code/IAT tables before dumping. Never fabricate unresolved API names — mark genuinely unrecoverable ranges explicitly as `partial_unpack`.
3. **Multi-Layer Obfuscation ROI Gate**: Standalone algebraic MBA simplifiers or repeated `kuna --deobfuscate` retries yield negative ROI when MBA is layered with CFF, opaque junk loops, and injected parameter noise. If automated deobfuscation times out or emits a `deobfuscation_bloat` warning, **stop retrying static simplification** and pivot immediately to bounded Unicorn/Triton concrete I/O slicing (emulate caller input to sink, reserve Z3 strictly for the surviving mathematical core).
4. **Mandatory Equivalence & Verify-After-Deobf Gate**:
   - Prove full bit-width equivalence in `z3`/`triton` for simplified expressions, or run concrete differential checks in `unicorn` (original vs patched across discriminating inputs) before trusting any cleanup.
   - Immediately after producing a deobfuscated/rebuilt child image or running `kuna --deobfuscate`, inspect 1–2 core functions via `re_get_symbol` (or Hex-Rays) to confirm pseudocode is neither truncated by false `__noreturn`/`JUMPOUT` nor bloated by unsimplified temps before relying on it or capturing PoCs.
   - **Never conflate behavioral comments on `JUMPOUT` stubs with recovered code**: renaming a `JUMPOUT(...)` stub or pasting an emulation summary comment into an IDB does **not** constitute code/CFG recovery. Single-path trace lifting/emulation proves only executed paths; full-function recovery requires multi-branch CFG/IR or decompiled C covering reachable branches and loops.
   - When `makefunc`/decompilation fails on raw stubs, trampolines, or anti-disassembly traps, capture authentic evidence with `re_capture_poc(mode="va_range", language="asm" | "cfg" | "cfg_overview" | "hexdump")` or `mode="symbol", language="asm" | "cfg" | "cfg_overview"`.

---

## 3. Human-Reviewable Deobfuscation Handoff Standard

Solving the task objective does **not** by itself make a deobfuscated workspace reviewable without chat history. Before closing a packed/obfuscated task:
1. **Separate raw vs derived**: preserve original artifacts untouched; distinguish provider output (`ida`/`kuna`/`llvm-objdump`) from analyst renames/comments and offline patches (recording exact patch counts, VA ranges, and `activity_id`).
2. **State exact recovery coverage (no inflated "High" ratings on unresolved stubs)**: explicitly report `full_cfg_recovered` (functions with clean decompiled C or multi-branch simplified IR covering all reachable branches) vs `trace_only_probed` (single-path emulation/lifting) vs `unresolved_stubs` (still `JUMPOUT`/dispatcher-bound), plus `partial_unpack` / `unverified` bounds for unresolved IAT slots, relocations, or indirect jumps. If a goal asks to recover readable code for protected routines and most protected routines remain `JUMPOUT` stubs, mark `Artifact quality` as `Partial` rather than `High`.
3. **Emit the compact 5-line closing handoff summary**: `Objective`, `Artifact quality`, `Human readability`, `Known limitations`, and `Evidence` refs.

---

## 4. Bundled References (Load On Demand via `SkillReference`)

- `references/unpacking-and-iat.md` — Standard & tampered UPX repair, Unicorn OEP unpacking, complete PE/IAT/wrapper reconstruction (§2C.1), and dynamic API hashing recovery.
- `references/remote-stagers.md` — Safe passive Stage-N fetching workflow (`network_policy="restricted"` vs `"offline"`, zero memory execution).
- `references/obfuscation-cff-mba-veh.md` — OLLVM/Polaris/Arkari CFF, bounded CFF emulation oracle, verified MBA identities, Triton/PyVEX/patching, indirect-jump CFF, anti-disassembly, and polymorphic VEH control-flow recovery.
- `references/anti-debug.md` — Anti-debug & self-integrity check recognition table and key-coupling traps.
