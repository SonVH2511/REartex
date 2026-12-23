# Static & Emulated Unpacking, IAT Reconstruction & Dynamic API Hashing

## 1. Standard & Tampered UPX

### Standard UPX
Call `re_run_static_provider(artifact_id=..., provider="upx")`. Inspect the returned `extracted_artifacts[0].artifact_id` and index that child artifact.

### Tampered / Modified UPX
Packers commonly break `upx -d` without changing compression by:
1. Replacing the 4-byte `UPX!` (`55 50 58 21`) magic in `l_info` and `PackHeader` near EOF with spoofed bytes.
2. Zeroing `p_filesize` / `p_blocksize` in ELF `p_info` (12 bytes right after `l_info`) or corrupting `e_shoff` / `e_shnum`.
3. Renaming sections (`UPX0`/`UPX1` -> arbitrary names — note `upx -d` checks `PackHeader` magic + `l_info`/`p_info`, not section names).

**Repair workflow (`re_python_solve`)**: scan near EOF/after `PT_LOAD` for `[4B spoofed magic][ver: 0x0b..0x12][fmt: 0x01..0x89][method: 0x02..0x10][level: 0x01..0x0a]`, restore `UPX!` at both `l_info` and `PackHeader` (plus `p_filesize`/`p_blocksize` if zeroed), write the repaired copy into `ARTEX_EXTRACT_DIR`, and run `re_run_static_provider(provider="upx")` on that child artifact.

---

## 2. Custom Packer / Self-Decrypting Stub via Unicorn

When a stub decrypts `.text` in-place (SMC) or unpacks into a target section and jumps to **OEP**:
1. Disassemble the entry stub (`llvm-objdump` or `capstone`) to identify entry `VA`, mapped segment ranges, stack usage, and the tail transition to OEP (cross-section `jmp reg`/`jmp rel32`, `push oep; ret`, or `popad; jmp oep`).
2. Map headers and sections at exact linked `VA`s inside `unicorn` (`re_python_solve`), allocate a synthetic stack, install a `UC_HOOK_CODE` stop condition when `PC` enters the unpacked target section (`count <= 5_000_000`), and dump decrypted memory into `ARTEX_EXTRACT_DIR`.

---

## 2C.1 Complete Unpacked Image Reconstruction (IAT Rebuild + De-Wrapping)

**Do NOT stop at decrypted `.text` bytes + OEP** with a wiped `.idata` and raw `call qword ptr [0x...]` slots when static recovery is feasible. Complete reconstruction requires four steps (**zero guessing / zero fabrication**):

1. **Recover Full `IAT_slot -> DLL!FuncName` Mapping Statically**:
   - Continue Unicorn emulation through the packer's import-resolution pass up to OEP, hooking `LoadLibraryA/W`, `LoadLibraryExA/W`, `GetModuleHandleA/W`, `GetProcAddress`, `LdrGetProcedureAddress`, and PEB/Export-Directory walks (serving lightweight synthetic/real export stubs in Unicorn memory) to log every `(iat_slot_va, dll_name, api_name_or_ordinal)`.
   - Alternatively, parse/decrypt the packer's embedded import descriptor or API-hash table directly in Python (§3).
2. **De-Wrap & Patch Redirected Packer API Wrappers**:
   - Commercial protectors (Themida/WinLicense, VMProtect, Enigma, ASProtect) often redirect IAT slots or `.text` `call/jmp [iat]` sites through obfuscated wrapper stubs.
   - Trace each wrapper statically or via bounded Unicorn emulation to confirm its exact underlying `(DLL, API)` target, restore the real IAT slot, and patch verified redirected `call`/`jmp` sites cleanly back to the rebuilt IAT entry (`FF 15 <rel32>` / `FF 25 <rel32>`) so decompilers display real API names.
   - **Strict Zero-Fabrication & Audit Rule**: patch ONLY verified call sites/IAT entries. Record a concise patch summary (`original -> patched`, count, VA range, `activity_id`) in a Fact/Annotation and explicitly list any unresolved or virtualized stubs.
3. **Rebuild Clean PE Headers & Import Tables**:
   - Write valid `IMAGE_IMPORT_DESCRIPTOR[]`, `OriginalFirstThunk` (ILT), `FirstThunk` (IAT), `IMAGE_IMPORT_BY_NAME[]`, and DLL names (reusing wiped `.idata` slack space or appending an aligned `.idata2` section).
   - Set `AddressOfEntryPoint = OEP_RVA`, populate `DataDirectory[IMPORT]` and `DataDirectory[IAT]` (preserving valid `EXCEPTION`/`.pdata`, `RESOURCE`, `TLS`), fix section `PointerToRawData`/`SizeOfRawData`/`VirtualSize` and `SizeOfImage`, and ensure executable code sections have clean RX flags (not RWX unless required).
4. **Verify, Register & Index the Rebuilt Child Artifact**:
   - Verify with `pefile` (`Imports > 0`, valid OEP, clean section mapping).
   - Save into `ARTEX_EXTRACT_DIR` (or upload via `POST /api/re/artifacts/upload?task_id=<id>&role=extracted&parent_artifact_id=<packed_aid>&provenance=static_unpack`), run a static analyzer (`ida`/`ghidra`/`rizin`/`llvm-objdump`), and confirm clean `API / Import` (`__imp_*`) symbols and intact decompilation before capturing PoCs.
   - *Honest partial-unpack boundary*: if specific imports or VM-wrapped APIs cannot be resolved statically, explicitly mark the artifact/fact `partial_unpack` naming the unresolved VA range.

---

## 3. Dynamic API Resolution & API Hashing Recovery

When imports are near-empty yet code walks `gs:[0x60]` (x64 PEB) or `fs:[0x30]` (x86 PEB):
- **PEB Traversal Signature**:
  - x64: `gs:[0x60]` -> `[+0x18]` (`PEB_LDR_DATA`) -> `[+0x20]` (`InMemoryOrderModuleList`) -> `[+0x20]` (`DllBase`) -> `e_lfanew` (`+0x3C`) -> Export Directory (`+0x88` PE64, `+0x78` PE32).
  - x86: `fs:[0x30]` -> `[+0x0C]` -> `[+0x14]` -> `[+0x10]`.
- **Common Hash Families**:
  - **ROR13**: `ror reg, 0x0d` (`c1 c8 0d` / `c1 cf 0d`), e.g. `0x0726774C` (`LoadLibraryA`), `0xE553A458` (`VirtualAlloc`).
  - **CRC32**: `0xEDB88320` (reflected) or hardware `crc32` (`f2 0f 38 f0`).
  - **FNV-1a 32/64**: `0x811C9DC5 * 0x01000193` (32-bit) or `0xCBF29CE484222325 * 0x100000001B3` (64-bit).
  - **djb2 / sdbm**: init `5381` (`0x1505`) with `h * 33 + c` (often XORed with a per-build constant), or `h * 65599 + c`.
- **Resolution Rule**: implement the exact hash routine in `re_python_solve`, hash export names from standard Windows DLLs (`kernel32.dll`, `ntdll.dll`, `advapi32.dll`, `ws2_32.dll`, `wininet.dll`, `winhttp.dll`, `user32.dll`, `bcrypt.dll` via `pefile` on `System32`/`SysWOW64`), and persist resolved mappings via `re_annotate`.
