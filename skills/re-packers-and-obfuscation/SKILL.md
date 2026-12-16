---
name: re-packers-and-obfuscation
description: "Tactical playbook for packed, protected, and obfuscated binaries: DIE/entropy triage, UPX & tampered-UPX repair, complete static/Unicorn unpacking with IAT rebuild and packer API-wrapper de-redirection, API-hash resolution, OLLVM/Hikari/Polaris/CFF/MBA handling, and Windows/Linux anti-analysis."
---

# Packers, Unpacking, Deobfuscation & Anti-Analysis Playbook

When a binary is packed, virtualized, or heavily obfuscated, **static decompilation of the outer binary only reverses the packer stub**. Follow this strict triage-to-unpacking ladder before analyzing business/challenge logic.

---

## 1. Mandatory Packer & Container Triage Gate

Run `re_inspect_artifact` and `re_run_static_provider(provider="die")` **before** running IDA (`provider="ida"`) on any native executable:

| Indicator Observed | Diagnosis | Immediate Action |
|---|---|---|
| Embedded runtime marker (`tauri`, `v8-embedded`, `electron`, `wails`, `pyinstaller`, `node-sea`, `bun-standalone`, `deno-standalone`, `.NET single-file`) | **Packaged runtime / WebView bundle** (most of the binary is engine/runtime!) | **STOP blind native reversing.** Load `re-platforms-and-runtimes` to extract embedded assets/bytecode (e.g. Tauri raw-Brotli table, ASAR, PYZ) via `re_python_solve` into `ARTEX_EXTRACT_DIR`, then inspect any native bridge/callback VAs with targeted `provider="ida", target_addresses="0x..."` |
| Section entropy `>= 7.2`, `VirtualSize >> SizeOfRawData` on first section (`UPX0`), or tiny IAT (`LoadLibraryA` + `GetProcAddress` + `VirtualProtect`/`VirtualAlloc` only) | **Packed / compressed / encrypted image** | Execute the **Unpacking Ladder (§2)** first; mark raw IAT as `unreadable_packed` (never claim "binary has no network/crypto APIs" from a packed IAT!) |
| `.rsrc` resource (`RT_RCDATA`), `.data` blob, or EOF **Overlay** (`file_size > max(PointerToRawData + SizeOfRawData)`) with high entropy | **Dropper / Stage-2 loader / encrypted resource** | Locate `FindResource`/`LoadResource`/`LockResource` or EOF `SetFilePointer` xrefs, identify decryption key/loop, and extract decrypted stage via `re_python_solve` |
| Giant `while(1) { switch(state) { ... } }` star-shaped CFG with 50+ blocks | **OLLVM / Hikari / Polaris / Tigress Control-Flow Flattening (`fla`)** | Do **not** manually rename 100 blocks; apply **CFF Bounded Oracle vs Deobfuscation (§4)** |
| Complex bitwise/arithmetic expressions like `(x ^ y) + 2*(x & y)` or `(x | y) - (x & y)` | **Mixed Boolean-Arithmetic (`MBA` / `sub`)** | Simplify algebraically, probe concrete I/O via Unicorn, or check equivalence with Z3 `BitVec` |

---

## 2. Static & Emulated Unpacking Ladder (Zero Host Execution)

ARTEX never executes unknown binaries directly on the host OS. Instead, unpack safely into `ARTEX_EXTRACT_DIR` (which automatically registers the unpacked file as a new read-only task artifact!):

### Step 2A: Standard UPX
Call `re_run_static_provider(artifact_id=..., provider="upx")`. On success, inspect the returned `extracted_artifacts[0].artifact_id` and run `ida` (or `ida` with `target_addresses` if `> 5 MiB`) / `rizin` on that child artifact.

### Step 2B: Tampered / Modified UPX (Classic CTF & Malware Trick)
Authors break `upx -d` without changing compression by:
1. Replacing the 4-byte magic `UPX!` (`55 50 58 21`) with custom bytes (e.g. `CTF!`, `00 00 00 00`, `FUCK`) in headers and `PackHeader` near EOF.
2. Renaming sections (`UPX0`/`UPX1` -> `.text`/`.data` or random 4 chars — note: `upx -d` actually checks `PackHeader` magic, `l_info` (`l_magic`), and `p_info` (`p_filesize`, `p_blocksize`), not just section names!).
3. Zeroing `p_filesize` / `p_blocksize` in the ELF `p_info` struct (12 bytes right after `l_info` `UPX!`), or corrupting ELF `e_shoff` / `e_shnum` (Linux kernel ignores section headers when `PT_LOAD` is valid, but tools choke!).

**`re_python_solve` Tampered-UPX Header Inspection & Repair Pattern**:
```python
import os, re, struct

path = os.environ["ARTEX_ARTIFACT_PATH"]
out_dir = os.environ["ARTEX_EXTRACT_DIR"]
data = bytearray(open(path, "rb").read())

# Scan for UPX PackHeader pattern near EOF or after PT_LOAD: [magic:4][ver:1][format:1][method:1][level:1]
# Common UPX versions: 0x0d..0x0f (13..15), format: 9(ELF64)/12(LinuxELF64)/132(Win64)/3(Win32), method: 2..15 (NRV2B/2D/2E/LZMA)
for m in re.finditer(rb"(.{4})([\x0b-\x12])([\x01-\x89])([\x02-\x10])([\x01-\x0a])", bytes(data)):
    off = m.start()
    magic, ver, fmt, method, lvl = m.groups()
    if magic != b"UPX!":
        print(f"Candidate tampered PackHeader at {off:#x}: magic={magic!r} ver={ver[0]} fmt={fmt[0]} method={method[0]}")
```
Once the 4-byte spoofed tag is confirmed at both `l_info` and `PackHeader` (and `p_filesize`/`p_blocksize` restored to unpacked size if zeroed), write the repaired copy to `os.path.join(out_dir, "repaired_upx.bin")` -> then run `re_run_static_provider(provider="upx")` on the new child artifact!

### Step 2C: Custom Packer / Self-Decrypting Stub / Shellcode Emulation via Unicorn
When a stub decrypts `.text` in-place (SMC) or unpacks into a second section (`VirtualSection`) and jumps to **OEP (Original Entry Point)**:
1. Disassemble the entry stub (`re_read_bytes` + `capstone` or `llvm-objdump`) to find:
   - Entry `VA`, mapped segment ranges (`VA`, `VirtualSize`, `FileOffset`, `RawSize`), and stack usage.
   - The **tail transition to OEP**: cross-section `jmp reg` / `jmp rel32` into the target section, `ret` after `push oep`, or `popad; jmp oep`.
2. Emulate **only the unpacking loop** in `re_python_solve` using `unicorn`, catch execution entering the target address range (`UC_HOOK_CODE` when `target_start <= address < target_end`), and dump the decrypted memory to `ARTEX_EXTRACT_DIR`:

```python
import os, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_ALL

pe_path = os.environ["ARTEX_ARTIFACT_PATH"]
out_dir = os.environ["ARTEX_EXTRACT_DIR"]
raw = open(pe_path, "rb").read()
pe = pefile.PE(data=raw, fast_load=True)

base = pe.OPTIONAL_HEADER.ImageBase
ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
img_size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(base, img_size, UC_PROT_ALL)
mu.mem_write(base, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
for s in pe.sections:
    if s.SizeOfRawData > 0:
        mu.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData : s.PointerToRawData + s.SizeOfRawData])

STACK_BASE, STACK_SIZE = 0x7FFF0000, 0x40000
mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
mu.reg_write(35, STACK_BASE + STACK_SIZE - 0x1000)  # UC_X86_REG_RSP = 35

# Stop as soon as RIP lands inside the unpacked target section (e.g. section 0)
sec0_lo = base + pe.sections[0].VirtualAddress
sec0_hi = sec0_lo + max(pe.sections[0].Misc_VirtualSize, pe.sections[0].SizeOfRawData)

def on_code(uc, address, size, _):
    if sec0_lo <= address < sec0_hi:
        print(f"Reached OEP candidate at {address:#x} (RVA {address - base:#x})")
        uc.emu_stop()

mu.hook_add(UC_HOOK_CODE, on_code)
mu.emu_start(ep, base + img_size, count=5_000_000)

dumped = bytes(mu.mem_read(sec0_lo, sec0_hi - sec0_lo))
open(os.path.join(out_dir, "unpacked_sec0.bin"), "wb").write(dumped)
```

### Step 2C.1: Complete Unpacked Image Reconstruction (IAT Rebuild + De-Wrapping Redirected Calls)

**Do NOT stop at decrypted `.text` sections + OEP ("barely readable bytes") or loose `.bin` dumps.** A half-unpacked binary with wiped `.idata`, zeroed `DataDirectory[IMPORT]/[IAT]`, and raw `call qword ptr [0x140063BD8]` calls breaks handoff continuity (forcing the next analyst or session to redo unpacking from scratch), hides `API / Import` nodes in Call Map, and produces messy, unusable code PoCs (`((__int64(*)())qword_...)()` instead of `VirtualAlloc(...)` / `CreateProcessW(...)`) in malware reports.

Treat static unpacking of a packed PE/ELF as complete **only after** finishing all four steps below (whenever statically recoverable — **zero guessing / zero fabrication**):

1. **Recover Full `IAT_slot -> DLL!FuncName` Mapping Statically**:
   - Continue Unicorn emulation (`re_python_solve`) through the packer's import-resolution pass up to OEP, hooking `LoadLibraryA/W`, `LoadLibraryExA/W`, `GetModuleHandleA/W`, `GetProcAddress`, `LdrGetProcedureAddress`, and PEB/Export-Directory walks (serving lightweight synthetic/real export stubs in Unicorn memory) to log every resolved `(iat_slot_va, dll_name, api_name_or_ordinal)`.
   - Alternatively, decrypt/parse the packer's embedded import descriptor or API-hash table directly in pure Python (§3).
2. **De-Wrap & Patch Packer API Wrappers / Redirected Indirect Calls (Patch Freely — Never Fabricate!)**:
   - Commercial protectors (Themida/WinLicense, VMProtect, Enigma, ASProtect) routinely **redirect API calls**: instead of storing real API pointers directly in the IAT (or calling IAT directly), they fill IAT slots with pointers into **packer-owned wrapper stubs / obfuscated trampolines**, or rewrite `.text` `call [iat]` / `jmp [iat]` sites into `call/jmp packer_wrapper` or indirect calls/jumps through wrapper tables.
   - **Clean-image patching is explicitly encouraged**: trace each wrapper stub statically or via bounded Unicorn emulation to confirm its exact underlying `(DLL, API)` target, restore the real IAT slot, and **patch redirected `call`/`jmp` sites or wrapper thunks cleanly back to the true IAT slots** (e.g., restoring `FF 15 <rel32>` / `FF 25 <rel32>` to the rebuilt IAT entry) so IDA/Hex-Rays decompiles direct API names cleanly.
   - **Strict Zero-Fabrication & Audit Rule**: ONLY patch call sites and IAT entries whose target API is **verified by tracing the resolver/wrapper**. Never guess API names to make code look pretty. Record a concise patch summary (`original -> patched`, count, VA range, `activity_id`) in a Fact/Annotation so every byte change stays 100% auditable; explicitly list any genuinely unresolved or virtualized stubs.
3. **Rebuild Clean PE Headers & Import Tables**:
   - Rewrite valid `IMAGE_IMPORT_DESCRIPTOR[]`, `OriginalFirstThunk` (ILT), `FirstThunk` (IAT), `IMAGE_IMPORT_BY_NAME[]`, and DLL name strings — reusing wiped original `.idata` slack space when it fits cleanly or appending a dedicated aligned `.idata2` section.
   - Set `AddressOfEntryPoint = OEP_RVA`, populate `DataDirectory[IMPORT]` and `DataDirectory[IAT]` (preserving valid `EXCEPTION`/`.pdata`, `RESOURCE`, `TLS`), fix section `PointerToRawData`/`SizeOfRawData`/`VirtualSize` and `SizeOfImage`.
4. **Verify, Register & Index the Rebuilt Child Artifact**:
   - Verify with `pefile` before uploading: `Imports > 0`, valid OEP, clean section mapping.
   - Register the rebuilt `.exe`/`.dll`/`.elf` as a child artifact of the packed binary — either by writing it into `ARTEX_EXTRACT_DIR` inside `/re/solve` or uploading via `POST /api/re/artifacts/upload?task_id=<id>&role=extracted&parent_artifact_id=<packed_aid>&provenance=static_unpack`.
   - Run an integrated static analyzer (`ida` / `ghidra` / `rizin` / `llvm-objdump`) — or import symbols **with caller->callee `xrefs[]`, `size`, and `disasm`** — on that unpacked child artifact, and confirm IDA resolves real `API / Import` (`__imp_*`) symbols and clean pseudocode **before** capturing any malware report PoCs.
   - *Honest partial-unpack boundary*: If a binary's import table or specific VM-wrapped APIs truly cannot be resolved statically (e.g., missing external runtime key), explicitly mark the artifact/fact as `partial_unpack` naming the unresolved IAT VA range rather than claiming a complete unpack.

### Step 2D: Remote Stagers & Droppers — Safe Passive Stage-N Re-Implementation (NEVER Execute the Dropper!)
When static analysis of a dropper/stager (`.apk`, `.exe`, `.dll`, `.js`, `.ps1`, `.vbs`, `.hta`, Office macro, or shellcode) reveals that **Stage-N is fetched from a remote staging server** (HTTP/HTTPS, WebSocket, raw TCP, DNS, Telegram, cloud storage) and then decrypted, unzipped, or reflectively loaded into memory:

- **ABSOLUTE RULE — NEVER EXECUTE THE DROPPER OR FETCHED PAYLOAD**:
  - Running the malware dropper directly (or calling `IEX`, `eval`, `exec`, `Assembly.Load`, `InMemoryDexClassLoader`, `LoadLibrary`, `VirtualAlloc` + `CreateThread`) lets the malware **auto-load Stage-N straight into memory**, deploy persistence, evade inspection, or compromise the analyst host.
  - Instead, **reverse-engineer the staging protocol 100% statically first**, then **write your own clean, passive, non-executing Python fetcher script** that replays ONLY the read-only download/decrypt steps and writes raw Stage-N bytes directly to disk inside `os.environ["ARTEX_EXTRACT_DIR"]` (auto-ingested into REartex's read-only encrypted-at-rest `ARTXQB01` Quarantine Vault).

- **5-Step Safe Passive Stage-Fetching Workflow**:
  1. **Reverse Exact Staging Spec Statically**: Recover URLs/IPs/ports, HTTP methods, required headers (`User-Agent`, `Cookie`, `Referer`, auth tokens), multi-step handshake sequence (e.g., `/prepare?uid=...` -> `/status/<id>` -> `/fetch?request_id=...`), archive password (e.g. Zip4j/7z), and decryption/decompression routine (XOR/RC4/AES/HMAC/gzip/zlib).
  2. **Check `network_policy` Gate**:
     - If `network_policy == "restricted"` (authorized passive stage retrieval): execute your clean passive Python fetcher via `re_python_solve` (honoring `HTTP_PROXY`/`HTTPS_PROXY` if configured, timeout `<= 30s`, max body `<= 50 MiB`, using only hardcoded/synthetic parameters from the dropper — NEVER exfiltrating real host info or invoking destructive/alerting endpoints).
     - If `network_policy == "offline"` (default strict airgap): do **NOT** send external network requests; write and record the exact reproducible passive Python fetcher script + protocol specification in a Fact/Annotation for operator authorization, and state the external stage boundary clearly.
  3. **Quarantine Raw + Decrypted Bytes Straight to `ARTEX_EXTRACT_DIR` (Zero Memory Execution)**:
     - Save both the raw downloaded response (e.g., `stage3_raw.zip`) and any statically decrypted/extracted child payload (e.g., `stage3_payload.apk` / `stage3_payload.dll` / `stage3_payload.dex`) into `os.environ["ARTEX_EXTRACT_DIR"]` using pure file I/O + pure Python crypto (`pycryptodome`, `zipfile`/`pyzipper`, `zlib`).
     - **NEVER** `eval()`, `exec()`, `import`, `ctypes.CDLL`, or spawn processes on fetched bytes.
  4. **Verify & Recurse Statically**: Hash the retrieved stage (`MD5`/`SHA-1`/`SHA-256`), verify magic headers (`PK\x03\x04`, `MZ`, `dex\n`, `\x7fELF`), record provenance (HTTP status, defanged URL, response size, fetch timestamp), and immediately run REartex static providers (`re_inspect_artifact`, `ida` / `jadx` / `dnspy`) on the newly ingested child artifact.
  5. **Handle Dead / Gated C2 Honestly**: If the staging server returns 404/403/timeout/geofence decoy bytes, record the exact HTTP status and response hash as verified evidence rather than guessing Stage-N behavior.

```python
# Minimal safe passive Stage-N fetcher pattern (network_policy="restricted" ONLY, ZERO execution!)
import hashlib, os, urllib.request

out_dir = os.environ["ARTEX_EXTRACT_DIR"]
req = urllib.request.Request(
    "http://<reversed-host>:<port>/<path>",
    headers={"User-Agent": "<reversed-ua>"},
    method="GET",
)
with urllib.request.urlopen(req, timeout=20) as resp:
    raw = resp.read(50 * 1024 * 1024)  # bounded read, NEVER executed or loaded into memory
    print("HTTP:", resp.status, "bytes:", len(raw), "sha256:", hashlib.sha256(raw).hexdigest())

open(os.path.join(out_dir, "stage_next_raw.bin"), "wb").write(raw)
# Statically decrypt/unzip `raw` in pure Python -> write unpacked binary to out_dir for static RE!
```

---

## 3. Dynamic API Resolution & API Hashing Recovery

When `re_inspect_artifact` shows almost zero imports (`kernel32.dll` only or zero imports) yet the code walks `gs:[0x60]` (x64 PEB) or `fs:[0x30]` (x86 PEB):
- **PEB Traversal Signature**:
  - x64: `mov rax, gs:[0x60]` -> `[rax + 0x18]` (`PEB_LDR_DATA`) -> `[rcx + 0x20]` (`InMemoryOrderModuleList`) -> `[rdx + 0x20]` (`DllBase`) -> parses `e_lfanew` (`+0x3C`) and Export Directory (`+0x88` on PE64, `+0x78` on PE32).
  - x86: `mov eax, fs:[0x30]` -> `[eax + 0x0C]` -> `[ecx + 0x14]` -> `[edx + 0x10]`.
- **Common API Hash Constants**:
  - **ROR13** (Metasploit / Cobalt Strike / classic shellcode): `ror reg, 0x0d` (`c1 c8 0d` / `c1 cf 0d`), e.g. `0x0726774C` (`LoadLibraryA`), `0xE553A458` (`VirtualAlloc`).
  - **CRC32**: `0xEDB88320` (reflected) or hardware `crc32` instruction (`f2 0f 38 f0`).
  - **FNV-1a 32/64**: basis `0x811C9DC5` * prime `0x01000193` (or 64-bit `0xCBF29CE484222325` * `0x100000001B3`).
  - **djb2 / sdbm**: init `5381` (`0x1505`) with `(h << 5) + h + c` (`imul 33`), or `h * 65599 + c`.
- **Resolution Rule**: Implement the exact 10-line hash function in `re_python_solve`, hash export names from standard Windows DLLs (`C:\Windows\System32\kernel32.dll`, `ntdll.dll`, `advapi32.dll`, `ws2_32.dll`, `wininet.dll`, `winhttp.dll`, `user32.dll`, `bcrypt.dll` via `pefile`), and persist resolved mappings with `re_annotate`!

---

## 4. OLLVM, Hikari, Polaris, CFF & MBA Strategy

### 4.1 Modern Obfuscator Variants & Traps
- **Classic OLLVM (`fla` + `bcf` + `sub`)**: single `switch(state_var)` dispatcher; bogus branches guarded by `x * (x + 1) % 2 == 0` or `y >= 10 || x*x >= 0`.
- **Pluto / Polaris (`Trap Angr` + Constant Encryption)**: deliberately inserts symbolic-execution bombs (input-dependent tight loops) that hang `angr`/SMT! **Never throw raw symbolic execution at flattened code**; evaluate concrete constants via Unicorn first.
- **Goron / Arkari Indirect Jumps (`br x8` / `jmp rax` via global offset table)**: computes `target = jump_table[idx] + offset` from a writable `.data` table so IDA/Ghidra refuses to build a switch CFG. Read the `.data` jump table bytes directly via `re_read_bytes` — in static artifacts those slots hold the initial unmutated constants!

### 4.2 Bounded Emulation as a CFF Oracle (Do Not Unflatten Blindly!)
Control-flow flattening destroys visual readability, **not** execution speed:
1. Check if the flattened routine merely builds a key/S-box or evaluates a small-domain pure function.
2. Map segments in Unicorn (`re_python_solve`) at exact linked `VA`s, zero-fill `BSS` (`VirtualSize - RawSize`), resolve any required PIE `R_X86_64_RELATIVE` relocations (`*reloc_va = base + addend`), set 16-byte aligned `RSP` (`(RSP - 8) % 16 == 0` at `call` entry on x86-64 ABI!), push a sentinel return address `0xDEAD0000`, and stop at `0xDEAD0000` with an explicit instruction limit.
3. **Never stub the actual check/crypto core**, and **never silently map zero pages on `UC_ERR_READ_UNMAPPED`** without checking what global pointer or argument was missing — blind zero pages steer execution down error/decoy branches!

### 4.3 Common MBA Algebraic Identities (Spot & Collapse)
```text
(x ^ y) + 2 * (x & y)          ==  x + y
(x | y) + (x & y)              ==  x + y
(x | y) - (x & y)              ==  x ^ y
(x + y) - 2 * (x & y)          ==  x ^ y
x + (~y) + 1                   ==  x - y
(x ^ (~y)) + 2 * (x & (~y)) + 1 ==  x - y
~(~x & ~y)                     ==  x | y
```
*(Note the `&` vs `|` trap: `(x ^ (~y)) + 2 * (x | y) + 1 == x + y`, **NOT** `x - y`!)*
To verify ANY suspected 64-bit MBA simplification `cand(x, y)` against messy decompiler expression `obf(x, y)`, run a 5-line Z3 equivalence proof in `re_python_solve`: `s.add(obf(x, y) != cand(x, y))` — `unsat` proves exact 64-bit equivalence across all `2^128` inputs!

---

## 5. Anti-Debug & Anti-Analysis Static Recognition (A–T Quick Table)

Always check whether anti-debug return values **feed into the decryption key** (a super common CTF trap: `key ^= ptrace(...)` expects `-1` or `0`! Simply NOPing the check corrupts the key!):

| Pattern in Disassembly / Imports | Expected Clean-Run Value (No Debugger) | CTF Trap Warning |
|---|---|---|
| `ptrace(PTRACE_TRACEME, 0, 0, 0)` (Linux syscall `101`) | Returns `0` on first call; `-1` if already traced! **Wait**: if binary calls `PTRACE_TRACEME` *twice*, 1st returns `0` and 2nd legitimately returns `-1`! | Check whether return value (`0` vs `-1`) is added/XORed into key state! |
| `/proc/self/status` -> `TracerPid:` | `0` | Also check `/proc/self/maps` scans for `"frida"`, `"valgrind"` |
| `IsDebuggerPresent()` / `PEB + 0x02` (`BeingDebugged`) | `0` | Often paired with `PEB + 0xBC` (x64) / `+0x68` (x86) `NtGlobalFlag` (`0` clean vs `0x70` debugged) |
| `NtQueryInformationProcess` | `ProcessDebugPort (7)` -> `0`; `ProcessDebugObjectHandle (0x1E)` -> `STATUS_PORT_NOT_SET (0xC0000353)`; `ProcessDebugFlags (0x1F)` -> `1` (`NoDebugInherit`!) | Note `0x1F` returns **`1`** when NOT debugged — setting `0` triggers anti-debug! |
| `rdtsc` / `QueryPerformanceCounter` / `clock_gettime` | Small positive delta `< threshold` | Sometimes low bits of `rdtsc` seed a decoy branch while deterministic path bypasses it |
| Code CRC / `.text` self-check (`0xCC` INT3 scan) | Checksum over **unmodified disk `.text` bytes** | Software breakpoints (`0xCC`) mutate `.text` and silently poison the derived AES/RC4 key! Static `re_read_bytes` always gives clean unmodified bytes |
