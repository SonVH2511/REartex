---
name: re-vuln-audit
description: "Playbook for static binary vulnerability auditing (user-space C/C++, network/file parsers, Windows .sys & Linux .ko kernel drivers, JNI) with sink-to-source dataflow checks, 5-axis adversarial falsification, and evidence-bound reporting."
---

# Binary Vulnerability Auditing & Defensive Reporting Playbook

Auditing stripped or closed-source binaries requires tracing **attacker-controlled data (Sources)** into **memory/logic Sinks** while proving that intermediate bounds checks fail or wrap. **A dangerous API import (`strcpy`, `memcpy`, `system`) is NEVER a vulnerability by itself** — reachability and attacker control over inputs must be proven in disassembly.

---

## 1. High-Yield Binary Bug Classes & Assembly Signatures

### 1.1 Allocation Integer Overflow -> Heap Buffer Overflow
- **Pattern**: parser reads attacker `uint32_t count` or `uint32_t length` from packet/file header, computes `alloc_size = count * elem_size` or `length + hdr_size` in **32-bit register (`imul eax, ecx, 0x18` or `lea eax, [rcx + 0x20]`)**, passes wrapped small `alloc_size` to `malloc`/`ExAllocatePool2`/`operator new[]`, then loops `count` times writing full records!
- **What to check in assembly**:
  - Was multiplication done in 32-bit (`eax`) before zero-extending to `size_t` (`rdi`/`rcx`)? E.g., `count = 0x10000001`, `elem_size = 0x10` -> `eax = 0x10` (16 bytes allocated!), loop runs `0x10000001` times!
  - Even in 64-bit `imul rax, rcx, 0x30`, does `seto` / `jo` check the overflow flag (`CF`/`OF`), or did `operator new[]` emit `mov rax, -1; cmovo rcx, rax` (MSVC/Clang safe array-new guard — if present, **NOT vulnerable**, eliminate it!)?

### 1.2 Signedness Mismatch in Bounds Checks (`jl` / `jle` vs `jb` / `jbe`)
- **Pattern**: length stored in signed `int32_t` (`eax`); guard checks `if (len > MAX_BUF) return ERR;` using **signed jump (`cmp eax, 0x400; jg error`)** without checking `len < 0` (`test eax, eax; js error`), then passes `len` to `memcpy(dst, src, (size_t)len)` (`movsxd rdx, eax` or `mov edx, eax` = huge unsigned size `0x80000000..0xFFFFFFFF`)!
- **Critical Disassembly Verification**: Decompilers frequently hide signed vs unsigned cast nuances! **Always inspect the raw conditional branch mnemonic** in `re_get_symbol` / `re_read_bytes`:
  - Signed branches: `jg`, `jge`, `jl`, `jle` (vulnerable to negative values if `< 0` unchecked!)
  - Unsigned branches: `ja`, `jae`, `jb`, `jbe` (rejects `>= 0x80000000` automatically!).

### 1.3 The `snprintf` / `vsnprintf` Return-Value Trap
- **Pattern**: accumulating into fixed/heap buffer via `off += snprintf(buf + off, sizeof(buf) - off, fmt, ...)`.
- **Why it overflows**: C99 `snprintf` returns the number of characters **that WOULD have been written** had the buffer been large enough (NOT the clamped count actually written!). Once `off >= sizeof(buf)`, `sizeof(buf) - off` wraps unsigned to `~0ULL` (`SIZE_MAX`) on the next call -> full stack/heap smash!

### 1.4 Parser Loops, TLV Nesting & Off-by-One
- **TLV / Chunk Parsers (PNG/RIFF/ASN.1/Protobuf/Custom)**:
  - Check `chunk_len` against **remaining unread packet bytes** (`end_ptr - cur_ptr`), NOT just total buffer size! Watch for `cur_ptr + chunk_len < cur_ptr` pointer wraparound on 32-bit targets.
  - Recursive nested containers without depth limit -> deterministic stack exhaustion.
- **Stack Frame Copying**: locate stack allocation (`sub rsp, 0x120`), trace destination offset `[rsp + 0x20]` (`capacity = 0x100` to saved `rbp`/canary), and verify maximum bytes reachable by `read`/`recv`/`sscanf("%s")`/`strcpy`/`wcscpy` (`wchar_t` = **2x byte count**!).

### 1.5 Error-Path Use-After-Free (UAF) & Double-Free
- Trace **error / early-return cleanup blocks (`goto fail`)**:
  - `free(ctx->buf)` executed on malformed second packet without setting `ctx->buf = NULL`, while `ctx` stays in a session table -> next packet or session destructor frees or writes `ctx->buf` again!
  - Reference-counted objects where one error branch returns without `ref++` while destructor unconditionally runs `ref--`.

---

## 2. Windows Kernel Driver (`.sys`) & Linux Module (`.ko`) Static Audit

### 2.1 Windows WDM / KMDF Driver Triage
1. Start at `DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)` (note: GS wrapper `GsDriverEntry` jumps immediately to real `DriverEntry`).
2. Locate:
   - Device name & symlink (`IoCreateDevice` / `IoCreateDeviceSecure` + `IoCreateSymbolicLink` `\\DosDevices\\...` — check if SDDL ACL restricts non-admin access! If unrestricted `IoCreateDevice`, any local user can open `\\\\.\\DeviceName`!).
   - `DriverObject->MajorFunction[14]` (`IRP_MJ_DEVICE_CONTROL`, offset `0x70 + 14*8 = 0xE0` on x64 `DRIVER_OBJECT`!).
   - For KMDF drivers: locate `WdfVersionBind` -> `EvtIoDeviceControl` callback registration.
3. Decode every 32-bit `IoControlCode` (`CTL_CODE(DeviceType, Function, Method, Access)`):
   - **`Method = ioctl_code & 3`** (CRITICAL!):
     - `0` (`METHOD_BUFFERED`): OS copies I/O via `Irp->AssociatedIrp.SystemBuffer`. Check `Parameters.DeviceIoControl.InputBufferLength` & `OutputBufferLength` bounds before struct dereference!
     - `1` / `2` (`METHOD_IN_DIRECT` / `METHOD_OUT_DIRECT`): `MdlAddress` mapped via `MmGetSystemAddressForMdlSafe` (check for NULL return!).
     - **`3` (`METHOD_NEITHER`)**: `Parameters.DeviceIoControl.Type3InputBuffer` and `Irp->UserBuffer` are **RAW USER-MODE POINTERS**!
       - Missing `ProbeForRead` / `ProbeForWrite` inside `__try / __except` -> arbitrary kernel read/write (`Write-What-Where`)!
       - **Double-Fetch (TOCTOU)**: reading `hdr->size` from user pointer once to validate, then reading `hdr->size` a *second* time from the same user pointer for `memcpy`!
   - **Dangerous Physical / MSR / Port Primitives (BYOVD class)**: `MmMapIoSpace` (physical memory mapping exposed to userland), `__writemsr`/`__readmsr` (`0xC0000082` `IA32_LSTAR`), `__outbyte`/`__inbyte`, `ZwOpenProcess`/`ZwTerminateProcess` on user-supplied PID.

### 2.2 Linux `.ko` Kernel Module Triage
- Check `init_module` -> `proc_create` / `misc_register` / `register_chrdev` -> `file_operations` struct (`unlocked_ioctl`, `write`, `read`, `mmap`).
- Verify `copy_from_user` / `copy_to_user` sizes (signedness & stack buffer sizes), missing mutex locking across `ioctl` state mutations (UAF/race), and raw `remap_pfn_range` in `mmap`.

---

## 3. Five-Axis Adversarial Self-Check (Mandatory Before `report_finding`)

Before calling `report_finding`, switch into a skeptic and attempt to **disprove** your own candidate along all 5 axes:
1. **Reachability**: Trace concrete xrefs from an external entry point (`main`/export/IPC/network socket/IOCTL/JNI) all the way to the sink. Dead library code = **NOT a finding**.
2. **Compiler/Caller Guards**: Did an outer parser or compiler intrinsic (`__memcpy_chk`, `cmovo`, Rust bounds check, SafeInt) already clamp the length upstream? Cite the exact guard check if safe, or prove input bypasses it.
3. **Operand Width & Signedness**: Did you verify raw assembly (`jg` vs `ja`, `movsxd` vs `mov eax`) rather than trusting decompiler C casts?
4. **Mitigation Impact (`re_inspect_artifact`)**: Account accurately for `Canary/GS`, `NX/DEP`, `PIE/ASLR`, `Full RELRO`, `CFG`. (E.g., stack canary turns linear stack overflow without info-leak into DoS unless non-stack pointers/locals before canary are corrupted).
5. **Simpler Benign Explanation**: Could an apparent hardcoded key merely be a public test fixture, magic header constant (`expand 32-byte k`), or checksum seed?

### Evidence Binding & Neutral Reporting Rules
- Every security finding **MUST** be bound via `re_bind_finding_artifact` with exact `artifact_id`, `symbol_name`, explicit `va` / `rva` / `file_offset`, and verbatim disassembly/hex excerpt.
- **Purpose Neutrality**: Never label benign commercial/open-source software or CTF challenges as "malware". Include IOC tables ONLY when analyzing actual suspected malware or forensic incident artifacts.
