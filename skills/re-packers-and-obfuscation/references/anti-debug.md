# Anti-Debug & Anti-Analysis Static Recognition

Always check whether anti-debug return values **feed into a decryption key or state transition** (e.g. `key ^= ptrace(...)` expecting `0` or `-1`): blindly NOPing the check corrupts the derived key.

| Pattern in Disassembly / Imports | Expected Clean-Run Value (No Debugger) | Reverser Trap |
|---|---|---|
| `ptrace(PTRACE_TRACEME, 0, 0, 0)` (Linux syscall `101`) | Returns `0` on first call; `-1` if already traced | If called **twice**, 1st returns `0` and 2nd legitimately returns `-1`; check if return value is mixed into key state |
| `/proc/self/status` -> `TracerPid:` | `0` | Also check `/proc/self/maps` scans for instrumentation libraries (`frida`, `valgrind`) |
| `IsDebuggerPresent()` / `PEB + 0x02` (`BeingDebugged`) | `0` | Often paired with `PEB + 0xBC` (x64) / `+0x68` (x86) `NtGlobalFlag` (`0` clean vs `0x70` debugged) |
| `NtQueryInformationProcess` | `ProcessDebugPort (7)` -> `0`; `ProcessDebugObjectHandle (0x1E)` -> `STATUS_PORT_NOT_SET (0xC0000353)`; `ProcessDebugFlags (0x1F)` -> `1` (`NoDebugInherit`) | Class `0x1F` returns **`1`** when NOT debugged — forcing `0` triggers anti-debug |
| `rdtsc` / `QueryPerformanceCounter` / `clock_gettime` | Small positive delta `< threshold` | Low bits may seed a decoy branch while the deterministic path bypasses it |
| Code CRC / `.text` self-check (`0xCC` INT3 scan) | Checksum over **unmodified disk `.text` bytes** | Software breakpoints (`0xCC`) or naive byte patches poison derived keys; prefer static `re_read_bytes` or zero-patch microcode |
