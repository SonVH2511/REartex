"""
caller_key_slice.py — Cross-Function Caller Dispatch-Key Slicer (Inspired by libgriffin).

In Griffin / Riot Vanguard / custom encrypted-dispatcher protectors, a virtualized or
CFF-obfuscated function receives a secret constant **dispatch key** from its caller
(e.g. `mov ecx, 0x9E3779B9; call sub_140012340` or `lea rdx, [rip+...]; call sub_...`),
or pushes an obfuscated key onto the stack right before `call`/`jmp`.

Without knowing the caller-supplied key, single-function symbolic lifting cannot resolve
the initial jump table or encrypted dispatcher state. This lightweight static slicer scans
all `call rel32` / `jmp rel32` xrefs to a target function across a PE image (or raw buffer)
and performs backward Win64/SysV64 argument constant propagation (`rcx/rdx/r8/r9` or
`rdi/rsi/rdx/rcx`) to automatically harvest candidate `(caller_va, arg_values)` seeds
ready to feed directly into `ConcolicLifter` or `vm_probe.py`!

Zero host execution.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import capstone
from capstone import x86_const as cs_x86
from unicorn import x86_const as uc_x86

from diff_oracle import BufferSpec, CodeImage, MockFn, TestVector
from pe_surface_clean import _GPR_CANON


@dataclass
class CallerSeed:
    callsite_va: int
    transfer_kind: str  # "call" | "jmp"
    arg_regs: Dict[str, int] = field(default_factory=dict)  # canonical reg -> resolved int
    stack_pushes: List[int] = field(default_factory=list)   # immediate pushes closest-first

    def to_test_vector(self, abi: str = "win64", name: Optional[str] = None) -> TestVector:
        order = ("rcx", "rdx", "r8", "r9") if abi == "win64" else ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
        args = [self.arg_regs.get(r, 0) for r in order]
        # Trim trailing zero args beyond the last populated register
        while args and args[-1] == 0:
            args.pop()
        return TestVector(name=name or f"caller_0x{self.callsite_va:x}", args=args)


def _find_rel32_xrefs(code: bytes, base_va: int, target_va: int) -> List[Tuple[int, str]]:
    """Fast linear scan for `E8 rel32` (`call`) and `E9 rel32` (`jmp`) targeting `target_va`."""
    hits: List[Tuple[int, str]] = []
    n = len(code)
    for off in range(n - 4):
        op = code[off]
        if op not in (0xE8, 0xE9):
            continue
        rel = struct.unpack_from("<i", code, off + 1)[0]
        dst = (base_va + off + 5 + rel) & 0xFFFFFFFFFFFFFFFF
        if dst == target_va:
            hits.append((base_va + off, "call" if op == 0xE8 else "jmp"))
    return hits


def _slice_args_before_callsite(
    code: bytes,
    base_va: int,
    callsite_va: int,
    abi: str = "win64",
    lookback_bytes: int = 96,
) -> Tuple[Dict[str, int], List[int]]:
    """
    Disassemble up to `lookback_bytes` preceding `callsite_va` and simulate forward
    constant propagation on ABI argument registers (`rcx/rdx/r8/r9` or `rdi/rsi/rdx/rcx`)
    plus immediate `push imm` instructions.
    """
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    cs_off = callsite_va - base_va
    if cs_off < 0 or cs_off >= len(code):
        return {}, []

    # Try small starting alignments to recover cleanly synced x86-64 disassembly ending at callsite_va
    best_insns: List[capstone.CsInsn] = []
    start_min = max(0, cs_off - lookback_bytes)
    for start_off in range(start_min, min(start_min + 15, cs_off + 1)):
        insns = list(md.disasm(code[start_off : cs_off + 5], base_va + start_off))
        if insns and any(ins.address == callsite_va for ins in insns):
            best_insns = [ins for ins in insns if ins.address < callsite_va]
            break

    if not best_insns:
        return {}, []

    # Truncate window after any preceding unconditional terminator / call
    cut = 0
    for idx, ins in enumerate(best_insns):
        if ins.mnemonic.lower() in ("ret", "retn", "jmp", "call", "int3", "ud2"):
            cut = idx + 1
    window = best_insns[cut:]

    consts: Dict[str, int] = {}
    pushes: List[int] = []
    for ins in window:
        mnem = ins.mnemonic.lower()
        ops = ins.operands
        if mnem == "push" and ops and ops[0].type == cs_x86.X86_OP_IMM:
            pushes.append(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
            continue
        if not ops or ops[0].type != cs_x86.X86_OP_REG:
            continue
        dst_r = _GPR_CANON.get(ins.reg_name(ops[0].reg).lower())
        if not dst_r:
            continue
        mask = 0xFFFFFFFF if ops[0].size == 4 else 0xFFFFFFFFFFFFFFFF

        if mnem in ("mov", "movabs") and len(ops) == 2:
            if ops[1].type == cs_x86.X86_OP_IMM:
                consts[dst_r] = ops[1].imm & mask
            elif ops[1].type == cs_x86.X86_OP_REG:
                sr = _GPR_CANON.get(ins.reg_name(ops[1].reg).lower(), "")
                if sr in consts:
                    consts[dst_r] = consts[sr] & mask
                else:
                    consts.pop(dst_r, None)
            else:
                consts.pop(dst_r, None)
        elif mnem == "lea" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_MEM:
            m = ops[1].mem
            if m.index == 0 and m.base != 0 and ins.reg_name(m.base).lower() == "rip":
                consts[dst_r] = (ins.address + ins.size + m.disp) & mask
            elif m.index == 0 and m.base != 0:
                br = _GPR_CANON.get(ins.reg_name(m.base).lower(), "")
                if br in consts:
                    consts[dst_r] = (consts[br] + m.disp) & mask
                else:
                    consts.pop(dst_r, None)
            else:
                consts.pop(dst_r, None)
        elif mnem == "xor" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_REG:
            sr = _GPR_CANON.get(ins.reg_name(ops[1].reg).lower(), "")
            if sr == dst_r:
                consts[dst_r] = 0
            elif dst_r in consts and sr in consts:
                consts[dst_r] = (consts[dst_r] ^ consts[sr]) & mask
            else:
                consts.pop(dst_r, None)
        elif mnem in ("add", "sub", "xor", "or", "and") and len(ops) == 2 and dst_r in consts:
            rhs: Optional[int] = None
            if ops[1].type == cs_x86.X86_OP_IMM:
                rhs = ops[1].imm
            elif ops[1].type == cs_x86.X86_OP_REG:
                rhs = consts.get(_GPR_CANON.get(ins.reg_name(ops[1].reg).lower(), ""))
            if rhs is not None:
                cur = consts[dst_r]
                if mnem == "add":
                    consts[dst_r] = (cur + rhs) & mask
                elif mnem == "sub":
                    consts[dst_r] = (cur - rhs) & mask
                elif mnem == "xor":
                    consts[dst_r] = (cur ^ rhs) & mask
                elif mnem == "or":
                    consts[dst_r] = (cur | rhs) & mask
                else:
                    consts[dst_r] = (cur & rhs) & mask
            else:
                consts.pop(dst_r, None)
        else:
            consts.pop(dst_r, None)

    want_regs = ("rcx", "rdx", "r8", "r9") if abi == "win64" else ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
    filtered = {r: consts[r] for r in want_regs if r in consts}
    return filtered, list(reversed(pushes))


def harvest_caller_keys(
    image: CodeImage,
    target_va: int,
    abi: str = "win64",
    lookback_bytes: int = 96,
) -> List[CallerSeed]:
    """
    Scan all segments of `image` for `call`/`jmp` xrefs to `target_va` and slice
    constant caller-provided arguments/dispatch keys at every callsite.
    """
    seeds: List[CallerSeed] = []
    for seg_va, seg_bytes in image.segments:
        for cs_va, kind in _find_rel32_xrefs(seg_bytes, seg_va, target_va):
            args_map, pushes = _slice_args_before_callsite(
                seg_bytes, seg_va, cs_va, abi=abi, lookback_bytes=lookback_bytes
            )
            seeds.append(CallerSeed(callsite_va=cs_va, transfer_kind=kind, arg_regs=args_map, stack_pushes=pushes))
    return seeds


# ---------------------------------------------------------------------------
# Caller Struct / MSVC SSO String Context Slicer & Win32 Concolic Mock Pack
# ---------------------------------------------------------------------------

def build_msvc_string_sso_buf(
    text: bytes,
    buf_size: int = 64,
    force_heap_va: Optional[int] = None,
) -> bytes:
    """
    Construct an exact MSVC x64 `std::string` (`sizeof == 32`, `_BUF_SIZE == 16`):
      - Small-string optimization (SSO, `len(text) <= 15` and `force_heap_va is None`):
          `+0x00`: inline NUL-terminated bytes (`16` bytes)
          `+0x10`: `_Mysize` (`uint64`)
          `+0x18`: `_Myres = 15` (`uint64`)
      - Heap layout (`force_heap_va` provided or `len(text) > 15`):
          `+0x00`: pointer to heap buffer (`uint64`)
          `+0x10`: `_Mysize` (`uint64`)
          `+0x18`: `_Myres = max(len(text), 31)` (`uint64`)
    """
    sz = max(buf_size, 32)
    buf = bytearray(sz)
    if force_heap_va is None and len(text) <= 15:
        buf[: len(text)] = text
        struct.pack_into("<Q", buf, 16, len(text))
        struct.pack_into("<Q", buf, 24, 15)
    else:
        ptr_va = force_heap_va or 0
        struct.pack_into("<Q", buf, 0, ptr_va)
        struct.pack_into("<Q", buf, 16, len(text))
        struct.pack_into("<Q", buf, 24, max(len(text), 31))
    return bytes(buf)


def build_msvc_wstring_sso_buf(
    text: str,
    buf_size: int = 64,
    force_heap_va: Optional[int] = None,
) -> bytes:
    """
    Construct an exact MSVC x64 `std::wstring` (`sizeof == 32`, `_BUF_SIZE == 8` wchars):
      - SSO (`len(text) <= 7` and `force_heap_va is None`):
          `+0x00`: inline NUL-terminated UTF-16LE bytes (`16` bytes)
          `+0x10`: `_Mysize` in wchars (`uint64`)
          `+0x18`: `_Myres = 7` (`uint64`)
      - Heap layout (`force_heap_va` provided or `len(text) > 7`):
          `+0x00`: pointer to UTF-16LE heap buffer (`uint64`)
          `+0x10`: `_Mysize` in wchars (`uint64`)
          `+0x18`: `_Myres = max(len(text), 15)` (`uint64`)
    """
    sz = max(buf_size, 32)
    buf = bytearray(sz)
    if force_heap_va is None and len(text) <= 7:
        raw = text.encode("utf-16le")
        buf[: len(raw)] = raw
        struct.pack_into("<Q", buf, 16, len(text))
        struct.pack_into("<Q", buf, 24, 7)
    else:
        ptr_va = force_heap_va or 0
        struct.pack_into("<Q", buf, 0, ptr_va)
        struct.pack_into("<Q", buf, 16, len(text))
        struct.pack_into("<Q", buf, 24, max(len(text), 15))
    return bytes(buf)


def build_pointer_tree_buffers(
    root_addr: int = 0x22000000,
    num_children: int = 8,
    child_stride: int = 0x1000,
) -> Tuple[int, Dict[str, BufferSpec]]:
    """
    Build a valid 2-level pointer-tree object graph (`root` + `num_children` leaf
    buffers) so C++ `this`-pointer VMP functions traversing `this->member_ptr`
    never dereference NULL during initial concolic exploration.
    """
    root = bytearray(0x1000)
    bufs: Dict[str, BufferSpec] = {}
    for i in range(num_children):
        c_addr = root_addr + (i + 1) * child_stride
        struct.pack_into("<Q", root, i * 8, c_addr)
        c_blob = bytearray(0x1000)
        # Embed a valid self-consistent SSO string header at child+0 for common C++ members
        c_blob[:32] = build_msvc_string_sso_buf(b"probe", buf_size=32)
        bufs[f"ptree_c{i}"] = BufferSpec(initial=bytes(c_blob), size=0x1000, addr=c_addr)
    bufs["ptree_root"] = BufferSpec(initial=bytes(root), size=0x1000, addr=root_addr)
    return root_addr, bufs


def build_win32_concolic_mocks(
    overrides: Optional[Dict[str, MockFn]] = None,
) -> Dict[str, MockFn]:
    """
    Reusable Win32 / NTDLL Unicorn mock pack for safe static concolic lifting of
    real-world Windows binaries (zero host execution).
    Handles out-pointers cleanly (`CreatePipe`, `CreateProcessA/W` stack arg `[rsp+0x50]`,
    `FindFirstFileW/A`, `ReadFile`, `OpenProcessToken`, `LookupPrivilegeValueW/A`,
    `GetModuleFileNameW`, `RtlAllocateHeap`, `SystemFunction036`, etc.).
    """
    def _mock_alloc(u: Any, a: Tuple[int, ...], s: Dict[str, Any]) -> int:
        sz = max(min(a[2] if len(a) > 2 else 0x100, 0x10000), 0x40)
        cur = s.setdefault("_heap_cur", 0x35000000)
        s["_heap_cur"] = (cur + sz + 0x1F) & ~0xF
        try:
            u.mem_map(0x35000000, 0x200000)
        except Exception:
            pass
        u.mem_write(cur, b"\x00" * sz)
        return cur

    def _mock_get_mod_fn_w(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        buf, sz = (a[1], a[2]) if len(a) >= 3 else (0, 0)
        nm = "C:\\Windows\\System32\\svchost.exe\x00".encode("utf-16le")
        if buf and sz >= 32:
            u.mem_write(buf, nm)
            return 31
        return 0

    def _mock_enum_mods(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        if len(a) >= 4 and a[3]:
            u.mem_write(a[3], struct.pack("<I", 0))
        return 0

    def _mock_create_pipe(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        if len(a) >= 2:
            if a[0]:
                u.mem_write(a[0], struct.pack("<Q", 0x110))
            if a[1]:
                u.mem_write(a[1], struct.pack("<Q", 0x120))
        return 1

    def _mock_create_proc(u: Any, _a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        # Win64 10th arg `lpProcessInformation` lives at `[rsp + 0x50]` at callee entry
        try:
            rsp = u.reg_read(uc_x86.UC_X86_REG_RSP)
            pi_ptr = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x50, 8)))[0]
            if pi_ptr:
                u.mem_write(pi_ptr, struct.pack("<QQII", 0x210, 0x220, 4321, 5678))
        except Exception:
            pass
        return 1

    def _mock_readfile(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        if len(a) >= 4 and a[3]:
            u.mem_write(a[3], struct.pack("<I", 0))
        return 0

    def _mock_find_first_w(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        # Default: INVALID_HANDLE_VALUE (no matches) so callers cleanly exit the search loop
        return 0xFFFFFFFFFFFFFFFF

    def _mock_lookup_priv(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        if len(a) >= 3 and a[2]:
            u.mem_write(a[2], struct.pack("<Q", 0x14))
        return 1

    def _mock_sysfn036(u: Any, a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        if len(a) >= 2 and a[0] and 0 < a[1] <= 0x10000:
            u.mem_write(a[0], bytes((i * 37 + 0x5A) & 0xFF for i in range(a[1])))
        return 1

    mocks: Dict[str, MockFn] = {
        "RtlAllocateHeap": _mock_alloc,
        "HeapAlloc": _mock_alloc,
        "HeapFree": lambda u, a, s: 1,
        "RtlFreeHeap": lambda u, a, s: 1,
        "CreateToolhelp32Snapshot": lambda u, a, s: 0x100,
        "Process32FirstW": lambda u, a, s: 0,
        "Process32NextW": lambda u, a, s: 0,
        "CloseHandle": lambda u, a, s: 1,
        "GetFileAttributesW": lambda u, a, s: 0xFFFFFFFF,
        "GetFileAttributesA": lambda u, a, s: 0xFFFFFFFF,
        "CopyFileW": lambda u, a, s: 1,
        "CopyFileA": lambda u, a, s: 1,
        "OpenProcess": lambda u, a, s: 0,
        "K32EnumProcessModules": _mock_enum_mods,
        "EnumProcessModules": _mock_enum_mods,
        "GetModuleFileNameW": _mock_get_mod_fn_w,
        "GetTempPathW": lambda u, a, s: 0,
        "GetCurrentThreadId": lambda u, a, s: 0x1234,
        "GetCurrentProcessId": lambda u, a, s: 0x1000,
        "GetCurrentProcess": lambda u, a, s: 0xFFFFFFFFFFFFFFFF,
        "GetCurrentThread": lambda u, a, s: 0xFFFFFFFFFFFFFFFE,
        "RtlAcquireSRWLockExclusive": lambda u, a, s: 0,
        "RtlReleaseSRWLockExclusive": lambda u, a, s: 0,
        "RtlEnterCriticalSection": lambda u, a, s: 0,
        "RtlLeaveCriticalSection": lambda u, a, s: 0,
        "GetSystemTimeAsFileTime": lambda u, a, s: 0,
        "QueryPerformanceCounter": lambda u, a, s: 1,
        "GetTickCount": lambda u, a, s: 0x10000,
        "GetTickCount64": lambda u, a, s: 0x10000,
        "GetLastError": lambda u, a, s: 0,
        "SetLastError": lambda u, a, s: 0,
        "FlsSetValue": lambda u, a, s: 1,
        "FlsGetValue": lambda u, a, s: 0,
        "OpenProcessToken": lambda u, a, s: 0,
        "LookupPrivilegeValueW": _mock_lookup_priv,
        "LookupPrivilegeValueA": _mock_lookup_priv,
        "AdjustTokenPrivileges": lambda u, a, s: 1,
        "MessageBoxW": lambda u, a, s: 1,
        "MessageBoxA": lambda u, a, s: 1,
        "CreatePipe": _mock_create_pipe,
        "SetHandleInformation": lambda u, a, s: 1,
        "CreateProcessA": _mock_create_proc,
        "CreateProcessW": _mock_create_proc,
        "ReadFile": _mock_readfile,
        "WriteFile": lambda u, a, s: 1,
        "WaitForSingleObject": lambda u, a, s: 0,
        "GetExitCodeProcess": lambda u, a, s: 1,
        "FindFirstFileW": _mock_find_first_w,
        "FindFirstFileA": _mock_find_first_w,
        "FindNextFileW": lambda u, a, s: 0,
        "FindNextFileA": lambda u, a, s: 0,
        "FindClose": lambda u, a, s: 1,
        "SystemFunction036": _mock_sysfn036,
        "Sleep": lambda u, a, s: 0,
    }
    if overrides:
        mocks.update(overrides)
    return mocks


@dataclass
class CallerArgShape:
    callsite_va: int
    arg_kinds: Dict[str, str] = field(default_factory=dict)  # reg -> "const" | "stack_ptr" | "global_ptr" | "sso_str" | "sso_wstr"
    const_vals: Dict[str, int] = field(default_factory=dict)


def analyze_caller_arg_shapes(
    image: CodeImage,
    target_va: int,
    abi: str = "win64",
    lookback_bytes: int = 128,
) -> List[CallerArgShape]:
    """
    Statically analyze caller frames right before every `call`/`jmp target_va` to
    infer argument shapes (constant dispatch key, stack struct pointer, MSVC SSO
    `std::string`/`std::wstring` capacity `15`/`7`, or RIP-relative global pointer).
    """
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    want_regs = ("rcx", "rdx", "r8", "r9") if abi == "win64" else ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
    profiles: List[CallerArgShape] = []

    for seg_va, seg_bytes in image.segments:
        for cs_va, _kind in _find_rel32_xrefs(seg_bytes, seg_va, target_va):
            cs_off = cs_va - seg_va
            start_min = max(0, cs_off - lookback_bytes)
            window: List[capstone.CsInsn] = []
            for s_off in range(start_min, min(start_min + 15, cs_off + 1)):
                insns = list(md.disasm(seg_bytes[s_off : cs_off + 5], seg_va + s_off))
                if insns and any(ins.address == cs_va for ins in insns):
                    window = [ins for ins in insns if ins.address < cs_va]
                    break
            if not window:
                continue
            cut = 0
            for idx, ins in enumerate(window):
                if ins.mnemonic.lower() in ("ret", "retn", "jmp", "int3", "ud2"):
                    cut = idx + 1
            window = window[cut:]

            # Track immediate stores to `[rsp+disp]` / `[rbp+disp]` (e.g. SSO capacity 15 or 7!)
            stack_imm_writes: Dict[Tuple[str, int], int] = {}
            reg_kind: Dict[str, str] = {}
            reg_stack_off: Dict[str, Tuple[str, int]] = {}
            reg_const: Dict[str, int] = {}

            for ins in window:
                mn = ins.mnemonic.lower()
                ops = ins.operands
                if mn == "mov" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_MEM and ops[1].type == cs_x86.X86_OP_IMM:
                    m = ops[0].mem
                    if m.base != 0 and m.index == 0:
                        bn = _GPR_CANON.get(ins.reg_name(m.base).lower(), "")
                        if bn in ("rsp", "rbp"):
                            stack_imm_writes[(bn, m.disp)] = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                    continue
                if not ops or ops[0].type != cs_x86.X86_OP_REG:
                    continue
                dst = _GPR_CANON.get(ins.reg_name(ops[0].reg).lower(), "")
                if not dst:
                    continue
                if mn == "lea" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_MEM:
                    m = ops[1].mem
                    if m.base != 0 and m.index == 0:
                        bn = ins.reg_name(m.base).lower()
                        if bn == "rip":
                            reg_kind[dst] = "global_ptr"
                            reg_const[dst] = (ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF
                            reg_stack_off.pop(dst, None)
                        elif _GPR_CANON.get(bn) in ("rsp", "rbp"):
                            cb = _GPR_CANON[bn]
                            reg_kind[dst] = "stack_ptr"
                            reg_stack_off[dst] = (cb, m.disp)
                            reg_const.pop(dst, None)
                elif mn in ("mov", "movabs") and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_IMM:
                    reg_kind[dst] = "const"
                    reg_const[dst] = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                    reg_stack_off.pop(dst, None)
                elif mn == "xor" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_REG:
                    sr = _GPR_CANON.get(ins.reg_name(ops[1].reg).lower(), "")
                    if sr == dst:
                        reg_kind[dst] = "const"
                        reg_const[dst] = 0
                        reg_stack_off.pop(dst, None)

            # Refine `stack_ptr` arguments into `sso_str` / `sso_wstr` when capacity 15 / 7 written at +24
            for r, (cb, disp) in reg_stack_off.items():
                cap = stack_imm_writes.get((cb, disp + 24))
                if cap == 15:
                    reg_kind[r] = "sso_str"
                elif cap == 7:
                    reg_kind[r] = "sso_wstr"

            profiles.append(
                CallerArgShape(
                    callsite_va=cs_va,
                    arg_kinds={r: reg_kind[r] for r in want_regs if r in reg_kind},
                    const_vals={r: reg_const[r] for r in want_regs if r in reg_const},
                )
            )
    return profiles


def synthesize_structured_seeds(
    image: CodeImage,
    target_va: int,
    abi: str = "win64",
    max_insns: int = 250_000,
) -> List[TestVector]:
    """
    Synthesize prioritized concrete `TestVector` seeds for an unknown VMP function
    by combining caller-frame shape analysis (`analyze_caller_arg_shapes`) with
    standard C++ SSO string/wstring, pointer-tree, and flat buffer fallback seeds.
    """
    order = ("rcx", "rdx", "r8", "r9") if abi == "win64" else ("rdi", "rsi", "rdx", "rcx")
    out: List[TestVector] = []
    seen_sigs: set = set()

    for prof in analyze_caller_arg_shapes(image, target_va, abi=abi):
        sig = tuple((r, prof.arg_kinds.get(r), prof.const_vals.get(r)) for r in order)
        if sig in seen_sigs or not prof.arg_kinds:
            continue
        seen_sigs.add(sig)
        args: List[Any] = []
        for r in order:
            k = prof.arg_kinds.get(r)
            if k == "sso_str":
                args.append(BufferSpec(initial=build_msvc_string_sso_buf(b"cmd", 0x100), size=0x100))
            elif k == "sso_wstr":
                args.append(BufferSpec(initial=build_msvc_wstring_sso_buf("C:\\*", 0x100), size=0x100))
            elif k == "stack_ptr":
                args.append(BufferSpec(initial=bytes(0x1000), size=0x1000))
            elif k in ("const", "global_ptr"):
                args.append(prof.const_vals.get(r, 0))
            else:
                args.append(0)
        out.append(TestVector(name=f"caller_shape_0x{prof.callsite_va:x}", args=args, max_insns=max_insns))

    # Standard structured fallback seeds covering MSVC SSO std::string, std::wstring, wide path, and pointer tree
    out.append(
        TestVector(
            name="synth_sso_str",
            args=[BufferSpec(initial=build_msvc_string_sso_buf(b"cmd", 0x100), size=0x100), BufferSpec(bytes(0x1000)), 0, 0],
            max_insns=max_insns,
        )
    )
    out.append(
        TestVector(
            name="synth_sso_wstr",
            args=[BufferSpec(initial=build_msvc_wstring_sso_buf("C:\\*", 0x100), size=0x100), BufferSpec(bytes(0x1000)), 0, 0],
            max_insns=max_insns,
        )
    )
    root_addr, ptree_bufs = build_pointer_tree_buffers()
    out.append(
        TestVector(
            name="synth_ptr_tree",
            args=[root_addr, BufferSpec(bytes(0x1000)), 0, 0],
            buffers=ptree_bufs,
            max_insns=max_insns,
        )
    )
    return out
