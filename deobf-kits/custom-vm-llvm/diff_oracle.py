"""
diff_oracle.py — Reusable Unicorn Side-by-Side Differential Verification Harness.

Compares original obfuscated/virtualized machine code against recovered/recompiled
code (x86-64 or x86-32; win64, sysv64, cdecl, stdcall, fastcall ABIs) across
discriminating test vectors, implementing Mergen-style dual-gate verification:
  - Coverage gate: both images execute cleanly without UcError / instruction cap
  - Correctness gate: return value, ABI callee-saved/SP balance, mutated output
    buffers, watched memory, and ordered external API call trace match 100%

Part of REartex private deobf-kits/custom-vm-llvm/. Zero host execution.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

import pefile
import unicorn
from unicorn import x86_const

# Default virtual memory layout (safe canonical user-space addresses)
DEFAULT_CODE_BASE = 0x00400000
DEFAULT_STACK_BASE = 0x70000000
DEFAULT_STACK_SIZE = 0x00200000  # 2 MiB
DEFAULT_BUF_BASE = 0x60000000
DEFAULT_STUB_BASE = 0x50000000
DEFAULT_RET_SENTINEL = 0x5F000000
DEFAULT_HEAP_BASE = 0x20000000
DEFAULT_TEB_VA = 0x7FF00000
DEFAULT_PEB_VA = 0x7FF02000
DEFAULT_LDR_VA = 0x7FF04000
DEFAULT_KUSER_VA = 0x7FFE0000


RDTSCSpec = Union[int, Sequence[int], None]


def next_rdtsc_value(spec: RDTSCSpec, call_index: int) -> Optional[int]:
    """
    Resolve the deterministic 64-bit RDTSC return value for the `call_index`-th
    `rdtsc` instruction executed in a trace:
      - `None`: leave Unicorn's native RDTSC behavior untouched.
      - `int`: return the same constant on every `rdtsc` call.
      - `Sequence[int]`: per-call schedule `[r_0, r_1, ...]` (clamping to the
        last value if more `rdtsc` calls occur than entries in the schedule).
    """
    if spec is None:
        return None
    if isinstance(spec, (list, tuple)):
        if not spec:
            return None
        v = spec[call_index] if call_index < len(spec) else spec[-1]
        return int(v) & 0xFFFFFFFFFFFFFFFF
    return int(spec) & 0xFFFFFFFFFFFFFFFF


def build_synthetic_teb_peb_blobs(
    is64: bool = True,
    stack_base: int = DEFAULT_STACK_BASE,
    stack_size: int = DEFAULT_STACK_SIZE,
    image_base: int = DEFAULT_CODE_BASE,
    heap_base: int = DEFAULT_HEAP_BASE,
) -> List[Tuple[int, bytes]]:
    """
    Build deterministic synthetic Windows TEB/PEB/LDR + KUSER_SHARED_DATA memory
    blobs shared identically by Unicorn emulation and LLVM IR constant load folding.
    Zero host process data is leaked; all fields are clean Win10 x64/x86 constants.
    """
    teb_block = bytearray(0x10000)
    peb_off = DEFAULT_PEB_VA - DEFAULT_TEB_VA
    ldr_off = DEFAULT_LDR_VA - DEFAULT_TEB_VA

    if is64:
        struct.pack_into("<Q", teb_block, 0x08, stack_base + stack_size)  # StackBase
        struct.pack_into("<Q", teb_block, 0x10, stack_base)               # StackLimit
        struct.pack_into("<Q", teb_block, 0x30, DEFAULT_TEB_VA)           # NtTib.Self
        struct.pack_into("<I", teb_block, 0x40, 0x1000)                   # ClientId.UniqueProcess
        struct.pack_into("<I", teb_block, 0x48, 0x1004)                   # ClientId.UniqueThread
        struct.pack_into("<Q", teb_block, 0x60, DEFAULT_PEB_VA)           # ProcessEnvironmentBlock
        # PEB64
        teb_block[peb_off + 0x02] = 0                                     # BeingDebugged = 0
        struct.pack_into("<Q", teb_block, peb_off + 0x10, image_base)     # ImageBaseAddress
        struct.pack_into("<Q", teb_block, peb_off + 0x18, DEFAULT_LDR_VA) # Ldr
        struct.pack_into("<Q", teb_block, peb_off + 0x30, heap_base)      # ProcessHeap
        struct.pack_into("<I", teb_block, peb_off + 0xBC, 0)              # NtGlobalFlag = 0
        struct.pack_into("<I", teb_block, peb_off + 0x118, 10)            # OSMajorVersion = 10
        struct.pack_into("<I", teb_block, peb_off + 0x11C, 0)             # OSMinorVersion = 0
        struct.pack_into("<H", teb_block, peb_off + 0x120, 19045)         # OSBuildNumber = 19045
        struct.pack_into("<I", teb_block, peb_off + 0x124, 2)             # OSPlatformId = VER_PLATFORM_WIN32_NT
        # Minimal empty PEB_LDR_DATA circular list heads
        for loff in (0x10, 0x20, 0x30):
            head = DEFAULT_LDR_VA + loff
            struct.pack_into("<QQ", teb_block, ldr_off + loff, head, head)
    else:
        struct.pack_into("<I", teb_block, 0x04, (stack_base + stack_size) & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, 0x08, stack_base & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, 0x18, DEFAULT_TEB_VA & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, 0x20, 0x1000)
        struct.pack_into("<I", teb_block, 0x24, 0x1004)
        struct.pack_into("<I", teb_block, 0x30, DEFAULT_PEB_VA & 0xFFFFFFFF)
        # PEB32
        teb_block[peb_off + 0x02] = 0
        struct.pack_into("<I", teb_block, peb_off + 0x08, image_base & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, peb_off + 0x0C, DEFAULT_LDR_VA & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, peb_off + 0x18, heap_base & 0xFFFFFFFF)
        struct.pack_into("<I", teb_block, peb_off + 0x68, 0)
        struct.pack_into("<I", teb_block, peb_off + 0xA4, 10)
        struct.pack_into("<I", teb_block, peb_off + 0xA8, 0)
        struct.pack_into("<H", teb_block, peb_off + 0xAC, 19045)
        struct.pack_into("<I", teb_block, peb_off + 0xB0, 2)

    kuser = bytearray(0x2000)
    struct.pack_into("<I", kuser, 0x26C, 10)    # NtMajorVersion
    struct.pack_into("<I", kuser, 0x270, 0)     # NtMinorVersion
    struct.pack_into("<I", kuser, 0x260, 19045) # NtBuildNumber
    return [(DEFAULT_TEB_VA, bytes(teb_block)), (DEFAULT_KUSER_VA, bytes(kuser))]


def setup_windows_teb_peb(
    uc: unicorn.Uc,
    is64: bool,
    stack_base: int,
    stack_size: int,
    image_base: int,
    ensure_mapped: Callable[[int, int], None],
    heap_base: int = DEFAULT_HEAP_BASE,
) -> None:
    """Map synthetic Windows TEB/PEB/KUSER_SHARED_DATA and bind GS_BASE / FS_BASE."""
    for va, blob in build_synthetic_teb_peb_blobs(is64, stack_base, stack_size, image_base, heap_base):
        ensure_mapped(va, len(blob))
        uc.mem_write(va, blob)
    if is64:
        uc.reg_write(x86_const.UC_X86_REG_GS_BASE, DEFAULT_TEB_VA)


@dataclass
class BufferSpec:
    """Describes an in/out memory buffer passed as a pointer argument."""
    initial: bytes
    size: Optional[int] = None  # defaults to len(initial), rounded to >= 64 bytes
    addr: Optional[int] = None  # auto-allocated under DEFAULT_BUF_BASE if None


@dataclass
class TestVector:
    """One discriminating test input for differential verification."""
    name: str
    args: Sequence[Any] = ()  # int or BufferSpec
    buffers: Dict[str, BufferSpec] = field(default_factory=dict)  # named extra buffers
    globals_init: Dict[int, bytes] = field(default_factory=dict)  # VA -> bytes
    watch_addrs: Dict[str, Tuple[int, int]] = field(default_factory=dict)  # label -> (va, size)
    max_insns: int = 200_000
    mock_overrides: Dict[str, Any] = field(default_factory=dict)  # optional per-vector API mock overrides


@dataclass
class MaterializedVectorState:
    """
    Canonical materialized Unicorn execution input state for a `TestVector`.
    Shared as the single source of truth between `DifferentialOracle.run_one`
    and `eval_harness.vector_fingerprint` / `effective_input_fingerprint`.
    """
    abi: str
    is64: bool
    arg_vals: Tuple[int, ...]
    named_buf_locs: Dict[str, Tuple[int, int]]
    arg_buf_locs: Dict[int, Tuple[int, int]]
    # Exact ordered write plan for Unicorn: (addr, alloc_sz, logical_sz, initial_bytes)
    alloc_writes: List[Tuple[int, int, int, bytes]]
    # Canonical non-overlapping merged input memory regions after applying globals + buffers
    mem_regions: Tuple[Tuple[int, bytes], ...]
    mock_override_keys: Tuple[str, ...]


def materialize_vector_state(
    tv: TestVector,
    abi: str = "win64",
    is64: Optional[bool] = None,
) -> MaterializedVectorState:
    """
    Simulate `DifferentialOracle.run_one`'s exact buffer/global/argument allocator
    deterministically so static fingerprinting, effective-input auditing, and
    Unicorn emulation share ONE exact state layout.
    """
    eff_is64 = (abi in ("win64", "sysv64")) if is64 is None else bool(is64)
    val_mask = 0xFFFFFFFFFFFFFFFF if eff_is64 else 0xFFFFFFFF

    alloc_writes: List[Tuple[int, int, int, bytes]] = []
    # Track byte-level writes in exact Unicorn application order (globals -> buffers -> args)
    # using interval overlay so large buffers stay fast and exact.
    raw_spans: List[Tuple[int, bytes]] = []

    for g_va, g_bytes in tv.globals_init.items():
        va = int(g_va) & val_mask
        gb = bytes(g_bytes)
        alloc_writes.append((va, max(_page_align_up(len(gb)), 0x1000), len(gb), gb))
        if gb:
            raw_spans.append((va, gb))

    buf_cursor = DEFAULT_BUF_BASE
    named_buf_locs: Dict[str, Tuple[int, int]] = {}
    for bname, bspec in tv.buffers.items():
        sz = bspec.size if bspec.size is not None else len(bspec.initial)
        alloc_sz = max(_page_align_up(sz), 0x1000)
        addr = (int(bspec.addr) & val_mask) if bspec.addr is not None else buf_cursor
        if bspec.addr is None:
            buf_cursor += alloc_sz
        init_b = bytes(bspec.initial)
        alloc_writes.append((addr, alloc_sz, sz, init_b))
        padded = (init_b + b"\x00" * max(0, sz - len(init_b)))[:sz]
        if padded:
            raw_spans.append((addr, padded))
        named_buf_locs[bname] = (addr, sz)

    arg_vals: List[int] = []
    arg_buf_locs: Dict[int, Tuple[int, int]] = {}
    for i, a in enumerate(tv.args):
        if isinstance(a, BufferSpec):
            sz = a.size if a.size is not None else len(a.initial)
            alloc_sz = max(_page_align_up(sz), 0x1000)
            addr = (int(a.addr) & val_mask) if a.addr is not None else buf_cursor
            if a.addr is None:
                buf_cursor += alloc_sz
            init_b = bytes(a.initial)
            alloc_writes.append((addr, alloc_sz, sz, init_b))
            padded = (init_b + b"\x00" * max(0, sz - len(init_b)))[:sz]
            if padded:
                raw_spans.append((addr, padded))
            arg_vals.append(addr)
            arg_buf_locs[i] = (addr, sz)
        elif isinstance(a, str) and a in named_buf_locs:
            arg_vals.append(named_buf_locs[a][0])
        else:
            arg_vals.append(int(a) & val_mask)

    # Canonicalize `raw_spans` into sorted, non-overlapping merged (addr, bytes) regions
    # applying later writes over earlier writes identically to `uc.mem_write`.
    merged: List[Tuple[int, bytearray]] = []
    for sp_addr, sp_bytes in raw_spans:
        sp_end = sp_addr + len(sp_bytes)
        if not merged:
            merged.append((sp_addr, bytearray(sp_bytes)))
            continue
        # Fast path: strictly after last span
        if sp_addr > merged[-1][0] + len(merged[-1][1]):
            merged.append((sp_addr, bytearray(sp_bytes)))
            continue
        # Merge overlapping/adjacent spans cleanly
        new_merged: List[Tuple[int, bytearray]] = []
        ov_lo, ov_hi = sp_addr, sp_end
        overlapping: List[Tuple[int, bytearray]] = []
        for m_addr, m_buf in merged:
            m_end = m_addr + len(m_buf)
            if m_end < ov_lo or m_addr > ov_hi:
                new_merged.append((m_addr, m_buf))
            else:
                overlapping.append((m_addr, m_buf))
                ov_lo = min(ov_lo, m_addr)
                ov_hi = max(ov_hi, m_end)
        comb = bytearray(ov_hi - ov_lo)
        for m_addr, m_buf in overlapping:
            off = m_addr - ov_lo
            comb[off : off + len(m_buf)] = m_buf
        off_new = sp_addr - ov_lo
        comb[off_new : off_new + len(sp_bytes)] = sp_bytes
        new_merged.append((ov_lo, comb))
        new_merged.sort(key=lambda x: x[0])
        merged = new_merged

    mem_regions = tuple((addr, bytes(buf)) for addr, buf in merged)
    return MaterializedVectorState(
        abi=abi,
        is64=eff_is64,
        arg_vals=tuple(arg_vals),
        named_buf_locs=named_buf_locs,
        arg_buf_locs=arg_buf_locs,
        alloc_writes=alloc_writes,
        mem_regions=mem_regions,
        mock_override_keys=tuple(sorted(str(k) for k in tv.mock_overrides.keys())),
    )


@dataclass
class ExecResult:
    ok: bool
    ret_val: int = 0
    insn_count: int = 0
    error: str = ""
    api_calls: List[Tuple[str, Tuple[int, ...]]] = field(default_factory=list)
    arg_buffers: Dict[int, bytes] = field(default_factory=dict)
    named_buffers: Dict[str, bytes] = field(default_factory=dict)
    watched_mem: Dict[str, bytes] = field(default_factory=dict)
    callee_saved_ok: bool = True
    rsp_balanced: bool = True
    observed_mem_reads: Tuple[Tuple[int, int], ...] = ()
    observed_arg_indices: Optional[Tuple[int, ...]] = None
    observed_mock_events: Tuple[Tuple[int, str, int, str], ...] = ()
    input_observation_complete: bool = False
    input_observation_reason: str = ""
    hit_vas: Tuple[int, ...] = ()
    observed_arg_masks: Tuple[Tuple[int, int], ...] = ()
    stopped_at_stop_va: Optional[int] = None


@dataclass
class DiffReport:
    total: int
    passed: int
    failed: int
    avg_orig_insns: float
    avg_cand_insns: float
    reduction_pct: float
    failures: List[Dict[str, Any]] = field(default_factory=list)
    coverage_passed: int = 0
    correctness_passed: int = 0
    reference_errors: List[Dict[str, Any]] = field(default_factory=list)
    bail_hits: int = 0
    per_vector_outcomes: List[Dict[str, Any]] = field(default_factory=list)
    stop_va_hits: int = 0
    stopped_at_stop_vas: List[int] = field(default_factory=list)

    def consistency_errors(self, vectors: Optional[Sequence[TestVector]] = None) -> List[str]:
        """Check the indexed records before any consumer can credit a pass."""
        counts = (self.total, self.passed, self.failed, self.bail_hits)
        if any(type(n) is not int or n < 0 for n in counts):
            return ["invalid_counts"]
        if any(not isinstance(items, (list, tuple)) for items in
               (self.per_vector_outcomes, self.failures, self.reference_errors)):
            return ["invalid_record_list"]
        errors = []
        if self.total != self.passed + self.failed or self.bail_hits > self.failed:
            errors.append("inconsistent_counts")
        if vectors is not None and len(vectors) != self.total:
            errors.append("diff_report_total_mismatch")
        if len(self.per_vector_outcomes) != self.total:
            return errors + ["per_vector_outcomes_len_mismatch"]
        failed, ref_errors = set(), set()
        for i, row in enumerate(self.per_vector_outcomes):
            if (not isinstance(row, dict) or type(row.get("index")) is not int
                    or row["index"] != i):
                return errors + [f"invalid_outcome_index({i})"]
            if vectors is not None and (i >= len(vectors) or row.get("vector") != vectors[i].name):
                errors.append(f"vector_mismatch({i})")
            status = row.get("status")
            if status not in ("passed", "candidate_failed", "reference_error"):
                errors.append(f"unknown_status({i})")
            if status != "passed":
                failed.add(i)
            if status == "reference_error":
                ref_errors.add(i)
            if row.get("orig_ok") is not (status != "reference_error") or type(row.get("cand_ok")) is not bool:
                errors.append(f"inconsistent_execution({i})")
            if status == "passed" and (row.get("cand_ok") is not True or row.get("mismatches")
                                       or row.get("orig_error") or row.get("cand_error")):
                errors.append(f"contradictory_pass({i})")
        if len(failed) != self.failed:
            errors.append("outcome_count_mismatch")
        for label, details, expected in (("failures", self.failures, failed),
                                         ("reference_errors", self.reference_errors, ref_errors)):
            seen = set()
            for row in details:
                idx = row.get("index") if isinstance(row, dict) else None
                if (type(idx) is not int or idx not in expected or idx in seen
                        or row.get("vector") != self.per_vector_outcomes[idx].get("vector")):
                    errors.append(f"invalid_{label}_entry")
                    break
                seen.add(idx)
            if seen != expected:
                errors.append(f"{label}_index_mismatch")
        return errors

    @property
    def all_passed(self) -> bool:
        return self.failed == 0 and not self.consistency_errors() and self.total > 0

    @property
    def execution_success(self) -> bool:
        """True iff both reference and candidate completed execution on all vectors (not branch coverage!)."""
        return self.coverage_passed == self.total and self.total > 0

    @property
    def coverage_ok(self) -> bool:
        """Deprecated alias for `execution_success` (does NOT measure program branch coverage)."""
        return self.execution_success

    @property
    def correctness_ok(self) -> bool:
        return self.correctness_passed == self.total and self.total > 0


# Mock handler signature: (uc, args_tuple, state_dict) -> int return value
MockFn = Callable[[unicorn.Uc, Tuple[int, ...], Dict[str, Any]], int]


def _page_align_down(addr: int) -> int:
    return addr & ~0xFFF


def _page_align_up(size: int) -> int:
    return (size + 0xFFF) & ~0xFFF


def _load_windows_apiset_map() -> Dict[str, str]:
    """Statically parse Windows 10/11 API-set schema v6 (`apisetschema.dll`)."""
    mapping: Dict[str, str] = {}
    p = r"C:\Windows\System32\apisetschema.dll"
    if not os.path.exists(p):
        return mapping
    try:
        pe_as = pefile.PE(p, fast_load=True)
        sec = next((s for s in pe_as.sections if s.Name.rstrip(b"\x00") == b".apiset"), None)
        if sec is None:
            return mapping
        data = sec.get_data()
        ver, _sz, _flags, count, entry_off = struct.unpack_from("<IIIII", data, 0)
        if ver != 6:
            return mapping
        for i in range(count):
            eoff = entry_off + i * 24
            _ef, name_off, name_len, _hl, val_off, val_cnt = struct.unpack_from("<IIIIII", data, eoff)
            api_name = data[name_off : name_off + name_len].decode("utf-16le", errors="ignore").lower()
            host_dll = ""
            for j in range(val_cnt):
                voff = val_off + j * 20
                _vf, _vn_off, vn_len, vv_off, vv_len = struct.unpack_from("<IIIII", data, voff)
                if vn_len == 0 and vv_len > 0:
                    host_dll = data[vv_off : vv_off + vv_len].decode("utf-16le", errors="ignore").lower()
                    break
            if host_dll:
                mapping[api_name] = host_dll
                if not api_name.endswith(".dll"):
                    mapping[api_name + ".dll"] = host_dll
    except Exception:
        pass
    return mapping


_APISET_CACHE: Optional[Dict[str, str]] = None


def _resolve_sys_dll_name(name: str) -> str:
    global _APISET_CACHE
    if _APISET_CACHE is None:
        _APISET_CACHE = _load_windows_apiset_map()
    key = os.path.basename(name.replace("/", "\\")).lower()
    if not key:
        return ""
    if not key.endswith((".dll", ".exe")):
        key += ".dll"
    if key in _APISET_CACHE:
        return _APISET_CACHE[key]
    stem = key[:-4] if key.endswith(".dll") else key
    if stem in _APISET_CACHE:
        return _APISET_CACHE[stem]
    if key.startswith("api-ms-win-core-com-"):
        return "combase.dll"
    if key.startswith("api-ms-win-crt-"):
        return "ucrtbase.dll"
    if key.startswith(("api-ms-win-core-", "api-ms-win-downlevel-", "ext-ms-")):
        return "kernelbase.dll"
    if key.startswith("api-ms-win-security-"):
        return "advapi32.dll"
    return key


def install_spoof_cpuid_hook(uc: unicorn.Uc) -> None:
    """Spoof Intel CPUID (clearing Hypervisor Present bit 31) for VMP 3.6+ anti-VM checks."""
    def _on_cpuid(u: unicorn.Uc, _ud: Any) -> int:
        eax = u.reg_read(x86_const.UC_X86_REG_EAX)
        if eax == 0:
            u.reg_write(x86_const.UC_X86_REG_EAX, 0x16)
            u.reg_write(x86_const.UC_X86_REG_EBX, 0x756E6547)
            u.reg_write(x86_const.UC_X86_REG_EDX, 0x49656E69)
            u.reg_write(x86_const.UC_X86_REG_ECX, 0x6C65746E)
        elif eax == 1:
            u.reg_write(x86_const.UC_X86_REG_EAX, 0x000906EA)
            u.reg_write(x86_const.UC_X86_REG_EBX, 0x00100800)
            u.reg_write(x86_const.UC_X86_REG_ECX, 0x7FFAFBBF)  # bit 31 (hypervisor) = 0
            u.reg_write(x86_const.UC_X86_REG_EDX, 0xBFEBFBFF)
        elif eax == 0x80000000:
            u.reg_write(x86_const.UC_X86_REG_EAX, 0x80000008)
            u.reg_write(x86_const.UC_X86_REG_EBX, 0)
            u.reg_write(x86_const.UC_X86_REG_ECX, 0)
            u.reg_write(x86_const.UC_X86_REG_EDX, 0)
        else:
            u.reg_write(x86_const.UC_X86_REG_EAX, 0)
            u.reg_write(x86_const.UC_X86_REG_EBX, 0)
            u.reg_write(x86_const.UC_X86_REG_ECX, 0)
            u.reg_write(x86_const.UC_X86_REG_EDX, 0)
        return 1
    uc.hook_add(unicorn.UC_HOOK_INSN, _on_cpuid, None, 1, 0, x86_const.UC_X86_INS_CPUID)


class CodeImage:
    """Represents either raw code bytes at a base VA or a PE image mapped at ImageBase."""

    def __init__(
        self,
        segments: Sequence[Tuple[int, bytes]],
        entry_va: int,
        iat_stubs: Optional[Dict[int, str]] = None,
        ro_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        rwx_exec_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        image_base: Optional[int] = None,
        sys_exports: Optional[Dict[int, str]] = None,
        oep_va: Optional[int] = None,
        exec_sections: Optional[Sequence[Tuple[str, int, int]]] = None,
        spoof_cpuid: bool = False,
    ):
        self.segments = list(segments)
        self.entry_va = entry_va
        self.iat_stubs = dict(iat_stubs or {})
        self.ro_ranges = list(ro_ranges or [])
        self.rwx_exec_ranges = list(rwx_exec_ranges or [])
        self.image_base = image_base if image_base is not None else (self.segments[0][0] if self.segments else DEFAULT_CODE_BASE)
        self.sys_exports: Dict[int, str] = dict(sys_exports or {})
        self.oep_va: Optional[int] = oep_va
        self.exec_sections: List[Tuple[str, int, int]] = list(exec_sections or [])
        self.spoof_cpuid: bool = spoof_cpuid

    def build_address_mocks(self, mock_handlers: Dict[str, MockFn]) -> Dict[int, Tuple[str, MockFn]]:
        """Map short API names in `mock_handlers` to every resolved system DLL export VA."""
        out: Dict[int, Tuple[str, MockFn]] = {}
        for va, full in self.sys_exports.items():
            short = full.split("!")[-1]
            fn = mock_handlers.get(full) or mock_handlers.get(short)
            if fn is not None:
                out[va] = (short, fn)
        return out

    @classmethod
    def from_raw(cls, code: bytes, base_va: int = DEFAULT_CODE_BASE, entry_va: Optional[int] = None) -> "CodeImage":
        return cls([(base_va, code)], entry_va if entry_va is not None else base_va, image_base=base_va)

    @classmethod
    def from_pe(cls, pe_path_or_bytes: Any, entry_va: int, *, allow_x86: bool = False) -> "CodeImage":
        raw = pe_path_or_bytes if isinstance(pe_path_or_bytes, (bytes, bytearray)) else open(pe_path_or_bytes, "rb").read()
        pe = pefile.PE(data=raw, fast_load=False)
        machine = pe.FILE_HEADER.Machine
        magic = pe.OPTIONAL_HEADER.Magic
        if not allow_x86 and (machine != 0x8664 or magic != 0x20B):
            raise ValueError(
                f"Unsupported PE architecture: Machine=0x{machine:x}, Magic=0x{magic:x} "
                f"(PE32 x86 is unsupported by the x64 win64 pipeline; expected AMD64 PE32+ 0x8664/0x20b)"
            )
        ib = pe.OPTIONAL_HEADER.ImageBase
        img_sz = _page_align_up(pe.OPTIONAL_HEADER.SizeOfImage)
        buf = bytearray(img_sz)
        hdr_sz = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(raw), img_sz)
        buf[:hdr_sz] = raw[:hdr_sz]
        ro_ranges: List[Tuple[int, int]] = []
        rwx_exec_ranges: List[Tuple[int, int]] = []
        exec_sections: List[Tuple[str, int, int]] = []
        for s in pe.sections:
            snm = s.Name.rstrip(b"\x00").decode(errors="ignore")
            va = s.VirtualAddress
            raw_data = s.get_data()
            end = min(va + len(raw_data), img_sz)
            if va < end:
                buf[va:end] = raw_data[: end - va]
            sec_lo = ib + va
            sec_hi = ib + va + max(s.Misc_VirtualSize, len(raw_data))
            if (s.Characteristics & 0x20000000) != 0:  # IMAGE_SCN_MEM_EXECUTE
                exec_sections.append((snm, sec_lo, sec_hi))
            if (s.Characteristics & 0x80000000) == 0:  # not IMAGE_SCN_MEM_WRITE
                ro_ranges.append((sec_lo, sec_hi))
            elif (s.Characteristics & 0x20000000) != 0:  # RWX section (e.g. Themida .vlizer / .vmp)
                rwx_exec_ranges.append((sec_lo, sec_hi))
        iat_stubs: Dict[int, str] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode(errors="ignore")
                for imp in entry.imports:
                    name = imp.name.decode(errors="ignore") if imp.name else f"ord_{imp.ordinal}"
                    iat_stubs[imp.address] = f"{dll}!{name}"
        return cls(
            [(ib, bytes(buf))],
            entry_va,
            iat_stubs=iat_stubs,
            ro_ranges=ro_ranges,
            rwx_exec_ranges=rwx_exec_ranges,
            image_base=ib,
            exec_sections=exec_sections,
        )

    @classmethod
    def from_pe_after_ep(
        cls,
        pe_path_or_bytes: Any,
        target_entry_va: int,
        stop_apis: Sequence[str] = ("GetSystemTimeAsFileTime", "_initterm_e", "__set_app_type"),
        stop_va: Optional[int] = None,
        stop_on_text: bool = False,
        max_steps: int = 0,
        timeout_s: int = 120,
        map_system_dlls: bool = True,
        spoof_cpuid: bool = False,
        preload_dlls: Sequence[str] = (),
        ignore_text_code_caves: bool = True,
        wait_for_crt_init: bool = False,
    ) -> "CodeImage":
        """
        Safely emulate a packed / EP-initialized x64 PE's EntryPoint inside Unicorn
        (including VMProtect 3.0–3.8+ with LZMA packing, direct `syscall` SSNs via
        `\\KnownDlls\\ntdll.dll`, anti-ScyllaHide `ProbeForWrite` checks, API-set
        forwarded imports via `apisetschema.dll`, and x64 SEH `#DB` single-step
        `UNWIND_INFO` traps) until reaching OEP / `.text` / `stop_apis` / `stop_va`,
        then snapshot the unpacked PE image + allocated runtime heap pages + resolved
        export map into a ready-to-lift `CodeImage`.
        Zero host execution: system DLLs are only parsed statically from disk.
        """
        base_img = cls.from_pe(pe_path_or_bytes, target_entry_va)
        pe_name = os.path.basename(pe_path_or_bytes) if isinstance(pe_path_or_bytes, str) else "target.exe"
        raw = pe_path_or_bytes if isinstance(pe_path_or_bytes, (bytes, bytearray)) else open(pe_path_or_bytes, "rb").read()
        pe = pefile.PE(data=raw, fast_load=False)
        if pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise ValueError("from_pe_after_ep currently supports x86-64 PE32+ images")

        ib = pe.OPTIONAL_HEADER.ImageBase
        ep_va = ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        img_sz = len(base_img.segments[0][1])

        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mapped: List[Tuple[int, int]] = []

        def ensure_mapped(addr: int, size: int) -> None:
            start = _page_align_down(addr)
            end = _page_align_up(addr + max(size, 1))
            cur = start
            while cur < end:
                covered = False
                for ms, me in mapped:
                    if ms <= cur < me:
                        cur = me
                        covered = True
                        break
                if not covered:
                    next_end = end
                    for ms, _ in mapped:
                        if cur < ms < next_end:
                            next_end = ms
                    uc.mem_map(cur, next_end - cur, unicorn.UC_PROT_ALL)
                    mapped.append((cur, next_end))
                    cur = next_end

        ensure_mapped(ib, img_sz)
        uc.mem_write(ib, base_img.segments[0][1])
        ensure_mapped(DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE)
        ensure_mapped(DEFAULT_RET_SENTINEL, 0x1000)
        uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90\x90\x90\x90")
        ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
        ensure_mapped(DEFAULT_HEAP_BASE, 0x8000000)
        uc.mem_write(DEFAULT_HEAP_BASE + 0x70, struct.pack("<II", 0x2, 0x0))
        setup_windows_teb_peb(uc, True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, ib, ensure_mapped, DEFAULT_HEAP_BASE)
        ensure_mapped(DEFAULT_TEB_VA + 0x10000, 0x20000)

        heap_cur = [DEFAULT_HEAP_BASE + 0x1000]
        dll_start = 0x77000000
        dll_cursor = [dll_start]
        dll_map: Dict[str, Tuple[int, int]] = {}
        sys_exports: Dict[int, str] = {}
        exp_by_name: Dict[str, int] = {}
        ssn_map: Dict[int, str] = {}
        ldr_entries: List[int] = []
        str_cursor = [DEFAULT_TEB_VA + 0x8000]

        def load_sys_dll(name: str) -> Tuple[int, int]:
            if not map_system_dlls or not name:
                return 0, 0
            key = _resolve_sys_dll_name(name)
            if not key:
                return 0, 0
            if key in dll_map:
                return dll_map[key]
            p = os.path.join(r"C:\Windows\System32", key)
            if not os.path.exists(p):
                return 0, 0
            dpe = pefile.PE(p)
            dimg = dpe.get_memory_mapped_image()
            dsz = (len(dimg) + 0xFFFF) & ~0xFFFF
            dva = dll_cursor[0]
            dll_cursor[0] += dsz + 0x10000
            ensure_mapped(dva, dsz)
            uc.mem_write(dva, dimg)
            dll_map[key] = (dva, dsz)
            if hasattr(dpe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in dpe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        enm = exp.name.decode(errors="ignore")
                        eva = dva + exp.address
                        sys_exports[eva] = f"{key}!{enm}"
                        exp_by_name.setdefault(enm, eva)
                        if key == "ntdll.dll" and enm.startswith("Nt"):
                            stub_b = dimg[exp.address : exp.address + 12]
                            if len(stub_b) >= 8 and stub_b[:4] == b"\x4c\x8b\xd1\xb8":
                                ssn_map[struct.unpack_from("<I", stub_b, 4)[0]] = enm
            return dva, dsz

        def add_ldr_mod(full_name: str, base_name: str, mod_base: int, mod_size: int) -> None:
            ent_va = DEFAULT_TEB_VA + 0x5000 + len(ldr_entries) * 0x100
            fn_b = full_name.encode("utf-16le") + b"\x00\x00"
            bn_b = base_name.encode("utf-16le") + b"\x00\x00"
            fn_va = str_cursor[0]
            uc.mem_write(fn_va, fn_b)
            str_cursor[0] += (len(fn_b) + 15) & ~15
            bn_va = str_cursor[0]
            uc.mem_write(bn_va, bn_b)
            str_cursor[0] += (len(bn_b) + 15) & ~15
            uc.mem_write(ent_va + 0x30, struct.pack("<Q", mod_base))
            uc.mem_write(ent_va + 0x40, struct.pack("<I", mod_size))
            uc.mem_write(ent_va + 0x48, struct.pack("<HHIQ", len(fn_b) - 2, len(fn_b), 0, fn_va))
            uc.mem_write(ent_va + 0x58, struct.pack("<HHIQ", len(bn_b) - 2, len(bn_b), 0, bn_va))
            ldr_entries.append(ent_va)

        if map_system_dlls:
            eff_preload = list(preload_dlls) if preload_dlls else [
                "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll",
                "advapi32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll",
                "wininet.dll", "gdi32.dll", "combase.dll", "ucrtbase.dll",
            ]
            add_ldr_mod(rf"C:\Windows\System32\{pe_name}", pe_name, ib, img_sz)
            for dll in eff_preload:
                dva, dsz = load_sys_dll(dll)
                if dva:
                    add_ldr_mod(rf"C:\Windows\System32\{dll}", dll, dva, dsz)
            for list_off, ent_off in ((0x10, 0x00), (0x20, 0x10), (0x30, 0x20)):
                head = DEFAULT_LDR_VA + list_off
                nodes = [head] + [e + ent_off for e in ldr_entries]
                for idx_n, nd in enumerate(nodes):
                    uc.mem_write(nd, struct.pack("<QQ", nodes[(idx_n + 1) % len(nodes)], nodes[(idx_n - 1) % len(nodes)]))

        stubs: Dict[int, str] = {}
        cur_stub = DEFAULT_STUB_BASE
        for iat_va, sym_name in base_img.iat_stubs.items():
            uc.mem_write(cur_stub, b"\xc3")
            ensure_mapped(iat_va, 8)
            uc.mem_write(iat_va, struct.pack("<Q", cur_stub))
            stubs[cur_stub] = sym_name
            cur_stub += 0x10

        rsp0 = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
        uc.mem_write(rsp0, struct.pack("<Q", DEFAULT_RET_SENTINEL))
        uc.reg_write(x86_const.UC_X86_REG_RSP, rsp0)

        def read_cstr(u: unicorn.Uc, ptr: int) -> str:
            if not ptr:
                return ""
            out = bytearray()
            for i in range(128):
                b = bytes(u.mem_read(ptr + i, 1))[0]
                if b == 0:
                    break
                out.append(b)
            return out.decode(errors="replace")

        def read_wstr(u: unicorn.Uc, ptr: int) -> str:
            if not ptr:
                return ""
            out = bytearray()
            for i in range(0, 256, 2):
                ch = bytes(u.mem_read(ptr + i, 2))
                if ch == b"\x00\x00":
                    break
                out.extend(ch)
            return out.decode("utf-16le", errors="replace")

        def read_ustr(u: unicorn.Uc, ustr_ptr: int) -> str:
            if not ustr_ptr:
                return ""
            slen = struct.unpack("<H", bytes(u.mem_read(ustr_ptr, 2)))[0]
            sptr = struct.unpack("<Q", bytes(u.mem_read(ustr_ptr + 8, 8)))[0]
            if not sptr or slen == 0 or slen > 1024:
                return ""
            return bytes(u.mem_read(sptr, slen)).decode("utf-16le", errors="replace")

        def on_cpuid(u: unicorn.Uc, _ud: Any) -> bool:
            leaf = u.reg_read(x86_const.UC_X86_REG_EAX)
            if leaf == 0:
                u.reg_write(x86_const.UC_X86_REG_EAX, 0x16)
                u.reg_write(x86_const.UC_X86_REG_EBX, 0x756E6547)
                u.reg_write(x86_const.UC_X86_REG_EDX, 0x49656E69)
                u.reg_write(x86_const.UC_X86_REG_ECX, 0x6C65746E)
            elif leaf == 1:
                u.reg_write(x86_const.UC_X86_REG_EAX, 0x000906EA)
                u.reg_write(x86_const.UC_X86_REG_EBX, 0x00100800)
                u.reg_write(x86_const.UC_X86_REG_ECX, 0x7FFAFBBF)
                u.reg_write(x86_const.UC_X86_REG_EDX, 0xBFEBFBFF)
            else:
                u.reg_write(x86_const.UC_X86_REG_EAX, 0)
                u.reg_write(x86_const.UC_X86_REG_EBX, 0)
                u.reg_write(x86_const.UC_X86_REG_ECX, 0)
                u.reg_write(x86_const.UC_X86_REG_EDX, 0)
            return True

        if spoof_cpuid:
            uc.hook_add(unicorn.UC_HOOK_INSN, on_cpuid, None, 1, 0, x86_const.UC_X86_INS_CPUID)

        sec_handles: Dict[int, Tuple[str, int, int]] = {}
        next_h = [0x3000]
        thread_hidden = [False]
        stop_api_set = set() if wait_for_crt_init else set(stop_apis)
        oep_hit: List[Optional[int]] = [None]

        def handle_api_or_syscall(u: unicorn.Uc, nm: str, a1: int, a2: int, a3: int, a4: int, rsp: int) -> int:
            short = nm.split("!")[-1]
            if short in stop_api_set:
                u.emu_stop()
                return 0
            if "OpenFile" in short or "CreateFile" in short:
                return 0xC0000034
            if "QueryInformationProcess" in short:
                cls_id = a2 & 0xFFFFFFFF
                ret_len_ptr = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x28, 8)))[0]
                if (a3 and (a3 & 3) != 0) or (ret_len_ptr and (ret_len_ptr & 3) != 0):
                    return 0x80000002  # STATUS_DATATYPE_MISALIGNMENT (ProbeForWrite)
                if (a3 and a3 < 0x10000) or (ret_len_ptr and ret_len_ptr < 0x10000):
                    return 0xC0000005
                if cls_id == 7:
                    if a3:
                        u.mem_write(a3, struct.pack("<Q", 0))
                    if ret_len_ptr:
                        u.mem_write(ret_len_ptr, struct.pack("<I", 8))
                    return 0
                if cls_id == 0x1E:
                    if a3:
                        u.mem_write(a3, struct.pack("<Q", 0))
                    if ret_len_ptr:
                        u.mem_write(ret_len_ptr, struct.pack("<I", 8))
                    return 0xC0000353
                if cls_id == 0x1F:
                    if a3:
                        u.mem_write(a3, struct.pack("<I", 1))
                    if ret_len_ptr:
                        u.mem_write(ret_len_ptr, struct.pack("<I", 4))
                    return 0
                if cls_id == 0 and a3 and a4 >= 48:
                    u.mem_write(a3, b"\x00" * 48)
                    u.mem_write(a3 + 8, struct.pack("<Q", DEFAULT_PEB_VA))
                    u.mem_write(a3 + 32, struct.pack("<Q", 0x1000))
                return 0
            if "CreateDebugObject" in short:
                h = next_h[0]
                next_h[0] += 4
                sec_handles[h] = ("DebugObject", 0, 0)
                if a1:
                    u.mem_write(a1, struct.pack("<Q", h))
                return 0
            if "QueryObject" in short:
                cls_id = a2 & 0xFFFFFFFF
                ret_len_ptr = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x28, 8)))[0]
                if cls_id == 2:
                    if a4 < 0x80 or a3 == 0:
                        if ret_len_ptr:
                            u.mem_write(ret_len_ptr, struct.pack("<I", 0x100))
                        return 0xC0000004
                    u.mem_write(a3, b"\x00" * min(a4, 0x100))
                    u.mem_write(a3 + 0x10, struct.pack("<II", 1, 1))
                    if ret_len_ptr:
                        u.mem_write(ret_len_ptr, struct.pack("<I", 0x80))
                return 0
            if "SetInformationThread" in short:
                if (a2 & 0xFFFFFFFF) == 0x11:
                    if a4 != 0 or a3 != 0:
                        return 0xC0000004
                    thread_hidden[0] = True
                return 0
            if "QueryInformationThread" in short:
                if (a2 & 0xFFFFFFFF) == 0x11:
                    ret_len_ptr = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x28, 8)))[0]
                    if a4 != 1:
                        return 0xC0000004
                    if a3:
                        u.mem_write(a3, b"\x01" if thread_hidden[0] else b"\x00")
                    if ret_len_ptr:
                        u.mem_write(ret_len_ptr, struct.pack("<I", 1))
                return 0
            if "QuerySystemInformation" in short:
                cls_id = a1 & 0xFFFFFFFF
                if cls_id == 0x23 and a2:
                    u.mem_write(a2, b"\x00\x01")
                elif cls_id == 0x67 and a2 and a3 >= 8:
                    u.mem_write(a2, struct.pack("<II", 8, 1))
                return 0
            if short in ("NtClose", "ZwClose"):
                if a1 in sec_handles:
                    del sec_handles[a1]
                    return 0
                return 0xC0000008
            if "OpenSection" in short:
                obj_name_ptr = struct.unpack("<Q", bytes(u.mem_read(a3 + 0x10, 8)))[0] if a3 else 0
                s = read_ustr(u, obj_name_ptr)
                bn = s.replace("/", "\\").split("\\")[-1] if s else "ntdll.dll"
                dva, dsz = load_sys_dll(bn)
                h = next_h[0]
                next_h[0] += 4
                sec_handles[h] = (bn, dva, dsz)
                if a1:
                    u.mem_write(a1, struct.pack("<Q", h))
                return 0
            if "MapViewOfSection" in short:
                bn, dva, dsz = sec_handles.get(a1, ("ntdll.dll",) + dll_map.get("ntdll.dll", (0, 0)))
                if a3:
                    u.mem_write(a3, struct.pack("<Q", dva))
                vsz_ptr = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x38, 8)))[0]
                if vsz_ptr:
                    u.mem_write(vsz_ptr, struct.pack("<Q", dsz))
                return 0
            if "ProtectVirtualMemory" in short:
                oldp = struct.unpack("<Q", bytes(u.mem_read(rsp + 0x28, 8)))[0]
                if oldp and oldp >= 0x10000:
                    u.mem_write(oldp, struct.pack("<I", 0x40))
                return 0
            if "AllocateVirtualMemory" in short:
                req_sz = struct.unpack("<Q", bytes(u.mem_read(a4, 8)))[0] if a4 else 0x10000
                req_sz = max(_page_align_up(req_sz), 0x10000)
                p = _page_align_up(heap_cur[0])
                heap_cur[0] = p + req_sz
                if a2:
                    u.mem_write(a2, struct.pack("<Q", p))
                if a4:
                    u.mem_write(a4, struct.pack("<Q", req_sz))
                return 0
            if "QueryVirtualMemory" in short:
                if a4:
                    u.mem_write(a4, struct.pack("<QQIQIII", a2 & ~0xFFF, ib, 0x40, 0x100000, 0x1000, 0x40, 0x1000000))
                return 0
            if short in ("RtlAllocateHeap", "HeapAlloc"):
                req_sz = max((a3 + 0xF) & ~0xF, 0x10)
                p = heap_cur[0]
                heap_cur[0] += req_sz
                return p
            if short == "GetProcessHeap":
                return DEFAULT_HEAP_BASE
            if short == "VirtualAlloc":
                req_sz = max(_page_align_up(a2), 0x1000)
                p = _page_align_up(heap_cur[0])
                heap_cur[0] = p + req_sz
                return p
            if short == "VirtualProtect":
                if a4:
                    u.mem_write(a4, struct.pack("<I", 0x40))
                return 1
            if short == "GetSystemInfo":
                if a1:
                    u.mem_write(a1 + 4, struct.pack("<I", 0x1000))
                return 0
            if short == "VirtualQuery":
                if a2:
                    u.mem_write(a2, struct.pack("<QQIQIII", a1 & ~0xFFF, ib, 0x40, 0x100000, 0x1000, 0x40, 0x1000000))
                return 48
            if short in ("GetModuleHandleA", "GetModuleHandleW", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"):
                if a1 == 0:
                    return ib
                s = read_wstr(u, a1) if short.endswith("W") else read_cstr(u, a1)
                return load_sys_dll(s)[0]
            if short == "LdrLoadDll":
                s = read_ustr(u, a3)
                dva, _ = load_sys_dll(s) if s else (0, 0)
                if a4:
                    u.mem_write(a4, struct.pack("<Q", dva))
                return 0 if dva else 0xC0000135
            if short == "GetProcAddress":
                fn = read_cstr(u, a2) if a2 >= 0x10000 else ""
                return exp_by_name.get(fn, 0)
            if short in ("RtlEncodePointer", "RtlDecodePointer"):
                return a1
            if short in ("GetCurrentProcessId",):
                return 0x1000
            if short in ("GetCurrentThreadId",):
                return 0x1004
            if short == "GetSystemTimeAsFileTime":
                if a1 >= 0x10000:
                    u.mem_write(a1, struct.pack("<Q", 0x01DB000000000000))
                return 0
            if short == "QueryPerformanceCounter":
                if a1 >= 0x10000:
                    u.mem_write(a1, struct.pack("<Q", 0x12345678))
                return 1
            if short in ("GetTickCount", "GetTickCount64"):
                return 0x10000
            if short in ("FlsAlloc", "TlsAlloc"):
                slot = next_h[0] & 0x3F
                next_h[0] += 1
                return slot
            if short in ("FlsSetValue", "TlsSetValue"):
                return 1
            if short in ("FlsGetValue", "TlsGetValue"):
                return 0
            if short in ("GetLastError", "SetLastError"):
                return 0
            if short in ("InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx", "DeleteCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "RtlEnterCriticalSection", "RtlLeaveCriticalSection"):
                return 1
            if short in ("HeapCreate",):
                return DEFAULT_HEAP_BASE
            if short in ("HeapFree", "RtlFreeHeap"):
                return 1
            if short in ("HeapSize", "RtlSizeHeap"):
                return 0x100
            if short in ("GetStdHandle",):
                return 0x10
            if short in ("GetFileType",):
                return 2  # FILE_TYPE_CHAR
            if short in ("GetACP", "GetOEMCP"):
                return 65001
            if short == "GetCPInfo":
                if a2 >= 0x10000:
                    u.mem_write(a2, struct.pack("<I", 1) + b"\x3f\x00" + b"\x00" * 14)
                return 1
            if short == "GetCommandLineA":
                p = str_cursor[0]
                s_b = f"{pe_name}\x00".encode("ascii", errors="ignore")
                u.mem_write(p, s_b)
                str_cursor[0] += (len(s_b) + 15) & ~15
                return p
            if short == "GetCommandLineW":
                p = str_cursor[0]
                s_b = f"{pe_name}\x00".encode("utf-16le")
                u.mem_write(p, s_b)
                str_cursor[0] += (len(s_b) + 15) & ~15
                return p
            if short == "GetEnvironmentStringsW":
                p = str_cursor[0]
                env_b = "PATH=C:\\Windows\\System32\x00\x00".encode("utf-16le")
                u.mem_write(p, env_b)
                str_cursor[0] += (len(env_b) + 15) & ~15
                return p
            if short == "GetEnvironmentStrings":
                p = str_cursor[0]
                env_b = b"PATH=C:\\Windows\\System32\x00\x00"
                u.mem_write(p, env_b)
                str_cursor[0] += (len(env_b) + 15) & ~15
                return p
            if short in ("FreeEnvironmentStringsW", "FreeEnvironmentStringsA"):
                return 1
            if short in ("GetStartupInfoW", "GetStartupInfoA"):
                if a1 >= 0x10000:
                    u.mem_write(a1, struct.pack("<I", 104) + b"\x00" * 100)
                return 0
            if short == "GetModuleFileNameW":
                if a2 >= 0x10000 and a3 > 1:
                    fp = f"C:\\Windows\\System32\\{pe_name}"
                    fp = fp[: max(a3 - 1, 1)]
                    u.mem_write(a2, (fp + "\x00").encode("utf-16le"))
                    return len(fp)
                return 0
            if short == "GetModuleFileNameA":
                if a2 >= 0x10000 and a3 > 1:
                    fp = f"C:\\Windows\\System32\\{pe_name}"
                    fp = fp[: max(a3 - 1, 1)]
                    u.mem_write(a2, (fp + "\x00").encode("ascii", errors="ignore"))
                    return len(fp)
                return 0
            if short in ("WideCharToMultiByte", "MultiByteToWideChar"):
                return 1
            if short in ("GetStringTypeW", "LCMapStringW", "LCMapStringEx"):
                return 1
            if short in ("FatalExit", "TerminateProcess", "ExitProcess"):
                u.emu_stop()
                return 0
            return 0 if nm.startswith(("ntdll.dll!", "SYS:")) else 1

        def on_syscall(u: unicorn.Uc, _ud: Any) -> None:
            ssn = u.reg_read(x86_const.UC_X86_REG_EAX)
            nm = "SYS:" + ssn_map.get(ssn, f"Syscall_{ssn:#x}")
            a1, a2, a3, a4 = (
                u.reg_read(r)
                for r in (
                    x86_const.UC_X86_REG_R10,
                    x86_const.UC_X86_REG_RDX,
                    x86_const.UC_X86_REG_R8,
                    x86_const.UC_X86_REG_R9,
                )
            )
            rsp = u.reg_read(x86_const.UC_X86_REG_RSP)
            rv = handle_api_or_syscall(u, nm, a1, a2, a3, a4, rsp)
            u.reg_write(x86_const.UC_X86_REG_RAX, rv & 0xFFFFFFFFFFFFFFFF)

        uc.hook_add(unicorn.UC_HOOK_INSN, on_syscall, None, 1, 0, x86_const.UC_X86_INS_SYSCALL)

        def on_dll(u: unicorn.Uc, addr: int, _size: int, _ud: Any) -> None:
            nm = sys_exports.get(addr)
            if nm is None:
                return
            a1, a2, a3, a4 = (
                u.reg_read(r)
                for r in (
                    x86_const.UC_X86_REG_RCX,
                    x86_const.UC_X86_REG_RDX,
                    x86_const.UC_X86_REG_R8,
                    x86_const.UC_X86_REG_R9,
                )
            )
            rsp = u.reg_read(x86_const.UC_X86_REG_RSP)
            rv = handle_api_or_syscall(u, nm, a1, a2, a3, a4, rsp)
            u.reg_write(x86_const.UC_X86_REG_RAX, rv & 0xFFFFFFFFFFFFFFFF)
            ret_addr = struct.unpack("<Q", bytes(u.mem_read(rsp, 8)))[0]
            u.reg_write(x86_const.UC_X86_REG_RSP, rsp + 8)
            u.reg_write(x86_const.UC_X86_REG_RIP, ret_addr)

        def on_stub(u: unicorn.Uc, addr: int, _size: int, _ud: Any) -> None:
            nm = stubs.get(addr)
            if nm is None:
                return
            a1, a2, a3, a4 = (
                u.reg_read(r)
                for r in (
                    x86_const.UC_X86_REG_RCX,
                    x86_const.UC_X86_REG_RDX,
                    x86_const.UC_X86_REG_R8,
                    x86_const.UC_X86_REG_R9,
                )
            )
            rsp = u.reg_read(x86_const.UC_X86_REG_RSP)
            rv = handle_api_or_syscall(u, nm, a1, a2, a3, a4, rsp)
            u.reg_write(x86_const.UC_X86_REG_RAX, rv & 0xFFFFFFFFFFFFFFFF)

        # Range-restricted JIT hooks (native speed during LZMA/VM unpacking!)
        uc.hook_add(unicorn.UC_HOOK_CODE, on_dll, begin=dll_start, end=0x7F000000)
        uc.hook_add(unicorn.UC_HOOK_CODE, on_stub, begin=DEFAULT_STUB_BASE, end=DEFAULT_STUB_BASE + 0x40000)

        if stop_va is not None:
            def on_stop_va(u: unicorn.Uc, addr: int, _sz: int, _ud: Any) -> None:
                oep_hit[0] = addr
                u.emu_stop()
            uc.hook_add(unicorn.UC_HOOK_CODE, on_stop_va, begin=stop_va, end=stop_va)

        if stop_on_text:
            text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
            if text_sec is not None:
                t_lo = ib + text_sec.VirtualAddress
                t_hi = t_lo + max(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
                pdata_entries: Set[int] = set()
                if ignore_text_code_caves and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 3:
                    _ed = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
                    if _ed.VirtualAddress and _ed.Size >= 12:
                        _p_off = _ed.VirtualAddress
                        _p_end = min(_p_off + _ed.Size, img_sz)
                        _img_b = base_img.segments[0][1]
                        for _po in range(_p_off, _p_end - 11, 12):
                            _b_r, _e_r, _ = struct.unpack_from("<III", _img_b, _po)
                            if _b_r and _e_r > _b_r:
                                _va = ib + _b_r
                                if t_lo <= _va < t_hi:
                                    pdata_entries.add(_va)
                if not (t_lo <= ep_va < t_hi):
                    def on_text_oep(u: unicorn.Uc, addr: int, _sz: int, _ud: Any) -> None:
                        if pdata_entries and addr not in pdata_entries:
                            return
                        oep_hit[0] = addr
                        u.emu_stop()
                    uc.hook_add(unicorn.UC_HOOK_CODE, on_text_oep, begin=t_lo, end=t_hi - 1)

        # Windows x64 SEH dispatcher for VMP 3.6+ `#DB` (`popfq TF=1; rdtsc/cpuid; nop`) traps
        seh_page = DEFAULT_TEB_VA + 0x20000
        seh_ret = DEFAULT_RET_SENTINEL + 0x1000
        ensure_mapped(seh_page, 0x4000)
        ensure_mapped(seh_ret, 0x1000)
        uc.mem_write(seh_ret, b"\x90\x90\x90\x90")
        exc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        reg_idx_to_uc = {
            0: x86_const.UC_X86_REG_RAX, 1: x86_const.UC_X86_REG_RCX,
            2: x86_const.UC_X86_REG_RDX, 3: x86_const.UC_X86_REG_RBX,
            4: x86_const.UC_X86_REG_RSP, 5: x86_const.UC_X86_REG_RBP,
            6: x86_const.UC_X86_REG_RSI, 7: x86_const.UC_X86_REG_RDI,
            8: x86_const.UC_X86_REG_R8, 9: x86_const.UC_X86_REG_R9,
            10: x86_const.UC_X86_REG_R10, 11: x86_const.UC_X86_REG_R11,
            12: x86_const.UC_X86_REG_R12, 13: x86_const.UC_X86_REG_R13,
            14: x86_const.UC_X86_REG_R14, 15: x86_const.UC_X86_REG_R15,
        }
        ctx_offs = [
            (0x78, x86_const.UC_X86_REG_RAX), (0x80, x86_const.UC_X86_REG_RCX),
            (0x88, x86_const.UC_X86_REG_RDX), (0x90, x86_const.UC_X86_REG_RBX),
            (0x98, x86_const.UC_X86_REG_RSP), (0xA0, x86_const.UC_X86_REG_RBP),
            (0xA8, x86_const.UC_X86_REG_RSI), (0xB0, x86_const.UC_X86_REG_RDI),
            (0xB8, x86_const.UC_X86_REG_R8), (0xC0, x86_const.UC_X86_REG_R9),
            (0xC8, x86_const.UC_X86_REG_R10), (0xD0, x86_const.UC_X86_REG_R11),
            (0xD8, x86_const.UC_X86_REG_R12), (0xE0, x86_const.UC_X86_REG_R13),
            (0xE8, x86_const.UC_X86_REG_R14), (0xF0, x86_const.UC_X86_REG_R15),
            (0xF8, x86_const.UC_X86_REG_RIP),
        ]

        def dispatch_x64_seh(u: unicorn.Uc) -> int:
            rip = u.reg_read(x86_const.UC_X86_REG_RIP)
            eflags = u.reg_read(x86_const.UC_X86_REG_EFLAGS)
            rva = rip - ib
            exc_code = 0x80000004 if (eflags & 0x100) else 0xC000001D
            u.reg_write(x86_const.UC_X86_REG_EFLAGS, eflags & ~0x100)
            if not exc_dir.VirtualAddress or not exc_dir.Size or rva < 0:
                return 0
            rt_bytes = bytes(u.mem_read(ib + exc_dir.VirtualAddress, exc_dir.Size))
            u_rva: Optional[int] = None
            for i_rt in range(0, len(rt_bytes) - 12, 12):
                b_r, e_r, ur = struct.unpack_from("<III", rt_bytes, i_rt)
                if b_r <= rva < e_r:
                    u_rva = ur
                    break
            if u_rva is None:
                return 0
            uw = bytes(u.mem_read(ib + u_rva, 256))
            ver_flags, _prolog, codes, frame = struct.unpack_from("<BBBB", uw, 0)
            if not ((ver_flags >> 3) & 3):
                return 0
            frame_reg = frame & 0xF
            frame_off = (frame >> 4) * 16
            est_frame = (
                (u.reg_read(reg_idx_to_uc[frame_reg]) - frame_off)
                if frame_reg
                else u.reg_read(x86_const.UC_X86_REG_RSP)
            )
            hoff = 4 + ((codes + 1) & ~1) * 2
            _hrva, cnt = struct.unpack_from("<II", uw, hoff)
            exc_va, ctx_va, ptrs_va = seh_page, seh_page + 0x200, seh_page + 0xA00
            u.mem_write(exc_va, b"\x00" * 0x100)
            u.mem_write(exc_va, struct.pack("<IIQQ", exc_code, 0, 0, rip))
            u.mem_write(ctx_va, b"\x00" * 0x500)
            u.mem_write(ctx_va + 0x30, struct.pack("<I", 0x10001F))
            u.mem_write(ctx_va + 0x44, struct.pack("<I", eflags & ~0x100))
            saved_regs: Dict[int, int] = {}
            for off, reg in ctx_offs:
                val = u.reg_read(reg)
                saved_regs[reg] = val
                u.mem_write(ctx_va + off, struct.pack("<Q", val))
            u.mem_write(ptrs_va, struct.pack("<QQ", exc_va, ctx_va))
            for idx_s in range(cnt):
                b_s, e_s, h_s, j_s = struct.unpack_from("<IIII", uw, hoff + 8 + idx_s * 16)
                if not (b_s <= rva < e_s):
                    continue
                if h_s == 1:
                    res = 1
                elif h_s > 1:
                    flt_rsp = ((saved_regs[x86_const.UC_X86_REG_RSP] - 0x200) & ~0xF) - 8
                    u.mem_write(flt_rsp, struct.pack("<Q", seh_ret))
                    u.reg_write(x86_const.UC_X86_REG_RSP, flt_rsp)
                    u.reg_write(x86_const.UC_X86_REG_RCX, ptrs_va)
                    u.reg_write(x86_const.UC_X86_REG_RDX, est_frame)
                    u.emu_start(ib + h_s, seh_ret, timeout=10_000_000)
                    res = struct.unpack("<i", struct.pack("<I", u.reg_read(x86_const.UC_X86_REG_EAX) & 0xFFFFFFFF))[0]
                else:
                    res = 0
                for _o, reg in ctx_offs:
                    if reg != x86_const.UC_X86_REG_RIP:
                        u.reg_write(reg, saved_regs[reg])
                if res == 1 and j_s:
                    u.reg_write(x86_const.UC_X86_REG_RSP, est_frame)
                    return ib + j_s
                if res < 0:
                    return struct.unpack("<Q", bytes(u.mem_read(ctx_va + 0xF8, 8)))[0]
            return 0

        cur_rip = ep_va
        for _ in range(16):
            try:
                uc.emu_start(
                    cur_rip,
                    DEFAULT_RET_SENTINEL,
                    timeout=int(timeout_s * 1_000_000) if timeout_s > 0 else 0,
                    count=max_steps if max_steps > 0 else 0,
                )
                break
            except unicorn.UcError as exc:
                if "UC_ERR_EXCEPTION" in str(exc):
                    nxt = dispatch_x64_seh(uc)
                    if nxt:
                        cur_rip = nxt
                        continue
                break

        # Snapshot unpacked/initialized PE image + any allocated runtime heap pages
        pe_snap = bytes(uc.mem_read(ib, img_sz))
        segs: List[Tuple[int, bytes]] = [(ib, pe_snap)]
        ro_ranges = list(base_img.ro_ranges)
        rwx_ranges = list(base_img.rwx_exec_ranges)
        # Ensure unpacked `.rdata` and PE headers are read-only for LLVM constant folding
        if not any(lo <= ib < hi for lo, hi in ro_ranges):
            ro_ranges.append((ib, ib + 0x1000))
        for sec in pe.sections:
            snm = sec.Name.rstrip(b"\x00").decode(errors="ignore")
            s_lo = ib + sec.VirtualAddress
            s_hi = s_lo + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if snm == ".rdata" and not any(lo <= s_lo < hi for lo, hi in ro_ranges):
                ro_ranges.append((s_lo, s_hi))
            elif snm != ".data" and (sec.Characteristics & 0x20000000) != 0:
                if not any(lo <= s_lo < hi for lo, hi in rwx_ranges) and not any(lo <= s_lo < hi for lo, hi in ro_ranges):
                    rwx_ranges.append((s_lo, s_hi))

        used_heap_sz = _page_align_up(heap_cur[0] - DEFAULT_HEAP_BASE)
        if used_heap_sz > 0x1000:
            heap_snap = bytes(uc.mem_read(DEFAULT_HEAP_BASE, used_heap_sz))
            segs.append((DEFAULT_HEAP_BASE, heap_snap))
            ro_ranges.append((DEFAULT_HEAP_BASE, DEFAULT_HEAP_BASE + used_heap_sz))

        return cls(
            segs,
            target_entry_va,
            iat_stubs=base_img.iat_stubs,
            ro_ranges=ro_ranges,
            rwx_exec_ranges=rwx_ranges,
            image_base=ib,
            sys_exports=sys_exports,
            oep_va=oep_hit[0],
            exec_sections=base_img.exec_sections,
            spoof_cpuid=spoof_cpuid,
        )

    @classmethod
    def from_coff_obj(
        cls,
        obj_bytes: bytes,
        func_name: str,
        base_va: int = DEFAULT_CODE_BASE,
        extern_map: Optional[Dict[str, int]] = None,
    ) -> "CodeImage":
        """
        Load a Clang-compiled Windows x64 COFF .obj directly into a mapped CodeImage,
        resolving IMAGE_REL_AMD64_REL32 / ADDR64 relocations against .rdata/.data and
        caller-provided external symbol addresses (extern_map).
        Zero external linker needed!
        """
        raw = obj_bytes
        machine, num_sec, _, sym_off, num_syms, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, 0)
        if machine != 0x8664:
            raise ValueError(f"Expected AMD64 COFF .obj (0x8664), got 0x{machine:x}")

        sec_table_off = 20 + opt_sz
        sections = []
        cursor = base_va
        for i in range(num_sec):
            off = sec_table_off + i * 40
            name = raw[off : off + 8].rstrip(b"\x00").decode(errors="ignore")
            vsize, _, raw_sz, raw_ptr, rel_ptr, _, num_rel, _, chars = struct.unpack_from("<IIIIIIHHI", raw, off + 8)
            alloc_sz = _page_align_up(max(vsize, raw_sz, 0x1000))
            data = bytearray(alloc_sz)
            if raw_ptr and raw_sz:
                data[:raw_sz] = raw[raw_ptr : raw_ptr + raw_sz]
            sections.append({
                "index": i + 1,
                "name": name,
                "va": cursor,
                "data": data,
                "rel_ptr": rel_ptr,
                "num_rel": num_rel,
                "writable": bool(chars & 0x80000000),
            })
            cursor += alloc_sz

        # Parse COFF symbol table + string table
        str_table_off = sym_off + num_syms * 18
        symbols: Dict[int, Tuple[str, int, int]] = {}  # sym_idx -> (name, sec_num, value)
        idx = 0
        while idx < num_syms:
            soff = sym_off + idx * 18
            sname_raw = raw[soff : soff + 8]
            val, sec_num, _, _, aux = struct.unpack_from("<IhHBB", raw, soff + 8)
            zero, str_off = struct.unpack_from("<II", sname_raw, 0)
            if zero == 0:
                end = raw.find(b"\x00", str_table_off + str_off)
                sname = raw[str_table_off + str_off : end].decode(errors="ignore")
            else:
                sname = sname_raw.rstrip(b"\x00").decode(errors="ignore")
            symbols[idx] = (sname, sec_num, val)
            idx += 1 + aux

        externs = dict(extern_map or {})
        stub_cursor = DEFAULT_STUB_BASE + 0x10000
        iat_stubs: Dict[int, str] = {}
        # Appended thunk page for any `REL32` extern target out of +/-2GiB range
        # (e.g. COFF loaded at `0x10000000` calling PE64 `0x140000000` or DLL `0x70000000`).
        tramp_sec_va = cursor
        tramp_buf = bytearray()
        tramp_cache: Dict[int, int] = {}

        def _get_far_trampoline(abs_target: int) -> int:
            if abs_target in tramp_cache:
                return tramp_cache[abs_target]
            while len(tramp_buf) & 0xF:
                tramp_buf.append(0x90)
            t_va = tramp_sec_va + len(tramp_buf)
            # `jmp qword ptr [rip + 0]; dq abs_target` (14 bytes, preserves all regs/flags)
            tramp_buf.extend(b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", abs_target & 0xFFFFFFFFFFFFFFFF))
            tramp_cache[abs_target] = t_va
            return t_va

        def resolve_sym(sym_idx: int) -> int:
            nonlocal stub_cursor
            sname, sec_num, val = symbols[sym_idx]
            if sec_num > 0 and sec_num <= len(sections):
                return sections[sec_num - 1]["va"] + val
            if sname in externs:
                return externs[sname]
            # Auto-allocate a stub address so mock_handlers can intercept by name
            addr = stub_cursor
            stub_cursor += 0x10
            externs[sname] = addr
            iat_stubs[addr] = sname
            return addr

        # Apply AMD64 COFF relocations
        for sec in sections:
            for r in range(sec["num_rel"]):
                roff = sec["rel_ptr"] + r * 10
                r_va, r_sym, r_type = struct.unpack_from("<IIH", raw, roff)
                target = resolve_sym(r_sym)
                site_va = sec["va"] + r_va
                if r_type == 1:  # IMAGE_REL_AMD64_ADDR64
                    addend = struct.unpack_from("<Q", sec["data"], r_va)[0]
                    struct.pack_into("<Q", sec["data"], r_va, (target + addend) & 0xFFFFFFFFFFFFFFFF)
                elif r_type == 4:  # IMAGE_REL_AMD64_REL32
                    addend = struct.unpack_from("<i", sec["data"], r_va)[0]
                    disp = target + addend - (site_va + 4)
                    if not (-0x80000000 <= disp <= 0x7FFFFFFF) and addend == 0:
                        target = _get_far_trampoline(target)
                        disp = target - (site_va + 4)
                    struct.pack_into("<i", sec["data"], r_va, disp)
                elif 5 <= r_type <= 9:  # REL32_1 .. REL32_5
                    extra = r_type - 4
                    addend = struct.unpack_from("<i", sec["data"], r_va)[0]
                    disp = target + addend - (site_va + 4 + extra)
                    if not (-0x80000000 <= disp <= 0x7FFFFFFF) and addend == 0:
                        target = _get_far_trampoline(target)
                        disp = target - (site_va + 4 + extra)
                    struct.pack_into("<i", sec["data"], r_va, disp)
                elif r_type == 3:  # ADDR32NB (RVA)
                    addend = struct.unpack_from("<I", sec["data"], r_va)[0]
                    struct.pack_into("<I", sec["data"], r_va, (target - base_va + addend) & 0xFFFFFFFF)

        if tramp_buf:
            alloc_sz = _page_align_up(len(tramp_buf))
            tramp_buf.extend(b"\x00" * (alloc_sz - len(tramp_buf)))
            sections.append({
                "index": len(sections) + 1,
                "name": ".artex_tramp",
                "va": tramp_sec_va,
                "data": tramp_buf,
                "rel_ptr": 0,
                "num_rel": 0,
                "writable": False,
            })

        # Locate target function entry
        entry_va = None
        for _, (sname, sec_num, val) in symbols.items():
            if sec_num > 0 and (sname == func_name or sname == f"_{func_name}"):
                entry_va = sections[sec_num - 1]["va"] + val
                break
        if entry_va is None:
            raise KeyError(f"Function {func_name!r} not found in COFF .obj")

        segs = [(s["va"], bytes(s["data"])) for s in sections]
        ro_ranges = [(s["va"], s["va"] + len(s["data"])) for s in sections if not s["writable"]]
        return cls(segs, entry_va, iat_stubs=iat_stubs, ro_ranges=ro_ranges)


# Pointer-aware Win32 API argument specs for `DifferentialOracle(smart_api_args=True)`:
#   lowercase_api -> (arity, {arg_idx: kind})
# where kind in:
#   "scalar"   : exact integer/handle/flag match (default when omitted)
#   "u32"      : exact low 32-bit match (ignores upper 32-bit garbage in Win64 reg!)
#   "wstr"     : UTF-16LE NUL-terminated input string content comparison
#   "astr"     : ASCII NUL-terminated input string content comparison
#   "bytes:N"  : exact first N bytes pointed to by arg (e.g. dwSize / cb)
#   "out_ptr"  : check only non-NULL status (ignores stack frame address shift)
_SMART_WIN32_API_SPECS: Dict[str, Tuple[int, Dict[int, str]]] = {
    "getcurrentprocess": (0, {}),
    "getcurrentprocessid": (0, {}),
    "getcurrentthread": (0, {}),
    "getcurrentthreadid": (0, {}),
    "getlasterror": (0, {}),
    "setlasterror": (1, {0: "u32"}),
    "closehandle": (1, {0: "scalar"}),
    "getsystemtimeasfiletime": (1, {0: "out_ptr"}),
    "openprocesstoken": (3, {0: "scalar", 1: "u32", 2: "out_ptr"}),
    "lookupprivilegevaluew": (3, {0: "wstr", 1: "wstr", 2: "out_ptr"}),
    "lookupprivilegevaluea": (3, {0: "astr", 1: "astr", 2: "out_ptr"}),
    "adjusttokenprivileges": (6, {0: "scalar", 1: "u32", 2: "bytes:16", 3: "u32", 4: "out_ptr", 5: "out_ptr"}),
    "createtoolhelp32snapshot": (2, {0: "u32", 1: "u32"}),
    "process32firstw": (2, {0: "scalar", 1: "bytes:4"}),
    "process32nextw": (2, {0: "scalar", 1: "bytes:4"}),
    "process32first": (2, {0: "scalar", 1: "bytes:4"}),
    "process32next": (2, {0: "scalar", 1: "bytes:4"}),
    "openprocess": (3, {0: "u32", 1: "u32", 2: "u32"}),
    "k32enumprocessmodules": (4, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr"}),
    "enumprocessmodules": (4, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr"}),
    "getmodulefilenamew": (3, {0: "scalar", 1: "out_ptr", 2: "u32"}),
    "getmodulefilenamea": (3, {0: "scalar", 1: "out_ptr", 2: "u32"}),
    "gettemppathw": (2, {0: "u32", 1: "out_ptr"}),
    "gettemppatha": (2, {0: "u32", 1: "out_ptr"}),
    "getfileattributesw": (1, {0: "wstr"}),
    "getfileattributesa": (1, {0: "astr"}),
    "copyfilew": (3, {0: "wstr", 1: "wstr", 2: "u32"}),
    "copyfilea": (3, {0: "astr", 1: "astr", 2: "u32"}),
    "messageboxw": (4, {0: "scalar", 1: "wstr", 2: "wstr", 3: "u32"}),
    "messageboxa": (4, {0: "scalar", 1: "astr", 2: "astr", 3: "u32"}),
    "rtlallocateheap": (3, {0: "scalar", 1: "u32", 2: "scalar"}),
    "heapalloc": (3, {0: "scalar", 1: "u32", 2: "scalar"}),
    "rtlfreeheap": (3, {0: "scalar", 1: "u32", 2: "out_ptr"}),
    "heapfree": (3, {0: "scalar", 1: "u32", 2: "out_ptr"}),
    "flssetvalue": (2, {0: "u32", 1: "out_ptr"}),
    "flsgetvalue": (1, {0: "u32"}),
    "rtlacquiresrwlockexclusive": (1, {0: "scalar"}),
    "rtlreleasesrwlockexclusive": (1, {0: "scalar"}),
    "rtlentercriticalsection": (1, {0: "scalar"}),
    "rtlleavecriticalsection": (1, {0: "scalar"}),
    "createpipe": (4, {0: "out_ptr", 1: "out_ptr", 2: "bytes:4", 3: "u32"}),
    "sethandleinformation": (3, {0: "scalar", 1: "u32", 2: "u32"}),
    "findfirstfilew": (2, {0: "wstr", 1: "out_ptr"}),
    "findfirstfilea": (2, {0: "astr", 1: "out_ptr"}),
    "findnextfilew": (2, {0: "scalar", 1: "out_ptr"}),
    "findclose": (1, {0: "scalar"}),
    "createprocessa": (10, {0: "astr", 1: "astr", 2: "out_ptr", 3: "out_ptr", 4: "u32", 5: "u32", 6: "out_ptr", 7: "astr", 8: "bytes:4", 9: "out_ptr"}),
    "createprocessw": (10, {0: "wstr", 1: "wstr", 2: "out_ptr", 3: "out_ptr", 4: "u32", 5: "u32", 6: "out_ptr", 7: "wstr", 8: "bytes:4", 9: "out_ptr"}),
    "readfile": (5, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr", 4: "out_ptr"}),
    "writefile": (5, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr", 4: "out_ptr"}),
    "waitforsingleobject": (2, {0: "scalar", 1: "u32"}),
    "getstdhandle": (1, {0: "u32"}),
    "writeconsolea": (5, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr", 4: "out_ptr"}),
    "readconsolea": (5, {0: "scalar", 1: "out_ptr", 2: "u32", 3: "out_ptr", 4: "out_ptr"}),
}


def _read_c_bytes(u: unicorn.Uc, addr: int, max_len: int, wide: bool = False) -> bytes:
    if addr == 0:
        return b""
    step = 2 if wide else 1
    out = bytearray()
    for off in range(0, max_len, step):
        try:
            chunk = bytes(u.mem_read(addr + off, step))
        except Exception:
            break
        if chunk == (b"\x00\x00" if wide else b"\x00"):
            break
        out.extend(chunk)
    return bytes(out)


def _normalize_api_arg_smart(u: unicorn.Uc, val: int, kind: str) -> Any:
    if kind == "u32":
        return val & 0xFFFFFFFF
    if kind == "scalar":
        return val
    if kind == "out_ptr":
        return ("ptr_nonnull", val != 0)
    if kind == "wstr":
        return ("null",) if val == 0 else ("wstr", _read_c_bytes(u, val, 520, wide=True))
    if kind == "astr":
        return ("null",) if val == 0 else ("astr", _read_c_bytes(u, val, 520, wide=False))
    if kind.startswith("bytes:"):
        if val == 0:
            return ("null",)
        n = int(kind.split(":", 1)[1])
        try:
            return ("bytes", bytes(u.mem_read(val, n)))
        except Exception:
            return ("unreadable_ptr", val != 0)
    if DEFAULT_STACK_BASE <= val < DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE:
        return ("<stack_ptr>",)
    return val


_REG_NAME_TO_PARENT_AND_FULL: Dict[str, Tuple[str, bool]] = {
    "rax": ("rax", True), "eax": ("rax", True), "ax": ("rax", False), "al": ("rax", False), "ah": ("rax", False),
    "rbx": ("rbx", True), "ebx": ("rbx", True), "bx": ("rbx", False), "bl": ("rbx", False), "bh": ("rbx", False),
    "rcx": ("rcx", True), "ecx": ("rcx", True), "cx": ("rcx", False), "cl": ("rcx", False), "ch": ("rcx", False),
    "rdx": ("rdx", True), "edx": ("rdx", True), "dx": ("rdx", False), "dl": ("rdx", False), "dh": ("rdx", False),
    "rsi": ("rsi", True), "esi": ("rsi", True), "si": ("rsi", False), "sil": ("rsi", False),
    "rdi": ("rdi", True), "edi": ("rdi", True), "di": ("rdi", False), "dil": ("rdi", False),
    "rbp": ("rbp", True), "ebp": ("rbp", True), "bp": ("rbp", False), "bpl": ("rbp", False),
    "rsp": ("rsp", True), "esp": ("rsp", True), "sp": ("rsp", False), "spl": ("rsp", False),
    "r8": ("r8", True), "r8d": ("r8", True), "r8w": ("r8", False), "r8b": ("r8", False),
    "r9": ("r9", True), "r9d": ("r9", True), "r9w": ("r9", False), "r9b": ("r9", False),
    "r10": ("r10", True), "r10d": ("r10", True), "r10w": ("r10", False), "r10b": ("r10", False),
    "r11": ("r11", True), "r11d": ("r11", True), "r11w": ("r11", False), "r11b": ("r11", False),
    "r12": ("r12", True), "r12d": ("r12", True), "r12w": ("r12", False), "r12b": ("r12", False),
    "r13": ("r13", True), "r13d": ("r13", True), "r13w": ("r13", False), "r13b": ("r13", False),
    "r14": ("r14", True), "r14d": ("r14", True), "r14w": ("r14", False), "r14b": ("r14", False),
    "r15": ("r15", True), "r15d": ("r15", True), "r15w": ("r15", False), "r15b": ("r15", False),
}
_TRACK_CS_CACHE: Dict[bool, Any] = {}


class _TrackedUcProxy:
    """
    Lightweight proxy around `unicorn.Uc` used inside mock handlers when `track_inputs=True`
    so Python-side `u.mem_read` and `u.mem_write` calls (which bypass `UC_HOOK_MEM_*`)
    still enforce exact read-before-write memory observation AND record per-mock-override
    memory writes for `observed_mock_events`.
    """

    def __init__(
        self,
        uc: unicorn.Uc,
        mark_mem_access: Callable[[int, int, bool], None],
        call_writes: Optional[List[Tuple[int, bytes]]] = None,
    ) -> None:
        self._uc = uc
        self._mark_mem_access = mark_mem_access
        self._call_writes = call_writes

    def mem_read(self, address: int, size: int) -> bytearray:
        data = self._uc.mem_read(address, size)
        if size > 0:
            self._mark_mem_access(int(address), int(size), False)
        return data

    def mem_write(self, address: int, data: bytes) -> None:
        raw = bytes(data)
        self._uc.mem_write(address, raw)
        if raw:
            self._mark_mem_access(int(address), len(raw), True)
            if self._call_writes is not None:
                self._call_writes.append((int(address), raw))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._uc, name)


def _abi_arg_reg_map(abi: str, num_args: int) -> Dict[str, int]:
    if abi == "win64":
        arg_reg_names = ["rcx", "rdx", "r8", "r9"]
    elif abi == "sysv64":
        arg_reg_names = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    elif abi == "fastcall":
        arg_reg_names = ["rcx", "rdx"]
    else:
        arg_reg_names = []
    return {nm: i for i, nm in enumerate(arg_reg_names) if i < num_args}


_RegEffect = Tuple[Dict[int, int], Dict[int, int]]


def _register_mask(name: str, parent: str, write: bool) -> int:
    # A 32-bit write zero-extends. A 32-bit read never consumes the upper half.
    if name == parent or (write and _REG_NAME_TO_PARENT_AND_FULL[name][1]):
        return 0xFFFFFFFFFFFFFFFF
    if name.startswith("e") or name.endswith("d"):
        return 0xFFFFFFFF
    if name.endswith("h"):
        return 0xFF00
    if name.endswith(("l", "b")):
        return 0xFF
    return 0xFFFF


class _InputRegisters:
    """Track unresolved and read-before-write bits separately for each argument."""
    def __init__(self, parents: Dict[str, int], mask: int):
        self.pending = dict.fromkeys(parents.values(), mask)
        self.observed: Dict[int, int] = {}

    def consume(self, idx: int, mask: int, read: bool) -> None:
        covered = self.pending.get(idx, 0) & mask
        if covered:
            if read:
                self.observed[idx] = self.observed.get(idx, 0) | covered
            self.pending[idx] &= ~covered
            if not self.pending[idx]:
                del self.pending[idx]

    def apply(self, effect: _RegEffect) -> None:
        reads, writes = effect
        for idx, mask in reads.items():
            self.consume(idx, mask, True)
        for idx, mask in writes.items():
            self.consume(idx, mask, False)


def _decode_insn_arg_effect(
    md: Any,
    addr: int,
    raw: bytes,
    parent_to_idx: Dict[str, int],
    x86_op_reg: int,
) -> Tuple[Optional[_RegEffect], str]:
    """Return read and write bit masks by argument index, or a tracking error."""
    ins_list = list(md.disasm(raw, addr, count=1))
    if not ins_list:
        return None, f"disasm_failed(0x{addr:x})"
    ins = ins_list[0]
    mn = ins.mnemonic.lower()
    zeroing = (
        mn in ("xor", "sub") and len(ins.operands) == 2
        and all(op.type == x86_op_reg for op in ins.operands)
        and ins.operands[0].reg == ins.operands[1].reg
    )
    if mn in ("syscall", "sysenter", "int"):
        return None, f"unhandled_trap_insn({mn}@0x{addr:x})"
    try:
        regs_read, regs_write = ins.regs_access()
    except Exception as exc:
        return None, f"regs_access_error({type(exc).__name__}@0x{addr:x})"

    def masks(regs: Sequence[int], write: bool) -> Dict[int, int]:
        result: Dict[int, int] = {}
        for rid in regs:
            name = ins.reg_name(rid).lower()
            info = _REG_NAME_TO_PARENT_AND_FULL.get(name)
            if info and info[0] in parent_to_idx:
                idx = parent_to_idx[info[0]]
                result[idx] = result.get(idx, 0) | _register_mask(name, info[0], write)
        return result

    return ({} if zeroing else masks(regs_read, False), masks(regs_write, True)), ""


def _analyze_observed_arg_indices(
    trace_raw_insns: Sequence[Tuple[int, bytes]],
    *,
    abi: str,
    is64: bool,
    num_args: int,
    stack_arg_reads: Sequence[int] = (),
) -> Optional[Tuple[int, ...]]:
    """
    Soundly determine which ABI input argument indices `0..num_args-1` were
    actually read before being overwritten during reference execution.
    Returns `None` conservatively if disassembly fails or an unhandled control
    transfer occurs.
    """
    if num_args <= 0:
        return ()
    try:
        import capstone
        from capstone import x86_const as cs_x86
    except Exception:
        return None

    md = _TRACK_CS_CACHE.get(is64)
    if md is None:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
        md.detail = True
        _TRACK_CS_CACHE[is64] = md

    parent_to_idx = _abi_arg_reg_map(abi, num_args)
    registers = _InputRegisters(parent_to_idx, (1 << (64 if is64 else 32)) - 1)
    cache: Dict[Tuple[int, bytes], _RegEffect] = {}
    for addr, raw in trace_raw_insns:
        if not registers.pending:
            break
        key = (addr, raw)
        eff = cache.get(key)
        if eff is None:
            eff, err = _decode_insn_arg_effect(md, addr, raw, parent_to_idx, cs_x86.X86_OP_REG)
            if eff is None:
                return None
            cache[key] = eff
        registers.apply(eff)
    observed = {int(i) for i in stack_arg_reads if 0 <= int(i) < num_args}
    return tuple(sorted(observed | registers.observed.keys()))


class DifferentialOracle:
    """
    Executes two CodeImages side-by-side in isolated Unicorn x86-64 or x86-32
    instances and verifies behavioral equivalence across a suite of TestVectors.
    """

    def __init__(
        self,
        abi: str = "win64",  # "win64" | "sysv64" | "cdecl" | "stdcall" | "fastcall"
        mock_handlers: Optional[Dict[str, MockFn]] = None,
        address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
        api_arities: Optional[Dict[str, int]] = None,
        smart_api_args: bool = False,
        fixed_rdtsc: RDTSCSpec = None,
        stop_vas: Optional[Iterable[int]] = None,
    ):
        if abi not in ("win64", "sysv64", "cdecl", "stdcall", "fastcall"):
            raise ValueError(f"Unsupported ABI: {abi}")
        self.abi = abi
        self.is64 = abi in ("win64", "sysv64")
        self.mock_handlers: Dict[str, MockFn] = dict(mock_handlers or {})
        self.address_mocks: Dict[int, Tuple[str, MockFn]] = dict(address_mocks or {})
        self.api_arities: Dict[str, int] = dict(api_arities or {})
        self.smart_api_args = smart_api_args
        self.fixed_rdtsc = fixed_rdtsc
        self.stop_vas: Set[int] = set(stop_vas or ())

    def _arg_regs(self) -> List[int]:
        if self.abi == "win64":
            return [x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX, x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9]
        if self.abi == "sysv64":
            return [
                x86_const.UC_X86_REG_RDI,
                x86_const.UC_X86_REG_RSI,
                x86_const.UC_X86_REG_RDX,
                x86_const.UC_X86_REG_RCX,
                x86_const.UC_X86_REG_R8,
                x86_const.UC_X86_REG_R9,
            ]
        if self.abi == "fastcall":
            return [x86_const.UC_X86_REG_ECX, x86_const.UC_X86_REG_EDX]
        return []

    def _callee_saved_regs(self) -> List[int]:
        if self.abi == "win64":
            return [
                x86_const.UC_X86_REG_RBX,
                x86_const.UC_X86_REG_RBP,
                x86_const.UC_X86_REG_RDI,
                x86_const.UC_X86_REG_RSI,
                x86_const.UC_X86_REG_R12,
                x86_const.UC_X86_REG_R13,
                x86_const.UC_X86_REG_R14,
                x86_const.UC_X86_REG_R15,
            ]
        if self.abi == "sysv64":
            return [
                x86_const.UC_X86_REG_RBX,
                x86_const.UC_X86_REG_RBP,
                x86_const.UC_X86_REG_R12,
                x86_const.UC_X86_REG_R13,
                x86_const.UC_X86_REG_R14,
                x86_const.UC_X86_REG_R15,
            ]
        return [
            x86_const.UC_X86_REG_EBX,
            x86_const.UC_X86_REG_EBP,
            x86_const.UC_X86_REG_ESI,
            x86_const.UC_X86_REG_EDI,
        ]

    def run_one(
        self,
        image: CodeImage,
        tv: TestVector,
        track_inputs: bool = False,
        watch_exec_vas: Sequence[int] = (),
        reg_track_unique_pc_limit: int = 65_536,
        extra_observed_ranges: Sequence[Tuple[int, int]] = (),
    ) -> ExecResult:
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if self.is64 else unicorn.UC_MODE_32)
        ptr_sz = 8 if self.is64 else 4
        ptr_fmt = "<Q" if self.is64 else "<I"
        val_mask = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        mapped: List[Tuple[int, int]] = []

        def ensure_mapped(addr: int, size: int) -> None:
            start = _page_align_down(addr)
            end = _page_align_up(addr + max(size, 1))
            # Check overlaps and map missing pages
            cur = start
            while cur < end:
                covered = False
                for ms, me in mapped:
                    if ms <= cur < me:
                        cur = me
                        covered = True
                        break
                if not covered:
                    next_end = end
                    for ms, _ in mapped:
                        if cur < ms < next_end:
                            next_end = ms
                    uc.mem_map(cur, next_end - cur)
                    mapped.append((cur, next_end))
                    cur = next_end

        # 1. Map code/data segments
        for seg_va, seg_bytes in image.segments:
            ensure_mapped(seg_va, len(seg_bytes))
            uc.mem_write(seg_va, seg_bytes)

        # 2. Map stack + return sentinel + mock stub page + synthetic Windows TEB/PEB
        ensure_mapped(DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE)
        ensure_mapped(DEFAULT_RET_SENTINEL, 0x1000)
        uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90\x90\x90\x90")
        ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
        setup_windows_teb_peb(uc, self.is64, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, image.image_base, ensure_mapped)
        if self.is64 and image.spoof_cpuid:
            install_spoof_cpuid_hook(uc)

        # 3. Wire mock stubs for both direct addresses and IAT entries
        def _builtin_chkstk(u: unicorn.Uc, _args: Tuple[int, ...], _st: Dict[str, Any]) -> int:
            return u.reg_read(x86_const.UC_X86_REG_RAX if self.is64 else x86_const.UC_X86_REG_EAX)

        def _builtin_memset(u: unicorn.Uc, args: Tuple[int, ...], _st: Dict[str, Any]) -> int:
            if len(args) >= 3:
                dst, val, n = args[0], args[1] & 0xFF, args[2]
                if 0 < n <= 0x100000:
                    u.mem_write(dst, bytes([val]) * n)
                return dst
            return 0

        def _builtin_memcpy(u: unicorn.Uc, args: Tuple[int, ...], _st: Dict[str, Any]) -> int:
            if len(args) >= 3:
                dst, src, n = args[0], args[1], args[2]
                if 0 < n <= 0x100000:
                    u.mem_write(dst, bytes(u.mem_read(src, n)))
                return dst
            return 0

        builtin_mocks: Dict[str, MockFn] = {
            "__chkstk": _builtin_chkstk,
            "_chkstk": _builtin_chkstk,
            "memset": _builtin_memset,
            "_memset": _builtin_memset,
            "memcpy": _builtin_memcpy,
            "_memcpy": _builtin_memcpy,
            "memmove": _builtin_memcpy,
            "_memmove": _builtin_memcpy,
        }
        eff_mocks: Dict[str, MockFn] = dict(self.mock_handlers)
        if tv.mock_overrides:
            eff_mocks.update(tv.mock_overrides)
        silent_builtins = {
            name for name in builtin_mocks
            if name not in eff_mocks
        }
        stub_dispatch: Dict[int, Tuple[str, MockFn]] = {}
        next_stub = DEFAULT_STUB_BASE
        for iat_va, sym_name in image.iat_stubs.items():
            short_name = sym_name.split("!")[-1]
            fn = (
                eff_mocks.get(sym_name)
                or eff_mocks.get(short_name)
                or builtin_mocks.get(short_name)
            )
            if fn is None:
                fn = lambda _uc, _args, _st: 0  # default neutral mock
            if DEFAULT_STUB_BASE <= iat_va < DEFAULT_STUB_BASE + 0x40000:
                uc.mem_write(iat_va, b"\xc3")
                stub_dispatch[iat_va] = (sym_name, fn)
            else:
                stub_addr = next_stub
                next_stub += 0x10
                uc.mem_write(stub_addr, b"\xc3")
                ensure_mapped(iat_va, ptr_sz)
                uc.mem_write(iat_va, struct.pack(ptr_fmt, stub_addr))
                stub_dispatch[stub_addr] = (sym_name, fn)

        if self.address_mocks:
            # Batch-merge contiguous page spans BEFORE mapping so 12,000+ `sys_exports`
            # address mocks map in ~2ms instead of O(N^2) per-address mem_map scans!
            pages = sorted({_page_align_down(va) for va in self.address_mocks})
            span_lo = pages[0]
            span_hi = span_lo + 0x1000
            for pg in pages[1:]:
                if pg <= span_hi:
                    span_hi = pg + 0x1000
                else:
                    ensure_mapped(span_lo, span_hi - span_lo)
                    span_lo, span_hi = pg, pg + 0x1000
            ensure_mapped(span_lo, span_hi - span_lo)

            for target_va, (sym_name, fn) in self.address_mocks.items():
                short_name = sym_name.split("!")[-1]
                ov_fn = tv.mock_overrides.get(sym_name) or tv.mock_overrides.get(short_name) if tv.mock_overrides else None
                uc.mem_write(target_va, b"\xc3")
                stub_dispatch[target_va] = (sym_name, ov_fn or fn)

        # 4. Initialize global overrides & argument buffers via canonical `materialize_vector_state`
        mat = materialize_vector_state(tv, abi=self.abi, is64=self.is64)
        for addr, alloc_sz, sz, init_b in mat.alloc_writes:
            ensure_mapped(addr, alloc_sz)
            if sz > 0:
                uc.mem_write(addr, b"\x00" * sz)
            if init_b:
                uc.mem_write(addr, init_b)
        named_buf_locs = mat.named_buf_locs
        arg_vals = list(mat.arg_vals)
        arg_buf_locs = mat.arg_buf_locs

        # 5. Setup stack & registers per ABI
        rsp_init = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
        reg_list = self._arg_regs()
        stack_arg_count = 0
        for i, val in enumerate(arg_vals):
            if i < len(reg_list):
                uc.reg_write(reg_list[i], val)
            else:
                slot_idx = i - len(reg_list)
                stack_arg_count += 1
                if self.is64:
                    off = (0x28 if self.abi == "win64" else 0x08) + slot_idx * 8
                    uc.mem_write(rsp_init + off, struct.pack("<Q", val))
                else:
                    uc.mem_write(rsp_init + 4 + slot_idx * 4, struct.pack("<I", val))
        uc.mem_write(rsp_init, struct.pack(ptr_fmt, DEFAULT_RET_SENTINEL))
        sp_reg = x86_const.UC_X86_REG_RSP if self.is64 else x86_const.UC_X86_REG_ESP
        ip_reg = x86_const.UC_X86_REG_RIP if self.is64 else x86_const.UC_X86_REG_EIP
        ret_reg = x86_const.UC_X86_REG_RAX if self.is64 else x86_const.UC_X86_REG_EAX
        uc.reg_write(sp_reg, rsp_init)

        # Seed distinct canary values into callee-saved registers to verify ABI compliance
        saved_canaries: Dict[int, int] = {}
        for idx, r in enumerate(self._callee_saved_regs()):
            canary = (0x1111_0000_0000_0000 if self.is64 else 0x11110000) + (idx + 1) * 0x12345
            canary &= val_mask
            saved_canaries[r] = canary
            uc.reg_write(r, canary)

        # 6. Install instruction counter + mock interceptor (+ deterministic RDTSC + optional input read tracker)
        state: Dict[str, Any] = {"insns": 0, "calls": [], "bailed": None}
        max_insns = tv.max_insns
        fixed_rdtsc = self.fixed_rdtsc
        rdtsc_idx = [0]

        # Shadow byte arrays for exact READ-BEFORE-WRITE observation on materialized input memory
        # (plus any cross-vector `globals_init` ranges so vectors relying on default PE `.data`
        # bytes still record reads of those globals!) and stack arguments:
        # 0 = untouched, 1 = read before write (observed input), 2 = written before read (clobbered)
        mem_shadows: List[Tuple[int, int, bytearray]] = []
        if track_inputs:
            covered_spans: List[Tuple[int, int]] = []
            for m_va, m_bytes in mat.mem_regions:
                if m_bytes:
                    lo_m, hi_m = int(m_va), int(m_va) + len(m_bytes)
                    mem_shadows.append((lo_m, hi_m, bytearray(len(m_bytes))))
                    covered_spans.append((lo_m, hi_m))
            for e_lo_raw, e_hi_raw in extra_observed_ranges:
                e_lo, e_hi = int(e_lo_raw), int(e_hi_raw)
                if e_hi <= e_lo:
                    continue
                rem: List[Tuple[int, int]] = [(e_lo, e_hi)]
                for c_lo, c_hi in covered_spans:
                    nxt_rem: List[Tuple[int, int]] = []
                    for r_lo, r_hi in rem:
                        if r_hi <= c_lo or r_lo >= c_hi:
                            nxt_rem.append((r_lo, r_hi))
                        else:
                            if r_lo < c_lo:
                                nxt_rem.append((r_lo, c_lo))
                            if r_hi > c_hi:
                                nxt_rem.append((c_hi, r_hi))
                    rem = nxt_rem
                    if not rem:
                        break
                for r_lo, r_hi in rem:
                    if 0 < (r_hi - r_lo) <= 1024 * 1024:
                        mem_shadows.append((r_lo, r_hi, bytearray(r_hi - r_lo)))
                        covered_spans.append((r_lo, r_hi))
        sa_base = rsp_init + ((0x28 if self.abi == "win64" else 0x08) if self.is64 else 4)
        sa_size = stack_arg_count * ptr_sz
        stack_arg_shadow = bytearray(sa_size) if (track_inputs and sa_size > 0) else bytearray()

        def _mark_mem_access(addr_acc: int, sz_acc: int, is_write: bool) -> None:
            if sz_acc <= 0:
                return
            mark = 2 if is_write else 1
            a_lo = int(addr_acc)
            a_hi = a_lo + int(sz_acc)
            for m_lo, m_hi, sh in mem_shadows:
                if a_hi <= m_lo or a_lo >= m_hi:
                    continue
                o_lo = max(a_lo, m_lo) - m_lo
                o_hi = min(a_hi, m_hi) - m_lo
                for off in range(o_lo, o_hi):
                    if sh[off] == 0:
                        sh[off] = mark
            if stack_arg_shadow:
                sa_hi = sa_base + sa_size
                if a_hi > sa_base and a_lo < sa_hi:
                    o_lo = max(a_lo, sa_base) - sa_base
                    o_hi = min(a_hi, sa_hi) - sa_base
                    for off in range(o_lo, o_hi):
                        if stack_arg_shadow[off] == 0:
                            stack_arg_shadow[off] = mark

        override_keys_set: set[str] = set(tv.mock_overrides.keys()) if tv.mock_overrides else set()
        observed_mock_events: List[Tuple[int, str, int, str]] = []
        mock_call_seq = [0]

        watch_exec_set = {int(v) & val_mask for v in watch_exec_vas}
        hit_exec_vas: set[int] = set()
        parent_to_idx = _abi_arg_reg_map(self.abi, len(arg_vals)) if track_inputs else {}
        registers = _InputRegisters(parent_to_idx, val_mask)
        insn_effect_cache: Dict[Tuple[int, bytes], _RegEffect] = {}
        obs_abort_reason: List[str] = [""]
        track_md: Any = None
        track_x86_op_reg: int = 0
        eff_unique_pc_limit = max(0, int(reg_track_unique_pc_limit))

        if track_inputs:
            if parent_to_idx:
                try:
                    import capstone
                    from capstone import x86_const as cs_x86
                    track_md = _TRACK_CS_CACHE.get(self.is64)
                    if track_md is None:
                        track_md = capstone.Cs(
                            capstone.CS_ARCH_X86,
                            capstone.CS_MODE_64 if self.is64 else capstone.CS_MODE_32,
                        )
                        track_md.detail = True
                        _TRACK_CS_CACHE[self.is64] = track_md
                    track_x86_op_reg = cs_x86.X86_OP_REG
                except Exception as exc:
                    obs_abort_reason[0] = f"capstone_unavailable({type(exc).__name__})"

            def _hook_input_mem_read(_u: unicorn.Uc, _acc: int, r_addr: int, r_sz: int, _val: int, _ud: Any) -> None:
                _mark_mem_access(r_addr, r_sz, False)

            def _hook_input_mem_write(_u: unicorn.Uc, _acc: int, w_addr: int, w_sz: int, _val: int, _ud: Any) -> None:
                _mark_mem_access(w_addr, w_sz, True)

            for m_lo, m_hi, _sh in mem_shadows:
                uc.hook_add(unicorn.UC_HOOK_MEM_READ, _hook_input_mem_read, begin=m_lo, end=m_hi - 1)
                uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, _hook_input_mem_write, begin=m_lo, end=m_hi - 1)
            if stack_arg_shadow:
                sa_end = sa_base + sa_size - 1
                uc.hook_add(unicorn.UC_HOOK_MEM_READ, _hook_input_mem_read, begin=sa_base, end=sa_end)
                uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, _hook_input_mem_write, begin=sa_base, end=sa_end)

        def hook_code(u: unicorn.Uc, addr: int, size: int, _ud: Any) -> None:
            state["insns"] += 1
            if state["insns"] > max_insns:
                u.emu_stop()
                return
            if watch_exec_set and addr in watch_exec_set:
                hit_exec_vas.add(addr)
            if fixed_rdtsc is not None and size == 2:
                try:
                    if bytes(u.mem_read(addr, 2)) == b"\x0f\x31":
                        rv = next_rdtsc_value(fixed_rdtsc, rdtsc_idx[0])
                        rdtsc_idx[0] += 1
                        if rv is not None:
                            u.reg_write(x86_const.UC_X86_REG_RAX if self.is64 else x86_const.UC_X86_REG_EAX, rv & 0xFFFFFFFF)
                            u.reg_write(x86_const.UC_X86_REG_RDX if self.is64 else x86_const.UC_X86_REG_EDX, (rv >> 32) & 0xFFFFFFFF)
                            u.reg_write(ip_reg, addr + 2)
                            return
                except Exception:
                    pass
            if self.stop_vas and addr in self.stop_vas:
                u.emu_stop()
                return
            if addr in stub_dispatch:
                sym_name, fn = stub_dispatch[addr]
                regs = self._arg_regs()
                short = sym_name.split("!")[-1]
                # K01/K02/K04: Explicit bail marker call MUST fail execution cleanly (never masquerade as `ret 0`)!
                if short == "__artex_vm_bail":
                    b_args = tuple(u.reg_read(r) for r in regs[:3])
                    state["bailed"] = b_args
                    u.emu_stop()
                    return
                smart_spec = _SMART_WIN32_API_SPECS.get(short.lower())
                explicit_arity = self.api_arities.get(sym_name, self.api_arities.get(short))
                want_n = max(
                    len(regs),
                    explicit_arity if explicit_arity is not None else 0,
                    smart_spec[0] if smart_spec is not None else 0,
                )
                if track_inputs and not obs_abort_reason[0]:
                    known_arity = (
                        explicit_arity
                        if explicit_arity is not None
                        else (smart_spec[0] if smart_spec is not None else (3 if short in silent_builtins else None))
                    )
                    if known_arity is not None:
                        for k_arg in range(min(known_arity, len(regs))):
                            registers.consume(k_arg, val_mask, True)
                    elif registers.pending:
                        obs_abort_reason[0] = f"mock_call_unknown_arity({short})"
                arg_list = [u.reg_read(r) for r in regs]
                if self.abi == "win64" and want_n > len(regs):
                    cur_rsp = u.reg_read(x86_const.UC_X86_REG_RSP)
                    for k in range(len(regs), want_n):
                        off = 0x28 + (k - len(regs)) * 8
                        try:
                            sv = struct.unpack("<Q", bytes(u.mem_read(cur_rsp + off, 8)))[0]
                            if track_inputs:
                                _mark_mem_access(cur_rsp + off, 8, False)
                        except Exception:
                            sv = 0
                        arg_list.append(sv)
                c_args = tuple(arg_list)
                is_override_call = bool(
                    override_keys_set and (sym_name in override_keys_set or short in override_keys_set)
                )
                override_writes: Optional[List[Tuple[int, bytes]]] = [] if (track_inputs and is_override_call) else None
                u_for_mock: Any = (
                    _TrackedUcProxy(u, _mark_mem_access, call_writes=override_writes)
                    if track_inputs
                    else u
                )
                if short not in silent_builtins:
                    if self.smart_api_args:
                        if smart_spec is not None:
                            s_ar, kind_map = smart_spec
                            logged_args = tuple(
                                _normalize_api_arg_smart(u_for_mock, c_args[i], kind_map.get(i, "scalar"))
                                for i in range(s_ar)
                            )
                        else:
                            n_chk = explicit_arity if explicit_arity is not None else len(regs)
                            logged_args = tuple(
                                _normalize_api_arg_smart(u_for_mock, c_args[i], "auto")
                                for i in range(min(n_chk, len(c_args)))
                            )
                    else:
                        logged_args = c_args[:explicit_arity] if explicit_arity is not None else c_args[: len(regs)]
                    state["calls"].append((short, logged_args))
                ret = fn(u_for_mock, c_args, state)
                ret_masked = int(ret) & val_mask
                u.reg_write(ret_reg, ret_masked)
                seq_i = mock_call_seq[0]
                mock_call_seq[0] = seq_i + 1
                if track_inputs and is_override_call:
                    w_hash = ""
                    if override_writes:
                        h = hashlib.sha256()
                        for w_a, w_b in override_writes:
                            h.update(struct.pack("<QI", w_a & 0xFFFFFFFFFFFFFFFF, len(w_b)))
                            h.update(w_b)
                        w_hash = h.hexdigest()[:16]
                    observed_mock_events.append((seq_i, short, ret_masked, w_hash))
                return

            # Streaming per-(addr, raw) cached ABI register argument tracker:
            # O(1) on loop iterations with ZERO 2,048-instruction cliff; fails closed with explicit
            # `obs_abort_reason` on any disassembly/trap/unique-PC-cap failure!
            if (
                track_inputs
                and parent_to_idx
                and not obs_abort_reason[0]
                and registers.pending
            ):
                try:
                    raw = bytes(u.mem_read(addr, min(max(size, 1), 15)))
                except Exception as exc:
                    obs_abort_reason[0] = f"mem_read_insn_failed(0x{addr:x}:{type(exc).__name__})"
                    return
                key = (addr, raw)
                eff = insn_effect_cache.get(key)
                if eff is None:
                    if len(insn_effect_cache) >= eff_unique_pc_limit:
                        obs_abort_reason[0] = f"reg_track_unique_pc_limit_exceeded({eff_unique_pc_limit})"
                        return
                    eff, dec_err = _decode_insn_arg_effect(
                        track_md, addr, raw, parent_to_idx, track_x86_op_reg
                    )
                    if eff is None:
                        obs_abort_reason[0] = dec_err
                        return
                    insn_effect_cache[key] = eff
                registers.apply(eff)

        uc.hook_add(unicorn.UC_HOOK_CODE, hook_code)

        # 7. Emulate until DEFAULT_RET_SENTINEL
        err_msg = ""
        try:
            uc.emu_start(image.entry_va, DEFAULT_RET_SENTINEL)
        except unicorn.UcError as e:
            err_msg = f"UcError: {e} at IP=0x{uc.reg_read(ip_reg):x}"

        if state["bailed"] is not None:
            b0, b1, b2 = state["bailed"]
            err_msg = f"Hit __artex_vm_bail(reason={b0}, a1=0x{b1:x}, a2=0x{b2:x})"
        elif not err_msg and state["insns"] > max_insns:
            err_msg = f"Instruction limit exceeded ({max_insns})"

        final_rip = uc.reg_read(ip_reg)
        stopped_at_stop_va = bool(self.stop_vas and final_rip in self.stop_vas)
        if not err_msg and final_rip != DEFAULT_RET_SENTINEL and not stopped_at_stop_va:
            err_msg = f"Stopped early at IP=0x{final_rip:x} (expected sentinel 0x{DEFAULT_RET_SENTINEL:x})"

        ret_val = uc.reg_read(ret_reg)
        rsp_end = uc.reg_read(sp_reg)
        expected_sp = rsp_init + ptr_sz + (stack_arg_count * 4 if self.abi == "stdcall" else 0)
        rsp_balanced = True if stopped_at_stop_va else (rsp_end == expected_sp)
        callee_ok = True if stopped_at_stop_va else all(uc.reg_read(r) == c for r, c in saved_canaries.items())

        out_bufs = {i: bytes(uc.mem_read(addr, sz)) for i, (addr, sz) in arg_buf_locs.items()}
        out_named = {k: bytes(uc.mem_read(addr, sz)) for k, (addr, sz) in named_buf_locs.items()}
        watched = {}
        for label, (w_va, w_sz) in tv.watch_addrs.items():
            try:
                watched[label] = bytes(uc.mem_read(w_va, w_sz))
            except Exception:
                watched[label] = b""

        # Compute exact observed input arguments when `track_inputs=True` and observation completed cleanly
        obs_arg_indices: Optional[Tuple[int, ...]] = None
        arg_masks: Dict[int, int] = {}
        input_obs_complete = False
        input_obs_reason = ""
        if not track_inputs:
            input_obs_reason = "track_inputs_disabled"
        elif err_msg != "":
            input_obs_reason = f"exec_failed({err_msg})"
        elif obs_abort_reason[0]:
            input_obs_reason = obs_abort_reason[0]
        else:
            arg_masks.update(registers.observed)
            for offset, mark in enumerate(stack_arg_shadow):
                if mark == 1:
                    slot, byte = divmod(offset, ptr_sz)
                    idx = len(reg_list) + slot
                    arg_masks[idx] = arg_masks.get(idx, 0) | (0xFF << (8 * byte))
            obs_arg_indices = tuple(sorted(arg_masks))
            input_obs_complete = True

        # Coalesce ONLY read-before-write (`shadow == 1`) contiguous byte runs per region!
        obs_reads_list: List[Tuple[int, int]] = []
        if track_inputs:
            for m_lo, _m_hi, sh in mem_shadows:
                n_sh = len(sh)
                i_off = 0
                while i_off < n_sh:
                    if sh[i_off] == 1:
                        run_s = i_off
                        while i_off < n_sh and sh[i_off] == 1:
                            i_off += 1
                        obs_reads_list.append((m_lo + run_s, i_off - run_s))
                    else:
                        i_off += 1
        obs_reads_norm = tuple(obs_reads_list)

        return ExecResult(
            ok=(err_msg == ""),
            ret_val=ret_val,
            insn_count=state["insns"],
            error=err_msg,
            api_calls=state["calls"],
            arg_buffers=out_bufs,
            named_buffers=out_named,
            watched_mem=watched,
            callee_saved_ok=callee_ok,
            rsp_balanced=rsp_balanced,
            observed_mem_reads=obs_reads_norm,
            observed_arg_indices=obs_arg_indices,
            observed_arg_masks=tuple(sorted(arg_masks.items())),
            observed_mock_events=tuple(observed_mock_events) if track_inputs else (),
            input_observation_complete=input_obs_complete,
            input_observation_reason=input_obs_reason,
            hit_vas=tuple(sorted(hit_exec_vas)),
            stopped_at_stop_va=(final_rip if stopped_at_stop_va else None),
        )

    def compare(
        self,
        orig: CodeImage,
        cand: CodeImage,
        vectors: Sequence[TestVector],
        ret_mask: int = 0xFFFFFFFFFFFFFFFF,
        check_abi: bool = True,
        track_inputs: bool = False,
        cand_required_exec_vas: Sequence[int] = (),
        reg_track_unique_pc_limit: int = 65_536,
        extra_observed_ranges: Sequence[Tuple[int, int]] = (),
    ) -> DiffReport:
        passed = 0
        cov_passed = 0
        corr_passed = 0
        bail_hits = 0
        stop_va_hits = 0
        stopped_stop_vas: Set[int] = set()
        failures: List[Dict[str, Any]] = []
        reference_errors: List[Dict[str, Any]] = []
        per_vector_outcomes: List[Dict[str, Any]] = []
        orig_insns_sum = 0
        cand_insns_sum = 0
        va_mask = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        eff_mask = ret_mask & va_mask
        req_exec_list = [int(v) & va_mask for v in cand_required_exec_vas]
        eff_obs_ranges: List[Tuple[int, int]] = list(extra_observed_ranges)
        if track_inputs:
            for tv_g in vectors:
                for g_va, g_bytes in tv_g.globals_init.items():
                    if g_bytes:
                        g_lo = int(g_va) & va_mask
                        eff_obs_ranges.append((g_lo, g_lo + len(g_bytes)))

        for idx_v, tv in enumerate(vectors):
            r_orig = self.run_one(
                orig,
                tv,
                track_inputs=track_inputs,
                reg_track_unique_pc_limit=reg_track_unique_pc_limit,
                extra_observed_ranges=eff_obs_ranges,
            )
            r_cand = self.run_one(cand, tv, track_inputs=False, watch_exec_vas=req_exec_list)
            orig_insns_sum += r_orig.insn_count
            cand_insns_sum += r_cand.insn_count

            if r_orig.stopped_at_stop_va is not None or r_cand.stopped_at_stop_va is not None:
                stop_va_hits += 1
                if r_orig.stopped_at_stop_va is not None:
                    stopped_stop_vas.add(r_orig.stopped_at_stop_va)
                if r_cand.stopped_at_stop_va is not None:
                    stopped_stop_vas.add(r_cand.stopped_at_stop_va)
            mismatches: List[str] = []
            if not r_orig.ok:
                mismatches.append(f"orig failed: {r_orig.error}")
                reference_errors.append({"index": idx_v, "vector": tv.name, "error": r_orig.error})
            if not r_cand.ok:
                if "Hit __artex_vm_bail" in r_cand.error:
                    bail_hits += 1
                mismatches.append(f"cand failed: {r_cand.error}")
            for req_va in req_exec_list:
                if req_va not in r_cand.hit_vas:
                    mismatches.append(f"candidate never executed required VA 0x{req_va:x}")
            if r_orig.ok and r_cand.ok:
                cov_passed += 1
                if (r_orig.ret_val & eff_mask) != (r_cand.ret_val & eff_mask):
                    mismatches.append(f"ret mismatch: orig=0x{r_orig.ret_val & eff_mask:x} cand=0x{r_cand.ret_val & eff_mask:x}")
                if r_orig.arg_buffers != r_cand.arg_buffers:
                    for idx in sorted(set(r_orig.arg_buffers) | set(r_cand.arg_buffers)):
                        bo = r_orig.arg_buffers.get(idx, b"")
                        bc = r_cand.arg_buffers.get(idx, b"")
                        if bo != bc:
                            mismatches.append(f"arg_buf[{idx}] mismatch: orig={bo.hex()} cand={bc.hex()}")
                if r_orig.named_buffers != r_cand.named_buffers:
                    for bname in sorted(set(r_orig.named_buffers) | set(r_cand.named_buffers)):
                        bo = r_orig.named_buffers.get(bname, b"")
                        bc = r_cand.named_buffers.get(bname, b"")
                        if bo != bc:
                            mismatches.append(f"named_buf[{bname}] mismatch: orig={bo.hex()} cand={bc.hex()}")
                if r_orig.watched_mem != r_cand.watched_mem:
                    for lbl in sorted(set(r_orig.watched_mem) | set(r_cand.watched_mem)):
                        if r_orig.watched_mem.get(lbl) != r_cand.watched_mem.get(lbl):
                            mismatches.append(f"watched[{lbl}] mismatch")
                norm_orig_calls = [(n.split("!")[-1].lower(), a) for n, a in r_orig.api_calls]
                norm_cand_calls = [(n.split("!")[-1].lower(), a) for n, a in r_cand.api_calls]
                if norm_orig_calls != norm_cand_calls:
                    mismatches.append(f"api_calls mismatch: orig={r_orig.api_calls} cand={r_cand.api_calls}")
                if check_abi and (not r_cand.rsp_balanced or not r_cand.callee_saved_ok):
                    mismatches.append(f"cand ABI violation: rsp_balanced={r_cand.rsp_balanced} callee_saved_ok={r_cand.callee_saved_ok}")

            if not r_orig.ok:
                v_status = "reference_error"
            elif mismatches:
                v_status = "candidate_failed"
            else:
                v_status = "passed"

            per_vector_outcomes.append({
                "index": idx_v,
                "vector": tv.name,
                "status": v_status,
                "orig_ok": r_orig.ok,
                "cand_ok": r_cand.ok,
                "orig_error": r_orig.error,
                "cand_error": r_cand.error,
                "mismatches": list(mismatches),
                "orig_insns": r_orig.insn_count,
                "cand_insns": r_cand.insn_count,
                "observed_mem_reads": r_orig.observed_mem_reads,
                "observed_arg_indices": r_orig.observed_arg_indices,
                "observed_arg_masks": r_orig.observed_arg_masks,
                "observed_mock_events": r_orig.observed_mock_events,
                "input_observation_complete": r_orig.input_observation_complete,
                "input_observation_reason": r_orig.input_observation_reason,
                "cand_hit_vas": list(r_cand.hit_vas),
            })

            if mismatches:
                failures.append({"index": idx_v, "vector": tv.name, "mismatches": mismatches, "orig_insns": r_orig.insn_count, "cand_insns": r_cand.insn_count})
            else:
                passed += 1
                corr_passed += 1

        total = len(vectors)
        avg_o = orig_insns_sum / total if total else 0.0
        avg_c = cand_insns_sum / total if total else 0.0
        red = ((1.0 - (avg_c / avg_o)) * 100.0) if avg_o > 0 else 0.0
        return DiffReport(
            total=total,
            passed=passed,
            failed=len(failures),
            avg_orig_insns=avg_o,
            avg_cand_insns=avg_c,
            reduction_pct=red,
            failures=failures,
            coverage_passed=cov_passed,
            correctness_passed=corr_passed,
            reference_errors=reference_errors,
            bail_hits=bail_hits,
            per_vector_outcomes=per_vector_outcomes,
            stop_va_hits=stop_va_hits,
            stopped_at_stop_vas=sorted(stopped_stop_vas),
        )
