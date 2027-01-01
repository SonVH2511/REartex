"""
concolic_lifter.py — Mergen-Inspired Concolic, Hierarchical Chunked & Auto-CFG x86-64 -> LLVM IR Lifter.

Designed as Stage 2 of REartex's private `deobf-kits/custom-vm-llvm/` agent toolkit.
Handles both custom VMs and real commercial protectors (Themida / Code Virtualizer 3.x,
VMProtect 3.x):
  - Computed `jmp reg` / `jmp [tbl + op*8]` (direct-threaded VMs, CFF dispatchers)
  - `call [tbl + op*8]` handler-table dispatchers (inlining handlers into one clean IR)
  - Rolling-key encrypted bytecode operands (folded concretely at lift time!)
  - ROP `push next_handler; ret` & Themida-style `push IAT_slot; ret 0` chains
  - `rsp_is_ptr=True` stack representation (100% exact for Themida `push rsp` / `pop rsp` /
    `add r14, rsp` / `xor rax, rsp` and VMP3 `mov rbp, rsp` virtual stacks!)
  - Automatic RWX VM-section splitting (`auto_rwx_split=True`): pages written during
    execution inside RWX sections (e.g. Themida `.vlizer` scratch pages) are automatically
    promoted to local `%vm_scratch_*` allocas for full LLVM SROA, while unwritten pages
    are fed to `fold_concrete_ir_loads` as immutable VM bytecode!
  - Hierarchical Chunked Concolic Lifting (`chunk_steps=4000`, 2-level parallel tree
    optimization) capable of collapsing 100,000+ instruction commercial VM traces in seconds.

Zero host execution of target binaries.
"""

from __future__ import annotations

import hashlib
import pickle
import re
import struct
import threading
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

import capstone
from capstone import x86_const as cs_x86
import unicorn
from unicorn import x86_const as uc_x86

from cfg_lifter import (
    ALL_GPRS,
    BasicBlock,
    CFGLifter,
    ExternalCallSpec,
    JCC_MAP,
    LiftResult,
    _LLVMEmitter,
    compile_ll_to_coff_obj,
)
from diff_oracle import (
    BufferSpec,
    CodeImage,
    DEFAULT_BUF_BASE,
    DEFAULT_RET_SENTINEL,
    DEFAULT_STACK_BASE,
    DEFAULT_STACK_SIZE,
    DEFAULT_STUB_BASE,
    MockFn,
    RDTSCSpec,
    TestVector,
    _page_align_down,
    _page_align_up,
    build_synthetic_teb_peb_blobs,
    install_spoof_cpuid_hook,
    next_rdtsc_value,
    setup_windows_teb_peb,
)
from ir_passes import (
    CalleeSummary,
    CleanlinessReport,
    FixpointResult,
    _WIN32_NONCAPTURING_APIS,
    analyze_ir_cleanliness,
    coalesce_local_stack_loads_pass,
    compact_local_stack_frame,
    count_ir_instructions,
    eliminate_dead_local_alloca_stores,
    fold_concrete_ir_loads,
    optimize_ir_fixpoint,
    promote_stack_ptrtoint,
    run_llvm_opt,
    simplify_llvm_ir_mba_gamba,
    simplify_single_var_icmp_z3,
)
from branch_stitcher import (
    APIReturnFlipSpec,
    canonical_function_ir_signature,
    eval_ssa_bool_on_seed,
    inspect_bail_sites,
    lower_remaining_bails,
    prune_unsat_bails_z3,
    solve_api_return_flip_z3,
    solve_counterexample_seed_z3,
    stitch_two_guarded_paths,
)

FLAGS_ORDER = ("cf", "zf", "sf", "of", "pf")


@dataclass
class TraceStep:
    va: int
    size: int
    raw: bytes
    sp: int
    next_va: int
    is_iat_ret: bool = False
    iat_name: str = ""
    iat_cont_va: int = 0
    is_outlined_call: bool = False
    outlined_name: str = ""
    jcc_taken: Optional[bool] = None
    cpuid_out: Optional[Tuple[int, int, int, int]] = None
    rdtsc_out: Optional[Tuple[int, int]] = None


@dataclass
class ConcolicLiftResult:
    func_name: str
    mode: str
    entry_va: int
    steps_lifted: int
    unique_vas: int
    branches_split: int
    unsupported_insns: List[str]
    raw_ll: str
    opt_ll: str
    fixpoint: Optional[FixpointResult] = None
    obj_bytes: Optional[bytes] = None
    trace_ret_vals: List[int] = field(default_factory=list)
    chunks_used: int = 1
    auto_scratch_pages: int = 0
    trace_complete: bool = True
    trace_error: str = ""
    vm_jccs_guarded: int = 0
    vm_jcc_branches: List[Tuple[int, int]] = field(default_factory=list)
    paths_lifted: int = 1
    branches_stitched: int = 0
    auto_discovered_seeds: int = 0
    uncovered_bails: List[Tuple[int, int]] = field(default_factory=list)
    partial_guards: int = 0
    unguarded_jccs: int = 0
    unguarded_jcc_vas: List[int] = field(default_factory=list)
    jcc_guards_emitted: int = 0
    surviving_jcc_guards: int = 0
    stitch_strategy: str = ""
    discovered_callees: Dict[int, str] = field(default_factory=dict)
    callee_summaries: Dict[str, CalleeSummary] = field(default_factory=dict)
    cleanliness: Optional[CleanlinessReport] = None
    seeds_used: List[TestVector] = field(default_factory=list, repr=False)
    traces_fully_merged: int = 1
    traces_partially_merged: int = 0
    traces_dropped_va_mismatch: int = 0
    merge_warnings: List[str] = field(default_factory=list)
    unsupported_records: List[Dict[str, str]] = field(default_factory=list)
    stopped_at_stop_vas: List[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. Safe Unicorn Step Tracer (for Auto-CFG & Concolic Unroll)
# ---------------------------------------------------------------------------

def _in_any_range(va: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    return any(lo <= va < hi for lo, hi in ranges)


def _infer_text_and_vm_ranges(
    image: CodeImage,
    entry_va: int,
    text_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    vm_ranges: Optional[Sequence[Tuple[int, int]]] = None,
) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """
    Auto-partition executable sections into `text_ranges` (section containing
    `entry_va`, e.g. `.text`) vs `vm_ranges` (all other executable sections,
    e.g. `.vmp0`, `.z(q`, `.zP8`, `.vlizer`) for VM-exit callee detection.
    """
    if text_ranges is not None and vm_ranges is not None:
        return list(text_ranges), list(vm_ranges)
    t_out: List[Tuple[int, int]] = list(text_ranges or ())
    v_out: List[Tuple[int, int]] = list(vm_ranges or ())
    if image.exec_sections:
        for _nm, lo, hi in image.exec_sections:
            if lo <= entry_va < hi:
                if text_ranges is None:
                    t_out.append((lo, hi))
            else:
                if vm_ranges is None:
                    v_out.append((lo, hi))
    elif vm_ranges is None and image.rwx_exec_ranges:
        v_out.extend(image.rwx_exec_ranges)
    return t_out, v_out


def _make_auto_outline_mock(
    sym_name: str,
    full_name: str,
    user_mocks: Dict[str, MockFn],
    ret_mode: str = "arg0",
    ensure_mapped_fn: Optional[Callable[[int, int], None]] = None,
) -> MockFn:
    """Create a deterministic safe mock for an auto-outlined VM-exit callee."""
    if full_name in user_mocks:
        return user_mocks[full_name]
    if sym_name in user_mocks:
        return user_mocks[sym_name]

    low = sym_name.lower()
    if low in ("rtlallocateheap", "heapalloc", "malloc", "calloc", "virtualalloc", "localalloc", "globalalloc"):
        def _alloc_mock(uc: unicorn.Uc, args: Tuple[int, ...], st: Dict[str, Any]) -> int:
            sz_idx = 2 if low in ("rtlallocateheap", "heapalloc") else (1 if low == "virtualalloc" else 0)
            req = args[sz_idx] if sz_idx < len(args) else 0x100
            sz = max(min(req, 0x10000), 0x40)
            cur = st.setdefault("_auto_heap_cur", 0x35000000)
            st["_auto_heap_cur"] = (cur + sz + 0x1F) & ~0xF
            if ensure_mapped_fn is not None:
                ensure_mapped_fn(cur, sz)
            uc.mem_write(cur, b"\x00" * sz)
            return cur
        return _alloc_mock

    if low in ("rtlfreeheap", "heapfree", "virtualfree", "virtualprotect", "flssetvalue", "closehandle"):
        return lambda _u, _a, _s: 1
    if low in ("getcurrentprocess",):
        return lambda _u, _a, _s: 0xFFFFFFFFFFFFFFFF
    if low in ("getcurrentthread",):
        return lambda _u, _a, _s: 0xFFFFFFFFFFFFFFFE
    if low in ("getlasterror", "setlasterror", "rtlentercriticalsection", "rtlleavecriticalsection"):
        return lambda _u, _a, _s: 0

    if ret_mode == "arg0":
        def _arg0_mock(_u: unicorn.Uc, args: Tuple[int, ...], _s: Dict[str, Any]) -> int:
            # MSVC x64 C++ constructors, memset/memcpy, and std::ostream::operator<< return `this`/`dst` (rcx)
            if args and 0x10000 <= args[0] < 0x7FFFFFFFFFFF:
                return args[0]
            return 0
        return _arg0_mock

    return lambda _u, _a, _s: 0


def _make_api_flip_mock(
    api_name: str,
    target_occ: int,
    ret_val: int,
    base_mock: Optional[MockFn],
) -> MockFn:
    """
    Create a deterministic per-occurrence mock override for API-Return Branch
    Flipping (`OpenProcessToken`, `GetFileAttributesW`, `CreatePipe`,
    `Process32FirstW`, `LookupPrivilegeValueW`, etc.), populating realistic
    out-pointer buffers when the flipped call returns non-zero success.
    """
    low = api_name.lower()

    def _override(uc: unicorn.Uc, args: Tuple[int, ...], st: Dict[str, Any]) -> int:
        occ_map = st.setdefault("_api_flip_occ", {})
        cur_occ = occ_map.get(api_name, 0)
        occ_map[api_name] = cur_occ + 1
        if cur_occ != target_occ:
            return base_mock(uc, args, st) if base_mock is not None else 0
        # Populate standard Win32 out-parameters cleanly when flipping to success!
        if ret_val != 0:
            try:
                if low == "openprocesstoken" and len(args) > 2 and args[2] >= 0x10000:
                    uc.mem_write(args[2], struct.pack("<Q", 0x200))
                elif low in ("lookupprivilegevaluew", "lookupprivilegevaluea") and len(args) > 2 and args[2] >= 0x10000:
                    uc.mem_write(args[2], struct.pack("<Q", 0x14))
                elif low == "createpipe" and len(args) > 1:
                    if args[0] >= 0x10000:
                        uc.mem_write(args[0], struct.pack("<Q", 0x210))
                    if args[1] >= 0x10000:
                        uc.mem_write(args[1], struct.pack("<Q", 0x214))
                elif low in ("process32firstw", "process32nextw") and len(args) > 1 and args[1] >= 0x10000:
                    pe32 = bytearray(568)
                    struct.pack_into("<I", pe32, 0, 568)
                    struct.pack_into("<I", pe32, 8, 0x1234)
                    nm = "explorer.exe\x00".encode("utf-16le")
                    pe32[44 : 44 + len(nm)] = nm
                    uc.mem_write(args[1], bytes(pe32))
                elif low in ("k32enumprocessmodules", "enumprocessmodules") and len(args) > 3:
                    if args[1] >= 0x10000:
                        uc.mem_write(args[1], struct.pack("<Q", 0x140000000))
                    if args[3] >= 0x10000:
                        uc.mem_write(args[3], struct.pack("<I", 8))
                elif low == "gettemppathw" and len(args) > 1 and args[1] >= 0x10000:
                    tp = "C:\\Temp\\\x00".encode("utf-16le")
                    uc.mem_write(args[1], tp)
                    if ret_val == 1:
                        return 8
            except Exception:
                pass
        return ret_val & 0xFFFFFFFFFFFFFFFF

    return _override


_VMP_THUNK_PROBE_CACHE: Dict[Tuple[int, int], Optional[Tuple[int, str]]] = {}


def _probe_text_vmp_import_thunk(
    image: CodeImage,
    cand_va: int,
    vm_ranges: Sequence[Tuple[int, int]],
    max_steps: int = 500,
) -> Optional[Tuple[int, str]]:
    """
    Soundly detect whether a `.text` callee VA (e.g. `0x14001617b`) is actually a
    transparent VMP import thunk (`push ...; call .vmp0; ...; ret -> Win32 API`)
    rather than a real C++ helper function.

    Verifies strictly via isolated read-only Unicorn probing (<= 500 steps) that:
      1. First 16 instructions branch into `vm_ranges` (zero cost on regular functions).
      2. Execution transfers directly into `api_va in image.sys_exports`.
      3. `rsp == rsp0`, `[rsp0] == sentinel`, and all 4 Win64 arg registers (`rcx..r9`)
         arrive completely unmodified at `api_va`.
    Returns `(api_va, full_api_name)` or `None`.
    """
    if not image.iat_stubs and (not image.sys_exports or not vm_ranges):
        return None
    ckey = (id(image), cand_va)
    if ckey in _VMP_THUNK_PROBE_CACHE:
        return _VMP_THUNK_PROBE_CACHE[ckey]

    def _read_seg_bytes(va: int, nbytes: int) -> bytes:
        for sva, sb in image.segments:
            if sva <= va < sva + len(sb):
                return sb[va - sva : va - sva + nbytes]
        return b""

    # Fast 100%-sound static check for unpacked PE `.text` IAT jump thunks (F2):
    # Matches strictly zero-mutation direct `jmp qword ptr [rip + disp]` (`FF 25`) targeting
    # `image.iat_stubs`, or up to 4 hops of unconditional `jmp rel` (`E9`/`EB`) landing directly
    # on such a `jmp qword ptr [IAT]` thunk. Rejects any stub that mutates registers/stack!
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    if image.iat_stubs:
        cur = cand_va
        seen_hops: Set[int] = set()
        for _ in range(5):
            if cur in seen_hops:
                break
            seen_hops.add(cur)
            hb = _read_seg_bytes(cur, 16)
            if not hb:
                break
            ins_list = list(md.disasm(hb, cur, count=1))
            if not ins_list:
                break
            ins0 = ins_list[0]
            if ins0.mnemonic.lower() != "jmp" or not ins0.operands:
                break
            op0 = ins0.operands[0]
            if (
                op0.type == cs_x86.X86_OP_MEM
                and op0.mem.base == cs_x86.X86_REG_RIP
                and op0.mem.index == 0
                and op0.mem.scale == 1
            ):
                iat_va = (ins0.address + ins0.size + op0.mem.disp) & 0xFFFFFFFFFFFFFFFF
                if iat_va in image.iat_stubs:
                    res_iat = (iat_va, image.iat_stubs[iat_va])
                    _VMP_THUNK_PROBE_CACHE[ckey] = res_iat
                    return res_iat
                break
            if op0.type == cs_x86.X86_OP_IMM:
                cur = op0.imm & 0xFFFFFFFFFFFFFFFF
                continue
            break

    if not image.sys_exports or not vm_ranges:
        _VMP_THUNK_PROBE_CACHE[ckey] = None
        return None

    # Quick Capstone pre-filter (zero Unicorn cost on normal C++ functions!)
    raw_head = _read_seg_bytes(cand_va, 96)
    if not raw_head:
        _VMP_THUNK_PROBE_CACHE[ckey] = None
        return None
    touches_vm = False
    for idx, ins in enumerate(md.disasm(raw_head, cand_va)):
        if idx >= 16:
            break
        mn = ins.mnemonic.lower()
        if mn in ("call", "jmp") and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            dt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
            if any(lo <= dt < hi for lo, hi in vm_ranges):
                touches_vm = True
                break
        if mn in ("ret", "retn"):
            break
    if not touches_vm:
        _VMP_THUNK_PROBE_CACHE[ckey] = None
        return None

    # Isolated fast contiguous-span Unicorn probe (~15ms)
    try:
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        spans = sorted((sva & ~0xFFF, (sva + len(sb) + 0xFFF) & ~0xFFF) for sva, sb in image.segments if sb)
        merged: List[Tuple[int, int]] = []
        for lo, hi in spans:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            uc.mem_map(lo, hi - lo)
        for sva, sb in image.segments:
            if sb:
                uc.mem_write(sva, sb)
        stk = 0x70000000
        uc.mem_map(stk, 0x2000)
        rsp0 = stk + 0x1000
        sentinel = 0x5F000000
        uc.mem_write(rsp0, struct.pack("<Q", sentinel))
        canaries = (
            (uc_x86.UC_X86_REG_RCX, 0x1122334455667788),
            (uc_x86.UC_X86_REG_RDX, 0x2233445566778899),
            (uc_x86.UC_X86_REG_R8,  0x33445566778899AA),
            (uc_x86.UC_X86_REG_R9,  0x445566778899AABB),
        )
        uc.reg_write(uc_x86.UC_X86_REG_RSP, rsp0)
        for r_id, cval in canaries:
            uc.reg_write(r_id, cval)
        try:
            uc.emu_start(cand_va, sentinel, count=max_steps)
        except unicorn.UcError:
            pass
        rip = uc.reg_read(uc_x86.UC_X86_REG_RIP)
        rsp = uc.reg_read(uc_x86.UC_X86_REG_RSP)
        if rip in image.sys_exports and rsp == rsp0:
            top = struct.unpack("<Q", bytes(uc.mem_read(rsp0, 8)))[0]
            regs_ok = all(uc.reg_read(r_id) == cval for r_id, cval in canaries)
            if top == sentinel and regs_ok:
                res_pair = (rip, image.sys_exports[rip])
                _VMP_THUNK_PROBE_CACHE[ckey] = res_pair
                return res_pair
    except Exception:
        pass

    _VMP_THUNK_PROBE_CACHE[ckey] = None
    return None


_STATIC_CRT_PROBE_CACHE: Dict[Tuple[int, int], Optional[str]] = {}


def _probe_static_crt_memop(
    image: CodeImage,
    cand_va: int,
    abi: str = "win64",
    max_steps: int = 4000,
) -> Optional[str]:
    """
    Soundly detect whether an internal `.text` callee VA (e.g. statically linked
    MSVC CRT `memset` / `memcpy` / `memmove` such as `sub_140072e00`) implements
    pure `memset`, `memcpy`, or `memmove` via two independent guarded Unicorn probes
    with pre/post sentinel bytes (`0xCC`). Returns `"memset"`, `"memcpy"`, `"memmove"`,
    or `None`.
    """
    ckey = (id(image), cand_va)
    if ckey in _STATIC_CRT_PROBE_CACHE:
        return _STATIC_CRT_PROBE_CACHE[ckey]

    has_va = any(sva <= cand_va < sva + len(sb) for sva, sb in image.segments if sb)
    if not has_va:
        _STATIC_CRT_PROBE_CACHE[ckey] = None
        return None

    try:
        spans = sorted((sva & ~0xFFF, (sva + len(sb) + 0xFFF) & ~0xFFF) for sva, sb in image.segments if sb)
        merged: List[Tuple[int, int]] = []
        for lo, hi in spans:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))

        def _make_uc() -> Tuple[unicorn.Uc, int, int, int, int]:
            u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
            for lo, hi in merged:
                u.mem_map(lo, hi - lo)
            for sva, sb in image.segments:
                if sb:
                    u.mem_write(sva, sb)
            stk = 0x70000000
            b1 = 0x71000000
            b2 = 0x71004000
            sentinel = 0x5F000000
            u.mem_map(stk, 0x4000)
            u.mem_map(b1, 0x4000)
            u.mem_map(b2, 0x4000)
            return u, stk + 0x2000, b1, b2, sentinel

        arg_regs = (
            (uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX, uc_x86.UC_X86_REG_R8)
            if abi == "win64"
            else (uc_x86.UC_X86_REG_RDI, uc_x86.UC_X86_REG_RSI, uc_x86.UC_X86_REG_RDX)
        )

        # 1. Probe `memset(dst, val, count)` with 2 independent (val, count) pairs
        memset_ok = True
        for fill_v, fill_n in ((0x5A, 0x43), (0xA5, 0x07)):
            u, rsp0, b1, _b2, sent = _make_uc()
            u.mem_write(b1, b"\xCC" * 0x100)
            u.mem_write(rsp0, struct.pack("<Q", sent))
            u.reg_write(uc_x86.UC_X86_REG_RSP, rsp0)
            dst = b1 + 0x10
            u.reg_write(arg_regs[0], dst)
            u.reg_write(arg_regs[1], fill_v)
            u.reg_write(arg_regs[2], fill_n)
            try:
                u.emu_start(cand_va, sent, count=max_steps)
            except unicorn.UcError:
                memset_ok = False
                break
            if u.reg_read(uc_x86.UC_X86_REG_RIP) != sent or u.reg_read(uc_x86.UC_X86_REG_RAX) != dst:
                memset_ok = False
                break
            out = bytes(u.mem_read(b1, 0x100))
            if (
                out[:0x10] != b"\xCC" * 0x10
                or out[0x10 : 0x10 + fill_n] != bytes([fill_v]) * fill_n
                or out[0x10 + fill_n :] != b"\xCC" * (0x100 - 0x10 - fill_n)
            ):
                memset_ok = False
                break
        if memset_ok:
            _STATIC_CRT_PROBE_CACHE[ckey] = "memset"
            return "memset"

        # 2. Probe `memcpy` / `memmove(dst, src, count)` with 2 sizes + overlap test
        memcpy_ok = True
        for cp_n in (0x43, 0x07):
            u, rsp0, b1, b2, sent = _make_uc()
            pat = bytes((i * 37 + 13) & 0xFF for i in range(cp_n))
            u.mem_write(b1, b"\xCC" * 0x100)
            u.mem_write(b2, b"\xEE" * 0x100)
            u.mem_write(b2 + 0x10, pat)
            u.mem_write(rsp0, struct.pack("<Q", sent))
            u.reg_write(uc_x86.UC_X86_REG_RSP, rsp0)
            dst, src = b1 + 0x10, b2 + 0x10
            u.reg_write(arg_regs[0], dst)
            u.reg_write(arg_regs[1], src)
            u.reg_write(arg_regs[2], cp_n)
            try:
                u.emu_start(cand_va, sent, count=max_steps)
            except unicorn.UcError:
                memcpy_ok = False
                break
            if u.reg_read(uc_x86.UC_X86_REG_RIP) != sent or u.reg_read(uc_x86.UC_X86_REG_RAX) != dst:
                memcpy_ok = False
                break
            out_d = bytes(u.mem_read(b1, 0x100))
            out_s = bytes(u.mem_read(b2 + 0x10, cp_n))
            if (
                out_d[:0x10] != b"\xCC" * 0x10
                or out_d[0x10 : 0x10 + cp_n] != pat
                or out_d[0x10 + cp_n :] != b"\xCC" * (0x100 - 0x10 - cp_n)
                or out_s != pat
            ):
                memcpy_ok = False
                break
        if memcpy_ok:
            # Distinguish memmove vs memcpy via backward-overlap test
            u, rsp0, b1, _b2, sent = _make_uc()
            ov_n = 0x33
            pat = bytes((i * 29 + 7) & 0xFF for i in range(ov_n))
            u.mem_write(b1, b"\xCC" * 0x100)
            u.mem_write(b1 + 0x10, pat)
            u.mem_write(rsp0, struct.pack("<Q", sent))
            u.reg_write(uc_x86.UC_X86_REG_RSP, rsp0)
            dst, src = b1 + 0x18, b1 + 0x10
            u.reg_write(arg_regs[0], dst)
            u.reg_write(arg_regs[1], src)
            u.reg_write(arg_regs[2], ov_n)
            kind = "memcpy"
            try:
                u.emu_start(cand_va, sent, count=max_steps)
                if (
                    u.reg_read(uc_x86.UC_X86_REG_RIP) == sent
                    and u.reg_read(uc_x86.UC_X86_REG_RAX) == dst
                    and bytes(u.mem_read(dst, ov_n)) == pat
                ):
                    kind = "memmove"
            except unicorn.UcError:
                pass
            _STATIC_CRT_PROBE_CACHE[ckey] = kind
            return kind
    except Exception:
        pass

    _STATIC_CRT_PROBE_CACHE[ckey] = None
    return None


def _make_crt_memop_mock(kind: str) -> MockFn:
    """Faithful Unicorn behavioral mock for auto-detected static CRT memset/memcpy/memmove."""
    def _mock(u: unicorn.Uc, args: Sequence[int], _state: Dict[str, Any]) -> int:
        dst = args[0] if len(args) > 0 else 0
        a1 = args[1] if len(args) > 1 else 0
        cnt = args[2] if len(args) > 2 else 0
        if dst >= 0x10000 and 0 < cnt <= 0x100000:
            try:
                if kind == "memset":
                    u.mem_write(dst, bytes([a1 & 0xFF]) * cnt)
                elif a1 >= 0x10000:
                    data = bytes(u.mem_read(a1, cnt))
                    u.mem_write(dst, data)
            except Exception:
                pass
        return dst & 0xFFFFFFFFFFFFFFFF

    return _mock


_CHKSTK_NAMES = frozenset({"__chkstk", "_chkstk", "___chkstk_ms"})


def _is_chkstk_helper(
    image: CodeImage,
    callee_va: int,
    abi: str = "win64",
) -> bool:
    """
    Statically detect compiler-generated Windows x64 stack-probe helpers
    (MSVC/LLVM `__chkstk` and MinGW `___chkstk_ms`) so `auto_outline_vm_exits`
    NEVER outlines them as normal ABI functions clobbering `RAX` before
    `sub rsp, rax`!
    Universal invariants:
      - Small leaf helper (<= 32 insns, ends in `ret`, NO `call` or external `jmp`).
      - Trait A (MSVC / LLVM `__chkstk`): reads `gs:[0x10]` (TEB->StackLimit),
        subtracts `rax` from a stack-derived register, probes with `0x1000`/`0xf000`,
        and NEVER writes `rax`/`eax`/`ax`/`al`/`ah`.
      - Trait B (MinGW `___chkstk_ms`): saves & restores `rax` (`push rax` + `pop rax`),
        compares `rax` against `0x1000`, and probes stack pages by `0x1000`.
    """
    if abi != "win64":
        return False
    seg_bytes = None
    seg_base = 0
    for sva, sb in image.segments:
        if sva <= callee_va < sva + len(sb):
            seg_bytes = sb
            seg_base = sva
            break
    if seg_bytes is None:
        return False
    off = callee_va - seg_base
    code = seg_bytes[off : off + 112]
    if len(code) < 8:
        return False

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ret_reg_aliases = {"rax", "eax", "ax", "al", "ah"}
    reads_gs_10 = False
    sub_rax = False
    has_page_imm = False
    writes_rax = False
    saw_push_rax = False
    saw_pop_rax = False
    cmp_rax_page = False
    saw_ret = False

    for idx, ins in enumerate(md.disasm(code, callee_va)):
        if idx >= 32:
            return False
        mn = ins.mnemonic.lower()
        op_s = ins.op_str.lower()
        if mn == "call":
            return False
        if mn == "jmp":
            if not (ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM):
                return False
            tgt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
            if not (callee_va <= tgt < callee_va + len(code)):
                return False
        if "gs:[0x10]" in op_s or "gs:[16]" in op_s:
            reads_gs_10 = True
        if mn == "sub" and len(ins.operands) == 2 and ins.operands[1].type == cs_x86.X86_OP_REG:
            if ins.reg_name(ins.operands[1].reg).lower() == "rax":
                sub_rax = True
        if mn == "push" and op_s.strip() == "rax":
            saw_push_rax = True
        if mn == "pop" and op_s.strip() == "rax":
            saw_pop_rax = True
        if mn == "cmp" and op_s.startswith("rax,") and ("0x1000" in op_s or "4096" in op_s):
            cmp_rax_page = True
        for op in ins.operands:
            if op.type == cs_x86.X86_OP_IMM:
                iv = op.imm & 0xFFFFFFFFFFFFFFFF
                if iv in (0x1000, 0xF000, 0xFFFFFFFFFFFFF000):
                    has_page_imm = True
            elif op.type == cs_x86.X86_OP_MEM and op.mem.disp in (-0x1000, 0x1000):
                has_page_imm = True
        _rr, regs_w = ins.regs_access()
        for rid in regs_w:
            if ins.reg_name(rid).lower() in ret_reg_aliases:
                writes_rax = True
        if mn in ("ret", "retn"):
            saw_ret = True
            break

    if not saw_ret:
        return False
    is_msvc_llvm = reads_gs_10 and sub_rax and has_page_imm and not writes_rax
    is_mingw = saw_push_rax and saw_pop_rax and cmp_rax_page and has_page_imm
    return is_msvc_llvm or is_mingw


def _infer_leaf_callee_info(
    image: CodeImage,
    callee_va: int,
    abi: str = "win64",
) -> Tuple[Optional[int], bool, bool]:
    """
    Statically check if a small non-VM `.text` helper (such as MSVC's
    `__security_check_cookie` `sub_14004d3a0`) only reads a prefix of ABI
    argument registers before returning (or branching to a noreturn abort),
    whether it NEVER dereferences or stores any argument register, and whether
    it writes the ABI return register (`rax`/`eax`/`ax`/`al`).
    Returns `(arity_or_None, is_non_deref_leaf, returns_value)`.
    """
    seg_bytes = None
    seg_base = 0
    for sva, sb in image.segments:
        if sva <= callee_va < sva + len(sb):
            seg_bytes = sb
            seg_base = sva
            break
    if seg_bytes is None:
        return None, False, True
    off = callee_va - seg_base
    code = seg_bytes[off : off + 48]
    if len(code) < 4:
        return None, False, True

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    arg_order = ("rcx", "rdx", "r8", "r9") if abi == "win64" else ("rdi", "rsi", "rdx", "rcx")
    reg_alias_to_canon = {
        "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
        "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
        "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
        "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
        "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
        "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    }
    ret_reg_aliases = {"rax", "eax", "ax", "al", "ah"}
    read_args: Set[str] = set()
    written_args: Set[str] = set()
    writes_ret_reg = False
    saw_ret = False
    derefs_or_writes_mem = False
    for idx, ins in enumerate(md.disasm(code, callee_va)):
        if idx >= 12:
            return None, False, True
        mn = ins.mnemonic.lower()
        if mn in ("call", "jmp"):
            return None, False, True
        for op_i, op in enumerate(ins.operands):
            if op.type == cs_x86.X86_OP_MEM:
                # Allow RIP-relative read-only checks (e.g. `cmp rcx, [rip + __security_cookie]`)
                # AND Win64 callee home-space parameter spills (`[rsp + 8..0x20]`, e.g. `sub_1400028c0`);
                # conservatively reject any other base/index or memory write!
                base_nm = ins.reg_name(op.mem.base).lower() if op.mem.base != 0 else ""
                is_rip_ro = (op.mem.index == 0 and base_nm == "rip" and (op_i != 0 or mn in ("cmp", "test")))
                is_home_spill = (abi == "win64" and op.mem.index == 0 and base_nm == "rsp" and 8 <= op.mem.disp <= 0x20)
                if not (is_rip_ro or is_home_spill):
                    derefs_or_writes_mem = True
        regs_read, regs_write = ins.regs_access()
        for rid in regs_read:
            cn = reg_alias_to_canon.get(ins.reg_name(rid).lower())
            if cn in arg_order and cn not in written_args:
                read_args.add(cn)
        for rid in regs_write:
            rnm = ins.reg_name(rid).lower()
            if rnm in ret_reg_aliases:
                writes_ret_reg = True
            cn = reg_alias_to_canon.get(rnm)
            if cn in arg_order:
                written_args.add(cn)
        if mn in ("ret", "retn"):
            saw_ret = True
            break
    if not saw_ret:
        return None, False, True
    max_idx = -1
    for i, r in enumerate(arg_order):
        if r in read_args:
            max_idx = i
    arity = max_idx + 1
    is_non_deref = not derefs_or_writes_mem
    returns_value = True if (not is_non_deref or writes_ret_reg) else False
    return (arity if arity < len(arg_order) else None), is_non_deref, returns_value


def _infer_leaf_callee_arity(
    image: CodeImage,
    callee_va: int,
    abi: str = "win64",
) -> Tuple[Optional[int], bool]:
    arity, is_non_deref, _ = _infer_leaf_callee_info(image, callee_va, abi=abi)
    return arity, is_non_deref


def _trace_execution_steps(
    image: CodeImage,
    entry_va: int,
    tv: TestVector,
    abi: str = "win64",
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    outline_vas: Optional[Set[int]] = None,
    stop_vas: Optional[Set[int]] = None,
    max_steps: int = 250_000,
    ro_read_addrs: Optional[Set[int]] = None,
    auto_outline_vm_exits: bool = False,
    auto_outline_ret_mode: str = "arg0",
    vm_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    text_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    discovered_callees: Optional[Dict[int, str]] = None,
    auto_callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
    fixed_rdtsc: RDTSCSpec = None,
    call_outcomes_out: Optional[List[Tuple[Any, ...]]] = None,
    stopped_at_stop_vas_out: Optional[Set[int]] = None,
) -> Tuple[List[TraceStep], Dict[int, Set[int]], Set[int], int, str]:
    """
    Execute one concrete TestVector safely in Unicorn x64 and collect:
      - Ordered `TraceStep` list (with exact `next_va`, `sp`, ROP/Ret-to-IAT, `cpuid_out`)
      - Observed indirect transfer map: `site_va -> set(target_vas)`
      - Written PE-image pages: `set(page_aligned_va)` (for auto RWX VM-scratch splitting)
      - Final return value (RAX)
      - Error string (empty on clean return to sentinel or `stop_vas`)
    """
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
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
                uc.mem_map(cur, next_end - cur)
                mapped.append((cur, next_end))
                cur = next_end

    seg_bounds: List[Tuple[int, int]] = []
    for seg_va, seg_bytes in image.segments:
        ensure_mapped(seg_va, len(seg_bytes))
        uc.mem_write(seg_va, seg_bytes)
        seg_bounds.append((seg_va, seg_va + len(seg_bytes)))

    ensure_mapped(DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE)
    ensure_mapped(DEFAULT_RET_SENTINEL, 0x1000)
    uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90\x90\x90\x90")
    ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
    setup_windows_teb_peb(uc, True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, image.image_base, ensure_mapped)
    if image.spoof_cpuid:
        install_spoof_cpuid_hook(uc)

    def _chkstk(u: unicorn.Uc, _a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        return u.reg_read(uc_x86.UC_X86_REG_RAX)

    mocks = dict(mock_handlers or {})
    mocks.setdefault("__chkstk", _chkstk)
    mocks.setdefault("_chkstk", _chkstk)

    stub_dispatch: Dict[int, Tuple[str, MockFn]] = {}
    iat_stub_to_name: Dict[int, str] = {}
    next_stub = DEFAULT_STUB_BASE
    for iat_va, sym_name in image.iat_stubs.items():
        short_name = sym_name.split("!")[-1]
        fn = mocks.get(sym_name) or mocks.get(short_name) or (lambda _u, _a, _s: 0)
        if DEFAULT_STUB_BASE <= iat_va < DEFAULT_STUB_BASE + 0x40000:
            uc.mem_write(iat_va, b"\xc3")
            stub_dispatch[iat_va] = (short_name, fn)
            iat_stub_to_name[iat_va] = short_name
        else:
            stub_addr = next_stub
            next_stub += 0x10
            uc.mem_write(stub_addr, b"\xc3")
            ensure_mapped(iat_va, 8)
            uc.mem_write(iat_va, struct.pack("<Q", stub_addr))
            stub_dispatch[stub_addr] = (short_name, fn)
            iat_stub_to_name[stub_addr] = short_name

    for target_va, (sym_name, fn) in (address_mocks or {}).items():
        ensure_mapped(target_va, 0x10)
        uc.mem_write(target_va, b"\xc3")
        stub_dispatch[target_va] = (sym_name, fn)
        iat_stub_to_name[target_va] = sym_name

    for g_va, g_bytes in tv.globals_init.items():
        ensure_mapped(g_va, len(g_bytes))
        uc.mem_write(g_va, g_bytes)

    buf_cursor = DEFAULT_BUF_BASE
    named_locs: Dict[str, Tuple[int, int]] = {}
    for bname, bspec in tv.buffers.items():
        sz = bspec.size if bspec.size is not None else len(bspec.initial)
        alloc_sz = max(_page_align_up(sz), 0x1000)
        addr = bspec.addr if bspec.addr is not None else buf_cursor
        if bspec.addr is None:
            buf_cursor += alloc_sz
        ensure_mapped(addr, alloc_sz)
        uc.mem_write(addr, b"\x00" * sz)
        if bspec.initial:
            uc.mem_write(addr, bspec.initial)
        named_locs[bname] = (addr, sz)

    arg_vals: List[int] = []
    for a in tv.args:
        if isinstance(a, BufferSpec):
            sz = a.size if a.size is not None else len(a.initial)
            alloc_sz = max(_page_align_up(sz), 0x1000)
            addr = a.addr if a.addr is not None else buf_cursor
            if a.addr is None:
                buf_cursor += alloc_sz
            ensure_mapped(addr, alloc_sz)
            uc.mem_write(addr, b"\x00" * sz)
            if a.initial:
                uc.mem_write(addr, a.initial)
            arg_vals.append(addr)
        elif isinstance(a, str) and a in named_locs:
            arg_vals.append(named_locs[a][0])
        else:
            arg_vals.append(int(a) & 0xFFFFFFFFFFFFFFFF)

    rsp_init = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
    arg_regs = (
        [uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX, uc_x86.UC_X86_REG_R8, uc_x86.UC_X86_REG_R9]
        if abi == "win64"
        else [
            uc_x86.UC_X86_REG_RDI, uc_x86.UC_X86_REG_RSI, uc_x86.UC_X86_REG_RDX,
            uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_R8, uc_x86.UC_X86_REG_R9,
        ]
    )
    for i, val in enumerate(arg_vals):
        if i < len(arg_regs):
            uc.reg_write(arg_regs[i], val)
        else:
            slot = i - len(arg_regs)
            off = (0x28 if abi == "win64" else 0x08) + slot * 8
            uc.mem_write(rsp_init + off, struct.pack("<Q", val))
    uc.mem_write(rsp_init, struct.pack("<Q", DEFAULT_RET_SENTINEL))
    uc.reg_write(uc_x86.UC_X86_REG_RSP, rsp_init)

    outline_set = set(outline_vas or ())
    stop_set = set(stop_vas or ())
    eff_text_ranges, eff_vm_ranges = _infer_text_and_vm_ranges(image, entry_va, text_ranges, vm_ranges)
    steps: List[TraceStep] = []
    indirect_map: Dict[int, Set[int]] = defaultdict(set)
    written_pages: Set[int] = set()
    insn_cache: Dict[int, Optional[capstone.CsInsn]] = {}
    vm_stub_cache: Dict[int, bool] = {}

    def _is_vm_reentry_stub(u: unicorn.Uc, tgt_va: int) -> bool:
        """
        Return True if the first 5 instructions at `tgt_va` jump/call directly
        back into `eff_vm_ranges` (e.g. a VMP mutated re-entry trampoline inside
        `.text` such as `push r10; pushfq; ...; call <vm_va>`), NOT a real callee.
        """
        if tgt_va in vm_stub_cache:
            return vm_stub_cache[tgt_va]
        if not eff_vm_ranges:
            vm_stub_cache[tgt_va] = False
            return False
        try:
            probe_b = bytes(u.mem_read(tgt_va, 48))
        except Exception:
            vm_stub_cache[tgt_va] = False
            return False
        is_stub = False
        for i_idx, d_ins in enumerate(md.disasm(probe_b, tgt_va)):
            if i_idx >= 5:
                break
            mn = d_ins.mnemonic.lower()
            if mn in ("call", "jmp") and d_ins.operands and d_ins.operands[0].type == cs_x86.X86_OP_IMM:
                dtgt = d_ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                if _in_any_range(dtgt, eff_vm_ranges):
                    is_stub = True
                    break
            if mn in ("ret", "retn"):
                break
        vm_stub_cache[tgt_va] = is_stub
        return is_stub

    thunk_canonical_va: Dict[int, int] = {}

    def _register_auto_callee(
        u: unicorn.Uc,
        tgt_va: int,
        short_name: str,
        full_name: str,
        canonical_va: Optional[int] = None,
        custom_fn: Optional[MockFn] = None,
        record_discovered: bool = True,
    ) -> str:
        fn = (
            custom_fn
            if custom_fn is not None
            else _make_auto_outline_mock(
                short_name, full_name, mocks, ret_mode=auto_outline_ret_mode, ensure_mapped_fn=ensure_mapped
            )
        )
        ensure_mapped(tgt_va, 0x10)
        u.mem_write(tgt_va, b"\xc3")
        stub_dispatch[tgt_va] = (short_name, fn)
        iat_stub_to_name[tgt_va] = short_name
        c_va = canonical_va if canonical_va is not None else tgt_va
        thunk_canonical_va[tgt_va] = c_va
        if record_discovered and discovered_callees is not None:
            discovered_callees[c_va] = short_name
        return short_name

    state: Dict[str, Any] = {
        "insns": 0,
        "calls": [],
        "pending_ind": None,
        "pending_cpuid": None,
        "pending_rdtsc": None,
        "rdtsc_call_idx": 0,
        "skip_until_ret_sp": None,
        "pending_outline_call": None,
    }

    def get_ins(addr: int, raw: bytes) -> Optional[capstone.CsInsn]:
        ins = insn_cache.get(addr)
        if ins is not None:
            return ins
        for d in md.disasm(raw, addr, count=1):
            insn_cache[addr] = d
            return d
        insn_cache[addr] = None
        return None

    def hook_write(_u: unicorn.Uc, _access: int, addr: int, _size: int, _value: int, _ud: Any) -> None:
        if DEFAULT_STACK_BASE <= addr < DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE:
            return
        for lo, hi in seg_bounds:
            if lo <= addr < hi:
                written_pages.add(addr & ~0xFFF)
                return

    def hook_code(u: unicorn.Uc, addr: int, size: int, _ud: Any) -> None:
        if state["pending_cpuid"] is not None:
            cp_step = state["pending_cpuid"]
            cp_step.cpuid_out = (
                u.reg_read(uc_x86.UC_X86_REG_EAX),
                u.reg_read(uc_x86.UC_X86_REG_EBX),
                u.reg_read(uc_x86.UC_X86_REG_ECX),
                u.reg_read(uc_x86.UC_X86_REG_EDX),
            )
            state["pending_cpuid"] = None

        if state["pending_rdtsc"] is not None:
            rt_step = state["pending_rdtsc"]
            rv = next_rdtsc_value(fixed_rdtsc, state["rdtsc_call_idx"])
            state["rdtsc_call_idx"] += 1
            if rv is not None:
                lo_v = rv & 0xFFFFFFFF
                hi_v = (rv >> 32) & 0xFFFFFFFF
                u.reg_write(uc_x86.UC_X86_REG_RAX, lo_v)
                u.reg_write(uc_x86.UC_X86_REG_RDX, hi_v)
                rt_step.rdtsc_out = (lo_v, hi_v)
            else:
                rt_step.rdtsc_out = (
                    u.reg_read(uc_x86.UC_X86_REG_EAX),
                    u.reg_read(uc_x86.UC_X86_REG_RDX) & 0xFFFFFFFF,
                )
            state["pending_rdtsc"] = None

        if addr in stop_set:
            if steps and steps[-1].next_va == 0:
                steps[-1].next_va = addr
            if stopped_at_stop_vas_out is not None:
                stopped_at_stop_vas_out.add(addr)
            u.emu_stop()
            return

        if addr in stub_dispatch:
            sym_name, fn = stub_dispatch[addr]
            c_args = tuple(u.reg_read(r) for r in arg_regs)
            pre_snaps: List[Tuple[int, int, bytes]] = []
            if call_outcomes_out is not None and sym_name.lower() not in _CHKSTK_NAMES:
                all_cargs = list(c_args)
                if abi == "win64":
                    sp_call = u.reg_read(uc_x86.UC_X86_REG_RSP)
                    for k_st in range(6):
                        try:
                            all_cargs.append(
                                struct.unpack("<Q", bytes(u.mem_read(sp_call + 0x28 + 8 * k_st, 8)))[0]
                            )
                        except Exception:
                            break
                for a_idx, a_val in enumerate(all_cargs):
                    if 0x10000 <= a_val < 0x7FFFFFFFFFFF:
                        for snap_sz in (640, 256, 64, 16, 8):
                            try:
                                pre_snaps.append((a_idx, a_val, bytes(u.mem_read(a_val, snap_sz))))
                                break
                            except Exception:
                                continue
            if sym_name not in ("__chkstk", "_chkstk"):
                state["calls"].append((sym_name, c_args))
            ret = fn(u, c_args, state)
            ret_u64 = int(ret) & 0xFFFFFFFFFFFFFFFF
            u.reg_write(uc_x86.UC_X86_REG_RAX, ret_u64)
            if call_outcomes_out is not None and sym_name.lower() not in _CHKSTK_NAMES:
                arg_deltas: List[Tuple[int, int, bytes]] = []
                for a_idx, a_val, before_b in pre_snaps:
                    try:
                        after_b = bytes(u.mem_read(a_val, len(before_b)))
                    except Exception:
                        continue
                    if after_b != before_b:
                        j_b = 0
                        n_b = len(after_b)
                        while j_b < n_b:
                            if after_b[j_b] != before_b[j_b]:
                                k_b = j_b + 1
                                while k_b < n_b and after_b[k_b] != before_b[k_b]:
                                    k_b += 1
                                arg_deltas.append((a_idx, j_b, after_b[j_b:k_b]))
                                j_b = k_b
                            else:
                                j_b += 1
                ret_mem: Optional[Tuple[int, bytes]] = None
                if 0x10000 <= ret_u64 < 0x7FFFFFFFFFFF and not any(a_v == ret_u64 for _, a_v, _ in pre_snaps):
                    for rsz in (512, 128, 32, 8):
                        try:
                            ret_mem = (ret_u64, bytes(u.mem_read(ret_u64, rsz)))
                            break
                        except Exception:
                            continue
                call_outcomes_out.append((sym_name, ret_u64, arg_deltas, ret_mem))
            return

        cur_sp = u.reg_read(uc_x86.UC_X86_REG_RSP)

        if state["skip_until_ret_sp"] is not None:
            if cur_sp < state["skip_until_ret_sp"]:
                return
            if call_outcomes_out is not None and state["pending_outline_call"] is not None:
                call_outcomes_out.append(
                    (state["pending_outline_call"], u.reg_read(uc_x86.UC_X86_REG_RAX) & 0xFFFFFFFFFFFFFFFF, (), None)
                )
            state["pending_outline_call"] = None
            state["skip_until_ret_sp"] = None

        if state["pending_ind"] is not None:
            indirect_map[state["pending_ind"]].add(addr)
            state["pending_ind"] = None

        # Deduplicate consecutive Unicorn iterations of `rep movs*`/`rep stos*`
        # (Unicorn fires UC_HOOK_CODE once per byte, whereas `_emit_insn` lowers
        # the full `rep` loop into a single `@llvm.memmove`/`@llvm.memset`!)
        if (
            steps
            and steps[-1].va == addr
            and steps[-1].raw
            and steps[-1].raw[0] in (0xF2, 0xF3)
        ):
            p_ins_rep = get_ins(steps[-1].va, steps[-1].raw)
            if p_ins_rep is not None and p_ins_rep.mnemonic.lower().startswith("rep "):
                return

        if steps and steps[-1].next_va == 0:
            steps[-1].next_va = addr
            prev = steps[-1]
            p_ins = get_ins(prev.va, prev.raw)
            if p_ins is not None and p_ins.mnemonic.lower() in JCC_MAP:
                p_fall = prev.va + prev.size
                p_tgt = (
                    int(p_ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                    if p_ins.operands and p_ins.operands[0].type == cs_x86.X86_OP_IMM
                    else None
                )
                # VMP 3.6+ zero-offset opaque junk `Jcc $+6` (`tgt == fall`) is a NOP!
                if p_tgt is not None and p_tgt == p_fall:
                    prev.jcc_taken = None
                else:
                    prev.jcc_taken = (addr != p_fall)

        state["insns"] += 1
        if state["insns"] > max_steps:
            u.emu_stop()
            return

        raw = bytes(u.mem_read(addr, min(max(size, 1), 15)))
        ins = get_ins(addr, raw)
        step = TraceStep(va=addr, size=size, raw=raw, sp=cur_sp, next_va=0)

        if ins is not None:
            mnem = ins.mnemonic.lower()
            ops = ins.operands
            if mnem == "cpuid":
                state["pending_cpuid"] = step
            elif mnem in ("rdtsc", "rdtscp"):
                state["pending_rdtsc"] = step
            elif mnem == "jmp" and ops and ops[0].type != cs_x86.X86_OP_IMM:
                state["pending_ind"] = addr
            elif mnem == "call":
                tgt = None
                if ops and ops[0].type == cs_x86.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                elif ops and ops[0].type == cs_x86.X86_OP_MEM and ops[0].mem.base != 0:
                    if ins.reg_name(ops[0].mem.base).lower() == "rip":
                        slot = (addr + ins.size + ops[0].mem.disp) & 0xFFFFFFFFFFFFFFFF
                        if slot in image.iat_stubs:
                            step.is_outlined_call = True
                            step.outlined_name = image.iat_stubs[slot].split("!")[-1]
                elif ops and ops[0].type == cs_x86.X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg).lower()
                    uc_rmap = {
                        "rax": uc_x86.UC_X86_REG_RAX, "rbx": uc_x86.UC_X86_REG_RBX,
                        "rcx": uc_x86.UC_X86_REG_RCX, "rdx": uc_x86.UC_X86_REG_RDX,
                        "rsi": uc_x86.UC_X86_REG_RSI, "rdi": uc_x86.UC_X86_REG_RDI,
                        "rbp": uc_x86.UC_X86_REG_RBP, "r8": uc_x86.UC_X86_REG_R8,
                        "r9": uc_x86.UC_X86_REG_R9, "r10": uc_x86.UC_X86_REG_R10,
                        "r11": uc_x86.UC_X86_REG_R11, "r12": uc_x86.UC_X86_REG_R12,
                        "r13": uc_x86.UC_X86_REG_R13, "r14": uc_x86.UC_X86_REG_R14,
                        "r15": uc_x86.UC_X86_REG_R15,
                    }
                    if rn in uc_rmap:
                        tgt = u.reg_read(uc_rmap[rn])
                if tgt is not None:
                    if tgt not in iat_stub_to_name and auto_outline_vm_exits:
                        if tgt in image.sys_exports:
                            full_nm = image.sys_exports[tgt]
                            _register_auto_callee(u, tgt, full_nm.split("!")[-1], full_nm)
                        elif _is_chkstk_helper(image, tgt, abi=abi):
                            _register_auto_callee(
                                u, tgt, "__chkstk", "__chkstk", custom_fn=_chkstk, record_discovered=False
                            )
                    if tgt in iat_stub_to_name:
                        step.is_outlined_call = True
                        step.outlined_name = iat_stub_to_name[tgt]
                        if (
                            discovered_callees is not None
                            and step.outlined_name.lower() not in _CHKSTK_NAMES
                        ):
                            discovered_callees.setdefault(tgt, iat_stub_to_name[tgt])
                    elif tgt in outline_set:
                        step.is_outlined_call = True
                        step.outlined_name = f"sub_{tgt:x}"
                        state["skip_until_ret_sp"] = cur_sp
                        state["pending_outline_call"] = step.outlined_name
                        if discovered_callees is not None:
                            discovered_callees.setdefault(tgt, step.outlined_name)
            elif mnem in ("ret", "retn"):
                try:
                    ret_tgt = struct.unpack("<Q", bytes(u.mem_read(cur_sp, 8)))[0]
                except Exception:
                    ret_tgt = 0
                if auto_outline_vm_exits and ret_tgt not in iat_stub_to_name and ret_tgt not in (0, DEFAULT_RET_SENTINEL) and ret_tgt not in stop_set:
                    if ret_tgt in image.sys_exports:
                        full_nm = image.sys_exports[ret_tgt]
                        _register_auto_callee(u, ret_tgt, full_nm.split("!")[-1], full_nm)
                    elif _is_chkstk_helper(image, ret_tgt, abi=abi):
                        # Compiler stack-probe helper (`__chkstk` / `___chkstk_ms`):
                        # preserve RAX transparently without outlining as an ABI callee!
                        _register_auto_callee(
                            u,
                            ret_tgt,
                            "__chkstk",
                            "__chkstk",
                            custom_fn=_chkstk,
                            record_discovered=False,
                        )
                    elif (
                        eff_vm_ranges
                        and eff_text_ranges
                        and _in_any_range(addr, eff_vm_ranges)
                        and _in_any_range(ret_tgt, eff_text_ranges)
                        and ret_tgt != entry_va
                    ):
                        try:
                            cand_cont = struct.unpack("<Q", bytes(u.mem_read(cur_sp + 8, 8)))[0]
                        except Exception:
                            cand_cont = 0
                        if _in_any_range(cand_cont, eff_vm_ranges) and not _is_vm_reentry_stub(u, ret_tgt):
                            # Check if `.text` callee is actually a transparent VMP import thunk!
                            resolved_imp = _probe_text_vmp_import_thunk(image, ret_tgt, eff_vm_ranges)
                            if resolved_imp is not None:
                                api_va, full_api = resolved_imp
                                _register_auto_callee(
                                    u, ret_tgt, full_api.split("!")[-1], full_api, canonical_va=api_va
                                )
                            else:
                                sn = f"sub_{ret_tgt:x}"
                                crt_kind = _probe_static_crt_memop(image, ret_tgt, abi=abi)
                                if crt_kind is not None:
                                    _register_auto_callee(
                                        u, ret_tgt, sn, sn, custom_fn=_make_crt_memop_mock(crt_kind)
                                    )
                                    if auto_callee_summaries is not None:
                                        auto_callee_summaries[sn] = CalleeSummary(
                                            arity=3,
                                            size_arg_for_write={0: 2},
                                            size_arg_for_read=({1: 2} if crt_kind != "memset" else {}),
                                            captures=False,
                                            crt_kind=crt_kind,
                                        )
                                else:
                                    ia_l, non_deref_l, ret_val_l = _infer_leaf_callee_info(image, ret_tgt, abi=abi)
                                    if non_deref_l and not ret_val_l:
                                        # Void leaf helper (e.g. MSVC `__security_check_cookie`): preserve RAX!
                                        _register_auto_callee(
                                            u,
                                            ret_tgt,
                                            sn,
                                            sn,
                                            custom_fn=lambda uc_x, _a, _s: uc_x.reg_read(uc_x86.UC_X86_REG_RAX),
                                        )
                                        if auto_callee_summaries is not None:
                                            auto_callee_summaries[sn] = CalleeSummary(
                                                arity=(ia_l if ia_l is not None else 1),
                                                captures=False,
                                                returns_value=False,
                                            )
                                    else:
                                        _register_auto_callee(u, ret_tgt, sn, sn)
                if ret_tgt in iat_stub_to_name:
                    try:
                        cont_va = struct.unpack("<Q", bytes(u.mem_read(cur_sp + 8, 8)))[0]
                    except Exception:
                        cont_va = 0
                    step.is_iat_ret = True
                    step.iat_name = iat_stub_to_name[ret_tgt]
                    step.iat_cont_va = cont_va
                    if (
                        discovered_callees is not None
                        and step.iat_name.lower() not in _CHKSTK_NAMES
                    ):
                        discovered_callees.setdefault(thunk_canonical_va.get(ret_tgt, ret_tgt), step.iat_name)
                elif ret_tgt != DEFAULT_RET_SENTINEL:
                    state["pending_ind"] = addr

        steps.append(step)

    if ro_read_addrs is not None:
        def hook_ro_read(_u: unicorn.Uc, _access: int, addr: int, _size: int, _value: int, _ud: Any) -> None:
            ro_read_addrs.add(addr)

        for rlo, rhi in image.ro_ranges:
            if rhi > rlo:
                uc.hook_add(unicorn.UC_HOOK_MEM_READ, hook_ro_read, begin=rlo, end=rhi - 1)
        for rlo, rhi in image.rwx_exec_ranges:
            if rhi > rlo:
                uc.hook_add(unicorn.UC_HOOK_MEM_READ, hook_ro_read, begin=rlo, end=rhi - 1)

    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, hook_write)
    uc.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    err_msg = ""
    try:
        uc.emu_start(entry_va, DEFAULT_RET_SENTINEL)
    except unicorn.UcError as e:
        err_msg = f"UcError: {e} at RIP=0x{uc.reg_read(uc_x86.UC_X86_REG_RIP):x}"

    final_rip = uc.reg_read(uc_x86.UC_X86_REG_RIP)
    if steps and steps[-1].next_va == 0:
        steps[-1].next_va = final_rip

    if not err_msg and state["insns"] > max_steps:
        err_msg = f"Step limit exceeded ({max_steps})"
    elif not err_msg and final_rip != DEFAULT_RET_SENTINEL and final_rip not in stop_set:
        err_msg = f"Stopped early at RIP=0x{final_rip:x} (expected return sentinel 0x{DEFAULT_RET_SENTINEL:x})"

    ret_val = uc.reg_read(uc_x86.UC_X86_REG_RAX)
    return steps, indirect_map, written_pages, ret_val, err_msg


# ---------------------------------------------------------------------------
# 2. Auto RWX Section Splitting (Written Scratch vs Immutable VM Bytecode)
# ---------------------------------------------------------------------------

def _merge_ranges(ranges: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not ranges:
        return []
    sr = sorted((lo, hi) for lo, hi in ranges if hi > lo)
    merged: List[Tuple[int, int]] = [sr[0]]
    for lo, hi in sr[1:]:
        plo, phi = merged[-1]
        if lo <= phi:
            merged[-1] = (plo, max(phi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _split_rwx_ranges(
    image: CodeImage,
    written_pages: Set[int],
    explicit_scratch: Sequence[Tuple[int, int]] = (),
) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """
    Split RWX executable sections (e.g. Themida `.vlizer`) using observed Unicorn writes:
      - Actually written 4KB pages -> promoted `%vm_scratch_*` local allocas (SROA!)
      - Never-written 4KB pages -> `extra_ro_ranges` (constant-folded VM bytecode!)
    Also preserves all user-specified `explicit_scratch` ranges.
    """
    scratch: List[Tuple[int, int]] = list(explicit_scratch)
    extra_ro: List[Tuple[int, int]] = []

    for rlo, rhi in image.rwx_exec_ranges:
        p = _page_align_down(rlo)
        end = _page_align_up(rhi)
        while p < end:
            if p in written_pages:
                scratch.append((p, p + 0x1000))
            else:
                extra_ro.append((p, p + 0x1000))
            p += 0x1000

    return _merge_ranges(scratch), _merge_ranges(extra_ro)


# ---------------------------------------------------------------------------
# 3. Trace-Tree Emitter & Chunked Hierarchical Emitter
# ---------------------------------------------------------------------------

class _TraceNode:
    __slots__ = ("id", "step", "next_node", "taken_node", "not_taken_node", "jcc_va")

    def __init__(self, nid: int, step: TraceStep):
        self.id = nid
        self.step = step
        self.next_node: Optional["_TraceNode"] = None
        self.taken_node: Optional["_TraceNode"] = None
        self.not_taken_node: Optional["_TraceNode"] = None
        self.jcc_va: Optional[int] = None


_EXTRA_WIN64_API_ARITIES: Dict[str, int] = {
    "createfilew": 7,
    "createfilea": 7,
    "virtualallocex": 5,
    "readprocessmemory": 5,
    "writeprocessmemory": 5,
    "createremotethread": 7,
    "regopenkeyexw": 5,
    "regopenkeyexa": 5,
    "regqueryvalueexw": 6,
    "regqueryvalueexa": 6,
    "regsetvalueexw": 6,
    "regsetvalueexa": 6,
    "internetopenw": 5,
    "internetopena": 5,
    "internetconnectw": 8,
    "internetconnecta": 8,
    "httpopenrequestw": 8,
    "httpopenrequesta": 8,
    "httpsendrequestw": 5,
    "httpsendrequesta": 5,
    "winhttpopen": 5,
    "winhttpopenrequest": 7,
    "winhttpsendrequest": 7,
    "deviceiocontrol": 8,
    "ntallocatevirtualmemory": 6,
    "ntprotectvirtualmemory": 5,
    "ntqueryinformationprocess": 5,
    "shellexecutew": 6,
    "shellexecutea": 6,
    "writeconsolea": 5,
    "writeconsolew": 5,
    "readconsolea": 5,
    "readconsolew": 5,
}


def _resolve_win64_api_arity(sym_name: str) -> int:
    """Return Win64 parameter count for known Win32 APIs (at least 4 for reg slots)."""
    low = sym_name.split("!")[-1].lower()
    if low in _WIN32_NONCAPTURING_APIS:
        return max(4, _WIN32_NONCAPTURING_APIS[low][0])
    if low in _EXTRA_WIN64_API_ARITIES:
        return max(4, _EXTRA_WIN64_API_ARITIES[low])
    return 4


_BAIL_CALL_SITE_RE = re.compile(
    r"\bcall\s+(?:noundef\s+)?i64\s+@__artex_vm_bail\(\s*"
    r"i32\s+(?:noundef\s+|signext\s+|zeroext\s+)?([^,\s)]+),\s*"
    r"i64\s+(?:noundef\s+)?([^,\s)]+),\s*"
    r"i64\s+(?:noundef\s+)?([^,\s)]+)\s*\)"
)


def _parse_opt_int(tok: str, fallback: int = 0) -> int:
    try:
        return int(tok)
    except ValueError:
        return fallback


def _count_surviving_unroll_guards(
    opt_ll: str,
    vm_jcc_branches: Sequence[Tuple[int, int]],
    guard_bail_ret: int,
    bail_marker_call: bool,
    jcc_guard_branches: Sequence[Tuple[int, int]] = (),
) -> List[Tuple[int, int]]:
    """
    Soundly determine which guarded branches (both VM_JCC and native Jcc guards)
    actually survived `-O3` in an unrolled/chunked IR module (K06).
    Never double-counts `declare i64 @__artex_vm_bail(...)` lines and catches
    LLVM `-O3` tail-merged PHI operands (`i32 %.sink`, etc.) as well as literals!
    """
    # 1. Exact call-site scan for `@__artex_vm_bail(...)` (covers VM_JCC, native Jcc, and K01 truncation)
    bail_calls = [
        (_parse_opt_int(m.group(2), 0), _parse_opt_int(m.group(3), 0))
        for m in _BAIL_CALL_SITE_RE.finditer(opt_ll)
    ]
    if bail_marker_call:
        return bail_calls
    if bail_calls:
        return bail_calls

    surviving: List[Tuple[int, int]] = []
    if vm_jcc_branches:
        has_vm_bail = (
            "__vm_jcc_taken_" in opt_ll
            or "__vm_jcc_bail_" in opt_ll
            or f"[ {guard_bail_ret}, %" in opt_ll
            or (guard_bail_ret != 0 and f", i64 {guard_bail_ret}" in opt_ll)
        )
        if has_vm_bail:
            surviving.extend(dict.fromkeys(vm_jcc_branches))
    if jcc_guard_branches:
        # When `strict_jcc_guards=True` with integer `guard_bail_ret` (no bail marker call),
        # check whether any conditional side-exit / bail constant survived `-O3`.
        has_jcc_exit = (
            "bb_side_exit" in opt_ll
            or "ck_bail_" in opt_ll
            or "br i1 " in opt_ll
            or "select i1 " in opt_ll
        )
        if has_jcc_exit:
            for pair in dict.fromkeys(jcc_guard_branches):
                if pair not in surviving:
                    surviving.append(pair)
    return surviving


class _ConcolicTraceEmitter(_LLVMEmitter):
    """
    Reuses `_LLVMEmitter`'s exact x86-64 zero-UB instruction lowering (`_emit_insn`)
    with `rsp_is_ptr=True` over either:
      - A full branching trace tree (`emit_trace_module()`), or
      - One standalone chunk of a long linear commercial-VM trace (`emit_chunk_module()`).
    """

    def __init__(
        self,
        lifter: CFGLifter,
        func_name: str,
        entry_va: int,
        root: Optional[_TraceNode],
        all_nodes: List[_TraceNode],
        entry_sp: int,
        min_sp: int,
        vm_scratch_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        strict_jcc_guards: bool = False,
        guard_bail_ret: int = 0,
        bail_marker_call: bool = False,
        emit_ind_jmp_anchors: bool = False,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        stop_vas: Optional[Set[int]] = None,
        trace_complete: bool = True,
    ):
        super().__init__(lifter, func_name, entry_va, {}, rsp_is_ptr=True, emit_rodata_globals=False)
        self.root = root
        self.all_nodes = all_nodes
        self.entry_sp = entry_sp
        self.strict_jcc_guards = strict_jcc_guards
        self.guard_bail_ret = guard_bail_ret
        self.bail_marker_call = bail_marker_call
        self.emit_ind_jmp_anchors = emit_ind_jmp_anchors
        self.callee_summaries = {k.lower().lstrip("@"): v for k, v in (callee_summaries or {}).items()}
        self.stop_vas: Set[int] = set(stop_vas or ())
        self.trace_complete: bool = trace_complete
        self.unguarded_jccs: int = 0
        self.unguarded_jcc_vas: List[int] = []
        self.jcc_guards_emitted: int = 0
        self.jcc_guard_branches: List[Tuple[int, int]] = []
        needed_depth = max(entry_sp - min_sp, 0)
        # Cap local LLVM `%stack` frame to the valid Unicorn stack window so an
        # unmapped-RSP crash can never produce a multi-gigabyte `alloca`!
        self.stack_size = min(DEFAULT_STACK_SIZE, max(8192, _page_align_up(needed_depth + 4096)))
        self.stack_init_off = self.stack_size - 1024  # 16-byte aligned headroom above rsp0
        self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self._md.detail = True
        self._cs_cache: Dict[Tuple[int, bytes], capstone.CsInsn] = {}

        self.scratch_regions: List[Tuple[int, int, str, bytes]] = []
        for idx, (lo, hi) in enumerate(vm_scratch_ranges or ()):
            sz = max(hi - lo, 8)
            init_b = lifter.mem.read_bytes(lo, sz)
            if len(init_b) < sz:
                init_b = init_b + b"\x00" * (sz - len(init_b))
            self.scratch_regions.append((lo, lo + sz, f"%vm_scratch_{idx}", init_b))

    @property
    def scratch_va_ranges(self) -> List[Tuple[int, int, str]]:
        return [(lo, hi, sname) for lo, hi, sname, _ in self.scratch_regions]

    def _disasm_step(self, step: TraceStep) -> Optional[capstone.CsInsn]:
        key = (step.va, step.raw)
        ins = self._cs_cache.get(key)
        if ins is not None:
            return ins
        for d in self._md.disasm(step.raw, step.va, count=1):
            self._cs_cache[key] = d
            return d
        return None

    def _resolve_mem_ptr(self, ins: capstone.CsInsn, op) -> Tuple[str, Optional[int]]:
        """Extend `_LLVMEmitter._resolve_mem_ptr` to route static `vm_scratch_ranges` into local allocas."""
        mem = op.mem
        base_name = ins.reg_name(mem.base).lower() if mem.base != 0 else ""
        index_name = ins.reg_name(mem.index).lower() if mem.index != 0 else ""
        has_real_index = mem.index != 0 and index_name not in ("riz", "eiz")
        if mem.segment == 0 and not has_real_index and base_name in ("rip", ""):
            const_va = (((ins.address + ins.size) if base_name == "rip" else 0) + mem.disp) & 0xFFFFFFFFFFFFFFFF
            for lo, hi, sname, _ in self.scratch_regions:
                if lo <= const_va < hi:
                    p = self.t()
                    self.emit_line(f"  {p} = getelementptr inbounds i8, ptr {sname}, i64 {const_va - lo}")
                    return p, None
        return super()._resolve_mem_ptr(ins, op)

    def _emit_ext_call_args(
        self,
        spec: ExternalCallSpec,
        arg_regs: List[str],
        stack_base_ssa: str,
    ) -> List[str]:
        """
        Emit LLVM IR call arguments matching the target ABI, including Win64
        stack arguments #5..#N at `[stack_base + 0x20 + 8*(k - 4)]` so APIs like
        `CreateProcessA` (10 args), `ReadFile` (5 args), and `AdjustTokenPrivileges`
        (6 args) receive ALL arguments cleanly in LLVM IR and compiled native x86-64.
        """
        cargs: List[str] = []
        n_reg = min(spec.num_args, len(arg_regs))
        for r in arg_regs[:n_reg]:
            cargs.append(f"i64 {self._read_reg(r)[0]}")
        if self.lifter.abi == "win64" and spec.num_args > len(arg_regs):
            for k in range(len(arg_regs), spec.num_args):
                off = 0x20 + 8 * (k - len(arg_regs))
                addr_s = self.t()
                ptr_s = self.t()
                val_s = self.t()
                self.emit_line(f"  {addr_s} = add i64 {stack_base_ssa}, {off}")
                self.emit_line(f"  {ptr_s} = inttoptr i64 {addr_s} to ptr")
                self.emit_line(f"  {val_s} = load i64, ptr {ptr_s}, align 1")
                cargs.append(f"i64 {val_s}")
        return cargs

    def _emit_step_body(
        self,
        step: TraceStep,
        ins: capstone.CsInsn,
        arg_regs: List[str],
        is_final_step: bool = False,
        chunk_mode: bool = False,
    ) -> str:
        """
        Emit one trace step. Returns:
          - "continue": proceed to next step in straight-line block
          - "return": function returned cleanly (only in non-chunk mode)
        """
        mnem = ins.mnemonic.lower()

        # 1. `ret` / `retn` (architectural return, Ret-to-IAT, or ROP / internal callee ret)
        if mnem in ("ret", "retn"):
            imm_extra = 0
            if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
                imm_extra = int(ins.operands[0].imm)
            if step.is_iat_ret:
                rsp, _ = self._read_reg("rsp")
                nrsp = self.t()
                self.emit_line(f"  {nrsp} = add i64 {rsp}, {16 + imm_extra}")
                self._write_reg("rsp", nrsp, 64)
                if step.iat_name.lower() in _CHKSTK_NAMES:
                    # Transparent stack probe: preserve RAX and emit zero external call!
                    return "continue"
                inferred_n = _resolve_win64_api_arity(step.iat_name) if self.lifter.abi == "win64" else 4
                is_non_deref = False
                ret_val_flag = step.iat_name.lower() not in (
                    "__chkstk", "_chkstk", "___chkstk_ms",
                    "__security_check_cookie", "_security_check_cookie",
                )
                cs_em = self.callee_summaries.get(step.iat_name.lower())
                if cs_em is not None:
                    inferred_n = cs_em.arity
                    ret_val_flag = cs_em.returns_value
                    if not cs_em.captures and not cs_em.read_bounds and not cs_em.write_bounds and not cs_em.size_arg_for_read and not cs_em.size_arg_for_write:
                        is_non_deref = True
                elif step.iat_name.startswith("sub_"):
                    try:
                        cva = int(step.iat_name[4:], 16)
                        ia, is_non_deref, ret_val_l = _infer_leaf_callee_info(self.lifter.image, cva, self.lifter.abi)
                        if ia is not None:
                            inferred_n = ia
                        if not ret_val_l:
                            ret_val_flag = False
                    except ValueError:
                        pass
                spec = ExternalCallSpec(name=step.iat_name, num_args=inferred_n, returns_value=ret_val_flag)
                self.decl_externs[spec.name] = spec
                if is_non_deref:
                    if not hasattr(self, "_non_deref_externs"):
                        self._non_deref_externs: Set[str] = set()
                    self._non_deref_externs.add(spec.name)
                cargs = self._emit_ext_call_args(spec, arg_regs, nrsp)
                if spec.returns_value:
                    rv = self.t()
                    self.emit_line(f"  {rv} = call i64 @{spec.name}({', '.join(cargs)})")
                    self._write_reg("rax", rv, 64)
                else:
                    self.emit_line(f"  call void @{spec.name}({', '.join(cargs)})")
                return "continue"
            if step.next_va == DEFAULT_RET_SENTINEL or is_final_step:
                if chunk_mode:
                    return "return"
                rv, _ = self._read_reg("rax")
                self.emit_line(f"  ret i64 {rv}")
                return "return"
            rsp, _ = self._read_reg("rsp")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = add i64 {rsp}, {8 + imm_extra}")
            self._write_reg("rsp", nrsp, 64)
            return "continue"

        # 2. Internal `call` (inline!) vs Outlined / External IAT `call`
        if mnem == "call":
            if step.is_outlined_call:
                cname_low = step.outlined_name.lower()
                if cname_low in _CHKSTK_NAMES:
                    # Transparent stack probe: preserve RAX/RSP and emit zero external call!
                    return "continue"
                if cname_low in ("memset", "_memset"):
                    self._intrinsic("declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
                    a0, _ = self._read_reg(arg_regs[0])
                    a1, _ = self._read_reg(arg_regs[1])
                    a2, _ = self._read_reg(arg_regs[2])
                    dp, b8 = self.t(), self.t()
                    self.emit_line(f"  {dp} = inttoptr i64 {a0} to ptr")
                    self.emit_line(f"  {b8} = trunc i64 {a1} to i8")
                    self.emit_line(f"  call void @llvm.memset.p0.i64(ptr align 1 {dp}, i8 {b8}, i64 {a2}, i1 false)")
                    self._write_reg("rax", a0, 64)
                    return "continue"
                if cname_low in ("memcpy", "_memcpy"):
                    self._intrinsic("declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)")
                    a0, _ = self._read_reg(arg_regs[0])
                    a1, _ = self._read_reg(arg_regs[1])
                    a2, _ = self._read_reg(arg_regs[2])
                    dp, sp2 = self.t(), self.t()
                    self.emit_line(f"  {dp} = inttoptr i64 {a0} to ptr")
                    self.emit_line(f"  {sp2} = inttoptr i64 {a1} to ptr")
                    self.emit_line(f"  call void @llvm.memcpy.p0.p0.i64(ptr align 1 {dp}, ptr align 1 {sp2}, i64 {a2}, i1 false)")
                    self._write_reg("rax", a0, 64)
                    return "continue"
                default_n = _resolve_win64_api_arity(step.outlined_name) if self.lifter.abi == "win64" else 4
                explicit_spec = self.lifter.external_calls.get(step.va)
                if explicit_spec is not None:
                    spec = explicit_spec
                else:
                    auto_spec = self._resolve_call_spec(ins)
                    cand_sym = auto_spec.name if auto_spec is not None else step.outlined_name
                    cs_c = self.callee_summaries.get(cand_sym.lower()) or self.callee_summaries.get(
                        step.outlined_name.lower()
                    )
                    if cs_c is not None:
                        spec = ExternalCallSpec(
                            name=cand_sym,
                            num_args=cs_c.arity,
                            returns_value=cs_c.returns_value,
                        )
                    elif auto_spec is not None:
                        eff_n = max(auto_spec.num_args, _resolve_win64_api_arity(auto_spec.name)) if self.lifter.abi == "win64" else auto_spec.num_args
                        spec = ExternalCallSpec(name=auto_spec.name, num_args=eff_n, returns_value=auto_spec.returns_value)
                    else:
                        ret_val_c = step.outlined_name.lower() not in (
                            "__chkstk", "_chkstk", "___chkstk_ms",
                            "__security_check_cookie", "_security_check_cookie",
                        )
                        spec = ExternalCallSpec(name=step.outlined_name, num_args=default_n, returns_value=ret_val_c)
                self.decl_externs[spec.name] = spec
                rsp_call, _ = self._read_reg("rsp")
                cargs = self._emit_ext_call_args(spec, arg_regs, rsp_call)
                if spec.returns_value:
                    rv = self.t()
                    self.emit_line(f"  {rv} = call i64 @{spec.name}({', '.join(cargs)})")
                    self._write_reg("rax", rv, 64)
                else:
                    self.emit_line(f"  call void @{spec.name}({', '.join(cargs)})")
                return "continue"
            rsp, _ = self._read_reg("rsp")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = sub i64 {rsp}, 8")
            self._write_reg("rsp", nrsp, 64)
            sp_ptr = self._rsp_mem_ptr(nrsp)
            self.emit_line(f"  store i64 {step.va + step.size}, ptr {sp_ptr}, align 1")
            return "continue"

        # 3. Direct / Indirect `jmp`: resolved concretely along the trace!
        #    For indirect `jmp reg`/`jmp [mem]`, emit a zero-alias `@__artex_ind_jmp`
        #    anchor when guarding VM_JCCs so LLVM never dead-code-eliminates an
        #    input-dependent handler dispatch whose leaf doesn't touch `[VIP]` again!
        if mnem == "jmp":
            if (
                self.emit_ind_jmp_anchors
                and step.next_va != 0
                and ins.operands
                and ins.operands[0].type != cs_x86.X86_OP_IMM
            ):
                tgt_val, _ = self._read_op(ins, ins.operands[0])
                self._intrinsic("declare void @__artex_ind_jmp(i64, i64) memory(inaccessiblemem: write)")
                self.emit_line(f"  call void @__artex_ind_jmp(i64 {tgt_val}, i64 {step.next_va})")
            return "continue"

        # 4. General x86-64 instruction (with concrete CPUID/RDTSC overrides if traced)
        self._cpuid_override = step.cpuid_out
        self._rdtsc_override = step.rdtsc_out
        try:
            self._emit_insn(ins, BasicBlock(start_va=step.va))
        finally:
            self._cpuid_override = None
            self._rdtsc_override = None
        return "continue"

    def _build_module_header(self, emit_rodata: bool = True) -> List[str]:
        header = [
            f'; ModuleID = "artex_concolic_lifter:{self.func_name}"',
            'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
            'target triple = "x86_64-pc-windows-msvc"' if self.lifter.abi == "win64" else 'target triple = "x86_64-unknown-linux-gnu"',
            "",
        ]
        for decl in sorted(self.decl_intrinsics):
            header.append(decl)
        if emit_rodata:
            for seg_va, (gname, raw_data) in sorted(self.rodata_globals.items()):
                esc = self._escape_llvm_bytes(raw_data)
                header.append(f'{gname} = private unnamed_addr constant [{len(raw_data)} x i8] c"{esc}", align 8')
        non_deref = getattr(self, "_non_deref_externs", ())
        for name, spec in sorted(self.decl_externs.items()):
            p_tys = ", ".join(["i64"] * spec.num_args)
            ret_ty = "i64" if spec.returns_value else "void"
            extra_attr = " memory(inaccessiblemem: read)" if name in non_deref else ""
            header.append(f"declare {ret_ty} @{name}({p_tys}){extra_attr}")
        if self.decl_intrinsics or (emit_rodata and self.rodata_globals) or self.decl_externs:
            header.append("")
        return header

    def emit_trace_module(self) -> str:
        assert self.root is not None
        arg_regs = self._abi_arg_regs()
        params = self._entry_signature()
        self.emit_line(f"define i64 @{self.func_name}({params}) {{")
        self.emit_line("entry:")

        for g in ALL_GPRS:
            self.emit_line(f"  %reg_{g} = alloca i64, align 8")
            self.emit_line(f"  store i64 0, ptr %reg_{g}")
        for fl in FLAGS_ORDER:
            self.emit_line(f"  %fl_{fl} = alloca i1")
            self.emit_line(f"  store i1 false, ptr %fl_{fl}")
        for xi in range(16):
            self.emit_line(f"  %reg_xmm{xi} = alloca i128, align 16")
            self.emit_line(f"  store i128 0, ptr %reg_xmm{xi}")

        self.emit_line(f"  %stack = alloca [{self.stack_size} x i8], align 64")
        self._intrinsic("declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
        self.emit_line(f"  call void @llvm.memset.p0.i64(ptr align 64 %stack, i8 0, i64 {self.stack_size}, i1 false)")
        self.emit_line(f"  %rsp_ptr0 = getelementptr inbounds [{self.stack_size} x i8], ptr %stack, i64 0, i64 {self.stack_init_off}")
        self.emit_line(f"  store i64 {DEFAULT_RET_SENTINEL}, ptr %rsp_ptr0")
        self.lines.extend(self._entry_stack_stores())
        self.emit_line("  %rsp_i64_0 = ptrtoint ptr %rsp_ptr0 to i64")
        self.emit_line("  store i64 %rsp_i64_0, ptr %reg_rsp")

        for lo, hi, sname, init_b in self.scratch_regions:
            sz = hi - lo
            self.emit_line(f"  {sname} = alloca [{sz} x i8], align 16")
            gname = self._ensure_rodata_global(lo, init_b)
            self._intrinsic("declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)")
            self.emit_line(f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {sname}, ptr align 1 {gname}, i64 {sz}, i1 false)")

        for r in arg_regs:
            self.emit_line(f"  store i64 %arg_{r}, ptr %reg_{r}")

        self.emit_line(f"  br label %tn_{self.root.id}")
        self.emit_line("")

        emitted: Set[int] = set()
        work: List[_TraceNode] = [self.root]
        side_exit_blocks: List[Tuple[str, int, int, int]] = []  # (lbl, gid, taken_va, untaken_va)
        while work:
            head = work.pop(0)
            if head.id in emitted:
                continue
            emitted.add(head.id)
            self._block_const_regs.clear()
            self.emit_line(f"tn_{head.id}:")
            cur: Optional[_TraceNode] = head
            while cur is not None:
                step = cur.step
                ins = self._disasm_step(step)
                if ins is None:
                    self._record_unsupported(step.va, "undisasm", step.raw.hex(), context="concolic_tree")
                    cur = cur.next_node
                    continue
                mnem = ins.mnemonic.lower()

                if mnem in JCC_MAP:
                    fall_va = step.va + step.size
                    tgt_va = (
                        int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                        if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM
                        else 0
                    )
                    # VMP 3.6+ emits hundreds of 6-byte zero-offset opaque NOP jumps
                    # (`Jcc $+6`, `0f 8x 00 00 00 00`) where `tgt_va == fall_va`:
                    # both directions land on the exact same VA, so NEVER guard or bail!
                    if tgt_va == fall_va:
                        cur = cur.next_node
                        if cur is None:
                            if step.next_va == DEFAULT_RET_SENTINEL or (step.next_va in self.stop_vas and self.trace_complete):
                                rv, _ = self._read_reg("rax")
                                self.emit_line(f"  ret i64 {rv}")
                            else:
                                self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
                                tb = self.t()
                                self.emit_line(f"  {tb} = call i64 @__artex_vm_bail(i32 -2, i64 {step.va}, i64 {step.next_va})")
                                self.emit_line(f"  ret i64 {tb}")
                            break
                        if cur.id in emitted:
                            self.emit_line(f"  br label %tn_{cur.id}")
                            break
                        continue
                    if cur.taken_node is not None and cur.not_taken_node is not None:
                        cond = self._eval_cc(JCC_MAP[mnem])
                        self.emit_line(f"  br i1 {cond}, label %tn_{cur.taken_node.id}, label %tn_{cur.not_taken_node.id}")
                        work.append(cur.taken_node)
                        work.append(cur.not_taken_node)
                        break
                    if self.strict_jcc_guards and cur.next_node is not None and step.jcc_taken is not None:
                        cond = self._eval_cc(JCC_MAP[mnem])
                        taken_va = tgt_va if step.jcc_taken else fall_va
                        untaken_va = fall_va if step.jcc_taken else tgt_va
                        self.jcc_guards_emitted += 1
                        self.jcc_guard_branches.append((taken_va, untaken_va))
                        if self.bail_marker_call:
                            se_lbl = f"bb_side_exit_{cur.id}"
                            side_exit_blocks.append((se_lbl, cur.id, taken_va, untaken_va))
                        else:
                            se_lbl = "bb_side_exit"
                        if step.jcc_taken:
                            self.emit_line(f"  br i1 {cond}, label %tn_{cur.next_node.id}, label %{se_lbl}")
                        else:
                            self.emit_line(f"  br i1 {cond}, label %{se_lbl}, label %tn_{cur.next_node.id}")
                        work.append(cur.next_node)
                        break
                    if cur.next_node is not None:
                        # K06: Single-sided native Jcc skipped without emitting a guard!
                        self.unguarded_jccs += 1
                        self.unguarded_jcc_vas.append(step.va)
                    if cur.next_node is None:
                        # K01: Only return RAX if this leaf intentionally stopped at a requested stop_va
                        # or returned to sentinel; truncated/faulted traces MUST bail instead of faking a return!
                        if step.next_va == DEFAULT_RET_SENTINEL or (step.next_va in self.stop_vas and self.trace_complete):
                            rv, _ = self._read_reg("rax")
                            self.emit_line(f"  ret i64 {rv}")
                        else:
                            self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
                            tb = self.t()
                            self.emit_line(f"  {tb} = call i64 @__artex_vm_bail(i32 -2, i64 {step.va}, i64 {step.next_va})")
                            self.emit_line(f"  ret i64 {tb}")
                        break
                    cur = cur.next_node
                    continue

                is_valid_terminal = (
                    cur.next_node is None
                    and (step.next_va == DEFAULT_RET_SENTINEL or (step.next_va in self.stop_vas and self.trace_complete))
                )
                status = self._emit_step_body(step, ins, arg_regs, is_final_step=is_valid_terminal, chunk_mode=False)
                if status == "return":
                    break
                cur = cur.next_node
                if cur is None:
                    if step.next_va == DEFAULT_RET_SENTINEL or (step.next_va in self.stop_vas and self.trace_complete):
                        rv, _ = self._read_reg("rax")
                        self.emit_line(f"  ret i64 {rv}")
                    else:
                        self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
                        tb = self.t()
                        self.emit_line(f"  {tb} = call i64 @__artex_vm_bail(i32 -2, i64 {step.va}, i64 {step.next_va})")
                        self.emit_line(f"  ret i64 {tb}")
                    break
                if cur.id in emitted:
                    self.emit_line(f"  br label %tn_{cur.id}")
                    break
            self.emit_line("")

        if side_exit_blocks:
            self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
            for se_lbl, gid, tva, uva in side_exit_blocks:
                self.emit_line(f"{se_lbl}:")
                self.emit_line(f"  %__jcc_bail_{gid} = call i64 @__artex_vm_bail(i32 {gid}, i64 {tva}, i64 {uva})")
                self.emit_line(f"  ret i64 %__jcc_bail_{gid}")
        else:
            self.emit_line("bb_side_exit:")
            self.emit_line(f"  ret i64 {self.guard_bail_ret}")
        self.emit_line("}")

        return "\n".join(self._build_module_header() + self.lines) + "\n"

    def emit_chunk_module(
        self,
        chunk_name: str,
        chunk_steps: Sequence[TraceStep],
        is_last_chunk: bool,
        gid_base: int = 1,
        internal_vip_guards: Optional[Dict[int, Tuple[str, int, Optional[str], Optional[int], int]]] = None,
        vip_bail_only: bool = False,
    ) -> str:
        """
        Emit one standalone linear chunk function `@chunk_k(ptr %st_regs, ptr %st_flags,
        ptr %st_xmms, ptr %stack, ptr %vm_scratch_0, ...)` for parallel chunk optimization.
        When `self.strict_jcc_guards=True` or `internal_vip_guards` is non-empty, returns
        `i1` (`true` on guarded Jcc/VIP side-exit bail, `false` on normal completion) so
        chunked lifting has 100% identical branch soundness to single-module lifting (K02/K06).
        When `vip_bail_only=True`, guarded side-exits return `i1 true` directly so the
        caller's single `%vip_bail` block owns `@__artex_vm_bail`.
        """
        arg_regs = self._abi_arg_regs()
        params = ["ptr noalias %st_regs", "ptr noalias %st_flags", "ptr noalias %st_xmms", "ptr %stack"]
        for _, _, sname, _ in self.scratch_regions:
            params.append(f"ptr {sname}")

        has_guards = bool(self.strict_jcc_guards or internal_vip_guards)
        ret_ty = "i1" if has_guards else "void"
        self.emit_line(f"define {ret_ty} @{chunk_name}({', '.join(params)}) {{")
        self.emit_line("entry:")

        # Load architectural state from caller's state arrays into local allocas (mem2reg!)
        for idx, g in enumerate(ALL_GPRS):
            self.emit_line(f"  %reg_{g} = alloca i64, align 8")
            p, v = self.t(), self.t()
            self.emit_line(f"  {p} = getelementptr inbounds i64, ptr %st_regs, i64 {idx}")
            self.emit_line(f"  {v} = load i64, ptr {p}, align 8")
            self.emit_line(f"  store i64 {v}, ptr %reg_{g}")
        for idx, fl in enumerate(FLAGS_ORDER):
            self.emit_line(f"  %fl_{fl} = alloca i1")
            p, v, b = self.t(), self.t(), self.t()
            self.emit_line(f"  {p} = getelementptr inbounds i8, ptr %st_flags, i64 {idx}")
            self.emit_line(f"  {v} = load i8, ptr {p}, align 1")
            self.emit_line(f"  {b} = trunc i8 {v} to i1")
            self.emit_line(f"  store i1 {b}, ptr %fl_{fl}")
        for xi in range(16):
            self.emit_line(f"  %reg_xmm{xi} = alloca i128, align 16")
            p, v = self.t(), self.t()
            self.emit_line(f"  {p} = getelementptr inbounds i128, ptr %st_xmms, i64 {xi}")
            self.emit_line(f"  {v} = load i128, ptr {p}, align 16")
            self.emit_line(f"  store i128 {v}, ptr %reg_xmm{xi}")

        self._block_const_regs.clear()
        n = len(chunk_steps)
        chunk_bails: List[Tuple[str, int, int, int]] = []
        vip_bail_needed = False
        for i, step in enumerate(chunk_steps):
            if internal_vip_guards and i in internal_vip_guards:
                vr, exp_va, kr, exp_k, kbits = internal_vip_guards[i]
                cur_v, _ = self._read_reg(vr)
                vc = self.t()
                self.emit_line(f"  {vc} = icmp eq i64 {cur_v}, {exp_va}")
                cond_v = vc
                if kr and exp_k is not None:
                    cur_k, _ = self._read_reg(kr)
                    kc = self.t()
                    if kbits == 8:
                        lo = self.t()
                        self.emit_line(f"  {lo} = trunc i64 {cur_k} to i8")
                        self.emit_line(f"  {kc} = icmp eq i8 {lo}, {exp_k & 0xFF}")
                    else:
                        self.emit_line(f"  {kc} = icmp eq i64 {cur_k}, {exp_k}")
                    comb = self.t()
                    self.emit_line(f"  {comb} = and i1 {vc}, {kc}")
                    cond_v = comb
                c_lbl = f"ck_vcont_{i}"
                vip_bail_needed = True
                self.emit_line(f"  br i1 {cond_v}, label %{c_lbl}, label %ck_vip_bail")
                self.emit_line(f"{c_lbl}:")
                self._block_const_regs.clear()
                self._write_reg(vr, str(exp_va), 64)
                if kr and exp_k is not None:
                    if kbits == 8:
                        ck2, _ = self._read_reg(kr)
                        hi2, cmb2 = self.t(), self.t()
                        self.emit_line(f"  {hi2} = and i64 {ck2}, -256")
                        self.emit_line(f"  {cmb2} = or i64 {hi2}, {exp_k & 0xFF}")
                        self._write_reg(kr, cmb2, 64)
                    else:
                        self._write_reg(kr, str(exp_k), 64)

            ins = self._disasm_step(step)
            if ins is None:
                self._record_unsupported(step.va, "undisasm", step.raw.hex(), context=f"chunk:{chunk_name}")
                continue
            mnem = ins.mnemonic.lower()
            if mnem in JCC_MAP:
                fall_va = step.va + step.size
                tgt_va = (
                    int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                    if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM
                    else 0
                )
                # Zero-offset opaque junk `Jcc $+6` (`tgt_va == fall_va`) is an architectural NOP!
                if tgt_va == fall_va:
                    continue
                if self.strict_jcc_guards and step.jcc_taken is not None:
                    cond = self._eval_cc(JCC_MAP[mnem])
                    taken_va = tgt_va if step.jcc_taken else fall_va
                    untaken_va = fall_va if step.jcc_taken else tgt_va
                    gid = gid_base + i
                    self.jcc_guards_emitted += 1
                    self.jcc_guard_branches.append((taken_va, untaken_va))
                    c_lbl = f"ck_cont_{i}"
                    if vip_bail_only:
                        vip_bail_needed = True
                        b_lbl = "ck_vip_bail"
                    else:
                        b_lbl = f"ck_bail_{i}"
                        chunk_bails.append((b_lbl, gid, taken_va, untaken_va))
                    if step.jcc_taken:
                        self.emit_line(f"  br i1 {cond}, label %{c_lbl}, label %{b_lbl}")
                    else:
                        self.emit_line(f"  br i1 {cond}, label %{b_lbl}, label %{c_lbl}")
                    self.emit_line(f"{c_lbl}:")
                    self._block_const_regs.clear()
                else:
                    # K06: Track every skipped unguarded native Jcc in chunked mode too!
                    self.unguarded_jccs += 1
                    self.unguarded_jcc_vas.append(step.va)
                continue
            status = self._emit_step_body(
                step,
                ins,
                arg_regs,
                is_final_step=(is_last_chunk and i == n - 1),
                chunk_mode=True,
            )
            if status == "return":
                break

        # Store architectural state back to caller's state arrays
        for idx, g in enumerate(ALL_GPRS):
            p, v = self.t(), self.t()
            self.emit_line(f"  {v} = load i64, ptr %reg_{g}")
            self.emit_line(f"  {p} = getelementptr inbounds i64, ptr %st_regs, i64 {idx}")
            self.emit_line(f"  store i64 {v}, ptr {p}, align 8")
        for idx, fl in enumerate(FLAGS_ORDER):
            p, v, z = self.t(), self.t(), self.t()
            self.emit_line(f"  {v} = load i1, ptr %fl_{fl}")
            self.emit_line(f"  {z} = zext i1 {v} to i8")
            self.emit_line(f"  {p} = getelementptr inbounds i8, ptr %st_flags, i64 {idx}")
            self.emit_line(f"  store i8 {z}, ptr {p}, align 1")
        for xi in range(16):
            p, v = self.t(), self.t()
            self.emit_line(f"  {v} = load i128, ptr %reg_xmm{xi}")
            self.emit_line(f"  {p} = getelementptr inbounds i128, ptr %st_xmms, i64 {xi}")
            self.emit_line(f"  store i128 {v}, ptr {p}, align 16")

        if has_guards:
            self.emit_line("  ret i1 false")
            if vip_bail_needed:
                self.emit_line("ck_vip_bail:")
                self.emit_line("  ret i1 true")
            if chunk_bails and self.bail_marker_call:
                self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
            for b_lbl, gid, tva, uva in chunk_bails:
                self.emit_line(f"{b_lbl}:")
                if self.bail_marker_call:
                    bv = self.t()
                    self.emit_line(f"  {bv} = call i64 @__artex_vm_bail(i32 {gid}, i64 {tva}, i64 {uva})")
                    self.emit_line(f"  store i64 {bv}, ptr %st_regs, align 8")
                else:
                    self.emit_line(f"  store i64 {self.guard_bail_ret}, ptr %st_regs, align 8")
                self.emit_line("  ret i1 true")
        else:
            self.emit_line("  ret void")
        self.emit_line("}")
        return "\n".join(self._build_module_header() + self.lines) + "\n"


# ---------------------------------------------------------------------------
# 4. Collision-Free Chunk Stitching Helpers
# ---------------------------------------------------------------------------

_ATTR_GROUP_REF_RE = re.compile(r"\s+#\d+\b")
_METADATA_ATTACH_RE = re.compile(r",\s*![A-Za-z0-9_.\-]+\s+![A-Za-z0-9_.\-]+")
_DECL_SYM_RE = re.compile(r"@([A-Za-z0-9_.\-]+)\s*\(")
_GLOBAL_DEF_RE = re.compile(r"^(@[A-Za-z0-9_.\-]+)\s*=")
_DEFINE_HDR_RE = re.compile(r"^define\s+(?:dso_local\s+)?(?:internal\s+)?void\s+@([A-Za-z0-9_.\-]+)\((.*)\)\s*(?:local_unnamed_addr\s+)?(?:#\d+\s*)?\{$")


def _strip_ir_attrs_and_md(line: str) -> str:
    line = _METADATA_ATTACH_RE.sub("", line)
    line = _ATTR_GROUP_REF_RE.sub("", line)
    return line


def _extract_optimized_chunk_parts(
    opt_ll: str,
    target_fn_name: str,
    ret_ty: str = "void",
) -> Tuple[Dict[str, str], Dict[str, str], str]:
    """
    Parse one Clang-optimized chunk `.ll` into:
      - `declares`: sym_name -> clean `declare ...` line (no `#N` attr refs)
      - `globals_map`: `@name` -> global definition line
      - `fn_text`: `define internal void @<target_fn_name>(...) alwaysinline { ... }`
    Strips module-local attribute groups (`#0`, `#1`) and metadata (`!tbaa`, `!alias.scope`)
    so any number of chunks stitch cleanly into one module without collisions.
    """
    # Collect attribute groups carrying `memory(inaccessiblemem: read)` so verified
    # non-deref leaf helpers (like `__security_check_cookie`) retain that attribute!
    inacc_read_groups: Set[str] = set()
    for raw_ln in opt_ll.splitlines():
        s = raw_ln.strip()
        if s.startswith("attributes #") and "memory(inaccessiblemem: read)" in s:
            m_ag = re.match(r"attributes\s+(#\d+)\s*=", s)
            if m_ag:
                inacc_read_groups.add(m_ag.group(1))

    declares: Dict[str, str] = {}
    globals_map: Dict[str, str] = {}
    fn_lines: List[str] = []
    in_fn = False

    for raw_ln in opt_ll.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(";") or s.startswith("source_filename") or s.startswith("target ") or s.startswith("attributes ") or s.startswith("!"):
            continue
        if in_fn:
            if s == "}":
                fn_lines.append("}")
                in_fn = False
            elif "@llvm.experimental.noalias.scope.decl(" in s:
                continue
            else:
                fn_lines.append(_strip_ir_attrs_and_md(raw_ln))
            continue
        if s.startswith("declare "):
            if "@llvm.experimental.noalias.scope.decl(" in s:
                continue
            has_inacc_r = "memory(inaccessiblemem: read)" in s or any(
                re.search(rf"\s{re.escape(ag)}\b", s) for ag in inacc_read_groups
            )
            clean_d = _strip_ir_attrs_and_md(s)
            m = _DECL_SYM_RE.search(clean_d)
            if m:
                if m.group(1) == "__artex_ind_jmp":
                    declares[m.group(1)] = "declare void @__artex_ind_jmp(i64, i64) memory(inaccessiblemem: write)"
                elif m.group(1) == "__artex_vm_bail":
                    declares[m.group(1)] = "declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)"
                elif has_inacc_r and "memory(" not in clean_d:
                    declares[m.group(1)] = clean_d + " memory(inaccessiblemem: read)"
                else:
                    declares[m.group(1)] = clean_d
            continue
        m_g = _GLOBAL_DEF_RE.match(s)
        if m_g:
            globals_map[m_g.group(1)] = _strip_ir_attrs_and_md(s)
            continue
        if s.startswith("define ") and f"@{target_fn_name}(" in s:
            # Rewrite header to `define internal <ret_ty> @<name>(<params>) alwaysinline {`
            lpar = s.find("(")
            rpar = s.rfind(")")
            params_str = s[lpar + 1 : rpar] if lpar != -1 and rpar != -1 else ""
            fn_lines.append(f"define internal {ret_ty} @{target_fn_name}({params_str}) alwaysinline {{")
            in_fn = True
            continue

    if not fn_lines:
        raise RuntimeError(f"Failed to extract optimized chunk function @{target_fn_name}")
    return declares, globals_map, "\n".join(fn_lines)


_CHUNK_OPT_CACHE_LOCK = threading.Lock()
_CHUNK_OPT_CACHE: Dict[str, str] = {}
_CHUNK_OPT_INFLIGHT: Dict[str, threading.Event] = {}
_CHUNK_OPT_CACHE_STATS: Dict[str, int] = {"hits": 0, "misses": 0}
_CHUNK_OPT_CACHE_MAX = 4096


def clear_chunk_opt_cache() -> None:
    with _CHUNK_OPT_CACHE_LOCK:
        _CHUNK_OPT_CACHE.clear()
        _CHUNK_OPT_CACHE_STATS["hits"] = 0
        _CHUNK_OPT_CACHE_STATS["misses"] = 0


def chunk_opt_cache_stats() -> Dict[str, int]:
    with _CHUNK_OPT_CACHE_LOCK:
        return {
            "entries": len(_CHUNK_OPT_CACHE),
            "hits": _CHUNK_OPT_CACHE_STATS["hits"],
            "misses": _CHUNK_OPT_CACHE_STATS["misses"],
        }


def _image_content_fingerprint(image: CodeImage) -> str:
    h = hashlib.sha256()
    for seg_va, seg_b in image.segments:
        h.update(struct.pack("<QQ", seg_va, len(seg_b)))
        h.update(hashlib.sha256(seg_b).digest())
    for rlo, rhi in image.ro_ranges:
        h.update(struct.pack("<QQ", rlo, rhi))
    return h.hexdigest()


def _optimize_one_chunk(
    raw_chunk_ll: str,
    image: CodeImage,
    extra_ro_ranges: Sequence[Tuple[int, int]],
    extra_mem_blobs: Sequence[Tuple[int, bytes]],
    scratch_va_ranges: Sequence[Tuple[int, int, str]],
    *,
    image_fp: Optional[str] = None,
) -> str:
    # Sound content-addressed cache keyed on full chunk IR + image RO/segment bytes +
    # extra_ro_ranges + extra_mem_blobs + scratch_va_ranges. Shared prefix/suffix chunks
    # across multi-seed lifts hit immediately without redundant Clang -O2 subprocesses.
    if image_fp is None:
        image_fp = _image_content_fingerprint(image)
    kh = hashlib.sha256()
    kh.update(image_fp.encode("ascii"))
    kh.update(repr(tuple(extra_ro_ranges)).encode("ascii"))
    kh.update(repr(tuple(scratch_va_ranges)).encode("ascii"))
    for bva, bb in extra_mem_blobs:
        kh.update(struct.pack("<QQ", bva, len(bb)))
        kh.update(hashlib.sha1(bb).digest())
    kh.update(raw_chunk_ll.encode("utf-8"))
    cache_key = kh.hexdigest()
    # Single-flight cache lookup: if another thread is already optimizing this exact
    # chunk key (e.g. shared CRC32 prologue across parallel seeds), wait for it once
    # rather than spawning duplicate Clang -O2 subprocesses simultaneously!
    my_event: Optional[threading.Event] = None
    while True:
        with _CHUNK_OPT_CACHE_LOCK:
            cached = _CHUNK_OPT_CACHE.get(cache_key)
            if cached is not None:
                _CHUNK_OPT_CACHE_STATS["hits"] += 1
                return cached
            inflight_ev = _CHUNK_OPT_INFLIGHT.get(cache_key)
            if inflight_ev is None:
                my_event = threading.Event()
                _CHUNK_OPT_INFLIGHT[cache_key] = my_event
                break
        inflight_ev.wait()

    _triv_ij_re = re.compile(r"^\s*(?:tail\s+)?call\s+void\s+@__artex_ind_jmp\(\s*i64\s+(-?\d+),\s*i64\s+(-?\d+)\s*\)")

    def _drop_trivial_ind_jmps(ll: str) -> str:
        if "@__artex_ind_jmp(" not in ll:
            return ll
        out = []
        for ln in ll.splitlines():
            m = _triv_ij_re.match(ln)
            if m and int(m.group(1)) == int(m.group(2)):
                continue
            out.append(ln)
        return "\n".join(out) + "\n"

    try:
        cur = _drop_trivial_ind_jmps(run_llvm_opt(raw_chunk_ll, "-O2", timeout_s=60))
        for _ in range(4):
            cur, n_stk = promote_stack_ptrtoint(cur, scratch_va_ranges=scratch_va_ranges)
            cur, n_fld = fold_concrete_ir_loads(cur, image, extra_ro_ranges, extra_mem_blobs)
            if n_stk == 0 and n_fld == 0:
                break
            cur = _drop_trivial_ind_jmps(run_llvm_opt(cur, "-O2", timeout_s=60))
        with _CHUNK_OPT_CACHE_LOCK:
            if len(_CHUNK_OPT_CACHE) >= _CHUNK_OPT_CACHE_MAX:
                _CHUNK_OPT_CACHE.clear()
            _CHUNK_OPT_CACHE[cache_key] = cur
            _CHUNK_OPT_CACHE_STATS["misses"] += 1
        return cur
    finally:
        with _CHUNK_OPT_CACHE_LOCK:
            if _CHUNK_OPT_INFLIGHT.get(cache_key) is my_event:
                _CHUNK_OPT_INFLIGHT.pop(cache_key, None)
        if my_event is not None:
            my_event.set()


class _VMPStringDecryptMock:
    """
    Picklable mock callable for outlining VMP/custom string decryptors
    (`VMProtectDecryptStringA/W`, custom XOR string-table lookups) so multi-process
    concolic lifting and VIP-CFG lifting skip hundreds of thousands of redundant
    string-decryption VM steps while returning exact decrypted plaintext buffers.
    """

    def __init__(
        self,
        decrypt_map: Dict[int, bytes],
        base_va: int = 0x62000000,
        arg_index: int = 0,
        fallback_bytes: Optional[bytes] = None,
    ):
        self.decrypt_map: Dict[int, bytes] = {int(k): bytes(v) for k, v in decrypt_map.items()}
        self.base_va = _page_align_down(int(base_va))
        self.arg_index = int(arg_index)
        self.fallback_bytes = bytes(fallback_bytes) if fallback_bytes is not None else b"\x00\x00"
        # Precompute immutable deterministic VA layout per key so concurrent threads,
        # worker processes, and separate Unicorn instances (trace vs oracle) map the
        # exact same addresses with zero mutable state races.
        self._layout: Dict[int, Tuple[int, int]] = {}
        cur = self.base_va
        for k in sorted(self.decrypt_map.keys()):
            payload = self.decrypt_map[k]
            sz = max(_page_align_up(len(payload) + 16), 0x1000)
            self._layout[k] = (cur, sz)
            cur += sz
        self._fallback_va = cur
        self._fallback_sz = max(_page_align_up(len(self.fallback_bytes) + 16), 0x1000)

    def _ensure_blob(self, u: unicorn.Uc, key: int, payload: bytes) -> int:
        slot = self._layout.get(key)
        if slot is not None:
            va, sz = slot
        else:
            va, sz = self._fallback_va, self._fallback_sz
        try:
            u.mem_map(va, sz)
        except Exception:
            pass
        u.mem_write(va, payload)
        return va

    def __call__(self, u: unicorn.Uc, args: Tuple[int, ...], _state: Dict[str, Any]) -> int:
        key = int(args[self.arg_index]) if self.arg_index < len(args) else 0
        payload = self.decrypt_map.get(key, self.fallback_bytes)
        return self._ensure_blob(u, key, payload)


def build_vmp_string_decrypt_mock(
    decrypt_map: Dict[int, bytes],
    *,
    base_va: int = 0x62000000,
    arg_index: int = 0,
    fallback_bytes: Optional[bytes] = None,
) -> MockFn:
    """
    Create a picklable `MockFn` mapping an encrypted string pointer / ID (passed in
    `args[arg_index]`) to a deterministic mapped plaintext string buffer in Unicorn.
    """
    return _VMPStringDecryptMock(
        decrypt_map=decrypt_map,
        base_va=base_va,
        arg_index=arg_index,
        fallback_bytes=fallback_bytes,
    )


def _fast_probe_rdtsc_spans(
    image: CodeImage,
    entry_va: int,
    tv: TestVector,
    fixed_rdtsc: RDTSCSpec,
    known_rdtsc_vas: Set[int],
    known_callees: Dict[int, str],
    *,
    abi: str = "win64",
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    auto_outline_vm_exits: bool = True,
    max_steps: int = 500_000,
) -> Tuple[int, List[int], str]:
    """
    Lightweight `UC_HOOK_BLOCK` + targeted 1-byte `rdtsc` hook probe for
    `find_optimal_rdtsc_schedule` (~10-20x faster than full `_trace_execution_steps`
    because it skips `TraceStep` allocation, per-insn hooks, and memory hooks).
    Returns `(total_insns, rdtsc_step_positions, err_str)`.
    """
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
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
                uc.mem_map(cur, next_end - cur)
                mapped.append((cur, next_end))
                cur = next_end

    for seg_va, seg_bytes in image.segments:
        ensure_mapped(seg_va, len(seg_bytes))
        uc.mem_write(seg_va, seg_bytes)

    ensure_mapped(DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE)
    ensure_mapped(DEFAULT_RET_SENTINEL, 0x1000)
    uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90\x90\x90\x90")
    ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
    setup_windows_teb_peb(uc, True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, image.image_base, ensure_mapped)
    if image.spoof_cpuid:
        install_spoof_cpuid_hook(uc)

    def _chkstk(u: unicorn.Uc, _a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
        return u.reg_read(uc_x86.UC_X86_REG_RAX)

    mocks = dict(mock_handlers or {})
    mocks.setdefault("__chkstk", _chkstk)
    mocks.setdefault("_chkstk", _chkstk)
    mstate: Dict[str, Any] = {}
    stub_dispatch: Dict[int, Tuple[str, MockFn]] = {}
    next_stub = DEFAULT_STUB_BASE

    def _install_stub(va: int, short_name: str, fn: MockFn, *, write_ret: bool = True) -> None:
        ensure_mapped(va, 0x10)
        if write_ret:
            uc.mem_write(va, b"\xc3")
        if va not in stub_dispatch:
            stub_dispatch[va] = (short_name, fn, write_ret)
            uc.hook_add(unicorn.UC_HOOK_CODE, on_stub, begin=va, end=va)

    arg_regs = (
        [uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX, uc_x86.UC_X86_REG_R8, uc_x86.UC_X86_REG_R9]
        if abi == "win64"
        else [
            uc_x86.UC_X86_REG_RDI, uc_x86.UC_X86_REG_RSI, uc_x86.UC_X86_REG_RDX,
            uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_R8, uc_x86.UC_X86_REG_R9,
        ]
    )

    restart_at: List[Optional[int]] = [None]

    def on_stub(u: unicorn.Uc, addr: int, _sz: int, _ud: Any) -> None:
        ent = stub_dispatch.get(addr)
        if ent is None:
            return
        _nm, fn, wrote_ret = ent
        rsp_now = u.reg_read(uc_x86.UC_X86_REG_RSP)
        args = [u.reg_read(r) for r in arg_regs]
        try:
            extra_off = 0x28 if abi == "win64" else 0x08
            for k in range(4):
                args.append(struct.unpack("<Q", bytes(u.mem_read(rsp_now + extra_off + k * 8, 8)))[0])
        except Exception:
            pass
        ret = fn(u, tuple(args), mstate)
        u.reg_write(uc_x86.UC_X86_REG_RAX, int(ret) & 0xFFFFFFFFFFFFFFFF)
        # If the stub has a real `0xC3` byte, let Unicorn execute `ret` natively with zero RIP override;
        # if preserving PE bytes (`wrote_ret=False`), pop [rsp] and stop cleanly so the outer loop resumes!
        if not wrote_ret:
            try:
                ret_va = struct.unpack("<Q", bytes(u.mem_read(rsp_now, 8)))[0]
                u.reg_write(uc_x86.UC_X86_REG_RSP, rsp_now + 8)
                restart_at[0] = ret_va
                u.emu_stop()
            except Exception:
                pass

    for iat_va, sym_name in image.iat_stubs.items():
        short_name = sym_name.split("!")[-1]
        fn = mocks.get(sym_name) or mocks.get(short_name) or (lambda _u, _a, _s: 0)
        if DEFAULT_STUB_BASE <= iat_va < DEFAULT_STUB_BASE + 0x40000:
            _install_stub(iat_va, short_name, fn, write_ret=True)
        else:
            stub_addr = next_stub
            next_stub += 0x10
            ensure_mapped(iat_va, 8)
            uc.mem_write(iat_va, struct.pack("<Q", stub_addr))
            _install_stub(stub_addr, short_name, fn, write_ret=True)

    for target_va, (sym_name, fn) in (address_mocks or {}).items():
        in_pe = any(sv <= target_va < sv + len(sb) for sv, sb in image.segments)
        _install_stub(target_va, sym_name, fn, write_ret=(not in_pe))

    if auto_outline_vm_exits:
        for cva, cname in known_callees.items():
            if cva in stub_dispatch or cva == entry_va:
                continue
            in_pe = any(sv <= cva < sv + len(sb) for sv, sb in image.segments)
            if in_pe:
                # Never overwrite PE `.text` bytes up front (preserves VMP CRC32 integrity);
                # `.text` callees are intercepted cleanly at runtime only if explicitly mocked.
                if cname in mocks:
                    _install_stub(cva, cname, mocks[cname], write_ret=False)
                continue
            fn = mocks.get(cname) or (lambda _u, _a, _s: 0)
            _install_stub(cva, cname, fn, write_ret=True)

    for g_va, g_bytes in tv.globals_init.items():
        ensure_mapped(g_va, len(g_bytes))
        uc.mem_write(g_va, g_bytes)

    buf_cursor = DEFAULT_BUF_BASE
    named_locs: Dict[str, Tuple[int, int]] = {}
    for bname, bspec in tv.buffers.items():
        sz = bspec.size if bspec.size is not None else len(bspec.initial)
        alloc_sz = max(_page_align_up(sz), 0x1000)
        addr = bspec.addr if bspec.addr is not None else buf_cursor
        if bspec.addr is None:
            buf_cursor += alloc_sz
        ensure_mapped(addr, alloc_sz)
        uc.mem_write(addr, b"\x00" * sz)
        if bspec.initial:
            uc.mem_write(addr, bspec.initial)
        named_locs[bname] = (addr, sz)

    arg_vals: List[int] = []
    for a in tv.args:
        if isinstance(a, BufferSpec):
            sz = a.size if a.size is not None else len(a.initial)
            alloc_sz = max(_page_align_up(sz), 0x1000)
            addr = a.addr if a.addr is not None else buf_cursor
            if a.addr is None:
                buf_cursor += alloc_sz
            ensure_mapped(addr, alloc_sz)
            uc.mem_write(addr, b"\x00" * sz)
            if a.initial:
                uc.mem_write(addr, a.initial)
            arg_vals.append(addr)
        elif isinstance(a, str) and a in named_locs:
            arg_vals.append(named_locs[a][0])
        else:
            arg_vals.append(int(a) & 0xFFFFFFFFFFFFFFFF)

    rsp_init = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
    for i, val in enumerate(arg_vals):
        if i < len(arg_regs):
            uc.reg_write(arg_regs[i], val)
        else:
            slot = i - len(arg_regs)
            off = (0x28 if abi == "win64" else 0x08) + slot * 8
            uc.mem_write(rsp_init + off, struct.pack("<Q", val))
    uc.mem_write(rsp_init, struct.pack("<Q", DEFAULT_RET_SENTINEL))
    uc.reg_write(uc_x86.UC_X86_REG_RSP, rsp_init)

    eff_vm_ranges = [(lo, hi) for nm, lo, hi in image.exec_sections if nm.lower() != ".text"] or list(image.rwx_exec_ranges)
    eff_text_ranges = [(lo, hi) for nm, lo, hi in image.exec_sections if nm.lower() == ".text"]

    step_cnt = [0]
    rdtsc_idx = [0]
    rdtsc_pos: List[int] = []
    pending_rdtsc = [False]
    bb_cache: Dict[Tuple[int, int], int] = {}
    hooked_rdtsc: Set[int] = set()
    hooked_post_rdtsc: Set[int] = set()
    vm_stub_cache: Dict[int, bool] = {}

    def _is_vm_reentry_stub(u: unicorn.Uc, tgt_va: int) -> bool:
        if tgt_va in vm_stub_cache:
            return vm_stub_cache[tgt_va]
        if not eff_vm_ranges:
            vm_stub_cache[tgt_va] = False
            return False
        try:
            probe_b = bytes(u.mem_read(tgt_va, 48))
        except Exception:
            vm_stub_cache[tgt_va] = False
            return False
        is_stub = False
        for i_idx, d_ins in enumerate(md.disasm(probe_b, tgt_va)):
            if i_idx >= 5:
                break
            mn = d_ins.mnemonic.lower()
            if mn in ("call", "jmp") and d_ins.operands and d_ins.operands[0].type == cs_x86.X86_OP_IMM:
                dtgt = d_ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                if _in_any_range(dtgt, eff_vm_ranges):
                    is_stub = True
                    break
            if mn in ("ret", "retn"):
                break
        vm_stub_cache[tgt_va] = is_stub
        return is_stub

    def on_post_rdtsc(u: unicorn.Uc, _addr: int, _sz: int, _ud: Any) -> None:
        if not pending_rdtsc[0]:
            return
        pending_rdtsc[0] = False
        rv = next_rdtsc_value(fixed_rdtsc, rdtsc_idx[0])
        rdtsc_idx[0] += 1
        if rv is not None:
            u.reg_write(uc_x86.UC_X86_REG_RAX, rv & 0xFFFFFFFF)
            u.reg_write(uc_x86.UC_X86_REG_RDX, (rv >> 32) & 0xFFFFFFFF)

    def _hook_rdtsc_pair(rva: int, ins_sz: int = 2) -> None:
        if rva not in hooked_rdtsc:
            hooked_rdtsc.add(rva)
            uc.hook_add(unicorn.UC_HOOK_CODE, on_pre_rdtsc, begin=rva, end=rva)
        post_va = rva + max(ins_sz, 2)
        if post_va not in hooked_post_rdtsc:
            hooked_post_rdtsc.add(post_va)
            uc.hook_add(unicorn.UC_HOOK_CODE, on_post_rdtsc, begin=post_va, end=post_va)

    def on_pre_rdtsc(u: unicorn.Uc, addr: int, sz: int, _ud: Any) -> None:
        # Execute `rdtsc` natively and overwrite RAX/RDX at `addr + sz` (zero mid-TB RIP writes!)
        rdtsc_pos.append(step_cnt[0])
        pending_rdtsc[0] = True
        post_va = addr + max(sz, 2)
        if post_va not in hooked_post_rdtsc:
            hooked_post_rdtsc.add(post_va)
            u.hook_add(unicorn.UC_HOOK_CODE, on_post_rdtsc, begin=post_va, end=post_va)

    for rva in known_rdtsc_vas:
        # Check whether `rva` is 3-byte `rdtscp` (`0F 01 F9`) or 2-byte `rdtsc` (`0F 31`)
        isz = 2
        try:
            if bytes(uc.mem_read(rva, 3)) == b"\x0f\x01\xf9":
                isz = 3
        except Exception:
            pass
        _hook_rdtsc_pair(rva, isz)

    def on_block(u: unicorn.Uc, addr: int, size: int, _ud: Any) -> None:
        if addr == DEFAULT_RET_SENTINEL:
            u.emu_stop()
            return

        key = (addr, size)
        n_ins = bb_cache.get(key)
        if n_ins is None:
            raw_bb = bytes(u.mem_read(addr, min(max(size, 1), 4096)))
            if b"\x0f\x31" in raw_bb:
                new_hooks = False
                insns = list(md.disasm(raw_bb, addr))
                n_ins = max(len(insns), 1)
                for ins in insns:
                    if ins.mnemonic.lower() in ("rdtsc", "rdtscp") and ins.address not in hooked_rdtsc:
                        known_rdtsc_vas.add(ins.address)
                        _hook_rdtsc_pair(ins.address, ins.size)
                        new_hooks = True
                bb_cache[key] = n_ins
                if new_hooks:
                    try:
                        u.ctl_remove_cache(addr, addr + max(size, 1))
                    except Exception:
                        pass
                    restart_at[0] = addr
                    u.emu_stop()
                    return
            else:
                n_ins = max(sum(1 for _ in md.disasm_lite(raw_bb, addr)), 1)
                bb_cache[key] = n_ins
        step_cnt[0] += n_ins
        if step_cnt[0] > max_steps:
            u.emu_stop()

    uc.hook_add(unicorn.UC_HOOK_BLOCK, on_block)

    cur_rip = entry_va
    err = ""
    for _ in range(128):
        restart_at[0] = None
        try:
            uc.emu_start(cur_rip, DEFAULT_RET_SENTINEL)
        except unicorn.UcError as exc:
            rip_now = uc.reg_read(uc_x86.UC_X86_REG_RIP)
            if auto_outline_vm_exits and rip_now in image.sys_exports:
                full_api = image.sys_exports[rip_now]
                snm = full_api.split("!")[-1]
                fn = mocks.get(full_api) or mocks.get(snm) or (lambda _u, _a, _s: 0)
                known_callees.setdefault(rip_now, snm)
                _install_stub(rip_now, snm, fn)
                cur_rip = rip_now
                continue
            err = f"UcError: {exc} at RIP=0x{rip_now:x}"
            break
        if restart_at[0] is not None:
            cur_rip = restart_at[0]
            continue
        if step_cnt[0] > max_steps:
            err = f"Step limit exceeded ({max_steps})"
        break
    return step_cnt[0], rdtsc_pos, err


def find_optimal_rdtsc_schedule(
    image: CodeImage,
    entry_va: int,
    seed: TestVector,
    abi: str = "win64",
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    auto_outline_vm_exits: bool = True,
    candidates: Sequence[int] = (0, 1, 2, 7, 17, 23, 31, 42, 63, 127, 255, 509, 1021, 2039, 4093),
    probe_max_steps: int = 500_000,
    fast_enough_steps: int = 0,
) -> Tuple[RDTSCSpec, int]:
    """
    General per-call RDTSC schedule optimizer for VMP 3.6+ / RDTSC-salted CRC32 loops.

    Uses full `_trace_execution_steps` on `candidates[0]` to discover exact `rdtsc`
    instruction VAs and outlined callees, then probes `candidates[1:]` via lightweight
    `UC_HOOK_BLOCK` + targeted 1-byte `rdtsc` hooks (~10-20x faster!). Records per-site
    step spans `[s_k, s_{k+1})`, synthesizes `sched = [argmin_r span_k(r)]`, and verifies
    the final choice end-to-end with `_trace_execution_steps` (fail-closed: adopts `sched`
    ONLY when it completes cleanly with strictly fewer total steps than the best uniform scalar!).
    """
    best_uniform_rv: Optional[int] = None
    best_uniform_steps = 10**12
    # site_best[k] = (min_span_steps, best_rv_for_site_k)
    site_best: Dict[int, Tuple[int, int]] = {}
    observed_k_counts: Dict[int, int] = defaultdict(int)
    known_rdtsc_vas: Set[int] = set()
    known_callees: Dict[int, str] = {}

    for idx, rv in enumerate(candidates):
        if idx == 0:
            steps, _, _, _, err = _trace_execution_steps(
                image,
                entry_va,
                seed,
                abi=abi,
                mock_handlers=mock_handlers,
                address_mocks=address_mocks,
                auto_outline_vm_exits=auto_outline_vm_exits,
                discovered_callees=known_callees,
                max_steps=probe_max_steps,
                fixed_rdtsc=rv,
            )
            rdtsc_pos = [si for si, st in enumerate(steps) if st.rdtsc_out is not None]
            for st in steps:
                if st.rdtsc_out is not None:
                    known_rdtsc_vas.add(st.va)
            n_st = len(steps)
            if not rdtsc_pos:
                return None, n_st
        else:
            n_st, rdtsc_pos, err = _fast_probe_rdtsc_spans(
                image,
                entry_va,
                seed,
                rv,
                known_rdtsc_vas,
                known_callees,
                abi=abi,
                mock_handlers=mock_handlers,
                address_mocks=address_mocks,
                auto_outline_vm_exits=auto_outline_vm_exits,
                max_steps=probe_max_steps,
            )
        if err == "":
            if n_st < best_uniform_steps:
                best_uniform_steps = n_st
                best_uniform_rv = rv
            k_cnt = len(rdtsc_pos)
            observed_k_counts[k_cnt] += 1
            for k in range(k_cnt):
                s_lo = rdtsc_pos[k]
                s_hi = rdtsc_pos[k + 1] if (k + 1) < k_cnt else n_st
                span = s_hi - s_lo
                prev = site_best.get(k)
                if prev is None or span < prev[0]:
                    site_best[k] = (span, rv)
            if fast_enough_steps > 0 and n_st <= fast_enough_steps and k_cnt <= 1:
                break
        elif rdtsc_pos:
            # Even on a budget-capped probe, earlier completed sites k < len(rdtsc_pos) - 1
            # have exact step spans we can still harvest!
            for k in range(len(rdtsc_pos) - 1):
                span = rdtsc_pos[k + 1] - rdtsc_pos[k]
                prev = site_best.get(k)
                if prev is None or span < prev[0]:
                    site_best[k] = (span, rv)

    if not site_best:
        return best_uniform_rv, (best_uniform_steps if best_uniform_rv is not None else 0)

    # Determine dominant site count K
    max_k = max(observed_k_counts.keys()) if observed_k_counts else (max(site_best.keys()) + 1)
    if max_k <= 1:
        if best_uniform_rv is not None:
            return best_uniform_rv, best_uniform_steps
        return site_best[0][1], site_best[0][0]

    default_rv = best_uniform_rv if best_uniform_rv is not None else candidates[0]
    sched = [site_best[k][1] if k in site_best else default_rv for k in range(max_k)]
    if len(set(sched)) <= 1 and best_uniform_rv is not None:
        return best_uniform_rv, best_uniform_steps

    # Verify composite schedule end-to-end (fail-closed: adopt ONLY if clean & strictly faster!)
    v_steps, _, _, _, v_err = _trace_execution_steps(
        image,
        entry_va,
        seed,
        abi=abi,
        mock_handlers=mock_handlers,
        address_mocks=address_mocks,
        auto_outline_vm_exits=auto_outline_vm_exits,
        max_steps=probe_max_steps,
        fixed_rdtsc=sched,
    )
    if v_err == "" and len(v_steps) < best_uniform_steps:
        return sched, len(v_steps)
    if best_uniform_rv is not None:
        return best_uniform_rv, best_uniform_steps
    return (sched, len(v_steps)) if v_err == "" else (None, 0)


# ---------------------------------------------------------------------------
# 5. Public ConcolicLifter API
# ---------------------------------------------------------------------------

def find_min_rdtsc_seed(
    image: CodeImage,
    entry_va: int,
    seed: TestVector,
    abi: str = "win64",
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    auto_outline_vm_exits: bool = True,
    candidates: Sequence[int] = (0, 1, 2, 7, 17, 23, 31, 42, 63, 255),
    probe_max_steps: int = 400_000,
    fast_enough_steps: int = 80_000,
) -> Tuple[Optional[int], int]:
    """
    Probe deterministic `RDTSC` values for VMP 3.6+ RDTSC-salted memory-protection
    CRC32 loops and return `(best_rdtsc_or_None, best_step_count)`.
    If the function does not execute `rdtsc` at all, returns `(None, steps)` after
    just 1 probe (zero wasted overhead on non-RDTSC functions!).
    """
    best_rv: Optional[int] = None
    best_steps = 10**12
    for idx, rv in enumerate(candidates):
        steps, _, _, _, err = _trace_execution_steps(
            image,
            entry_va,
            seed,
            abi=abi,
            mock_handlers=mock_handlers,
            address_mocks=address_mocks,
            auto_outline_vm_exits=auto_outline_vm_exits,
            max_steps=probe_max_steps,
            fixed_rdtsc=rv,
        )
        saw_rdtsc = any(st.rdtsc_out is not None for st in steps)
        if idx == 0 and not saw_rdtsc:
            return None, len(steps)
        if err == "" and len(steps) < best_steps:
            best_steps = len(steps)
            best_rv = rv
            if best_steps <= fast_enough_steps:
                break
    return best_rv, (best_steps if best_rv is not None else 0)


class ConcolicLifter:
    """
    Agent-steerable concolic, hierarchical-chunked & auto-CFG x86-64 -> LLVM IR lifter.
    """

    def __init__(
        self,
        image: CodeImage,
        abi: str = "win64",
        mock_handlers: Optional[Dict[str, MockFn]] = None,
        address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
        external_calls: Optional[Dict[int, ExternalCallSpec]] = None,
        outline_vas: Optional[Iterable[int]] = None,
        vm_scratch_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        auto_outline_vm_exits: bool = False,
        auto_outline_ret_mode: str = "arg0",
        vm_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        text_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        fixed_rdtsc: RDTSCSpec = None,
    ):
        self.image = image
        self.abi = abi
        self.mock_handlers = dict(mock_handlers or {})
        self.address_mocks = dict(address_mocks or {})
        self.external_calls = dict(external_calls or {})
        self.outline_vas = set(outline_vas or ())
        self.vm_scratch_ranges = list(vm_scratch_ranges or ())
        self.auto_outline_vm_exits = auto_outline_vm_exits
        self.auto_outline_ret_mode = auto_outline_ret_mode
        self.vm_ranges = list(vm_ranges) if vm_ranges is not None else None
        self.text_ranges = list(text_ranges) if text_ranges is not None else None
        self.callee_summaries: Dict[str, CalleeSummary] = dict(callee_summaries or {})
        self.fixed_rdtsc: RDTSCSpec = fixed_rdtsc
        self._image_fp: Optional[str] = None

    def lift_auto_cfg(
        self,
        entry_va: int,
        seeds: Sequence[TestVector],
        func_name: Optional[str] = None,
        optimize: bool = True,
        run_mba_pass: bool = True,
        compile_obj: bool = False,
        max_steps: int = 50_000,
    ) -> LiftResult:
        """
        Mode 1 (`auto_cfg`): run Unicorn safely across all `seeds` to harvest every
        indirect jump target automatically, then lift the complete multi-branch &
        cyclic CFG via `CFGLifter` + `optimize_ir_fixpoint`.
        """
        merged_ind: Dict[int, Set[int]] = defaultdict(set)
        for tv in seeds:
            _, imap, _, _, _ = _trace_execution_steps(
                self.image,
                entry_va,
                tv,
                abi=self.abi,
                mock_handlers=self.mock_handlers,
                address_mocks=self.address_mocks,
                outline_vas=self.outline_vas,
                max_steps=max_steps,
            )
            for sva, tgts in imap.items():
                merged_ind[sva].update(tgts)

        def auto_resolver(va: int, _ins: Any, _blk: Any, _mem: Any) -> List[int]:
            return sorted(merged_ind.get(va, ()))

        lifter = CFGLifter(
            self.image,
            abi=self.abi,
            external_calls=self.external_calls,
            indirect_resolver=auto_resolver,
            entry_arg_count=max((len(tv.args) for tv in seeds), default=0),
        )
        return lifter.lift_function(
            entry_va,
            func_name=func_name,
            optimize=optimize,
            run_mba_pass=run_mba_pass,
            compile_obj=compile_obj,
        )

    def _lift_chunked_linear(
        self,
        entry_va: int,
        steps: Sequence[TraceStep],
        func_name: str,
        scratch_ranges: Sequence[Tuple[int, int]],
        extra_ro_ranges: Sequence[Tuple[int, int]],
        extra_mem_blobs: Sequence[Tuple[int, bytes]],
        chunk_steps: int,
        parallel_chunks: bool,
        run_mba_pass: bool,
        compile_obj: bool,
        ret_vals: List[int],
        entry_arg_count: int,
        trace_complete: bool = True,
        trace_error: str = "",
        resolve_taken_vip: Optional[Any] = None,
        guard_vm_jcc: bool = False,
        guard_bail_ret: int = -1,
        bail_marker_call: bool = False,
        strict_jcc_guards: bool = False,
        jcc_bail_ret: int = 0,
        discovered_callees: Optional[Dict[int, str]] = None,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        resolve_cond_on_seed: Optional[Callable[[str, str, int], Optional[bool]]] = None,
        seeds_used: Optional[Sequence[TestVector]] = None,
        stopped_at_stop_vas: Optional[Sequence[int]] = None,
        chunk_workers_cap: int = 8,
        defer_z3_passes: bool = False,
    ) -> ConcolicLiftResult:
        """
        Hierarchical 2-level chunked concolic lifting for large commercial VM traces
        (e.g. 22k VMP3 instructions or 120k Themida instructions):
          1. Split into ~`chunk_steps` slices, emit each as `@chunk_k`, optimize in parallel.
          2. If >8 chunks, tree-merge groups of 5 into `@group_g` and optimize in parallel.
          3. Stitch into `@<func_name>` owning `%stack` & `%vm_scratch_*`, then run full
             `optimize_ir_fixpoint` so stack/scratch SROA + constant folding + GAMBA collapse
             the entire virtualized function!
        """
        base_lifter = CFGLifter(self.image, abi=self.abi, external_calls=self.external_calls,
                                entry_arg_count=entry_arg_count)
        entry_sp = steps[0].sp
        valid_sps = [st.sp for st in steps if DEFAULT_STACK_BASE <= st.sp <= entry_sp]
        min_sp = min(valid_sps) if valid_sps else entry_sp
        slices = [steps[i : i + chunk_steps] for i in range(0, len(steps), chunk_steps)]
        num_chunks = len(slices)

        # Build template emitter to get canonical stack size, scratch names, and initial bytes
        tmpl = _ConcolicTraceEmitter(
            base_lifter,
            func_name=func_name,
            entry_va=entry_va,
            root=None,
            all_nodes=[],
            entry_sp=entry_sp,
            min_sp=min_sp,
            vm_scratch_ranges=scratch_ranges,
        )
        scratch_va_ranges = tmpl.scratch_va_ranges
        scratch_param_names = [sname for _, _, sname, _ in tmpl.scratch_regions]

        raw_chunks: List[Tuple[str, str]] = []
        all_unsupported: List[str] = []
        all_unsupported_records: List[Dict[str, str]] = []
        total_unguarded_jccs = 0
        all_unguarded_vas: List[int] = []
        total_jcc_guards = 0
        all_jcc_guard_branches: List[Tuple[int, int]] = []
        chunk_ret_ty = "i1" if strict_jcc_guards else "void"
        gid_cursor = 1
        for idx, sl in enumerate(slices):
            cname = f"chunk_{idx}"
            em = _ConcolicTraceEmitter(
                base_lifter,
                func_name=cname,
                entry_va=entry_va,
                root=None,
                all_nodes=[],
                entry_sp=entry_sp,
                min_sp=min_sp,
                vm_scratch_ranges=scratch_ranges,
                strict_jcc_guards=strict_jcc_guards,
                guard_bail_ret=jcc_bail_ret,
                bail_marker_call=bail_marker_call,
                emit_ind_jmp_anchors=guard_vm_jcc,
                callee_summaries=callee_summaries,
            )
            cll = em.emit_chunk_module(cname, sl, is_last_chunk=(idx == num_chunks - 1), gid_base=gid_cursor)
            gid_cursor += len(sl) + 1
            raw_chunks.append((cname, cll))
            all_unsupported.extend(em.unsupported)
            all_unsupported_records.extend(em.unsupported_records)
            total_unguarded_jccs += em.unguarded_jccs
            all_unguarded_vas.extend(em.unguarded_jcc_vas)
            total_jcc_guards += em.jcc_guards_emitted
            all_jcc_guard_branches.extend(em.jcc_guard_branches)

        # Stage 1: Optimize every chunk independently (optionally parallel + cached)
        if self._image_fp is None:
            self._image_fp = _image_content_fingerprint(self.image)
        img_fp = self._image_fp

        def _opt_pair(pair: Tuple[str, str]) -> Tuple[str, str]:
            cname, cll = pair
            return cname, _optimize_one_chunk(
                cll, self.image, extra_ro_ranges, extra_mem_blobs, scratch_va_ranges, image_fp=img_fp
            )

        if parallel_chunks and num_chunks > 1:
            with ThreadPoolExecutor(max_workers=min(max(1, chunk_workers_cap), num_chunks)) as ex:
                opt_chunks = list(ex.map(_opt_pair, raw_chunks))
        else:
            opt_chunks = [_opt_pair(p) for p in raw_chunks]

        def _stitch_group(group_name: str, child_pairs: Sequence[Tuple[str, str]]) -> Tuple[str, str]:
            decls: Dict[str, str] = {}
            globs: Dict[str, str] = {}
            bodies: List[str] = []
            for cname, cll in child_pairs:
                d, g, b = _extract_optimized_chunk_parts(cll, cname, ret_ty=chunk_ret_ty)
                decls.update(d)
                globs.update(g)
                bodies.append(b)
            params_def = ["ptr noalias %st_regs", "ptr noalias %st_flags", "ptr noalias %st_xmms", "ptr %stack"]
            params_call = ["ptr %st_regs", "ptr %st_flags", "ptr %st_xmms", "ptr %stack"]
            for sname in scratch_param_names:
                params_def.append(f"ptr {sname}")
                params_call.append(f"ptr {sname}")
            hdr = [
                f'; ModuleID = "artex_chunk_group:{group_name}"',
                'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
                'target triple = "x86_64-pc-windows-msvc"' if self.abi == "win64" else 'target triple = "x86_64-unknown-linux-gnu"',
                "",
            ]
            hdr.extend(sorted(decls.values()))
            hdr.extend(sorted(globs.values()))
            hdr.append("")
            hdr.extend(bodies)
            hdr.append("")
            hdr.append(f"define {chunk_ret_ty} @{group_name}({', '.join(params_def)}) {{")
            hdr.append("entry:")
            if strict_jcc_guards:
                for ci, (cname, _) in enumerate(child_pairs):
                    hdr.append(f"  %cb_{ci} = call i1 @{cname}({', '.join(params_call)})")
                    hdr.append(f"  br i1 %cb_{ci}, label %grp_bail, label %grp_after_{ci}")
                    hdr.append(f"grp_after_{ci}:")
                hdr.append("  ret i1 false")
                hdr.append("grp_bail:")
                hdr.append("  ret i1 true")
            else:
                for cname, _ in child_pairs:
                    hdr.append(f"  call void @{cname}({', '.join(params_call)})")
                hdr.append("  ret void")
            hdr.append("}")
            g_raw = "\n".join(hdr) + "\n"
            g_opt = _optimize_one_chunk(g_raw, self.image, extra_ro_ranges, extra_mem_blobs, scratch_va_ranges)
            return group_name, g_opt

        # Stage 2: Optional intermediate tree merge if > 8 chunks
        top_children = opt_chunks
        if len(top_children) > 8:
            group_size = 5
            groups_in = [
                (f"cgrp_{g}", top_children[g * group_size : (g + 1) * group_size])
                for g in range((len(top_children) + group_size - 1) // group_size)
            ]
            if parallel_chunks and len(groups_in) > 1:
                with ThreadPoolExecutor(max_workers=min(max(1, min(6, chunk_workers_cap)), len(groups_in))) as ex:
                    top_children = list(ex.map(lambda gp: _stitch_group(gp[0], gp[1]), groups_in))
            else:
                top_children = [_stitch_group(gn, ch) for gn, ch in groups_in]

        # Stage 3: Stitch into top-level `@<func_name>` owning `%stack` & `%vm_scratch_*`
        all_decls: Dict[str, str] = {}
        all_globs: Dict[str, str] = {}
        all_bodies: List[str] = []
        for cname, cll in top_children:
            d, g, b = _extract_optimized_chunk_parts(cll, cname, ret_ty=chunk_ret_ty)
            all_decls.update(d)
            all_globs.update(g)
            all_bodies.append(b)

        arg_regs = tmpl._abi_arg_regs()
        params_sig = tmpl._entry_signature()
        main_lines = [
            f"define i64 @{func_name}({params_sig}) {{",
            "entry:",
            "  %st_regs = alloca [16 x i64], align 16",
            "  %st_flags = alloca [5 x i8], align 8",
            "  %st_xmms = alloca [16 x i128], align 16",
            f"  %stack = alloca [{tmpl.stack_size} x i8], align 64",
        ]
        # Zero-initialize state arrays
        all_decls["llvm.memset.p0.i64"] = "declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)"
        main_lines.append("  call void @llvm.memset.p0.i64(ptr align 16 %st_regs, i8 0, i64 128, i1 false)")
        main_lines.append("  call void @llvm.memset.p0.i64(ptr align 8 %st_flags, i8 0, i64 5, i1 false)")
        main_lines.append("  call void @llvm.memset.p0.i64(ptr align 16 %st_xmms, i8 0, i64 256, i1 false)")
        main_lines.append(f"  call void @llvm.memset.p0.i64(ptr align 64 %stack, i8 0, i64 {tmpl.stack_size}, i1 false)")

        # Initialize RSP pointer + return sentinel slot on %stack
        rsp_idx = ALL_GPRS.index("rsp")
        main_lines.append(f"  %rsp_ptr0 = getelementptr inbounds [{tmpl.stack_size} x i8], ptr %stack, i64 0, i64 {tmpl.stack_init_off}")
        main_lines.append(f"  store i64 {DEFAULT_RET_SENTINEL}, ptr %rsp_ptr0")
        main_lines.extend(tmpl._entry_stack_stores())
        main_lines.append("  %rsp_i64_0 = ptrtoint ptr %rsp_ptr0 to i64")
        main_lines.append(f"  %rsp_slot = getelementptr inbounds i64, ptr %st_regs, i64 {rsp_idx}")
        main_lines.append("  store i64 %rsp_i64_0, ptr %rsp_slot, align 8")

        # Seed ABI argument registers
        for r in arg_regs:
            ridx = ALL_GPRS.index(r)
            main_lines.append(f"  %arg_slot_{r} = getelementptr inbounds i64, ptr %st_regs, i64 {ridx}")
            main_lines.append(f"  store i64 %arg_{r}, ptr %arg_slot_{r}, align 8")

        # Allocate & initialize promoted `%vm_scratch_*` buffers from initial PE bytes
        scratch_init_map: Dict[str, bytes] = {}
        if tmpl.scratch_regions:
            all_decls["llvm.memcpy.p0.p0.i64"] = (
                "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)"
            )
            for lo, hi, sname, init_b in tmpl.scratch_regions:
                sz = hi - lo
                gname = f"@__vm_scratch_init_{lo:x}"
                scratch_init_map[gname] = init_b
                esc = _LLVMEmitter._escape_llvm_bytes(init_b)
                all_globs[gname] = f'{gname} = private unnamed_addr constant [{sz} x i8] c"{esc}", align 16'
                main_lines.append(f"  {sname} = alloca [{sz} x i8], align 16")
                main_lines.append(
                    f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {sname}, ptr align 16 {gname}, i64 {sz}, i1 false)"
                )

        # Call each top-level chunk/group sequentially
        call_args = ["ptr %st_regs", "ptr %st_flags", "ptr %st_xmms", "ptr %stack"] + [
            f"ptr {sn}" for sn in scratch_param_names
        ]
        call_args_s = ", ".join(call_args)
        if strict_jcc_guards:
            for ci, (cname, _) in enumerate(top_children):
                main_lines.append(f"  %tb_{ci} = call i1 @{cname}({call_args_s})")
                main_lines.append(f"  br i1 %tb_{ci}, label %chunk_bail_ret, label %top_after_{ci}")
                main_lines.append(f"top_after_{ci}:")
        else:
            for cname, _ in top_children:
                main_lines.append(f"  call void @{cname}({call_args_s})")

        # Keep promoted `%vm_scratch_*` allocas alive through Phase 1/2a so Clang never
        # dead-store-eliminates them before later chunks uncover indirect scratch addresses.
        # `optimize_ir_fixpoint` strips `@__artex_keep_scratch` right before final `-O3` SROA!
        if scratch_param_names:
            all_decls["__artex_keep_scratch"] = "declare void @__artex_keep_scratch(...)"
            keep_args = ", ".join(f"ptr {sn}" for sn in scratch_param_names)
            main_lines.append(f"  call void (...) @__artex_keep_scratch({keep_args})")

        # Return final RAX (slot 0) ONLY if the trace completed cleanly;
        # K01: truncated/faulted traces emit an explicit `@__artex_vm_bail` instead of faking a valid return!
        if trace_complete:
            main_lines.append("  %ret_val = load i64, ptr %st_regs, align 8")
            main_lines.append("  ret i64 %ret_val")
        else:
            all_decls["__artex_vm_bail"] = "declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)"
            last_va = steps[-1].va if steps else 0
            last_nxt = steps[-1].next_va if steps else 0
            main_lines.append(f"  %ret_trunc = call i64 @__artex_vm_bail(i32 -2, i64 {last_va}, i64 {last_nxt})")
            main_lines.append("  ret i64 %ret_trunc")
        if strict_jcc_guards:
            main_lines.append("chunk_bail_ret:")
            main_lines.append("  %bail_rv = load i64, ptr %st_regs, align 8")
            main_lines.append("  ret i64 %bail_rv")
        main_lines.append("}")

        stitched_hdr = [
            f'; ModuleID = "artex_chunked_concolic:{func_name}"',
            'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
            'target triple = "x86_64-pc-windows-msvc"' if self.abi == "win64" else 'target triple = "x86_64-unknown-linux-gnu"',
            "",
        ]
        stitched_hdr.extend(sorted(all_decls.values()))
        stitched_hdr.extend(sorted(all_globs.values()))
        stitched_hdr.append("")
        stitched_hdr.extend(all_bodies)
        stitched_hdr.append("")
        stitched_ll = "\n".join(stitched_hdr + main_lines) + "\n"

        fp_res = optimize_ir_fixpoint(
            stitched_ll,
            image=self.image,
            extra_ro_ranges=extra_ro_ranges,
            extra_mem_blobs=extra_mem_blobs,
            scratch_va_ranges=scratch_va_ranges,
            scratch_init_map=scratch_init_map,
            run_mba=(run_mba_pass and not defer_z3_passes),
            max_rounds=64,
            opt_timeout_s=120,
            resolve_taken_vip=resolve_taken_vip,
            guard_vm_jcc=guard_vm_jcc,
            guard_bail_ret=guard_bail_ret,
            bail_marker_call=bail_marker_call,
            callee_summaries=callee_summaries,
            resolve_cond_on_seed=resolve_cond_on_seed,
        )
        opt_ll = fp_res.opt_ll
        if (not defer_z3_passes) and bail_marker_call and "@__artex_vm_bail(" in opt_ll:
            opt_ll, _n_pruned_c = prune_unsat_bails_z3(opt_ll, func_name, opt_timeout_s=120, z3_timeout_ms=1500)
            if _n_pruned_c > 0:
                fp_res.opt_ll = opt_ll
                fp_res.opt_insns = count_ir_instructions(opt_ll)
        obj_bytes = compile_ll_to_coff_obj(opt_ll) if compile_obj else None
        uniq_vas = len({st.va for st in steps})
        surviving_unroll = _count_surviving_unroll_guards(
            opt_ll,
            fp_res.vm_jcc_branches if guard_vm_jcc else (),
            guard_bail_ret,
            bail_marker_call,
            jcc_guard_branches=all_jcc_guard_branches if strict_jcc_guards else (),
        )
        eff_vm_r = self.vm_ranges or [
            (lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"
        ]
        clean_rep = analyze_ir_cleanliness(
            opt_ll, vm_ranges=eff_vm_r, uncovered_guards=len(surviving_unroll), callee_summaries=callee_summaries
        )
        return ConcolicLiftResult(
            func_name=func_name,
            mode="concolic_chunked",
            entry_va=entry_va,
            steps_lifted=len(steps),
            unique_vas=uniq_vas,
            branches_split=0,
            unsupported_insns=all_unsupported,
            raw_ll=stitched_ll,
            opt_ll=opt_ll,
            fixpoint=fp_res,
            obj_bytes=obj_bytes,
            trace_ret_vals=ret_vals,
            chunks_used=num_chunks,
            auto_scratch_pages=sum((hi - lo) // 0x1000 for lo, hi in scratch_ranges),
            trace_complete=trace_complete,
            trace_error=trace_error,
            vm_jccs_guarded=fp_res.vm_jccs_guarded,
            vm_jcc_branches=list(fp_res.vm_jcc_branches),
            uncovered_bails=surviving_unroll,
            partial_guards=len(surviving_unroll),
            unguarded_jccs=total_unguarded_jccs,
            unguarded_jcc_vas=list(dict.fromkeys(all_unguarded_vas)),
            jcc_guards_emitted=total_jcc_guards,
            surviving_jcc_guards=len(surviving_unroll) if strict_jcc_guards else 0,
            discovered_callees=dict(discovered_callees or {}),
            callee_summaries=dict(callee_summaries or {}),
            cleanliness=clean_rep,
            seeds_used=list(seeds_used or ()),
            unsupported_records=all_unsupported_records,
            stopped_at_stop_vas=sorted(set(stopped_at_stop_vas or ())),
        )

    def lift_concolic_unroll(
        self,
        entry_va: int,
        seeds: Sequence[TestVector],
        func_name: Optional[str] = None,
        stop_vas: Optional[Iterable[int]] = None,
        strict_jcc_guards: bool = False,
        guard_bail_ret: int = 0,
        optimize: bool = True,
        run_mba_pass: bool = True,
        compile_obj: bool = False,
        max_steps: int = 250_000,
        chunk_steps: int = 4000,
        parallel_chunks: bool = True,
        auto_rwx_split: bool = True,
        fold_teb_peb: bool = True,
        guard_vm_jcc: bool = True,
        vm_jcc_bail_ret: int = -1,
        bail_marker_call: bool = False,
        stitch_vm_branches: bool = True,
        auto_outline_vm_exits: Optional[bool] = None,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        entry_arg_count: int = 0,
        skip_lift_on_incomplete: bool = False,
        chunk_workers_cap: int = 8,
        defer_z3_passes: bool = False,
    ) -> ConcolicLiftResult:
        """
        Mode 2 (`concolic_unroll` / `concolic_chunked` — Mergen-style):
        Traces concrete execution over 1+ `seeds`, merges them into a prefix-shared
        branching trace tree (or uses hierarchical parallel chunking for long linear
        commercial-VM traces > `chunk_steps`), splits RWX VM sections into written
        scratch allocas vs immutable bytecode, inlines internal VM handler calls/returns,
        direct-threaded jumps, rolling-key decryption, and `push; ret` / `ret-to-IAT`
        transfers, then collapses the entire VM via `optimize_ir_fixpoint` (with
        automatic known-bits `VM_JCC` table-select rewriting and sound VIP branch
        guards when `guard_vm_jcc=True`).
        """
        if not seeds:
            raise ValueError("lift_concolic_unroll requires at least one concrete TestVector seed")
        entry_arg_count = max(entry_arg_count, max(len(tv.args) for tv in seeds))
        if not func_name:
            func_name = f"devirt_{entry_va:x}"

        stop_set = set(stop_vas or ())
        eff_auto_outline = self.auto_outline_vm_exits if auto_outline_vm_exits is None else auto_outline_vm_exits
        traces: List[List[TraceStep]] = []
        ret_vals: List[int] = []
        trace_errors: List[str] = []
        all_written_pages: Set[int] = set()
        disc_callees: Dict[int, str] = {}
        auto_summaries: Dict[str, CalleeSummary] = {}
        seed0_ro_reads: Optional[Set[int]] = set() if guard_vm_jcc else None
        seed0_call_outcomes: List[Tuple[Any, ...]] = []
        stopped_stop_vas_hit: Set[int] = set()
        for idx_s, tv in enumerate(seeds):
            tv_mocks = {**self.mock_handlers, **tv.mock_overrides} if tv.mock_overrides else self.mock_handlers
            steps, _, wpages, rv, err = _trace_execution_steps(
                self.image,
                entry_va,
                tv,
                abi=self.abi,
                mock_handlers=tv_mocks,
                address_mocks=self.address_mocks,
                outline_vas=self.outline_vas,
                stop_vas=stop_set,
                max_steps=max_steps,
                ro_read_addrs=seed0_ro_reads if idx_s == 0 else None,
                auto_outline_vm_exits=eff_auto_outline,
                auto_outline_ret_mode=self.auto_outline_ret_mode,
                vm_ranges=self.vm_ranges,
                text_ranges=self.text_ranges,
                discovered_callees=disc_callees,
                auto_callee_summaries=auto_summaries,
                fixed_rdtsc=self.fixed_rdtsc,
                call_outcomes_out=seed0_call_outcomes if (idx_s == 0 and guard_vm_jcc) else None,
                stopped_at_stop_vas_out=stopped_stop_vas_hit if stop_set else None,
            )
            if not steps:
                raise RuntimeError(f"Empty trace for seed {tv.name!r}: {err}")
            traces.append(steps)
            ret_vals.append(rv)
            if err:
                trace_errors.append(f"{tv.name}: {err}")
            all_written_pages.update(wpages)

        eff_summaries: Dict[str, CalleeSummary] = {
            **auto_summaries,
            **self.callee_summaries,
            **(callee_summaries or {}),
        }
        trace_error = "; ".join(trace_errors)
        trace_complete = (len(trace_errors) == 0)
        if skip_lift_on_incomplete and not trace_complete:
            # Fast-fail for speculative Phase-2 auto-discovered seeds that hit step limits
            # or faulted: avoid wasting tens of seconds chunk-lifting & Clang -O3'ing a
            # truncated trace that the caller immediately discards!
            return ConcolicLiftResult(
                func_name=func_name,
                mode="concolic_unroll",
                entry_va=entry_va,
                steps_lifted=sum(len(tr) for tr in traces),
                unique_vas=len({st.va for tr in traces for st in tr}),
                branches_split=0,
                unsupported_insns=[],
                raw_ll="",
                opt_ll="",
                trace_ret_vals=ret_vals,
                trace_complete=False,
                trace_error=trace_error,
                seeds_used=list(seeds),
            )

        def _resolve_taken_vip(pair: Tuple[int, int]) -> Optional[int]:
            if not seed0_ro_reads:
                return None
            va_t, va_f = pair
            # Prefer exact address match FIRST before +/-4 neighbor fuzz (prevents
            # CRC32 memory-protection scan reads from inverting VM_JCC polarity!)
            ex_t = va_t in seed0_ro_reads
            ex_f = va_f in seed0_ro_reads
            if ex_t != ex_f:
                return va_t if ex_t else va_f
            # Check both forward (+1,+2,+4) and backwards-walking VMP 3.6+ VIP (-1,-2,-4) offsets
            hit_t = ex_t or any((va_t + d) in seed0_ro_reads for d in (-1, 1, -2, 2, -4, 4))
            hit_f = ex_f or any((va_f + d) in seed0_ro_reads for d in (-1, 1, -2, 2, -4, 4))
            if hit_t and not hit_f:
                return va_t
            if hit_f and not hit_t:
                return va_f
            return None

        extra_mem_blobs = (
            list(build_synthetic_teb_peb_blobs(True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, self.image.image_base))
            + [(DEFAULT_RET_SENTINEL, b"\x90" * 16)]
            if fold_teb_peb
            else []
        )

        def _resolve_cond_on_seed0(cur_ll_s: str, cond_ssa: str, _line_idx: int) -> Optional[bool]:
            return eval_ssa_bool_on_seed(
                cur_ll_s,
                func_name,
                cond_ssa,
                seeds[0],
                image=self.image,
                abi=self.abi,
                call_outcomes=seed0_call_outcomes,
                extra_mem_blobs=extra_mem_blobs,
            )

        if auto_rwx_split:
            scratch_ranges, extra_ro_ranges = _split_rwx_ranges(
                self.image, all_written_pages, self.vm_scratch_ranges
            )
        else:
            scratch_ranges = _merge_ranges(self.vm_scratch_ranges)
            extra_ro_ranges = []

        # Build a prefix-shared branching trace tree from all traces
        nid = 0
        all_nodes: List[_TraceNode] = []

        def new_node(st: TraceStep) -> _TraceNode:
            nonlocal nid
            nid += 1
            nd = _TraceNode(nid, st)
            all_nodes.append(nd)
            return nd

        def build_chain(step_list: Sequence[TraceStep]) -> Optional[_TraceNode]:
            if not step_list:
                return None
            head = new_node(step_list[0])
            prev = head
            for st in step_list[1:]:
                nxt = new_node(st)
                prev.next_node = nxt
                prev = nxt
            return head

        root = build_chain(traces[0])
        assert root is not None
        branches_split = 0
        traces_fully_merged = 1
        traces_partially_merged = 0
        traces_dropped_va_mismatch = 0
        merge_warnings: List[str] = []

        for ti, extra_steps in enumerate(traces[1:], start=1):
            cur: Optional[_TraceNode] = root
            idx = 0
            merged_split = False
            va_mismatch = False
            while cur is not None and idx < len(extra_steps):
                st = extra_steps[idx]
                if cur.step.va != st.va:
                    va_mismatch = True
                    traces_dropped_va_mismatch += 1
                    merge_warnings.append(
                        f"concolic_unroll: trace #{ti} ({seeds[ti].name!r}) dropped on VA mismatch "
                        f"at step {idx} (got 0x{st.va:x}, expected 0x{cur.step.va:x})"
                    )
                    break
                if cur.step.jcc_taken is not None and st.jcc_taken is not None:
                    if cur.taken_node is not None and cur.not_taken_node is not None:
                        cur = cur.taken_node if st.jcc_taken else cur.not_taken_node
                        idx += 1
                        continue
                    if cur.step.jcc_taken != st.jcc_taken:
                        existing_child = cur.next_node
                        new_child = build_chain(extra_steps[idx + 1 :])
                        cur.next_node = None
                        if cur.step.jcc_taken:
                            cur.taken_node = existing_child
                            cur.not_taken_node = new_child
                        else:
                            cur.not_taken_node = existing_child
                            cur.taken_node = new_child
                        branches_split += 1
                        merged_split = True
                        traces_fully_merged += 1
                        break
                cur = cur.next_node
                idx += 1
            if not merged_split and not va_mismatch:
                if cur is None and idx == len(extra_steps):
                    traces_fully_merged += 1
                else:
                    traces_partially_merged += 1
                    merge_warnings.append(
                        f"concolic_unroll: trace #{ti} ({seeds[ti].name!r}) partially merged "
                        f"({idx}/{len(extra_steps)} steps)"
                    )

        # When 2+ seeds diverged across a branchless VM_JCC (no native x86 Jcc split),
        # automatically delegate to sound IR-level multi-branch stitching!
        if (
            optimize
            and stitch_vm_branches
            and not bail_marker_call
            and len(seeds) >= 2
            and branches_split == 0
            and (guard_vm_jcc or strict_jcc_guards)
        ):
            return self.lift_concolic_multi_branch(
                entry_va=entry_va,
                seeds=seeds,
                func_name=func_name,
                stop_vas=stop_vas,
                strict_jcc_guards=strict_jcc_guards,
                guard_vm_jcc=guard_vm_jcc,
                auto_discover_branches=False,
                vm_jcc_bail_ret=vm_jcc_bail_ret if guard_vm_jcc else guard_bail_ret,
                optimize=optimize,
                run_mba_pass=run_mba_pass,
                compile_obj=compile_obj,
                max_steps=max_steps,
                chunk_steps=chunk_steps,
                parallel_chunks=parallel_chunks,
                auto_rwx_split=auto_rwx_split,
                fold_teb_peb=fold_teb_peb,
                auto_outline_vm_exits=eff_auto_outline,
                callee_summaries=eff_summaries,
            )

        # Automatically switch to hierarchical parallel chunked lifting for large linear traces!
        # Supports BOTH `strict_jcc_guards=True` and `False` with identical soundness guarantees (K06).
        if optimize and branches_split == 0 and len(traces[0]) > chunk_steps:
            return self._lift_chunked_linear(
                entry_va=entry_va,
                steps=traces[0],
                entry_arg_count=entry_arg_count,
                func_name=func_name,
                scratch_ranges=scratch_ranges,
                extra_ro_ranges=extra_ro_ranges,
                extra_mem_blobs=extra_mem_blobs,
                chunk_steps=chunk_steps,
                parallel_chunks=parallel_chunks,
                run_mba_pass=run_mba_pass,
                compile_obj=compile_obj,
                ret_vals=ret_vals,
                trace_complete=trace_complete,
                trace_error=trace_error,
                resolve_taken_vip=_resolve_taken_vip if guard_vm_jcc else None,
                guard_vm_jcc=guard_vm_jcc,
                guard_bail_ret=vm_jcc_bail_ret,
                bail_marker_call=bail_marker_call,
                strict_jcc_guards=strict_jcc_guards,
                jcc_bail_ret=guard_bail_ret,
                discovered_callees=disc_callees,
                callee_summaries=eff_summaries,
                resolve_cond_on_seed=_resolve_cond_on_seed0 if guard_vm_jcc else None,
                seeds_used=list(seeds),
                stopped_at_stop_vas=sorted(stopped_stop_vas_hit),
                chunk_workers_cap=chunk_workers_cap,
                defer_z3_passes=defer_z3_passes,
            )

        base_lifter = CFGLifter(self.image, abi=self.abi, external_calls=self.external_calls,
                                entry_arg_count=entry_arg_count)
        entry_sp0 = traces[0][0].sp
        valid_sps0 = [nd.step.sp for nd in all_nodes if DEFAULT_STACK_BASE <= nd.step.sp <= entry_sp0]
        min_sp = min(valid_sps0) if valid_sps0 else entry_sp0
        em = _ConcolicTraceEmitter(
            base_lifter,
            func_name=func_name,
            entry_va=entry_va,
            root=root,
            all_nodes=all_nodes,
            entry_sp=traces[0][0].sp,
            min_sp=min_sp,
            vm_scratch_ranges=scratch_ranges,
            strict_jcc_guards=strict_jcc_guards,
            guard_bail_ret=guard_bail_ret,
            bail_marker_call=bail_marker_call,
            emit_ind_jmp_anchors=(guard_vm_jcc and branches_split == 0),
            callee_summaries=eff_summaries,
            stop_vas=stop_set,
            trace_complete=trace_complete,
        )
        raw_ll = em.emit_trace_module()

        fp_res: Optional[FixpointResult] = None
        if optimize:
            sc_init_map = {f"@rodata_{lo:x}": init_b for lo, _hi, _sn, init_b in em.scratch_regions}
            fp_res = optimize_ir_fixpoint(
                raw_ll,
                image=self.image,
                extra_ro_ranges=extra_ro_ranges,
                extra_mem_blobs=extra_mem_blobs,
                scratch_va_ranges=em.scratch_va_ranges,
                scratch_init_map=sc_init_map,
                run_mba=(run_mba_pass and not defer_z3_passes),
                resolve_taken_vip=_resolve_taken_vip if (guard_vm_jcc and branches_split == 0) else None,
                guard_vm_jcc=(guard_vm_jcc and branches_split == 0),
                guard_bail_ret=vm_jcc_bail_ret,
                bail_marker_call=bail_marker_call,
                callee_summaries=eff_summaries,
                resolve_cond_on_seed=_resolve_cond_on_seed0 if (guard_vm_jcc and branches_split == 0) else None,
            )
            opt_ll = fp_res.opt_ll
            if (not defer_z3_passes) and bail_marker_call and "@__artex_vm_bail(" in opt_ll:
                opt_ll, _n_pruned_u = prune_unsat_bails_z3(opt_ll, func_name, opt_timeout_s=120, z3_timeout_ms=1500)
                if _n_pruned_u > 0:
                    fp_res.opt_ll = opt_ll
                    fp_res.opt_insns = count_ir_instructions(opt_ll)
        else:
            opt_ll = raw_ll

        obj_bytes = compile_ll_to_coff_obj(opt_ll) if compile_obj else None
        uniq_vas = len({nd.step.va for nd in all_nodes})
        surviving_unroll = _count_surviving_unroll_guards(
            opt_ll,
            fp_res.vm_jcc_branches if (fp_res and guard_vm_jcc and branches_split == 0) else (),
            vm_jcc_bail_ret,
            bail_marker_call,
            jcc_guard_branches=em.jcc_guard_branches if strict_jcc_guards else (),
        )
        eff_vm_r = self.vm_ranges or [
            (lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"
        ]
        clean_rep = analyze_ir_cleanliness(
            opt_ll, vm_ranges=eff_vm_r, uncovered_guards=len(surviving_unroll), callee_summaries=eff_summaries
        )
        return ConcolicLiftResult(
            func_name=func_name,
            mode="concolic_unroll",
            entry_va=entry_va,
            steps_lifted=len(all_nodes),
            unique_vas=uniq_vas,
            branches_split=branches_split,
            unsupported_insns=em.unsupported,
            raw_ll=raw_ll,
            opt_ll=opt_ll,
            fixpoint=fp_res,
            obj_bytes=obj_bytes,
            trace_ret_vals=ret_vals,
            chunks_used=1,
            auto_scratch_pages=sum((hi - lo) // 0x1000 for lo, hi in scratch_ranges),
            trace_complete=trace_complete,
            trace_error=trace_error,
            vm_jccs_guarded=fp_res.vm_jccs_guarded if fp_res else 0,
            vm_jcc_branches=list(fp_res.vm_jcc_branches) if fp_res else [],
            uncovered_bails=surviving_unroll,
            partial_guards=len(surviving_unroll),
            unguarded_jccs=em.unguarded_jccs,
            unguarded_jcc_vas=list(dict.fromkeys(em.unguarded_jcc_vas)),
            jcc_guards_emitted=em.jcc_guards_emitted,
            surviving_jcc_guards=len(surviving_unroll) if strict_jcc_guards else 0,
            discovered_callees=disc_callees,
            callee_summaries=eff_summaries,
            cleanliness=clean_rep,
            seeds_used=list(seeds),
            traces_fully_merged=traces_fully_merged,
            traces_partially_merged=traces_partially_merged,
            traces_dropped_va_mismatch=traces_dropped_va_mismatch,
            merge_warnings=merge_warnings,
            unsupported_records=list(em.unsupported_records),
            stopped_at_stop_vas=sorted(stopped_stop_vas_hit),
        )

    def lift_concolic_multi_branch(
        self,
        entry_va: int,
        seeds: Sequence[TestVector],
        func_name: Optional[str] = None,
        stop_vas: Optional[Iterable[int]] = None,
        strict_jcc_guards: bool = False,
        guard_vm_jcc: bool = True,
        auto_discover_branches: bool = True,
        max_branches: int = 12,
        vm_jcc_bail_ret: int = -1,
        optimize: bool = True,
        run_mba_pass: bool = True,
        compile_obj: bool = False,
        max_steps: int = 250_000,
        chunk_steps: int = 4000,
        parallel_chunks: bool = True,
        auto_rwx_split: bool = True,
        fold_teb_peb: bool = True,
        z3_timeout_ms: int = 2500,
        opt_timeout_s: int = 120,
        auto_outline_vm_exits: Optional[bool] = None,
        allow_api_return_flipping: bool = True,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        lower_uncovered_bails: bool = False,
        parallel_seeds: str = "auto",
    ) -> ConcolicLiftResult:
        """
        Mode 3 (`concolic_multi_branch` — Level-3 Multi-Branch VM_JCC / Jcc CFG Stitching):
        Recovers the COMPLETE multi-branch CFG of a virtualized function (handling
        both branchless VMP 3.x/3.6+ `VM_JCC`s and native `Jcc`s):
          1. Lifts `seeds[0]` with cold `@__artex_vm_bail(gid, taken_vip, untaken_vip)`
             guard markers so `-O3` collapses 100K+ VM steps down to minimal IR while
             preserving every uncovered branch guard.
          2. Lifts and stitches all additional user-provided `seeds[1:]` using:
               - Strategy 1 (`tree_splice`): lockstep prefix-aligned CFG splicing
                 (100% sound even with external calls / caller-memory stores before a branch).
               - Strategy 2 (`pure_cascade`): verified-pure `{ i1, i64 }` guarded-path
                 cascade + `clang -O3` GVN/JumpThreading merge.
          3. When `auto_discover_branches=True`, iteratively inspects surviving
             `@__artex_vm_bail` blocks, solves each negated guard path condition via Z3
             directly over the clean collapsed IR (`solve_counterexample_seed_z3`),
             synthesizes fresh concrete `TestVector` seeds, lifts them, and stitches
             every reachable branch until ZERO bail blocks remain (or `max_branches`).
          4. Lowers any remaining uncovered bail markers to `vm_jcc_bail_ret`, runs
             optional GAMBA MBA cleanup + `-O3`, and compiles to standalone COFF `.obj`.
        """
        if not seeds:
            raise ValueError("lift_concolic_multi_branch requires at least one concrete TestVector seed")
        if not func_name:
            func_name = f"devirt_{entry_va:x}"

        entry_arg_count = max(len(tv.args) for tv in seeds)

        def _lift_single_guarded(
            tv: TestVector,
            *,
            step_cap: Optional[int] = None,
            skip_on_incomplete: bool = False,
            chunk_workers_cap: int = 8,
            defer_z3_passes: bool = False,
        ) -> ConcolicLiftResult:
            return self.lift_concolic_unroll(
                entry_va=entry_va,
                seeds=[tv],
                entry_arg_count=entry_arg_count,
                func_name=func_name,
                stop_vas=stop_vas,
                strict_jcc_guards=strict_jcc_guards,
                guard_bail_ret=vm_jcc_bail_ret,
                optimize=optimize,
                run_mba_pass=run_mba_pass,
                compile_obj=False,
                max_steps=(step_cap if step_cap is not None else max_steps),
                chunk_steps=chunk_steps,
                parallel_chunks=parallel_chunks,
                auto_rwx_split=auto_rwx_split,
                fold_teb_peb=fold_teb_peb,
                guard_vm_jcc=guard_vm_jcc,
                vm_jcc_bail_ret=vm_jcc_bail_ret,
                bail_marker_call=True,
                stitch_vm_branches=False,
                auto_outline_vm_exits=auto_outline_vm_exits,
                callee_summaries=callee_summaries,
                skip_lift_on_incomplete=skip_on_incomplete,
                chunk_workers_cap=chunk_workers_cap,
                defer_z3_passes=defer_z3_passes,
            )

        # Phase 1: Lift all user-supplied seeds up to `max_branches`.
        # Prefer `ProcessPoolExecutor` when mocks/config are picklable (eliminates
        # Python GIL contention and lets each worker run isolated Z3 passes in parallel!),
        # and transparently fall back to `ThreadPoolExecutor` (backed by `_CHUNK_OPT_CACHE`,
        # deferring Z3 to the main thread) when unpicklable lambda mocks are supplied.
        phase1_seeds = list(seeds[: max(1, max_branches)])
        if parallel_chunks and len(phase1_seeds) >= 2 and parallel_seeds != "off":
            n_seed_workers = min(4, len(phase1_seeds))
            per_seed_chunk_cap = max(2, 8 // n_seed_workers)
            mp_used = False
            if parallel_seeds in ("auto", "process"):
                mp_cfg = {
                    "image": self.image,
                    "abi": self.abi,
                    "mock_handlers": self.mock_handlers,
                    "address_mocks": self.address_mocks,
                    "external_calls": self.external_calls,
                    "outline_vas": list(self.outline_vas),
                    "vm_scratch_ranges": list(self.vm_scratch_ranges),
                    "auto_outline_vm_exits": self.auto_outline_vm_exits,
                    "auto_outline_ret_mode": self.auto_outline_ret_mode,
                    "vm_ranges": self.vm_ranges,
                    "text_ranges": self.text_ranges,
                    "callee_summaries": self.callee_summaries,
                    "fixed_rdtsc": self.fixed_rdtsc,
                    "lift_kwargs": {
                        "entry_va": entry_va,
                        "entry_arg_count": entry_arg_count,
                        "func_name": func_name,
                        "stop_vas": list(stop_vas) if stop_vas is not None else None,
                        "strict_jcc_guards": strict_jcc_guards,
                        "guard_bail_ret": vm_jcc_bail_ret,
                        "optimize": optimize,
                        "run_mba_pass": run_mba_pass,
                        "compile_obj": False,
                        "max_steps": max_steps,
                        "chunk_steps": chunk_steps,
                        "parallel_chunks": parallel_chunks,
                        "auto_rwx_split": auto_rwx_split,
                        "fold_teb_peb": fold_teb_peb,
                        "guard_vm_jcc": guard_vm_jcc,
                        "vm_jcc_bail_ret": vm_jcc_bail_ret,
                        "bail_marker_call": True,
                        "stitch_vm_branches": False,
                        "auto_outline_vm_exits": auto_outline_vm_exits,
                        "callee_summaries": callee_summaries,
                        "skip_lift_on_incomplete": False,
                        "chunk_workers_cap": per_seed_chunk_cap,
                        "defer_z3_passes": False,
                    },
                }
                try:
                    pickle.dumps((mp_cfg, phase1_seeds))
                    can_mp = True
                except Exception:
                    can_mp = False
                if can_mp:
                    try:
                        with ProcessPoolExecutor(max_workers=n_seed_workers) as ex_mp:
                            phase1_results = list(
                                ex_mp.map(_mp_lift_single_seed_worker, [(mp_cfg, tv_s) for tv_s in phase1_seeds])
                            )
                        mp_used = True
                    except Exception:
                        mp_used = False
            if not mp_used:
                with ThreadPoolExecutor(max_workers=n_seed_workers) as ex_seeds:
                    phase1_results = list(
                        ex_seeds.map(
                            lambda tv_s: _lift_single_guarded(
                                tv_s,
                                chunk_workers_cap=per_seed_chunk_cap,
                                defer_z3_passes=True,
                            ),
                            phase1_seeds,
                        )
                    )
            if optimize and not mp_used:
                for rk in phase1_results:
                    if not rk.opt_ll:
                        continue
                    cur_r_ll = rk.opt_ll
                    rk_sums = {
                        **self.callee_summaries,
                        **rk.callee_summaries,
                        **(callee_summaries or {}),
                    }
                    if run_mba_pass and count_ir_instructions(cur_r_ll) <= 3000:
                        for _ in range(2):
                            cur_r_ll, n_cl_r = coalesce_local_stack_loads_pass(cur_r_ll, callee_summaries=rk_sums)
                            if n_cl_r > 0:
                                cur_r_ll = run_llvm_opt(cur_r_ll, "-O3", timeout_s=opt_timeout_s)
                            cur_r_ll, n_mb_r = simplify_llvm_ir_mba_gamba(cur_r_ll, timeout_ms=1500)
                            cur_r_ll, n_ic_r = simplify_single_var_icmp_z3(cur_r_ll, timeout_ms=500)
                            n_mb_r += n_ic_r
                            if n_mb_r > 0:
                                cur_r_ll = run_llvm_opt(cur_r_ll, "-O3", timeout_s=opt_timeout_s)
                            n_ds_r = 0
                            if n_cl_r > 0 or n_mb_r > 0:
                                cur_r_ll, n_ds_r = eliminate_dead_local_alloca_stores(cur_r_ll, callee_summaries=rk_sums)
                                if n_ds_r > 0:
                                    cur_r_ll = run_llvm_opt(cur_r_ll, "-O3", timeout_s=opt_timeout_s)
                            if n_cl_r == 0 and n_mb_r == 0 and n_ds_r == 0:
                                break
                    if "@__artex_vm_bail(" in cur_r_ll:
                        cur_r_ll, _ = prune_unsat_bails_z3(
                            cur_r_ll, func_name, opt_timeout_s=opt_timeout_s, z3_timeout_ms=1500
                        )
                    rk.opt_ll = cur_r_ll
                    if rk.fixpoint is not None:
                        rk.fixpoint.opt_ll = cur_r_ll
                        rk.fixpoint.opt_insns = count_ir_instructions(cur_r_ll)
                    rk_bails = inspect_bail_sites(cur_r_ll, func_name)
                    rk.uncovered_bails = [(b.taken_vip, b.untaken_vip) for b in rk_bails]
                    rk.partial_guards = len(rk.uncovered_bails)
        else:
            phase1_results = [_lift_single_guarded(tv_s) for tv_s in phase1_seeds]

        res0 = phase1_results[0]
        tree_ll = res0.opt_ll
        raw_insns_sum = res0.fixpoint.raw_insns if res0.fixpoint else count_ir_instructions(res0.raw_ll)
        total_steps = res0.steps_lifted
        all_ret_vals = list(res0.trace_ret_vals)
        all_unsupported = list(res0.unsupported_insns)
        all_jcc_branches = list(res0.vm_jcc_branches)
        all_seeds_used: List[TestVector] = [phase1_seeds[0]]
        all_stopped_stop_vas: Set[int] = set(res0.stopped_at_stop_vas)
        total_unguarded_jccs = res0.unguarded_jccs
        all_unguarded_vas = list(res0.unguarded_jcc_vas)
        total_jcc_guards = res0.jcc_guards_emitted
        all_disc_callees: Dict[int, str] = dict(res0.discovered_callees)
        all_summaries: Dict[str, CalleeSummary] = {
            **self.callee_summaries,
            **res0.callee_summaries,
            **(callee_summaries or {}),
        }
        total_mba = res0.fixpoint.total_mba_rewrites if res0.fixpoint else 0
        total_folds = res0.fixpoint.total_load_folds if res0.fixpoint else 0
        total_rounds = res0.fixpoint.rounds if res0.fixpoint else 0
        paths_lifted = 1
        branches_stitched = 0
        auto_discovered = 0
        strategies_used: List[str] = []
        stitch_errors: List[str] = []
        if not res0.trace_complete and res0.trace_error:
            stitch_errors.append(res0.trace_error)

        def _bail_signature(ll_s: str) -> Tuple[Tuple[int, int, int, Tuple[str, ...]], ...]:
            bs = inspect_bail_sites(ll_s, func_name)
            return tuple(
                (b.guard_id, b.taken_vip, b.untaken_vip, tuple(str(c) for c in b.path_conds))
                for b in bs
            )

        # Track canonical single-path IRs already incorporated into `tree_ll` so redundant
        # extra seeds following an already-covered arm never trigger false `stitch refused`
        # errors (while genuinely divergent unguarded paths still fail closed!).
        seen_single_path_sigs: Set[str] = set()
        _sig0 = canonical_function_ir_signature(res0.opt_ll, func_name)
        if _sig0:
            seen_single_path_sigs.add(_sig0)

        # Phase 1b: Stitch the lifted user-supplied seeds in exact deterministic order
        step_id = 0
        for extra_tv, res_k in zip(phase1_seeds[1:], phase1_results[1:]):
            all_seeds_used.append(extra_tv)
            all_stopped_stop_vas.update(res_k.stopped_at_stop_vas)
            paths_lifted += 1
            total_steps += res_k.steps_lifted
            raw_insns_sum += res_k.fixpoint.raw_insns if res_k.fixpoint else count_ir_instructions(res_k.raw_ll)
            all_ret_vals.extend(res_k.trace_ret_vals)
            all_unsupported.extend(res_k.unsupported_insns)
            all_jcc_branches.extend(res_k.vm_jcc_branches)
            total_unguarded_jccs += res_k.unguarded_jccs
            all_unguarded_vas.extend(res_k.unguarded_jcc_vas)
            total_jcc_guards += res_k.jcc_guards_emitted
            all_disc_callees.update(res_k.discovered_callees)
            all_summaries.update(res_k.callee_summaries)
            if res_k.fixpoint:
                total_mba += res_k.fixpoint.total_mba_rewrites
                total_folds += res_k.fixpoint.total_load_folds
                total_rounds += res_k.fixpoint.rounds
            if not res_k.trace_complete:
                stitch_errors.append(res_k.trace_error)
                continue
            sig_k = canonical_function_ir_signature(res_k.opt_ll, func_name)
            if sig_k and sig_k in seen_single_path_sigs:
                continue
            if sig_k:
                seen_single_path_sigs.add(sig_k)
            step_id += 1
            merged, strat = stitch_two_guarded_paths(
                tree_ll, res_k.opt_ll, func_name, step_id=step_id, opt_timeout_s=opt_timeout_s
            )
            if merged is not None:
                tree_ll = merged
                if strat != "already_covered_identical":
                    branches_stitched += 1
                    strategies_used.append(strat)
            else:
                stitch_errors.append(f"stitch refused ({strat}) for seed {extra_tv.name!r}")

        # Phase 2: Automated Z3-guided branch exploration directly over collapsed IR!
        # Track Z3 + unproductive probing time separately from successful branch lifts
        # so multi-minute commercial-VM branch lifts don't prematurely starve subsequent
        # easily-solvable branches within `max_branches`!
        if auto_discover_branches and optimize:
            exhausted_bails: Set[Tuple[int, int, int, Tuple[str, ...]]] = set()
            probe_budget_s = 60.0
            probe_time_s = 0.0
            phase2_hard_deadline = time.monotonic() + 600.0
            while (
                paths_lifted < max_branches
                and probe_time_s < probe_budget_s
                and time.monotonic() < phase2_hard_deadline
            ):
                bails = inspect_bail_sites(tree_ll, func_name)
                if not bails:
                    break
                progressed = False
                probes_this_round = 0
                for bail in bails:
                    if (
                        probe_time_s >= probe_budget_s
                        or time.monotonic() >= phase2_hard_deadline
                        or probes_this_round >= 24
                    ):
                        break
                    bkey = (bail.guard_id, bail.taken_vip, bail.untaken_vip, tuple(str(c) for c in bail.path_conds))
                    if bkey in exhausted_bails:
                        continue
                    probes_this_round += 1
                    tried_models: List[Dict[str, int]] = []
                    covered_this_bail = False
                    for _attempt in range(2):
                        if paths_lifted >= max_branches or time.monotonic() >= phase2_hard_deadline:
                            break
                        t_z3 = time.monotonic()
                        solved = solve_counterexample_seed_z3(
                            tree_ll,
                            func_name,
                            bail,
                            base_seed=seeds[0],
                            abi=self.abi,
                            seed_name=f"auto_b{auto_discovered + 1}",
                            exclude_models=tried_models,
                            timeout_ms=z3_timeout_ms,
                            image=self.image,
                        )
                        probe_time_s += time.monotonic() - t_z3
                        if solved is None:
                            break
                        cand_tv, assign = solved
                        tried_models.append(assign)
                        # Cap speculative Z3 counterexample step budget relative to seed0 and
                        # skip chunk-lifting if the speculative trace hits budget/faults!
                        # Note: ONLY record `cand_tv` in `all_seeds_used` once it actually
                        # completes and contributes to `tree_ll` so discarded failing seeds
                        # never poison training-seed oracle replay! And since a discarded
                        # speculative seed leaves its `@__artex_vm_bail` intact in `tree_ll`
                        # (`uncovered_bails >= 1`), it does NOT corrupt `trace_complete` of
                        # the already-lifted complete paths!
                        auto_step_cap = min(max_steps, max(20_000, res0.steps_lifted * 10))
                        t_lift_c = time.monotonic()
                        try:
                            res_c = _lift_single_guarded(
                                cand_tv,
                                step_cap=auto_step_cap,
                                skip_on_incomplete=True,
                            )
                        except Exception:
                            probe_time_s += time.monotonic() - t_lift_c
                            continue
                        if not res_c.trace_complete:
                            probe_time_s += time.monotonic() - t_lift_c
                            continue
                        prev_sig = _bail_signature(tree_ll)
                        step_id += 1
                        merged, strat = stitch_two_guarded_paths(
                            tree_ll, res_c.opt_ll, func_name, step_id=step_id, opt_timeout_s=opt_timeout_s
                        )
                        if merged is None:
                            probe_time_s += time.monotonic() - t_lift_c
                            break
                        new_sig = _bail_signature(merged)
                        if new_sig == prev_sig:
                            # No new branch coverage achieved (e.g. counterexample took an already-covered arm)
                            probe_time_s += time.monotonic() - t_lift_c
                            continue
                        all_seeds_used.append(cand_tv)
                        all_stopped_stop_vas.update(res_c.stopped_at_stop_vas)
                        tree_ll = merged
                        paths_lifted += 1
                        auto_discovered += 1
                        branches_stitched += 1
                        strategies_used.append(strat)
                        total_steps += res_c.steps_lifted
                        raw_insns_sum += res_c.fixpoint.raw_insns if res_c.fixpoint else count_ir_instructions(res_c.raw_ll)
                        all_ret_vals.extend(res_c.trace_ret_vals)
                        all_unsupported.extend(res_c.unsupported_insns)
                        all_jcc_branches.extend(res_c.vm_jcc_branches)
                        total_unguarded_jccs += res_c.unguarded_jccs
                        all_unguarded_vas.extend(res_c.unguarded_jcc_vas)
                        total_jcc_guards += res_c.jcc_guards_emitted
                        all_disc_callees.update(res_c.discovered_callees)
                        all_summaries.update(res_c.callee_summaries)
                        if res_c.fixpoint:
                            total_mba += res_c.fixpoint.total_mba_rewrites
                            total_folds += res_c.fixpoint.total_load_folds
                            total_rounds += res_c.fixpoint.rounds
                        covered_this_bail = True
                        progressed = True
                        break
                    if covered_this_bail:
                        break

                    # Fallback (Pass 2C): API-Return Branch Flipping!
                    # When input-only Z3 solving returns UNSAT (e.g. bail condition depends
                    # on `OpenProcessToken` / `GetFileAttributesW` / `CreatePipe` return
                    # value), synthesize a temporary per-occurrence mock return override,
                    # re-lift `seeds[0]`, and splice both arms cleanly!
                    if (
                        allow_api_return_flipping
                        and paths_lifted < max_branches
                        and probe_time_s < probe_budget_s
                        and time.monotonic() < phase2_hard_deadline
                    ):
                        tried_flips: List[Dict[str, int]] = []
                        for _f_att in range(2):
                            if paths_lifted >= max_branches or time.monotonic() >= phase2_hard_deadline:
                                break
                            t_az = time.monotonic()
                            api_solved = solve_api_return_flip_z3(
                                tree_ll,
                                func_name,
                                bail,
                                exclude_flips=tried_flips,
                                timeout_ms=z3_timeout_ms,
                            )
                            probe_time_s += time.monotonic() - t_az
                            if api_solved is None:
                                break
                            flips, f_assign = api_solved
                            tried_flips.append(f_assign)
                            saved_mocks = dict(self.mock_handlers)
                            flip_overrides = dict(seeds[0].mock_overrides)
                            for fl in flips:
                                base_m = seeds[0].mock_overrides.get(fl.api_name, saved_mocks.get(fl.api_name))
                                flip_overrides[fl.api_name] = _make_api_flip_mock(
                                    fl.api_name, fl.occ_idx, fl.return_val, base_m
                                )
                            used_names_now = {t.name for t in all_seeds_used}
                            flip_idx = auto_discovered + 1
                            flip_name = f"auto_flip_{flip_idx}"
                            while flip_name in used_names_now:
                                flip_idx += 1
                                flip_name = f"auto_flip_{flip_idx}"
                            flip_tv = replace(seeds[0], name=flip_name, mock_overrides=flip_overrides)
                            t_lift_f = time.monotonic()
                            try:
                                for fl in flips:
                                    self.mock_handlers[fl.api_name] = flip_overrides[fl.api_name]
                                res_f = _lift_single_guarded(flip_tv, skip_on_incomplete=True)
                            except Exception:
                                probe_time_s += time.monotonic() - t_lift_f
                                continue
                            finally:
                                self.mock_handlers = saved_mocks
                            if not res_f.trace_complete:
                                probe_time_s += time.monotonic() - t_lift_f
                                continue
                            prev_sig = _bail_signature(tree_ll)
                            step_id += 1
                            merged, strat = stitch_two_guarded_paths(
                                tree_ll, res_f.opt_ll, func_name, step_id=step_id, opt_timeout_s=opt_timeout_s
                            )
                            if merged is None:
                                probe_time_s += time.monotonic() - t_lift_f
                                break
                            new_sig = _bail_signature(merged)
                            if new_sig == prev_sig:
                                probe_time_s += time.monotonic() - t_lift_f
                                continue
                            all_seeds_used.append(flip_tv)
                            tree_ll = merged
                            all_stopped_stop_vas.update(res_f.stopped_at_stop_vas)
                            paths_lifted += 1
                            auto_discovered += 1
                            branches_stitched += 1
                            strategies_used.append(f"{strat}[api_flip]")
                            total_steps += res_f.steps_lifted
                            raw_insns_sum += res_f.fixpoint.raw_insns if res_f.fixpoint else count_ir_instructions(res_f.raw_ll)
                            all_ret_vals.extend(res_f.trace_ret_vals)
                            all_unsupported.extend(res_f.unsupported_insns)
                            all_jcc_branches.extend(res_f.vm_jcc_branches)
                            total_unguarded_jccs += res_f.unguarded_jccs
                            all_unguarded_vas.extend(res_f.unguarded_jcc_vas)
                            total_jcc_guards += res_f.jcc_guards_emitted
                            all_disc_callees.update(res_f.discovered_callees)
                            all_summaries.update(res_f.callee_summaries)
                            if res_f.fixpoint:
                                total_mba += res_f.fixpoint.total_mba_rewrites
                                total_folds += res_f.fixpoint.total_load_folds
                                total_rounds += res_f.fixpoint.rounds
                            covered_this_bail = True
                            progressed = True
                            break
                        if covered_this_bail:
                            break
                    exhausted_bails.add(bkey)
                if not progressed:
                    break

        # Phase 3: Sound Z3-proved UNSAT dead-bail elimination, record remaining uncovered bails.
        # K01/K04/K06: By default (`lower_uncovered_bails=False`), PRESERVE remaining `@__artex_vm_bail`
        # calls so DifferentialOracle explicitly catches uncovered paths instead of faking `ret -1`!
        # When 0 uncovered bails remain, strip any unused `declare @__artex_vm_bail`.
        tree_ll, _n_pruned = prune_unsat_bails_z3(
            tree_ll, func_name, opt_timeout_s=opt_timeout_s, z3_timeout_ms=z3_timeout_ms
        )
        final_bails = inspect_bail_sites(tree_ll, func_name)
        uncovered = [(b.taken_vip, b.untaken_vip) for b in final_bails]
        if lower_uncovered_bails or not uncovered:
            final_ll = lower_remaining_bails(tree_ll, guard_bail_ret=vm_jcc_bail_ret, opt_timeout_s=opt_timeout_s)
        else:
            final_ll = tree_ll

        if optimize and run_mba_pass and count_ir_instructions(final_ll) <= 3000:
            for _ in range(2):
                final_ll, n_cl = coalesce_local_stack_loads_pass(final_ll, callee_summaries=all_summaries)
                if n_cl > 0:
                    total_folds += n_cl
                    final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                final_ll, n_mba = simplify_llvm_ir_mba_gamba(final_ll, timeout_ms=1500)
                final_ll, n_ic = simplify_single_var_icmp_z3(final_ll, timeout_ms=500)
                n_mba += n_ic
                total_mba += n_mba
                if n_mba > 0:
                    final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                n_ds = 0
                if n_cl > 0 or n_mba > 0:
                    final_ll, n_ds = eliminate_dead_local_alloca_stores(final_ll, callee_summaries=all_summaries)
                    if n_ds > 0:
                        total_folds += n_ds
                        final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                if n_mba == 0 and n_cl == 0 and n_ds == 0:
                    break

        if optimize:
            final_ll, n_cmp = compact_local_stack_frame(final_ll, callee_summaries=all_summaries)
            if n_cmp > 0:
                final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                if run_mba_pass and count_ir_instructions(final_ll) <= 3000:
                    final_ll, n_cl2 = coalesce_local_stack_loads_pass(final_ll, callee_summaries=all_summaries)
                    if n_cl2 > 0:
                        total_folds += n_cl2
                        final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                    final_ll, n_ic2 = simplify_single_var_icmp_z3(final_ll, timeout_ms=500)
                    if n_ic2 > 0:
                        total_mba += n_ic2
                        final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)
                    if n_cl2 > 0 or n_ic2 > 0:
                        final_ll, n_ds2 = eliminate_dead_local_alloca_stores(final_ll, callee_summaries=all_summaries)
                        if n_ds2 > 0:
                            total_folds += n_ds2
                            final_ll = run_llvm_opt(final_ll, "-O3", timeout_s=opt_timeout_s)

        opt_insns = count_ir_instructions(final_ll)
        fp_summary = FixpointResult(
            opt_ll=final_ll,
            rounds=total_rounds,
            total_mba_rewrites=total_mba,
            total_load_folds=total_folds,
            raw_insns=raw_insns_sum,
            opt_insns=opt_insns,
            vm_jccs_guarded=len(all_jcc_branches),
            vm_jcc_branches=tuple(dict.fromkeys(all_jcc_branches)),
        )
        obj_bytes = compile_ll_to_coff_obj(final_ll) if compile_obj else None
        strat_str = "+".join(dict.fromkeys(strategies_used)) if strategies_used else "single_path"
        eff_vm_r = self.vm_ranges or [
            (lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"
        ]
        clean_rep = analyze_ir_cleanliness(
            final_ll, vm_ranges=eff_vm_r, uncovered_guards=len(uncovered), callee_summaries=all_summaries
        )
        return ConcolicLiftResult(
            func_name=func_name,
            mode="concolic_multi_branch",
            entry_va=entry_va,
            steps_lifted=total_steps,
            unique_vas=res0.unique_vas,
            branches_split=branches_stitched,
            unsupported_insns=all_unsupported,
            raw_ll=res0.raw_ll,
            opt_ll=final_ll,
            fixpoint=fp_summary,
            obj_bytes=obj_bytes,
            trace_ret_vals=all_ret_vals,
            chunks_used=res0.chunks_used,
            auto_scratch_pages=res0.auto_scratch_pages,
            trace_complete=(len(stitch_errors) == 0),
            trace_error="; ".join(stitch_errors),
            vm_jccs_guarded=len(all_jcc_branches),
            vm_jcc_branches=list(dict.fromkeys(all_jcc_branches)),
            paths_lifted=paths_lifted,
            branches_stitched=branches_stitched,
            auto_discovered_seeds=auto_discovered,
            uncovered_bails=uncovered,
            partial_guards=len(uncovered),
            unguarded_jccs=total_unguarded_jccs,
            unguarded_jcc_vas=list(dict.fromkeys(all_unguarded_vas)),
            jcc_guards_emitted=total_jcc_guards,
            surviving_jcc_guards=len(uncovered) if strict_jcc_guards else 0,
            stitch_strategy=strat_str,
            discovered_callees=all_disc_callees,
            callee_summaries=all_summaries,
            cleanliness=clean_rep,
            seeds_used=all_seeds_used,
            stopped_at_stop_vas=sorted(all_stopped_stop_vas),
        )


def _mp_lift_single_seed_worker(item: Tuple[Dict[str, Any], TestVector]) -> ConcolicLiftResult:
    """Top-level picklable worker for `ProcessPoolExecutor` multi-seed lifting."""
    cfg, tv = item
    cl = ConcolicLifter(
        cfg["image"],
        abi=cfg["abi"],
        mock_handlers=cfg["mock_handlers"],
        address_mocks=cfg["address_mocks"],
        external_calls=cfg["external_calls"],
        outline_vas=cfg["outline_vas"],
        vm_scratch_ranges=cfg["vm_scratch_ranges"],
        auto_outline_vm_exits=cfg["auto_outline_vm_exits"],
        auto_outline_ret_mode=cfg["auto_outline_ret_mode"],
        vm_ranges=cfg["vm_ranges"],
        text_ranges=cfg["text_ranges"],
        callee_summaries=cfg["callee_summaries"],
        fixed_rdtsc=cfg["fixed_rdtsc"],
    )
    kw = dict(cfg["lift_kwargs"])
    return cl.lift_concolic_unroll(seeds=[tv], **kw)
