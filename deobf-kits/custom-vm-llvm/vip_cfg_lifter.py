"""
vip_cfg_lifter.py — VIP-Level Cyclic CFG & Loop Recovery Lifter
for REartex's `deobf-kits/custom-vm-llvm/` devirtualization toolkit.

Solves the fundamental limitation of trace-unrolling devirtualizers on cyclic VM
loops (`for (i = 0; i < n; i++)` crypto/XOR/RC4/checksum loops inside a VM):
  - Traces concrete execution over 1+ short seeds (e.g. `n = 4`) while capturing
    GPR snapshots at every VM handler dispatch boundary (`jmp reg`, `jmp [mem]`,
    or ROP `push handler; ret`) plus RO bytecode memory reads.
  - Automatically detects the VM instruction pointer register (`vip_reg`, or accepts
    an explicit `vip_reg` / `vip_ctx_reg + vip_ctx_off`), partitions the trace into
    VIP-keyed VM handler executions, and fuses straight-line VIP chains into
    compact VIP Basic Blocks (`%vip_<va>`).
  - Reconstructs TRUE cyclic LLVM IR CFGs with real loop back-edges (`br label %vip_head`)
    and conditional branch / loop-exit edges — supporting BOTH:
      1. Branchless VMP-style stack-table `VM_JCC` loops (`select i1 %cond, vip_head, vip_exit`),
      2. Native x86 `Jcc`-branching VM handlers (micro-trace-tree inside a VIP block),
      3. Nested `if/else` branches INSIDE cyclic VM loops!
  - Seeds `%reg_<vip_reg> = <v0>` on entry to each `%vip_<v0>` block so ALL RO
    bytecode fetches inside the loop constant-fold completely while `Clang -O3`
    + `unified_vm_propagate_pass` + GAMBA collapse the VM into a native loop that
    generalizes soundly to ANY unseen input length (`n = 0, 1, 17, 100, 256, ...`)!

Zero host execution of target binaries.
"""

from __future__ import annotations

import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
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
    _LLVMEmitter,
    compile_ll_to_coff_obj,
)
from concolic_lifter import (
    FLAGS_ORDER,
    TraceStep,
    _ConcolicTraceEmitter,
    _TraceNode,
    _in_any_range,
    _infer_text_and_vm_ranges,
    _make_auto_outline_mock,
    _merge_ranges,
    _split_rwx_ranges,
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
from ir_passes import FixpointResult, optimize_ir_fixpoint

_UC_GPR_MAP = {
    "rax": uc_x86.UC_X86_REG_RAX, "rbx": uc_x86.UC_X86_REG_RBX,
    "rcx": uc_x86.UC_X86_REG_RCX, "rdx": uc_x86.UC_X86_REG_RDX,
    "rsi": uc_x86.UC_X86_REG_RSI, "rdi": uc_x86.UC_X86_REG_RDI,
    "rbp": uc_x86.UC_X86_REG_RBP, "rsp": uc_x86.UC_X86_REG_RSP,
    "r8": uc_x86.UC_X86_REG_R8,   "r9": uc_x86.UC_X86_REG_R9,
    "r10": uc_x86.UC_X86_REG_R10, "r11": uc_x86.UC_X86_REG_R11,
    "r12": uc_x86.UC_X86_REG_R12, "r13": uc_x86.UC_X86_REG_R13,
    "r14": uc_x86.UC_X86_REG_R14, "r15": uc_x86.UC_X86_REG_R15,
}
_CAND_VIP_GPRS = ("rsi", "rdi", "rbx", "rbp", "r12", "r13", "r14", "r15", "r8", "r9", "r10", "r11")


@dataclass
class _DispatchTrace:
    steps: List[TraceStep]
    dispatch_indices: List[int]  # step indices right AFTER an indirect jmp/ret (handler entries)
    gpr_snaps: Dict[int, Dict[str, int]]  # step_idx -> {reg: val}
    ro_reads_by_step: Dict[int, List[int]]
    written_pages: Set[int]
    ret_val: int
    error: str
    termination_kind: str = "return"  # "return" | "stop_va" | "budget" | "error"
    stopped_va: Optional[int] = None


@dataclass
class VIPCFGLiftResult:
    func_name: str
    entry_va: int
    vip_reg: str
    vip_blocks_count: int
    unique_vips: int
    back_edges: List[Tuple[int, int]]  # true dominator CFG back-edges (src_vip_bb, dst_vip_header)
    branch_vips: List[Tuple[int, List[int]]]  # (vip_bb, [target_vips...])
    steps_traced: int
    unsupported_insns: List[str]
    raw_ll: str
    opt_ll: str
    fixpoint: Optional[FixpointResult] = None
    obj_bytes: Optional[bytes] = None
    trace_ret_vals: List[int] = field(default_factory=list)
    trace_complete: bool = True
    trace_error: str = ""
    rolling_key_reg: Optional[str] = None
    truncated_vips: List[int] = field(default_factory=list)
    has_open_dispatch_bail: bool = False
    open_bail_count: int = 0
    seeds_used: List[TestVector] = field(default_factory=list, repr=False)
    # K05 / K08 / K10 structured diagnostics
    entry_vips: List[int] = field(default_factory=list)
    natural_loops: List[Dict[str, Any]] = field(default_factory=list)
    trace_revisit_edges: List[Tuple[int, int]] = field(default_factory=list)
    traces_fully_merged: int = 0
    traces_partially_merged: int = 0
    traces_dropped_va_mismatch: int = 0
    merge_warnings: List[str] = field(default_factory=list)
    unsupported_records: List[Dict[str, str]] = field(default_factory=list)
    unguarded_jccs: int = 0
    unguarded_jcc_vas: List[int] = field(default_factory=list)
    rolling_key_bits: int = 64
    stopped_at_stop_vas: List[int] = field(default_factory=list)
    vip_regs: List[str] = field(default_factory=list)
    rolling_key_regs_by_vip: Dict[str, Tuple[Optional[str], int]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. Dispatch-Aware Unicorn Tracer & Automatic VIP Register Detection
# ---------------------------------------------------------------------------

def _trace_with_dispatch_snaps(
    image: CodeImage,
    entry_va: int,
    tv: TestVector,
    abi: str = "win64",
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    max_steps: int = 250_000,
    auto_outline_vm_exits: bool = False,
    fixed_rdtsc: RDTSCSpec = None,
    stop_vas: Optional[Iterable[int]] = None,
) -> _DispatchTrace:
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
    uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90" * 16)
    ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
    setup_windows_teb_peb(uc, True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, image.image_base, ensure_mapped)
    if image.spoof_cpuid:
        install_spoof_cpuid_hook(uc)
    stop_set = set(stop_vas or ())

    mocks = dict(mock_handlers or {})
    mocks.setdefault("__chkstk", lambda u, _a, _s: u.reg_read(uc_x86.UC_X86_REG_RAX))
    mocks.setdefault("_chkstk", lambda u, _a, _s: u.reg_read(uc_x86.UC_X86_REG_RAX))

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

    eff_text_ranges, eff_vm_ranges = _infer_text_and_vm_ranges(image, entry_va)
    steps: List[TraceStep] = []
    dispatch_indices: List[int] = []
    gpr_snaps: Dict[int, Dict[str, int]] = {}
    ro_reads_by_step: Dict[int, List[int]] = defaultdict(list)
    written_pages: Set[int] = set()
    insn_cache: Dict[int, Optional[capstone.CsInsn]] = {}
    state: Dict[str, Any] = {
        "insns": 0,
        "calls": [],
        "pending_dispatch": False,
        "pending_cpuid": None,
        "pending_rdtsc": None,
        "rdtsc_call_idx": 0,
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

    def snap_gprs(u: unicorn.Uc) -> Dict[str, int]:
        return {rn: u.reg_read(rid) for rn, rid in _UC_GPR_MAP.items()}

    def hook_write(_u: unicorn.Uc, _acc: int, addr: int, _sz: int, _val: int, _ud: Any) -> None:
        if DEFAULT_STACK_BASE <= addr < DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE:
            return
        for lo, hi in seg_bounds:
            if lo <= addr < hi:
                written_pages.add(addr & ~0xFFF)
                return

    def hook_ro_read(_u: unicorn.Uc, _acc: int, addr: int, _sz: int, _val: int, _ud: Any) -> None:
        if steps:
            ro_reads_by_step[len(steps) - 1].append(addr)

    def hook_code(u: unicorn.Uc, addr: int, size: int, _ud: Any) -> None:
        if state["pending_cpuid"] is not None:
            cp = state["pending_cpuid"]
            cp.cpuid_out = (
                u.reg_read(uc_x86.UC_X86_REG_EAX), u.reg_read(uc_x86.UC_X86_REG_EBX),
                u.reg_read(uc_x86.UC_X86_REG_ECX), u.reg_read(uc_x86.UC_X86_REG_EDX),
            )
            state["pending_cpuid"] = None

        if state["pending_rdtsc"] is not None:
            rt = state["pending_rdtsc"]
            rv = next_rdtsc_value(fixed_rdtsc, state["rdtsc_call_idx"])
            state["rdtsc_call_idx"] += 1
            if rv is not None:
                lo_v = rv & 0xFFFFFFFF
                hi_v = (rv >> 32) & 0xFFFFFFFF
                u.reg_write(uc_x86.UC_X86_REG_RAX, lo_v)
                u.reg_write(uc_x86.UC_X86_REG_RDX, hi_v)
                rt.rdtsc_out = (lo_v, hi_v)
            else:
                rt.rdtsc_out = (
                    u.reg_read(uc_x86.UC_X86_REG_EAX),
                    u.reg_read(uc_x86.UC_X86_REG_RDX) & 0xFFFFFFFF,
                )
            state["pending_rdtsc"] = None

        if addr in stop_set:
            if steps and steps[-1].next_va == 0:
                steps[-1].next_va = addr
            u.emu_stop()
            return

        if addr in stub_dispatch:
            sym_name, fn = stub_dispatch[addr]
            c_args = tuple(u.reg_read(r) for r in arg_regs)
            if sym_name not in ("__chkstk", "_chkstk"):
                state["calls"].append((sym_name, c_args))
            ret = fn(u, c_args, state)
            u.reg_write(uc_x86.UC_X86_REG_RAX, int(ret) & 0xFFFFFFFFFFFFFFFF)
            return

        if steps and steps[-1].va == addr and steps[-1].raw and steps[-1].raw[0] in (0xF2, 0xF3):
            p_rep = get_ins(steps[-1].va, steps[-1].raw)
            if p_rep is not None and p_rep.mnemonic.lower().startswith("rep "):
                return

        cur_sp = u.reg_read(uc_x86.UC_X86_REG_RSP)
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
                if p_tgt is not None and p_tgt == p_fall:
                    prev.jcc_taken = None
                else:
                    prev.jcc_taken = (addr != p_fall)

        state["insns"] += 1
        if state["insns"] > max_steps:
            u.emu_stop()
            return

        cur_idx = len(steps)
        if state["pending_dispatch"]:
            dispatch_indices.append(cur_idx)
            gpr_snaps[cur_idx] = snap_gprs(u)
            state["pending_dispatch"] = False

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
                state["pending_dispatch"] = True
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
                    if rn in _UC_GPR_MAP:
                        tgt = u.reg_read(_UC_GPR_MAP[rn])
                if tgt is not None:
                    if tgt not in iat_stub_to_name and auto_outline_vm_exits and tgt in image.sys_exports:
                        fnm = image.sys_exports[tgt]
                        snm = fnm.split("!")[-1]
                        ensure_mapped(tgt, 0x10)
                        u.mem_write(tgt, b"\xc3")
                        fn = _make_auto_outline_mock(snm, fnm, mocks, ensure_mapped_fn=ensure_mapped)
                        stub_dispatch[tgt] = (snm, fn)
                        iat_stub_to_name[tgt] = snm
                    if tgt in iat_stub_to_name:
                        step.is_outlined_call = True
                        step.outlined_name = iat_stub_to_name[tgt]
            elif mnem in ("ret", "retn"):
                try:
                    ret_tgt = struct.unpack("<Q", bytes(u.mem_read(cur_sp, 8)))[0]
                except Exception:
                    ret_tgt = 0
                if auto_outline_vm_exits and ret_tgt not in iat_stub_to_name and ret_tgt not in (0, DEFAULT_RET_SENTINEL):
                    if ret_tgt in image.sys_exports:
                        fnm = image.sys_exports[ret_tgt]
                        snm = fnm.split("!")[-1]
                        ensure_mapped(ret_tgt, 0x10)
                        u.mem_write(ret_tgt, b"\xc3")
                        fn = _make_auto_outline_mock(snm, fnm, mocks, ensure_mapped_fn=ensure_mapped)
                        stub_dispatch[ret_tgt] = (snm, fn)
                        iat_stub_to_name[ret_tgt] = snm
                    elif eff_vm_ranges and eff_text_ranges and _in_any_range(addr, eff_vm_ranges) and _in_any_range(ret_tgt, eff_text_ranges) and ret_tgt != entry_va:
                        try:
                            cand_cont = struct.unpack("<Q", bytes(u.mem_read(cur_sp + 8, 8)))[0]
                        except Exception:
                            cand_cont = 0
                        if _in_any_range(cand_cont, eff_vm_ranges):
                            snm = f"sub_{ret_tgt:x}"
                            ensure_mapped(ret_tgt, 0x10)
                            u.mem_write(ret_tgt, b"\xc3")
                            fn = _make_auto_outline_mock(snm, snm, mocks, ensure_mapped_fn=ensure_mapped)
                            stub_dispatch[ret_tgt] = (snm, fn)
                            iat_stub_to_name[ret_tgt] = snm
                if ret_tgt in iat_stub_to_name:
                    try:
                        cont_va = struct.unpack("<Q", bytes(u.mem_read(cur_sp + 8, 8)))[0]
                    except Exception:
                        cont_va = 0
                    step.is_iat_ret = True
                    step.iat_name = iat_stub_to_name[ret_tgt]
                    step.iat_cont_va = cont_va
                elif ret_tgt != DEFAULT_RET_SENTINEL:
                    state["pending_dispatch"] = True

        steps.append(step)

    for rlo, rhi in image.ro_ranges:
        if rhi > rlo:
            uc.hook_add(unicorn.UC_HOOK_MEM_READ, hook_ro_read, begin=rlo, end=rhi - 1)
    for rlo, rhi in image.rwx_exec_ranges:
        if rhi > rlo:
            uc.hook_add(unicorn.UC_HOOK_MEM_READ, hook_ro_read, begin=rlo, end=rhi - 1)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, hook_write)
    uc.hook_add(unicorn.UC_HOOK_CODE, hook_code)

    err_msg = ""
    termination_kind = "return"
    try:
        uc.emu_start(entry_va, DEFAULT_RET_SENTINEL)
    except unicorn.UcError as e:
        err_msg = f"UcError: {e} at RIP=0x{uc.reg_read(uc_x86.UC_X86_REG_RIP):x}"
        termination_kind = "error"
    final_rip = uc.reg_read(uc_x86.UC_X86_REG_RIP)
    if steps and steps[-1].next_va == 0:
        steps[-1].next_va = final_rip
    if not err_msg and state["insns"] > max_steps:
        err_msg = f"Step limit exceeded ({max_steps})"
        termination_kind = "budget"
    elif not err_msg and final_rip in stop_set:
        termination_kind = "stop_va"
    elif not err_msg and final_rip != DEFAULT_RET_SENTINEL:
        err_msg = f"Stopped early at RIP=0x{final_rip:x} (expected return sentinel 0x{DEFAULT_RET_SENTINEL:x})"
        termination_kind = "error"

    return _DispatchTrace(
        steps=steps,
        dispatch_indices=dispatch_indices,
        gpr_snaps=gpr_snaps,
        ro_reads_by_step=dict(ro_reads_by_step),
        written_pages=written_pages,
        ret_val=uc.reg_read(uc_x86.UC_X86_REG_RAX),
        error=err_msg,
        termination_kind=termination_kind,
        stopped_va=(final_rip if termination_kind == "stop_va" else None),
    )


def detect_vip_register(
    image: CodeImage,
    traces: Sequence[_DispatchTrace],
) -> Optional[str]:
    """
    Auto-detect the VM instruction pointer GPR (`vip_reg`) from dispatch-boundary
    GPR snapshots and RO bytecode memory reads: picks the GPR whose value stays
    inside RO/RWX bytecode ranges, visits >= 2 distinct bytecode addresses, and
    best matches observed RO reads inside handlers!
    """
    ro_all = list(image.ro_ranges) + list(image.rwx_exec_ranges)
    all_ro_reads: Set[int] = set()
    for tr in traces:
        for addrs in tr.ro_reads_by_step.values():
            all_ro_reads.update(addrs)

    best_reg: Optional[str] = None
    best_score = -1.0
    for rn in _CAND_VIP_GPRS:
        vals: List[int] = []
        in_ro = 0
        read_hits = 0
        for tr in traces:
            for d_idx in tr.dispatch_indices:
                v = tr.gpr_snaps[d_idx].get(rn, 0)
                vals.append(v)
                if _in_any_range(v, ro_all):
                    in_ro += 1
                    if v in all_ro_reads or any((v + off) in all_ro_reads for off in (1, 2, 4, 8, -1, -2, -4, -8)):
                        read_hits += 1
        if not vals:
            continue
        uniq = len(set(vals))
        ro_ratio = in_ro / len(vals)
        if ro_ratio < 0.6 or uniq < 2:
            continue
        # Reject single-VIP guesses on multi-VM functions (e.g. VMP 3.6+ dual-VM
        # context switches where `rsi` holds VIP on ~60% of dispatches and `rdi`
        # holds VIP on the complementary ~40%, sweeping dozens of distinct RO VAs).
        if ro_ratio < 0.85:
            multi_vm_swap = False
            for other in _CAND_VIP_GPRS:
                if other == rn:
                    continue
                alt_ro_vals: List[int] = []
                for tr in traces:
                    for d_idx in tr.dispatch_indices:
                        sn = tr.gpr_snaps[d_idx]
                        if not _in_any_range(sn.get(rn, 0), ro_all):
                            ov = sn.get(other, 0)
                            if _in_any_range(ov, ro_all):
                                alt_ro_vals.append(ov)
                if len(alt_ro_vals) >= 0.20 * len(vals) and len(set(alt_ro_vals)) >= 20:
                    multi_vm_swap = True
                    break
            if multi_vm_swap:
                continue
        # Score strongly favors high RO ratio, actual RO read correlation, and >1 unique VIPs
        score = ro_ratio * 100.0 + (read_hits / len(vals)) * 200.0 + min(uniq, 50)
        if score > best_score:
            best_score = score
            best_reg = rn
    return best_reg


def detect_vip_registers(
    image: CodeImage,
    traces: Sequence[_DispatchTrace],
    max_vips: int = 3,
) -> List[str]:
    """
    Detect either a single VIP register OR a complementary Multi-VIP / Dual-VM set
    (e.g. VMP 3.6+ functions swapping VIP between `rsi` and `rdi` across VM context
    switches).

    Returns `[single_reg]` whenever `detect_vip_register` succeeds, or `[reg1, reg2, ...]`
    when 2..`max_vips` registers jointly cover `>= 75%` of all dispatch boundaries with
    strong RO bytecode read correlation (`near_read_hits`). Returns `[]` if no reliable
    VIP set is found.
    """
    single = detect_vip_register(image, traces)
    if single is not None:
        return [single]

    ro_all = list(image.ro_ranges) + list(image.rwx_exec_ranges)
    total_dispatches = sum(len(tr.dispatch_indices) for tr in traces)
    if total_dispatches == 0:
        return []

    # Per-register coverage bitset (dispatch slot indices) + local RO-read correlation
    reg_covered: Dict[str, Set[Tuple[int, int]]] = {}
    reg_near_reads: Dict[str, int] = {}
    reg_uniq_ro: Dict[str, Set[int]] = {}
    for rn in _CAND_VIP_GPRS:
        cov: Set[Tuple[int, int]] = set()
        near = 0
        uniqs: Set[int] = set()
        for ti, tr in enumerate(traces):
            d_list = tr.dispatch_indices
            n_st = len(tr.steps)
            for k, d_idx in enumerate(d_list):
                v = tr.gpr_snaps[d_idx].get(rn, 0)
                if not _in_any_range(v, ro_all):
                    continue
                cov.add((ti, k))
                uniqs.add(v)
                e_idx = d_list[k + 1] if (k + 1) < len(d_list) else n_st
                hit_r = False
                for si in range(d_idx, min(e_idx, d_idx + 40)):
                    for ra in tr.ro_reads_by_step.get(si, ()):
                        if abs(ra - v) <= 16:
                            hit_r = True
                            break
                    if hit_r:
                        break
                if hit_r:
                    near += 1
        # Require actual bytecode-read evidence + meaningful coverage to reject data pointers
        if near >= max(2, int(0.05 * total_dispatches)) and len(uniqs) >= 2:
            reg_covered[rn] = cov
            reg_near_reads[rn] = near
            reg_uniq_ro[rn] = uniqs

    if not reg_covered:
        return []

    selected: List[str] = []
    covered_union: Set[Tuple[int, int]] = set()
    for _ in range(max(1, max_vips)):
        best_rn: Optional[str] = None
        best_gain = -1.0
        for rn, cov in reg_covered.items():
            if rn in selected:
                continue
            new_cov = len(cov - covered_union)
            if new_cov < max(2, int(0.08 * total_dispatches)):
                continue
            gain = new_cov * 2.0 + reg_near_reads[rn] * 1.5 + min(len(reg_uniq_ro[rn]), 100)
            if gain > best_gain:
                best_gain = gain
                best_rn = rn
        if best_rn is None:
            break
        selected.append(best_rn)
        covered_union |= reg_covered[best_rn]
        if len(covered_union) >= 0.92 * total_dispatches:
            break

    if len(covered_union) < 0.75 * total_dispatches:
        return []
    return selected


def _select_dispatch_vips(
    tr: _DispatchTrace,
    vip_regs: Sequence[str],
    ro_ranges_all: Sequence[Tuple[int, int]],
) -> List[Tuple[int, Any]]:
    """
    Resolve each dispatch boundary in `tr` to either:
      - `(d_idx, vip_va: int)` in single-VIP mode (`len(vip_regs) == 1`), OR
      - `(d_idx, (active_vip_reg: str, vip_va: int))` in multi-VIP mode (`len(vip_regs) >= 2`).

    In multi-VIP mode, resolves overlapping RO-valued registers at a dispatch via
    (1) RO-read proximity within the first 40 steps of that dispatch slice,
    (2) small bytecode stride to the next dispatch, and (3) VM continuity tie-breaker.
    """
    d_list = tr.dispatch_indices
    n_st = len(tr.steps)
    if len(vip_regs) == 1:
        vr = vip_regs[0]
        vd: List[Tuple[int, Any]] = []
        prev_v: Optional[int] = None
        prev_rip: Optional[int] = None
        for d_idx in d_list:
            v = tr.gpr_snaps[d_idx].get(vr, 0)
            rip = tr.steps[d_idx].va if d_idx < n_st else -1
            if _in_any_range(v, ro_ranges_all) and (v != prev_v or rip == prev_rip):
                vd.append((d_idx, v))
                prev_v = v
                prev_rip = rip
        return vd

    vd_m: List[Tuple[int, Any]] = []
    prev_key: Optional[Tuple[str, int]] = None
    prev_reg: Optional[str] = None
    prev_rip = -1
    for k, d_idx in enumerate(d_list):
        sn = tr.gpr_snaps[d_idx]
        cands = [(rn, sn.get(rn, 0)) for rn in vip_regs if _in_any_range(sn.get(rn, 0), ro_ranges_all)]
        if not cands:
            continue
        if len(cands) == 1:
            chosen_reg, chosen_v = cands[0]
        else:
            e_idx = d_list[k + 1] if (k + 1) < len(d_list) else n_st
            nxt_sn = tr.gpr_snaps[d_list[k + 1]] if (k + 1) < len(d_list) else None
            best_sc = -1
            chosen_reg, chosen_v = cands[0]
            for rn, v in cands:
                sc = 0
                for si in range(d_idx, min(e_idx, d_idx + 40)):
                    for ra in tr.ro_reads_by_step.get(si, ()):
                        if abs(ra - v) <= 16:
                            sc += 100
                            break
                if nxt_sn is not None:
                    nv = nxt_sn.get(rn, 0)
                    if 1 <= abs(nv - v) <= 64:
                        sc += 20
                if rn == prev_reg:
                    sc += 5
                if sc > best_sc:
                    best_sc = sc
                    chosen_reg, chosen_v = rn, v
        key = (chosen_reg, chosen_v)
        rip = tr.steps[d_idx].va if d_idx < n_st else -1
        if key != prev_key or rip == prev_rip:
            vd_m.append((d_idx, key))
            prev_key = key
            prev_reg = chosen_reg
            prev_rip = rip
    return vd_m


def _vip_node_reg(node_key: Any, default_reg: str) -> str:
    return node_key[0] if isinstance(node_key, tuple) else default_reg


def _vip_node_va(node_key: Any) -> int:
    return int(node_key[1]) if isinstance(node_key, tuple) else int(node_key)


def _vip_node_label(node_key: Any) -> str:
    if isinstance(node_key, tuple):
        return f"vip_{node_key[0]}_{node_key[1]:x}"
    return f"vip_{int(node_key):x}"


def _vip_node_prefix(node_key: Any) -> str:
    if isinstance(node_key, tuple):
        return f"v_{node_key[0]}_{node_key[1]:x}"
    return f"v_{int(node_key):x}"


_CAND_ROLLING_KEY_GPRS = (
    "rbx", "rbp", "r12", "r13", "r14", "r15",
    "rsi", "rdi", "r8", "r9", "r10", "r11", "rax", "rcx", "rdx",
)


def detect_rolling_key_register_with_width(
    traces: Sequence[_DispatchTrace],
    vip_reg: str,
    ro_ranges_all: Sequence[Tuple[int, int]],
    *,
    vip_regs_context: Optional[Sequence[str]] = None,
) -> Tuple[Optional[str], int]:
    """
    Auto-detect a VMP 3.x / custom-VM **rolling bytecode decryption key register**
    together with its active deterministic width (`64` or `8` bits).

    Supports BOTH:
      - Full 64-bit deterministic rolling keys (e.g. `rbx`/`rbp`/`r12`), AND
      - 8-bit sub-register rolling keys (e.g. `r8b`/`bl`/`al` updated via byte ops
        where upper 56 bits retain unrelated caller pointer/scratch values across
        handler dispatches!).

    When `vip_regs_context` has `>= 2` VIP registers (Dual-VM / Multi-VIP mode),
    filters dispatches to ONLY those owned by `vip_reg` so each VM's rolling key
    is detected independently without cross-VM contamination.
    """
    valid_by_trace: List[List[Tuple[int, int]]] = []
    excluded_vips = set(vip_regs_context) if vip_regs_context else {vip_reg}
    for tr in traces:
        if vip_regs_context and len(vip_regs_context) >= 2:
            raw_vd = _select_dispatch_vips(tr, vip_regs_context, ro_ranges_all)
            vd = [(d_idx, _vip_node_va(k)) for d_idx, k in raw_vd if _vip_node_reg(k, vip_reg) == vip_reg]
        else:
            vd = []
            prev_vip: Optional[int] = None
            for d_idx in tr.dispatch_indices:
                v = tr.gpr_snaps[d_idx].get(vip_reg, 0)
                if _in_any_range(v, ro_ranges_all) and v != prev_vip:
                    vd.append((d_idx, v))
                    prev_vip = v
        if vd:
            valid_by_trace.append(vd)
    if not valid_by_trace:
        return None, 64

    best_reg: Optional[str] = None
    best_width = 64
    best_score = -1.0
    for rank, rn in enumerate(_CAND_ROLLING_KEY_GPRS):
        if rn in excluded_vips:
            continue
        vals64_by_vip: Dict[int, Set[int]] = defaultdict(set)
        vals8_by_vip: Dict[int, Set[int]] = defaultdict(set)
        visits_by_vip: Counter = Counter()
        all_vals64: List[int] = []
        all_vals8: List[int] = []
        transitions = 0
        changes64 = 0
        changes8 = 0
        in_stack = 0
        in_ro = 0
        for tr, vd in zip(traces, valid_by_trace):
            prev_val64: Optional[int] = None
            prev_val8: Optional[int] = None
            for d_idx, vip in vd:
                v = tr.gpr_snaps[d_idx].get(rn, 0)
                v8 = v & 0xFF
                all_vals64.append(v)
                all_vals8.append(v8)
                vals64_by_vip[vip].add(v)
                vals8_by_vip[vip].add(v8)
                visits_by_vip[vip] += 1
                if DEFAULT_STACK_BASE <= v < DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE:
                    in_stack += 1
                if _in_any_range(v, ro_ranges_all):
                    in_ro += 1
                if prev_val64 is not None:
                    transitions += 1
                    if v != prev_val64:
                        changes64 += 1
                    if v8 != prev_val8:
                        changes8 += 1
                prev_val64 = v
                prev_val8 = v8

        if not all_vals64 or transitions == 0 or in_stack > 0:
            continue
        repeated_vips = [v for v, cnt in visits_by_vip.items() if cnt >= 2]
        if not repeated_vips:
            continue
        ro_ratio = in_ro / len(all_vals64)
        if ro_ratio > 0.85:
            continue

        det64 = all(len(vals64_by_vip[v]) == 1 for v in repeated_vips)
        det8 = all(len(vals8_by_vip[v]) == 1 for v in repeated_vips)
        uniq64 = len(set(all_vals64))
        uniq8 = len(set(all_vals8))
        change_rate64 = changes64 / transitions
        change_rate8 = changes8 / transitions

        cand_width: Optional[int] = None
        cand_score = -1.0
        if det64 and uniq64 >= 2 and change_rate64 >= 0.25:
            cand_width = 8 if all(0 <= x <= 0xFF for x in all_vals64) else 64
            cand_score = (
                change_rate64 * 100.0
                + min(uniq64, 50) * 1.5
                + (15.0 - rank * 0.5)
                - ro_ratio * 40.0
            )
        elif det8 and uniq8 >= 3 and change_rate8 >= 0.40:
            # Byte-width rolling key (`r8b`, `bl`, `al`, etc.) with caller/scratch upper bits
            cand_width = 8
            cand_score = (
                change_rate8 * 100.0
                + min(uniq8, 50) * 1.5
                + (15.0 - rank * 0.5)
                - ro_ratio * 40.0
            )

        if cand_width is not None and cand_score > best_score:
            best_score = cand_score
            best_reg = rn
            best_width = cand_width
    return best_reg, best_width


def detect_rolling_key_register(
    traces: Sequence[_DispatchTrace],
    vip_reg: str,
    ro_ranges_all: Sequence[Tuple[int, int]],
) -> Optional[str]:
    """Backward-compatible wrapper returning only the detected rolling-key register name."""
    reg, _width = detect_rolling_key_register_with_width(traces, vip_reg, ro_ranges_all)
    return reg


# ---------------------------------------------------------------------------
# 2. VIP-CFG Partitioning & Super-Block Fusion
# ---------------------------------------------------------------------------

@dataclass
class _VIPExecSlice:
    vip: Any
    steps: List[TraceStep]
    next_vip: Optional[Any]  # None -> architectural return to DEFAULT_RET_SENTINEL


@dataclass
class _VIPSuperBlock:
    header_vip: Any
    vip_chain: List[Any]
    # Multiple observed step traces for this super-block (enables intra-block native Jcc trees!)
    step_traces: List[List[TraceStep]] = field(default_factory=list)
    succ_vips: List[Any] = field(default_factory=list)
    returns: bool = False
    truncated: bool = False
    header_key: Optional[int] = None
    header_key_bits: int = 64
    header_vip_reg: str = ""
    header_key_reg: Optional[str] = None


def _compute_cfg_natural_loops(
    entry_vips: Sequence[Any],
    super_blocks: Dict[Any, _VIPSuperBlock],
) -> Tuple[List[Tuple[Any, Any]], List[Dict[str, Any]]]:
    """
    K08: Compute exact dominance-based CFG back-edges and natural loops on the
    final VIP super-block CFG, cleanly separated from raw trace revisit edges.
    A CFG edge `(u -> h)` is a true back-edge iff `h` dominates `u` (`h in dom[u]`).
    """
    valid_entries = [ev for ev in entry_vips if ev in super_blocks]
    if not valid_entries:
        return [], []

    # 1. Reachable subgraph from `valid_entries` (using synthetic root "__SYN_ROOT__")
    SYN_ROOT: Any = "__SYN_ROOT__"
    succs: Dict[Any, List[Any]] = {SYN_ROOT: list(dict.fromkeys(valid_entries))}
    reachable: List[Any] = []
    seen: Set[Any] = set()
    q = list(valid_entries)
    while q:
        cur = q.pop(0)
        if cur in seen or cur not in super_blocks:
            continue
        seen.add(cur)
        reachable.append(cur)
        sc = [sv for sv in super_blocks[cur].succ_vips if sv in super_blocks]
        succs[cur] = list(dict.fromkeys(sc))
        for sv in succs[cur]:
            if sv not in seen:
                q.append(sv)

    preds: Dict[Any, Set[Any]] = {v: set() for v in reachable}
    preds[SYN_ROOT] = set()
    for u in [SYN_ROOT] + reachable:
        for v in succs.get(u, ()):
            preds[v].add(u)

    # 2. Iterative dominators until fixpoint
    all_nodes = {SYN_ROOT} | set(reachable)
    dom: Dict[Any, Set[Any]] = {SYN_ROOT: {SYN_ROOT}}
    for v in reachable:
        dom[v] = set(all_nodes)

    changed = True
    while changed:
        changed = False
        for v in reachable:
            p_set = preds[v]
            if not p_set:
                new_d = {v}
            else:
                it = iter(p_set)
                inter = set(dom[next(it)])
                for p in it:
                    inter &= dom[p]
                new_d = {v} | inter
            if new_d != dom[v]:
                dom[v] = new_d
                changed = True

    # 3. True dominator back-edges & natural loop bodies (reverse BFS from src stopping at header)
    dom_back_edges: List[Tuple[Any, Any]] = []
    srcs_by_header: Dict[Any, List[Any]] = defaultdict(list)
    for u in reachable:
        for h in succs.get(u, ()):
            if h in dom[u]:
                dom_back_edges.append((u, h))
                if u not in srcs_by_header[h]:
                    srcs_by_header[h].append(u)

    natural_loops: List[Dict[str, Any]] = []
    for h, b_srcs in srcs_by_header.items():
        body: Set[Any] = {h}
        stk = list(b_srcs)
        while stk:
            cur = stk.pop()
            if cur in body:
                continue
            body.add(cur)
            for p in preds.get(cur, ()):
                if p != SYN_ROOT and p not in body:
                    stk.append(p)
        natural_loops.append({
            "header_vip": _vip_node_va(h),
            "body_vips": sorted(_vip_node_va(x) for x in body),
            "back_edge_srcs": sorted(_vip_node_va(x) for x in b_srcs),
        })
    return dom_back_edges, natural_loops


def _partition_traces_into_vip_cfg(
    traces: Sequence[_DispatchTrace],
    vip_reg: Union[str, Sequence[str]],
    ro_ranges_all: Sequence[Tuple[int, int]],
    rolling_key_reg: Optional[str] = None,
    fuse_straight_line: bool = False,
    rolling_key_bits: int = 64,
    rolling_keys_by_vip: Optional[Dict[str, Tuple[Optional[str], int]]] = None,
) -> Tuple[
    List[List[TraceStep]],
    List[Any],
    Dict[Any, _VIPSuperBlock],
    List[Tuple[Any, Any]],
    List[Dict[str, Any]],
    List[Tuple[Any, Any]],
    List[Any],
]:
    """
    Partition dispatch traces into VIP Basic Blocks / super-blocks, supporting BOTH:
      - Single-VIP (`vip_reg="rsi"`): integer node keys `vip_va` (100% backward compatible),
      - Multi-VIP / Dual-VM (`vip_reg=["rsi", "rdi"]`): `(active_reg, vip_va)` node keys
        with independent per-VM rolling keys (`rolling_keys_by_vip`).
    """
    vip_regs_list = [vip_reg] if isinstance(vip_reg, str) else list(vip_reg)
    if not vip_regs_list:
        raise ValueError("vip_reg must name at least one VIP register")
    default_vr = vip_regs_list[0]
    key_map: Dict[str, Tuple[Optional[str], int]] = {}
    if rolling_keys_by_vip:
        key_map.update(rolling_keys_by_vip)
    elif rolling_key_reg is not None:
        for vr in vip_regs_list:
            key_map[vr] = (rolling_key_reg, rolling_key_bits)

    prologue_traces: List[List[TraceStep]] = []
    entry_vips: List[Any] = []
    vip_slices_by_vip: Dict[Any, List[_VIPExecSlice]] = defaultdict(list)
    vip_edges: Dict[Any, List[Any]] = defaultdict(list)
    vip_preds: Dict[Any, Set[Any]] = defaultdict(set)
    vip_returns: Set[Any] = set()
    vip_truncated: Set[Any] = set()
    raw_trace_revisits: List[Tuple[Any, Any]] = []
    back_edges_dfs: List[Tuple[Any, Any]] = []

    def _dedup_valid_dispatches(tr: _DispatchTrace) -> List[Tuple[int, Any]]:
        return _select_dispatch_vips(tr, vip_regs_list, ro_ranges_all)

    for tr in traces:
        # Filter dispatch points to actual VIP transitions (deduping VMP 3.6+ mid-handler junk `jmp reg`)
        valid_dispatches = _dedup_valid_dispatches(tr)
        if not valid_dispatches:
            continue

        d0_idx, v0 = valid_dispatches[0]
        prologue_traces.append(tr.steps[:d0_idx])
        if v0 not in entry_vips:
            entry_vips.append(v0)

        seen_in_trace: Set[Any] = set()
        for k, (s_idx, cur_vip) in enumerate(valid_dispatches):
            seen_in_trace.add(cur_vip)
            e_idx = valid_dispatches[k + 1][0] if k + 1 < len(valid_dispatches) else len(tr.steps)
            nxt_vip = valid_dispatches[k + 1][1] if k + 1 < len(valid_dispatches) else None
            seg_steps = tr.steps[s_idx:e_idx]
            if nxt_vip is not None:
                if nxt_vip in seen_in_trace and (cur_vip, nxt_vip) not in raw_trace_revisits:
                    raw_trace_revisits.append((cur_vip, nxt_vip))
                vip_slices_by_vip[cur_vip].append(_VIPExecSlice(vip=cur_vip, steps=seg_steps, next_vip=nxt_vip))
                if nxt_vip not in vip_edges[cur_vip]:
                    vip_edges[cur_vip].append(nxt_vip)
                vip_preds[nxt_vip].add(cur_vip)
            elif tr.termination_kind in ("return", "stop_va"):
                # K01: ONLY genuine architectural return (or requested `stop_va`) may create a return edge!
                vip_slices_by_vip[cur_vip].append(_VIPExecSlice(vip=cur_vip, steps=seg_steps, next_vip=None))
                vip_returns.add(cur_vip)
            else:
                # K01: Truncated / budget-exhausted / faulted tail MUST NOT synthesize a normal return!
                vip_truncated.add(cur_vip)
                vip_slices_by_vip.setdefault(cur_vip, [])

    if not entry_vips:
        raise RuntimeError(f"No valid VIP dispatches observed in register(s) {vip_regs_list!r}")

    # Iterative DFS from all `entry_vips` to identify candidate loop headers before super-block fusion
    dfs_color: Dict[Any, int] = {}
    for ev in entry_vips:
        if dfs_color.get(ev, 0) != 0:
            continue
        dfs_stack: List[Tuple[Any, int]] = [(ev, 0)]
        dfs_color[ev] = 1
        while dfs_stack:
            u_vip, s_pos = dfs_stack[-1]
            u_succs = vip_edges.get(u_vip, [])
            if s_pos < len(u_succs):
                dfs_stack[-1] = (u_vip, s_pos + 1)
                v_vip = u_succs[s_pos]
                c = dfs_color.get(v_vip, 0)
                if c == 0:
                    dfs_color[v_vip] = 1
                    dfs_stack.append((v_vip, 0))
                elif c == 1:
                    if (u_vip, v_vip) not in back_edges_dfs:
                        back_edges_dfs.append((u_vip, v_vip))
            else:
                dfs_color[u_vip] = 2
                dfs_stack.pop()

    # Determine VIP Basic Block headers (including ALL `entry_vips` for K05 order-invariance!)
    all_vips = list(vip_slices_by_vip.keys())
    back_targets = {dst for _src, dst in back_edges_dfs}
    if not fuse_straight_line:
        headers: Set[Any] = set(all_vips) | set(entry_vips) | back_targets
    else:
        headers = set(entry_vips) | back_targets
        for v in all_vips:
            if len(vip_preds.get(v, ())) > 1:
                headers.add(v)
            succs_v = vip_edges.get(v, [])
            if len(succs_v) > 1 or (len(succs_v) >= 1 and (v in vip_returns or v in vip_truncated)):
                headers.update(succs_v)
            if v in vip_truncated:
                headers.add(v)
            # Always start a new super-block at VM context switches (`rsi` <-> `rdi`)!
            v_reg = _vip_node_reg(v, default_vr)
            for sv in succs_v:
                if _vip_node_reg(sv, default_vr) != v_reg:
                    headers.add(sv)

    # Fuse straight-line VIP chains starting at each header
    super_blocks: Dict[Any, _VIPSuperBlock] = {}
    vip_to_header: Dict[Any, Any] = {}
    for h in sorted(headers, key=lambda x: all_vips.index(x) if x in all_vips else 0):
        chain = [h]
        vip_to_header[h] = h
        cur = h
        h_reg = _vip_node_reg(h, default_vr)
        while True:
            succs_c = vip_edges.get(cur, [])
            if len(succs_c) == 1 and cur not in vip_returns and cur not in vip_truncated:
                nxt = succs_c[0]
                if nxt not in headers and nxt not in chain and _vip_node_reg(nxt, default_vr) == h_reg:
                    chain.append(nxt)
                    vip_to_header[nxt] = h
                    cur = nxt
                    continue
            break
        k_reg, k_bits = key_map.get(h_reg, (None, 64))
        sb = _VIPSuperBlock(
            header_vip=h,
            vip_chain=chain,
            succ_vips=list(vip_edges.get(chain[-1], [])),
            returns=(chain[-1] in vip_returns),
            truncated=(chain[-1] in vip_truncated),
            header_vip_reg=h_reg,
            header_key_reg=k_reg,
            header_key_bits=k_bits,
        )
        super_blocks[h] = sb

    # Collect fused trace segments (and exact header rolling-key values) for each super-block
    header_keys: Dict[Any, Set[int]] = defaultdict(set)
    header_keys_lo8: Dict[Any, Set[int]] = defaultdict(set)
    for tr in traces:
        valid_dispatches = _dedup_valid_dispatches(tr)
        k = 0
        while k < len(valid_dispatches):
            s_idx, v = valid_dispatches[k]
            if v in super_blocks:
                sb = super_blocks[v]
                if sb.header_key_reg is not None:
                    kv = tr.gpr_snaps[s_idx].get(sb.header_key_reg, 0)
                    header_keys[v].add(kv)
                    header_keys_lo8[v].add(kv & 0xFF)
                ch_len = len(sb.vip_chain)
                if (
                    k + ch_len <= len(valid_dispatches)
                    and [valid_dispatches[k + j][1] for j in range(ch_len)] == sb.vip_chain
                ):
                    is_last_in_trace = (k + ch_len) >= len(valid_dispatches)
                    if is_last_in_trace and tr.termination_kind not in ("return", "stop_va"):
                        k += ch_len
                        continue
                    e_idx = valid_dispatches[k + ch_len][0] if not is_last_in_trace else len(tr.steps)
                    sb.step_traces.append(tr.steps[s_idx:e_idx])
                    k += ch_len
                    continue
            k += 1

    # Assign deterministic rolling-key constants per VM register group independently
    for vr in vip_regs_list:
        vr_sbs = [sb for sb in super_blocks.values() if sb.header_vip_reg == vr and sb.header_key_reg is not None]
        if not vr_sbs:
            continue
        k_reg, k_bits = key_map.get(vr, (None, 64))
        use_lo8 = (k_bits == 8)
        if not use_lo8:
            any_multi64 = any(len(header_keys.get(sb.header_vip, ())) > 1 for sb in vr_sbs)
            all_det8 = all(len(header_keys_lo8.get(sb.header_vip, ())) <= 1 for sb in vr_sbs)
            if any_multi64 and all_det8 and any(header_keys_lo8.get(sb.header_vip) for sb in vr_sbs):
                use_lo8 = True
        for sb in vr_sbs:
            hv = sb.header_vip
            if use_lo8:
                ks8 = header_keys_lo8.get(hv)
                if ks8 and len(ks8) == 1:
                    sb.header_key = next(iter(ks8))
                    sb.header_key_bits = 8
            else:
                ks = header_keys.get(hv)
                if ks and len(ks) == 1:
                    kv = next(iter(ks))
                    sb.header_key = kv
                    sb.header_key_bits = 8 if 0 <= kv <= 0xFF else 64

    # K08: Compute exact dominance-based CFG back-edges & natural loops, distinct from trace revisits!
    dom_back_edges, natural_loops = _compute_cfg_natural_loops(entry_vips, super_blocks)
    trace_revisit_edges = list(
        dict.fromkeys((vip_to_header.get(src, src), vip_to_header.get(dst, dst)) for src, dst in raw_trace_revisits)
    )
    trunc_sorted = sorted(vip_truncated, key=lambda x: (_vip_node_reg(x, default_vr), _vip_node_va(x)))
    return (
        prologue_traces,
        entry_vips,
        super_blocks,
        dom_back_edges,
        natural_loops,
        trace_revisit_edges,
        trunc_sorted,
    )


# ---------------------------------------------------------------------------
# 3. Cyclic Multi-Block LLVM IR Emitter (`_VIPCFGEmitter`)
# ---------------------------------------------------------------------------

class _VIPCFGEmitter(_ConcolicTraceEmitter):
    """
    Emits ONE unified cyclic LLVM IR function `@<func_name>(...)` containing:
      - `entry:` -> prologue up to first VIP dispatch -> `br label %vip_<first_vip:x>`
      - One LLVM basic block (or micro-trace-tree for native-Jcc handlers) per
        fused VIP super-block `%vip_<header_vip:x>`, seeding `%reg_<vip_reg> = <header_vip>`
        at block entry so ALL bytecode loads constant-fold while loop back-edges
        remain genuine LLVM CFG cycles (`br i1 %cond, label %vip_head, label %vip_exit`)!
    """

    def __init__(
        self,
        lifter: CFGLifter,
        func_name: str,
        entry_va: int,
        vip_reg: str,
        prologue_steps: Sequence[TraceStep] = (),
        first_vip: int = 0,
        super_blocks: Dict[int, _VIPSuperBlock] = None,
        entry_sp: int = 0,
        min_sp: int = 0,
        vm_scratch_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        rolling_key_reg: Optional[str] = None,
        rolling_key_bits: Optional[int] = None,
        strict_dispatch_guards: bool = True,
        bail_marker_call: bool = True,
        prologue_traces: Optional[Sequence[List[TraceStep]]] = None,
        entry_vips: Optional[Sequence[int]] = None,
        callee_summaries: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(
            lifter,
            func_name=func_name,
            entry_va=entry_va,
            root=None,
            all_nodes=[],
            entry_sp=entry_sp,
            min_sp=min_sp,
            vm_scratch_ranges=vm_scratch_ranges,
            emit_ind_jmp_anchors=False,
            callee_summaries=callee_summaries,
        )
        self.vip_reg = vip_reg
        self.rolling_key_reg = rolling_key_reg
        self.prologue_traces: List[List[TraceStep]] = (
            [list(pt) for pt in prologue_traces]
            if prologue_traces is not None
            else ([list(prologue_steps)] if prologue_steps else [[]])
        )
        self.prologue_steps = list(self.prologue_traces[0]) if self.prologue_traces else []
        self.entry_vips: List[int] = (
            list(dict.fromkeys(entry_vips))
            if entry_vips
            else ([first_vip] if first_vip else [])
        )
        self.first_vip = self.entry_vips[0] if self.entry_vips else first_vip
        self.super_blocks = super_blocks or {}
        self.strict_dispatch_guards = strict_dispatch_guards
        self.bail_marker_call = bail_marker_call
        self._guard_seq = 0
        self.traces_fully_merged: int = 0
        self.traces_partially_merged: int = 0
        self.traces_dropped_va_mismatch: int = 0
        self.merge_warnings: List[str] = []
        # Determine active rolling-key width soundly: if detected as 8-bit or all observed
        # header keys fit in 8 bits (e.g. byte-wise `mov r8b, imm` rolling keys), guard and
        # seed ONLY the low 8 bits so arbitrary caller upper bits never trigger false bails
        # and any handler reading upper bits retains their exact symbolic value.
        key_sbs = [sb for sb in self.super_blocks.values() if sb.header_key is not None]
        if rolling_key_bits == 8 or (
            rolling_key_reg
            and key_sbs
            and (
                any(sb.header_key_bits == 8 for sb in key_sbs)
                or all(0 <= sb.header_key <= 0xFF for sb in key_sbs)
            )
        ):
            self.rolling_key_bits = 8
        else:
            self.rolling_key_bits = 64

    def _emit_key_match(self, cur_k_i64: str, expected_key: int, key_bits: Optional[int] = None) -> str:
        eff_bits = key_bits if key_bits is not None else self.rolling_key_bits
        kc = self.t()
        if eff_bits == 8:
            lo = self.t()
            self.emit_line(f"  {lo} = trunc i64 {cur_k_i64} to i8")
            self.emit_line(f"  {kc} = icmp eq i8 {lo}, {expected_key & 0xFF}")
        else:
            self.emit_line(f"  {kc} = icmp eq i64 {cur_k_i64}, {expected_key}")
        return kc

    def _seed_header_key(self, expected_key: int, key_reg: Optional[str] = None, key_bits: Optional[int] = None) -> None:
        eff_reg = key_reg if key_reg is not None else self.rolling_key_reg
        if not eff_reg:
            return
        eff_bits = key_bits if key_bits is not None else self.rolling_key_bits
        if eff_bits == 8:
            # Preserve bits [63:8] while seeding verified low byte [7:0]!
            cur_k, _ = self._read_reg(eff_reg)
            hi = self.t()
            comb = self.t()
            self.emit_line(f"  {hi} = and i64 {cur_k}, -256")
            self.emit_line(f"  {comb} = or i64 {hi}, {expected_key & 0xFF}")
            self._write_reg(eff_reg, comb, 64)
        else:
            self._write_reg(eff_reg, str(expected_key), 64)

    def _emit_guarded_jump(self, target_vip: Any, check_vip: bool = False) -> None:
        """Jump to target VIP block, soundly guarding its active `vip_reg` (K02) and rolling key."""
        tsb = self.super_blocks.get(target_vip)
        dst_reg = tsb.header_vip_reg if (tsb is not None and tsb.header_vip_reg) else _vip_node_reg(target_vip, self.vip_reg)
        dst_va = _vip_node_va(target_vip)
        dst_lbl = _vip_node_label(target_vip)
        dst_kreg = tsb.header_key_reg if tsb is not None else self.rolling_key_reg
        conds: List[str] = []
        if check_vip:
            nxt_v, _ = self._read_reg(dst_reg)
            vc = self.t()
            self.emit_line(f"  {vc} = icmp eq i64 {nxt_v}, {dst_va}")
            conds.append(vc)
        if dst_kreg and tsb is not None and tsb.header_key is not None:
            cur_k, _ = self._read_reg(dst_kreg)
            conds.append(self._emit_key_match(cur_k, tsb.header_key, key_bits=tsb.header_key_bits))
        if not conds:
            self.emit_line(f"  br label %{dst_lbl}")
        elif len(conds) == 1:
            self.emit_line(f"  br i1 {conds[0]}, label %{dst_lbl}, label %vip_bail")
        else:
            comb = self.t()
            self.emit_line(f"  {comb} = and i1 {conds[0]}, {conds[1]}")
            self.emit_line(f"  br i1 {comb}, label %{dst_lbl}, label %vip_bail")

    def _emit_targets_dispatch(self, targets: Sequence[Any]) -> None:
        """Emit an exact guarded VIP (+ rolling-key) dispatch to `targets`, bailing on unseen values."""
        succs = list(dict.fromkeys(targets))
        if not succs:
            self.emit_line("  br label %vip_bail")
            return
        if len(succs) == 1:
            self._emit_guarded_jump(succs[0], check_vip=self.strict_dispatch_guards)
            return

        dst_regs = [
            (
                self.super_blocks[sv].header_vip_reg
                if (sv in self.super_blocks and self.super_blocks[sv].header_vip_reg)
                else _vip_node_reg(sv, self.vip_reg)
            )
            for sv in succs
        ]
        same_reg = len(set(dst_regs)) == 1
        any_key = any(
            (sv in self.super_blocks and self.super_blocks[sv].header_key_reg and self.super_blocks[sv].header_key is not None)
            for sv in succs
        )
        if same_reg and not any_key:
            nxt_vip, _ = self._read_reg(dst_regs[0])
            self.emit_line(f"  switch i64 {nxt_vip}, label %vip_bail [")
            for sv in succs:
                self.emit_line(f"    i64 {_vip_node_va(sv)}, label %{_vip_node_label(sv)}")
            self.emit_line("  ]")
        else:
            # Read each needed register once at dispatch boundary before conditional branches
            reg_vals: Dict[str, str] = {}
            for r_need in dict.fromkeys(dst_regs):
                reg_vals[r_need], _ = self._read_reg(r_need)
            kreg_vals: Dict[str, str] = {}
            for sv in succs:
                tsb = self.super_blocks.get(sv)
                if tsb is not None and tsb.header_key_reg and tsb.header_key is not None:
                    if tsb.header_key_reg not in kreg_vals:
                        kreg_vals[tsb.header_key_reg], _ = self._read_reg(tsb.header_key_reg)
            self._guard_seq += 1
            gid = self._guard_seq
            for idx_s, sv in enumerate(succs):
                if idx_s > 0:
                    self.emit_line(f"vip_chk_{gid}_{idx_s}:")
                vc = self.t()
                self.emit_line(f"  {vc} = icmp eq i64 {reg_vals[dst_regs[idx_s]]}, {_vip_node_va(sv)}")
                tsb = self.super_blocks.get(sv)
                if tsb is not None and tsb.header_key_reg and tsb.header_key is not None:
                    kc = self._emit_key_match(kreg_vals[tsb.header_key_reg], tsb.header_key, key_bits=tsb.header_key_bits)
                    mc = self.t()
                    self.emit_line(f"  {mc} = and i1 {vc}, {kc}")
                else:
                    mc = vc
                else_lbl = f"vip_chk_{gid}_{idx_s + 1}" if (idx_s + 1) < len(succs) else "vip_bail"
                self.emit_line(f"  br i1 {mc}, label %{_vip_node_label(sv)}, label %{else_lbl}")

    def _emit_vip_dispatch_terminator(self, sb: _VIPSuperBlock) -> None:
        succs = sb.succ_vips
        if not succs:
            # K01: Only emit architectural return when block was observed returning to sentinel
            # and NOT truncated/faulted!
            if sb.returns and not sb.truncated:
                rv, _ = self._read_reg("rax")
                self.emit_line(f"  ret i64 {rv}")
            else:
                self.emit_line("  br label %vip_bail")
            return
        self._emit_targets_dispatch(succs)

    def _build_micro_trace_tree(
        self,
        step_traces: Sequence[List[TraceStep]],
        context: str = "",
    ) -> Tuple[Optional[_TraceNode], int, Set[int]]:
        """
        Merge observed executions of ONE prologue or VIP super-block into a
        prefix-shared Jcc tree, recording K05 merge telemetry (fully merged,
        partially merged, dropped VA mismatch) and the exact set of node IDs
        where BOTH taken & not-taken Jcc arms were observed (even if one arm
        has 0 remaining instructions before exiting the super-block!).
        """
        non_empty = [list(tr) for tr in step_traces if tr]
        if not non_empty:
            return None, 0, set()
        nid = 0
        split_ids: Set[int] = set()

        def mk(st: TraceStep) -> _TraceNode:
            nonlocal nid
            nid += 1
            return _TraceNode(nid, st)

        def chain(sl: Sequence[TraceStep]) -> Optional[_TraceNode]:
            if not sl:
                return None
            hd = mk(sl[0])
            pr = hd
            for st in sl[1:]:
                nx = mk(st)
                pr.next_node = nx
                pr = nx
            return hd

        root = chain(non_empty[0])
        self.traces_fully_merged += 1
        splits = 0
        for ti, extra in enumerate(non_empty[1:], start=1):
            cur = root
            idx = 0
            merged_split = False
            va_mismatch = False
            while cur is not None and idx < len(extra):
                st = extra[idx]
                if cur.step.va != st.va:
                    va_mismatch = True
                    self.traces_dropped_va_mismatch += 1
                    self.merge_warnings.append(
                        f"{context}: trace #{ti} dropped on VA mismatch at step {idx} "
                        f"(got 0x{st.va:x}, expected 0x{cur.step.va:x})"
                    )
                    break
                if cur.step.jcc_taken is not None and st.jcc_taken is not None:
                    if cur.id in split_ids:
                        cur = cur.taken_node if st.jcc_taken else cur.not_taken_node
                        idx += 1
                        continue
                    if cur.step.jcc_taken != st.jcc_taken:
                        old_c = cur.next_node
                        new_c = chain(extra[idx + 1 :])
                        cur.next_node = None
                        if cur.step.jcc_taken:
                            cur.taken_node = old_c
                            cur.not_taken_node = new_c
                        else:
                            cur.not_taken_node = old_c
                            cur.taken_node = new_c
                        split_ids.add(cur.id)
                        splits += 1
                        merged_split = True
                        self.traces_fully_merged += 1
                        break
                cur = cur.next_node
                idx += 1
            if not merged_split and not va_mismatch:
                if cur is None and idx == len(extra):
                    self.traces_fully_merged += 1
                else:
                    self.traces_partially_merged += 1
                    self.merge_warnings.append(
                        f"{context}: trace #{ti} partially merged (matched {idx}/{len(extra)} steps)"
                    )
        return root, splits, split_ids

    def _emit_single_sided_jcc_guard(self, step: TraceStep, mn: str, label_prefix: str) -> bool:
        """
        Soundly guard a native `Jcc` inside a prologue or VIP super-block when
        ONLY ONE branch direction was observed across all traces (prevents silent
        branch dropping / false PASS on unseen conditions or unseen loop exits!).

        Returns `True` if execution bailed unconditionally (unobserved Jcc direction),
        or `False` when control continues in the freshly started guarded continuation block.
        """
        if not self.strict_dispatch_guards:
            self.unguarded_jccs += 1
            self.unguarded_jcc_vas.append(step.va)
            return False
        if step.jcc_taken is None:
            self.emit_line("  br label %vip_bail")
            return True
        cond = self._eval_cc(JCC_MAP[mn])
        self._guard_seq += 1
        cont_lbl = f"{label_prefix}_jg_{self._guard_seq}"
        if step.jcc_taken:
            self.emit_line(f"  br i1 {cond}, label %{cont_lbl}, label %vip_bail")
        else:
            self.emit_line(f"  br i1 {cond}, label %vip_bail, label %{cont_lbl}")
        self.emit_line(f"{cont_lbl}:")
        self._block_const_regs.clear()
        return False

    def _emit_step_tree_region(
        self,
        step_traces: Sequence[List[TraceStep]],
        label_prefix: str,
        arg_regs: Sequence[str],
        finish_fn: Callable[[], None],
        *,
        can_return_at_leaf: bool = False,
        context: str = "",
    ) -> None:
        """
        K05 & K10 unified trace-region emitter shared identically by prologue,
        straight-line VIP blocks, AND multi-branch micro-trace-tree VIP blocks so
        merging, native Jcc branching, single-sided Jcc bail guards, and
        unsupported-instruction recording behave 100% uniformly everywhere!
        """
        micro_root, n_splits, split_ids = self._build_micro_trace_tree(step_traces, context=context)
        if micro_root is None:
            finish_fn()
            return

        if n_splits == 0:
            self._unsupported_context = f"{context}:linear"
            cur: Optional[_TraceNode] = micro_root
            returned = False
            while cur is not None:
                step = cur.step
                ins = self._disasm_step(step)
                if ins is None:
                    self._record_unsupported(step.va, "undisasm", step.raw.hex())
                    cur = cur.next_node
                    continue
                mn = ins.mnemonic.lower()
                if mn in JCC_MAP:
                    fall_va = step.va + step.size
                    tgt_va = (
                        int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                        if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM
                        else 0
                    )
                    if tgt_va == fall_va:
                        cur = cur.next_node
                        continue
                    if self._emit_single_sided_jcc_guard(step, mn, label_prefix):
                        returned = True
                        break
                    cur = cur.next_node
                    continue
                st = self._emit_step_body(
                    step,
                    ins,
                    arg_regs,
                    is_final_step=(can_return_at_leaf and cur.next_node is None),
                    chunk_mode=False,
                )
                if st == "return":
                    returned = True
                    break
                cur = cur.next_node
            if not returned:
                finish_fn()
            return

        self._unsupported_context = f"{context}:tree"
        self.emit_line(f"  br label %{label_prefix}_n_{micro_root.id}")
        emitted_n: Set[int] = set()
        work_n: List[_TraceNode] = [micro_root]
        empty_fin_lbls: List[str] = []
        while work_n:
            hd = work_n.pop(0)
            if hd.id in emitted_n:
                continue
            emitted_n.add(hd.id)
            self._block_const_regs.clear()
            self.emit_line(f"{label_prefix}_n_{hd.id}:")
            cur = hd
            returned = False
            branched = False
            while cur is not None:
                step = cur.step
                ins = self._disasm_step(step)
                if ins is None:
                    self._record_unsupported(step.va, "undisasm", step.raw.hex())
                    cur = cur.next_node
                    continue
                mn = ins.mnemonic.lower()
                if mn in JCC_MAP:
                    fall_va = step.va + step.size
                    tgt_va = (
                        int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                        if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM
                        else 0
                    )
                    if tgt_va == fall_va:
                        cur = cur.next_node
                        continue
                    if cur.id in split_ids:
                        cond = self._eval_cc(JCC_MAP[mn])
                        if cur.taken_node is not None:
                            t_lbl = f"{label_prefix}_n_{cur.taken_node.id}"
                            work_n.append(cur.taken_node)
                        else:
                            t_lbl = f"{label_prefix}_fin_t_{cur.id}"
                            empty_fin_lbls.append(t_lbl)
                        if cur.not_taken_node is not None:
                            nt_lbl = f"{label_prefix}_n_{cur.not_taken_node.id}"
                            work_n.append(cur.not_taken_node)
                        else:
                            nt_lbl = f"{label_prefix}_fin_f_{cur.id}"
                            empty_fin_lbls.append(nt_lbl)
                        self.emit_line(f"  br i1 {cond}, label %{t_lbl}, label %{nt_lbl}")
                        branched = True
                        break
                    if self._emit_single_sided_jcc_guard(step, mn, label_prefix):
                        returned = True
                        break
                    cur = cur.next_node
                    continue
                st = self._emit_step_body(
                    step,
                    ins,
                    arg_regs,
                    is_final_step=(can_return_at_leaf and cur.next_node is None),
                    chunk_mode=False,
                )
                if st == "return":
                    returned = True
                    break
                cur = cur.next_node
            if not returned and not branched:
                finish_fn()

        for fin_lbl in empty_fin_lbls:
            self._block_const_regs.clear()
            self.emit_line(f"{fin_lbl}:")
            finish_fn()

    def emit_vip_cfg_module(self) -> str:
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

        # K05: Merge ALL observed prologue traces (handling prologue Jccs & multi-entry VIPs!)
        self._block_const_regs.clear()
        self._emit_step_tree_region(
            self.prologue_traces,
            label_prefix="pro",
            arg_regs=arg_regs,
            finish_fn=lambda: self._emit_targets_dispatch(self.entry_vips),
            can_return_at_leaf=False,
            context="prologue",
        )
        self.emit_line("")

        # Emit each VIP super-block using the exact same unified step-tree emitter (K10)!
        for hvip, sb in self.super_blocks.items():
            self._block_const_regs.clear()
            lbl_name = _vip_node_label(hvip)
            pfx_name = _vip_node_prefix(hvip)
            h_reg = sb.header_vip_reg or _vip_node_reg(hvip, self.vip_reg)
            h_va = _vip_node_va(hvip)
            self.emit_line(f"{lbl_name}:")
            if not sb.step_traces:
                # K01: Truncated/unobserved block body -> route explicitly to %vip_bail (never silent ret!)
                self.emit_line("  br label %vip_bail")
                self.emit_line("")
                continue
            self._write_reg(h_reg, str(h_va), 64)
            k_reg = sb.header_key_reg if sb.header_key_reg is not None else self.rolling_key_reg
            if k_reg and sb.header_key is not None:
                self._seed_header_key(sb.header_key, key_reg=k_reg, key_bits=sb.header_key_bits)

            self._emit_step_tree_region(
                sb.step_traces,
                label_prefix=pfx_name,
                arg_regs=arg_regs,
                finish_fn=lambda _sb=sb: self._emit_vip_dispatch_terminator(_sb),
                can_return_at_leaf=(sb.returns and not sb.truncated and not sb.succ_vips),
                context=lbl_name,
            )
            self.emit_line("")

        self.emit_line("vip_bail:")
        if self.bail_marker_call:
            self._intrinsic("declare i64 @__artex_vm_bail(i32, i64, i64) cold")
            self.emit_line("  %__vip_bail_v = call i64 @__artex_vm_bail(i32 -1, i64 0, i64 0)")
            self.emit_line("  ret i64 %__vip_bail_v")
        else:
            self.emit_line("  ret i64 -1")
        self.emit_line("}")
        return "\n".join(self._build_module_header() + self.lines) + "\n"


# ---------------------------------------------------------------------------
# 4. Public VIPCFGLifter API
# ---------------------------------------------------------------------------

class VIPCFGLifter:
    """
    VIP-level cyclic CFG & loop-recovery devirtualizer.
    """

    def __init__(
        self,
        image: CodeImage,
        abi: str = "win64",
        mock_handlers: Optional[Dict[str, MockFn]] = None,
        address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
        external_calls: Optional[Dict[int, ExternalCallSpec]] = None,
        vm_scratch_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        auto_outline_vm_exits: bool = False,
        callee_summaries: Optional[Dict[str, Any]] = None,
        fixed_rdtsc: RDTSCSpec = None,
    ):
        self.image = image
        self.abi = abi
        self.mock_handlers = dict(mock_handlers or {})
        self.address_mocks = dict(address_mocks or {})
        self.external_calls = dict(external_calls or {})
        self.vm_scratch_ranges = list(vm_scratch_ranges or ())
        self.auto_outline_vm_exits = auto_outline_vm_exits
        self.callee_summaries = dict(callee_summaries or {})
        self.fixed_rdtsc = fixed_rdtsc

    def lift_vip_cfg(
        self,
        entry_va: int,
        seeds: Sequence[TestVector],
        func_name: Optional[str] = None,
        vip_reg: Optional[Union[str, Sequence[str]]] = None,
        rolling_key_reg: Optional[str] = None,
        auto_detect_rolling_key: bool = True,
        allow_multi_vip: bool = True,
        optimize: bool = True,
        run_mba_pass: bool = True,
        compile_obj: bool = False,
        max_steps: int = 250_000,
        auto_rwx_split: bool = True,
        fold_teb_peb: bool = True,
        strict_dispatch_guards: bool = True,
        bail_marker_call: bool = True,
        stop_vas: Optional[Iterable[int]] = None,
    ) -> VIPCFGLiftResult:
        if not seeds:
            raise ValueError("lift_vip_cfg requires at least one concrete TestVector seed")
        if not func_name:
            func_name = f"devirt_loop_{entry_va:x}"

        traces: List[_DispatchTrace] = []
        ret_vals: List[int] = []
        errors: List[str] = []
        all_written: Set[int] = set()
        for tv in seeds:
            tr = _trace_with_dispatch_snaps(
                self.image,
                entry_va,
                tv,
                abi=self.abi,
                mock_handlers=self.mock_handlers,
                address_mocks=self.address_mocks,
                max_steps=max_steps,
                auto_outline_vm_exits=self.auto_outline_vm_exits,
                fixed_rdtsc=self.fixed_rdtsc,
                stop_vas=stop_vas,
            )
            if not tr.steps:
                raise RuntimeError(f"Empty trace for seed {tv.name!r}: {tr.error}")
            traces.append(tr)
            ret_vals.append(tr.ret_val)
            if tr.error:
                errors.append(f"{tv.name}: {tr.error}")
            all_written.update(tr.written_pages)

        eff_vip_regs: List[str]
        if vip_reg is not None:
            eff_vip_regs = [vip_reg] if isinstance(vip_reg, str) else list(vip_reg)
        elif allow_multi_vip:
            eff_vip_regs = detect_vip_registers(self.image, traces)
        else:
            s_vr = detect_vip_register(self.image, traces)
            eff_vip_regs = [s_vr] if s_vr else []
        if not eff_vip_regs:
            raise RuntimeError("Could not auto-detect `vip_reg`; pass `vip_reg='rsi'` (or `['rsi', 'rdi']`) explicitly")
        is_multi_vip = len(eff_vip_regs) >= 2
        eff_vip_reg_label = ",".join(eff_vip_regs) if is_multi_vip else eff_vip_regs[0]

        if auto_rwx_split:
            scratch_ranges, extra_ro_ranges = _split_rwx_ranges(
                self.image, all_written, self.vm_scratch_ranges
            )
        else:
            scratch_ranges = _merge_ranges(self.vm_scratch_ranges)
            extra_ro_ranges = []

        ro_all = list(self.image.ro_ranges) + list(extra_ro_ranges) + list(self.image.rwx_exec_ranges)
        rolling_keys_by_vip: Dict[str, Tuple[Optional[str], int]] = {}
        eff_key_reg = rolling_key_reg
        eff_key_bits = 64
        if is_multi_vip:
            if eff_key_reg is not None:
                for vr in eff_vip_regs:
                    rolling_keys_by_vip[vr] = (eff_key_reg, 64)
            elif auto_detect_rolling_key:
                for vr in eff_vip_regs:
                    kr, kw = detect_rolling_key_register_with_width(
                        traces, vr, ro_all, vip_regs_context=eff_vip_regs
                    )
                    rolling_keys_by_vip[vr] = (kr, kw)
                first_k = next(((kr, kw) for kr, kw in rolling_keys_by_vip.values() if kr is not None), (None, 64))
                eff_key_reg, eff_key_bits = first_k
        else:
            if eff_key_reg is None and auto_detect_rolling_key:
                eff_key_reg, eff_key_bits = detect_rolling_key_register_with_width(traces, eff_vip_regs[0], ro_all)
            rolling_keys_by_vip[eff_vip_regs[0]] = (eff_key_reg, eff_key_bits)

        (
            prologue_traces,
            entry_vips,
            super_blocks,
            back_edges,
            natural_loops,
            trace_revisit_edges,
            truncated_vips,
        ) = _partition_traces_into_vip_cfg(
            traces,
            eff_vip_regs if is_multi_vip else eff_vip_regs[0],
            ro_all,
            rolling_key_reg=(None if is_multi_vip else eff_key_reg),
            fuse_straight_line=(not strict_dispatch_guards),
            rolling_key_bits=eff_key_bits,
            rolling_keys_by_vip=(rolling_keys_by_vip if is_multi_vip else None),
        )

        extra_mem_blobs = (
            list(build_synthetic_teb_peb_blobs(True, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, self.image.image_base))
            + [(DEFAULT_RET_SENTINEL, b"\x90" * 16)]
            if fold_teb_peb
            else []
        )

        entry_sp = traces[0].steps[0].sp
        min_sp = min(st.sp for tr in traces for st in tr.steps)
        base_lifter = CFGLifter(self.image, abi=self.abi, external_calls=self.external_calls,
                                entry_arg_count=max(len(tv.args) for tv in seeds))
        em = _VIPCFGEmitter(
            base_lifter,
            func_name=func_name,
            entry_va=entry_va,
            vip_reg=eff_vip_regs[0],
            prologue_traces=prologue_traces,
            entry_vips=entry_vips,
            super_blocks=super_blocks,
            entry_sp=entry_sp,
            min_sp=min_sp,
            vm_scratch_ranges=scratch_ranges,
            rolling_key_reg=(None if is_multi_vip else eff_key_reg),
            rolling_key_bits=eff_key_bits,
            strict_dispatch_guards=strict_dispatch_guards,
            bail_marker_call=bail_marker_call,
            callee_summaries=self.callee_summaries,
        )
        raw_ll = em.emit_vip_cfg_module()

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
                run_mba=run_mba_pass,
                guard_vm_jcc=False,  # CFG edges already explicitly modeled via VIP blocks!
            )
            opt_ll = fp_res.opt_ll
        else:
            opt_ll = raw_ll

        # Detect whether any open dispatch bail or truncated-trace bail survived optimization!
        # Count ONLY call sites (never `declare i64 @__artex_vm_bail(...)` lines!).
        open_bail_calls = len(re.findall(r"\bcall\s+i64\s+@__artex_vm_bail\s*\(", opt_ll))
        has_open_bail = (open_bail_calls > 0) or ("vip_bail:" in opt_ll)
        if not bail_marker_call and "vip_bail:" in opt_ll:
            open_bail_calls = max(open_bail_calls, 1)

        obj_bytes = compile_ll_to_coff_obj(opt_ll) if compile_obj else None
        branch_vips = [
            (_vip_node_va(hv), [_vip_node_va(sv) for sv in sb.succ_vips])
            for hv, sb in super_blocks.items()
            if len(sb.succ_vips) > 1
        ]
        uniq_vips = sum(len(sb.vip_chain) for sb in super_blocks.values())
        return VIPCFGLiftResult(
            func_name=func_name,
            entry_va=entry_va,
            vip_reg=eff_vip_reg_label,
            vip_blocks_count=len(super_blocks),
            unique_vips=uniq_vips,
            back_edges=[(_vip_node_va(u), _vip_node_va(v)) for u, v in back_edges],
            branch_vips=branch_vips,
            steps_traced=sum(len(tr.steps) for tr in traces),
            unsupported_insns=em.unsupported,
            raw_ll=raw_ll,
            opt_ll=opt_ll,
            fixpoint=fp_res,
            obj_bytes=obj_bytes,
            trace_ret_vals=ret_vals,
            trace_complete=(len(errors) == 0 and len(truncated_vips) == 0),
            trace_error="; ".join(errors),
            rolling_key_reg=eff_key_reg,
            truncated_vips=[_vip_node_va(v) for v in truncated_vips],
            has_open_dispatch_bail=has_open_bail,
            open_bail_count=open_bail_calls,
            seeds_used=list(seeds),
            entry_vips=[_vip_node_va(v) for v in entry_vips],
            natural_loops=natural_loops,
            trace_revisit_edges=[(_vip_node_va(u), _vip_node_va(v)) for u, v in trace_revisit_edges],
            traces_fully_merged=em.traces_fully_merged,
            traces_partially_merged=em.traces_partially_merged,
            traces_dropped_va_mismatch=em.traces_dropped_va_mismatch,
            merge_warnings=list(em.merge_warnings),
            unsupported_records=list(em.unsupported_records),
            unguarded_jccs=em.unguarded_jccs,
            unguarded_jcc_vas=list(em.unguarded_jcc_vas),
            rolling_key_bits=em.rolling_key_bits,
            stopped_at_stop_vas=sorted({tr.stopped_va for tr in traces if tr.stopped_va is not None}),
            vip_regs=list(eff_vip_regs),
            rolling_key_regs_by_vip=dict(rolling_keys_by_vip),
        )
