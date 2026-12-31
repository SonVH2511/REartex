"""
vm_probe.py — Safe Unicorn + Triton VM Reconnaissance & Handler Semantic Summarizer.

Designed as Stage 1 of REartex's private `deobf-kits/custom-vm-llvm/` agent toolkit.
Zero host execution: emulates suspect VM entries strictly inside Unicorn and extracts
per-handler symbolic semantics + polymorphic clusters via Triton so an AI analyst can
understand an unknown custom VM (switch-based, table-dispatched, direct-threaded,
rolling-key encrypted, or stack-based) in a single tool call.

Core capabilities:
  1. `scan_handler_tables(pe_path_or_image)` — static scan of .rdata/.data for
     contiguous arrays of valid executable code pointers (candidate VM handler tables).
  2. `trace_vm(...)` — safe Unicorn execution trace detecting:
     - Indirect jump/call hubs (dispatcher candidates) & direct-threaded chains
     - Executed handler entry VAs with visit counts & exit kinds (`ret` / `jmp_ind` / `rop_ret`)
     - Constant VM context register (e.g. `rcx = VM*`) & accessed struct offsets
     - Bytecode stream read hotspots (base VA, stride, unique byte values)
  3. `analyze_handler_triton(...)` — hybrid concrete+symbolic Triton analysis of one
     handler (supports `ret`, direct-threaded `jmp`, and stack-VM symbolic addresses via
     `mem.getLeaAst()` + `setConcreteVariableValue`).
  4. `cluster_handlers(...)` — groups polymorphic handler clones by semantic signature.
  5. `format_probe_summary(...)` — compact text/JSON report for fast agent consumption.
"""

from __future__ import annotations

import json
import struct
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import capstone
from capstone import x86_const as cs_x86
import pefile
import unicorn
from unicorn import x86_const as uc_x86

try:
    from triton import ARCH, AST_NODE, Instruction as TritonInsn, MemoryAccess, OPERAND, TritonContext
    HAS_TRITON = True
except Exception:
    HAS_TRITON = False

from diff_oracle import (
    BufferSpec,
    CodeImage,
    DEFAULT_BUF_BASE,
    DEFAULT_RET_SENTINEL,
    DEFAULT_STACK_BASE,
    DEFAULT_STACK_SIZE,
    DEFAULT_STUB_BASE,
    MockFn,
    _page_align_down,
    _page_align_up,
    setup_windows_teb_peb,
)

# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass
class HandlerTableCandidate:
    table_va: int
    section: str
    entry_count: int
    non_null_count: int
    entries: List[int]  # 0 for NULL slots


@dataclass
class IndirectSiteStats:
    site_va: int
    mnemonic: str
    op_str: str
    total_hits: int
    unique_targets: List[int]
    target_counts: Dict[int, int]


@dataclass
class StructFieldAccess:
    offset: int
    sizes: List[int]
    reads: int = 0
    writes: int = 0
    sample_values: List[int] = field(default_factory=list)


@dataclass
class BytecodeHotspot:
    start_va: int
    end_va: int
    read_count: int
    unique_addrs: int
    avg_stride: float
    sample_bytes_hex: str


@dataclass
class VMTraceReport:
    arch: str
    entry_va: int
    ok: bool
    error: str
    total_insns: int
    unique_ips: int
    ret_val: int
    api_calls: List[Tuple[str, Tuple[int, ...]]]
    dispatcher_sites: List[IndirectSiteStats]
    rop_ret_sites: List[IndirectSiteStats]
    handler_candidates: Dict[int, Dict[str, Any]]  # va -> {hits, exit_kinds, avg_insns, sample_arg0}
    inferred_ctx_reg: Optional[str]
    inferred_ctx_va: Optional[int]
    ctx_struct_fields: List[StructFieldAccess]
    bytecode_hotspots: List[BytecodeHotspot]
    matched_tables: List[HandlerTableCandidate]
    arg_buffers: Dict[int, bytes] = field(default_factory=dict)


@dataclass
class HandlerSemanticSummary:
    handler_va: int
    ok: bool
    error: str = ""
    insns_executed: int = 0
    exit_kind: str = ""  # "ret" | "indirect_jmp" | "direct_jmp" | "rop_ret" | "stop_va" | "limit"
    next_va: Optional[int] = None
    input_regs: List[str] = field(default_factory=list)
    output_regs: List[str] = field(default_factory=list)
    reg_formulas: Dict[str, str] = field(default_factory=dict)
    stack_delta: int = 0
    ctx_reads: List[Dict[str, Any]] = field(default_factory=list)   # {offset, size, expr}
    ctx_writes: List[Dict[str, Any]] = field(default_factory=list)  # {offset, size, expr}
    sym_mem_reads: List[Dict[str, Any]] = field(default_factory=list)   # {addr_expr, size}
    sym_mem_writes: List[Dict[str, Any]] = field(default_factory=list)  # {addr_expr, val_expr, size}
    operation_class: str = "unknown"
    cluster_id: Optional[int] = None


# ---------------------------------------------------------------------------
# 1. Static Handler Table Scanner
# ---------------------------------------------------------------------------

def scan_handler_tables(
    pe_path_or_bytes: Any,
    min_entries: int = 4,
    max_entries: int = 512,
    allow_leading_nulls: int = 2,
) -> List[HandlerTableCandidate]:
    """
    Scan readable non-executable data sections (.rdata/.data) of a PE file for
    contiguous pointer tables pointing into executable sections (.text/.vmp/.themida).
    """
    raw = (
        pe_path_or_bytes
        if isinstance(pe_path_or_bytes, (bytes, bytearray))
        else open(pe_path_or_bytes, "rb").read()
    )
    pe = pefile.PE(data=raw, fast_load=True)
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ptr_sz = 8 if is64 else 4
    ptr_fmt = "<Q" if is64 else "<I"
    ib = pe.OPTIONAL_HEADER.ImageBase

    exec_ranges: List[Tuple[int, int]] = []
    data_sections = []
    for s in pe.sections:
        sec_va = ib + s.VirtualAddress
        sec_end = sec_va + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            exec_ranges.append((sec_va, sec_end))
        else:
            data_sections.append((s.Name.rstrip(b"\x00").decode(errors="ignore"), sec_va, s.get_data()))

    def is_exec_ptr(val: int) -> bool:
        for lo, hi in exec_ranges:
            if lo <= val < hi:
                return True
        return False

    candidates: List[HandlerTableCandidate] = []
    for sec_name, sec_va, data in data_sections:
        n_slots = len(data) // ptr_sz
        i = 0
        while i < n_slots:
            val = struct.unpack_from(ptr_fmt, data, i * ptr_sz)[0]
            if not is_exec_ptr(val):
                i += 1
                continue
            # Check if preceded by 1..allow_leading_nulls NULL entries (common for 1-based opcodes!)
            start = i
            back = 0
            while back < allow_leading_nulls and start > 0:
                prev = struct.unpack_from(ptr_fmt, data, (start - 1) * ptr_sz)[0]
                if prev == 0:
                    start -= 1
                    back += 1
                else:
                    break
            entries: List[int] = []
            non_null = 0
            j = start
            consecutive_nulls = 0
            while j < n_slots and len(entries) < max_entries:
                v = struct.unpack_from(ptr_fmt, data, j * ptr_sz)[0]
                if is_exec_ptr(v):
                    entries.append(v)
                    non_null += 1
                    consecutive_nulls = 0
                elif v == 0 and consecutive_nulls < 2:
                    entries.append(0)
                    consecutive_nulls += 1
                else:
                    break
                j += 1
            # Trim trailing NULLs
            while entries and entries[-1] == 0:
                entries.pop()
            if non_null >= min_entries:
                # Filter out tables where all pointers are identical (e.g. fill patterns)
                distinct = len({e for e in entries if e != 0})
                if distinct >= 2:
                    candidates.append(
                        HandlerTableCandidate(
                            table_va=sec_va + start * ptr_sz,
                            section=sec_name,
                            entry_count=len(entries),
                            non_null_count=non_null,
                            entries=entries,
                        )
                    )
            i = max(j, i + 1)

    candidates.sort(key=lambda c: (-c.non_null_count, c.table_va))
    return candidates


# ---------------------------------------------------------------------------
# 2. Safe Unicorn VM Tracer & Structural Discovery
# ---------------------------------------------------------------------------

def trace_vm(
    image: CodeImage,
    entry_va: int,
    args: Sequence[Any] = (),
    buffers: Optional[Dict[str, BufferSpec]] = None,
    globals_init: Optional[Dict[int, bytes]] = None,
    mock_handlers: Optional[Dict[str, MockFn]] = None,
    address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    arch: str = "x64",
    abi: str = "win64",
    max_insns: int = 80_000,
    stop_vas: Optional[Iterable[int]] = None,
    known_tables: Optional[Sequence[HandlerTableCandidate]] = None,
) -> VMTraceReport:
    """
    Execute `entry_va` safely inside Unicorn and profile indirect jumps/calls,
    ROP returns, candidate VM handler entries, VM context struct offsets, and
    bytecode read streams.
    """
    is64 = arch == "x64"
    uc_mode = unicorn.UC_MODE_64 if is64 else unicorn.UC_MODE_32
    cs_mode = capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32
    ptr_sz = 8 if is64 else 4
    ptr_fmt = "<Q" if is64 else "<I"

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, uc_mode)
    md = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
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

    # 1. Map image segments
    for seg_va, seg_bytes in image.segments:
        ensure_mapped(seg_va, len(seg_bytes))
        uc.mem_write(seg_va, seg_bytes)

    # 2. Stack, sentinel, mock stub area, synthetic Windows TEB/PEB
    ensure_mapped(DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE)
    ensure_mapped(DEFAULT_RET_SENTINEL, 0x1000)
    uc.mem_write(DEFAULT_RET_SENTINEL, b"\x90\x90\x90\x90")
    ensure_mapped(DEFAULT_STUB_BASE, 0x40000)
    setup_windows_teb_peb(uc, is64, DEFAULT_STACK_BASE, DEFAULT_STACK_SIZE, image.image_base, ensure_mapped)

    # 3. Mock stubs for IAT / direct address mocks
    mocks = dict(mock_handlers or {})
    if is64:
        def _chkstk(u: unicorn.Uc, _a: Tuple[int, ...], _s: Dict[str, Any]) -> int:
            return u.reg_read(uc_x86.UC_X86_REG_RAX)
        mocks.setdefault("__chkstk", _chkstk)
        mocks.setdefault("_chkstk", _chkstk)

    stub_dispatch: Dict[int, Tuple[str, MockFn]] = {}
    next_stub = DEFAULT_STUB_BASE
    for iat_va, sym_name in image.iat_stubs.items():
        short_name = sym_name.split("!")[-1]
        fn = mocks.get(sym_name) or mocks.get(short_name) or (lambda _u, _a, _s: 0)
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

    for target_va, (sym_name, fn) in (address_mocks or {}).items():
        ensure_mapped(target_va, 0x10)
        uc.mem_write(target_va, b"\xc3")
        stub_dispatch[target_va] = (sym_name, fn)

    # 4. Globals & buffers
    for g_va, g_bytes in (globals_init or {}).items():
        ensure_mapped(g_va, len(g_bytes))
        uc.mem_write(g_va, g_bytes)

    buf_cursor = DEFAULT_BUF_BASE
    named_locs: Dict[str, Tuple[int, int]] = {}
    for bname, bspec in (buffers or {}).items():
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
    arg_buf_locs: Dict[int, Tuple[int, int]] = {}
    for i, a in enumerate(args):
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
            arg_buf_locs[i] = (addr, sz)
        elif isinstance(a, str) and a in named_locs:
            arg_vals.append(named_locs[a][0])
        else:
            mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
            arg_vals.append(int(a) & mask)

    # 5. Setup stack & registers
    sp_init = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
    if is64:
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
                uc.mem_write(sp_init + off, struct.pack("<Q", val))
        uc.mem_write(sp_init, struct.pack("<Q", DEFAULT_RET_SENTINEL))
        uc.reg_write(uc_x86.UC_X86_REG_RSP, sp_init)
    else:
        arg_regs = [uc_x86.UC_X86_REG_ECX, uc_x86.UC_X86_REG_EDX] if abi == "fastcall" else []
        stack_idx = 0
        for i, val in enumerate(arg_vals):
            if i < len(arg_regs):
                uc.reg_write(arg_regs[i], val)
            else:
                uc.mem_write(sp_init + 4 + stack_idx * 4, struct.pack("<I", val))
                stack_idx += 1
        uc.mem_write(sp_init, struct.pack("<I", DEFAULT_RET_SENTINEL))
        uc.reg_write(uc_x86.UC_X86_REG_ESP, sp_init)

    # 6. Profiling state
    stop_set = set(stop_vas or ())
    insn_cache: Dict[int, Optional[capstone.CsInsn]] = {}
    ip_counts: Counter[int] = Counter()
    indirect_targets: Dict[int, Counter[int]] = defaultdict(Counter)
    indirect_meta: Dict[int, Tuple[str, str]] = {}
    rop_ret_targets: Dict[int, Counter[int]] = defaultdict(Counter)
    rop_ret_meta: Dict[int, Tuple[str, str]] = {}

    # Track pending indirect transfer -> target handler entry
    pending_transfer: List[Optional[Tuple[int, str]]] = [None]  # (site_va, kind)
    active_handler: List[Optional[int]] = [None]
    active_handler_insns: List[int] = [0]
    handler_hits: Counter[int] = Counter()
    handler_exits: Dict[int, Counter[str]] = defaultdict(Counter)
    handler_insn_totals: Counter[int] = Counter()
    handler_entry_regs: Dict[int, List[Dict[str, int]]] = defaultdict(list)

    # Track memory accesses for struct-layout & bytecode-stream discovery
    mem_reads_seq: List[Tuple[int, int, int]] = []  # (addr, size, val)
    struct_acc_by_reg: Dict[str, Dict[int, List[Tuple[str, int, int]]]] = defaultdict(lambda: defaultdict(list))

    state: Dict[str, Any] = {"insns": 0, "calls": [], "last_call_ret_addrs": set()}

    watch_regs_map = (
        {
            "rax": uc_x86.UC_X86_REG_RAX, "rbx": uc_x86.UC_X86_REG_RBX,
            "rcx": uc_x86.UC_X86_REG_RCX, "rdx": uc_x86.UC_X86_REG_RDX,
            "rsi": uc_x86.UC_X86_REG_RSI, "rdi": uc_x86.UC_X86_REG_RDI,
            "rbp": uc_x86.UC_X86_REG_RBP, "r8": uc_x86.UC_X86_REG_R8,
            "r9": uc_x86.UC_X86_REG_R9, "r12": uc_x86.UC_X86_REG_R12,
            "r13": uc_x86.UC_X86_REG_R13, "r14": uc_x86.UC_X86_REG_R14,
            "r15": uc_x86.UC_X86_REG_R15,
        }
        if is64
        else {
            "eax": uc_x86.UC_X86_REG_EAX, "ebx": uc_x86.UC_X86_REG_EBX,
            "ecx": uc_x86.UC_X86_REG_ECX, "edx": uc_x86.UC_X86_REG_EDX,
            "esi": uc_x86.UC_X86_REG_ESI, "edi": uc_x86.UC_X86_REG_EDI,
            "ebp": uc_x86.UC_X86_REG_EBP,
        }
    )

    def get_ins(u: unicorn.Uc, addr: int, size: int) -> Optional[capstone.CsInsn]:
        ins = insn_cache.get(addr)
        if ins is not None:
            return ins
        try:
            raw = bytes(u.mem_read(addr, min(max(size, 1), 15)))
            for d in md.disasm(raw, addr, count=1):
                insn_cache[addr] = d
                return d
        except Exception:
            pass
        insn_cache[addr] = None
        return None

    def hook_code(u: unicorn.Uc, addr: int, size: int, _ud: Any) -> None:
        if addr in stop_set:
            u.emu_stop()
            return
        state["insns"] += 1
        if state["insns"] > max_insns:
            u.emu_stop()
            return

        # Complete pending indirect transfer record now that we know the real target IP!
        if pending_transfer[0] is not None:
            site_va, kind = pending_transfer[0]
            pending_transfer[0] = None
            if addr not in stub_dispatch and addr != DEFAULT_RET_SENTINEL:
                if kind == "rop_ret":
                    rop_ret_targets[site_va][addr] += 1
                else:
                    indirect_targets[site_va][addr] += 1
                if active_handler[0] is not None:
                    handler_exits[active_handler[0]][kind] += 1
                    handler_insn_totals[active_handler[0]] += active_handler_insns[0]
                active_handler[0] = addr
                active_handler_insns[0] = 0
                handler_hits[addr] += 1
                if len(handler_entry_regs[addr]) < 8:
                    snap = {rname: u.reg_read(rid) for rname, rid in watch_regs_map.items()}
                    handler_entry_regs[addr].append(snap)

        if addr in stub_dispatch:
            sym_name, fn = stub_dispatch[addr]
            c_args = tuple(u.reg_read(r) for r in arg_regs) if arg_regs else ()
            if sym_name not in ("__chkstk", "_chkstk"):
                state["calls"].append((sym_name, c_args))
            ret = fn(u, c_args, state)
            ret_reg = uc_x86.UC_X86_REG_RAX if is64 else uc_x86.UC_X86_REG_EAX
            mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
            u.reg_write(ret_reg, int(ret) & mask)
            return

        ip_counts[addr] += 1
        if active_handler[0] is not None:
            active_handler_insns[0] += 1

        ins = get_ins(u, addr, size)
        if ins is None:
            return
        mnem = ins.mnemonic.lower()
        ops = ins.operands

        # Track register-base + disp accesses inside active handlers for VM struct layout inference
        if active_handler[0] is not None:
            for op in ops:
                if op.type == cs_x86.X86_OP_MEM and op.mem.base != 0 and op.mem.index == 0:
                    bname = ins.reg_name(op.mem.base).lower()
                    if bname in watch_regs_map and bname not in ("rsp", "esp", "rip", "eip"):
                        is_wr = (op is ops[0]) and mnem not in ("cmp", "test", "lea", "push")
                        if mnem != "lea":
                            struct_acc_by_reg[bname][op.mem.disp].append(
                                ("W" if is_wr else "R", op.size, active_handler[0])
                            )

        # Record direct call return addresses so normal `ret` is distinguished from ROP `push; ret`!
        if mnem == "call":
            state["last_call_ret_addrs"].add(addr + ins.size)
            if ops and ops[0].type != cs_x86.X86_OP_IMM:
                indirect_meta[addr] = (mnem, ins.op_str)
                pending_transfer[0] = (addr, "indirect_call")
        elif mnem == "jmp":
            if ops and ops[0].type != cs_x86.X86_OP_IMM:
                indirect_meta[addr] = (mnem, ins.op_str)
                pending_transfer[0] = (addr, "indirect_jmp")
        elif mnem in ("ret", "retn"):
            sp_reg = uc_x86.UC_X86_REG_RSP if is64 else uc_x86.UC_X86_REG_ESP
            cur_sp = u.reg_read(sp_reg)
            try:
                ret_tgt = struct.unpack(ptr_fmt, bytes(u.mem_read(cur_sp, ptr_sz)))[0]
            except Exception:
                ret_tgt = 0
            if ret_tgt != DEFAULT_RET_SENTINEL and ret_tgt not in state["last_call_ret_addrs"]:
                rop_ret_meta[addr] = (mnem, ins.op_str)
                pending_transfer[0] = (addr, "rop_ret")
            elif active_handler[0] is not None:
                handler_exits[active_handler[0]]["ret"] += 1
                handler_insn_totals[active_handler[0]] += active_handler_insns[0]
                active_handler[0] = None
                active_handler_insns[0] = 0

    def hook_mem_read(u: unicorn.Uc, _access: int, addr: int, size: int, _val: int, _ud: Any) -> None:
        if len(mem_reads_seq) < 60_000:
            # Exclude stack reads so bytecode stream hotspot stays crisp
            if not (DEFAULT_STACK_BASE <= addr < DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE):
                try:
                    b = bytes(u.mem_read(addr, min(size, 8)))
                    iv = int.from_bytes(b, "little") if b else 0
                except Exception:
                    iv = 0
                mem_reads_seq.append((addr, size, iv))

    uc.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ, hook_mem_read)

    err_msg = ""
    try:
        uc.emu_start(entry_va, DEFAULT_RET_SENTINEL)
    except unicorn.UcError as e:
        ip_reg = uc_x86.UC_X86_REG_RIP if is64 else uc_x86.UC_X86_REG_EIP
        err_msg = f"UcError: {e} at IP=0x{uc.reg_read(ip_reg):x}"

    if not err_msg and state["insns"] > max_insns:
        err_msg = f"Instruction limit reached ({max_insns})"

    ret_reg = uc_x86.UC_X86_REG_RAX if is64 else uc_x86.UC_X86_REG_EAX
    ret_val = uc.reg_read(ret_reg)
    out_bufs = {i: bytes(uc.mem_read(addr, sz)) for i, (addr, sz) in arg_buf_locs.items()}

    # Summarize indirect dispatch sites
    disp_sites: List[IndirectSiteStats] = []
    for sva, cnts in sorted(indirect_targets.items(), key=lambda kv: -sum(kv[1].values())):
        m, o = indirect_meta.get(sva, ("ind", ""))
        disp_sites.append(
            IndirectSiteStats(
                site_va=sva,
                mnemonic=m,
                op_str=o,
                total_hits=sum(cnts.values()),
                unique_targets=sorted(cnts.keys()),
                target_counts=dict(cnts),
            )
        )

    rop_sites: List[IndirectSiteStats] = []
    for sva, cnts in sorted(rop_ret_targets.items(), key=lambda kv: -sum(kv[1].values())):
        m, o = rop_ret_meta.get(sva, ("ret", ""))
        rop_sites.append(
            IndirectSiteStats(
                site_va=sva,
                mnemonic=m,
                op_str=o,
                total_hits=sum(cnts.values()),
                unique_targets=sorted(cnts.keys()),
                target_counts=dict(cnts),
            )
        )

    # Summarize executed handler candidates
    h_cands: Dict[int, Dict[str, Any]] = {}
    for hva, hits in handler_hits.most_common(128):
        avg_i = (handler_insn_totals[hva] / hits) if hits else 0.0
        h_cands[hva] = {
            "hits": hits,
            "avg_insns": round(avg_i, 1),
            "exit_kinds": dict(handler_exits[hva]),
        }

    # Infer constant VM context register (e.g. `rcx = VM*` invariant across handler entries)
    inferred_ctx_reg: Optional[str] = None
    inferred_ctx_va: Optional[int] = None
    best_score = -1
    if handler_entry_regs:
        all_snaps = [s for lst in handler_entry_regs.values() for s in lst]
        if len(all_snaps) >= 2:
            for rname in watch_regs_map:
                vals = [s[rname] for s in all_snaps]
                top_val, top_cnt = Counter(vals).most_common(1)[0]
                # Must look like a valid mapped non-zero pointer and stay constant >= 70% of handler visits
                if top_val > 0x10000 and top_cnt >= max(2, int(len(vals) * 0.7)):
                    field_hits = sum(len(v) for v in struct_acc_by_reg.get(rname, {}).values())
                    score = field_hits * 10 + top_cnt
                    if score > best_score and field_hits > 0:
                        best_score = score
                        inferred_ctx_reg = rname
                        inferred_ctx_va = top_val

    ctx_fields: List[StructFieldAccess] = []
    if inferred_ctx_reg and inferred_ctx_reg in struct_acc_by_reg:
        for off, events in sorted(struct_acc_by_reg[inferred_ctx_reg].items()):
            if -0x200 <= off <= 0x2000:
                reads = sum(1 for k, _, _ in events if k == "R")
                writes = sum(1 for k, _, _ in events if k == "W")
                sizes = sorted({sz for _, sz, _ in events})
                ctx_fields.append(StructFieldAccess(offset=off, sizes=sizes, reads=reads, writes=writes))

    # Detect bytecode read hotspots (cluster non-stack reads into 4KB windows and measure sequentiality)
    page_reads: Dict[int, List[Tuple[int, int, int]]] = defaultdict(list)
    for addr, sz, iv in mem_reads_seq:
        page_reads[addr & ~0xFFF].append((addr, sz, iv))
    hotspots: List[BytecodeHotspot] = []
    for p_base, items in sorted(page_reads.items(), key=lambda kv: -len(kv[1])):
        if len(items) < 4:
            continue
        addrs = [a for a, _, _ in items]
        uniq = sorted(set(addrs))
        # Prefer narrow byte/word/dword streams with >= 3 distinct addresses
        if len(uniq) < 3:
            continue
        deltas = [abs(addrs[i] - addrs[i - 1]) for i in range(1, len(addrs)) if addrs[i] != addrs[i - 1]]
        avg_stride = (sum(deltas) / len(deltas)) if deltas else 0.0
        lo, hi = uniq[0], uniq[-1] + max(sz for _, sz, _ in items)
        try:
            raw_sample = bytes(uc.mem_read(lo, min(hi - lo, 64)))
        except Exception:
            raw_sample = b""
        hotspots.append(
            BytecodeHotspot(
                start_va=lo,
                end_va=hi,
                read_count=len(items),
                unique_addrs=len(uniq),
                avg_stride=round(avg_stride, 2),
                sample_bytes_hex=raw_sample.hex(),
            )
        )
    hotspots.sort(key=lambda h: (-h.unique_addrs, -h.read_count))

    # Match executed handlers against statically scanned handler tables (if provided)
    exec_targets = set(handler_hits.keys())
    matched_tables: List[HandlerTableCandidate] = []
    for tbl in (known_tables or ()):
        overlap = sum(1 for e in tbl.entries if e in exec_targets)
        if overlap >= 2:
            matched_tables.append(tbl)

    return VMTraceReport(
        arch=arch,
        entry_va=entry_va,
        ok=(err_msg == ""),
        error=err_msg,
        total_insns=state["insns"],
        unique_ips=len(ip_counts),
        ret_val=ret_val,
        api_calls=state["calls"],
        dispatcher_sites=disp_sites[:16],
        rop_ret_sites=rop_sites[:16],
        handler_candidates=h_cands,
        inferred_ctx_reg=inferred_ctx_reg,
        inferred_ctx_va=inferred_ctx_va,
        ctx_struct_fields=ctx_fields,
        bytecode_hotspots=hotspots[:8],
        matched_tables=matched_tables,
        arg_buffers=out_bufs,
    )


# ---------------------------------------------------------------------------
# 3. Triton Per-Handler Semantic Extractor (with Symbolic-Concrete Pointer Support)
# ---------------------------------------------------------------------------

def _init_triton_ctx(arch: str) -> "TritonContext":
    if not HAS_TRITON:
        raise RuntimeError("triton is not installed in this Python environment")
    ctx = TritonContext(ARCH.X86_64 if arch == "x64" else ARCH.X86)
    ctx.setAstRepresentationMode(AST_NODE.PYTHON if hasattr(AST_NODE, "PYTHON") else 0)
    return ctx


def _read_image_bytes(image: CodeImage, va: int, size: int) -> bytes:
    for base, data in image.segments:
        if base <= va < base + len(data):
            off = va - base
            return data[off : off + size]
    return b""


def analyze_handler_triton(
    image: CodeImage,
    handler_va: int,
    arch: str = "x64",
    ctx_reg: Optional[str] = "rcx",
    ctx_va: int = 0x60000000,
    ctx_fields: Optional[Dict[int, Tuple[str, int, int]]] = None,
    # ctx_fields: offset -> (field_name, size_bytes, concrete_value)
    symbolic_fields: Optional[Iterable[int]] = None,
    extra_mem: Optional[Dict[int, bytes]] = None,
    symbolic_mem_bytes: Optional[Dict[int, Tuple[str, int]]] = None,
    # symbolic_mem_bytes: va -> (sym_name, concrete_byte_val)
    stop_vas: Optional[Iterable[int]] = None,
    stop_on_indirect_jmp: bool = True,
    max_insns: int = 400,
    initial_regs: Optional[Dict[str, int]] = None,
) -> HandlerSemanticSummary:
    """
    Symbolically + concretely execute a single VM handler in Triton and extract:
      - Modified VM context struct fields (offset -> simplified AST formula)
      - Symbolic-address memory reads & writes (via `mem.getLeaAst()`, essential for
        stack-based VMs where addresses are computed like `[vsp - 8]`)
      - Modified CPU registers & stack delta
      - Semantic operation class & cluster fingerprint

    Supports BOTH `ret`-terminated handlers AND direct-threaded handlers that end in
    an indirect `jmp` to the next handler!
    """
    if not HAS_TRITON:
        return HandlerSemanticSummary(handler_va=handler_va, ok=False, error="triton unavailable")

    is64 = arch == "x64"
    ptr_sz = 8 if is64 else 4
    ptr_fmt = "<Q" if is64 else "<I"
    ctx = _init_triton_ctx(arch)

    # Load code/data segments into Triton concrete memory
    for base, data in image.segments:
        ctx.setConcreteMemoryAreaValue(base, data)

    # Setup stack & return sentinel
    sp_init = DEFAULT_STACK_BASE + DEFAULT_STACK_SIZE - 0x4000
    sp_reg = ctx.registers.rsp if is64 else ctx.registers.esp
    ip_reg = ctx.registers.rip if is64 else ctx.registers.eip
    ctx.setConcreteRegisterValue(sp_reg, sp_init)
    ctx.setConcreteMemoryAreaValue(sp_init, struct.pack(ptr_fmt, DEFAULT_RET_SENTINEL))

    # Seed initial GPRs
    reg_lookup = {r.getName().lower(): r for r in ctx.getAllRegisters()}
    if ctx_reg and ctx_reg.lower() in reg_lookup:
        ctx.setConcreteRegisterValue(reg_lookup[ctx_reg.lower()], ctx_va)
    for rname, rval in (initial_regs or {}).items():
        if rname.lower() in reg_lookup:
            ctx.setConcreteRegisterValue(reg_lookup[rname.lower()], rval)

    # Seed extra concrete memory (e.g., bytecode buffer)
    for m_va, m_bytes in (extra_mem or {}).items():
        ctx.setConcreteMemoryAreaValue(m_va, m_bytes)

    # Seed VM context fields: concrete value FIRST, then symbolize requested fields while
    # preserving concrete value (`setConcreteVariableValue`) so computed addresses like
    # `[vsp - 8]` evaluate concretely AND retain exact symbolic `vsp - 8` ASTs!
    sym_field_set = set(symbolic_fields or ())
    field_specs = dict(ctx_fields or {})
    field_init_asts: Dict[int, str] = {}
    for off, (fname, fsz, fval) in field_specs.items():
        addr = ctx_va + off
        ctx.setConcreteMemoryAreaValue(addr, int(fval).to_bytes(fsz, "little", signed=False))
        if off in sym_field_set:
            sv = ctx.symbolizeMemory(MemoryAccess(addr, fsz), fname)
            ctx.setConcreteVariableValue(sv, int(fval) & ((1 << (fsz * 8)) - 1))
            field_init_asts[off] = str(ctx.getMemoryAst(MemoryAccess(addr, fsz)))

    for m_va, (sname, cval) in (symbolic_mem_bytes or {}).items():
        ctx.setConcreteMemoryValue(m_va, cval & 0xFF)
        sv = ctx.symbolizeMemory(MemoryAccess(m_va, 1), sname)
        ctx.setConcreteVariableValue(sv, cval & 0xFF)

    # Optionally symbolize non-context GPRs if no ctx_fields were given (register-VM fallback)
    monitored_gprs = (
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        if is64
        else ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"]
    )
    if not field_specs:
        for rn in monitored_gprs:
            if ctx_reg and rn == ctx_reg.lower():
                continue
            r_obj = reg_lookup[rn]
            sv = ctx.symbolizeRegister(r_obj, rn)
            ctx.setConcreteVariableValue(sv, ctx.getConcreteRegisterValue(r_obj))

    stop_set = set(stop_vas or ())
    stop_set.add(DEFAULT_RET_SENTINEL)
    stop_set.discard(handler_va)  # allow entry at handler_va!

    read_regs: Set[str] = set()
    written_regs: Set[str] = set()
    sym_reads: List[Dict[str, Any]] = []
    sym_writes: List[Dict[str, Any]] = []
    ctx_read_offs: Set[Tuple[int, int]] = set()
    ctx_write_offs: Set[Tuple[int, int]] = set()

    cur_ip = handler_va
    executed = 0
    exit_kind = "limit"
    next_va: Optional[int] = None
    err_msg = ""

    while executed < max_insns:
        if executed > 0 and cur_ip in stop_set:
            exit_kind = "ret" if cur_ip == DEFAULT_RET_SENTINEL else "stop_va"
            next_va = cur_ip
            break

        opcode = bytes(ctx.getConcreteMemoryAreaValue(cur_ip, 16))
        if not opcode:
            err_msg = f"Unmapped code at 0x{cur_ip:x}"
            exit_kind = "error"
            break

        inst = TritonInsn(cur_ip, opcode)
        try:
            ctx.processing(inst)
        except Exception as e:
            err_msg = f"Triton error at 0x{cur_ip:x} ({inst.getDisassembly()}): {e}"
            exit_kind = "error"
            break

        executed += 1
        dis = inst.getDisassembly().lower()

        for reg_obj, _ast in inst.getReadRegisters():
            rn = reg_obj.getName().lower()
            if rn in monitored_gprs and rn not in written_regs:
                read_regs.add(rn)
        for reg_obj, _ast in inst.getWrittenRegisters():
            rn = reg_obj.getName().lower()
            if rn in monitored_gprs:
                written_regs.add(rn)

        # Capture load / store accesses including symbolic LEA ASTs (`[vsp - 8]`)!
        for mem, ast in inst.getLoadAccess():
            m_addr = mem.getAddress()
            m_sz = mem.getSize()
            if ctx_va <= m_addr < ctx_va + 0x2000:
                ctx_read_offs.add((m_addr - ctx_va, m_sz))
            lea = mem.getLeaAst()
            if lea is not None and lea.isSymbolized():
                lea_s = str(ctx.simplify(lea, True))
                sym_reads.append({"addr_expr": lea_s, "concrete_addr": hex(m_addr), "size": m_sz})

        for mem, ast in inst.getStoreAccess():
            m_addr = mem.getAddress()
            m_sz = mem.getSize()
            if ctx_va <= m_addr < ctx_va + 0x2000:
                ctx_write_offs.add((m_addr - ctx_va, m_sz))
            lea = mem.getLeaAst()
            if lea is not None and lea.isSymbolized():
                lea_s = str(ctx.simplify(lea, True))
                val_s = str(ctx.simplify(ast, True)) if ast is not None else ""
                sym_writes.append({
                    "addr_expr": lea_s,
                    "concrete_addr": hex(m_addr),
                    "val_expr": val_s,
                    "size": m_sz,
                })

        nxt = ctx.getConcreteRegisterValue(ip_reg)
        # Stop cleanly on direct-threaded indirect jmp (e.g. `jmp rax`, `jmp qword ptr [rax+rcx*8]`)
        if stop_on_indirect_jmp and dis.startswith("jmp ") and inst.getOperands():
            op0 = inst.getOperands()[0]
            if op0.getType() != OPERAND.IMM:
                exit_kind = "indirect_jmp"
                next_va = nxt
                break
        if dis.startswith("ret"):
            if nxt == DEFAULT_RET_SENTINEL:
                exit_kind = "ret"
                next_va = nxt
                break
            if nxt in stop_set:
                exit_kind = "rop_ret"
                next_va = nxt
                break

        cur_ip = nxt

    # Collect final simplified expressions for modified VM context fields
    ctx_writes_out: List[Dict[str, Any]] = []
    for off, (fname, fsz, fval) in sorted(field_specs.items()):
        addr = ctx_va + off
        cur_ast = ctx.simplify(ctx.getMemoryAst(MemoryAccess(addr, fsz)), True)
        cur_val = int.from_bytes(bytes(ctx.getConcreteMemoryAreaValue(addr, fsz)), "little")
        cur_s = str(cur_ast)
        changed = (off in field_init_asts and cur_s != field_init_asts[off]) or (cur_val != fval) or any(
            o == off for o, _ in ctx_write_offs
        )
        if changed:
            ctx_writes_out.append({
                "field": fname,
                "offset": off,
                "size": fsz,
                "expr": cur_s,
                "concrete_before": fval,
                "concrete_after": cur_val,
            })
    # Also include any written VM struct offsets not declared in field_specs
    known_offs = set(field_specs.keys())
    for off, sz in sorted(ctx_write_offs):
        if off not in known_offs:
            addr = ctx_va + off
            cur_ast = ctx.simplify(ctx.getMemoryAst(MemoryAccess(addr, sz)), True)
            ctx_writes_out.append({
                "field": f"off_0x{off:x}",
                "offset": off,
                "size": sz,
                "expr": str(cur_ast),
            })

    ctx_reads_out = [
        {
            "field": field_specs[off][0] if off in field_specs else f"off_0x{off:x}",
            "offset": off,
            "size": sz,
        }
        for off, sz in sorted(ctx_read_offs)
    ]

    reg_formulas: Dict[str, str] = {}
    for rn in sorted(written_regs):
        r_obj = reg_lookup[rn]
        rast = ctx.simplify(ctx.getRegisterAst(r_obj), True)
        if rast.isSymbolized() or not field_specs:
            reg_formulas[rn] = str(rast)

    sp_end = ctx.getConcreteRegisterValue(sp_reg)
    stack_delta = sp_end - sp_init
    if exit_kind == "ret":
        stack_delta -= ptr_sz  # subtract normal return-address pop

    op_class = _classify_handler(ctx_writes_out, sym_reads, sym_writes, reg_formulas, exit_kind)

    return HandlerSemanticSummary(
        handler_va=handler_va,
        ok=(err_msg == ""),
        error=err_msg,
        insns_executed=executed,
        exit_kind=exit_kind,
        next_va=next_va,
        input_regs=sorted(read_regs),
        output_regs=sorted(written_regs),
        reg_formulas=reg_formulas,
        stack_delta=stack_delta,
        ctx_reads=ctx_reads_out,
        ctx_writes=ctx_writes_out,
        sym_mem_reads=sym_reads,
        sym_mem_writes=sym_writes,
        operation_class=op_class,
    )


def _classify_handler(
    ctx_writes: List[Dict[str, Any]],
    sym_reads: List[Dict[str, Any]],
    sym_writes: List[Dict[str, Any]],
    reg_formulas: Dict[str, str],
    exit_kind: str,
) -> str:
    all_exprs = " ".join(
        [w.get("expr", "") for w in ctx_writes]
        + [w.get("val_expr", "") for w in sym_writes]
        + list(reg_formulas.values())
    )
    if sym_writes and not sym_reads:
        return "stack_push"
    if sym_reads and not sym_writes:
        return "stack_pop"
    if any(op in all_exprs for op in ("^", "&", "|", "<<", ">>", "ror", "rol")):
        return "logic"
    if any(op in all_exprs for op in ("+", "-", "*")):
        return "arithmetic"
    if any(w.get("field", "").lower() in ("running", "halt") for w in ctx_writes):
        return "halt"
    if exit_kind in ("indirect_jmp", "rop_ret") and not ctx_writes and not sym_writes:
        return "control_flow"
    if ctx_writes:
        return "state_update"
    return "noop_or_unknown"


def cluster_handlers(summaries: Sequence[HandlerSemanticSummary]) -> Dict[int, List[int]]:
    """
    Group polymorphic handler clones that share the exact same semantic signature
    (operation class, accessed VM struct field sets, symbolic mem read/write counts,
    and stack delta). Assigns `cluster_id` in-place and returns `cluster_id -> [handler_vas]`.
    """
    sig_to_id: Dict[Tuple[Any, ...], int] = {}
    clusters: Dict[int, List[int]] = defaultdict(list)
    for s in summaries:
        if not s.ok:
            continue
        sig = (
            s.operation_class,
            tuple(sorted((r["offset"], r["size"]) for r in s.ctx_reads)),
            tuple(sorted((w["offset"], w["size"]) for w in s.ctx_writes)),
            len(s.sym_mem_reads),
            len(s.sym_mem_writes),
            s.stack_delta,
        )
        cid = sig_to_id.get(sig)
        if cid is None:
            cid = len(sig_to_id) + 1
            sig_to_id[sig] = cid
        s.cluster_id = cid
        clusters[cid].append(s.handler_va)
    return dict(clusters)


# ---------------------------------------------------------------------------
# 4. Compact Agent-Readable Summary Formatter
# ---------------------------------------------------------------------------

def format_probe_summary(report: VMTraceReport, semantics: Optional[Sequence[HandlerSemanticSummary]] = None) -> str:
    """Format a compact, high-signal report for an AI agent to inspect in one turn."""
    lines = [
        f"=== VM Probe Report ({report.arch}, entry=0x{report.entry_va:x}) ===",
        f"Status: {'OK' if report.ok else 'ERR: ' + report.error} | insns={report.total_insns} | unique_ips={report.unique_ips} | ret=0x{report.ret_val:x}",
    ]
    if report.api_calls:
        lines.append(f"API calls ({len(report.api_calls)}): " + ", ".join(c[0] for c in report.api_calls[:10]))
    if report.matched_tables:
        lines.append("Matched static handler tables:")
        for t in report.matched_tables[:4]:
            lines.append(f"  table @ 0x{t.table_va:x} ({t.section}): {t.entry_count} slots ({t.non_null_count} non-NULL)")
    if report.dispatcher_sites:
        lines.append("Indirect dispatch sites:")
        for d in report.dispatcher_sites[:6]:
            tgts = ", ".join(f"0x{x:x}" for x in d.unique_targets[:6])
            more = f" (+{len(d.unique_targets)-6})" if len(d.unique_targets) > 6 else ""
            lines.append(f"  0x{d.site_va:x}: {d.mnemonic} {d.op_str} | hits={d.total_hits} | targets({len(d.unique_targets)})=[{tgts}{more}]")
    if report.rop_ret_sites:
        lines.append("ROP / push-ret dispatch sites:")
        for r in report.rop_ret_sites[:6]:
            lines.append(f"  0x{r.site_va:x}: hits={r.total_hits} | unique_targets={len(r.unique_targets)}")
    if report.inferred_ctx_reg:
        lines.append(f"Inferred VM context: {report.inferred_ctx_reg} = 0x{report.inferred_ctx_va:x} ({len(report.ctx_struct_fields)} fields):")
        for f in report.ctx_struct_fields[:20]:
            lines.append(f"  +0x{f.offset:02x}: sizes={f.sizes} R={f.reads} W={f.writes}")
    if report.bytecode_hotspots:
        lines.append("Bytecode / data stream hotspots:")
        for h in report.bytecode_hotspots[:4]:
            lines.append(
                f"  0x{h.start_va:x}..0x{h.end_va:x} | reads={h.read_count} uniq={h.unique_addrs} stride={h.avg_stride} | hex={h.sample_bytes_hex[:40]}"
            )
    if semantics:
        lines.append(f"Triton handler semantics ({len(semantics)} analyzed):")
        for s in semantics:
            if not s.ok:
                lines.append(f"  0x{s.handler_va:x}: ERR {s.error}")
                continue
            writes_str = "; ".join(f"{w['field']}={w['expr']}" for w in s.ctx_writes[:4])
            smem_str = "; ".join(f"[{w['addr_expr']}]={w['val_expr']}" for w in s.sym_mem_writes[:3])
            detail = " | ".join(p for p in (writes_str, smem_str) if p)
            lines.append(
                f"  0x{s.handler_va:x} [c={s.cluster_id} {s.operation_class:11s} {s.exit_kind:12s} {s.insns_executed:3d}i]: {detail}"
            )
    return "\n".join(lines)
