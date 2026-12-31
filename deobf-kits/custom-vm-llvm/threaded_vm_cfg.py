"""
threaded_vm_cfg.py — Multi-Arm Direct-Threaded VM CFG Lifter & Compiled DLL Oracle Harness.

Eliminates "single-trace freeze debt" on multi-branch custom VMs (rolling-key,
direct-threaded, polymorphic multi-arm handlers, and runtime-branching diamond
CFGs):

  1. Parameterizes any direct-threaded VM cleanly (`ThreadedVMSpec`: handler pool,
     bytecode range, `vip_reg`, `vsp_reg`, `rkey_reg`, `vip_dir`, live slot offsets,
     loop/exit stop VIPs).
  2. Builds a **true multi-arm Basic-Block CFG** (`build_multi_arm_vm_cfg`) across
     multiple concrete multi-key traces (4–8+ diverse keys), merging straight-line
     VIP chains into blocks and emitting `switch i64` branches with explicit
     negative trap codes (`-tag`) for unseen switch arms so iterative refinement
     catches every missing branch loudly instead of silently diverging.
  3. Emits SSA multi-BB LLVM IR (`emit_threaded_vm_cfg_ll`) directly consumable by
     `ir_passes.run_llvm_opt`, `semantic_peel.if_convert_dag_structured`, and
     `semantic_peel.find_a2b_b2a_gadgets`.
  4. Compiles lifted LLVM IR slices into a native shared library (`.dll` / `.so`)
     via local Clang (`compile_ll_to_shared_oracle`) and enforces fail-closed
     differential parity against Unicorn / reference traces (`verify_oracle_parity`).

Zero host execution of target binaries.
"""

from __future__ import annotations

from collections import defaultdict
import ctypes
from dataclasses import dataclass, field
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ir_passes import find_windows_clang

M64 = (1 << 64) - 1


def _s64(v: int) -> int:
    v &= M64
    return v - (1 << 64) if v >= (1 << 63) else v


# ---------------------------------------------------------------------------
# 1. Parameterized Direct-Threaded VM Specification & Handler Templates
# ---------------------------------------------------------------------------

@dataclass
class ThreadedVMSpec:
    """Architecture-neutral specification of a direct-threaded / rolling-key VM."""

    pool_range: Tuple[int, int]
    bytecode_range: Tuple[int, int]
    vip_reg: str
    vsp_reg: str
    slot_offsets: Tuple[int, ...]
    rkey_reg: Optional[str] = None
    vip_dir: int = 1  # +1 (forward) or -1 (backward)
    stop_vips: Set[int] = field(default_factory=set)
    abi: str = "win64"


@dataclass
class HandlerArmTemplate:
    """
    Lifted pure-arithmetic DAG template for one arm of a polymorphic VM handler.

    DAG node encoding (0-indexed list `nodes`):
      - `("CONST", val, bw)`
      - `("IN", input_idx, bw)`          -> reads `slot_reads[input_idx]`
      - `("IMM", imm_idx, bw)`           -> concrete immediate `immediates[imm_idx]`
      - `("BIN", op, a, b, bw)`          -> op in {add,sub,mul,and,or,xor,shl,lshr,ashr,rol,ror}
      - `("NOT", a, bw)` | `("NEG", a, bw)`
      - `("EXT", hi, lo, a, src_bw)`     -> extract bits `[lo..hi]` (inclusive)
      - `("ZX", dst_bw, a, src_bw)` | `("SX", dst_bw, a, src_bw)`
      - `("CMP", pred, a, b, bw)`        -> pred in {eq,ne,ult,ule,ugt,uge,slt,sle,sgt,sge} -> i1
      - `("ITE", cond, t_val, f_val, bw)`
    """

    handler_va: int
    arm_id: int
    nodes: List[Tuple[Any, ...]]
    write_roots: List[int]  # one DAG root index per slot write
    branch_root: Optional[int] = None  # optional DAG root computing branch selector value


@dataclass
class DispatchStep:
    """One concrete VM handler invocation observed during multi-key tracing."""

    vip: int
    handler_va: int
    arm_id: int
    read_slots: Tuple[int, ...]       # frame slot indices read by this VIP
    write_slots: Tuple[int, ...]      # frame slot indices written by this VIP
    immediates: Tuple[int, ...]       # concrete bytecode immediates decoded at this VIP
    next_vip: int
    branch_key: Optional[int] = None  # concrete branch selector value (if branching handler)


@dataclass
class MultiArmBasicBlock:
    bb_id: str
    entry_vip: int
    steps: List[DispatchStep]
    # Unconditional successor VIP (when `branch_targets` is empty and not an exit)
    fallthrough_vip: Optional[int] = None
    # Branching terminator: maps concrete `branch_key` -> successor VIP
    branch_targets: Dict[int, int] = field(default_factory=dict)
    trap_tag: int = 0  # unique positive trap tag emitted as `-trap_tag` on unseen switch arm
    is_exit: bool = False
    exit_code: int = 0


@dataclass
class MultiArmVMCFG:
    entry_vip: int
    blocks: Dict[int, MultiArmBasicBlock]  # entry_vip -> MultiArmBasicBlock
    block_order: List[int]
    exit_vips: Dict[int, int]  # exit_vip -> return code (0, 1, 2, ...)
    trap_map: Dict[int, int]   # trap_tag -> branching VIP address
    num_traces: int


# ---------------------------------------------------------------------------
# 2. Handler DAG Evaluator & LLVM IR Emitter
# ---------------------------------------------------------------------------

def eval_handler_dag(
    nodes: Sequence[Tuple[Any, ...]],
    root: int,
    in_vals: Sequence[int],
    imm_vals: Sequence[int],
) -> int:
    """Evaluate a lifted `HandlerArmTemplate` DAG concretely for testing/validation."""
    vals = [0] * len(nodes)
    for i, n in enumerate(nodes):
        k = n[0]
        if k == "CONST":
            vals[i] = int(n[1]) & ((1 << n[2]) - 1)
        elif k == "IN":
            vals[i] = int(in_vals[n[1]]) & ((1 << n[2]) - 1)
        elif k == "IMM":
            vals[i] = int(imm_vals[n[1]]) & ((1 << n[2]) - 1)
        elif k == "NOT":
            vals[i] = (~vals[n[1]]) & ((1 << n[2]) - 1)
        elif k == "NEG":
            vals[i] = (-vals[n[1]]) & ((1 << n[2]) - 1)
        elif k == "EXT":
            hi, lo, a = n[1], n[2], vals[n[3]]
            vals[i] = (a >> lo) & ((1 << (hi - lo + 1)) - 1)
        elif k == "ZX":
            vals[i] = vals[n[2]] & ((1 << n[1]) - 1)
        elif k == "SX":
            dst_bw, a, src_bw = n[1], vals[n[2]], n[3]
            sign = 1 << (src_bw - 1)
            if a & sign:
                a |= ((1 << dst_bw) - 1) ^ ((1 << src_bw) - 1)
            vals[i] = a & ((1 << dst_bw) - 1)
        elif k == "BIN":
            op, a, b, bw = n[1], vals[n[2]], vals[n[3]], n[4]
            msk = (1 << bw) - 1
            if op == "add":
                r = (a + b) & msk
            elif op == "sub":
                r = (a - b) & msk
            elif op == "mul":
                r = (a * b) & msk
            elif op == "and":
                r = a & b
            elif op == "or":
                r = a | b
            elif op == "xor":
                r = a ^ b
            elif op == "shl":
                r = (a << (b & (bw - 1))) & msk
            elif op == "lshr":
                r = (a & msk) >> (b & (bw - 1))
            elif op == "ashr":
                sh = b & (bw - 1)
                sa = a - (1 << bw) if a >= (1 << (bw - 1)) else a
                r = (sa >> sh) & msk
            elif op == "rol":
                sh = b % bw
                r = (((a << sh) | (a >> (bw - sh))) & msk) if sh else (a & msk)
            elif op == "ror":
                sh = b % bw
                r = (((a >> sh) | (a << (bw - sh))) & msk) if sh else (a & msk)
            else:
                raise ValueError(f"Unsupported BIN op in handler DAG: {op}")
            vals[i] = r
        elif k == "CMP":
            pred, a, b, bw = n[1], vals[n[2]], vals[n[3]], n[4]
            msk = (1 << bw) - 1
            a &= msk
            b &= msk
            sa = a - (1 << bw) if a >= (1 << (bw - 1)) else a
            sb = b - (1 << bw) if b >= (1 << (bw - 1)) else b
            if pred == "eq":
                r = int(a == b)
            elif pred == "ne":
                r = int(a != b)
            elif pred == "ult":
                r = int(a < b)
            elif pred == "ule":
                r = int(a <= b)
            elif pred == "ugt":
                r = int(a > b)
            elif pred == "uge":
                r = int(a >= b)
            elif pred == "slt":
                r = int(sa < sb)
            elif pred == "sle":
                r = int(sa <= sb)
            elif pred == "sgt":
                r = int(sa > sb)
            elif pred == "sge":
                r = int(sa >= sb)
            else:
                raise ValueError(f"Unsupported CMP pred: {pred}")
            vals[i] = r
        elif k == "ITE":
            vals[i] = (vals[n[2]] if vals[n[1]] else vals[n[3]]) & ((1 << n[4]) - 1)
        else:
            raise ValueError(f"Unsupported DAG node kind: {k}")
    return vals[root]


def _emit_dag_nodes_ll(
    nodes: Sequence[Tuple[Any, ...]],
    in_vars: Sequence[str],
    imm_vals: Sequence[int],
    fresh: Callable[[], str],
    out_lines: List[str],
) -> Tuple[List[str], List[int]]:
    """Emit SSA LLVM IR for all DAG nodes, returning `(ssa_tokens, bitwidths)`."""
    toks: List[str] = [""] * len(nodes)
    bws: List[int] = [64] * len(nodes)

    for i, n in enumerate(nodes):
        k = n[0]
        if k == "CONST":
            bw = int(n[2])
            v = int(n[1]) & ((1 << bw) - 1)
            toks[i] = str(_s64(v) if bw == 64 else v)
            bws[i] = bw
        elif k == "IN":
            bw = int(n[2])
            src = in_vars[n[1]]
            if bw == 64:
                toks[i] = src
            else:
                t = fresh()
                out_lines.append(f"  {t} = trunc i64 {src} to i{bw}")
                toks[i] = t
            bws[i] = bw
        elif k == "IMM":
            bw = int(n[2])
            v = int(imm_vals[n[1]]) & ((1 << bw) - 1)
            toks[i] = str(_s64(v) if bw == 64 else v)
            bws[i] = bw
        elif k == "NOT":
            bw = int(n[2])
            t = fresh()
            out_lines.append(f"  {t} = xor i{bw} {toks[n[1]]}, -1")
            toks[i] = t
            bws[i] = bw
        elif k == "NEG":
            bw = int(n[2])
            t = fresh()
            out_lines.append(f"  {t} = sub i{bw} 0, {toks[n[1]]}")
            toks[i] = t
            bws[i] = bw
        elif k == "EXT":
            hi, lo, src_idx, src_bw = int(n[1]), int(n[2]), n[3], int(n[4])
            dst_bw = hi - lo + 1
            cur = toks[src_idx]
            if lo > 0:
                t_sh = fresh()
                out_lines.append(f"  {t_sh} = lshr i{src_bw} {cur}, {lo}")
                cur = t_sh
            if dst_bw < src_bw:
                t_tr = fresh()
                out_lines.append(f"  {t_tr} = trunc i{src_bw} {cur} to i{dst_bw}")
                cur = t_tr
            toks[i] = cur
            bws[i] = dst_bw
        elif k == "ZX":
            dst_bw, src_idx, src_bw = int(n[1]), n[2], int(n[3])
            if dst_bw == src_bw:
                toks[i] = toks[src_idx]
            elif dst_bw > src_bw:
                t = fresh()
                out_lines.append(f"  {t} = zext i{src_bw} {toks[src_idx]} to i{dst_bw}")
                toks[i] = t
            else:
                t = fresh()
                out_lines.append(f"  {t} = trunc i{src_bw} {toks[src_idx]} to i{dst_bw}")
                toks[i] = t
            bws[i] = dst_bw
        elif k == "SX":
            dst_bw, src_idx, src_bw = int(n[1]), n[2], int(n[3])
            if dst_bw == src_bw:
                toks[i] = toks[src_idx]
            elif dst_bw > src_bw:
                t = fresh()
                out_lines.append(f"  {t} = sext i{src_bw} {toks[src_idx]} to i{dst_bw}")
                toks[i] = t
            else:
                t = fresh()
                out_lines.append(f"  {t} = trunc i{src_bw} {toks[src_idx]} to i{dst_bw}")
                toks[i] = t
            bws[i] = dst_bw
        elif k == "BIN":
            op, a, b, bw = n[1], toks[n[2]], toks[n[3]], int(n[4])
            t = fresh()
            if op in ("add", "sub", "mul", "and", "or", "xor"):
                out_lines.append(f"  {t} = {op} i{bw} {a}, {b}")
            elif op in ("shl", "lshr", "ashr"):
                t_m = fresh()
                out_lines.append(f"  {t_m} = and i{bw} {b}, {bw - 1}")
                out_lines.append(f"  {t} = {op} i{bw} {a}, {t_m}")
            elif op in ("rol", "ror"):
                intr = "fshl" if op == "rol" else "fshr"
                out_lines.append(f"  {t} = call i{bw} @llvm.{intr}.i{bw}(i{bw} {a}, i{bw} {a}, i{bw} {b})")
            else:
                raise ValueError(f"Unsupported BIN op: {op}")
            toks[i] = t
            bws[i] = bw
        elif k == "CMP":
            pred, a, b, bw = n[1], toks[n[2]], toks[n[3]], int(n[4])
            t = fresh()
            out_lines.append(f"  {t} = icmp {pred} i{bw} {a}, {b}")
            toks[i] = t
            bws[i] = 1
        elif k == "ITE":
            c, tv, fv, bw = toks[n[1]], toks[n[2]], toks[n[3]], int(n[4])
            t = fresh()
            out_lines.append(f"  {t} = select i1 {c}, i{bw} {tv}, i{bw} {fv}")
            toks[i] = t
            bws[i] = bw
        else:
            raise ValueError(f"Unsupported DAG node kind: {k}")

    return toks, bws


# ---------------------------------------------------------------------------
# 3. Multi-Arm CFG Discovery Across Multi-Key Traces
# ---------------------------------------------------------------------------

def build_multi_arm_vm_cfg(
    traces: Sequence[Sequence[DispatchStep]],
    entry_vip: int,
    exit_vips: Optional[Dict[int, int]] = None,
) -> MultiArmVMCFG:
    """
    Merge `N` multi-key concrete VM dispatch traces into a true multi-arm
    basic-block CFG:
      - Every VIP with `> 1` incoming predecessors, or `> 1` outgoing branch targets,
        or appearing as `entry_vip`, starts/ends a basic block cleanly.
      - Every branching VIP gets a unique positive `trap_tag`; unseen switch arms
        return `-trap_tag` so multi-key differential runs immediately report which
        branch VIP needs an additional seed trace!
    """
    if not traces or not any(traces):
        raise ValueError("traces must contain at least one non-empty DispatchStep sequence")

    exits = dict(exit_vips or {})
    step_by_vip: Dict[int, DispatchStep] = {}
    succs: Dict[int, Set[int]] = defaultdict(set)
    preds: Dict[int, Set[int]] = defaultdict(set)
    branch_map: Dict[int, Dict[int, int]] = defaultdict(dict)

    for tr in traces:
        for step in tr:
            if step.vip not in step_by_vip:
                step_by_vip[step.vip] = step
            nxt = step.next_vip
            succs[step.vip].add(nxt)
            preds[nxt].add(step.vip)
            if step.branch_key is not None:
                branch_map[step.vip][int(step.branch_key) & M64] = nxt
        if tr:
            last_nxt = tr[-1].next_vip
            if last_nxt not in step_by_vip and last_nxt not in exits:
                exits[last_nxt] = len(exits)

    # Determine basic-block leader VIPs
    leaders: Set[int] = {entry_vip}
    for vip, st in step_by_vip.items():
        if len(preds[vip]) > 1:
            leaders.add(vip)
        if len(succs[vip]) > 1 or vip in branch_map:
            for nxt in succs[vip]:
                if nxt in step_by_vip:
                    leaders.add(nxt)

    # Build basic blocks via BFS from entry_vip
    blocks: Dict[int, MultiArmBasicBlock] = {}
    block_order: List[int] = []
    trap_map: Dict[int, int] = {}
    next_trap = 1

    queue = [entry_vip]
    seen_leaders: Set[int] = set()
    while queue:
        lead = queue.pop(0)
        if lead in seen_leaders or lead not in step_by_vip:
            continue
        seen_leaders.add(lead)
        chain: List[DispatchStep] = []
        cur = lead
        while True:
            st = step_by_vip[cur]
            chain.append(st)
            if cur in branch_map or len(succs[cur]) != 1:
                break
            nxt = next(iter(succs[cur]))
            if nxt not in step_by_vip or nxt in leaders or nxt in exits:
                break
            cur = nxt

        last_vip = chain[-1].vip
        bb_id = "entry" if lead == entry_vip else f"bb_{lead:x}"
        bb = MultiArmBasicBlock(bb_id=bb_id, entry_vip=lead, steps=chain)

        if last_vip in branch_map and len(branch_map[last_vip]) >= 1:
            bb.branch_targets = dict(branch_map[last_vip])
            bb.trap_tag = next_trap
            trap_map[next_trap] = last_vip
            next_trap += 1
            for tgt in bb.branch_targets.values():
                if tgt in step_by_vip and tgt not in seen_leaders:
                    queue.append(tgt)
        elif len(succs[last_vip]) == 1:
            tgt = next(iter(succs[last_vip]))
            if tgt in exits and tgt not in step_by_vip:
                bb.is_exit = True
                bb.exit_code = exits[tgt]
            elif tgt in step_by_vip:
                bb.fallthrough_vip = tgt
                if tgt not in seen_leaders:
                    queue.append(tgt)
            else:
                bb.is_exit = True
                bb.exit_code = 0
        else:
            bb.is_exit = True
            bb.exit_code = 0

        blocks[lead] = bb
        block_order.append(lead)

    return MultiArmVMCFG(
        entry_vip=entry_vip,
        blocks=blocks,
        block_order=block_order,
        exit_vips=exits,
        trap_map=trap_map,
        num_traces=len(traces),
    )


# ---------------------------------------------------------------------------
# 4. Multi-BB LLVM IR Emitter for Threaded VM CFGs
# ---------------------------------------------------------------------------

def emit_threaded_vm_cfg_ll(
    cfg: MultiArmVMCFG,
    templates: Dict[Tuple[int, int], HandlerArmTemplate],
    num_slots: int,
    func_name: str = "vm_subcfg",
    emit_dllexport: bool = False,
) -> str:
    """
    Emit complete, valid, SSA multi-BB LLVM IR for `cfg`:
        `define [dllexport] i64 @<func_name>(ptr %in_slots, ptr %out_slots)`

    Each VM frame slot is represented as a local `alloca i64` (so `clang -O2/-O3`
    promotes all slots to SSA registers/PHIs via `mem2reg` cleanly across arbitrary
    diamonds and loops!). Unseen switch arms return `-trap_tag` (< 0), while normal
    exits store all slots to `%out_slots` and return `exit_code >= 0`.
    """
    lines: List[str] = []
    used_intrs: Set[Tuple[str, int]] = set()
    for tpl in templates.values():
        for n in tpl.nodes:
            if n[0] == "BIN" and n[1] in ("rol", "ror"):
                used_intrs.add(("fshl" if n[1] == "rol" else "fshr", int(n[4])))

    for intr, bw in sorted(used_intrs):
        lines.append(f"declare i{bw} @llvm.{intr}.i{bw}(i{bw}, i{bw}, i{bw})")
    if used_intrs:
        lines.append("")

    export_kw = "dllexport " if emit_dllexport else ""
    lines.append(f"define {export_kw}i64 @{func_name}(ptr %in_slots, ptr %out_slots) {{")
    lines.append("entry_init:")
    for i in range(num_slots):
        lines.append(f"  %slot_{i} = alloca i64, align 8")
        lines.append(f"  %in_p_{i} = getelementptr i64, ptr %in_slots, i64 {i}")
        lines.append(f"  %in_v_{i} = load i64, ptr %in_p_{i}, align 8")
        lines.append(f"  store i64 %in_v_{i}, ptr %slot_{i}, align 8")
    lines.append(f"  br label %{cfg.blocks[cfg.entry_vip].bb_id}")

    tc = [0]

    def fresh() -> str:
        tc[0] += 1
        return f"%t{tc[0]}"

    exit_codes_used: Set[int] = set()
    trap_tags_used: List[int] = []

    for lead in cfg.block_order:
        bb = cfg.blocks[lead]
        lines.append(f"\n{bb.bb_id}:")
        last_branch_var: Optional[str] = None
        for step in bb.steps:
            tpl = templates[(step.handler_va, step.arm_id)]
            in_vars: List[str] = []
            for sidx in step.read_slots:
                tv = fresh()
                lines.append(f"  {tv} = load i64, ptr %slot_{sidx}, align 8")
                in_vars.append(tv)
            toks, bws = _emit_dag_nodes_ll(tpl.nodes, in_vars, step.immediates, fresh, lines)
            for w_idx, root_idx in enumerate(tpl.write_roots):
                sidx = step.write_slots[w_idx]
                w_tok = toks[root_idx]
                w_bw = bws[root_idx]
                if w_bw < 64:
                    tz = fresh()
                    lines.append(f"  {tz} = zext i{w_bw} {w_tok} to i64")
                    w_tok = tz
                lines.append(f"  store i64 {w_tok}, ptr %slot_{sidx}, align 8")
            if tpl.branch_root is not None:
                b_tok = toks[tpl.branch_root]
                b_bw = bws[tpl.branch_root]
                if b_bw < 64:
                    tz = fresh()
                    lines.append(f"  {tz} = zext i{b_bw} {b_tok} to i64")
                    b_tok = tz
                last_branch_var = b_tok

        if bb.branch_targets:
            assert last_branch_var is not None, f"Branching BB {bb.bb_id} has no branch_root in template"
            trap_lbl = f"trap_{bb.trap_tag}"
            trap_tags_used.append(bb.trap_tag)
            lines.append(f"  switch i64 {last_branch_var}, label %{trap_lbl} [")
            for bkey, tgt_vip in sorted(bb.branch_targets.items()):
                if tgt_vip in cfg.blocks:
                    tgt_lbl = cfg.blocks[tgt_vip].bb_id
                else:
                    ec = cfg.exit_vips.get(tgt_vip, 0)
                    exit_codes_used.add(ec)
                    tgt_lbl = f"exit_{ec}"
                lines.append(f"    i64 {_s64(bkey)}, label %{tgt_lbl}")
            lines.append("  ]")
        elif bb.is_exit:
            exit_codes_used.add(bb.exit_code)
            lines.append(f"  br label %exit_{bb.exit_code}")
        elif bb.fallthrough_vip is not None:
            lines.append(f"  br label %{cfg.blocks[bb.fallthrough_vip].bb_id}")
        else:
            exit_codes_used.add(0)
            lines.append("  br label %exit_0")

    for ec in sorted(exit_codes_used):
        lines.append(f"\nexit_{ec}:")
        for i in range(num_slots):
            tv = fresh()
            tp = fresh()
            lines.append(f"  {tv} = load i64, ptr %slot_{i}, align 8")
            lines.append(f"  {tp} = getelementptr i64, ptr %out_slots, i64 {i}")
            lines.append(f"  store i64 {tv}, ptr {tp}, align 8")
        lines.append(f"  ret i64 {ec}")

    for tt in trap_tags_used:
        lines.append(f"\ntrap_{tt}:")
        lines.append(f"  ret i64 -{tt}")

    lines.append("}\n")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 5. Compiled Native Shared-Library (.dll / .so) Oracle Harness & Parity Gate
# ---------------------------------------------------------------------------

class CompiledOracleLibrary:
    """Managed native shared library (`.dll` / `.so`) compiled from lifted LLVM IR."""

    def __init__(self, lib_path: str, tmp_dir: str):
        self.lib_path = lib_path
        self._tmp_dir = tmp_dir
        self._lib: Optional[ctypes.CDLL] = ctypes.CDLL(lib_path)

    @property
    def lib(self) -> ctypes.CDLL:
        if self._lib is None:
            raise RuntimeError("CompiledOracleLibrary has already been closed")
        return self._lib

    def get_func(
        self,
        name: str,
        argtypes: Sequence[Any],
        restype: Any = ctypes.c_int64,
    ):
        fn = getattr(self.lib, name)
        fn.argtypes = list(argtypes)
        fn.restype = restype
        return fn

    def close(self) -> None:
        lib = self._lib
        self._lib = None
        if lib is not None and os.name == "nt":
            try:
                handle = lib._handle  # type: ignore[attr-defined]
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
                kernel32.FreeLibrary.restype = ctypes.c_int
                kernel32.FreeLibrary(handle)
            except Exception:
                pass
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def __enter__(self) -> "CompiledOracleLibrary":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _find_clang_binary() -> str:
    c = find_windows_clang()
    if c:
        return c
    for cand in ("clang", "clang-19", "clang-18", "clang-17"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("Local clang binary not found on PATH; required to compile native oracle DLL/.so")


def compile_ll_to_shared_oracle(
    ll_modules: Dict[str, str],
    opt_level: str = "-O2",
    timeout_s: int = 90,
) -> CompiledOracleLibrary:
    """
    Compile one or more LLVM IR modules (`{mod_name: ll_text}`) into a single native
    `.dll` (Windows) or `.so` (POSIX) loaded via `ctypes.CDLL` for millisecond-speed
    concrete ground-truth oracle evaluation (often 1,000x–4,000x faster than Unicorn).
    """
    clang = _find_clang_binary()
    td = tempfile.mkdtemp(prefix=f"artex_oracle_{int(time.time() * 1000) % 1000000}_")
    objs: List[str] = []
    try:
        for mod_name, raw_ll in ll_modules.items():
            ll_txt = raw_ll
            if os.name == "nt":
                ll_txt = re.sub(
                    r"(define\s+)(?!dllexport\b)([^\n@]*?\b(?:void|i64|i32)\s+@\w+\()",
                    r"\1dllexport \2",
                    ll_txt,
                )
            p_ll = os.path.join(td, f"{mod_name}.ll")
            p_obj = os.path.join(td, f"{mod_name}.obj" if os.name == "nt" else f"{mod_name}.o")
            with open(p_ll, "w", encoding="utf-8") as f:
                f.write(ll_txt)
            cmd = [clang, "-x", "ir", opt_level, "-c", p_ll, "-o", p_obj, "-Wno-override-module"]
            if os.name != "nt":
                cmd.append("-fPIC")
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            if r.returncode != 0:
                raise RuntimeError(f"clang compile failed for {mod_name}:\n{r.stderr}")
            objs.append(p_obj)

        out_lib = os.path.join(td, "oracle.dll" if os.name == "nt" else "liboracle.so")
        link_cmd = [clang, "-shared", *objs, "-o", out_lib]
        r2 = subprocess.run(link_cmd, capture_output=True, text=True, timeout=timeout_s)
        if r2.returncode != 0:
            raise RuntimeError(f"clang link failed:\n{r2.stderr}")
        return CompiledOracleLibrary(out_lib, td)
    except Exception:
        shutil.rmtree(td, ignore_errors=True)
        raise


@dataclass
class OracleParityReport:
    passed: int
    total: int
    all_exact: bool
    trap_hits: List[Tuple[int, int]]  # [(vector_index, negative_rc)]
    first_mismatch: Optional[Dict[str, Any]] = None


def verify_oracle_parity(
    oracle_fn: Callable[[Sequence[int]], Tuple[int, List[int]]],
    reference_fn: Callable[[Sequence[int]], Tuple[int, List[int]]],
    input_vectors: Sequence[Sequence[int]],
    min_vectors: int = 4,
) -> OracleParityReport:
    """
    Fail-closed differential parity gate comparing a compiled native DLL oracle
    against the ground-truth reference (e.g. Unicorn traces) across `>= min_vectors`
    diverse inputs. Surfaces negative trap codes (`rc < 0`) distinctly from value
    mismatches so missing switch arms can be refined immediately.
    """
    if len(input_vectors) < min_vectors:
        raise ValueError(
            f"Multi-key parity gate requires at least {min_vectors} diverse vectors; got {len(input_vectors)}"
        )
    passed = 0
    trap_hits: List[Tuple[int, int]] = []
    first_mismatch: Optional[Dict[str, Any]] = None

    for idx, vec in enumerate(input_vectors):
        rc_got, out_got = oracle_fn(vec)
        rc_ref, out_ref = reference_fn(vec)
        if rc_got < 0:
            trap_hits.append((idx, rc_got))
            if first_mismatch is None:
                first_mismatch = {
                    "vector_index": idx,
                    "kind": "unseen_arm_trap",
                    "trap_rc": rc_got,
                    "ref_rc": rc_ref,
                }
            continue
        if rc_got == rc_ref and list(out_got) == list(out_ref):
            passed += 1
        elif first_mismatch is None:
            first_mismatch = {
                "vector_index": idx,
                "kind": "value_mismatch",
                "got_rc": rc_got,
                "ref_rc": rc_ref,
                "got_slots": [hex(x & M64) for x in out_got],
                "ref_slots": [hex(x & M64) for x in out_ref],
            }

    return OracleParityReport(
        passed=passed,
        total=len(input_vectors),
        all_exact=(passed == len(input_vectors) and len(trap_hits) == 0),
        trap_hits=trap_hits,
        first_mismatch=first_mismatch,
    )
