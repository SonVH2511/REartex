"""
branch_stitcher.py — Sound Multi-Branch VM_JCC / Jcc IR CFG Stitcher & Z3 Counterexample
Seed Synthesizer for REartex's private `deobf-kits/custom-vm-llvm/` toolkit.

Combines three compiler-grade capabilities on collapsed LLVM IR:
  1. `inspect_bail_sites(ll_text, func_name)`:
     Parses the LLVM IR CFG of a guarded path function (marked with cold
     `@__artex_vm_bail(i32 guard_id, i64 taken_vip, i64 untaken_vip)` calls) and
     extracts every reachable bail block together with its exact path condition
     chain (including `br i1` and LLVM `switch` arms).
  2. `solve_counterexample_seed_z3(ll_text, func_name, bail_site, base_seed, ...)`:
     Translates the clean collapsed IR leading to `bail_site` into Z3 BitVec
     constraints (handling integer args AND constant-offset loads/stores inside
     `BufferSpec` memory buffers), solves for an input reaching the uncovered
     arm, and synthesizes a fresh concrete `TestVector` seed preserving all
     unrelated buffer bytes and pointers.
  3. `stitch_guarded_paths(tree_ll, new_ll, func_name, ...)`:
     Stitches two guarded path IRs into one unified multi-branch LLVM IR function
     using TWO complementary 100%-sound strategies:
       - Strategy 1 (`tree_splice`): Lockstep alpha-normalized prefix alignment
         (handling pure hoisted instructions by sinking them into the spliced arm).
         Works EVEN WHEN the shared prefix before a `VM_JCC` contains observable
         external side effects (external API calls or writes to caller memory),
         guaranteeing the shared prefix executes EXACTLY ONCE.
       - Strategy 2 (`pure_cascade`): Verified-pure-prefix `{ i1, i64 }` guarded-path
         cascade with `alwaysinline` + `clang -O3` (GVN + JumpThreading + SimplifyCFG),
         automatically merging arbitrary branch shapes (e.g. VMP 3.6+ functions where
         LLVM hoisted different branch-specific GEPs into `entry`), eliminating
         duplicate guards and dead bail blocks. Refused automatically if any external
         store or non-intrinsic external call can execute before a bail block.

Zero host execution of target binaries.
"""

from __future__ import annotations

import copy
import re
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import z3

from diff_oracle import BufferSpec, CodeImage, TestVector
from ir_passes import _Z3_LOCK, run_llvm_opt

# ---------------------------------------------------------------------------
# Regexes & Constants
# ---------------------------------------------------------------------------

_ATTR_GROUP_REF_RE = re.compile(r"\s+#\d+\b")
_METADATA_ATTACH_RE = re.compile(r",\s*![A-Za-z0-9_.\-]+\s+![A-Za-z0-9_.\-]+")
_PARAM_ATTRS_RE = re.compile(
    r"\b(?:noundef|nofree|nocapture|readonly|writeonly|readnone|nonnull|signext|zeroext|returned|noalias|captures\([^)]*\)|align\s+\d+|dereferenceable\(\d+\)|range\([^)]*\))\s+"
)
_DECL_SYM_RE = re.compile(r"@([A-Za-z0-9_.\-]+)\s*\(")
_GLOBAL_DEF_RE = re.compile(r"^(@[A-Za-z0-9_.\-]+)\s*=")
_BAIL_CALL_RE = re.compile(
    r"^\s*(?:(%[A-Za-z0-9_.\-]+)\s*=\s*)?(?:(?:tail|musttail)\s+)?call\s+(?:noundef\s+)?i64\s+@__artex_vm_bail\(\s*"
    r"i32\s+(?:noundef\s+|signext\s+|zeroext\s+)?([^,\s)]+),\s*"
    r"i64\s+(?:noundef\s+)?([^,\s)]+),\s*"
    r"i64\s+(?:noundef\s+)?([^,\s)]+)\s*\)"
)


def _parse_bail_int(tok: str, fallback: int = 0) -> int:
    try:
        return int(tok)
    except ValueError:
        return fallback
_LABEL_DEF_RE = re.compile(r"^([A-Za-z0-9_.\-]+):\s*(?:;.*)?$")
_BR_COND_RE = re.compile(
    r"^\s*br\s+i1\s+([^,]+),\s*label\s+%([A-Za-z0-9_.\-]+),\s*label\s+%([A-Za-z0-9_.\-]+)\b"
)
_BR_UNCOND_RE = re.compile(r"^\s*br\s+label\s+%([A-Za-z0-9_.\-]+)\b")
_RET_I64_RE = re.compile(r"^\s*ret\s+i64\s+([^\s;]+)")
_SWITCH_HEAD_RE = re.compile(
    r"^\s*switch\s+i(8|16|32|64)\s+([^,]+),\s*label\s+%([A-Za-z0-9_.\-]+)\s*\["
)
_SWITCH_ARM_RE = re.compile(r"i(8|16|32|64)\s+(-?\d+),\s*label\s+%([A-Za-z0-9_.\-]+)")

_PURE_ARITH_INTRINSIC_PREFIXES = (
    "@llvm.uadd.", "@llvm.sadd.", "@llvm.usub.", "@llvm.ssub.",
    "@llvm.smul.", "@llvm.umul.", "@llvm.ctpop.", "@llvm.bswap.",
    "@llvm.fshl.", "@llvm.fshr.", "@llvm.cttz.", "@llvm.ctlz.",
    "@llvm.bitreverse.", "@llvm.abs.", "@llvm.smin.", "@llvm.smax.",
    "@llvm.umin.", "@llvm.umax.", "@llvm.assume", "@llvm.lifetime.",
)

_PURE_INTRINSIC_PREFIXES = _PURE_ARITH_INTRINSIC_PREFIXES + (
    "@llvm.memset.", "@llvm.memcpy.",
)

_PURE_ASSIGN_OPCODES = frozenset({
    "alloca", "phi", "getelementptr", "load", "select", "freeze",
    "add", "sub", "mul", "udiv", "sdiv", "urem", "srem",
    "fadd", "fsub", "fmul", "fdiv", "frem", "fneg",
    "shl", "lshr", "ashr", "and", "or", "xor",
    "icmp", "fcmp",
    "trunc", "zext", "sext", "fptrunc", "fpext",
    "fptoui", "fptosi", "uitofp", "sitofp",
    "ptrtoint", "inttoptr", "bitcast", "addrspacecast",
    "extractelement", "insertelement", "shufflevector",
    "extractvalue", "insertvalue",
})

_IMPURE_KEYWORD_RE = re.compile(
    r"\b(?:volatile|atomic|syncscope|fence|atomicrmw|cmpxchg|invoke|callbr|resume|landingpad|catchpad|cleanuppad|catchswitch|va_arg)\b"
)

_INV_ICMP = {
    "eq": "ne", "ne": "eq",
    "ult": "uge", "uge": "ult",
    "ule": "ugt", "ugt": "ule",
    "slt": "sge", "sge": "slt",
    "sle": "sgt", "sgt": "sle",
}

_VM_BAIL_DECL = "declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)"


def _strip_ir_attrs_and_md(line: str) -> str:
    line = _METADATA_ATTACH_RE.sub("", line)
    line = _ATTR_GROUP_REF_RE.sub("", line)
    return line


def _clean_param_list(params_str: str) -> List[Tuple[str, str]]:
    """Parse `i64 %arg_rcx, i64 noundef %1` -> `[('i64', '%arg_rcx'), ('i64', '%1')]`."""
    out: List[Tuple[str, str]] = []
    if not params_str.strip():
        return out
    for idx, part in enumerate(params_str.split(",")):
        p = _PARAM_ATTRS_RE.sub("", part.strip()).strip()
        toks = p.split()
        if not toks:
            continue
        ty = toks[0]
        name = toks[-1] if toks[-1].startswith("%") else f"%{idx}"
        out.append((ty, name))
    return out


# ---------------------------------------------------------------------------
# 1. Clean Module & CFG Parser (+ Numeric SSA/Label Canonicalizer)
# ---------------------------------------------------------------------------

@dataclass
class ParsedBlock:
    label: str
    lines: List[str] = field(default_factory=list)  # all instructions including terminator
    bail_info: Optional[Tuple[int, int, int]] = None  # (guard_id, taken_vip, untaken_vip)

    @property
    def term(self) -> str:
        for ln in reversed(self.lines):
            s = ln.strip()
            if s and not s.startswith(";"):
                return s
        return ""

    @property
    def body(self) -> List[str]:
        if not self.lines:
            return []
        # Handle multi-line `switch ... [ ... ]` terminator
        for idx in range(len(self.lines) - 1, -1, -1):
            s = self.lines[idx].strip()
            if s.startswith(("br ", "ret ", "unreachable", "switch ")):
                return self.lines[:idx]
        return self.lines[:-1]

    @property
    def term_lines(self) -> List[str]:
        if not self.lines:
            return []
        for idx in range(len(self.lines) - 1, -1, -1):
            s = self.lines[idx].strip()
            if s.startswith(("br ", "ret ", "unreachable", "switch ")):
                return self.lines[idx:]
        return self.lines[-1:]


@dataclass
class ParsedModule:
    target_lines: List[str]
    declares: Dict[str, str]
    globals_map: Dict[str, str]
    func_name: str
    params: List[Tuple[str, str]]
    blocks: List[ParsedBlock]
    block_map: Dict[str, ParsedBlock]


def _canonicalize_numeric_names(
    params: List[Tuple[str, str]],
    raw_fn_lines: List[str],
    prefix: str,
) -> Tuple[List[Tuple[str, str]], List[str]]:
    """
    Convert all unnamed numeric SSA values (`%0`, `%1`, ...) and unnamed numeric
    block labels (`7:`, `label %7`, `[ %x, %7 ]`) inside a function body into
    explicit named identifiers so blocks/instructions can be freely spliced or
    deleted without violating LLVM's sequential unnamed numbering invariant.
    """
    block_nums: Set[str] = set()
    for ln in raw_fn_lines:
        m = _LABEL_DEF_RE.match(ln.strip())
        if m and m.group(1).isdigit():
            block_nums.add(m.group(1))

    param_num_map: Dict[str, str] = {}
    new_params: List[Tuple[str, str]] = []
    for idx, (ty, pname) in enumerate(params):
        if pname.startswith("%") and pname[1:].isdigit():
            new_n = f"%arg_{idx}"
            param_num_map[pname[1:]] = new_n
            new_params.append((ty, new_n))
        else:
            new_params.append((ty, pname))

    ssa_num_re = re.compile(r"%(\d+)(?![A-Za-z0-9_.\-])")

    def repl_ssa(m: re.Match) -> str:
        num = m.group(1)
        if num in param_num_map:
            return param_num_map[num]
        if num in block_nums:
            return f"%{prefix}bb_{num}"
        return f"%{prefix}v_{num}"

    out: List[str] = []
    for ln in raw_fn_lines:
        s = ln.strip()
        m_lbl = _LABEL_DEF_RE.match(s)
        if m_lbl and m_lbl.group(1).isdigit():
            out.append(f"{prefix}bb_{m_lbl.group(1)}:")
            continue
        out.append(ssa_num_re.sub(repl_ssa, ln))
    return new_params, out


def parse_llvm_function(
    ll_text: str,
    func_name: str,
    canonicalize_prefix: Optional[str] = None,
) -> ParsedModule:
    target_lines: List[str] = []
    declares: Dict[str, str] = {}
    globals_map: Dict[str, str] = {}
    fn_params: List[Tuple[str, str]] = []
    raw_body: List[str] = []
    in_fn = False
    found_fn = False

    for raw_ln in ll_text.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(";") or s.startswith("source_filename") or s.startswith("attributes ") or s.startswith("!"):
            continue
        if s.startswith("target "):
            target_lines.append(s)
            continue
        if in_fn:
            if s == "}":
                in_fn = False
                continue
            if "@llvm.experimental.noalias.scope.decl(" in s:
                continue
            raw_body.append(_strip_ir_attrs_and_md(raw_ln))
            continue
        if s.startswith("declare "):
            if "@llvm.experimental.noalias.scope.decl(" in s:
                continue
            clean_d = _strip_ir_attrs_and_md(s)
            m = _DECL_SYM_RE.search(clean_d)
            if m:
                declares[m.group(1)] = clean_d
            continue
        m_g = _GLOBAL_DEF_RE.match(s)
        if m_g:
            globals_map[m_g.group(1)] = _strip_ir_attrs_and_md(s)
            continue
        if s.startswith("define ") and f"@{func_name}(" in s:
            lpar = s.find("(")
            rpar = s.rfind(")")
            params_str = s[lpar + 1 : rpar] if lpar != -1 and rpar != -1 else ""
            fn_params = _clean_param_list(params_str)
            in_fn = True
            found_fn = True
            continue

    if not found_fn:
        raise RuntimeError(f"Function @{func_name} not found in LLVM IR")

    if canonicalize_prefix is not None:
        fn_params, raw_body = _canonicalize_numeric_names(fn_params, raw_body, canonicalize_prefix)

    # Partition into ParsedBlocks
    blocks: List[ParsedBlock] = []
    cur_blk: Optional[ParsedBlock] = None
    for ln in raw_body:
        s = ln.strip()
        if not s or s.startswith(";"):
            continue
        m_lbl = _LABEL_DEF_RE.match(s)
        if m_lbl:
            cur_blk = ParsedBlock(label=m_lbl.group(1))
            blocks.append(cur_blk)
            continue
        if cur_blk is None:
            cur_blk = ParsedBlock(label="entry")
            blocks.append(cur_blk)
        cur_blk.lines.append(ln)
        m_b = _BAIL_CALL_RE.match(ln)
        if m_b:
            cur_blk.bail_info = (
                _parse_bail_int(m_b.group(2), -99),
                _parse_bail_int(m_b.group(3), 0),
                _parse_bail_int(m_b.group(4), 0),
            )

    bmap = {b.label: b for b in blocks}
    return ParsedModule(
        target_lines=target_lines,
        declares=declares,
        globals_map=globals_map,
        func_name=func_name,
        params=fn_params,
        blocks=blocks,
        block_map=bmap,
    )


def _block_successors(blk: ParsedBlock) -> List[Tuple[str, Optional[Any]]]:
    """
    Return successor edges as `(target_label, edge_cond)` where `edge_cond` is:
      - None (unconditional jump)
      - `(cond_ssa_or_const, True/False)` for `br i1`
      - `("__switch_eq__", val_tok, bits, case_int)` for switch arm
      - `("__switch_ne__", val_tok, bits, tuple_of_case_ints)` for switch default
    """
    tlines = blk.term_lines
    if not tlines:
        return []
    term0 = tlines[0].strip()
    m_bc = _BR_COND_RE.match(term0)
    if m_bc:
        cond_t, lt, lf = m_bc.groups()
        return [(lt, (cond_t.strip(), True)), (lf, (cond_t.strip(), False))]
    m_bu = _BR_UNCOND_RE.match(term0)
    if m_bu:
        return [(m_bu.group(1), None)]
    m_sw = _SWITCH_HEAD_RE.match(term0)
    if m_sw:
        bits = int(m_sw.group(1))
        val_tok = m_sw.group(2).strip()
        def_lbl = m_sw.group(3)
        full_sw = " ".join(x.strip() for x in tlines)
        arms = _SWITCH_ARM_RE.findall(full_sw)
        edges: List[Tuple[str, Optional[Any]]] = []
        case_vals: List[int] = []
        grouped: Dict[str, List[int]] = {}
        for _b_s, c_s, lbl in arms:
            cv = int(c_s)
            case_vals.append(cv)
            grouped.setdefault(lbl, []).append(cv)
        for lbl, cvals in grouped.items():
            if len(cvals) == 1:
                edges.append((lbl, ("__switch_eq__", val_tok, bits, cvals[0])))
            else:
                edges.append((lbl, ("__switch_in__", val_tok, bits, tuple(cvals))))
        edges.append((def_lbl, ("__switch_ne__", val_tok, bits, tuple(case_vals))))
        return edges
    return []


# ---------------------------------------------------------------------------
# 2. Bail Site Inspector & Prefix Purity Verifier
# ---------------------------------------------------------------------------

@dataclass
class BailSite:
    block_label: str
    guard_id: int
    taken_vip: int
    untaken_vip: int
    block_chain: List[str]
    path_conds: List[Any]  # elements from `_block_successors` edge_cond
    alt_paths: List[Tuple[List[str], List[Any]]] = field(default_factory=list)


def inspect_bail_sites(ll_text: str, func_name: str, max_alt_paths: int = 6) -> List[BailSite]:
    """
    Find every reachable `@__artex_vm_bail` block inside `@func_name` together
    with its shortest CFG block chain and up to `max_alt_paths` alternate simple
    reaching paths (so diamond merges where the shortest path is UNSAT still yield
    SAT counterexamples on alternate paths).
    """
    pm = parse_llvm_function(ll_text, func_name)
    if not pm.blocks:
        return []
    entry_lbl = pm.blocks[0].label
    q: deque[Tuple[str, List[str], List[Any]]] = deque([(entry_lbl, [entry_lbl], [])])
    node_visits: Dict[str, int] = {entry_lbl: 1}
    sites_by_lbl: Dict[str, BailSite] = {}
    sites: List[BailSite] = []
    states_expanded = 0
    max_states = 512

    while q and states_expanded < max_states:
        lbl, chain, conds = q.popleft()
        states_expanded += 1
        blk = pm.block_map.get(lbl)
        if blk is None:
            continue
        if blk.bail_info is not None:
            gid, tvip, uvip = blk.bail_info
            if lbl not in sites_by_lbl:
                bs = BailSite(
                    block_label=lbl,
                    guard_id=gid,
                    taken_vip=tvip,
                    untaken_vip=uvip,
                    block_chain=chain,
                    path_conds=conds,
                )
                sites_by_lbl[lbl] = bs
                sites.append(bs)
            elif len(sites_by_lbl[lbl].alt_paths) < max_alt_paths:
                sites_by_lbl[lbl].alt_paths.append((chain, conds))
            continue
        for succ, econd in _block_successors(blk):
            if succ in chain:
                continue
            vc = node_visits.get(succ, 0)
            if vc >= max_alt_paths + 1:
                continue
            node_visits[succ] = vc + 1
            next_conds = conds + ([econd] if econd is not None else [])
            q.append((succ, chain + [succ], next_conds))
    return sites


def _is_pure_instruction(ln: str, local_ptrs: Set[str]) -> bool:
    """
    K07 Strict Whitelist Purity Gate:
    Return True ONLY when LLVM instruction `ln` matches a known side-effect-free
    opcode (or strictly local-alloca store / pure intrinsic / bail marker).
    Fails CLOSED (`False`) on `atomicrmw`, `cmpxchg`, `fence`, `volatile`, `invoke`,
    non-local `store`, unknown `call`, or any unrecognized instruction!
    """
    s = ln.strip()
    if not s or s.startswith(";"):
        return True
    if _LABEL_DEF_RE.match(s):
        return True
    # Strip trailing comment before checking opcodes/keywords
    code_part = s.split(";", 1)[0].strip()
    if not code_part:
        return True
    # Switch arm continuation lines (`i64 5, label %bb` or `]`)
    if code_part == "]" or re.match(r"^i(?:8|16|32|64)\s+-?\d+,\s*label\s+%[A-Za-z0-9_.\-]+$", code_part):
        return True
    if _IMPURE_KEYWORD_RE.search(code_part):
        return False

    # Pure control-flow terminators (no unwind / exception side effects)
    if code_part.startswith(("br ", "switch ", "ret ", "unreachable")):
        return True

    # Non-volatile, non-atomic store strictly into a proven-local alloca pointer
    if code_part.startswith("store "):
        m = re.match(r"^store\s+[^,]+,\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b", code_part)
        return bool(m and m.group(1) in local_ptrs)

    def _is_pure_call(call_expr: str) -> bool:
        if "@__artex_vm_bail(" in call_expr or "@__artex_keep_scratch(" in call_expr:
            return True
        if "@llvm.memset." in call_expr or "@llvm.memcpy." in call_expr or "@llvm.memmove." in call_expr:
            # Must target a local alloca AND have `i1 false` (non-volatile)
            m = re.search(r"\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),", call_expr)
            if not (m and m.group(1) in local_ptrs):
                return False
            if re.search(r",\s*i1\s+true\s*\)", call_expr):
                return False
            return True
        return any(pfx in call_expr for pfx in _PURE_ARITH_INTRINSIC_PREFIXES)

    # Void call (`[tail|musttail] call ...`)
    if re.match(r"^(?:(?:tail|musttail)\s+)?call\b", code_part):
        return _is_pure_call(code_part)

    # SSA assignment (`%dst = <opcode> ...`)
    m_def = _DEF_LHS_RE.match(code_part)
    if m_def:
        rhs = m_def.group(2).strip()
        if re.match(r"^(?:(?:tail|musttail)\s+)?call\b", rhs):
            return _is_pure_call(rhs)
        op = rhs.split(None, 1)[0]
        return op in _PURE_ASSIGN_OPCODES

    # Fail closed on any unrecognized instruction form
    return False


def _collect_local_alloca_ptrs(pm: ParsedModule) -> Set[str]:
    """Collect all pointers derived strictly from local `alloca`s inside `pm`."""
    local_ptrs: Set[str] = set()
    for blk in pm.blocks:
        for ln in blk.lines:
            s = ln.strip()
            if " = alloca " in s:
                local_ptrs.add(s.split("=", 1)[0].strip())
    changed = True
    gep_re = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr\b[^,]*,\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b")
    while changed:
        changed = False
        for blk in pm.blocks:
            for ln in blk.lines:
                m = gep_re.match(ln)
                if m and m.group(2) in local_ptrs and m.group(1) not in local_ptrs:
                    local_ptrs.add(m.group(1))
                    changed = True
    return local_ptrs


def check_prefix_purity(ll_text: str, func_name: str) -> bool:
    """
    Soundness gate for Mechanism 2 (`pure_cascade`):
    Return True iff NO block that can reach a `@__artex_vm_bail` block executes
    any externally observable side effect (external `store` or external `call`).
    """
    pm = parse_llvm_function(ll_text, func_name)
    if not pm.blocks:
        return True
    local_ptrs = _collect_local_alloca_ptrs(pm)
    # Build reverse CFG to find all blocks that can reach any bail block
    preds: Dict[str, Set[str]] = {b.label: set() for b in pm.blocks}
    bail_lbls: Set[str] = set()
    for blk in pm.blocks:
        if blk.bail_info is not None:
            bail_lbls.add(blk.label)
        for succ, _ in _block_successors(blk):
            if succ in preds:
                preds[succ].add(blk.label)

    if not bail_lbls:
        return True

    can_reach_bail: Set[str] = set(bail_lbls)
    q = deque(bail_lbls)
    while q:
        cur = q.popleft()
        for p in preds.get(cur, ()):
            if p not in can_reach_bail:
                can_reach_bail.add(p)
                q.append(p)

    for lbl in can_reach_bail:
        blk = pm.block_map[lbl]
        for ln in blk.lines:
            if not _is_pure_instruction(ln, local_ptrs):
                return False
    return True


# ---------------------------------------------------------------------------
# 3. Z3 Counterexample Seed Solver (Directly Over Collapsed LLVM IR!)
# ---------------------------------------------------------------------------

_Z3_BINOP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub|mul|udiv|sdiv|urem|srem|xor|and|or|shl|lshr|ashr)"
    r"(?:\s+(?:nuw|nsw|exact|disjoint))*\s+i(1|8|16|32|64|128)\s+([^,]+),\s*([^\s;]+)"
)
_Z3_ICMP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*icmp\s+(?:samesign\s+)?(eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge)\s+i(1|8|16|32|64|128)\s+([^,]+),\s*([^\s;]+)"
)
_Z3_CAST_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(zext|sext|trunc)(?:\s+(?:nneg|nuw|nsw))*\s+i(1|8|16|32|64|128)\s+([^\s]+)\s+to\s+i(1|8|16|32|64|128)\b"
)
_Z3_SELECT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*i(1|8|16|32|64|128)\s+([^,]+),\s*i\3\s+([^\s;]+)"
)
_Z3_FREEZE_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*freeze\s+i(1|8|16|32|64|128)\s+([^\s;]+)"
)
_Z3_INTTOPTR_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*inttoptr\s+i64\s+([^\s]+)\s+to\s+ptr\b"
)
_Z3_PTRTOINT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*ptrtoint\s+ptr\s+([^\s]+)\s+to\s+i64\b"
)
_Z3_GEP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+(i8|i16|i32|i64),\s*ptr\s+(%[A-Za-z0-9_.\-]+),\s*i(?:32|64)\s+([^\s;]+)"
)
_Z3_LOAD_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+i(8|16|32|64),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
)
_Z3_LOAD_CONST_PTR_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+i(8|16|32|64),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)"
)
_Z3_STORE_RE = re.compile(
    r"^\s*store\s+i(8|16|32|64)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
)
_Z3_STORE_CONST_PTR_RE = re.compile(
    r"^\s*store\s+i(8|16|32|64)\s+([^,]+),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)"
)
_Z3_PHI_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*phi\s+i(1|8|16|32|64|128)\s+(.+)$"
)
_Z3_PHI_STRUCT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*phi\s+\{\s*i1,\s*i64\s*\}\s+(.+)$"
)
_Z3_INS_STRUCT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*insertvalue\s+\{\s*i1,\s*i64\s*\}\s*\{\s*i1\s+(true|false),"
)
_Z3_EX_STRUCT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*extractvalue\s+\{\s*i1,\s*i64\s*\}\s+(%[A-Za-z0-9_.\-]+),\s*(0|1)\b"
)
_Z3_OV_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+\{\s*i(8|16|32|64),\s*i1\s*\}\s*@llvm\.(uadd|sadd|usub|ssub)\.with\.overflow\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)
_Z3_EX_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*extractvalue\s+\{\s*i(8|16|32|64),\s*i1\s*\}\s+(%[A-Za-z0-9_.\-]+),\s*(0|1)\b"
)
_Z3_FSH_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+i(8|16|32|64)\s+@llvm\.(fshl|fshr)\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)
_Z3_UNARY_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+(?:range\([^)]*\)\s+)?i(8|16|32|64)\s+@llvm\.(bswap|ctpop|abs)\.i\2\(i\2\s+([^,)]+)"
)
_Z3_MINMAX_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+i(8|16|32|64)\s+@llvm\.(umax|umin|smax|smin)\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)


def _is_writable_pe_global_va(va: int, image: Optional[CodeImage]) -> bool:
    """Return True iff `va` is a writable non-code data address (e.g. PE `.data`/`.bss`)."""
    va &= 0xFFFFFFFFFFFFFFFF
    if va < 0x10000:
        return False
    if image is None:
        return va >= 0x100000000
    in_seg = any(sva <= va < sva + len(sb) for sva, sb in image.segments)
    if not in_seg:
        return False
    if any(lo <= va < hi for lo, hi in image.ro_ranges):
        return False
    if any(lo <= va < hi for _nm, lo, hi in image.exec_sections):
        return False
    return True


def _read_image_byte(image: Optional[CodeImage], va: int) -> Optional[int]:
    if image is None:
        return None
    va &= 0xFFFFFFFFFFFFFFFF
    for sva, sb in image.segments:
        if sva <= va < sva + len(sb):
            return sb[va - sva]
    return None


def eval_ssa_bool_on_seed(
    ll_text: str,
    func_name: str,
    cond_ssa: str,
    seed: TestVector,
    image: Optional[CodeImage] = None,
    abi: str = "win64",
    call_outcomes: Optional[Sequence[Tuple[Any, ...]]] = None,
    extra_mem_blobs: Optional[Sequence[Tuple[int, bytes]]] = None,
) -> Optional[bool]:
    """
    Sound concrete evaluator for an `i1` SSA guard condition against the exact
    concrete `TestVector` `seed` that produced the lifted trace.
    Walks concrete CFG blocks from `entry` (evaluating `br i1` / `switch` concretely!),
    modeling function integer params, `BufferSpec` / named buffers, `globals_init`,
    concrete PE image memory, synthetic `extra_mem_blobs` (TEB/PEB/KUSER), local
    `alloca` frames, AND recorded concrete external API / outlined callee outcomes
    (`call_outcomes`: ordered `(callee_name, ret_u64[, arg_out_deltas, ret_mem])`).
    Returns `True`/`False` ONLY when EVERY dependency of `cond_ssa` is provably
    concrete (returns `None` if `cond_ssa` depends on an unrecorded external call or
    unknown memory, so the caller can safely fall back to RO-read heuristics).
    """
    try:
        pm = parse_llvm_function(ll_text, func_name)
    except Exception:
        return None
    if not pm.blocks:
        return None

    # Build concrete byte memory overlay: extra_mem_blobs (TEB/PEB) + buffers + globals_init + local allocas
    mem_bytes: Dict[int, int] = {}
    if extra_mem_blobs:
        for b_va, b_raw in extra_mem_blobs:
            for i, b in enumerate(b_raw):
                mem_bytes[(b_va + i) & 0xFFFFFFFFFFFFFFFF] = b
    for g_va, g_raw in seed.globals_init.items():
        for i, b in enumerate(g_raw):
            mem_bytes[(g_va + i) & 0xFFFFFFFFFFFFFFFF] = b

    # Organize recorded concrete external call outcomes into per-callee FIFO queues
    call_queues: Dict[str, deque] = {}
    if call_outcomes:
        for entry in call_outcomes:
            if not entry or len(entry) < 2:
                continue
            cname = str(entry[0]).strip().lstrip("@").lower()
            ret_v = int(entry[1]) & 0xFFFFFFFFFFFFFFFF
            arg_deltas = entry[2] if len(entry) >= 3 and entry[2] else ()
            ret_mem = entry[3] if len(entry) >= 4 else None
            call_queues.setdefault(cname, deque()).append((ret_v, arg_deltas, ret_mem))

    buf_cursor = 0x60000000
    named_addrs: Dict[str, int] = {}
    for bname, bs in seed.buffers.items():
        sz = bs.size if bs.size is not None else len(bs.initial)
        addr = bs.addr if bs.addr is not None else buf_cursor
        if bs.addr is None:
            buf_cursor += max((sz + 0xFFF) & ~0xFFF, 0x1000)
        for i in range(sz):
            mem_bytes[(addr + i) & 0xFFFFFFFFFFFFFFFF] = bs.initial[i] if i < len(bs.initial) else 0
        named_addrs[bname] = addr

    vals: Dict[str, Tuple[int, int]] = {}  # ssa -> (bits, unsigned_int)
    for idx, (_ty, pname) in enumerate(pm.params):
        if idx < len(seed.args):
            aval = seed.args[idx]
            if isinstance(aval, BufferSpec):
                sz = aval.size if aval.size is not None else len(aval.initial)
                addr = aval.addr if aval.addr is not None else buf_cursor
                if aval.addr is None:
                    buf_cursor += max((sz + 0xFFF) & ~0xFFF, 0x1000)
                for i in range(sz):
                    mem_bytes[(addr + i) & 0xFFFFFFFFFFFFFFFF] = aval.initial[i] if i < len(aval.initial) else 0
                vals[pname] = (64, addr)
                continue
            if isinstance(aval, str) and aval in named_addrs:
                vals[pname] = (64, named_addrs[aval])
                continue
            vals[pname] = (64, int(aval) & 0xFFFFFFFFFFFFFFFF)
        else:
            vals[pname] = (64, 0)

    alloca_cursor = 0x70000000
    ov_pairs: Dict[str, Tuple[int, int, int]] = {}  # ssa -> (bits, res_u, ov_bit)

    def _s_int(u: int, bits: int) -> int:
        m = (1 << bits) - 1
        u &= m
        return u - (1 << bits) if (u & (1 << (bits - 1))) else u

    def _get_val(tok: str, bits: int) -> Optional[int]:
        t = tok.strip()
        m = (1 << bits) - 1
        if t in vals:
            tb, uv = vals[t]
            return uv & m
        if bits == 1:
            if t == "true":
                return 1
            if t == "false":
                return 0
        if t == "null":
            return 0
        try:
            return int(t, 0) & m
        except ValueError:
            return None

    def _read_mem(addr: int, nbytes: int) -> Optional[int]:
        out = 0
        for i in range(nbytes):
            a = (addr + i) & 0xFFFFFFFFFFFFFFFF
            if a in mem_bytes:
                b = mem_bytes[a]
            else:
                b = _read_image_byte(image, a)
                if b is None:
                    return None
            out |= (b & 0xFF) << (8 * i)
        return out

    def _write_mem(addr: int, val: int, nbytes: int) -> None:
        for i in range(nbytes):
            mem_bytes[(addr + i) & 0xFFFFFFFFFFFFFFFF] = (val >> (8 * i)) & 0xFF

    alloca_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+(?:\[(\d+)\s+x\s+i(\d+)\]|i(\d+)|ptr)(?:,\s*align\s+\d+)?"
    )
    gep_any_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+(i8|i16|i32|i64|\[\d+\s*x\s*i8\]),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?:,\s*i(?:32|64)\s+0)?,\s*i(?:32|64)\s+([^\s;]+)"
    )
    ms_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),"
    )
    mc_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+(\d+),"
    )
    phi_ptr_re = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*phi\s+ptr\s+(.+)$")
    sel_ptr_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*ptr\s+(.+),\s*ptr\s+(.+)$"
    )
    ext_call_re = re.compile(
        r"^\s*(?:(%[A-Za-z0-9_.\-]+)\s*=\s*)?(?:(?:tail|musttail|notail)\s+)?call\s+"
        r"(?:(?:fastcc|cc\s+\d+|noundef|signext|zeroext|nonnull|readonly|writeonly|nofree|noalias|returned|range\([^)]*\)|align\s+\d+|dereferenceable\(\d+\))\s+)*"
        r"(void|ptr|i1|i8|i16|i32|i64)\s+@([A-Za-z0-9_.\-$]+)\((.*)\)"
    )

    def _split_call_args(arg_str: str) -> List[str]:
        parts: List[str] = []
        depth = 0
        cur: List[str] = []
        for ch in arg_str:
            if ch == "(":
                depth += 1
                cur.append(ch)
            elif ch == ")":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        tail_p = "".join(cur).strip()
        if tail_p:
            parts.append(tail_p)
        return parts

    def _eval_ptr_or_arg_tok(raw_expr: str) -> Optional[int]:
        ex = raw_expr.strip()
        m_i2p_inline = re.search(r"inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)", ex)
        if m_i2p_inline:
            return int(m_i2p_inline.group(1)) & 0xFFFFFFFFFFFFFFFF
        tok = ex.split()[-1] if ex else ""
        return _get_val(tok, 64)

    cur_lbl = pm.blocks[0].label
    prev_lbl: Optional[str] = None
    visited = 0
    max_visit = max(2048, len(pm.blocks) * 2)
    while cur_lbl in pm.block_map and visited < max_visit:
        visited += 1
        blk = pm.block_map[cur_lbl]
        for ln in blk.body:
            if cond_ssa in vals:
                return bool(vals[cond_ssa][1] & 1)
            s = ln.strip()
            if not s or s.startswith(";"):
                continue

            m_al = alloca_re.match(ln)
            if m_al:
                dst, arr_n, arr_eb, scalar_b = m_al.groups()
                if arr_n and arr_eb:
                    sz = int(arr_n) * max((int(arr_eb) + 7) // 8, 1)
                elif scalar_b:
                    sz = max((int(scalar_b) + 7) // 8, 1)
                else:
                    sz = 8
                addr = alloca_cursor
                alloca_cursor += max((sz + 0xFFF) & ~0xFFF, 0x1000)
                for i in range(min(sz, 0x10000)):
                    mem_bytes[addr + i] = 0
                vals[dst] = (64, addr)
                continue

            m_ms = ms_re.match(ln)
            if m_ms:
                dp, bv_s, sz_s = m_ms.groups()
                da = _get_val(dp, 64)
                sz = int(sz_s)
                if da is not None and 0 <= sz <= 65536:
                    bv = int(bv_s) & 0xFF
                    for i in range(sz):
                        mem_bytes[(da + i) & 0xFFFFFFFFFFFFFFFF] = bv
                continue

            m_mc = mc_re.match(ln)
            if m_mc:
                dp, sp, sz_s = m_mc.groups()
                da = _get_val(dp, 64)
                sa = _get_val(sp, 64)
                sz = int(sz_s)
                if da is not None and sa is not None and 0 <= sz <= 65536:
                    snap_b: List[Optional[int]] = []
                    for i in range(sz):
                        a_src = (sa + i) & 0xFFFFFFFFFFFFFFFF
                        if a_src in mem_bytes:
                            snap_b.append(mem_bytes[a_src])
                        else:
                            snap_b.append(_read_image_byte(image, a_src))
                    for i, bval in enumerate(snap_b):
                        a_dst = (da + i) & 0xFFFFFFFFFFFFFFFF
                        if bval is not None:
                            mem_bytes[a_dst] = bval & 0xFF
                        else:
                            mem_bytes.pop(a_dst, None)
                continue

            m_phi = _Z3_PHI_RE.match(ln)
            if m_phi and prev_lbl is not None:
                dst, b_s, pairs_s = m_phi.groups()
                bits = int(b_s)
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    if pm_m.group(2) == prev_lbl:
                        iv = _get_val(pm_m.group(1), bits)
                        if iv is not None:
                            vals[dst] = (bits, iv)
                        break
                continue

            m_phip = phi_ptr_re.match(ln)
            if m_phip and prev_lbl is not None:
                dst, pairs_s = m_phip.groups()
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    if pm_m.group(2) == prev_lbl:
                        iv = _eval_ptr_or_arg_tok(pm_m.group(1))
                        if iv is not None:
                            vals[dst] = (64, iv)
                        break
                continue

            m_selp = sel_ptr_re.match(ln)
            if m_selp:
                dst, c_t, t_t, f_t = m_selp.groups()
                cv = _get_val(c_t, 1)
                if cv is not None:
                    # Strip trailing comments/metadata from f_t
                    f_clean = f_t.split(";")[0].split("!")[0].strip()
                    chosen = t_t if (cv & 1) else f_clean
                    pv = _eval_ptr_or_arg_tok(chosen)
                    if pv is not None:
                        vals[dst] = (64, pv)
                continue

            m_i2p = _Z3_INTTOPTR_RE.match(ln)
            if m_i2p:
                dst, src = m_i2p.groups()
                iv = _get_val(src, 64)
                if iv is not None:
                    vals[dst] = (64, iv)
                continue

            m_p2i = _Z3_PTRTOINT_RE.match(ln)
            if m_p2i:
                dst, src = m_p2i.groups()
                iv = _get_val(src, 64)
                if iv is not None:
                    vals[dst] = (64, iv)
                continue

            m_gep = gep_any_re.match(ln)
            if m_gep:
                dst, ety, bp, off_t = m_gep.groups()
                ba = _get_val(bp, 64)
                oi = _get_val(off_t, 64)
                if ba is not None and oi is not None:
                    scale = {"i8": 1, "i16": 2, "i32": 4, "i64": 8}.get(ety, 1)
                    vals[dst] = (64, (ba + _s_int(oi, 64) * scale) & 0xFFFFFFFFFFFFFFFF)
                continue

            m_ldc = _Z3_LOAD_CONST_PTR_RE.match(ln)
            if m_ldc:
                dst, b_s, va_s = m_ldc.groups()
                bits = int(b_s)
                rv = _read_mem(int(va_s) & 0xFFFFFFFFFFFFFFFF, bits // 8)
                if rv is not None:
                    vals[dst] = (bits, rv)
                continue

            m_ld = _Z3_LOAD_RE.match(ln)
            if m_ld:
                dst, b_s, sp = m_ld.groups()
                bits = int(b_s)
                sa = _get_val(sp, 64)
                if sa is not None:
                    rv = _read_mem(sa, bits // 8)
                    if rv is not None:
                        vals[dst] = (bits, rv)
                continue

            m_stc = _Z3_STORE_CONST_PTR_RE.match(ln)
            if m_stc:
                b_s, vt, va_s = m_stc.groups()
                bits = int(b_s)
                vv = _get_val(vt, bits)
                if vv is not None:
                    _write_mem(int(va_s) & 0xFFFFFFFFFFFFFFFF, vv, bits // 8)
                continue

            m_st = _Z3_STORE_RE.match(ln)
            if m_st:
                b_s, vt, dp = m_st.groups()
                bits = int(b_s)
                vv = _get_val(vt, bits)
                da = _get_val(dp, 64)
                if vv is not None and da is not None:
                    _write_mem(da, vv, bits // 8)
                continue

            m_fr = _Z3_FREEZE_RE.match(ln)
            if m_fr:
                dst, b_s, src = m_fr.groups()
                bits = int(b_s)
                iv = _get_val(src, bits)
                if iv is not None:
                    vals[dst] = (bits, iv)
                continue

            m_ca = _Z3_CAST_RE.match(ln)
            if m_ca:
                dst, op, b1_s, src, b2_s = m_ca.groups()
                b1, b2 = int(b1_s), int(b2_s)
                iv = _get_val(src, b1)
                if iv is not None:
                    m2 = (1 << b2) - 1
                    if op == "zext":
                        vals[dst] = (b2, iv & m2)
                    elif op == "sext":
                        vals[dst] = (b2, _s_int(iv, b1) & m2)
                    else:
                        vals[dst] = (b2, iv & m2)
                continue

            m_ic = _Z3_ICMP_RE.match(ln)
            if m_ic:
                dst, pred, b_s, a_t, b_t = m_ic.groups()
                bits = int(b_s)
                av, bv = _get_val(a_t, bits), _get_val(b_t, bits)
                if av is not None and bv is not None:
                    sa, sb = _s_int(av, bits), _s_int(bv, bits)
                    res = {
                        "eq": av == bv, "ne": av != bv,
                        "ult": av < bv, "ule": av <= bv, "ugt": av > bv, "uge": av >= bv,
                        "slt": sa < sb, "sle": sa <= sb, "sgt": sa > sb, "sge": sa >= sb,
                    }[pred]
                    vals[dst] = (1, 1 if res else 0)
                continue

            m_sel = _Z3_SELECT_RE.match(ln)
            if m_sel:
                dst, c_t, b_s, t_t, f_t = m_sel.groups()
                bits = int(b_s)
                cv, tv, fv = _get_val(c_t, 1), _get_val(t_t, bits), _get_val(f_t, bits)
                if cv is not None and tv is not None and fv is not None:
                    vals[dst] = (bits, tv if (cv & 1) else fv)
                continue

            m_bin = _Z3_BINOP_RE.match(ln)
            if m_bin:
                dst, op, b_s, a_t, b_t = m_bin.groups()
                bits = int(b_s)
                av, bv = _get_val(a_t, bits), _get_val(b_t, bits)
                if av is not None and bv is not None:
                    m = (1 << bits) - 1
                    if op == "add":
                        r = (av + bv) & m
                    elif op == "sub":
                        r = (av - bv) & m
                    elif op == "mul":
                        r = (av * bv) & m
                    elif op == "xor":
                        r = (av ^ bv) & m
                    elif op == "and":
                        r = (av & bv) & m
                    elif op == "or":
                        r = (av | bv) & m
                    elif op == "shl":
                        r = (av << (bv % bits)) & m if bv < bits else 0
                    elif op == "lshr":
                        r = (av >> bv) & m if bv < bits else 0
                    elif op == "ashr":
                        r = (_s_int(av, bits) >> min(bv, bits - 1)) & m
                    elif op == "udiv" and bv != 0:
                        r = (av // bv) & m
                    elif op == "urem" and bv != 0:
                        r = (av % bv) & m
                    else:
                        continue
                    vals[dst] = (bits, r)
                continue

            m_ov = _Z3_OV_RE.match(ln)
            if m_ov:
                dst, b_s, op, a_t, b_t = m_ov.groups()
                bits = int(b_s)
                av, bv = _get_val(a_t, bits), _get_val(b_t, bits)
                if av is not None and bv is not None:
                    m = (1 << bits) - 1
                    if op == "uadd":
                        s_v = av + bv
                        ov_pairs[dst] = (bits, s_v & m, 1 if s_v > m else 0)
                    elif op == "usub":
                        ov_pairs[dst] = (bits, (av - bv) & m, 1 if av < bv else 0)
                    elif op == "sadd":
                        s_v = _s_int(av, bits) + _s_int(bv, bits)
                        r = s_v & m
                        ov_pairs[dst] = (bits, r, 1 if _s_int(r, bits) != s_v else 0)
                    else:
                        s_v = _s_int(av, bits) - _s_int(bv, bits)
                        r = s_v & m
                        ov_pairs[dst] = (bits, r, 1 if _s_int(r, bits) != s_v else 0)
                continue

            m_ex = _Z3_EX_RE.match(ln)
            if m_ex and m_ex.group(3) in ov_pairs:
                bw, rv, ob = ov_pairs[m_ex.group(3)]
                vals[m_ex.group(1)] = (bw, rv) if m_ex.group(4) == "0" else (1, ob)
                continue

            m_fsh = _Z3_FSH_RE.match(ln)
            if m_fsh:
                dst, b_s, op, a_t, b_t, c_t = m_fsh.groups()
                bits = int(b_s)
                av, bv, cv = _get_val(a_t, bits), _get_val(b_t, bits), _get_val(c_t, bits)
                if av is not None and bv is not None and cv is not None:
                    sh = cv % bits
                    comb = (av << bits) | bv
                    m = (1 << bits) - 1
                    vals[dst] = (bits, ((comb << sh) >> bits) & m if op == "fshl" else (comb >> sh) & m)
                continue

            m_un = _Z3_UNARY_RE.match(ln)
            if m_un:
                dst, b_s, op, a_t = m_un.groups()
                bits = int(b_s)
                av = _get_val(a_t, bits)
                if av is not None:
                    if op == "bswap":
                        nb = bits // 8
                        vals[dst] = (bits, int.from_bytes(av.to_bytes(nb, "little"), "big"))
                    elif op == "ctpop":
                        vals[dst] = (bits, bin(av).count("1"))
                    elif op == "abs":
                        vals[dst] = (bits, abs(_s_int(av, bits)) & ((1 << bits) - 1))
                continue

            m_mm = _Z3_MINMAX_RE.match(ln)
            if m_mm:
                dst, b_s, op, a_t, b_t = m_mm.groups()
                bits = int(b_s)
                av, bv = _get_val(a_t, bits), _get_val(b_t, bits)
                if av is not None and bv is not None:
                    sa, sb = _s_int(av, bits), _s_int(bv, bits)
                    r = {
                        "umax": max(av, bv), "umin": min(av, bv),
                        "smax": av if sa >= sb else bv, "smin": av if sa <= sb else bv,
                    }[op]
                    vals[dst] = (bits, r)
                continue

            if call_queues and "call " in s and "@llvm." not in s and "@__artex_" not in s:
                m_ec = ext_call_re.match(ln)
                if m_ec:
                    dst_c, ret_ty_c, sym_c, args_s = m_ec.groups()
                    q_c = call_queues.get(sym_c.lower())
                    if q_c:
                        ret_v, arg_deltas, ret_mem = q_c.popleft()
                        if arg_deltas:
                            parsed_args = _split_call_args(args_s)
                            for a_idx, rel_off, wbytes in arg_deltas:
                                if 0 <= a_idx < len(parsed_args):
                                    base_a = _eval_ptr_or_arg_tok(parsed_args[a_idx])
                                    if base_a is not None:
                                        for j_b, b_val in enumerate(wbytes):
                                            mem_bytes[(base_a + rel_off + j_b) & 0xFFFFFFFFFFFFFFFF] = b_val
                        if ret_mem is not None:
                            rm_va, rm_bytes = ret_mem
                            for j_b, b_val in enumerate(rm_bytes):
                                mem_bytes[(rm_va + j_b) & 0xFFFFFFFFFFFFFFFF] = b_val
                        if dst_c and ret_ty_c != "void":
                            rbits = 64 if ret_ty_c == "ptr" else int(ret_ty_c[1:])
                            vals[dst_c] = (rbits, ret_v & ((1 << rbits) - 1))
                    continue

        if cond_ssa in vals:
            return bool(vals[cond_ssa][1] & 1)

        # Follow concrete terminator to next block
        term = blk.term
        m_u = _BR_UNCOND_RE.match(term)
        if m_u:
            prev_lbl, cur_lbl = cur_lbl, m_u.group(1)
            continue
        m_c = _BR_COND_RE.match(term)
        if m_c:
            cv = _get_val(m_c.group(1), 1)
            if cv is None:
                return None
            prev_lbl = cur_lbl
            cur_lbl = m_c.group(2) if (cv & 1) else m_c.group(3)
            continue
        term_full = " ".join(s.strip() for s in blk.term_lines if s.strip() and not s.strip().startswith(";"))
        m_sw = _SWITCH_HEAD_RE.match(term_full)
        if m_sw:
            sw_bits = int(m_sw.group(1))
            sv = _get_val(m_sw.group(2), sw_bits)
            if sv is None:
                return None
            sw_tgt = m_sw.group(3)
            sw_mask = (1 << sw_bits) - 1
            for cm in _SWITCH_ARM_RE.finditer(term_full):
                if (int(cm.group(2), 0) & sw_mask) == (sv & sw_mask):
                    sw_tgt = cm.group(3)
                    break
            prev_lbl = cur_lbl
            cur_lbl = sw_tgt
            continue
        break

    if cond_ssa in vals:
        return bool(vals[cond_ssa][1] & 1)
    return None


def solve_counterexample_seed_z3(
    ll_text: str,
    func_name: str,
    bail_site: BailSite,
    base_seed: TestVector,
    abi: str = "win64",
    seed_name: str = "z3_seed",
    exclude_models: Optional[Sequence[Dict[str, int]]] = None,
    timeout_ms: int = 2500,
    image: Optional[CodeImage] = None,
) -> Optional[Tuple[TestVector, Dict[str, int]]]:
    """
    Solve the path condition of `bail_site` directly over the clean collapsed
    LLVM IR using Z3 and synthesize a new concrete `TestVector` matching the
    uncovered branch while keeping all unrelated arguments/buffer bytes intact.
    Models integer args, `BufferSpec` memory buffers, AND writable PE `.data`/`.bss`
    globals (synthesizing `globals_init` mutations automatically!).
    Returns `(new_test_vector, assignment_dict)` or `None` if UNSAT / unsupported.
    """
    pm = parse_llvm_function(ll_text, func_name)
    arg_regs = ["rcx", "rdx", "r8", "r9"] if abi == "win64" else ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]

    # Detect which parameter SSAs are actually dereferenced as pointers anywhere in `pm`
    # so a default-seeded `BufferSpec` passed to a plain integer param (e.g. `uMsg` in a
    # Win32 WndProc) is treated as a symbolic integer rather than a frozen 0x60010000 constant!
    param_names = {pname for _ty, pname in pm.params}
    ptr_derived_by_param: Dict[str, Set[str]] = {p: {p} for p in param_names}
    deref_params: Set[str] = set()
    all_body_lines = [ln for blk in pm.blocks for ln in blk.body]
    for _pass in range(3):
        for ln in all_body_lines:
            m_b = _Z3_BINOP_RE.match(ln)
            if m_b and m_b.group(2) in ("add", "sub") and m_b.group(3) == "64":
                dst, a_t, b_t = m_b.group(1), m_b.group(4).strip(), m_b.group(5).strip()
                for p, sset in ptr_derived_by_param.items():
                    if a_t in sset or b_t in sset:
                        sset.add(dst)
                continue
            m_i = _Z3_INTTOPTR_RE.match(ln)
            if m_i:
                dst, src = m_i.group(1), m_i.group(2).strip()
                for p, sset in ptr_derived_by_param.items():
                    if src in sset:
                        sset.add(dst)
                        deref_params.add(p)
                continue
            m_g = _Z3_GEP_RE.match(ln)
            if m_g:
                dst, bp = m_g.group(1), m_g.group(3).strip()
                for p, sset in ptr_derived_by_param.items():
                    if bp in sset:
                        sset.add(dst)
                        deref_params.add(p)
                continue
            m_l = _Z3_LOAD_RE.match(ln)
            if m_l:
                sp = m_l.group(3).strip()
                for p, sset in ptr_derived_by_param.items():
                    if sp in sset:
                        deref_params.add(p)
            m_s = _Z3_STORE_RE.match(ln)
            if m_s:
                dp = m_s.group(3).strip()
                for p, sset in ptr_derived_by_param.items():
                    if dp in sset:
                        deref_params.add(p)

    # Map parameters -> symbolic Z3 BitVecs (for int args) OR buffer tags (for BufferSpec args)
    bv_vals: Dict[str, Tuple[int, Any]] = {}  # ssa -> (bits, z3.BitVecRef or z3.BoolRef)
    ptr_origin: Dict[str, Tuple[str, int]] = {}  # ssa (ptr or i64!) -> (buf_key|'__glob__', byte_offset_or_va)
    int_arg_vars: Dict[int, z3.BitVecRef] = {}
    buf_specs: Dict[str, Tuple[str, Any, int]] = {}  # buf_key -> (kind: 'arg'|'named', idx_or_name, max_len)
    buf_sym_bytes: Dict[Tuple[str, int], z3.BitVecRef] = {}  # (buf_key, off) -> BitVec(8)
    buf_mem_overlay: Dict[Tuple[str, int], z3.BitVecRef] = {}  # written symbolic bytes
    glob_sym_bytes: Dict[int, z3.BitVecRef] = {}  # writable PE global VA -> BitVec(8)
    glob_mem_overlay: Dict[int, z3.BitVecRef] = {}  # written symbolic global bytes
    ov_pairs: Dict[str, Tuple[int, Any, Any]] = {}
    struct_ok_vals: Dict[str, Any] = {}  # `{ i1, i64 }` SSA -> z3.BoolRef (field 0)

    for idx, (_ty, pname) in enumerate(pm.params):
        if idx < len(base_seed.args):
            aval = base_seed.args[idx]
            if isinstance(aval, BufferSpec) and pname in deref_params:
                bkey = f"argbuf_{idx}"
                sz = aval.size if aval.size is not None else len(aval.initial)
                buf_specs[bkey] = ("arg", idx, max(sz, 1))
                ptr_origin[pname] = (bkey, 0)
                # Also allow null-check / pointer integer arithmetic if needed
                bv_vals[pname] = (64, z3.BitVecVal(0x60000000 + idx * 0x10000, 64))
                continue
            if isinstance(aval, str) and aval in base_seed.buffers and pname in deref_params:
                bkey = f"named_{aval}"
                bs = base_seed.buffers[aval]
                sz = bs.size if bs.size is not None else len(bs.initial)
                buf_specs[bkey] = ("named", aval, max(sz, 1))
                ptr_origin[pname] = (bkey, 0)
                bv_vals[pname] = (64, z3.BitVecVal(0x60000000 + idx * 0x10000, 64))
                continue
        v = z3.BitVec(f"arg_{idx}", 64)
        int_arg_vars[idx] = v
        bv_vals[pname] = (64, v)

    def _get_glob_byte(va: int) -> Optional[z3.BitVecRef]:
        va &= 0xFFFFFFFFFFFFFFFF
        if not _is_writable_pe_global_va(va, image):
            return None
        if va in glob_mem_overlay:
            return glob_mem_overlay[va]
        if va not in glob_sym_bytes:
            glob_sym_bytes[va] = z3.BitVec(f"glob_{va:x}", 8)
        return glob_sym_bytes[va]

    def _get_buf_byte(bkey: str, off: int) -> Optional[z3.BitVecRef]:
        if bkey not in buf_specs:
            return None
        _, _, max_len = buf_specs[bkey]
        if off < 0 or off >= max_len:
            return None
        if (bkey, off) in buf_mem_overlay:
            return buf_mem_overlay[(bkey, off)]
        if (bkey, off) not in buf_sym_bytes:
            buf_sym_bytes[(bkey, off)] = z3.BitVec(f"{bkey}_b{off}", 8)
        return buf_sym_bytes[(bkey, off)]

    def _eval_tok(tok: str, bits: int) -> Optional[Any]:
        t = tok.strip()
        if t in bv_vals:
            tb, expr = bv_vals[t]
            if bits == 1:
                if tb == 1:
                    return expr
                return (expr & z3.BitVecVal(1, tb)) != z3.BitVecVal(0, tb)
            if tb == 1:
                return z3.If(expr, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
            if tb == bits:
                return expr
            if tb > bits:
                return z3.Extract(bits - 1, 0, expr)
            return z3.ZeroExt(bits - tb, expr)
        if bits == 1:
            if t == "true":
                return z3.BoolVal(True)
            if t == "false":
                return z3.BoolVal(False)
        try:
            iv = int(t, 0)
            if bits == 1:
                return z3.BoolVal((iv & 1) != 0)
            return z3.BitVecVal(iv & ((1 << bits) - 1), bits)
        except ValueError:
            return None

    def _const_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    # Walk blocks along `bail_site.block_chain` in order
    # Also model local `%stack` / alloca byte-level stores, `memset`, and `memmove`
    # so VMP 3.6+ branch conditions passing through `%stack` (e.g. `store i16 %flag,
    # ptr [%stack+6598]; load i64, ptr [%stack+6598]`) keep full symbolic Z3 dataflow!
    local_alloca_mem: Dict[Tuple[str, int], z3.BitVecRef] = {}
    local_alloca_keys: Set[str] = set()
    _z3_ms_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),"
    )
    _z3_mc_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+(\d+),"
    )
    for b_idx, lbl in enumerate(bail_site.block_chain):
        blk = pm.block_map.get(lbl)
        if blk is None:
            return None
        prev_lbl = bail_site.block_chain[b_idx - 1] if b_idx > 0 else None

        for ln in blk.body:
            s_ln = ln.strip()
            if " = alloca " in s_ln:
                lhs_a = s_ln.split("=", 1)[0].strip()
                akey = f"__alloca_{lhs_a}"
                local_alloca_keys.add(akey)
                ptr_origin[lhs_a] = (akey, 0)
                continue

            m_ms = _z3_ms_re.match(ln)
            if m_ms:
                dst_p, val_s, sz_s = m_ms.groups()
                sz = int(sz_s)
                if dst_p in ptr_origin and ptr_origin[dst_p][0] in local_alloca_keys and 0 <= sz <= 16384:
                    ak, o0 = ptr_origin[dst_p]
                    bv8 = z3.BitVecVal(int(val_s) & 0xFF, 8)
                    for i in range(sz):
                        local_alloca_mem[(ak, o0 + i)] = bv8
                continue

            m_mc = _z3_mc_re.match(ln)
            if m_mc:
                dst_p, src_p, sz_s = m_mc.groups()
                sz = int(sz_s)
                if (
                    dst_p in ptr_origin and src_p in ptr_origin
                    and ptr_origin[dst_p][0] in local_alloca_keys
                    and ptr_origin[src_p][0] in local_alloca_keys
                    and 0 <= sz <= 16384
                ):
                    dak, do0 = ptr_origin[dst_p]
                    sak, so0 = ptr_origin[src_p]
                    snap = [local_alloca_mem.get((sak, so0 + i)) for i in range(sz)]
                    for i, bve in enumerate(snap):
                        if bve is not None:
                            local_alloca_mem[(dak, do0 + i)] = bve
                        else:
                            local_alloca_mem.pop((dak, do0 + i), None)
                continue
            # 1. PHI along concrete predecessor `prev_lbl`
            m_phi = _Z3_PHI_RE.match(ln)
            if m_phi and prev_lbl is not None:
                dst, b_s, pairs_s = m_phi.groups()
                bits = int(b_s)
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    val_t, inc_lbl = pm_m.group(1).strip(), pm_m.group(2)
                    if inc_lbl == prev_lbl:
                        ev = _eval_tok(val_t, bits)
                        if ev is not None:
                            bv_vals[dst] = (bits, ev)
                        break
                continue

            # 1b. `{ i1, i64 }` struct PHI / insertvalue / extractvalue (from pure_cascade!)
            m_phis = _Z3_PHI_STRUCT_RE.match(ln)
            if m_phis and prev_lbl is not None:
                dst, pairs_s = m_phis.groups()
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    val_t, inc_lbl = pm_m.group(1).strip(), pm_m.group(2)
                    if inc_lbl == prev_lbl:
                        if val_t == "zeroinitializer":
                            struct_ok_vals[dst] = z3.BoolVal(False)
                        elif val_t in struct_ok_vals:
                            struct_ok_vals[dst] = struct_ok_vals[val_t]
                        break
                continue

            m_inss = _Z3_INS_STRUCT_RE.match(ln)
            if m_inss:
                dst, b_lit = m_inss.groups()
                struct_ok_vals[dst] = z3.BoolVal(b_lit == "true")
                continue

            m_exs = _Z3_EX_STRUCT_RE.match(ln)
            if m_exs:
                dst, s_ssa, idx_s = m_exs.groups()
                if idx_s == "0" and s_ssa in struct_ok_vals:
                    bv_vals[dst] = (1, struct_ok_vals[s_ssa])
                continue

            # 2. Pointer arithmetic (`inttoptr`, `ptrtoint`, `gep`)
            m_i2p = _Z3_INTTOPTR_RE.match(ln)
            if m_i2p:
                dst, src = m_i2p.groups()
                if src in ptr_origin:
                    ptr_origin[dst] = ptr_origin[src]
                else:
                    ci = _const_int(src)
                    if ci is not None and _is_writable_pe_global_va(ci, image):
                        ptr_origin[dst] = ("__glob__", ci & 0xFFFFFFFFFFFFFFFF)
                continue

            m_p2i = _Z3_PTRTOINT_RE.match(ln)
            if m_p2i:
                dst, src = m_p2i.groups()
                if src in ptr_origin:
                    ptr_origin[dst] = ptr_origin[src]
                continue

            m_gep = _Z3_GEP_RE.match(ln)
            if m_gep:
                dst, elem_ty, base_p, off_t = m_gep.groups()
                scale = {"i8": 1, "i16": 2, "i32": 4, "i64": 8}[elem_ty]
                ci = _const_int(off_t)
                if base_p in ptr_origin and ci is not None:
                    bkey, off0 = ptr_origin[base_p]
                    ptr_origin[dst] = (bkey, off0 + ci * scale)
                continue

            # 3. Buffer & writable PE global loads / stores
            m_ldc = _Z3_LOAD_CONST_PTR_RE.match(ln)
            if m_ldc:
                dst, b_s, va_s = m_ldc.groups()
                bits = int(b_s)
                nbytes = bits // 8
                gva = int(va_s) & 0xFFFFFFFFFFFFFFFF
                bs = [_get_glob_byte(gva + i) for i in range(nbytes)]
                if all(b is not None for b in bs):
                    expr = bs[0] if nbytes == 1 else z3.Concat(*reversed(bs))
                    bv_vals[dst] = (bits, expr)
                else:
                    # Read-only constant PE image load -> fold concretely!
                    raw_b = [_read_image_byte(image, gva + i) for i in range(nbytes)]
                    if all(b is not None for b in raw_b):
                        iv = sum((b & 0xFF) << (8 * i) for i, b in enumerate(raw_b))
                        bv_vals[dst] = (bits, z3.BitVecVal(iv, bits))
                continue

            m_ld = _Z3_LOAD_RE.match(ln)
            if m_ld:
                dst, b_s, src_p = m_ld.groups()
                bits = int(b_s)
                nbytes = bits // 8
                if src_p in ptr_origin:
                    bkey, off = ptr_origin[src_p]
                    if bkey in local_alloca_keys:
                        bs_raw = [local_alloca_mem.get((bkey, off + i)) for i in range(nbytes)]
                        if any(b is not None for b in bs_raw):
                            # Fill untouched high bytes of widened partial stack loads (e.g.
                            # `store i16 %v` -> `load i64` -> `and 0x8000`) with zero/fresh bytes
                            bs = [b if b is not None else z3.BitVecVal(0, 8) for b in bs_raw]
                            expr = bs[0] if nbytes == 1 else z3.Concat(*reversed(bs))
                            bv_vals[dst] = (bits, expr)
                        continue
                    if bkey == "__glob__":
                        bs = [_get_glob_byte(off + i) for i in range(nbytes)]
                    else:
                        bs = [_get_buf_byte(bkey, off + i) for i in range(nbytes)]
                    if all(b is not None for b in bs):
                        expr = bs[0] if nbytes == 1 else z3.Concat(*reversed(bs))
                        bv_vals[dst] = (bits, expr)
                continue

            m_stc = _Z3_STORE_CONST_PTR_RE.match(ln)
            if m_stc:
                b_s, val_t, va_s = m_stc.groups()
                bits = int(b_s)
                nbytes = bits // 8
                gva = int(va_s) & 0xFFFFFFFFFFFFFFFF
                ev = _eval_tok(val_t, bits)
                if ev is not None and _is_writable_pe_global_va(gva, image):
                    for i in range(nbytes):
                        glob_mem_overlay[gva + i] = (
                            ev if nbytes == 1 else z3.Extract(8 * i + 7, 8 * i, ev)
                        )
                continue

            m_st = _Z3_STORE_RE.match(ln)
            if m_st:
                b_s, val_t, dst_p = m_st.groups()
                bits = int(b_s)
                nbytes = bits // 8
                if dst_p in ptr_origin:
                    ev = _eval_tok(val_t, bits)
                    bkey, off = ptr_origin[dst_p]
                    if bkey in local_alloca_keys:
                        if ev is not None:
                            for i in range(nbytes):
                                local_alloca_mem[(bkey, off + i)] = (
                                    ev if nbytes == 1 else z3.Extract(8 * i + 7, 8 * i, ev)
                                )
                        else:
                            for i in range(nbytes):
                                local_alloca_mem.pop((bkey, off + i), None)
                    elif ev is not None:
                        if bkey == "__glob__":
                            for i in range(nbytes):
                                glob_mem_overlay[off + i] = (
                                    ev if nbytes == 1 else z3.Extract(8 * i + 7, 8 * i, ev)
                                )
                        else:
                            for i in range(nbytes):
                                buf_mem_overlay[(bkey, off + i)] = (
                                    ev if nbytes == 1 else z3.Extract(8 * i + 7, 8 * i, ev)
                                )
                continue

            # 4. `freeze`
            m_fr = _Z3_FREEZE_RE.match(ln)
            if m_fr:
                dst, b_s, src = m_fr.groups()
                bits = int(b_s)
                ev = _eval_tok(src, bits)
                if ev is not None:
                    bv_vals[dst] = (bits, ev)
                continue

            # 5. Casts (`zext`, `sext`, `trunc`)
            m_ca = _Z3_CAST_RE.match(ln)
            if m_ca:
                dst, op, b1_s, src, b2_s = m_ca.groups()
                b1, b2 = int(b1_s), int(b2_s)
                ev = _eval_tok(src, b1)
                if ev is not None:
                    if b1 == 1:
                        if op == "zext":
                            bv_vals[dst] = (b2, z3.If(ev, z3.BitVecVal(1, b2), z3.BitVecVal(0, b2)))
                        elif op == "sext":
                            bv_vals[dst] = (b2, z3.If(ev, z3.BitVecVal((1 << b2) - 1, b2), z3.BitVecVal(0, b2)))
                    elif b2 == 1 and op == "trunc":
                        bv_vals[dst] = (1, z3.Extract(0, 0, ev) == z3.BitVecVal(1, 1))
                    elif op == "zext":
                        bv_vals[dst] = (b2, z3.ZeroExt(b2 - b1, ev))
                    elif op == "sext":
                        bv_vals[dst] = (b2, z3.SignExt(b2 - b1, ev))
                    elif op == "trunc":
                        bv_vals[dst] = (b2, z3.Extract(b2 - 1, 0, ev))
                continue

            # 6. `icmp`
            m_ic = _Z3_ICMP_RE.match(ln)
            if m_ic:
                dst, pred, b_s, a_t, b_t = m_ic.groups()
                bits = int(b_s)
                av, bv = _eval_tok(a_t, bits), _eval_tok(b_t, bits)
                if av is not None and bv is not None:
                    if bits == 1:
                        cmp_e = (av == bv) if pred == "eq" else (av != bv)
                    else:
                        cmp_e = {
                            "eq": av == bv, "ne": av != bv,
                            "ult": z3.ULT(av, bv), "ule": z3.ULE(av, bv),
                            "ugt": z3.UGT(av, bv), "uge": z3.UGE(av, bv),
                            "slt": av < bv, "sle": av <= bv,
                            "sgt": av > bv, "sge": av >= bv,
                        }[pred]
                    bv_vals[dst] = (1, cmp_e)
                continue

            # 7. `select`
            m_sel = _Z3_SELECT_RE.match(ln)
            if m_sel:
                dst, c_t, b_s, t_t, f_t = m_sel.groups()
                bits = int(b_s)
                cv, tv, fv = _eval_tok(c_t, 1), _eval_tok(t_t, bits), _eval_tok(f_t, bits)
                if cv is not None and tv is not None and fv is not None:
                    bv_vals[dst] = (bits, z3.If(cv, tv, fv))
                continue

            # 8. Binary ops (including pointer offset propagation for `add`/`sub` on buffer base!)
            m_bin = _Z3_BINOP_RE.match(ln)
            if m_bin:
                dst, op, b_s, a_t, b_t = m_bin.groups()
                bits = int(b_s)
                a_c, b_c = a_t.strip(), b_t.strip()
                if bits == 64 and op in ("add", "sub"):
                    if a_c in ptr_origin and _const_int(b_c) is not None:
                        bkey, off0 = ptr_origin[a_c]
                        ci = _const_int(b_c)
                        assert ci is not None
                        ptr_origin[dst] = (bkey, off0 + ci if op == "add" else off0 - ci)
                    elif op == "add" and b_c in ptr_origin and _const_int(a_c) is not None:
                        bkey, off0 = ptr_origin[b_c]
                        ci = _const_int(a_c)
                        assert ci is not None
                        ptr_origin[dst] = (bkey, off0 + ci)
                av, bv = _eval_tok(a_c, bits), _eval_tok(b_c, bits)
                if av is not None and bv is not None:
                    if bits == 1:
                        res = {
                            "and": z3.And(av, bv),
                            "or": z3.Or(av, bv),
                            "xor": z3.Xor(av, bv),
                        }.get(op)
                    else:
                        res = {
                            "add": av + bv,
                            "sub": av - bv,
                            "mul": av * bv,
                            "udiv": z3.UDiv(av, bv),
                            "sdiv": av / bv,
                            "urem": z3.URem(av, bv),
                            "srem": z3.SRem(av, bv),
                            "xor": av ^ bv,
                            "and": av & bv,
                            "or": av | bv,
                            "shl": av << bv,
                            "lshr": z3.LShR(av, bv),
                            "ashr": av >> bv,
                        }.get(op)
                    if res is not None:
                        bv_vals[dst] = (bits, res)
                continue

            # 9. Overflow intrinsics, fshl/fshr, bswap/ctpop/abs, umax/umin/smax/smin
            m_ov = _Z3_OV_RE.match(ln)
            if m_ov:
                dst, b_s, op, a_t, b_t = m_ov.groups()
                bits = int(b_s)
                av, bv = _eval_tok(a_t, bits), _eval_tok(b_t, bits)
                if av is not None and bv is not None:
                    if op == "uadd":
                        ext = z3.ZeroExt(1, av) + z3.ZeroExt(1, bv)
                        ov_pairs[dst] = (bits, z3.Extract(bits - 1, 0, ext), z3.Extract(bits, bits, ext) == z3.BitVecVal(1, 1))
                    elif op == "usub":
                        ov_pairs[dst] = (bits, av - bv, z3.ULT(av, bv))
                    elif op == "sadd":
                        ext = z3.SignExt(1, av) + z3.SignExt(1, bv)
                        res = z3.Extract(bits - 1, 0, ext)
                        ov_pairs[dst] = (bits, res, z3.SignExt(1, res) != ext)
                    else:
                        ext = z3.SignExt(1, av) - z3.SignExt(1, bv)
                        res = z3.Extract(bits - 1, 0, ext)
                        ov_pairs[dst] = (bits, res, z3.SignExt(1, res) != ext)
                continue

            m_ex = _Z3_EX_RE.match(ln)
            if m_ex:
                dst, _b_s, p_ssa, idx_s = m_ex.groups()
                if p_ssa in ov_pairs:
                    b_w, res_v, ov_b = ov_pairs[p_ssa]
                    bv_vals[dst] = (b_w, res_v) if idx_s == "0" else (1, ov_b)
                continue

            m_fsh = _Z3_FSH_RE.match(ln)
            if m_fsh:
                dst, b_s, op, a_t, b_t, c_t = m_fsh.groups()
                bits = int(b_s)
                av, bv, cv = _eval_tok(a_t, bits), _eval_tok(b_t, bits), _eval_tok(c_t, bits)
                if av is not None and bv is not None and cv is not None:
                    sh = z3.ZeroExt(bits, z3.URem(cv, z3.BitVecVal(bits, bits)))
                    comb = z3.Concat(av, bv)
                    if op == "fshl":
                        bv_vals[dst] = (bits, z3.Extract(2 * bits - 1, bits, comb << sh))
                    else:
                        bv_vals[dst] = (bits, z3.Extract(bits - 1, 0, z3.LShR(comb, sh)))
                continue

            m_un = _Z3_UNARY_RE.match(ln)
            if m_un:
                dst, b_s, op, a_t = m_un.groups()
                bits = int(b_s)
                av = _eval_tok(a_t, bits)
                if av is not None:
                    if op == "bswap":
                        nb = bits // 8
                        bv_vals[dst] = (bits, z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, av) for i in range(nb)]))
                    elif op == "abs":
                        bv_vals[dst] = (bits, z3.If(av < 0, -av, av))
                    elif op == "ctpop":
                        bv_vals[dst] = (bits, sum(z3.ZeroExt(bits - 1, z3.Extract(i, i, av)) for i in range(bits)))
                continue

            m_mm = _Z3_MINMAX_RE.match(ln)
            if m_mm:
                dst, b_s, op, a_t, b_t = m_mm.groups()
                bits = int(b_s)
                av, bv = _eval_tok(a_t, bits), _eval_tok(b_t, bits)
                if av is not None and bv is not None:
                    cmp_e = {
                        "umax": z3.UGT(av, bv), "umin": z3.ULT(av, bv),
                        "smax": av > bv, "smin": av < bv,
                    }[op]
                    bv_vals[dst] = (bits, z3.If(cmp_e, av, bv))
                continue

    # Build Z3 constraints from `bail_site.path_conds`
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    for cond in bail_site.path_conds:
        if isinstance(cond, tuple) and len(cond) == 2 and isinstance(cond[1], bool):
            ctok, want_true = cond
            ce = _eval_tok(ctok, 1)
            if ce is None:
                return None
            solver.add(ce if want_true else z3.Not(ce))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_eq__":
            _, vtok, bits, cval = cond
            ve = _eval_tok(vtok, bits)
            if ve is None:
                return None
            solver.add(ve == z3.BitVecVal(cval & ((1 << bits) - 1), bits))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_in__":
            _, vtok, bits, cvals = cond
            ve = _eval_tok(vtok, bits)
            if ve is None or not cvals:
                return None
            mask = (1 << bits) - 1
            solver.add(z3.Or(*[ve == z3.BitVecVal(cv & mask, bits) for cv in cvals]))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_ne__":
            _, vtok, bits, cvals = cond
            ve = _eval_tok(vtok, bits)
            if ve is None:
                return None
            for cv in cvals:
                solver.add(ve != z3.BitVecVal(cv & ((1 << bits) - 1), bits))

    # Map every created Z3 variable by name for exclusion clauses & model extraction
    all_vars: Dict[str, z3.BitVecRef] = {}
    for idx, v in int_arg_vars.items():
        all_vars[f"arg_{idx}"] = v
    for (bkey, off), bv in buf_sym_bytes.items():
        all_vars[f"{bkey}_b{off}"] = bv
    for gva, bv in glob_sym_bytes.items():
        all_vars[f"glob_{gva:x}"] = bv

    for prev in (exclude_models or ()):
        diffs = []
        for k, val in prev.items():
            if k in all_vars:
                v = all_vars[k]
                diffs.append(v != z3.BitVecVal(val & ((1 << v.size()) - 1), v.size()))
        if diffs:
            solver.add(z3.Or(*diffs))

    if solver.check() != z3.sat:
        for alt_chain, alt_conds in bail_site.alt_paths:
            alt_bs = BailSite(
                block_label=bail_site.block_label,
                guard_id=bail_site.guard_id,
                taken_vip=bail_site.taken_vip,
                untaken_vip=bail_site.untaken_vip,
                block_chain=alt_chain,
                path_conds=alt_conds,
                alt_paths=[],
            )
            alt_res = solve_counterexample_seed_z3(
                ll_text,
                func_name,
                alt_bs,
                base_seed,
                abi=abi,
                seed_name=seed_name,
                exclude_models=exclude_models,
                timeout_ms=timeout_ms,
                image=image,
            )
            if alt_res is not None:
                return alt_res
        return None

    # Save the already-proven SAT model before any speculative `push()`/`pop()` preference
    # trials (Z3 invalidates `solver.model()` whenever a popped trial returns UNSAT!).
    best_model = solver.model()

    # Determine which variables actually appear in the constraints (don't disturb untouched inputs!)
    used_var_names: Set[str] = set()
    for a in solver.assertions():
        for decl in _z3_collect_decls(a):
            used_var_names.add(decl.name())

    # Prefer clean small integer arguments when satisfiable (prevents Z3 from picking
    # arbitrary 64-bit loop counts like `n = 0x4000000000000000` that blow up trace budgets
    # on loop-bound guards while preserving full 64-bit reachability when small ranges are UNSAT!).
    used_int_vars = [
        int_arg_vars[idx]
        for idx in sorted(int_arg_vars)
        if f"arg_{idx}" in used_var_names
    ]
    if used_int_vars:
        # Try tight non-negative small range first when buffers are present (safe loop lengths!),
        # then wider small signed range, falling back cleanly to the unconstrained SAT model.
        pref_ranges = ([(0, 16), (-16, 64), (-256, 1024)] if buf_specs else [(-16, 64), (-256, 1024)])
        for lo_v, hi_v in pref_ranges:
            solver.push()
            for iv in used_int_vars:
                solver.add(iv >= z3.BitVecVal(lo_v, 64), iv <= z3.BitVecVal(hi_v, 64))
            if solver.check() == z3.sat:
                best_model = solver.model()
                break
            solver.pop()

    # Prefer clean Win32/C++-friendly values for constrained writable PE globals:
    #   - Adjacent 8-byte global pointer pair (e.g. `std::vector` `[begin, end]`) -> prefer
    #     mapped buffer pointers `(0x30001000, 0x30001010)` so dereferences never segfault!
    #   - Single global flag/counter -> prefer clean small scalars `(1, 0, 2, 0x10)`.
    used_gvas = sorted(gva for gva in glob_sym_bytes if f"glob_{gva:x}" in used_var_names)
    attach_z3_gbuf = False
    if used_gvas:
        # Group constrained global byte addresses into contiguous runs
        g_runs: List[Tuple[int, int]] = []
        r_lo = used_gvas[0]
        r_hi = r_lo + 1
        for a in used_gvas[1:]:
            if a == r_hi:
                r_hi += 1
            else:
                g_runs.append((r_lo, r_hi - r_lo))
                r_lo, r_hi = a, a + 1
        g_runs.append((r_lo, r_hi - r_lo))

        def _try_pin_qword(base_va: int, val: int) -> bool:
            nonlocal best_model
            if not all((base_va + i) in glob_sym_bytes for i in range(8)):
                return False
            solver.push()
            for i in range(8):
                solver.add(glob_sym_bytes[base_va + i] == z3.BitVecVal((val >> (8 * i)) & 0xFF, 8))
            if solver.check() == z3.sat:
                best_model = solver.model()
                return True
            solver.pop()
            return False

        if len(g_runs) == 1 and g_runs[0][1] == 16:
            # Classic `[begin, end]` 16-byte contiguous pointer pair (e.g. `std::vector`)
            p0 = g_runs[0][0]
            for v0, v1 in ((0x30001000, 0x30001010), (0x30001000, 0x30001008), (0, 0)):
                solver.push()
                for i in range(8):
                    solver.add(glob_sym_bytes[p0 + i] == z3.BitVecVal((v0 >> (8 * i)) & 0xFF, 8))
                    solver.add(glob_sym_bytes[p0 + 8 + i] == z3.BitVecVal((v1 >> (8 * i)) & 0xFF, 8))
                if solver.check() == z3.sat:
                    best_model = solver.model()
                    attach_z3_gbuf = (v0 == 0x30001000)
                    break
                solver.pop()
        else:
            for r_start, r_len in g_runs:
                if r_len == 8:
                    for cand_v in (1, 0, 2, 0x30001000):
                        if _try_pin_qword(r_start, cand_v):
                            if cand_v == 0x30001000:
                                attach_z3_gbuf = True
                            break

    model = best_model

    # Clone `base_seed` and apply solved mutations
    new_args = list(base_seed.args)
    new_buffers = {k: copy.deepcopy(v) for k, v in base_seed.buffers.items()}
    new_globals = dict(base_seed.globals_init)
    assignment: Dict[str, int] = {}

    if attach_z3_gbuf and "z3_gbuf" not in new_buffers:
        new_buffers["z3_gbuf"] = BufferSpec(initial=bytes(0x1000), size=0x1000, addr=0x30001000)

    for idx, v in int_arg_vars.items():
        vname = f"arg_{idx}"
        if vname in used_var_names:
            val = model.eval(v, model_completion=True).as_long() & 0xFFFFFFFFFFFFFFFF
            assignment[vname] = val
            while len(new_args) <= idx:
                new_args.append(0)
            new_args[idx] = val

    # Mutate buffer specs for any constrained buffer byte
    mutated_bufs: Dict[str, bytearray] = {}
    for (bkey, off), bv in buf_sym_bytes.items():
        vname = f"{bkey}_b{off}"
        if vname not in used_var_names:
            continue
        bval = model.eval(bv, model_completion=True).as_long() & 0xFF
        assignment[vname] = bval
        if bkey not in mutated_bufs:
            kind, ref, sz = buf_specs[bkey]
            orig_bs = new_args[ref] if kind == "arg" else new_buffers[ref]
            raw = bytearray(orig_bs.initial)
            if len(raw) < sz:
                raw.extend(b"\x00" * (sz - len(raw)))
            mutated_bufs[bkey] = raw
        mutated_bufs[bkey][off] = bval

    for bkey, raw in mutated_bufs.items():
        kind, ref, sz = buf_specs[bkey]
        if kind == "arg":
            orig_bs = new_args[ref]
            new_args[ref] = BufferSpec(initial=bytes(raw), size=orig_bs.size, addr=orig_bs.addr)
        else:
            orig_bs = new_buffers[ref]
            new_buffers[ref] = BufferSpec(initial=bytes(raw), size=orig_bs.size, addr=orig_bs.addr)

    # Mutate writable PE globals (`globals_init`) for any constrained global byte!
    if used_gvas:
        gbyte_map: Dict[int, int] = {}
        # Expand any existing `globals_init` blobs first so overlapping mutations merge cleanly
        for g0, graw in list(new_globals.items()):
            for i, b in enumerate(graw):
                gbyte_map[g0 + i] = b
        for gva in used_gvas:
            bval = model.eval(glob_sym_bytes[gva], model_completion=True).as_long() & 0xFF
            assignment[f"glob_{gva:x}"] = bval
            gbyte_map[gva] = bval
        # Pack contiguous byte runs back into `new_globals`
        new_globals = {}
        sorted_addrs = sorted(gbyte_map.keys())
        s_lo = sorted_addrs[0]
        cur_bs = bytearray([gbyte_map[s_lo]])
        prev_a = s_lo
        for a in sorted_addrs[1:]:
            if a == prev_a + 1:
                cur_bs.append(gbyte_map[a])
            else:
                new_globals[s_lo] = bytes(cur_bs)
                s_lo = a
                cur_bs = bytearray([gbyte_map[a]])
            prev_a = a
        new_globals[s_lo] = bytes(cur_bs)

    new_tv = TestVector(
        name=seed_name,
        args=new_args,
        buffers=new_buffers,
        globals_init=new_globals,
        max_insns=base_seed.max_insns,
    )
    return new_tv, assignment


_Z3_EXT_CALL_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:(?:tail|musttail)\s+)?call\s+i(8|16|32|64)\s+@([A-Za-z0-9_.\-]+)\("
)


@dataclass
class APIReturnFlipSpec:
    api_name: str
    occ_idx: int
    return_val: int
    var_name: str = ""


def solve_api_return_flip_z3(
    ll_text: str,
    func_name: str,
    bail_site: BailSite,
    exclude_flips: Optional[Sequence[Dict[str, int]]] = None,
    timeout_ms: int = 2500,
) -> Optional[Tuple[List[APIReturnFlipSpec], Dict[str, int]]]:
    """
    API-Return Branch Flipping Solver:
    When an uncovered `@__artex_vm_bail` branch depends on the return value of an
    external Win32 / C helper call (e.g. `OpenProcessToken`, `GetFileAttributesW`,
    `Process32FirstW`, `CreatePipe`) rather than function input arguments, models
    each external call's return value along `bail_site.block_chain` as a fresh Z3
    BitVec, solves the path condition, and picks clean Win32-idiomatic return
    overrides (preferring `1`, `0`, or `0x20` whenever satisfiable!).

    Returns `(list_of_APIReturnFlipSpec, assignment_dict)` or `None` if UNSAT /
    not driven by any external call return value.
    """
    pm = parse_llvm_function(ll_text, func_name)
    bv_vals: Dict[str, Tuple[int, Any]] = {}
    ov_pairs: Dict[str, Tuple[int, Any, Any]] = {}
    struct_ok_vals: Dict[str, Any] = {}
    api_vars: Dict[str, Tuple[str, int, z3.BitVecRef]] = {}  # vname -> (api_name, occ_idx, bv)
    api_occ_counts: Dict[str, int] = {}
    # Track local `%stack` / alloca byte-level symbolic stores -> loads so VMP3
    # patterns like `store i32 %api_flag, ptr %slot; %v = load i64, ptr %slot`
    # preserve full Z3 dataflow from `@API` return values to the branch guard!
    ptr_loc: Dict[str, Tuple[str, int]] = {}
    alloca_mem: Dict[Tuple[str, int], z3.BitVecRef] = {}
    free_cnt = 0

    for idx, (_ty, pname) in enumerate(pm.params):
        bv_vals[pname] = (64, z3.BitVec(f"p_{idx}", 64))

    def _fresh_free(bits: int) -> Any:
        nonlocal free_cnt
        free_cnt += 1
        return z3.Bool(f"uf_{free_cnt}") if bits == 1 else z3.BitVec(f"uf_{free_cnt}", bits)

    def _const_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    def _ev(tok: str, bits: int) -> Any:
        t = tok.strip()
        if t in bv_vals:
            tb, expr = bv_vals[t]
            if bits == 1:
                if tb == 1:
                    return expr
                return (expr & z3.BitVecVal(1, tb)) != z3.BitVecVal(0, tb)
            if tb == 1:
                return z3.If(expr, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
            if tb == bits:
                return expr
            if tb > bits:
                return z3.Extract(bits - 1, 0, expr)
            return z3.ZeroExt(bits - tb, expr)
        if bits == 1:
            if t == "true":
                return z3.BoolVal(True)
            if t == "false":
                return z3.BoolVal(False)
        try:
            iv = int(t, 0)
            return z3.BoolVal((iv & 1) != 0) if bits == 1 else z3.BitVecVal(iv & ((1 << bits) - 1), bits)
        except ValueError:
            fv = _fresh_free(bits)
            if t.startswith("%"):
                bv_vals[t] = (bits, fv)
            return fv

    _ms_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),"
    )

    for b_idx, lbl in enumerate(bail_site.block_chain):
        blk = pm.block_map.get(lbl)
        if blk is None:
            return None
        prev_lbl = bail_site.block_chain[b_idx - 1] if b_idx > 0 else None
        for ln in blk.body:
            s = ln.strip()
            if " = alloca " in s:
                lhs = s.split("=", 1)[0].strip()
                ptr_loc[lhs] = (lhs, 0)
                continue

            m_gep = _Z3_GEP_RE.match(ln)
            if m_gep:
                dst, elem_ty, base_p, off_t = m_gep.groups()
                scale = {"i8": 1, "i16": 2, "i32": 4, "i64": 8}[elem_ty]
                ci = _const_int(off_t)
                if base_p in ptr_loc and ci is not None:
                    r0, o0 = ptr_loc[base_p]
                    ptr_loc[dst] = (r0, o0 + ci * scale)
                continue

            m_ms = _ms_re.match(ln)
            if m_ms:
                dst_p, val_s, sz_s = m_ms.groups()
                sz = int(sz_s)
                if dst_p in ptr_loc and 0 <= sz <= 16384:
                    r0, o0 = ptr_loc[dst_p]
                    bv8 = z3.BitVecVal(int(val_s) & 0xFF, 8)
                    for i in range(sz):
                        alloca_mem[(r0, o0 + i)] = bv8
                continue

            m_st = _Z3_STORE_RE.match(ln)
            if m_st:
                b_s, val_t, dst_p = m_st.groups()
                if dst_p in ptr_loc:
                    bits = int(b_s)
                    nbytes = bits // 8
                    ev = _ev(val_t, bits)
                    r0, o0 = ptr_loc[dst_p]
                    for i in range(nbytes):
                        alloca_mem[(r0, o0 + i)] = ev if nbytes == 1 else z3.Extract(8 * i + 7, 8 * i, ev)
                continue

            m_ld = _Z3_LOAD_RE.match(ln)
            if m_ld:
                dst, b_s, src_p = m_ld.groups()
                if src_p in ptr_loc:
                    bits = int(b_s)
                    nbytes = bits // 8
                    r0, o0 = ptr_loc[src_p]
                    bs = [alloca_mem.get((r0, o0 + i)) for i in range(nbytes)]
                    if any(b is not None for b in bs):
                        bs_filled = [b if b is not None else _fresh_free(8) for b in bs]
                        expr = bs_filled[0] if nbytes == 1 else z3.Concat(*reversed(bs_filled))
                        bv_vals[dst] = (bits, expr)
                continue

            m_ec = _Z3_EXT_CALL_RE.match(ln)
            if m_ec:
                dst, b_s, cname = m_ec.groups()
                if not cname.startswith(("llvm.", "__artex_")):
                    bits = int(b_s)
                    occ = api_occ_counts.get(cname, 0)
                    api_occ_counts[cname] = occ + 1
                    vname = f"api_{cname}_{occ}"
                    v = z3.BitVec(vname, bits)
                    api_vars[vname] = (cname, occ, v)
                    bv_vals[dst] = (bits, v)
                    continue

            m_phi = _Z3_PHI_RE.match(ln)
            if m_phi and prev_lbl is not None:
                dst, b_s, pairs_s = m_phi.groups()
                bits = int(b_s)
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    if pm_m.group(2) == prev_lbl:
                        bv_vals[dst] = (bits, _ev(pm_m.group(1), bits))
                        break
                continue

            m_phis = _Z3_PHI_STRUCT_RE.match(ln)
            if m_phis and prev_lbl is not None:
                dst, pairs_s = m_phis.groups()
                for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                    if pm_m.group(2) == prev_lbl:
                        vt = pm_m.group(1).strip()
                        struct_ok_vals[dst] = z3.BoolVal(False) if vt == "zeroinitializer" else struct_ok_vals.get(vt, _fresh_free(1))
                        break
                continue

            m_inss = _Z3_INS_STRUCT_RE.match(ln)
            if m_inss:
                struct_ok_vals[m_inss.group(1)] = z3.BoolVal(m_inss.group(2) == "true")
                continue

            m_exs = _Z3_EX_STRUCT_RE.match(ln)
            if m_exs and m_exs.group(3) == "0" and m_exs.group(2) in struct_ok_vals:
                bv_vals[m_exs.group(1)] = (1, struct_ok_vals[m_exs.group(2)])
                continue

            m_fr = _Z3_FREEZE_RE.match(ln)
            if m_fr:
                dst, b_s, src = m_fr.groups()
                bits = int(b_s)
                bv_vals[dst] = (bits, _ev(src, bits))
                continue

            m_ca = _Z3_CAST_RE.match(ln)
            if m_ca:
                dst, op, b1_s, src, b2_s = m_ca.groups()
                b1, b2 = int(b1_s), int(b2_s)
                ev = _ev(src, b1)
                if b1 == 1:
                    bv_vals[dst] = (b2, z3.If(ev, z3.BitVecVal(1 if op == "zext" else (1 << b2) - 1, b2), z3.BitVecVal(0, b2)))
                elif b2 == 1 and op == "trunc":
                    bv_vals[dst] = (1, z3.Extract(0, 0, ev) == z3.BitVecVal(1, 1))
                elif op == "zext":
                    bv_vals[dst] = (b2, z3.ZeroExt(b2 - b1, ev))
                elif op == "sext":
                    bv_vals[dst] = (b2, z3.SignExt(b2 - b1, ev))
                elif op == "trunc":
                    bv_vals[dst] = (b2, z3.Extract(b2 - 1, 0, ev))
                continue

            m_ic = _Z3_ICMP_RE.match(ln)
            if m_ic:
                dst, pred, b_s, a_t, b_t = m_ic.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                cmp_e = ((av == bv) if pred == "eq" else (av != bv)) if bits == 1 else {
                    "eq": av == bv, "ne": av != bv,
                    "ult": z3.ULT(av, bv), "ule": z3.ULE(av, bv),
                    "ugt": z3.UGT(av, bv), "uge": z3.UGE(av, bv),
                    "slt": av < bv, "sle": av <= bv, "sgt": av > bv, "sge": av >= bv,
                }[pred]
                bv_vals[dst] = (1, cmp_e)
                continue

            m_sel = _Z3_SELECT_RE.match(ln)
            if m_sel:
                dst, c_t, b_s, t_t, f_t = m_sel.groups()
                bits = int(b_s)
                bv_vals[dst] = (bits, z3.If(_ev(c_t, 1), _ev(t_t, bits), _ev(f_t, bits)))
                continue

            m_bin = _Z3_BINOP_RE.match(ln)
            if m_bin:
                dst, op, b_s, a_t, b_t = m_bin.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                if bits == 1:
                    res = {"and": z3.And(av, bv), "or": z3.Or(av, bv), "xor": z3.Xor(av, bv)}.get(op)
                else:
                    res = {
                        "add": av + bv, "sub": av - bv, "mul": av * bv,
                        "udiv": z3.UDiv(av, bv), "sdiv": av / bv,
                        "urem": z3.URem(av, bv), "srem": z3.SRem(av, bv),
                        "xor": av ^ bv, "and": av & bv, "or": av | bv,
                        "shl": av << bv, "lshr": z3.LShR(av, bv), "ashr": av >> bv,
                    }.get(op)
                if res is not None:
                    bv_vals[dst] = (bits, res)
                continue

            m_ov = _Z3_OV_RE.match(ln)
            if m_ov:
                dst, b_s, op, a_t, b_t = m_ov.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                if op == "uadd":
                    ext = z3.ZeroExt(1, av) + z3.ZeroExt(1, bv)
                    ov_pairs[dst] = (bits, z3.Extract(bits - 1, 0, ext), z3.Extract(bits, bits, ext) == z3.BitVecVal(1, 1))
                elif op == "usub":
                    ov_pairs[dst] = (bits, av - bv, z3.ULT(av, bv))
                continue

            m_ex = _Z3_EX_RE.match(ln)
            if m_ex and m_ex.group(3) in ov_pairs:
                bw, rv, ob = ov_pairs[m_ex.group(3)]
                bv_vals[m_ex.group(1)] = (bw, rv) if m_ex.group(4) == "0" else (1, ob)
                continue

    if not api_vars:
        return None

    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    for cond in bail_site.path_conds:
        if isinstance(cond, tuple) and len(cond) == 2 and isinstance(cond[1], bool):
            ce = _ev(cond[0], 1)
            solver.add(ce if cond[1] else z3.Not(ce))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_eq__":
            _, vtok, bits, cval = cond
            solver.add(_ev(vtok, bits) == z3.BitVecVal(cval & ((1 << bits) - 1), bits))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_in__":
            _, vtok, bits, cvals = cond
            ve = _ev(vtok, bits)
            mask = (1 << bits) - 1
            if cvals:
                solver.add(z3.Or(*[ve == z3.BitVecVal(cv & mask, bits) for cv in cvals]))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_ne__":
            _, vtok, bits, cvals = cond
            ve = _ev(vtok, bits)
            for cv in cvals:
                solver.add(ve != z3.BitVecVal(cv & ((1 << bits) - 1), bits))

    for prev in (exclude_flips or ()):
        diffs = []
        for k, val in prev.items():
            if k in api_vars:
                v = api_vars[k][2]
                diffs.append(v != z3.BitVecVal(val & ((1 << v.size()) - 1), v.size()))
        if diffs:
            solver.add(z3.Or(*diffs))

    if solver.check() != z3.sat:
        for alt_chain, alt_conds in bail_site.alt_paths:
            alt_bs = BailSite(
                block_label=bail_site.block_label,
                guard_id=bail_site.guard_id,
                taken_vip=bail_site.taken_vip,
                untaken_vip=bail_site.untaken_vip,
                block_chain=alt_chain,
                path_conds=alt_conds,
                alt_paths=[],
            )
            alt_res = solve_api_return_flip_z3(
                ll_text,
                func_name,
                alt_bs,
                exclude_flips=exclude_flips,
                timeout_ms=timeout_ms,
            )
            if alt_res is not None:
                return alt_res
        return None

    used_decls: Set[str] = set()
    for a in solver.assertions():
        for d in _z3_collect_decls(a):
            used_decls.add(d.name())

    used_api_keys = [k for k in api_vars if k in used_decls]
    if not used_api_keys:
        return None

    # Prefer clean Win32-idiomatic return values (1, 0, 0x20, 0x100) when satisfiable!
    flips: List[APIReturnFlipSpec] = []
    assignment: Dict[str, int] = {}
    for k in used_api_keys:
        cname, occ, v = api_vars[k]
        preferred_cands = (0x20, 0x10, 1, 0) if "fileattributes" in cname.lower() else (1, 0, 0x100, 0x20)
        chosen: Optional[int] = None
        for cand in preferred_cands:
            solver.push()
            solver.add(v == z3.BitVecVal(cand & ((1 << v.size()) - 1), v.size()))
            if solver.check() == z3.sat:
                chosen = cand
                solver.pop()
                solver.add(v == z3.BitVecVal(cand & ((1 << v.size()) - 1), v.size()))
                break
            solver.pop()
        if chosen is None:
            if solver.check() != z3.sat:
                return None
            chosen = solver.model().eval(v, model_completion=True).as_long() & ((1 << v.size()) - 1)
            solver.add(v == z3.BitVecVal(chosen, v.size()))
        flips.append(APIReturnFlipSpec(api_name=cname, occ_idx=occ, return_val=chosen, var_name=k))
        assignment[k] = chosen

    return flips, assignment


def _z3_collect_decls(expr: z3.ExprRef) -> Set[z3.FuncDeclRef]:
    out: Set[z3.FuncDeclRef] = set()
    stack = [expr]
    seen: Set[int] = set()
    while stack:
        e = stack.pop()
        eid = e.get_id()
        if eid in seen:
            continue
        seen.add(eid)
        if z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            out.add(e.decl())
        else:
            for ch in e.children():
                stack.append(ch)
    return out


# ---------------------------------------------------------------------------
# 4. Mechanism 1: Structural Prefix-Aligned Tree Splice (Side-Effect Safe!)
# ---------------------------------------------------------------------------

_SSA_TOK_RE = re.compile(r"%[A-Za-z0-9_.\-]+")
_DEF_LHS_RE = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(.+)$")


def _sub_ssa_tokens(line: str, repl_map: Dict[str, str]) -> str:
    if not repl_map:
        return line
    return _SSA_TOK_RE.sub(lambda m: repl_map.get(m.group(0), m.group(0)), line)


_COMMUTATIVE_BINOP_NORM_RE = re.compile(
    r"^(add|mul|and|or|xor)\s+(i\d+)\s+([^,]+),\s*(.+)$"
)
_COMMUTATIVE_ICMP_NORM_RE = re.compile(
    r"^icmp\s+(eq|ne)\s+(i\d+|ptr)\s+([^,]+),\s*(.+)$"
)


def _norm_rhs_for_match(
    rhs: str,
    ssa_map: Dict[str, str],
    ptr_canon: Optional[Dict[str, str]] = None,
) -> str:
    """Alpha-normalize an instruction RHS (or void instruction) using `ssa_map`."""
    mapped = _sub_ssa_tokens(rhs.strip(), ssa_map)
    if ptr_canon:
        mapped = _sub_ssa_tokens(mapped, ptr_canon)
    mapped = _METADATA_ATTACH_RE.sub("", mapped)
    mapped = _ATTR_GROUP_REF_RE.sub("", mapped)
    # Normalize benign LLVM flags and pointer/parameter attributes that `-O3` varies across paths
    mapped = _PARAM_ATTRS_RE.sub("", mapped)
    mapped = re.sub(
        r"\b(?:nuw|nsw|nusw|nneg|samesign|exact|disjoint|inbounds|tail|musttail|notail|local_unnamed_addr)\b",
        "",
        mapped,
    )
    mapped = re.sub(r"(?:,\s*)?\balign\s+\d+", "", mapped)
    mapped = re.sub(r"\s+", " ", mapped).strip()
    mapped = re.sub(r"\(\s+", "(", mapped)
    mapped = re.sub(r"\s+,", ",", mapped)
    m_cb = _COMMUTATIVE_BINOP_NORM_RE.match(mapped)
    if m_cb:
        op, ty, a, b = m_cb.groups()
        a_s, b_s = a.strip(), b.strip()
        if a_s > b_s:
            mapped = f"{op} {ty} {b_s}, {a_s}"
    else:
        m_ci = _COMMUTATIVE_ICMP_NORM_RE.match(mapped)
        if m_ci:
            pred, ty, a, b = m_ci.groups()
            a_s, b_s = a.strip(), b.strip()
            if a_s > b_s:
                mapped = f"icmp {pred} {ty} {b_s}, {a_s}"
    return mapped


_SWAP_ICMP = {
    "eq": "eq", "ne": "ne",
    "ult": "ugt", "ugt": "ult", "ule": "uge", "uge": "ule",
    "slt": "sgt", "sgt": "slt", "sle": "sge", "sge": "sle",
}


def _z3_cond_equiv_or_flip(
    bt: ParsedBlock,
    bn: ParsedBlock,
    c_t: str,
    c_n: str,
    ssa_map: Dict[str, str],
) -> Optional[bool]:
    """
    100%-sound Z3 fallback for `_conds_match_or_flip`: prove `ForAll inputs: c_t == c_n`
    (`False`) or `ForAll inputs: c_t == !c_n` (`True`) when LLVM `-O3` chose algebraically
    equivalent forms (e.g. `trunc i64 %r to i32 == 0` vs `(%r & 0xFFFFFFFF) == 0`).
    """
    with _Z3_LOCK:
        sym_vars: Dict[Tuple[str, int], Any] = {}

        def _get_sym(name: str, bits: int) -> Any:
            key = (name, bits)
            if key not in sym_vars:
                sym_vars[key] = z3.Bool(f"cm_{len(sym_vars)}") if bits == 1 else z3.BitVec(f"cm_{len(sym_vars)}_{bits}", bits)
            return sym_vars[key]

        def _build_blk_expr(blk: ParsedBlock, target_ssa: str, amap: Dict[str, str]) -> Optional[Any]:
            env: Dict[str, Tuple[int, Any]] = {}

            def _ev(tok: str, bits: int) -> Optional[Any]:
                t = tok.strip()
                if t in env and env[t][0] == bits:
                    return env[t][1]
                if bits == 1:
                    if t == "true":
                        return z3.BoolVal(True)
                    if t == "false":
                        return z3.BoolVal(False)
                if t.startswith("%"):
                    canon = amap.get(t, t)
                    if canon in env and env[canon][0] == bits:
                        return env[canon][1]
                    return _get_sym(canon, bits)
                try:
                    iv = int(t, 0)
                    return z3.BoolVal((iv & 1) != 0) if bits == 1 else z3.BitVecVal(iv & ((1 << bits) - 1), bits)
                except ValueError:
                    return None

            for ln in blk.body:
                mc = _Z3_CAST_RE.match(ln)
                if mc:
                    dst, op, b1_s, src, b2_s = mc.groups()
                    b1, b2 = int(b1_s), int(b2_s)
                    sv = _ev(src, b1)
                    if sv is not None:
                        if b1 == 1:
                            rv = z3.If(sv, z3.BitVecVal(1 if op == "zext" else (1 << b2) - 1, b2), z3.BitVecVal(0, b2))
                        elif b2 == 1 and op == "trunc":
                            rv = z3.Extract(0, 0, sv) == z3.BitVecVal(1, 1)
                        elif op == "zext" and b2 > b1:
                            rv = z3.ZeroExt(b2 - b1, sv)
                        elif op == "sext" and b2 > b1:
                            rv = z3.SignExt(b2 - b1, sv)
                        elif op == "trunc" and b2 < b1:
                            rv = z3.Extract(b2 - 1, 0, sv)
                        else:
                            rv = None
                        if rv is not None:
                            env[dst] = (b2, rv)
                    continue
                mb = _Z3_BINOP_RE.match(ln)
                if mb:
                    dst, op, b_s, a_t, b_t = mb.groups()
                    bits = int(b_s)
                    av, bv = _ev(a_t, bits), _ev(b_t, bits)
                    if av is not None and bv is not None:
                        if bits == 1:
                            rv = {"and": z3.And(av, bv), "or": z3.Or(av, bv), "xor": z3.Xor(av, bv)}.get(op)
                        else:
                            rv = {
                                "add": av + bv, "sub": av - bv, "mul": av * bv,
                                "xor": av ^ bv, "and": av & bv, "or": av | bv,
                                "shl": av << bv, "lshr": z3.LShR(av, bv), "ashr": av >> bv,
                            }.get(op)
                        if rv is not None:
                            env[dst] = (bits, rv)
                    continue
                mi = _Z3_ICMP_RE.match(ln)
                if mi:
                    dst, pred, b_s, a_t, b_t = mi.groups()
                    bits = int(b_s)
                    av, bv = _ev(a_t, bits), _ev(b_t, bits)
                    if av is not None and bv is not None:
                        if bits == 1:
                            rv = (av == bv) if pred == "eq" else (av != bv)
                        else:
                            rv = {
                                "eq": av == bv, "ne": av != bv,
                                "ult": z3.ULT(av, bv), "ule": z3.ULE(av, bv),
                                "ugt": z3.UGT(av, bv), "uge": z3.UGE(av, bv),
                                "slt": av < bv, "sle": av <= bv,
                                "sgt": av > bv, "sge": av >= bv,
                            }[pred]
                        env[dst] = (1, rv)
                    continue
            if target_ssa in env and env[target_ssa][0] == 1:
                return env[target_ssa][1]
            return None

        et = _build_blk_expr(bt, c_t, {})
        en = _build_blk_expr(bn, c_n, ssa_map)
        if et is None or en is None:
            return None
        slv = z3.Solver()
        slv.set("timeout", 250)
        slv.push()
        slv.add(et != en)
        if slv.check() == z3.unsat:
            slv.pop()
            return False
        slv.pop()
        slv.push()
        slv.add(et != z3.Not(en))
        if slv.check() == z3.unsat:
            slv.pop()
            return True
        slv.pop()
        return None


def _extract_icmp_def(blk: ParsedBlock, cond_ssa: str) -> Optional[Tuple[str, str, str, str]]:
    for ln in blk.body:
        m = _Z3_ICMP_RE.match(ln)
        if m and m.group(1) == cond_ssa:
            return m.group(2), m.group(3), m.group(4).strip(), m.group(5).strip()
    return None


def _conds_match_or_flip(
    bt: ParsedBlock,
    bn: ParsedBlock,
    c_t: str,
    c_n: str,
    ssa_map: Dict[str, str],
    pm_t: ParsedModule,
    pm_n: ParsedModule,
    t_true: str,
    t_false: str,
    n_true: str,
    n_false: str,
) -> Optional[bool]:
    """
    Determine whether `c_t` and `c_n` represent the SAME branch condition (`False`)
    or EXACT OPPOSITE polarity (`True`), or `None` if not provably aligned.
    """
    if ssa_map.get(c_n) == c_t:
        return False
    # Check complementary icmp predicates on alpha-equivalent (including commuted) operands
    dt = _extract_icmp_def(bt, c_t)
    dn = _extract_icmp_def(bn, c_n)
    if dt is not None and dn is not None:
        pt, wt, at, bbt = dt
        pn, wn, an, bbn = dn
        an_m = _sub_ssa_tokens(an, ssa_map)
        bn_m = _sub_ssa_tokens(bbn, ssa_map)
        if wt == wn:
            if an_m == at and bn_m == bbt:
                if pt == pn:
                    return False
                if _INV_ICMP.get(pt) == pn:
                    return True
            if an_m == bbt and bn_m == at:
                pn_sw = _SWAP_ICMP.get(pn)
                if pt == pn_sw:
                    return False
                if _INV_ICMP.get(pt) == pn_sw:
                    return True
    # Check `xor i1 %x, true` inversion
    for ln in bn.body:
        mx = re.match(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*xor\s+i1\s+([^,]+),\s*true\b", ln)
        if mx and mx.group(1) == c_n and ssa_map.get(mx.group(2).strip()) == c_t:
            return True
    for ln in bt.body:
        mx = re.match(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*xor\s+i1\s+([^,]+),\s*true\b", ln)
        if mx and mx.group(1) == c_t and ssa_map.get(c_n) == mx.group(2).strip():
            return True
    # Check matching opposite VM_JCC VIP pairs on bail blocks!
    bt_t_bail = pm_t.block_map[t_true].bail_info if t_true in pm_t.block_map else None
    bt_f_bail = pm_t.block_map[t_false].bail_info if t_false in pm_t.block_map else None
    bn_t_bail = pm_n.block_map[n_true].bail_info if n_true in pm_n.block_map else None
    bn_f_bail = pm_n.block_map[n_false].bail_info if n_false in pm_n.block_map else None
    # If tree bails on false with (taken=A, untaken=B) and new bails on true with (taken=B, untaken=A) -> SAME polarity!
    if bt_f_bail and bn_t_bail and bt_f_bail[1] != 0 and bt_f_bail[1] == bn_t_bail[2] and bt_f_bail[2] == bn_t_bail[1]:
        return False
    if bt_t_bail and bn_f_bail and bt_t_bail[1] != 0 and bt_t_bail[1] == bn_f_bail[2] and bt_t_bail[2] == bn_f_bail[1]:
        return False
    # If both bail on the SAME arm with swapped (A,B) vs (B,A) -> FLIPPED polarity!
    if bt_f_bail and bn_f_bail and bt_f_bail[1] != 0 and bt_f_bail[1] == bn_f_bail[2] and bt_f_bail[2] == bn_f_bail[1]:
        return True
    if bt_t_bail and bn_t_bail and bt_t_bail[1] != 0 and bt_t_bail[1] == bn_t_bail[2] and bt_t_bail[2] == bn_t_bail[1]:
        return True
    # Z3-proved equivalence/negation fallback (handles `trunc i64 to i32 == 0` vs `and 0xFFFFFFFF == 0`)
    return _z3_cond_equiv_or_flip(bt, bn, c_t, c_n, ssa_map)


def _merge_module_globals(
    pm_a: ParsedModule,
    pm_b: ParsedModule,
    b_body_lines: List[str],
    rename_prefix: str,
) -> Tuple[Dict[str, str], Dict[str, str], List[str]]:
    """Merge declarations and global constants from two modules without name collisions."""
    decls = dict(pm_a.declares)
    decls.update(pm_b.declares)
    globs = dict(pm_a.globals_map)
    glob_renames: Dict[str, str] = {}
    for gname, gdef in pm_b.globals_map.items():
        if gname not in globs:
            globs[gname] = gdef
        elif globs[gname] != gdef:
            new_g = f"@{rename_prefix}_{gname[1:]}"
            globs[new_g] = gdef.replace(gname, new_g, 1)
            glob_renames[gname] = new_g
    out_lines = list(b_body_lines)
    for old_g, new_g in glob_renames.items():
        pat = re.compile(rf"{re.escape(old_g)}(?![A-Za-z0-9_.\-])")
        out_lines = [pat.sub(new_g, ln) for ln in out_lines]
    return decls, globs, out_lines


def _emit_parsed_module(
    target_lines: List[str],
    declares: Dict[str, str],
    globals_map: Dict[str, str],
    func_name: str,
    params: List[Tuple[str, str]],
    blocks: List[ParsedBlock],
    extra_block_texts: Optional[List[str]] = None,
) -> str:
    hdr = list(target_lines) or [
        'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
        'target triple = "x86_64-pc-windows-msvc"',
    ]
    hdr.append("")
    hdr.extend(sorted(declares.values()))
    hdr.extend(sorted(globals_map.values()))
    hdr.append("")
    psig = ", ".join(f"{ty} {nm}" for ty, nm in params)
    hdr.append(f"define i64 @{func_name}({psig}) {{")
    for blk in blocks:
        hdr.append(f"{blk.label}:")
        hdr.extend(blk.lines)
    for eb in (extra_block_texts or ()):
        hdr.append(eb)
    hdr.append("}")
    return "\n".join(hdr) + "\n"


def _prune_phi_incoming(blk: ParsedBlock, dropped_pred: str) -> None:
    """Remove `[ <val>, %dropped_pred ]` incoming entries from any `phi` in `blk`."""
    pat_pair = re.compile(rf",?\s*\[\s*[^,\]]+,\s*%{re.escape(dropped_pred)}\s*\]")
    new_lines: List[str] = []
    for ln in blk.lines:
        if " = phi " in ln and f"%{dropped_pred}" in ln:
            cleaned = pat_pair.sub("", ln)
            # Clean leading comma after type if first pair was removed
            cleaned = re.sub(r"(\s+phi\s+[^\[\s]+)\s*,\s*\[", r"\1 [", cleaned)
            if "[" not in cleaned:
                # Last incoming predecessor removed -> drop empty phi (block is now unreachable)
                continue
            new_lines.append(cleaned)
        else:
            new_lines.append(ln)
    blk.lines = new_lines


def try_tree_splice_paths(
    tree_ll: str,
    new_ll: str,
    func_name: str,
    splice_id: int = 0,
    opt_timeout_s: int = 90,
) -> Optional[str]:
    """
    Mechanism 1 (100% side-effect sound!):
    Walk `tree_ll` and `new_ll` from `entry` in lockstep, matching alpha-equivalent
    prefix instructions (requiring exact 1-to-1 ordering for every external call or
    non-local store, while sinking pure branch-hoisted instructions of `new_ll`
    into its spliced arm). When reaching a branch where `tree_ll` hits a
    `@__artex_vm_bail` block and `new_ll` has a live subgraph, splice `new_ll`'s
    live subgraph directly into `tree_ll` and run `clang -O3`.
    Returns merged IR string on success, or `None` if prefixes cannot be aligned.
    """
    pm_t = parse_llvm_function(tree_ll, func_name, canonicalize_prefix=f"t{splice_id}_")
    pm_n = parse_llvm_function(new_ll, func_name, canonicalize_prefix=f"n{splice_id}_")
    if not pm_t.blocks or not pm_n.blocks or len(pm_t.params) != len(pm_n.params):
        return None

    local_ptrs_t = _collect_local_alloca_ptrs(pm_t)
    local_ptrs_n = _collect_local_alloca_ptrs(pm_n)

    def _collect_const_gep_locs(pm_x: ParsedModule) -> Dict[str, Tuple[str, int]]:
        locs: Dict[str, Tuple[str, int]] = {}
        gep_re = re.compile(
            r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+(?:i8|\[\d+\s*x\s*i8\]),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?:,\s*i(?:32|64)\s+0)?,\s*i(?:32|64)\s+(-?\d+)\b"
        )
        for blk in pm_x.blocks:
            for ln in blk.lines:
                s = ln.strip()
                if " = alloca " in s:
                    a = s.split("=", 1)[0].strip()
                    locs[a] = (a, 0)
        changed_g = True
        while changed_g:
            changed_g = False
            for blk in pm_x.blocks:
                for ln in blk.lines:
                    mg = gep_re.match(ln)
                    if mg and mg.group(2) in locs and mg.group(1) not in locs:
                        r0, c0 = locs[mg.group(2)]
                        locs[mg.group(1)] = (r0, c0 + int(mg.group(3)))
                        changed_g = True
        return locs

    t_gep_loc = _collect_const_gep_locs(pm_t)
    n_gep_loc = _collect_const_gep_locs(pm_n)
    alloca_sz_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+(?:\[(\d+)\s+x\s+i(\d+)\]|i(\d+)|ptr)(?=[,\s;]|$)"
    )
    alloca_sizes_t: Dict[str, int] = {}
    for blk_a in pm_t.blocks:
        for ln_a in blk_a.lines:
            ma = alloca_sz_re.match(ln_a)
            if ma:
                anm, arr_n, arr_eb, sc_b = ma.groups()
                if arr_n and arr_eb:
                    alloca_sizes_t[anm] = int(arr_n) * ((int(arr_eb) + 7) // 8)
                elif sc_b:
                    alloca_sizes_t[anm] = (int(sc_b) + 7) // 8
                else:
                    alloca_sizes_t[anm] = 8
    st_local_re = re.compile(
        r"^\s*store\s+(i(?:8|16|32|64|128))\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)"
    )
    ld_local_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+i(8|16|32|64|128),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)"
    )

    ssa_map: Dict[str, str] = {
        pm_n.params[i][1]: pm_t.params[i][1] for i in range(len(pm_t.params))
    }
    # Pure non-memory SSA expressions defined in dominating `pm_t` prefix blocks:
    # norm_rhs -> t_lhs (handles expressions hoisted into `entry` in one path and
    # left in a later dominated block in the other path!)
    dom_t_pure_by_norm: Dict[str, str] = {}
    # Canonical dominating local GEP SSA per `(t_root, off)` and alias map `t_ptr -> canon_t_ptr`
    dom_t_gep_by_loc: Dict[Tuple[str, int], str] = {}
    t_ptr_canon: Dict[str, str] = {}
    # Dominating pure local loads `(t_root, off, bits) -> t_lhs` (cleared on writes/calls!)
    dom_t_local_loads: Dict[Tuple[str, int, int], str] = {}

    cur_t = pm_t.blocks[0].label
    cur_n = pm_n.blocks[0].label
    sunk_n_insns: List[str] = []
    # Pre-call local initializations / in-bounds local loads present in `new`
    # restored in their exact pre-call slot in `bt` (preserving original order!) ONLY
    # if the splice succeeds:
    # (bt_label, bt_line_idx, kind, payload)
    #   kind == "store":  (t_root, off, ty_s, val_tok, dep_lines_already_mapped)
    #   kind == "memset": (t_root, off, val_s, sz_int)
    #   kind == "load":   (t_root, off, bits, hoisted_lhs)
    pending_bt_inserts: List[Tuple[str, int, str, Tuple[Any, ...]]] = []
    hoisted_dep_seq = 0
    visited_pairs: Set[Tuple[str, str]] = set()
    memset_local_re = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\([^,]*\s(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),\s*i1\s+false\)"
    )

    def _parse_const_int(tok_x: str) -> Optional[int]:
        tx = tok_x.strip()
        try:
            return int(tx, 0)
        except ValueError:
            return None

    def _is_nonmem_pure(ln_x: str) -> bool:
        sx = ln_x.strip()
        if " = load " in sx or sx.startswith("store ") or "call " in sx:
            return False
        return True

    def _reconcile_sunk_with_dom() -> None:
        """Bind any previously-sunk pure non-memory `new` SSA whose normalized RHS
        now matches a dominating `tree` SSA (removing the redundant sunk instruction)."""
        changed_r = True
        while changed_r:
            changed_r = False
            kept_s: List[str] = []
            for sln in sunk_n_insns:
                md_s = _DEF_LHS_RE.match(sln)
                if md_s and _is_nonmem_pure(sln):
                    slhs, srhs = md_s.group(1), md_s.group(2)
                    nloc_s = n_gep_loc.get(slhs)
                    if nloc_s is not None and nloc_s[0] in ssa_map:
                        t_key = (ssa_map[nloc_s[0]], nloc_s[1])
                        if t_key in dom_t_gep_by_loc:
                            ssa_map[slhs] = dom_t_gep_by_loc[t_key]
                            changed_r = True
                            continue
                    snorm = _norm_rhs_for_match(srhs, ssa_map, t_ptr_canon)
                    if snorm in dom_t_pure_by_norm:
                        ssa_map[slhs] = dom_t_pure_by_norm[snorm]
                        changed_r = True
                        continue
                kept_s.append(sln)
            sunk_n_insns[:] = kept_s

    def _extract_sunk_pure_deps(val_tok: str) -> Optional[List[Tuple[str, str]]]:
        """If `val_tok` is defined in `sunk_n_insns` via non-memory pure ops whose
        transitive leaves are all already in `ssa_map` (or constants), return the
        ordered `[(n_lhs, raw_ln), ...]` slice to hoist; otherwise return `None`."""
        sunk_by_lhs: Dict[str, str] = {}
        for sln in sunk_n_insns:
            md_s = _DEF_LHS_RE.match(sln)
            if md_s:
                sunk_by_lhs[md_s.group(1)] = sln
        needed: List[Tuple[str, str]] = []
        visiting: Set[str] = set()
        visited: Set[str] = set()

        def _dfs(tok: str) -> bool:
            if not tok.startswith("%") or tok in ssa_map or tok in visited:
                return True
            if tok in visiting or tok not in sunk_by_lhs:
                return False
            sln = sunk_by_lhs[tok]
            if not _is_nonmem_pure(sln):
                return False
            visiting.add(tok)
            rhs_p = sln.split("=", 1)[1]
            for dep in _SSA_TOK_RE.findall(rhs_p):
                if not _dfs(dep):
                    return False
            visiting.remove(tok)
            visited.add(tok)
            needed.append((tok, sln))
            return True

        return needed if _dfs(val_tok) else None

    while (cur_t, cur_n) not in visited_pairs:
        visited_pairs.add((cur_t, cur_n))
        bt = pm_t.block_map.get(cur_t)
        bn = pm_n.block_map.get(cur_n)
        if bt is None or bn is None:
            return None

        # Match block bodies in lockstep:
        #   - Every side-effectful instruction MUST match 1-to-1 in exact order!
        #   - Pure SSA instructions in `bn` that match `bt` (or a dominating prefix
        #     block of `pm_t`) map directly via `ssa_map` (including canonical GEP locs).
        #   - Local stores / `llvm.memset` BEFORE a side effect are NEVER sunk past the
        #     side effect; they are matched byte-exactly against `bt`'s slot writes,
        #     restored in the exact pre-call slot (only for untouched bytes), or refused.
        #   - In-bounds local-alloca `load`s before a side effect reuse a dominating load
        #     or hoist cleanly into the exact pre-call slot; non-local loads fail closed.
        t_insns = bt.body
        n_insns = bn.body
        t_pure_by_norm: Dict[str, str] = {}
        t_pure_voids_by_slot: Dict[int, Set[str]] = {}
        t_side_fx: List[Tuple[str, Optional[str]]] = []
        t_side_fx_line_idx: List[int] = []
        t_touched_before_slot: Dict[int, Set[Tuple[str, Optional[int]]]] = {}
        t_slot_const_bytes: Dict[int, Dict[Tuple[str, int], Optional[int]]] = {}
        t_slot_ssa_stores: Dict[int, Dict[Tuple[str, int, str], str]] = {}
        t_slot_read_bytes: Dict[int, Set[Tuple[str, Optional[int]]]] = {}
        t_slot_loads: Dict[int, Dict[Tuple[str, int, int], str]] = {}
        running_touched: Set[Tuple[str, Optional[int]]] = set()
        slot_const_cur: Dict[Tuple[str, int], Optional[int]] = {}
        slot_ssa_cur: Dict[Tuple[str, int, str], str] = {}
        slot_reads_cur: Set[Tuple[str, Optional[int]]] = set()
        slot_loads_cur: Dict[Tuple[str, int, int], str] = {}

        def _inv_dom_loads_range(r_inv: str, o_inv: int, n_inv: int) -> None:
            for k_l in [
                k for k in dom_t_local_loads
                if k[0] == r_inv and k[1] < o_inv + n_inv and o_inv < k[1] + (k[2] // 8)
            ]:
                dom_t_local_loads.pop(k_l, None)

        for li, ln in enumerate(t_insns):
            m_d = _DEF_LHS_RE.match(ln)
            lhs = m_d.group(1) if m_d else None
            rhs = m_d.group(2) if m_d else ln.strip()
            if lhs and lhs in t_gep_loc:
                t_loc_cur = t_gep_loc[lhs]
                canon_p = dom_t_gep_by_loc.setdefault(t_loc_cur, lhs)
                t_ptr_canon[lhs] = canon_p
            norm = _norm_rhs_for_match(rhs, {}, t_ptr_canon)
            if _is_pure_instruction(ln, local_ptrs_t):
                if lhs:
                    t_pure_by_norm.setdefault(norm, lhs)
                    if _is_nonmem_pure(ln):
                        dom_t_pure_by_norm.setdefault(norm, lhs)
                else:
                    t_pure_voids_by_slot.setdefault(len(t_side_fx), set()).add(norm)
                # Track touched local offsets + exact slot byte/SSA writes & loads
                mst_t = st_local_re.match(ln)
                mld_t = ld_local_re.match(ln)
                mms_t = memset_local_re.match(ln)
                if mst_t and mst_t.group(3) in local_ptrs_t:
                    ty_t, val_t, p_t = mst_t.groups()
                    val_tc = _sub_ssa_tokens(val_t.strip(), t_ptr_canon)
                    loc = t_gep_loc.get(p_t)
                    if loc is not None:
                        nb = int(ty_t[1:]) // 8
                        _inv_dom_loads_range(loc[0], loc[1], nb)
                        for k_s in [
                            k for k in slot_ssa_cur
                            if k[0] == loc[0] and k[1] < loc[1] + nb and loc[1] < k[1] + (int(k[2][1:]) // 8)
                        ]:
                            slot_ssa_cur.pop(k_s, None)
                        for k_l in [
                            k for k in slot_loads_cur
                            if k[0] == loc[0] and k[1] < loc[1] + nb and loc[1] < k[1] + (k[2] // 8)
                        ]:
                            slot_loads_cur.pop(k_l, None)
                        ci_t = _parse_const_int(val_tc)
                        for b in range(nb):
                            bk = (loc[0], loc[1] + b)
                            running_touched.add(bk)
                            if ci_t is not None and bk not in slot_reads_cur:
                                slot_const_cur[bk] = (ci_t >> (8 * b)) & 0xFF
                            else:
                                slot_const_cur[bk] = None
                        if ci_t is None and not any((loc[0], loc[1] + b) in slot_reads_cur for b in range(nb)):
                            slot_ssa_cur[(loc[0], loc[1], ty_t)] = val_tc
                    else:
                        dom_t_local_loads.clear()
                        slot_const_cur.clear()
                        slot_ssa_cur.clear()
                        slot_loads_cur.clear()
                        for a in t_gep_loc.values():
                            running_touched.add((a[0], None))
                elif mld_t and mld_t.group(3) in local_ptrs_t:
                    ld_lhs, ld_bs, ld_p = mld_t.groups()
                    ld_bits = int(ld_bs)
                    loc = t_gep_loc.get(ld_p)
                    if loc is not None:
                        nb = ld_bits // 8
                        for b in range(nb):
                            bk = (loc[0], loc[1] + b)
                            running_touched.add(bk)
                            slot_reads_cur.add(bk)
                        slot_loads_cur[(loc[0], loc[1], ld_bits)] = ld_lhs
                        dom_t_local_loads[(loc[0], loc[1], ld_bits)] = ld_lhs
                    else:
                        for a in t_gep_loc.values():
                            running_touched.add((a[0], None))
                            slot_reads_cur.add((a[0], None))
                elif mms_t and mms_t.group(1) in local_ptrs_t:
                    loc = t_gep_loc.get(mms_t.group(1))
                    bval_m = int(mms_t.group(2)) & 0xFF
                    sz_m = int(mms_t.group(3))
                    if loc is not None and 0 <= sz_m <= 65536:
                        _inv_dom_loads_range(loc[0], loc[1], sz_m)
                        for k_s in [
                            k for k in slot_ssa_cur
                            if k[0] == loc[0] and k[1] < loc[1] + sz_m and loc[1] < k[1] + (int(k[2][1:]) // 8)
                        ]:
                            slot_ssa_cur.pop(k_s, None)
                        for k_l in [
                            k for k in slot_loads_cur
                            if k[0] == loc[0] and k[1] < loc[1] + sz_m and loc[1] < k[1] + (k[2] // 8)
                        ]:
                            slot_loads_cur.pop(k_l, None)
                        for b in range(sz_m):
                            bk = (loc[0], loc[1] + b)
                            running_touched.add(bk)
                            if bk not in slot_reads_cur:
                                slot_const_cur[bk] = bval_m
                            else:
                                slot_const_cur[bk] = None
                    else:
                        dom_t_local_loads.clear()
                        slot_const_cur.clear()
                        slot_ssa_cur.clear()
                        slot_loads_cur.clear()
                        for a in t_gep_loc.values():
                            running_touched.add((a[0], None))
                elif "@llvm.memset." in ln or "@llvm.memcpy." in ln or "@llvm.memmove." in ln:
                    dom_t_local_loads.clear()
                    slot_const_cur.clear()
                    slot_ssa_cur.clear()
                    slot_loads_cur.clear()
                    for a in t_gep_loc.values():
                        running_touched.add((a[0], None))
            else:
                s_idx_now = len(t_side_fx)
                t_touched_before_slot[s_idx_now] = set(running_touched)
                t_slot_const_bytes[s_idx_now] = dict(slot_const_cur)
                t_slot_ssa_stores[s_idx_now] = dict(slot_ssa_cur)
                t_slot_read_bytes[s_idx_now] = set(slot_reads_cur)
                t_slot_loads[s_idx_now] = dict(slot_loads_cur)
                slot_const_cur.clear()
                slot_ssa_cur.clear()
                slot_reads_cur.clear()
                slot_loads_cur.clear()
                dom_t_local_loads.clear()
                t_side_fx.append((norm, lhs))
                t_side_fx_line_idx.append(li)
        # Save trailing slot (after last side effect in `bt`) for local load matching
        t_slot_loads[len(t_side_fx)] = dict(slot_loads_cur)

        # Reconcile any pure expressions from earlier `bn` blocks that `bt` defined here!
        _reconcile_sunk_with_dom()

        side_idx = 0
        for ln in n_insns:
            m_d = _DEF_LHS_RE.match(ln)
            lhs = m_d.group(1) if m_d else None
            rhs = m_d.group(2) if m_d else ln.strip()
            norm_n = _norm_rhs_for_match(rhs, ssa_map, t_ptr_canon)
            if not _is_pure_instruction(ln, local_ptrs_n):
                if side_idx >= len(t_side_fx) or t_side_fx[side_idx][0] != norm_n:
                    return None  # Side-effect mismatch -> refuse unsafe splice!
                t_lhs = t_side_fx[side_idx][1]
                if lhs and t_lhs:
                    ssa_map[lhs] = t_lhs
                side_idx += 1
            else:
                # Bind canonical local GEP directly if `(t_root, off)` already exists in `pm_t`
                if lhs and lhs in n_gep_loc:
                    nloc_g = n_gep_loc[lhs]
                    if nloc_g[0] in ssa_map:
                        t_gkey = (ssa_map[nloc_g[0]], nloc_g[1])
                        if t_gkey in dom_t_gep_by_loc:
                            ssa_map[lhs] = dom_t_gep_by_loc[t_gkey]
                            continue
                if lhs and norm_n in t_pure_by_norm:
                    ssa_map[lhs] = t_pure_by_norm[norm_n]
                elif lhs and _is_nonmem_pure(ln) and norm_n in dom_t_pure_by_norm:
                    ssa_map[lhs] = dom_t_pure_by_norm[norm_n]
                elif lhs is None and norm_n in t_pure_voids_by_slot.get(side_idx, ()):
                    # Already executed in `bt` in the exact same inter-call slot!
                    continue
                else:
                    # Handle `load` before a side-effectful store/call:
                    # - NEVER sink a load past a side effect.
                    # - For a provably in-bounds local-alloca load: reuse a matching slot/dominating
                    #   load or hoist read-only into the exact pre-call slot (zero side effects, never faults!).
                    # - For ANY non-local load before a side effect: fail closed (`return None`).
                    if " = load " in ln and side_idx < len(t_side_fx):
                        mld_n = ld_local_re.match(ln)
                        if mld_n and mld_n.group(3) in local_ptrs_n:
                            ld_n_lhs, ld_n_bs, ld_n_p = mld_n.groups()
                            ld_n_bits = int(ld_n_bs)
                            nloc_l = n_gep_loc.get(ld_n_p)
                            if nloc_l is not None and nloc_l[0] in ssa_map:
                                t_root_l = ssa_map[nloc_l[0]]
                                off_l = nloc_l[1]
                                lkey = (t_root_l, off_l, ld_n_bits)
                                existing_l = t_slot_loads.get(side_idx, {}).get(lkey)
                                if existing_l is not None:
                                    ssa_map[ld_n_lhs] = existing_l
                                    continue
                                nb_l = ld_n_bits // 8
                                if 0 <= off_l and off_l + nb_l <= alloca_sizes_t.get(t_root_l, 0):
                                    hoisted_dep_seq += 1
                                    new_h_ld = f"%sp{splice_id}_pre_ld_{hoisted_dep_seq}"
                                    pending_bt_inserts.append(
                                        (
                                            bt.label,
                                            t_side_fx_line_idx[side_idx],
                                            "load",
                                            (t_root_l, off_l, ld_n_bits, new_h_ld),
                                        )
                                    )
                                    ssa_map[ld_n_lhs] = new_h_ld
                                    t_slot_loads.setdefault(side_idx, {})[lkey] = new_h_ld
                                    continue
                        return None
                    # Soundness: NEVER sink a local `store` / `memset` / `memcpy` / `memmove`
                    # past a later side-effectful call/store (e.g. `hToken = 0` before
                    # `OpenProcessToken(..., &hToken)` would clobber `hToken` if sunk!).
                    if lhs is None and side_idx < len(t_side_fx):
                        touched = t_touched_before_slot.setdefault(side_idx, set())
                        slot_cb = t_slot_const_bytes.setdefault(side_idx, {})
                        slot_ss = t_slot_ssa_stores.setdefault(side_idx, {})
                        slot_rb = t_slot_read_bytes.get(side_idx, set())
                        mst_n = st_local_re.match(ln)
                        if mst_n:
                            ty_s, val_tok, dst_p = mst_n.groups()
                            val_tok = val_tok.strip()
                            nloc = n_gep_loc.get(dst_p)
                            deps_ok = True
                            hoisted_lines: List[str] = []
                            if val_tok.startswith("%") and val_tok not in ssa_map:
                                deps = _extract_sunk_pure_deps(val_tok)
                                if deps is None:
                                    deps_ok = False
                                else:
                                    dep_set = {d_lhs for d_lhs, _ in deps}
                                    for d_lhs, d_raw in deps:
                                        hoisted_dep_seq += 1
                                        new_h = f"%sp{splice_id}_pre_v_{hoisted_dep_seq}"
                                        rhs_mapped = _sub_ssa_tokens(d_raw.split("=", 1)[1].strip(), ssa_map)
                                        hoisted_lines.append(f"  {new_h} = {rhs_mapped}")
                                        ssa_map[d_lhs] = new_h
                                    sunk_n_insns[:] = [
                                        sl for sl in sunk_n_insns
                                        if not (_DEF_LHS_RE.match(sl) and _DEF_LHS_RE.match(sl).group(1) in dep_set)
                                    ]
                            if deps_ok and nloc is not None and nloc[0] in ssa_map:
                                t_root = ssa_map[nloc[0]]
                                off = nloc[1]
                                nb = int(ty_s[1:]) // 8
                                mapped_val = _sub_ssa_tokens(ssa_map.get(val_tok, val_tok), t_ptr_canon)
                                ci_n = _parse_const_int(mapped_val)
                                # 1. Byte-exact match against existing `bt` writes in this slot -> no-op!
                                if (t_root, None) not in slot_rb and not any((t_root, off + b) in slot_rb for b in range(nb)):
                                    if ci_n is not None and all(
                                        slot_cb.get((t_root, off + b)) == ((ci_n >> (8 * b)) & 0xFF)
                                        for b in range(nb)
                                    ):
                                        continue
                                    if ci_n is None and slot_ss.get((t_root, off, ty_s)) == mapped_val:
                                        continue
                                # 2. Completely untouched in `bt` -> insert into pre-call slot!
                                conflict = (t_root, None) in touched or any(
                                    (t_root, off + b) in touched for b in range(nb)
                                )
                                if not conflict:
                                    pending_bt_inserts.append(
                                        (
                                            bt.label,
                                            t_side_fx_line_idx[side_idx],
                                            "store",
                                            (t_root, off, ty_s, mapped_val, hoisted_lines),
                                        )
                                    )
                                    for b in range(nb):
                                        bk = (t_root, off + b)
                                        touched.add(bk)
                                        slot_cb[bk] = ((ci_n >> (8 * b)) & 0xFF) if ci_n is not None else None
                                    if ci_n is None:
                                        slot_ss[(t_root, off, ty_s)] = mapped_val
                                    continue
                        mms_n = memset_local_re.match(ln)
                        if mms_n:
                            dst_p, val_s, sz_s = mms_n.groups()
                            sz_m = int(sz_s)
                            bval_n = int(val_s) & 0xFF
                            nloc = n_gep_loc.get(dst_p)
                            if nloc is not None and nloc[0] in ssa_map and 0 <= sz_m <= 65536:
                                t_root = ssa_map[nloc[0]]
                                off = nloc[1]
                                if (t_root, None) not in touched:
                                    need_bytes: List[int] = []
                                    ok_ms = True
                                    for b in range(sz_m):
                                        bk = (t_root, off + b)
                                        if bk not in touched:
                                            need_bytes.append(off + b)
                                        elif bk not in slot_rb and slot_cb.get(bk) == bval_n:
                                            pass  # Identical constant byte already written in `bt`!
                                        else:
                                            ok_ms = False
                                            break
                                    if ok_ms:
                                        # Emit contiguous untouched runs (if any) into `pending_bt_inserts`
                                        ri = 0
                                        while ri < len(need_bytes):
                                            rj = ri + 1
                                            while rj < len(need_bytes) and need_bytes[rj] == need_bytes[rj - 1] + 1:
                                                rj += 1
                                            run_off = need_bytes[ri]
                                            run_sz = rj - ri
                                            pending_bt_inserts.append(
                                                (
                                                    bt.label,
                                                    t_side_fx_line_idx[side_idx],
                                                    "memset",
                                                    (t_root, run_off, val_s, run_sz),
                                                )
                                            )
                                            for rb_off in range(run_off, run_off + run_sz):
                                                bk = (t_root, rb_off)
                                                touched.add(bk)
                                                slot_cb[bk] = bval_n
                                            ri = rj
                                        continue
                        return None
                    sunk_n_insns.append(ln)

        if side_idx != len(t_side_fx):
            return None  # `tree` had extra side effects not present in `new`!

        # Align terminators
        t_term = bt.term
        n_term = bn.term
        m_tu = _BR_UNCOND_RE.match(t_term)
        m_nu = _BR_UNCOND_RE.match(n_term)
        if m_tu and m_nu:
            cur_t, cur_n = m_tu.group(1), m_nu.group(1)
            continue

        m_tc = _BR_COND_RE.match(t_term)
        m_nc = _BR_COND_RE.match(n_term)
        if not (m_tc and m_nc):
            return None

        c_t, t_true, t_false = m_tc.group(1).strip(), m_tc.group(2), m_tc.group(3)
        c_n, n_true, n_false = m_nc.group(1).strip(), m_nc.group(2), m_nc.group(3)
        flip = _conds_match_or_flip(bt, bn, c_t, c_n, ssa_map, pm_t, pm_n, t_true, t_false, n_true, n_false)
        if flip is None:
            return None

        eff_n_true, eff_n_false = (n_false, n_true) if flip else (n_true, n_false)

        # Check if one arm is a bail in `tree` and LIVE in `new`!
        splice_arm: Optional[Tuple[str, str, bool]] = None  # (t_bail_lbl, n_live_lbl, is_true_arm)
        t_true_bail = pm_t.block_map[t_true].bail_info is not None if t_true in pm_t.block_map else False
        t_false_bail = pm_t.block_map[t_false].bail_info is not None if t_false in pm_t.block_map else False
        n_true_bail = pm_n.block_map[eff_n_true].bail_info is not None if eff_n_true in pm_n.block_map else False
        n_false_bail = pm_n.block_map[eff_n_false].bail_info is not None if eff_n_false in pm_n.block_map else False

        if t_false_bail and not n_false_bail:
            splice_arm = (t_false, eff_n_false, False)
        elif t_true_bail and not n_true_bail:
            splice_arm = (t_true, eff_n_true, True)

        if splice_arm is not None:
            t_bail_lbl, n_live_lbl, is_true_arm = splice_arm
            # Collect reachable subgraph from `n_live_lbl` in `pm_n`
            sub_order: List[str] = []
            sub_seen: Set[str] = {n_live_lbl}
            sq = deque([n_live_lbl])
            while sq:
                sl = sq.popleft()
                sub_order.append(sl)
                sblk = pm_n.block_map.get(sl)
                if sblk is None:
                    continue
                for succ, _ in _block_successors(sblk):
                    if succ not in sub_seen:
                        sub_seen.add(succ)
                        sq.append(succ)

            # Build full renaming map for `pm_n` subgraph:
            #   - Prefix SSAs -> mapped `tree` SSA via `ssa_map`
            #   - Sunk prefix SSAs & subgraph SSAs & subgraph labels -> prefixed `sp{splice_id}_`
            sp_pfx = f"sp{splice_id}_"
            sub_rename: Dict[str, str] = dict(ssa_map)
            for sl in sub_order:
                sub_rename[f"%{sl}"] = f"%{sp_pfx}{sl}"
            # Also map predecessor `cur_n` in any `phi` inside the spliced subgraph -> `cur_t`!
            sub_rename[f"%{cur_n}"] = f"%{cur_t}"
            for ln in sunk_n_insns:
                md = _DEF_LHS_RE.match(ln)
                if md and md.group(1) not in sub_rename:
                    sub_rename[md.group(1)] = f"%{sp_pfx}{md.group(1)[1:]}"
            for sl in sub_order:
                for ln in pm_n.block_map[sl].lines:
                    md = _DEF_LHS_RE.match(ln)
                    if md and md.group(1) not in sub_rename:
                        sub_rename[md.group(1)] = f"%{sp_pfx}{md.group(1)[1:]}"

            # Rewrite spliced subgraph blocks (pruning any PHI incoming edges from blocks
            # outside `sub_seen | {cur_n}`, e.g. `pm_n`'s un-spliced bail arm into `common.ret`!)
            valid_sub_preds = sub_seen | {cur_n}
            spliced_lines: List[str] = []
            for idx_sub, sl in enumerate(sub_order):
                orig_sblk = pm_n.block_map[sl]
                sblk = ParsedBlock(orig_sblk.label, list(orig_sblk.lines), orig_sblk.bail_info)
                for ln_p in list(sblk.lines):
                    if " = phi " in ln_p:
                        for pm_m in re.finditer(r"\[\s*[^,\]]+,\s*%([A-Za-z0-9_.\-]+)\s*\]", ln_p):
                            pred_l = pm_m.group(1)
                            if pred_l not in valid_sub_preds:
                                _prune_phi_incoming(sblk, pred_l)
                spliced_lines.append(f"{sp_pfx}{sl}:")
                if idx_sub == 0:
                    # Emit any PHIs first, then sunk pure instructions, then remaining body!
                    phi_ls = [l for l in sblk.lines if " = phi " in l]
                    rest_ls = [l for l in sblk.lines if " = phi " not in l]
                    for l in phi_ls:
                        spliced_lines.append(_sub_ssa_tokens(l, sub_rename))
                    for l in sunk_n_insns:
                        spliced_lines.append(_sub_ssa_tokens(l, sub_rename))
                    for l in rest_ls:
                        spliced_lines.append(_sub_ssa_tokens(l, sub_rename))
                else:
                    for l in sblk.lines:
                        spliced_lines.append(_sub_ssa_tokens(l, sub_rename))

            # Update `bt`'s terminator to jump to `{sp_pfx}{n_live_lbl}` instead of `t_bail_lbl`
            new_target = f"{sp_pfx}{n_live_lbl}"
            new_br = (
                f"  br i1 {c_t}, label %{new_target}, label %{t_false}"
                if is_true_arm
                else f"  br i1 {c_t}, label %{t_true}, label %{new_target}"
            )
            # Replace terminator line in `bt`
            for li in range(len(bt.lines) - 1, -1, -1):
                if bt.lines[li].strip().startswith("br "):
                    bt.lines[li] = new_br
                    break

            # If `t_bail_lbl` had a successor (e.g. `common.ret` with phi), prune it only if `t_bail_lbl`
            # is no longer referenced anywhere in `pm_t`
            still_referenced = any(
                f"%{t_bail_lbl}" in ln
                for b in pm_t.blocks
                if b.label != t_bail_lbl
                for ln in b.lines
            )
            kept_blocks = pm_t.blocks
            if not still_referenced:
                b_dead = pm_t.block_map.get(t_bail_lbl)
                if b_dead is not None:
                    for succ, _ in _block_successors(b_dead):
                        if succ in pm_t.block_map:
                            _prune_phi_incoming(pm_t.block_map[succ], t_bail_lbl)
                kept_blocks = [b for b in pm_t.blocks if b.label != t_bail_lbl]

            # Restore any DSE'd pre-call local initializations in their exact pre-call
            # slots (grouping by `(block, lidx)` in reverse `lidx` order while preserving
            # exact forward program order within the same slot!).
            if pending_bt_inserts:
                by_blk_slot: Dict[str, Dict[int, List[Tuple[str, Tuple[Any, ...]]]]] = {}
                for blbl, lidx, kind_i, payload_i in pending_bt_inserts:
                    by_blk_slot.setdefault(blbl, {}).setdefault(lidx, []).append((kind_i, payload_i))
                ins_seq = 0
                for blbl, slot_map in by_blk_slot.items():
                    tblk = pm_t.block_map.get(blbl)
                    if tblk is None:
                        continue
                    for lidx in sorted(slot_map.keys(), reverse=True):
                        extra_ls: List[str] = []
                        for kind_i, payload_i in slot_map[lidx]:
                            ins_seq += 1
                            if kind_i == "store":
                                t_root, off, ty_s, val_tok, dep_ls = payload_i
                                extra_ls.extend(dep_ls)
                                if off == 0:
                                    extra_ls.append(f"  store {ty_s} {val_tok}, ptr {t_root}, align 1")
                                else:
                                    ptr_tok = f"%{sp_pfx}pre_gep_{ins_seq}"
                                    extra_ls.append(f"  {ptr_tok} = getelementptr i8, ptr {t_root}, i64 {off}")
                                    extra_ls.append(f"  store {ty_s} {val_tok}, ptr {ptr_tok}, align 1")
                            elif kind_i == "memset":
                                t_root, off, val_s, sz_m = payload_i
                                if off == 0:
                                    extra_ls.append(
                                        f"  call void @llvm.memset.p0.i64(ptr align 1 {t_root}, i8 {val_s}, i64 {sz_m}, i1 false)"
                                    )
                                else:
                                    ptr_tok = f"%{sp_pfx}pre_gep_{ins_seq}"
                                    extra_ls.append(f"  {ptr_tok} = getelementptr i8, ptr {t_root}, i64 {off}")
                                    extra_ls.append(
                                        f"  call void @llvm.memset.p0.i64(ptr align 1 {ptr_tok}, i8 {val_s}, i64 {sz_m}, i1 false)"
                                    )
                            elif kind_i == "load":
                                t_root, off, ld_bits, h_lhs = payload_i
                                if off == 0:
                                    extra_ls.append(f"  {h_lhs} = load i{ld_bits}, ptr {t_root}, align 1")
                                else:
                                    ptr_tok = f"%{sp_pfx}pre_gep_{ins_seq}"
                                    extra_ls.append(f"  {ptr_tok} = getelementptr i8, ptr {t_root}, i64 {off}")
                                    extra_ls.append(f"  {h_lhs} = load i{ld_bits}, ptr {ptr_tok}, align 1")
                        tblk.lines[lidx:lidx] = extra_ls

            decls, globs, spliced_lines = _merge_module_globals(pm_t, pm_n, spliced_lines, f"spg{splice_id}")
            merged_raw = _emit_parsed_module(
                pm_t.target_lines,
                decls,
                globs,
                func_name,
                pm_t.params,
                kept_blocks,
                extra_block_texts=["\n".join(spliced_lines)],
            )
            return run_llvm_opt(merged_raw, "-O3", timeout_s=opt_timeout_s)

        # Neither arm was a bail-vs-live split -> descend into the unique live arm of `new`
        # (even if `tree` already has BOTH arms live from earlier splices!).
        if not t_true_bail and not n_true_bail and n_false_bail:
            cur_t, cur_n = t_true, eff_n_true
            continue
        if not t_false_bail and not n_false_bail and n_true_bail:
            cur_t, cur_n = t_false, eff_n_false
            continue
        if not t_true_bail and not n_true_bail and (t_false_bail == n_false_bail):
            cur_t, cur_n = t_true, eff_n_true
            continue
        if not t_false_bail and not n_false_bail and (t_true_bail == n_true_bail):
            cur_t, cur_n = t_false, eff_n_false
            continue
        return None

    return None


# ---------------------------------------------------------------------------
# 5. Mechanism 2: Verified-Pure `{ i1, i64 }` Guarded-Path Cascade + `-O3` Merge
# ---------------------------------------------------------------------------

def _convert_module_to_checked_struct_helper(
    pm: ParsedModule,
    helper_name: str,
) -> List[str]:
    """
    Convert `@func_name(params) -> i64` into:
      `define internal { i1, i64 } @<helper_name>(params) alwaysinline`
    where:
      - Every block calling `@__artex_vm_bail(...)` immediately returns `{ i1 false, i64 0 }`
        (and prunes its predecessor entry from any `common.ret` `phi`!).
      - Every real `ret i64 %v` returns `{ i1 true, i64 %v }`.
    """
    # Deep copy blocks so we don't mutate caller's ParsedModule
    blocks = [ParsedBlock(b.label, list(b.lines), b.bail_info) for b in pm.blocks]
    bmap = {b.label: b for b in blocks}

    # First pass: rewrite bail blocks and prune any phi referencing them in their old successors
    for blk in blocks:
        if blk.bail_info is None:
            continue
        old_succs = [s for s, _ in _block_successors(blk)]
        # Keep only instructions BEFORE `@__artex_vm_bail` (in practice bail blocks only hold the bail call)
        kept: List[str] = []
        for ln in blk.lines:
            if _BAIL_CALL_RE.match(ln):
                break
            kept.append(ln)
        kept.append("  ret { i1, i64 } { i1 false, i64 0 }")
        blk.lines = kept
        for sc in old_succs:
            if sc in bmap:
                _prune_phi_incoming(bmap[sc], blk.label)

    # Second pass: rewrite every remaining `ret i64 <val>` -> `{ i1 true, i64 <val> }`
    ret_id = 0
    for blk in blocks:
        new_ls: List[str] = []
        for ln in blk.lines:
            m_r = _RET_I64_RE.match(ln)
            if m_r:
                val = m_r.group(1)
                ret_id += 1
                tmp = f"%__st_ok_{ret_id}"
                new_ls.append(f"  {tmp} = insertvalue {{ i1, i64 }} {{ i1 true, i64 poison }}, i64 {val}, 1")
                new_ls.append(f"  ret {{ i1, i64 }} {tmp}")
            else:
                new_ls.append(ln)
        blk.lines = new_ls

    psig = ", ".join(f"{ty} {nm}" for ty, nm in pm.params)
    out = [f"define internal {{ i1, i64 }} @{helper_name}({psig}) alwaysinline {{"]
    for blk in blocks:
        out.append(f"{blk.label}:")
        out.extend(blk.lines)
    out.append("}")
    return out


def _emit_internal_i64_helper(pm: ParsedModule, helper_name: str) -> List[str]:
    psig = ", ".join(f"{ty} {nm}" for ty, nm in pm.params)
    out = [f"define internal i64 @{helper_name}({psig}) alwaysinline {{"]
    for blk in pm.blocks:
        out.append(f"{blk.label}:")
        out.extend(blk.lines)
    out.append("}")
    return out


def cascade_pure_paths(
    tree_ll: str,
    new_ll: str,
    func_name: str,
    cascade_id: int = 0,
    opt_timeout_s: int = 90,
) -> Optional[str]:
    """
    Mechanism 2 (Sound for pure/read-only prefixes!):
    Verify `check_prefix_purity(tree_ll, func_name)` is True (zero external stores
    or external calls can execute before a bail), then directly redirect every
    `@__artex_vm_bail` block of `tree_ll` via `br label %cp{id}_<new_entry>` into
    the inlined CFG of `new_ll` (preserving `new_ll`'s own `@__artex_vm_bail`
    markers for any deeper uncovered branches).
    Because control flows directly via `br` (with zero `{ i1, i64 }` struct
    wrapping), `clang -O3` GVN + JumpThreading + CorrelatedValuePropagation
    immediately eliminates duplicate guards and provably-UNSAT bail blocks!
    """
    if not check_prefix_purity(tree_ll, func_name):
        return None

    pm_t = parse_llvm_function(tree_ll, func_name, canonicalize_prefix=f"ct{cascade_id}_")
    pm_n = parse_llvm_function(new_ll, func_name, canonicalize_prefix=f"cn{cascade_id}_")
    if not pm_t.blocks or not pm_n.blocks or len(pm_t.params) != len(pm_n.params):
        return None

    # Refuse runaway IR bloat when uncollapsed huge functions fail tree-splicing
    t_line_cnt = sum(len(b.lines) for b in pm_t.blocks)
    n_line_cnt = sum(len(b.lines) for b in pm_n.blocks)
    if t_line_cnt + n_line_cnt > 40_000:
        return None

    cp_pfx = f"cp{cascade_id}_"
    n_entry_lbl = f"{cp_pfx}{pm_n.blocks[0].label}"

    # 1. Redirect every bail block in `pm_t` directly to `n_entry_lbl` (and prune phi edges!)
    t_blocks = [ParsedBlock(b.label, list(b.lines), b.bail_info) for b in pm_t.blocks]
    t_bmap = {b.label: b for b in t_blocks}
    had_bail = False
    for blk in t_blocks:
        if blk.bail_info is None:
            continue
        had_bail = True
        old_succs = [s for s, _ in _block_successors(blk)]
        kept: List[str] = []
        for ln in blk.lines:
            if _BAIL_CALL_RE.match(ln):
                break
            kept.append(ln)
        kept.append(f"  br label %{n_entry_lbl}")
        blk.lines = kept
        for sc in old_succs:
            if sc in t_bmap:
                _prune_phi_incoming(t_bmap[sc], blk.label)
    if not had_bail:
        return None

    # 2. Rename all labels & local SSAs of `pm_n` with `cp_pfx`, binding params -> `pm_t.params`
    #    AND safely reuse `pm_t`'s dead `%stack` alloca if compatible (same/larger size & align)
    #    so cascading paths never clone duplicate 8KB `%cp1_stack`, `%cp2_stack` frames!
    stack_alloc_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\](?:,\s*align\s+(\d+))?"
    )
    t_stack_info: Optional[Tuple[str, int, int]] = None
    for ln in t_blocks[0].lines:
        ms = stack_alloc_re.match(ln)
        if ms and (ms.group(1).endswith("stack")):
            t_stack_info = (ms.group(1), int(ms.group(2)), int(ms.group(3) or 16))
            break

    reused_n_stack: Optional[str] = None
    n_rename: Dict[str, str] = {
        pm_n.params[i][1]: pm_t.params[i][1] for i in range(len(pm_t.params))
    }
    if t_stack_info is not None:
        for ln in pm_n.blocks[0].lines:
            ms = stack_alloc_re.match(ln)
            if ms and ms.group(1).endswith("stack"):
                nsz = int(ms.group(2))
                nal = int(ms.group(3) or 16)
                if t_stack_info[1] >= nsz and t_stack_info[2] >= nal:
                    reused_n_stack = ms.group(1)
                    n_rename[reused_n_stack] = t_stack_info[0]
                break

    for blk in pm_n.blocks:
        n_rename[f"%{blk.label}"] = f"%{cp_pfx}{blk.label}"
        for ln in blk.lines:
            md = _DEF_LHS_RE.match(ln)
            if md and md.group(1) not in n_rename:
                n_rename[md.group(1)] = f"%{cp_pfx}{md.group(1)[1:]}"

    # Hoist any remaining static `alloca`s from `pm_n`'s entry into `t_blocks[0]` so SROA stays optimal
    hoisted_allocas: List[str] = []
    n_block_texts: List[str] = []
    for bi, blk in enumerate(pm_n.blocks):
        out_ls: List[str] = [f"{cp_pfx}{blk.label}:"]
        for ln in blk.lines:
            if bi == 0 and reused_n_stack is not None:
                md_a = _DEF_LHS_RE.match(ln)
                if md_a and md_a.group(1) == reused_n_stack:
                    continue  # Reused `pm_t`'s dead `%stack` alloca!
            rw = _sub_ssa_tokens(ln, n_rename)
            if bi == 0 and " = alloca " in rw:
                hoisted_allocas.append(rw)
            else:
                out_ls.append(rw)
        n_block_texts.extend(out_ls)

    if hoisted_allocas:
        t_blocks[0].lines = hoisted_allocas + t_blocks[0].lines

    decls, globs, n_block_texts = _merge_module_globals(pm_t, pm_n, n_block_texts, f"csg{cascade_id}")
    if any("@__artex_vm_bail(" in l for l in n_block_texts):
        decls.setdefault("__artex_vm_bail", _VM_BAIL_DECL)

    merged_raw = _emit_parsed_module(
        pm_t.target_lines,
        decls,
        globs,
        func_name,
        pm_t.params,
        t_blocks,
        extra_block_texts=["\n".join(n_block_texts)],
    )
    return run_llvm_opt(merged_raw, "-O3", timeout_s=opt_timeout_s)


def canonical_function_ir_signature(ll_text: str, func_name: str) -> str:
    """
    Build a deterministic canonical signature of `@func_name`'s parsed LLVM IR blocks
    (independent of comments, metadata, and SSA naming prefix) so multi-seed lifting can
    soundly distinguish an already-covered identical path from a genuinely divergent path.
    """
    if not ll_text:
        return ""
    try:
        pm = parse_llvm_function(ll_text, func_name, canonicalize_prefix="sig_")
    except Exception:
        return ""
    if not pm.blocks:
        return ""
    parts: List[str] = [f"params={pm.params!r}"]
    for blk in pm.blocks:
        parts.append(f"blk:{blk.label}:")
        for ln in blk.lines:
            s = ln.strip()
            if s:
                parts.append(s)
    return "\n".join(parts)


def stitch_two_guarded_paths(
    tree_ll: str,
    new_ll: str,
    func_name: str,
    step_id: int = 0,
    opt_timeout_s: int = 90,
) -> Tuple[Optional[str], str]:
    """
    Attempt to stitch `new_ll` into `tree_ll` using:
      0. Identical-IR short-circuit (`already_covered_identical`) when `new_ll` has the
         exact same canonical function body as `tree_ll` (e.g., extra seeds on a
         straight-line function with 0 bail sites). Divergent IRs with 0 bail sites
         still fail closed so unguarded branch divergences are never silently masked!
      1. `tree_splice` (side-effect safe lockstep prefix splicing)
      2. `pure_cascade` (verified-pure-prefix `{ i1, i64 }` cascade + `-O3` merge)
    K07: Preserves exact failure/exception causes instead of masking crashes or
    clang errors as `skipped_impure_mismatch`.
    """
    sig_tree = canonical_function_ir_signature(tree_ll, func_name)
    sig_new = canonical_function_ir_signature(new_ll, func_name)
    if sig_tree and sig_tree == sig_new:
        return tree_ll, "already_covered_identical"

    splice_reason = "tree_splice_mismatch"
    splice_exc: Optional[str] = None
    try:
        spliced = try_tree_splice_paths(tree_ll, new_ll, func_name, splice_id=step_id, opt_timeout_s=opt_timeout_s)
        if spliced is not None:
            return spliced, "tree_splice"
    except Exception as exc:
        splice_exc = f"{type(exc).__name__}: {exc}"
        splice_reason = f"tree_splice_error({splice_exc})"

    cascade_reason = "pure_cascade_refused"
    cascade_exc: Optional[str] = None
    try:
        cascaded = cascade_pure_paths(tree_ll, new_ll, func_name, cascade_id=step_id, opt_timeout_s=opt_timeout_s)
        if cascaded is not None:
            return cascaded, "pure_cascade"
        try:
            tree_pure = check_prefix_purity(tree_ll, func_name)
            cascade_reason = "pure_cascade_mismatch" if tree_pure else "pure_cascade_impure_prefix"
        except Exception as pexc:
            cascade_reason = f"pure_cascade_purity_check_error({type(pexc).__name__}: {pexc})"
    except Exception as exc:
        cascade_exc = f"{type(exc).__name__}: {exc}"
        cascade_reason = f"pure_cascade_error({cascade_exc})"

    if splice_exc is not None or cascade_exc is not None:
        return None, f"stitch_error({splice_reason}; {cascade_reason})"
    return None, f"skipped_impure_mismatch({splice_reason}; {cascade_reason})"


_Z3_ALLOCA_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+(?:\[(\d+)\s+x\s+i(\d+)\]|i(\d+)|ptr)(?:,\s*align\s+(\d+))?"
)
_Z3_GEP_ARR_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+\[\d+\s+x\s+i8\],\s*ptr\s+(%[A-Za-z0-9_.\-]+),\s*i(?:32|64)\s+0,\s*i(?:32|64)\s+([^\s;]+)"
)


def _build_overapprox_ssa_env(
    pm: ParsedModule,
    block_chain: Sequence[str],
    *,
    ignore_phis: bool = False,
) -> Tuple[Callable[[str, int], Any], List[Any]]:
    """
    Build a sound over-approximating Z3 SSA environment over `block_chain` ONCE in
    O(|IR|) time. Returning `(eval_fn, extra_constraints)` lets `prune_unsat_bails_z3`
    check hundreds of candidate bail edges via fast incremental `solver.push()/pop()`
    instead of re-parsing a 45k-line IR O(N_bails) times!
    """
    bv_vals: Dict[str, Tuple[int, Any]] = {}
    ptr_bvs: Dict[str, Any] = {}
    ov_pairs: Dict[str, Tuple[int, Any, Any]] = {}
    unk_vars: Dict[Tuple[str, int], Any] = {}
    extra_constraints: List[Any] = []

    for idx, (_ty, pname) in enumerate(pm.params):
        bv_vals[pname] = (64, z3.BitVec(f"p_{idx}", 64))

    def _get_unk(tok: str, bits: int) -> Any:
        key = (tok, bits)
        if key not in unk_vars:
            unk_vars[key] = z3.Bool(f"u_{tok}") if bits == 1 else z3.BitVec(f"u_{tok}_{bits}", bits)
        return unk_vars[key]

    def _ev(tok: str, bits: int) -> Any:
        t = tok.strip()
        if t in bv_vals:
            tb, expr = bv_vals[t]
            if bits == 1:
                return expr if tb == 1 else ((expr & z3.BitVecVal(1, tb)) != z3.BitVecVal(0, tb))
            if tb == 1:
                return z3.If(expr, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
            if tb == bits:
                return expr
            return z3.Extract(bits - 1, 0, expr) if tb > bits else z3.ZeroExt(bits - tb, expr)
        if bits == 1:
            if t == "true":
                return z3.BoolVal(True)
            if t == "false":
                return z3.BoolVal(False)
        try:
            iv = int(t, 0)
            return z3.BoolVal((iv & 1) != 0) if bits == 1 else z3.BitVecVal(iv & ((1 << bits) - 1), bits)
        except ValueError:
            return _get_unk(t, bits)

    for b_idx, lbl in enumerate(block_chain):
        blk = pm.block_map.get(lbl)
        if blk is None:
            continue
        prev_lbl = block_chain[b_idx - 1] if b_idx > 0 else None
        for ln in blk.body:
            m_al = _Z3_ALLOCA_RE.match(ln)
            if m_al:
                dst, arr_n, arr_ebits, ibits, al_s = m_al.groups()
                if arr_n and arr_ebits:
                    sz = int(arr_n) * ((int(arr_ebits) + 7) // 8)
                elif ibits:
                    sz = (int(ibits) + 7) // 8
                else:
                    sz = 8
                align = int(al_s) if al_s else 1
                bv = z3.BitVec(f"alloca_{dst}", 64)
                ptr_bvs[dst] = bv
                if 0 <= sz < 0x10000000:
                    lo_bound = max(align, 0x10000)
                    hi_bound = 0x00FFFFFFFFFE0000 - max(sz, 0x1000)
                    extra_constraints.append(z3.UGE(bv, z3.BitVecVal(lo_bound, 64)))
                    extra_constraints.append(z3.ULE(bv, z3.BitVecVal(hi_bound, 64)))
                if align > 1 and (align & (align - 1)) == 0:
                    extra_constraints.append((bv & z3.BitVecVal(align - 1, 64)) == z3.BitVecVal(0, 64))
                continue
            m_gepa = _Z3_GEP_ARR_RE.match(ln)
            if m_gepa:
                dst, base_p, off_t = m_gepa.groups()
                if base_p in ptr_bvs:
                    ptr_bvs[dst] = ptr_bvs[base_p] + _ev(off_t, 64)
                continue
            m_gep = _Z3_GEP_RE.match(ln)
            if m_gep:
                dst, elem_ty, base_p, off_t = m_gep.groups()
                if base_p in ptr_bvs:
                    scale = {"i8": 1, "i16": 2, "i32": 4, "i64": 8}[elem_ty]
                    off_e = _ev(off_t, 64)
                    ptr_bvs[dst] = ptr_bvs[base_p] + (off_e if scale == 1 else off_e * z3.BitVecVal(scale, 64))
                continue
            m_p2i = _Z3_PTRTOINT_RE.match(ln)
            if m_p2i:
                dst, src_p = m_p2i.groups()
                if src_p in ptr_bvs:
                    bv_vals[dst] = (64, ptr_bvs[src_p])
                continue
            m_i2p = _Z3_INTTOPTR_RE.match(ln)
            if m_i2p:
                dst, src_i = m_i2p.groups()
                if src_i in bv_vals:
                    ptr_bvs[dst] = _ev(src_i, 64)
                continue
            m_phi = _Z3_PHI_RE.match(ln)
            if m_phi:
                if not ignore_phis and prev_lbl is not None:
                    dst, b_s, pairs_s = m_phi.groups()
                    bits = int(b_s)
                    for pm_m in re.finditer(r"\[\s*([^,\]]+),\s*%([A-Za-z0-9_.\-]+)\s*\]", pairs_s):
                        if pm_m.group(2) == prev_lbl:
                            bv_vals[dst] = (bits, _ev(pm_m.group(1), bits))
                            break
                continue
            m_fr = _Z3_FREEZE_RE.match(ln)
            if m_fr:
                dst, b_s, src = m_fr.groups()
                bv_vals[dst] = (int(b_s), _ev(src, int(b_s)))
                continue
            m_ca = _Z3_CAST_RE.match(ln)
            if m_ca:
                dst, op, b1_s, src, b2_s = m_ca.groups()
                b1, b2 = int(b1_s), int(b2_s)
                ev = _ev(src, b1)
                if b1 == 1:
                    if op == "zext":
                        bv_vals[dst] = (b2, z3.If(ev, z3.BitVecVal(1, b2), z3.BitVecVal(0, b2)))
                    elif op == "sext":
                        bv_vals[dst] = (b2, z3.If(ev, z3.BitVecVal((1 << b2) - 1, b2), z3.BitVecVal(0, b2)))
                elif b2 == 1 and op == "trunc":
                    bv_vals[dst] = (1, z3.Extract(0, 0, ev) == z3.BitVecVal(1, 1))
                elif op == "zext":
                    bv_vals[dst] = (b2, z3.ZeroExt(b2 - b1, ev))
                elif op == "sext":
                    bv_vals[dst] = (b2, z3.SignExt(b2 - b1, ev))
                elif op == "trunc":
                    bv_vals[dst] = (b2, z3.Extract(b2 - 1, 0, ev))
                continue
            m_ic = _Z3_ICMP_RE.match(ln)
            if m_ic:
                dst, pred, b_s, a_t, b_t = m_ic.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                if bits == 1:
                    cmp_e = (av == bv) if pred == "eq" else (av != bv)
                else:
                    cmp_e = {
                        "eq": av == bv, "ne": av != bv,
                        "ult": z3.ULT(av, bv), "ule": z3.ULE(av, bv),
                        "ugt": z3.UGT(av, bv), "uge": z3.UGE(av, bv),
                        "slt": av < bv, "sle": av <= bv,
                        "sgt": av > bv, "sge": av >= bv,
                    }[pred]
                bv_vals[dst] = (1, cmp_e)
                continue
            m_sel = _Z3_SELECT_RE.match(ln)
            if m_sel:
                dst, c_t, b_s, t_t, f_t = m_sel.groups()
                bits = int(b_s)
                bv_vals[dst] = (bits, z3.If(_ev(c_t, 1), _ev(t_t, bits), _ev(f_t, bits)))
                continue
            m_bin = _Z3_BINOP_RE.match(ln)
            if m_bin:
                dst, op, b_s, a_t, b_t = m_bin.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                if bits == 1:
                    res = {"and": z3.And(av, bv), "or": z3.Or(av, bv), "xor": z3.Xor(av, bv)}.get(op)
                elif op in ("mul", "udiv", "sdiv", "urem", "srem") and not (
                    isinstance(av, z3.BitVecNumRef) or isinstance(bv, z3.BitVecNumRef)
                ):
                    res = z3.BitVec(f"__nl_{len(bv_vals)}_{dst}", bits)
                else:
                    res = {
                        "add": av + bv, "sub": av - bv, "mul": av * bv,
                        "udiv": z3.UDiv(av, bv), "sdiv": av / bv,
                        "urem": z3.URem(av, bv), "srem": z3.SRem(av, bv),
                        "xor": av ^ bv, "and": av & bv, "or": av | bv,
                        "shl": av << bv, "lshr": z3.LShR(av, bv), "ashr": av >> bv,
                    }.get(op)
                if res is not None:
                    bv_vals[dst] = (bits, res)
                continue
            m_ov = _Z3_OV_RE.match(ln)
            if m_ov:
                dst, b_s, op, a_t, b_t = m_ov.groups()
                bits = int(b_s)
                av, bv = _ev(a_t, bits), _ev(b_t, bits)
                if op == "uadd":
                    ext = z3.ZeroExt(1, av) + z3.ZeroExt(1, bv)
                    ov_pairs[dst] = (bits, z3.Extract(bits - 1, 0, ext), z3.Extract(bits, bits, ext) == z3.BitVecVal(1, 1))
                elif op == "usub":
                    ov_pairs[dst] = (bits, av - bv, z3.ULT(av, bv))
                elif op == "sadd":
                    ext = z3.SignExt(1, av) + z3.SignExt(1, bv)
                    res = z3.Extract(bits - 1, 0, ext)
                    ov_pairs[dst] = (bits, res, z3.SignExt(1, res) != ext)
                elif op == "ssub":
                    ext = z3.SignExt(1, av) - z3.SignExt(1, bv)
                    res = z3.Extract(bits - 1, 0, ext)
                    ov_pairs[dst] = (bits, res, z3.SignExt(1, res) != ext)
                continue
            m_ex = _Z3_EX_RE.match(ln)
            if m_ex:
                dst, _b_s, p_ssa, idx_s = m_ex.groups()
                if p_ssa in ov_pairs:
                    bw, rv, ob = ov_pairs[p_ssa]
                    bv_vals[dst] = (bw, rv) if idx_s == "0" else (1, ob)
                continue
    return _ev, extra_constraints


def _eval_block_chain_overapprox_z3(
    pm: ParsedModule,
    block_chain: Sequence[str],
    path_conds: Sequence[Any],
    timeout_ms: int = 1500,
    ignore_phis: bool = False,
) -> bool:
    if any(lbl not in pm.block_map for lbl in block_chain):
        return False
    _ev, extra_constraints = _build_overapprox_ssa_env(pm, block_chain, ignore_phis=ignore_phis)
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    for ec in extra_constraints:
        solver.add(ec)
    for cond in path_conds:
        if isinstance(cond, tuple) and len(cond) == 2 and isinstance(cond[1], bool):
            ce = _ev(cond[0], 1)
            solver.add(ce if cond[1] else z3.Not(ce))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_eq__":
            _, vtok, bits, cval = cond
            solver.add(_ev(vtok, bits) == z3.BitVecVal(cval & ((1 << bits) - 1), bits))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_in__":
            _, vtok, bits, cvals = cond
            ve = _ev(vtok, bits)
            mask = (1 << bits) - 1
            if cvals:
                solver.add(z3.Or(*[ve == z3.BitVecVal(cv & mask, bits) for cv in cvals]))
        elif isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "__switch_ne__":
            _, vtok, bits, cvals = cond
            ve = _ev(vtok, bits)
            for cv in cvals:
                solver.add(ve != z3.BitVecVal(cv & ((1 << bits) - 1), bits))
    return solver.check() == z3.unsat


def _find_cycle_tainted_blocks(pm: ParsedModule) -> Set[str]:
    """
    K03 Soundness Gate: find all CFG blocks that belong to any cycle (SCC of size > 1
    or self-loop) OR are reachable from any cycle.
    Simple (loop-free) path enumeration from `entry` is ONLY exhaustive for blocks
    NOT in this set!
    """
    adj: Dict[str, List[str]] = {b.label: [s for s, _ in _block_successors(b) if s in pm.block_map] for b in pm.blocks}
    index_ctr = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    on_stack: Set[str] = set()
    stack: List[str] = []
    cycle_nodes: Set[str] = set()

    # Iterative Tarjan SCC to avoid recursion depth limits on large CFGs
    for start in adj:
        if start in indices:
            continue
        call_stk: List[Tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_ctr
        index_ctr += 1
        stack.append(start)
        on_stack.add(start)
        while call_stk:
            v, ni = call_stk[-1]
            nbrs = adj[v]
            if ni < len(nbrs):
                call_stk[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index_ctr
                    index_ctr += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stk.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stk.pop()
                if lowlink[v] == indices[v]:
                    scc: List[str] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        scc.append(w)
                        if w == v:
                            break
                    if len(scc) > 1 or (len(scc) == 1 and v in adj[v]):
                        cycle_nodes.update(scc)
                if call_stk:
                    parent = call_stk[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]

    if not cycle_nodes:
        return set()
    # Forward BFS from all cycle nodes: any block reachable from a cycle may see
    # post-iteration loop states not captured by loop-free simple paths!
    tainted = set(cycle_nodes)
    q = deque(cycle_nodes)
    while q:
        cur = q.popleft()
        for w in adj.get(cur, ()):
            if w not in tainted:
                tainted.add(w)
                q.append(w)
    return tainted


def _compute_dominator_chain(pm: ParsedModule, entry_lbl: str) -> Dict[str, List[str]]:
    """Compute iterative CFG dominators strictly over blocks reachable from `entry_lbl`."""
    reachable: Set[str] = set()
    q = deque([entry_lbl])
    while q:
        cur = q.popleft()
        if cur in reachable or cur not in pm.block_map:
            continue
        reachable.add(cur)
        for succ, _ in _block_successors(pm.block_map[cur]):
            if succ not in reachable and succ in pm.block_map:
                q.append(succ)

    lbls = [b.label for b in pm.blocks if b.label in reachable]
    preds: Dict[str, List[str]] = {l: [] for l in lbls}
    for l in lbls:
        for s, _ in _block_successors(pm.block_map[l]):
            if s in preds:
                preds[s].append(l)
    all_set = set(lbls)
    dom: Dict[str, Set[str]] = {l: ({entry_lbl} if l == entry_lbl else set(all_set)) for l in lbls}
    changed = True
    while changed:
        changed = False
        for l in lbls:
            if l == entry_lbl:
                continue
            ps = [p for p in preds[l] if dom[p] != all_set or p == entry_lbl]
            if not ps:
                continue
            new_d = set.intersection(*(dom[p] for p in ps)) | {l}
            if new_d != dom[l]:
                dom[l] = new_d
                changed = True
    # Order each block's dominators from entry -> block (strictly by dominator-set size)
    chains: Dict[str, List[str]] = {}
    for l in lbls:
        dset = dom[l]
        chains[l] = sorted(dset, key=lambda x: len(dom[x]))
    return chains


def prune_unsat_bails_z3(
    ll_text: str,
    func_name: str,
    opt_timeout_s: int = 90,
    z3_timeout_ms: int = 1500,
    total_budget_s: float = 15.0,
) -> Tuple[str, int]:
    """
    Sound Z3-proved dead-bail elimination (DAG-enforced for K03 soundness, O(|IR|) single-pass!):
      1. Per-edge bail pruning: for any conditional branch `br i1 %cond, label %T, label %F`
         targeting a `@__artex_vm_bail` block (including shared `common.ret.sink.split`
         blocks produced by Clang SimplifyCFG!), check whether the single branch edge
         `P -> bail` is proved UNSAT:
           a) First via ONE prebuilt function-wide non-PHI SSA Z3 environment + incremental
              `push/check/pop` (100% sound even inside loops — collapses VMP 3.6+ `alloca`/
              `ptrtoint` VM-stack overflow tautologies in O(1) per edge without O(N*|IR|) blowup!).
           b) Otherwise, if `P not in cycle_tainted` and within `total_budget_s`, across all
              simple CFG paths from `entry` to `P` (max 16) + edge condition `P -> bail`.
         Any proved-UNSAT edge rewrites `br i1 %cond, ...` to `br label %other`.
      2. Whole-bail-block pruning (on acyclic blocks `target_lbl not in cycle_tainted`):
         if EVERY simple path from `entry` to `target_lbl` is UNSAT, replace `target_lbl`
         with `unreachable`.
    """
    if "@__artex_vm_bail(" not in ll_text:
        return ll_text, 0

    deadline = time.monotonic() + max(total_budget_s, 0.5)
    pm = parse_llvm_function(ll_text, func_name, canonicalize_prefix="pr_")
    if not pm.blocks:
        return ll_text, 0
    bail_lbls = [b.label for b in pm.blocks if b.bail_info is not None]
    if not bail_lbls:
        return ll_text, 0
    bail_set = set(bail_lbls)

    cycle_tainted = _find_cycle_tainted_blocks(pm)
    entry_lbl = pm.blocks[0].label
    dom_chains = _compute_dominator_chain(pm, entry_lbl)
    reach_order = [b.label for b in pm.blocks if b.label in dom_chains]

    # Build ONE O(|IR|) function-wide non-PHI SSA environment + incremental Z3 solver!
    fast_ev, fast_extra = _build_overapprox_ssa_env(pm, reach_order, ignore_phis=True)
    fast_solver = z3.Solver()
    cand_edge_cnt = sum(
        1 for blk in pm.blocks
        if blk.label in dom_chains and (m := _BR_COND_RE.match(blk.term)) and ((m.group(2) in bail_set) != (m.group(3) in bail_set))
    )
    per_edge_ms = min(z3_timeout_ms, 250) if cand_edge_cnt > 16 else z3_timeout_ms
    fast_solver.set("timeout", per_edge_ms)
    for ec in fast_extra:
        fast_solver.add(ec)

    # 1. Per-edge UNSAT pruning for conditional branches entering any bail block
    pruned_edges: List[Tuple[str, str, str]] = []  # (src_lbl, dead_bail_lbl, keep_lbl)
    # Only run expensive multi-path simple-DFS when CFG has <= 64 bail edges (avoids
    # O(N^2) path blowup on 935-iteration unrolled loops while keeping 100% soundness!)
    allow_multipath = (cand_edge_cnt <= 64)
    for blk in pm.blocks:
        if blk.label not in dom_chains:
            continue
        if time.monotonic() > deadline:
            break
        m_c = _BR_COND_RE.match(blk.term)
        if not m_c:
            continue
        cond_ssa, t_lbl, f_lbl = m_c.groups()
        t_is_bail = t_lbl in bail_set
        f_is_bail = f_lbl in bail_set
        if t_is_bail == f_is_bail:
            continue
        bail_lbl = t_lbl if t_is_bail else f_lbl
        keep_lbl = f_lbl if t_is_bail else t_lbl
        want_true = True if t_is_bail else False
        edge_cond = (cond_ssa, want_true)

        # (a) O(1) incremental non-PHI SSA check (sound even inside cycles!)
        ce = fast_ev(cond_ssa, 1)
        fast_solver.push()
        fast_solver.add(ce if want_true else z3.Not(ce))
        is_unsat_fast = (fast_solver.check() == z3.unsat)
        fast_solver.pop()
        if is_unsat_fast:
            pruned_edges.append((blk.label, bail_lbl, keep_lbl))
            continue

        # (b) Acyclic simple-path check to `blk.label` + `edge_cond`
        if not allow_multipath or blk.label in cycle_tainted or time.monotonic() > deadline:
            continue
        paths: List[Tuple[List[str], List[Any]]] = []
        too_many = False
        stack: List[Tuple[str, List[str], List[Any]]] = [(entry_lbl, [entry_lbl], [])]
        while stack:
            cur, chain, conds = stack.pop()
            if cur == blk.label:
                paths.append((chain, conds + [edge_cond]))
                if len(paths) > 16:
                    too_many = True
                    break
                continue
            cblk = pm.block_map.get(cur)
            if cblk is None:
                continue
            for succ, econd in _block_successors(cblk):
                if succ not in chain:
                    nc = conds + ([econd] if econd is not None else [])
                    stack.append((succ, chain + [succ], nc))
        if not too_many and paths and all(
            _eval_block_chain_overapprox_z3(pm, ch, cd, timeout_ms=per_edge_ms) for ch, cd in paths
        ):
            pruned_edges.append((blk.label, bail_lbl, keep_lbl))

    # 2. Whole-bail-block pruning (skip edges already queued for removal)
    pruned_edge_pairs = {(s, b) for s, b, _ in pruned_edges}
    dead_bails: Set[str] = set()
    for target_lbl in bail_lbls:
        if target_lbl not in dom_chains:
            dead_bails.add(target_lbl)
            continue
        # If EVERY reachable incoming edge into `target_lbl` was already proved UNSAT in
        # step 1 (even when `target_lbl in cycle_tainted`), mark `target_lbl` dead so no
        # empty `phi` can ever remain on an orphaned bail sink block!
        has_live_in_edge = any(
            (blk.label, target_lbl) not in pruned_edge_pairs
            for blk in pm.blocks
            if blk.label in dom_chains and any(s == target_lbl for s, _ in _block_successors(blk))
        )
        if not has_live_in_edge:
            dead_bails.add(target_lbl)
            continue
        # K03: Refuse simple-path pruning whenever any CFG cycle can reach `target_lbl`!
        if not allow_multipath or target_lbl in cycle_tainted or time.monotonic() > deadline:
            continue
        paths = []
        too_many = False
        stack = [(entry_lbl, [entry_lbl], [])]
        while stack:
            cur, chain, conds = stack.pop()
            if cur == target_lbl:
                paths.append((chain, conds))
                if len(paths) > 16:
                    too_many = True
                    break
                continue
            blk = pm.block_map.get(cur)
            if blk is None:
                continue
            for succ, econd in _block_successors(blk):
                if (cur, succ) in pruned_edge_pairs:
                    continue
                if succ not in chain:
                    nc = conds + ([econd] if econd is not None else [])
                    stack.append((succ, chain + [succ], nc))
        if too_many:
            continue
        if not paths or all(_eval_block_chain_overapprox_z3(pm, ch, cd, timeout_ms=per_edge_ms) for ch, cd in paths):
            dead_bails.add(target_lbl)

    if not pruned_edges and not dead_bails:
        return ll_text, 0

    blocks = [ParsedBlock(b.label, list(b.lines), b.bail_info) for b in pm.blocks]
    bmap = {b.label: b for b in blocks}
    for src_lbl, bail_lbl, keep_lbl in pruned_edges:
        sblk = bmap[src_lbl]
        sblk.lines[-1] = f"  br label %{keep_lbl}"
        if bail_lbl in bmap:
            _prune_phi_incoming(bmap[bail_lbl], src_lbl)
    for dlbl in dead_bails:
        blk = bmap[dlbl]
        old_succs = [s for s, _ in _block_successors(blk)]
        blk.lines = ["  unreachable"]
        for sc in old_succs:
            if sc in bmap:
                _prune_phi_incoming(bmap[sc], dlbl)

    pruned_raw = _emit_parsed_module(
        pm.target_lines, pm.declares, pm.globals_map, func_name, pm.params, blocks
    )
    pruned_count = max(len(dead_bails), len(pruned_edges))
    return run_llvm_opt(pruned_raw, "-O3", timeout_s=opt_timeout_s), pruned_count


def lower_remaining_bails(
    ll_text: str,
    guard_bail_ret: int = -1,
    opt_timeout_s: int = 90,
) -> str:
    """
    Replace any remaining uncovered `call i64 @__artex_vm_bail(...)` markers with
    `add i64 <guard_bail_ret>, 0` and strip the declaration so the resulting IR
    compiles cleanly to a standalone COFF `.obj` with zero unresolved externs.
    """
    if "@__artex_vm_bail" not in ll_text:
        return ll_text
    out: List[str] = []
    for ln in ll_text.splitlines():
        s = ln.strip()
        if s.startswith("declare ") and "@__artex_vm_bail(" in s:
            continue
        m = _BAIL_CALL_RE.match(ln)
        if m:
            lhs = m.group(1)
            if lhs:
                out.append(f"  {lhs} = add i64 {guard_bail_ret}, 0 ; uncovered VM_JCC bail")
            continue
        out.append(ln)
    return run_llvm_opt("\n".join(out) + "\n", "-O3", timeout_s=opt_timeout_s)
