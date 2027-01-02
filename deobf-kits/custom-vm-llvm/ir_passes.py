"""
ir_passes.py — Mergen-Inspired Fixpoint LLVM IR Optimizer + CoBRA / GAMBA / SiMBA Pass.

Part of REartex `deobf-kits/custom-vm-llvm/` devirtualization toolkit.
Combines:
  1. Optional CoBRA (`trailofbits/CoBRA` via `cobra_mba.py`, persistent `--server`
     worker) + optional in-process GAMBA (`ARTEX_GAMBA_SRC`) + built-in SiMBA for
     linear, semilinear, non-linear/polynomial, bitmask-mixed, and multi-variable
     MBA simplification — always guarded by mandatory equivalence proofs (zero unsafe eval).
  2. Mergen-style `fold_concrete_ir_loads` (Python `.ll` equivalent of `GEPLoadPass`)
     folding constant `inttoptr` / `@rodata` loads from concrete PE read-only sections.
  3. Mergen-style fixpoint loop `optimize_ir_fixpoint`:
       loop { clang -O3 -> fold_concrete_ir_loads -> simplify_llvm_ir_mba_gamba }
       until instruction count stabilizes -> final clang -O3.
"""

from __future__ import annotations

import ast
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_Z3_LOCK = threading.RLock()

import z3

from cobra_mba import (
    CobraServer,
    find_cobra_binary,
    get_shared_cobra_server,
    has_cobra,
    shutdown_cobra_servers,
    simplify_mba_cobra_z3,
)
from diff_oracle import CodeImage
from mba_simplify import (
    _BINOP_RE,
    _count_z3_ops,
    _eval_z3_corner,
    _is_symmetric_linear_mba,
    _mask,
    _signed,
    _z3_prove_equiv,
    _z3_to_llvm_ir,
    simplify_linear_mba_z3,
)

# ---------------------------------------------------------------------------
# 1. Optional In-Process GAMBA Loader (Zero Hardcoded Host Paths)
# ---------------------------------------------------------------------------

DEFAULT_GAMBA_SRC = str(Path(__file__).resolve().parent / "third_party" / "GAMBA" / "src")
_GAMBA_SIMPLIFIER_CLS = None
_GAMBA_CHECKED = False


def _load_gamba_cls():
    global _GAMBA_SIMPLIFIER_CLS, _GAMBA_CHECKED
    if _GAMBA_CHECKED:
        return _GAMBA_SIMPLIFIER_CLS
    _GAMBA_CHECKED = True
    gamba_src = os.environ.get("ARTEX_GAMBA_SRC", DEFAULT_GAMBA_SRC)
    if not gamba_src or not os.path.isdir(gamba_src):
        return None
    utils_dir = os.path.join(gamba_src, "utils")
    for p in (utils_dir, gamba_src):
        if p not in sys.path:
            sys.path.append(p)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            import simplify_general as _gamba_sg  # type: ignore
        _GAMBA_SIMPLIFIER_CLS = _gamba_sg.GeneralSimplifier
    except Exception:
        _GAMBA_SIMPLIFIER_CLS = None
    return _GAMBA_SIMPLIFIER_CLS


def has_gamba() -> bool:
    return _load_gamba_cls() is not None


# ---------------------------------------------------------------------------
# 2. Safe AST <-> Z3 <-> GAMBA Conversion (Zero `eval()`)
# ---------------------------------------------------------------------------

def _z3_to_gamba_str(expr: z3.BitVecRef, var_names: Dict[str, str]) -> Optional[str]:
    """Serialize a Z3 BitVec expression into GAMBA input syntax."""
    bits = expr.size()
    if isinstance(expr, z3.BitVecNumRef):
        return str(_signed(expr.as_long(), bits))
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        name = str(expr)
        return var_names.get(name, name)

    kind = expr.decl().kind()
    args = [expr.arg(i) for i in range(expr.num_args())]

    if kind == z3.Z3_OP_BNOT:
        a = _z3_to_gamba_str(args[0], var_names)
        return f"(~{a})" if a is not None else None
    if kind == z3.Z3_OP_BNEG:
        a = _z3_to_gamba_str(args[0], var_names)
        return f"(-{a})" if a is not None else None

    op_map = {
        z3.Z3_OP_BADD: "+",
        z3.Z3_OP_BSUB: "-",
        z3.Z3_OP_BMUL: "*",
        z3.Z3_OP_BXOR: "^",
        z3.Z3_OP_BAND: "&",
        z3.Z3_OP_BOR: "|",
        z3.Z3_OP_BSHL: "<<",
    }
    if kind in op_map:
        sym = op_map[kind]
        parts = []
        for a in args:
            s = _z3_to_gamba_str(a, var_names)
            if s is None:
                return None
            parts.append(s)
        return "(" + f" {sym} ".join(parts) + ")"
    return None


def _gamba_str_to_z3(expr_str: str, env: Dict[str, z3.BitVecRef], bits: int) -> Optional[z3.BitVecRef]:
    """Safely parse a GAMBA output string into a Z3 BitVecRef via Python `ast`."""
    try:
        tree = ast.parse(expr_str, mode="eval")
    except SyntaxError:
        return None

    m = _mask(bits)

    def walk(node: ast.AST) -> Optional[z3.BitVecRef]:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return z3.BitVecVal(node.value & m, bits)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.UnaryOp):
            v = walk(node.operand)
            if v is None:
                return None
            if isinstance(node.op, ast.Invert):
                return ~v
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return v
            return None
        if isinstance(node, ast.BinOp):
            l = walk(node.left)
            r = walk(node.right)
            if l is None or r is None:
                return None
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.BitXor):
                return l ^ r
            if isinstance(node.op, ast.BitAnd):
                return l & r
            if isinstance(node.op, ast.BitOr):
                return l | r
            if isinstance(node.op, ast.LShift):
                if isinstance(r, z3.BitVecNumRef):
                    sh = r.as_long()
                    if 0 <= sh < bits:
                        return l * z3.BitVecVal((1 << sh) & m, bits)
                return l << r
            if isinstance(node.op, ast.Pow):
                if isinstance(r, z3.BitVecNumRef):
                    exp = r.as_long()
                    if exp == 0:
                        return z3.BitVecVal(1, bits)
                    if 1 <= exp <= 8:
                        acc = l
                        for _ in range(exp - 1):
                            acc = acc * l
                        return acc
                return None
        return None

    return walk(tree)


def _verify_equiv_fast(
    lhs: z3.BitVecRef,
    rhs: z3.BitVecRef,
    vars_list: Sequence[z3.BitVecRef],
    timeout_ms: int = 2000,
) -> bool:
    """
    Fast mathematically exact proof for symmetric linear MBA (Fundamental Theorem of
    Linear MBA: agreement on all 2^n Boolean corners {0,1}^n + 4 full-width probes),
    otherwise full-width Z3 `unsat` equivalence proof.
    """
    bits = lhs.size()
    n = len(vars_list)
    if n <= 5 and _is_symmetric_linear_mba(lhs) and _is_symmetric_linear_mba(rhs):
        import itertools
        try:
            for c in itertools.product((0, 1), repeat=n):
                if _eval_z3_corner(lhs, vars_list, c) != _eval_z3_corner(rhs, vars_list, c):
                    return False
            m = _mask(bits)
            probes = [
                tuple((0x123456789ABCDEF0 ^ (i * 0x5555555555555555)) & m for i in range(n)),
                tuple((0xFEDCBA9876543210 + i * 0x13579BDF) & m for i in range(n)),
                tuple((0xAAAAAAAAAAAAAAAA ^ (i * 0x3333333333333333)) & m for i in range(n)),
                tuple((m - i * 7) & m for i in range(n)),
            ]
            if all(_eval_z3_corner(lhs, vars_list, pv) == _eval_z3_corner(rhs, vars_list, pv) for pv in probes):
                return True
        except Exception:
            pass
    return _z3_prove_equiv(lhs, rhs, timeout_ms=timeout_ms)


def _analyze_mba_structure(expr: z3.BitVecRef, visit_cap: int = 256) -> Tuple[int, bool, bool]:
    """
    Fast bounded AST inspection returning `(max_var_occ, has_arith, has_bitwise)`:
      - `max_var_occ`: highest repetition count of any variable in the expanded expression
        (if every variable occurs at most once, no variable-cancellation MBA identity exists!).
      - `has_arith`: contains `+`, `-`, `*`, or unary `-`.
      - `has_bitwise`: contains `^`, `&`, `|`, or `~`.
    """
    var_occ: Dict[str, int] = {}
    has_arith = False
    has_bitwise = False
    visits = 0
    stack: List[z3.ExprRef] = [expr]
    while stack:
        node = stack.pop()
        visits += 1
        if visits > visit_cap:
            # Exceeded visit cap -> large repeated DAG; treat conservatively as repeated
            return max(max(var_occ.values(), default=0), 2), has_arith, has_bitwise
        if isinstance(node, z3.BitVecNumRef):
            continue
        if z3.is_const(node) and node.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            nm = str(node)
            var_occ[nm] = var_occ.get(nm, 0) + 1
            continue
        kind = node.decl().kind()
        if kind in (z3.Z3_OP_BADD, z3.Z3_OP_BSUB, z3.Z3_OP_BMUL, z3.Z3_OP_BNEG):
            has_arith = True
        elif kind in (z3.Z3_OP_BXOR, z3.Z3_OP_BAND, z3.Z3_OP_BOR, z3.Z3_OP_BNOT):
            has_bitwise = True
        for i in range(node.num_args()):
            stack.append(node.arg(i))
    return max(var_occ.values(), default=0), has_arith, has_bitwise


def simplify_mba_gamba_z3(
    expr: z3.BitVecRef,
    vars_list: Optional[Sequence[z3.BitVecRef]] = None,
    timeout_ms: int = 2000,
) -> Tuple[z3.BitVecRef, bool]:
    """
    Simplify linear, non-linear/polynomial, bitmask-mixed, or 3+ variable MBA
    using in-process GAMBA + mandatory Z3 `unsat` equivalence verification,
    falling back to fast SiMBA truth-table projection (`simplify_linear_mba_z3`).

    Guards against GAMBA's exponential `GeneralSimplifier` blowup on non-MBA
    multi-variable expressions (e.g. 5-variable XOR/shift chains where each
    variable occurs only once).
    """
    if vars_list is None:
        vars_list = sorted(
            [v for v in z3.z3util.get_vars(expr) if isinstance(v, z3.BitVecRef)],
            key=lambda v: str(v),
        )
    bits = expr.size()
    orig_ops = _count_z3_ops(expr)
    if len(vars_list) == 0:
        val = z3.simplify(expr)
        if isinstance(val, z3.BitVecNumRef):
            return val, True
        return expr, False

    max_var_occ, has_arith, has_bitwise = _analyze_mba_structure(expr)

    # 0. When every variable appears at most once, no cross-variable MBA cancellation
    #    can occur; run only sub-millisecond Z3 constant/algebraic simplification!
    if max_var_occ < 2:
        try:
            z_simp = z3.simplify(expr)
            if _count_z3_ops(z_simp) < orig_ops and _verify_equiv_fast(
                expr, z_simp, vars_list, timeout_ms=min(timeout_ms, 500)
            ):
                return z_simp, True
        except Exception:
            pass
        return expr, False

    # 1. Fast path for 1..2 var symmetric linear MBA (sub-millisecond)
    if len(vars_list) <= 2:
        s_lin, ok_lin = simplify_linear_mba_z3(expr, vars_list, timeout_ms=min(timeout_ms, 800))
        if ok_lin and _count_z3_ops(s_lin) < orig_ops:
            return s_lin, True

    # 2. Fast C++ CoBRA backend (`trailofbits/CoBRA` persistent `--server`) for
    #    linear, semilinear, bitmask-mixed, polynomial, and multi-variable (up to 16 vars)
    #    MBA — always fail-closed with full-width Z3 / Linear-MBA-Theorem verification!
    cobra_eligible = (
        has_cobra()
        and 1 <= len(vars_list) <= 16
        and orig_ops <= 120
        and (len(vars_list) <= 2 or (has_arith and has_bitwise) or max_var_occ >= 2)
    )
    if cobra_eligible:
        s_cb, ok_cb = simplify_mba_cobra_z3(expr, vars_list, timeout_ms=timeout_ms)
        if ok_cb and _count_z3_ops(s_cb) < orig_ops:
            return s_cb, True

    # 3. Optional in-process GAMBA fallback for genuine MBA (<=4 vars; 5+ vars hits
    #    exponential blowup in GAMBA's GeneralSimplifier `__try_split` / `__simplify_via_substitution`!).
    gamba_cls = _load_gamba_cls()
    gamba_eligible = (
        gamba_cls is not None
        and 1 <= len(vars_list) <= 4
        and orig_ops <= (35 if len(vars_list) == 4 else 50)
        and (len(vars_list) <= 2 or (has_arith and has_bitwise))
    )
    if gamba_eligible:
        # Map arbitrary Z3 var names to clean GAMBA identifiers `v0, v1, ...`
        z3_to_gn: Dict[str, str] = {}
        gn_to_z3: Dict[str, z3.BitVecRef] = {}
        for idx, v in enumerate(vars_list):
            gn = f"v{idx}"
            z3_to_gn[str(v)] = gn
            gn_to_z3[gn] = v
        g_str = _z3_to_gamba_str(expr, z3_to_gn)
        if g_str is not None and len(g_str) <= 500:
            try:
                gs = gamba_cls(bits, False, None)
                res_dict: Dict[int, object] = {}
                gs._simplify(g_str, res_dict)
                if 0 in res_dict:
                    cand_str = res_dict[0].to_string()  # type: ignore[attr-defined]
                    cand_z3 = _gamba_str_to_z3(cand_str, gn_to_z3, bits)
                    if cand_z3 is not None and _count_z3_ops(cand_z3) < orig_ops:
                        if _verify_equiv_fast(expr, cand_z3, vars_list, timeout_ms=timeout_ms):
                            return cand_z3, True
            except BaseException:
                # GAMBA occasionally calls sys.exit() on weird parse edge cases — catch cleanly
                pass

    # 4. Fallback: 3-var linear SiMBA
    if len(vars_list) <= 3:
        s_lin, ok_lin = simplify_linear_mba_z3(expr, vars_list, timeout_ms=timeout_ms)
        if ok_lin and _count_z3_ops(s_lin) < orig_ops:
            return s_lin, True

    return expr, False


# Clean backend-neutral alias
simplify_mba_z3 = simplify_mba_gamba_z3


# ---------------------------------------------------------------------------
# 3. LLVM IR CoBRA + GAMBA + SiMBA Pass (Handles Non-Linear, Bitmasks, `disjoint`)
# ---------------------------------------------------------------------------

def simplify_llvm_ir_mba_gamba(
    ll_text: str,
    timeout_ms: int = 1500,
    max_pass_time_s: float = 5.0,
) -> Tuple[str, int]:
    """
    Scan an LLVM IR module (.ll) basic block by basic block and simplify any
    Z3-proved linear, semilinear, or non-linear MBA integer sub-DAGs (8/16/32/64-bit)
    using CoBRA (when available, up to 8 vars) + optional GAMBA + SiMBA + Z3
    verification with memoization and a hard per-pass wall-clock budget so
    pathological IR can never stall optimization.
    """
    with _Z3_LOCK:
        return _simplify_llvm_ir_mba_gamba_unlocked(
            ll_text, timeout_ms=timeout_ms, max_pass_time_s=max_pass_time_s
        )


simplify_llvm_ir_mba_backends = simplify_llvm_ir_mba_gamba


def _simplify_llvm_ir_mba_gamba_unlocked(
    ll_text: str,
    timeout_ms: int = 1500,
    max_pass_time_s: float = 5.0,
) -> Tuple[str, int]:
    import time as _time
    t_pass_start = _time.monotonic()
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    rewrites = 0
    existing_g = [int(m) for m in re.findall(r"%__gamba_(\d+)", ll_text)]
    tmp_counter = max(existing_g, default=0)
    expr_cache: Dict[Tuple[int, str], Tuple[Optional[z3.BitVecRef], bool]] = {}

    def next_tmp() -> str:
        nonlocal tmp_counter
        tmp_counter += 1
        return f"%__gamba_{tmp_counter}"

    ssa_expr: Dict[str, Tuple[int, z3.BitVecRef, int]] = {}
    ssa_sym: Dict[Tuple[str, int], z3.BitVecRef] = {}
    var_to_ssa: Dict[str, str] = {}

    def operand_to_z3(tok: str, bits: int) -> Optional[Tuple[z3.BitVecRef, int]]:
        tok = tok.strip()
        if tok.startswith("%"):
            if tok in ssa_expr and ssa_expr[tok][0] == bits:
                return ssa_expr[tok][1], ssa_expr[tok][2]
            key = (tok, bits)
            if key not in ssa_sym:
                vname = f"v_{len(ssa_sym)}_{bits}"
                ssa_sym[key] = z3.BitVec(vname, bits)
                var_to_ssa[vname] = tok
            return ssa_sym[key], 0
        try:
            iv = int(tok, 0)
            return z3.BitVecVal(iv & _mask(bits), bits), 0
        except ValueError:
            return None

    for ln in lines:
        stripped = ln.strip()
        if (
            stripped.startswith("define ")
            or stripped == "}"
            or (stripped.endswith(":") and not stripped.startswith(";"))
        ):
            ssa_expr.clear()
            ssa_sym.clear()
            var_to_ssa.clear()
            out_lines.append(ln)
            continue

        m = _BINOP_RE.match(ln)
        if not m:
            out_lines.append(ln)
            continue

        dst, op, bits_s, lhs_s, rhs_s = m.groups()
        bits = int(bits_s)
        if bits not in (8, 16, 32, 64):
            out_lines.append(ln)
            continue

        lhs_pair = operand_to_z3(lhs_s, bits)
        rhs_pair = operand_to_z3(rhs_s, bits)
        if lhs_pair is None or rhs_pair is None:
            out_lines.append(ln)
            continue

        l_z3, l_ops = lhs_pair
        r_z3, r_ops = rhs_pair

        if op == "add":
            expr = l_z3 + r_z3
        elif op == "sub":
            expr = l_z3 - r_z3
        elif op == "mul":
            expr = l_z3 * r_z3
        elif op == "xor":
            expr = l_z3 ^ r_z3
        elif op == "and":
            expr = l_z3 & r_z3
        elif op == "or":
            expr = l_z3 | r_z3
        elif op == "shl":
            if isinstance(r_z3, z3.BitVecNumRef) and r_z3.as_long() < bits:
                expr = l_z3 * z3.BitVecVal((1 << r_z3.as_long()) & _mask(bits), bits)
            else:
                out_lines.append(ln)
                continue
        else:
            out_lines.append(ln)
            continue

        dag_ops = l_ops + r_ops + 1
        free_vars = sorted(
            [v for v in z3.z3util.get_vars(expr) if isinstance(v, z3.BitVecRef)],
            key=lambda v: str(v),
        )

        max_vars_ir = 8 if has_cobra() else 4
        max_ops_ir = 80 if has_cobra() else 50
        if (
            dag_ops >= 2
            and 1 <= len(free_vars) <= max_vars_ir
            and dag_ops <= max_ops_ir
            and (_time.monotonic() - t_pass_start) < max_pass_time_s
        ):
            # Canonical memoization key by normalized variable ordering (v0, v1, ...)
            c_map = {str(v): f"v{idx}" for idx, v in enumerate(free_vars)}
            c_str = _z3_to_gamba_str(expr, c_map)
            c_key = (bits, c_str) if c_str is not None else None
            if c_key is not None and c_key in expr_cache:
                cached_str, ok = expr_cache[c_key]
                if ok and cached_str is not None:
                    rev_env = {f"v{idx}": v for idx, v in enumerate(free_vars)}
                    simp = _gamba_str_to_z3(cached_str, rev_env, bits)
                    if simp is None:
                        ok = False
                else:
                    simp = expr
            else:
                simp, ok = simplify_mba_gamba_z3(expr, free_vars, timeout_ms=timeout_ms)
                if c_key is not None and len(expr_cache) < 2048:
                    simp_norm = _z3_to_gamba_str(simp, c_map) if ok else None
                    expr_cache[c_key] = (simp_norm, bool(ok and simp_norm is not None))
            simp_ops = _count_z3_ops(simp)
            if ok and simp_ops < dag_ops:
                try:
                    emitted: List[str] = []
                    res_ssa = _z3_to_llvm_ir(simp, var_to_ssa, bits, next_tmp, emitted)
                    emitted.append(
                        f"  {dst} = add i{bits} {res_ssa}, 0 ; MBA+Z3 ({dag_ops}->{simp_ops} ops)"
                    )
                    out_lines.extend(emitted)
                    ssa_expr[dst] = (bits, simp, simp_ops)
                    rewrites += 1
                    continue
                except Exception:
                    pass

        ssa_expr[dst] = (bits, expr, dag_ops)
        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", rewrites

# ---------------------------------------------------------------------------
# 3b. Z3-Proved Single-Variable Bitvector `icmp` Simplifier
# ---------------------------------------------------------------------------

_SV_BINOP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr|ashr)"
    r"(?:\s+(?:nuw|nsw|exact|disjoint))*\s+i(8|16|32|64)\s+([^,]+),\s*([^\s;]+)"
)
_SV_CAST_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(zext|sext|trunc)(?:\s+nneg)*\s+i(8|16|32|64)\s+([^\s,;]+)\s+to\s+i(8|16|32|64)\b"
)
_SV_ICMP_RE = re.compile(
    r"^(\s*)(%[A-Za-z0-9_.\-]+)\s*=\s*icmp\s+(eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge)\s+i(8|16|32|64)\s+([^,]+),\s*([^\s;]+)(.*)$"
)


def simplify_single_var_icmp_z3(
    ll_text: str,
    timeout_ms: int = 500,
    max_ir_insns: int = 3000,
) -> Tuple[str, int]:
    """
    100%-sound Z3-proved compiler pass: whenever an `icmp` compares a pure
    single-variable integer bitvector expression (`add/sub/mul/xor/and/or/shl/lshr/ashr`
    plus `zext/sext/trunc` casts) built from ONE SSA leaf `%x` of width W in
    {8, 16, 32, 64} (e.g. VMP/Themida flag-encoding MBA like
    `((-9651 - x) & (23116 - x)) > -1` or `((x + 127) | x) > -1`),
    test whether it is mathematically equivalent (`ForAll x`, negation UNSAT in Z3)
    to a single direct comparison `icmp <pred> iW %x, <K>` (or sub-width `trunc`
    comparison or constant true/false).
    Rewrites ONLY upon strict UNSAT proof, then lets LLVM `-O3` DCE the dead MBA chain.
    """
    if count_ir_instructions(ll_text) > max_ir_insns:
        return ll_text, 0
    with _Z3_LOCK:
        return _simplify_single_var_icmp_z3_unlocked(
            ll_text, timeout_ms=timeout_ms
        )


def _simplify_single_var_icmp_z3_unlocked(
    ll_text: str,
    timeout_ms: int = 500,
) -> Tuple[str, int]:
    try:
        import z3
    except ImportError:
        return ll_text, 0

    def _p_int(tok: str) -> Optional[int]:
        t = tok.strip()
        try:
            return int(t, 0)
        except ValueError:
            return None

    def _z3_cmp(pred: str, a: Any, b: Any) -> Any:
        return {
            "eq": a == b,
            "ne": a != b,
            "ult": z3.ULT(a, b),
            "ule": z3.ULE(a, b),
            "ugt": z3.UGT(a, b),
            "uge": z3.UGE(a, b),
            "slt": a < b,
            "sle": a <= b,
            "sgt": a > b,
            "sge": a >= b,
        }[pred]

    def _fmt_k(val: int, bits: int, pred: str) -> str:
        mask = (1 << bits) - 1
        u = val & mask
        if pred.startswith("s") and u >= (1 << (bits - 1)):
            return str(u - (1 << bits))
        return str(u)

    lines = ll_text.splitlines()
    out_lines: List[str] = []
    rewrites = 0
    existing_sv = [int(m) for m in re.findall(r"%__sv_tr_(\d+)", ll_text)]
    sv_trunc_seq = max(existing_sv, default=0)
    in_fn = False
    # `expr_map[ssa] = (bits, root_ssa, root_bits, z3_expr, depth)`
    expr_map: Dict[str, Tuple[int, str, int, Any, int]] = {}
    root_bvs: Dict[Tuple[str, int], Any] = {}

    def _get_bv_leaf(ssa: str, bits: int) -> Any:
        key = (ssa, bits)
        if key not in root_bvs:
            root_bvs[key] = z3.BitVec(f"sv_{len(root_bvs)}_{bits}", bits)
        return root_bvs[key]

    def _resolve_op(tok: str, bits: int) -> Optional[Tuple[Optional[Tuple[str, int]], Any, int]]:
        t = tok.strip()
        iv = _p_int(t)
        if iv is not None:
            return None, z3.BitVecVal(iv & ((1 << bits) - 1), bits), 0
        if t.startswith("%"):
            if t in expr_map and expr_map[t][0] == bits:
                _b, r_ssa, r_bits, ze, d = expr_map[t]
                return (r_ssa, r_bits), ze, d
            return (t, bits), _get_bv_leaf(t, bits), 0
        return None

    for ln in lines:
        s = ln.strip()
        if s.startswith("define "):
            in_fn = True
            expr_map.clear()
            root_bvs.clear()
            out_lines.append(ln)
            continue
        if in_fn and s == "}":
            in_fn = False
            expr_map.clear()
            root_bvs.clear()
            out_lines.append(ln)
            continue
        if not in_fn:
            out_lines.append(ln)
            continue

        mc = _SV_CAST_RE.match(ln)
        if mc:
            dst, cop, b1_s, src_t, b2_s = mc.groups()
            b1, b2 = int(b1_s), int(b2_s)
            rs = _resolve_op(src_t, b1)
            if rs is not None:
                root_s, zs, ds = rs
                if root_s is not None and ds < 24:
                    if cop == "zext" and b2 > b1:
                        expr_map[dst] = (b2, root_s[0], root_s[1], z3.ZeroExt(b2 - b1, zs), ds + 1)
                    elif cop == "sext" and b2 > b1:
                        expr_map[dst] = (b2, root_s[0], root_s[1], z3.SignExt(b2 - b1, zs), ds + 1)
                    elif cop == "trunc" and b2 < b1:
                        expr_map[dst] = (b2, root_s[0], root_s[1], z3.Extract(b2 - 1, 0, zs), ds + 1)
            out_lines.append(ln)
            continue

        mb = _SV_BINOP_RE.match(ln)
        if mb:
            dst, op, b_s, a_t, b_t = mb.groups()
            bits = int(b_s)
            ra = _resolve_op(a_t, bits)
            rb = _resolve_op(b_t, bits)
            if ra is not None and rb is not None:
                root_a, za, da = ra
                root_b, zb, db = rb
                if op in ("shl", "lshr", "ashr"):
                    # Only exact constant shifts strictly in [0, bits) (zero LLVM poison!)
                    sh_i = _p_int(b_t)
                    if root_a is not None and sh_i is not None and 0 <= sh_i < bits and da < 24:
                        z_sh = z3.BitVecVal(sh_i, bits)
                        zr = (za << z_sh) if op == "shl" else (z3.LShR(za, z_sh) if op == "lshr" else (za >> z_sh))
                        expr_map[dst] = (bits, root_a[0], root_a[1], zr, da + 1)
                else:
                    root_u: Optional[Tuple[str, int]] = None
                    if root_a is not None and root_b is None:
                        root_u = root_a
                    elif root_b is not None and root_a is None:
                        root_u = root_b
                    elif root_a is not None and root_a == root_b:
                        root_u = root_a
                    if root_u is not None and max(da, db) < 24:
                        zr = {
                            "add": za + zb,
                            "sub": za - zb,
                            "mul": za * zb,
                            "xor": za ^ zb,
                            "and": za & zb,
                            "or": za | zb,
                        }[op]
                        expr_map[dst] = (bits, root_u[0], root_u[1], zr, max(da, db) + 1)
            out_lines.append(ln)
            continue

        mi = _SV_ICMP_RE.match(ln)
        if mi:
            indent, dst, pred, b_s, a_t, b_t, tail = mi.groups()
            bits = int(b_s)
            ra = _resolve_op(a_t, bits)
            rb = _resolve_op(b_t, bits)
            if ra is not None and rb is not None:
                root_a, za, da = ra
                root_b, zb, db = rb
                root_u = None
                if root_a is not None and root_b is None:
                    root_u = root_a
                elif root_b is not None and root_a is None:
                    root_u = root_b
                elif root_a is not None and root_a == root_b:
                    root_u = root_a
                if root_u is not None and max(da, db) >= 1:
                    r_ssa, r_bits = root_u
                    x = _get_bv_leaf(r_ssa, r_bits)
                    orig_b = _z3_cmp(pred, za, zb)
                    rmask = (1 << r_bits) - 1
                    slv = z3.Solver()
                    slv.set("timeout", timeout_ms)

                    def _equiv(cand_b: Any) -> bool:
                        slv.push()
                        slv.add(orig_b != cand_b)
                        ok = slv.check() == z3.unsat
                        slv.pop()
                        return ok

                    rewritten: Optional[str] = None
                    if _equiv(z3.BoolVal(True)):
                        rewritten = f"{indent}{dst} = icmp eq i{r_bits} {r_ssa}, {r_ssa}{tail}"
                    elif _equiv(z3.BoolVal(False)):
                        rewritten = f"{indent}{dst} = icmp ne i{r_bits} {r_ssa}, {r_ssa}{tail}"
                    else:
                        # 1. Single-value equality / inequality (`x == k` / `x != k`)
                        slv.push()
                        slv.add(orig_b)
                        if slv.check() == z3.sat:
                            mv = slv.model().eval(x, model_completion=True)
                            if z3.is_bv_value(mv):
                                k_t = mv.as_long() & rmask
                                slv.pop()
                                if _equiv(x == z3.BitVecVal(k_t, r_bits)):
                                    rewritten = f"{indent}{dst} = icmp eq i{r_bits} {r_ssa}, {_fmt_k(k_t, r_bits, 'eq')}{tail}"
                            else:
                                slv.pop()
                        else:
                            slv.pop()

                        if rewritten is None:
                            slv.push()
                            slv.add(z3.Not(orig_b))
                            if slv.check() == z3.sat:
                                mv = slv.model().eval(x, model_completion=True)
                                if z3.is_bv_value(mv):
                                    k_f = mv.as_long() & rmask
                                    slv.pop()
                                    if _equiv(x != z3.BitVecVal(k_f, r_bits)):
                                        rewritten = f"{indent}{dst} = icmp ne i{r_bits} {r_ssa}, {_fmt_k(k_f, r_bits, 'ne')}{tail}"
                                else:
                                    slv.pop()
                            else:
                                slv.pop()

                        # 2. Single-threshold range comparison (`ult/ule/ugt/uge/slt/sle/sgt/sge`)
                        if rewritten is None:
                            slv.push()
                            next_b = z3.substitute(orig_b, (x, x + z3.BitVecVal(1, r_bits)))
                            slv.add(orig_b != next_b)
                            # Ignore wrap-around boundaries 0xFF..FF and 0x7F..FF first
                            max_u = z3.BitVecVal(rmask, r_bits)
                            max_s = z3.BitVecVal((1 << (r_bits - 1)) - 1, r_bits)
                            slv.add(x != max_u, x != max_s)
                            tr_k: Optional[int] = None
                            if slv.check() == z3.sat:
                                mv = slv.model().eval(x, model_completion=True)
                                if z3.is_bv_value(mv):
                                    tr_k = mv.as_long() & rmask
                            slv.pop()
                            if tr_k is not None:
                                cand_ks = (tr_k, (tr_k + 1) & rmask)
                                for ck in cand_ks:
                                    ck_bv = z3.BitVecVal(ck, r_bits)
                                    for cpred in ("ult", "uge", "ule", "ugt", "slt", "sge", "sle", "sgt"):
                                        if _equiv(_z3_cmp(cpred, x, ck_bv)):
                                            rewritten = f"{indent}{dst} = icmp {cpred} i{r_bits} {r_ssa}, {_fmt_k(ck, r_bits, cpred)}{tail}"
                                            break
                                    if rewritten is not None:
                                        break
                        # 3. Sub-width equality / inequality on widened ABI regs
                        #    (e.g. Win64 `uMsg` / `BOOL` `((u32)%x == 0)` inside `i64` MBA!)
                        if rewritten is None and r_bits > 8:
                            for sub_w in (32, 16, 8):
                                if sub_w >= r_bits:
                                    continue
                                sub_m = (1 << sub_w) - 1
                                x_lo = z3.Extract(sub_w - 1, 0, x)
                                slv.push()
                                slv.add(orig_b)
                                if slv.check() == z3.sat:
                                    mv = slv.model().eval(x, model_completion=True)
                                    slv.pop()
                                    if z3.is_bv_value(mv):
                                        ks = mv.as_long() & sub_m
                                        if _equiv(x_lo == z3.BitVecVal(ks, sub_w)):
                                            sv_trunc_seq += 1
                                            tn = f"%__sv_tr_{sv_trunc_seq}"
                                            rewritten = (
                                                f"{indent}{tn} = trunc i{r_bits} {r_ssa} to i{sub_w}\n"
                                                f"{indent}{dst} = icmp eq i{sub_w} {tn}, {_fmt_k(ks, sub_w, 'eq')}{tail}"
                                            )
                                            break
                                else:
                                    slv.pop()
                                slv.push()
                                slv.add(z3.Not(orig_b))
                                if slv.check() == z3.sat:
                                    mv = slv.model().eval(x, model_completion=True)
                                    slv.pop()
                                    if z3.is_bv_value(mv):
                                        ks = mv.as_long() & sub_m
                                        if _equiv(x_lo != z3.BitVecVal(ks, sub_w)):
                                            sv_trunc_seq += 1
                                            tn = f"%__sv_tr_{sv_trunc_seq}"
                                            rewritten = (
                                                f"{indent}{tn} = trunc i{r_bits} {r_ssa} to i{sub_w}\n"
                                                f"{indent}{dst} = icmp ne i{sub_w} {tn}, {_fmt_k(ks, sub_w, 'ne')}{tail}"
                                            )
                                            break
                                else:
                                    slv.pop()
                    if rewritten is not None:
                        out_lines.extend(rewritten.splitlines())
                        rewrites += 1
                        continue

        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", rewrites


def simplify_flag_and_bool_icmp_z3(
    ll_text: str,
    timeout_ms: int = 500,
    max_ir_insns: int = 3000,
) -> Tuple[str, int]:
    """
    100%-sound Z3-proved compiler pass for two-variable x86/VM flag-encoding MBA
    and redundant same-block boolean complements:
      1. Whenever an `icmp` depends on a pure bitvector sub-DAG rooted at 2 operands
         `(x, y)` of width W in {8, 16, 32, 64} (e.g. VMP/Themida synthesized `SF^OF`
         for `icmp slt/sge`, `ZF|(SF^OF)` for `sle/sgt`, or `CF|ZF` for `ule/ugt`),
         fast concrete-sample filtering + strict Z3 UNSAT equivalence proof rewrites
         it directly to `icmp <pred> iW %x, %y`.
      2. Whenever two `icmp`s `(c1, c2)` in the same basic block share a pure bitvector
         sub-DAG (<= 4 roots) and Z3 proves `c2 == c1` or `c2 == !c1` for ALL inputs,
         rewrites `c2` directly to `c1` or `xor i1 c1, true` so LLVM `-O3` collapses
         correlated dual-select VIP dispatches and eliminates impossible bail blocks!
    """
    if count_ir_instructions(ll_text) > max_ir_insns:
        return ll_text, 0
    with _Z3_LOCK:
        return _simplify_flag_and_bool_icmp_z3_unlocked(ll_text, timeout_ms=timeout_ms)


def _simplify_flag_and_bool_icmp_z3_unlocked(
    ll_text: str,
    timeout_ms: int = 500,
) -> Tuple[str, int]:
    try:
        import z3
    except ImportError:
        return ll_text, 0

    def _p_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    def _z3_cmp(pred: str, a: Any, b: Any) -> Any:
        return {
            "eq": a == b, "ne": a != b,
            "ult": z3.ULT(a, b), "ule": z3.ULE(a, b),
            "ugt": z3.UGT(a, b), "uge": z3.UGE(a, b),
            "slt": a < b, "sle": a <= b,
            "sgt": a > b, "sge": a >= b,
        }[pred]

    def _eval_cmp_py(pred: str, av: int, bv: int, bits: int) -> bool:
        m = (1 << bits) - 1
        ua, ub = av & m, bv & m
        if pred == "eq":
            return ua == ub
        if pred == "ne":
            return ua != ub
        if pred == "ult":
            return ua < ub
        if pred == "ule":
            return ua <= ub
        if pred == "ugt":
            return ua > ub
        if pred == "uge":
            return ua >= ub
        sa = ua - (1 << bits) if ua >= (1 << (bits - 1)) else ua
        sb = ub - (1 << bits) if ub >= (1 << (bits - 1)) else ub
        if pred == "slt":
            return sa < sb
        if pred == "sle":
            return sa <= sb
        if pred == "sgt":
            return sa > sb
        return sa >= sb

    # Fixed deterministic probe pairs covering edge cases (0, -1, INT_MIN, INT_MAX, random)
    _PROBES_64 = (
        (0, 0), (0, 1), (1, 0), (-1, 0), (0, -1), (-1, -1),
        (1 << 63, 0), (0, 1 << 63), ((1 << 63) - 1, 1 << 63), (1 << 63, (1 << 63) - 1),
        (0x123456789ABCDEF0, 0x123456789ABCDEF1), (0xFEDCBA9876543210, 0x76543210FEDCBA98),
        (42, -42), (-42, 42), (0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFE), (0x8000000000000001, 0x7FFFFFFFFFFFFFFF),
    )
    _PREDS = ("eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge")

    lines = ll_text.splitlines()
    out_lines: List[str] = []
    rewrites = 0
    in_fn = False
    # Per-function pure IR AST: ssa -> ("binop", op, bits, a_tok, b_tok) | ("cast", cop, b1, src, b2)
    ast_defs: Dict[str, Tuple[Any, ...]] = {}
    # Same-block previously seen `icmp`s for boolean equivalence/negation:
    # list of (dst_ssa, depth, pred, bits, a_tok, b_tok)
    blk_icmps: List[Tuple[str, str, int, str, str]] = []

    def _build_z3_expr(
        tok: str,
        bits: int,
        stop_set: Set[str],
        bv_cache: Dict[Tuple[str, int], Any],
        memo: Dict[Tuple[str, int], Tuple[Any, int, Set[Tuple[str, int]]]],
        max_depth: int = 18,
    ) -> Optional[Tuple[Any, int, Set[Tuple[str, int]]]]:
        t = tok.strip()
        iv = _p_int(t)
        if iv is not None:
            return z3.BitVecVal(iv & ((1 << bits) - 1), bits), 0, set()
        if not t.startswith("%"):
            return None
        ck = (t, bits)
        if ck in memo:
            return memo[ck]
        d = ast_defs.get(t)
        if d is None or t in stop_set or max_depth <= 0:
            if ck not in bv_cache:
                bv_cache[ck] = z3.BitVec(f"v_{len(bv_cache)}_{bits}", bits)
            res = (bv_cache[ck], 0, {ck})
            memo[ck] = res
            return res
        if d[0] == "cast":
            _, cop, b1, src_t, b2 = d
            if b2 != bits:
                if ck not in bv_cache:
                    bv_cache[ck] = z3.BitVec(f"v_{len(bv_cache)}_{bits}", bits)
                res = (bv_cache[ck], 0, {ck})
                memo[ck] = res
                return res
            sub_r = _build_z3_expr(src_t, b1, stop_set, bv_cache, memo, max_depth - 1)
            if sub_r is None:
                return None
            zs, ds, rts = sub_r
            if cop == "zext" and b2 > b1:
                ze = z3.ZeroExt(b2 - b1, zs)
            elif cop == "sext" and b2 > b1:
                ze = z3.SignExt(b2 - b1, zs)
            elif cop == "trunc" and b2 < b1:
                ze = z3.Extract(b2 - 1, 0, zs)
            else:
                return None
            res = (ze, ds + 1, rts)
            memo[ck] = res
            return res
        if d[0] == "binop":
            _, op, b_d, a_t, b_t = d
            if b_d != bits:
                if ck not in bv_cache:
                    bv_cache[ck] = z3.BitVec(f"v_{len(bv_cache)}_{bits}", bits)
                res = (bv_cache[ck], 0, {ck})
                memo[ck] = res
                return res
            if op in ("shl", "lshr", "ashr"):
                sh_i = _p_int(b_t)
                if sh_i is None or not (0 <= sh_i < bits):
                    if ck not in bv_cache:
                        bv_cache[ck] = z3.BitVec(f"v_{len(bv_cache)}_{bits}", bits)
                    res = (bv_cache[ck], 0, {ck})
                    memo[ck] = res
                    return res
                ra = _build_z3_expr(a_t, bits, stop_set, bv_cache, memo, max_depth - 1)
                if ra is None:
                    return None
                za, da, rta = ra
                z_sh = z3.BitVecVal(sh_i, bits)
                ze = (za << z_sh) if op == "shl" else (z3.LShR(za, z_sh) if op == "lshr" else (za >> z_sh))
                res = (ze, da + 1, rta)
                memo[ck] = res
                return res
            ra = _build_z3_expr(a_t, bits, stop_set, bv_cache, memo, max_depth - 1)
            rb = _build_z3_expr(b_t, bits, stop_set, bv_cache, memo, max_depth - 1)
            if ra is None or rb is None:
                return None
            za, da, rta = ra
            zb, db, rtb = rb
            ze = {
                "add": za + zb, "sub": za - zb, "mul": za * zb,
                "xor": za ^ zb, "and": za & zb, "or": za | zb,
            }[op]
            res = (ze, max(da, db) + 1, rta | rtb)
            memo[ck] = res
            return res
        return None

    def _eval_py(tok: str, bits: int, env: Dict[str, int], stop_set: Set[str], depth: int = 18) -> Optional[int]:
        t = tok.strip()
        m = (1 << bits) - 1
        iv = _p_int(t)
        if iv is not None:
            return iv & m
        if t in env:
            return env[t] & m
        d = ast_defs.get(t)
        if d is None or t in stop_set or depth <= 0:
            return None
        if d[0] == "cast":
            _, cop, b1, src_t, b2 = d
            if b2 != bits:
                return None
            sv = _eval_py(src_t, b1, env, stop_set, depth - 1)
            if sv is None:
                return None
            if cop == "zext" and b2 > b1:
                return sv & ((1 << b1) - 1)
            if cop == "sext" and b2 > b1:
                sv &= (1 << b1) - 1
                if sv >= (1 << (b1 - 1)):
                    sv -= (1 << b1)
                return sv & m
            if cop == "trunc" and b2 < b1:
                return sv & m
            return None
        if d[0] == "binop":
            _, op, b_d, a_t, b_t = d
            if b_d != bits:
                return None
            av = _eval_py(a_t, bits, env, stop_set, depth - 1)
            bv = _eval_py(b_t, bits, env, stop_set, depth - 1)
            if av is None or bv is None:
                return None
            if op == "add":
                return (av + bv) & m
            if op == "sub":
                return (av - bv) & m
            if op == "mul":
                return (av * bv) & m
            if op == "xor":
                return (av ^ bv) & m
            if op == "and":
                return (av & bv) & m
            if op == "or":
                return (av | bv) & m
            if op == "shl" and 0 <= bv < bits:
                return (av << bv) & m
            if op == "lshr" and 0 <= bv < bits:
                return (av >> bv) & m
            if op == "ashr" and 0 <= bv < bits:
                sa = av - (1 << bits) if av >= (1 << (bits - 1)) else av
                return (sa >> bv) & m
        return None

    def _collect_cand_2var_frontiers(a_t: str, b_t: str, max_nodes: int = 24) -> List[Tuple[str, str, int]]:
        """Collect promising 2-variable `(x, y, width)` operand pairs appearing in `sub`/`xor` inside the DAG."""
        seen: Set[str] = set()
        q = [t.strip() for t in (a_t, b_t) if t.strip().startswith("%")]
        pairs: List[Tuple[str, str, int]] = []
        pair_seen: Set[Tuple[str, str, int]] = set()
        while q and len(seen) < max_nodes:
            cur = q.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            d = ast_defs.get(cur)
            if d is None:
                continue
            if d[0] == "binop":
                _, op, bd, xa, xb = d
                xa_c, xb_c = xa.strip(), xb.strip()
                if op in ("sub", "xor", "add") and xa_c.startswith("%") and xb_c.startswith("%") and xa_c != xb_c:
                    pk = (xa_c, xb_c, bd)
                    if pk not in pair_seen:
                        pair_seen.add(pk)
                        pairs.append(pk)
                if xa_c.startswith("%"):
                    q.append(xa_c)
                if xb_c.startswith("%"):
                    q.append(xb_c)
            elif d[0] == "cast":
                if d[3].strip().startswith("%"):
                    q.append(d[3].strip())
        return pairs

    for ln in lines:
        s = ln.strip()
        if s.startswith("define "):
            in_fn = True
            ast_defs.clear()
            blk_icmps.clear()
            out_lines.append(ln)
            continue
        if in_fn and s == "}":
            in_fn = False
            ast_defs.clear()
            blk_icmps.clear()
            out_lines.append(ln)
            continue
        if not in_fn:
            out_lines.append(ln)
            continue
        if not s.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", s):
            blk_icmps.clear()
            out_lines.append(ln)
            continue

        mc = _SV_CAST_RE.match(ln)
        if mc:
            dst, cop, b1_s, src_t, b2_s = mc.groups()
            ast_defs[dst] = ("cast", cop, int(b1_s), src_t.strip(), int(b2_s))
            out_lines.append(ln)
            continue

        mb = _SV_BINOP_RE.match(ln)
        if mb:
            dst, op, b_s, a_t, b_t = mb.groups()
            ast_defs[dst] = ("binop", op, int(b_s), a_t.strip(), b_t.strip())
            out_lines.append(ln)
            continue

        mi = _SV_ICMP_RE.match(ln)
        if mi:
            indent, dst, pred, b_s, a_t, b_t, tail = mi.groups()
            bits = int(b_s)
            a_c, b_c = a_t.strip(), b_t.strip()
            rewritten: Optional[str] = None

            # 1. Two-variable x86/VM flag-encoding simplification (e.g. `SF^OF -> icmp slt/sge`)
            #    Only try when `a_c` or `b_c` has non-trivial depth (>= 2 ops) so simple `icmp`s cost 0ms!
            if (a_c in ast_defs) or (b_c in ast_defs):
                frontiers = _collect_cand_2var_frontiers(a_c, b_c)
                # Also add full-root pair if the entire sub-DAG has exactly 2 same-width roots
                bv_c0: Dict[Tuple[str, int], Any] = {}
                mm0: Dict[Tuple[str, int], Tuple[Any, int, Set[Tuple[str, int]]]] = {}
                ra0 = _build_z3_expr(a_c, bits, set(), bv_c0, mm0, max_depth=14)
                rb0 = _build_z3_expr(b_c, bits, set(), bv_c0, mm0, max_depth=14)
                if ra0 is not None and rb0 is not None and max(ra0[1], rb0[1]) >= 2:
                    all_r0 = sorted(ra0[2] | rb0[2])
                    if len(all_r0) == 2 and all_r0[0][1] == all_r0[1][1]:
                        fp = (all_r0[0][0], all_r0[1][0], all_r0[0][1])
                        if fp not in frontiers:
                            frontiers.insert(0, fp)

                for fx, fy, fw in frontiers[:6]:
                    stop_s = {fx, fy}
                    # Fast concrete filter across 16 probe pairs (rejects 99.9% in microseconds!)
                    probe_ok = True
                    orig_bits_vec: List[bool] = []
                    for px, py in _PROBES_64:
                        env = {fx: px, fy: py}
                        ea = _eval_py(a_c, bits, env, stop_s, depth=14)
                        eb = _eval_py(b_c, bits, env, stop_s, depth=14)
                        if ea is None or eb is None:
                            probe_ok = False
                            break
                        orig_bits_vec.append(_eval_cmp_py(pred, ea, eb, bits))
                    if not probe_ok:
                        continue
                    matching_preds = [
                        cp for cp in _PREDS
                        if all(_eval_cmp_py(cp, px, py, fw) == ov for (px, py), ov in zip(_PROBES_64, orig_bits_vec))
                    ]
                    if not matching_preds:
                        continue
                    # Z3 UNSAT proof on `(fx, fy)` stop frontier
                    bv_f: Dict[Tuple[str, int], Any] = {}
                    mm_f: Dict[Tuple[str, int], Tuple[Any, int, Set[Tuple[str, int]]]] = {}
                    raf = _build_z3_expr(a_c, bits, stop_s, bv_f, mm_f, max_depth=14)
                    rbf = _build_z3_expr(b_c, bits, stop_s, bv_f, mm_f, max_depth=14)
                    if raf is None or rbf is None or max(raf[1], rbf[1]) < 2:
                        continue
                    rts_f = raf[2] | rbf[2]
                    if rts_f != {(fx, fw), (fy, fw)}:
                        continue
                    zx = bv_f[(fx, fw)]
                    zy = bv_f[(fy, fw)]
                    orig_z3 = _z3_cmp(pred, raf[0], rbf[0])
                    slv = z3.Solver()
                    slv.set("timeout", timeout_ms)
                    for cp in matching_preds:
                        slv.push()
                        slv.add(orig_z3 != _z3_cmp(cp, zx, zy))
                        is_ok = slv.check() == z3.unsat
                        slv.pop()
                        if is_ok:
                            rewritten = f"{indent}{dst} = icmp {cp} i{fw} {fx}, {fy}{tail} ; z3 2-var flag icmp"
                            break
                    if rewritten is not None:
                        break

            # 2. Same-block boolean equivalence / negation (`c2 == c1` or `c2 == !c1`) over shared sub-DAG
            if rewritten is None and blk_icmps and ((a_c in ast_defs) or (b_c in ast_defs)):
                for prev_dst, prev_pred, prev_bits, prev_a, prev_b in reversed(blk_icmps[-12:]):
                    # Shallow shared-frontier check (depth 4) first, then deeper (depth 12)
                    for lim_d in (4, 12):
                        bv_p: Dict[Tuple[str, int], Any] = {}
                        mm_p: Dict[Tuple[str, int], Tuple[Any, int, Set[Tuple[str, int]]]] = {}
                        r1a = _build_z3_expr(prev_a, prev_bits, set(), bv_p, mm_p, max_depth=lim_d)
                        r1b = _build_z3_expr(prev_b, prev_bits, set(), bv_p, mm_p, max_depth=lim_d)
                        r2a = _build_z3_expr(a_c, bits, set(), bv_p, mm_p, max_depth=lim_d)
                        r2b = _build_z3_expr(b_c, bits, set(), bv_p, mm_p, max_depth=lim_d)
                        if not (r1a and r1b and r2a and r2b):
                            continue
                        rts1 = r1a[2] | r1b[2]
                        rts2 = r2a[2] | r2b[2]
                        if not rts1 or rts1 != rts2 or len(rts1) > 4:
                            continue
                        b1 = _z3_cmp(prev_pred, r1a[0], r1b[0])
                        b2 = _z3_cmp(pred, r2a[0], r2b[0])
                        slv = z3.Solver()
                        slv.set("timeout", min(timeout_ms, 250))
                        slv.push()
                        slv.add(b1 != b2)
                        same_ok = slv.check() == z3.unsat
                        slv.pop()
                        if same_ok:
                            rewritten = f"{indent}{dst} = and i1 {prev_dst}, true{tail} ; z3 equiv bool"
                            break
                        slv.push()
                        slv.add(b1 == b2)
                        neg_ok = slv.check() == z3.unsat
                        slv.pop()
                        if neg_ok:
                            rewritten = f"{indent}{dst} = xor i1 {prev_dst}, true{tail} ; z3 negated bool"
                            break
                    if rewritten is not None:
                        break

            if rewritten is not None:
                out_lines.append(rewritten)
                rewrites += 1
                # Record simplified icmp so later icmps in the same block can reuse it
                m_new = _SV_ICMP_RE.match(rewritten)
                if m_new:
                    blk_icmps.append((m_new.group(2), m_new.group(3), int(m_new.group(4)), m_new.group(5).strip(), m_new.group(6).strip()))
                continue

            blk_icmps.append((dst, pred, bits, a_c, b_c))

        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", rewrites


# ---------------------------------------------------------------------------
# 3c. Byte-Exact Local Stack Load Coalescing Pass (Titan-Inspired, Dominance-Safe)
# ---------------------------------------------------------------------------

def coalesce_local_stack_loads_pass(
    ll_text: str,
    callee_summaries: Optional[Dict[str, "CalleeSummary"]] = None,
    max_ir_insns: int = 4000,
) -> Tuple[str, int]:
    """
    100%-sound byte-provenance local-stack load coalescing pass for escaped `%stack`
    allocas that LLVM SROA cannot promote (e.g. when a different slot of `%stack` is
    passed via `ptrtoint` to a Win32 API).
    Tracks per-byte provenance (`("const", u8)` or `("ssa", ssa_name, src_bits, b_idx)`)
    dominance-safely across CFG blocks (exact intersection at multi-pred joins, full
    clear at loop headers / unknown calls / non-local stores / dynamic local stores).
    Collapses VMP 3.6+ mixed-width flag & return-value idioms:
      - `store i32 %x @ off; store i32 0 @ off+4; load i64 @ off` -> `zext i32 %x to i64`
      - `store i64 %v @ off; store i8 0 @ off; load i64 @ off`    -> `and i64 %v, -256`
      - `store i64 %v @ off; load i32 @ off+4`                    -> `trunc(lshr i64 %v, 32) to i32`
      - `store i32 %lo @ off; store i32 %hi @ off+4; load i64 @ off` -> `zext(%lo) | (zext(%hi) << 32)`
    """
    if count_ir_instructions(ll_text) > max_ir_insns:
        return ll_text, 0

    lines = ll_text.splitlines()
    existing_cl = [int(m) for m in re.findall(r"%__cl_(\d+)", ll_text)]
    tmp_seq = max(existing_cl, default=0)

    def _next_tmp() -> str:
        nonlocal tmp_seq
        tmp_seq += 1
        return f"%__cl_{tmp_seq}"

    summaries_l: Dict[str, Any] = {
        k.lower().lstrip("@"): v for k, v in (callee_summaries or {}).items()
    }

    re_fn_start = re.compile(r"^define\s+.*@([A-Za-z0-9_.\-$]+)\(")
    re_lbl = re.compile(r"^([A-Za-z0-9_.\-]+):\s*(?:;.*)?$")
    re_alloca = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+(?:\[(\d+)\s+x\s+i(\d+)\]|i(\d+)|ptr)(?=[,\s;]|$)"
    )
    re_gep_c = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nsw|nusw))*\s+(i8|i16|i32|i64|\[\d+\s*x\s*i8\]),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?:,\s*i(?:32|64)\s+0)?,\s*i(?:32|64)\s+(-?\d+)(?=[,\s;]|$)"
    )
    re_gep_any = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nsw|nusw))*\s+[^,]+,\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)"
    )
    re_p2i = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*ptrtoint\s+ptr\s+(%[A-Za-z0-9_.\-]+)\s+to\s+i64(?=[,\s;]|$)")
    re_addsub = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub)(?:\s+(?:nuw|nsw))*\s+i64\s+(%[A-Za-z0-9_.\-]+),\s*(-?\d+)(?=[,\s;]|$)"
    )
    re_store = re.compile(
        r"^\s*store\s+i(8|16|32|64)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)"
    )
    re_store_any = re.compile(r"^\s*store\s+(?:volatile\s+)?([^\s,]+)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)")
    re_load = re.compile(
        r"^(\s*)(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+i(8|16|32|64),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?=[,\s;]|$)"
    )
    re_memset = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\([^,]*\s(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),\s*i1\s+false\)"
    )
    re_memcpy = re.compile(
        r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\([^,]*\s(%[A-Za-z0-9_.\-]+),\s*[^,]*\s(%[A-Za-z0-9_.\-]+),\s*i64\s+(\d+),\s*i1\s+false\)"
    )
    re_call = re.compile(
        r"^\s*(?:%[A-Za-z0-9_.\-]+\s*=\s*)?(?:(?:tail|musttail|notail)\s+)?call\s+[^@]*@([A-Za-z0-9_.\-$]+)\(([^)]*)\)"
    )
    re_label_ref = re.compile(r"\blabel\s+%([A-Za-z0-9_.\-]+)")
    re_ssa_tok = re.compile(r"%[A-Za-z0-9_.\-]+")

    def _p_const(tok: str, bits: int) -> Optional[int]:
        t = tok.strip()
        try:
            return int(t, 0) & _mask(bits)
        except ValueError:
            return None

    def _synthesize(
        indent: str,
        dst: str,
        bits: int,
        srcs: Sequence[Tuple[Any, ...]],
    ) -> Optional[List[str]]:
        nb = bits // 8
        if all(x[0] == "const" for x in srcs):
            uval = sum((int(srcs[i][1]) & 0xFF) << (8 * i) for i in range(nb))
            return [f"{indent}{dst} = add i{bits} {_signed(uval, bits)}, 0 ; coalesce const"]

        # Fast-path exact full-width SSA identity
        if (
            srcs[0][0] == "ssa"
            and srcs[0][2] == bits
            and all(
                srcs[i][0] == "ssa"
                and srcs[i][1] == srcs[0][1]
                and srcs[i][2] == bits
                and srcs[i][3] == i
                for i in range(nb)
            )
        ):
            return [f"{indent}{dst} = add i{bits} {srcs[0][1]}, 0 ; coalesce exact"]

        # Group contiguous SSA runs and accumulate constant bytes
        const_acc = 0
        runs: List[Tuple[str, int, int, int, int]] = []  # (ssa, src_bits, s_lo, slen, d_lo)
        i = 0
        while i < nb:
            if srcs[i][0] == "const":
                const_acc |= (int(srcs[i][1]) & 0xFF) << (8 * i)
                i += 1
                continue
            _, ssa_n, s_bits, s_b0 = srcs[i]
            j = i + 1
            while (
                j < nb
                and srcs[j][0] == "ssa"
                and srcs[j][1] == ssa_n
                and srcs[j][2] == s_bits
                and srcs[j][3] == s_b0 + (j - i)
            ):
                j += 1
            runs.append((ssa_n, int(s_bits), int(s_b0), j - i, i))
            i = j

        if not runs:
            return None

        emitted: List[str] = []
        piece_ssas: List[str] = []
        for r_idx, (ssa_n, s_bits, s_lo, slen, d_lo) in enumerate(runs):
            is_sole = (len(runs) == 1 and const_acc == 0)
            # In-place mask fast path: `s_bits == bits` and `s_lo == d_lo` (e.g. `store i64 %v; store i8 0; load i64`)
            if s_bits == bits and s_lo == d_lo:
                if slen * 8 == bits:
                    out_t = dst if is_sole else _next_tmp()
                    emitted.append(f"{indent}{out_t} = add i{bits} {ssa_n}, 0 ; coalesce")
                    piece_ssas.append(out_t)
                else:
                    mask_u = (((1 << (8 * slen)) - 1) << (8 * d_lo)) & _mask(bits)
                    out_t = dst if is_sole else _next_tmp()
                    emitted.append(f"{indent}{out_t} = and i{bits} {ssa_n}, {_signed(mask_u, bits)} ; coalesce mask")
                    piece_ssas.append(out_t)
                continue

            cur = ssa_n
            cur_w = s_bits
            # 1. Shift down if `s_lo > 0`
            if s_lo > 0:
                sh_t = _next_tmp()
                emitted.append(f"{indent}{sh_t} = lshr i{cur_w} {cur}, {8 * s_lo}")
                cur = sh_t
            # 2. Mask to `slen` bytes if higher bits of `cur` could still be non-zero AND won't be truncated away
            need_trunc_to_exact = (cur_w > bits and slen * 8 == bits)
            rem_bytes_above = (cur_w // 8) - s_lo - slen
            if rem_bytes_above > 0 and not need_trunc_to_exact:
                m_t = _next_tmp()
                smask = (1 << (8 * slen)) - 1
                emitted.append(f"{indent}{m_t} = and i{cur_w} {cur}, {smask}")
                cur = m_t
            # 3. Convert width `cur_w` -> `bits`
            if cur_w < bits:
                out_t = dst if (is_sole and d_lo == 0) else _next_tmp()
                emitted.append(f"{indent}{out_t} = zext i{cur_w} {cur} to i{bits}")
                cur = out_t
            elif cur_w > bits:
                out_t = dst if (is_sole and d_lo == 0) else _next_tmp()
                emitted.append(f"{indent}{out_t} = trunc i{cur_w} {cur} to i{bits}")
                cur = out_t
            # 4. Shift into destination lane `d_lo`
            if d_lo > 0:
                out_t = dst if is_sole else _next_tmp()
                emitted.append(f"{indent}{out_t} = shl i{bits} {cur}, {8 * d_lo}")
                cur = out_t
            elif is_sole and cur != dst:
                emitted.append(f"{indent}{dst} = add i{bits} {cur}, 0 ; coalesce")
                cur = dst
            piece_ssas.append(cur)

        if len(piece_ssas) == 1 and const_acc == 0:
            return emitted

        acc = piece_ssas[0]
        terms = list(piece_ssas[1:])
        if const_acc != 0:
            terms.append(str(_signed(const_acc, bits)))
        for ti, term in enumerate(terms):
            out_t = dst if ti == len(terms) - 1 else _next_tmp()
            emitted.append(f"{indent}{out_t} = or i{bits} {acc}, {term} ; coalesce merge")
            acc = out_t
        return emitted

    out_module: List[str] = []
    total_changes = 0
    idx = 0
    n_lines = len(lines)
    while idx < n_lines:
        ln = lines[idx]
        if not re_fn_start.match(ln):
            out_module.append(ln)
            idx += 1
            continue
        # Scan entire function body
        fn_hdr = ln
        idx += 1
        fn_blocks: List[Tuple[str, str, List[str]]] = []
        cur_lbl: Optional[str] = None
        cur_hdr = ""
        cur_body: List[str] = []
        fn_end_ln = "}"
        while idx < n_lines:
            fln = lines[idx]
            if fln.strip() == "}":
                fn_end_ln = fln
                idx += 1
                break
            ml = re_lbl.match(fln)
            if ml:
                if cur_lbl is not None:
                    fn_blocks.append((cur_lbl, cur_hdr, cur_body))
                cur_lbl = ml.group(1)
                cur_hdr = fln
                cur_body = []
            else:
                if cur_lbl is None:
                    cur_lbl = "__entry"
                    cur_hdr = ""
                cur_body.append(fln)
            idx += 1
        if cur_lbl is not None:
            fn_blocks.append((cur_lbl, cur_hdr, cur_body))

        if not fn_blocks:
            out_module.append(fn_hdr)
            out_module.append(fn_end_ln)
            continue

        # Build CFG predecessors + topological order
        blk_order = [b[0] for b in fn_blocks]
        blk_map = {b[0]: b for b in fn_blocks}
        preds: Dict[str, List[str]] = {b[0]: [] for b in fn_blocks}
        succs: Dict[str, List[str]] = {b[0]: [] for b in fn_blocks}
        for blbl, _bh, bls in fn_blocks:
            term_lines = bls[-1:]
            if term_lines and term_lines[0].strip() == "]":
                # multi-line switch
                k = len(bls) - 1
                while k >= 0 and not bls[k].strip().startswith("switch "):
                    k -= 1
                term_lines = bls[max(0, k):]
            seen_s: Set[str] = set()
            for tl in term_lines:
                for tgt in re_label_ref.findall(tl):
                    if tgt in blk_map and tgt not in seen_s:
                        seen_s.add(tgt)
                        succs[blbl].append(tgt)
                        preds[tgt].append(blbl)

        indeg = {b: len(preds[b]) for b in blk_order}
        q = [b for b in blk_order if indeg[b] == 0]
        qh = 0
        visit_order: List[str] = []
        visited_s: Set[str] = set()
        while len(visit_order) < len(blk_order):
            if qh < len(q):
                u = q[qh]
                qh += 1
                if u in visited_s:
                    continue
            else:
                u = next(b for b in blk_order if b not in visited_s)
            visited_s.add(u)
            visit_order.append(u)
            for v in succs[u]:
                indeg[v] -= 1
                if indeg[v] == 0 and v not in visited_s:
                    q.append(v)

        # Function-level SSA pointer provenance (`alloca` / const GEP / `ptrtoint` + const offset)
        local_allocas: Set[str] = set()
        ptr_loc: Dict[str, Tuple[str, int]] = {}
        dyn_ptr_root: Dict[str, str] = {}
        int_loc: Dict[str, Tuple[str, int]] = {}
        blk_out: Dict[str, Tuple[Dict[str, Dict[int, Tuple[Any, ...]]], Set[str]]] = {}
        rewritten_blocks: Dict[str, List[str]] = {}
        entry_lbl = blk_order[0]

        for blbl in visit_order:
            _, _bh, bls = blk_map[blbl]
            bpreds = preds[blbl]
            if blbl == entry_lbl:
                byte_src: Dict[str, Dict[int, Tuple[Any, ...]]] = {}
                escaped: Set[str] = set()
            elif not bpreds:
                byte_src = {}
                escaped = set(local_allocas)
            elif all(p in blk_out for p in bpreds):
                if len(bpreds) == 1:
                    bm0, esc0 = blk_out[bpreds[0]]
                    byte_src = {r: dict(m) for r, m in bm0.items()}
                    escaped = set(esc0)
                else:
                    snaps = [blk_out[p] for p in bpreds]
                    escaped = set()
                    all_r: Set[str] = set()
                    for bm_s, esc_s in snaps:
                        escaped.update(esc_s)
                        all_r.update(bm_s.keys())
                    byte_src = {}
                    for r in all_r:
                        mlist = [bm_s.get(r, {}) for bm_s, _ in snaps]
                        common_k = set(mlist[0].keys())
                        for d_m in mlist[1:]:
                            if not common_k:
                                break
                            common_k.intersection_update(d_m.keys())
                        if common_k:
                            joined = {
                                k: mlist[0][k]
                                for k in common_k
                                if all(d_m[k] == mlist[0][k] for d_m in mlist[1:])
                            }
                            if joined:
                                byte_src[r] = joined
            else:
                # Loop header (unseen back-edge pred) -> conservative clear!
                byte_src = {}
                escaped = set(local_allocas)

            def _inv_rng(r_i: str, o_i: int, n_i: int) -> None:
                bm = byte_src.get(r_i)
                if bm:
                    for k in range(o_i, o_i + n_i):
                        bm.pop(k, None)

            new_bls: List[str] = []
            for bln in bls:
                bs = bln.strip()
                if not bs or bs.startswith(";"):
                    new_bls.append(bln)
                    continue

                ma = re_alloca.match(bln)
                if ma:
                    anm = ma.group(1)
                    local_allocas.add(anm)
                    ptr_loc[anm] = (anm, 0)
                    new_bls.append(bln)
                    continue

                mgc = re_gep_c.match(bln)
                if mgc:
                    gdst, ety, gbase, goff_s = mgc.groups()
                    if gbase in ptr_loc:
                        scale = 1 if ety.startswith("[") else {"i8": 1, "i16": 2, "i32": 4, "i64": 8}[ety]
                        r0, c0 = ptr_loc[gbase]
                        ptr_loc[gdst] = (r0, c0 + int(goff_s) * scale)
                    elif gbase in dyn_ptr_root:
                        dyn_ptr_root[gdst] = dyn_ptr_root[gbase]
                    new_bls.append(bln)
                    continue

                mga = re_gep_any.match(bln)
                if mga:
                    gdst, gbase = mga.groups()
                    if gbase in ptr_loc:
                        dyn_ptr_root[gdst] = ptr_loc[gbase][0]
                    elif gbase in dyn_ptr_root:
                        dyn_ptr_root[gdst] = dyn_ptr_root[gbase]
                    new_bls.append(bln)
                    continue

                mp2i = re_p2i.match(bln)
                if mp2i:
                    idst, psrc = mp2i.groups()
                    if psrc in ptr_loc:
                        int_loc[idst] = ptr_loc[psrc]
                        escaped.add(ptr_loc[psrc][0])
                    elif psrc in dyn_ptr_root:
                        escaped.add(dyn_ptr_root[psrc])
                    new_bls.append(bln)
                    continue

                mas = re_addsub.match(bln)
                if mas:
                    idst, aop, isrc, coff_s = mas.groups()
                    if isrc in int_loc:
                        r0, c0 = int_loc[isrc]
                        ci = int(coff_s)
                        int_loc[idst] = (r0, c0 + ci if aop == "add" else c0 - ci)
                    new_bls.append(bln)
                    continue

                # `llvm.memset`
                mms = re_memset.match(bln)
                if mms:
                    dp, v_s, sz_s = mms.groups()
                    sz = int(sz_s)
                    if dp in ptr_loc and 0 <= sz <= 65536:
                        r0, c0 = ptr_loc[dp]
                        bm = byte_src.setdefault(r0, {})
                        bv = ("const", int(v_s) & 0xFF)
                        for k in range(c0, c0 + sz):
                            bm[k] = bv
                    elif dp in ptr_loc:
                        byte_src.pop(ptr_loc[dp][0], None)
                    elif dp in dyn_ptr_root:
                        byte_src.pop(dyn_ptr_root[dp], None)
                    else:
                        for er in list(escaped):
                            byte_src.pop(er, None)
                    new_bls.append(bln)
                    continue

                # `llvm.memcpy` / `llvm.memmove`
                mmc = re_memcpy.match(bln)
                if mmc:
                    dp, sp, sz_s = mmc.groups()
                    sz = int(sz_s)
                    if dp in ptr_loc and sp in ptr_loc and 0 <= sz <= 65536:
                        dr, do = ptr_loc[dp]
                        sr, so = ptr_loc[sp]
                        sbm = byte_src.get(sr, {})
                        snap = [sbm.get(so + k) for k in range(sz)]
                        dbm = byte_src.setdefault(dr, {})
                        for k, ent in enumerate(snap):
                            if ent is not None:
                                dbm[do + k] = ent
                            else:
                                dbm.pop(do + k, None)
                    elif dp in ptr_loc and 0 <= sz <= 65536:
                        _inv_rng(ptr_loc[dp][0], ptr_loc[dp][1], sz)
                    elif dp in ptr_loc:
                        byte_src.pop(ptr_loc[dp][0], None)
                    elif dp in dyn_ptr_root:
                        byte_src.pop(dyn_ptr_root[dp], None)
                    else:
                        for er in list(escaped):
                            byte_src.pop(er, None)
                    new_bls.append(bln)
                    continue

                # `store`
                if bs.startswith("store "):
                    if "volatile" not in bs and "atomic" not in bs:
                        mst = re_store.match(bln)
                        if mst:
                            b_s, val_t, dp = mst.groups()
                            bits = int(b_s)
                            nb = bits // 8
                            vc = val_t.strip()
                            if dp in ptr_loc:
                                r0, c0 = ptr_loc[dp]
                                bm = byte_src.setdefault(r0, {})
                                cv = _p_const(vc, bits)
                                if cv is not None:
                                    for k in range(nb):
                                        bm[c0 + k] = ("const", (cv >> (8 * k)) & 0xFF)
                                elif vc.startswith("%"):
                                    for k in range(nb):
                                        bm[c0 + k] = ("ssa", vc, bits, k)
                                else:
                                    _inv_rng(r0, c0, nb)
                            elif dp in dyn_ptr_root:
                                byte_src.pop(dyn_ptr_root[dp], None)
                            else:
                                for er in list(escaped):
                                    byte_src.pop(er, None)
                            # If stored value is a local pointer / derived int, mark escaped
                            if vc in ptr_loc:
                                escaped.add(ptr_loc[vc][0])
                            elif vc in dyn_ptr_root:
                                escaped.add(dyn_ptr_root[vc])
                            new_bls.append(bln)
                            continue
                    msa = re_store_any.match(bln)
                    if msa:
                        ty_s, val_t, dp = msa.groups()
                        vc = val_t.strip()
                        if dp in ptr_loc:
                            r0, c0 = ptr_loc[dp]
                            if ty_s == "i128" and vc == "0" and "volatile" not in bs:
                                bm = byte_src.setdefault(r0, {})
                                for k in range(16):
                                    bm[c0 + k] = ("const", 0)
                            elif ty_s == "i128":
                                _inv_rng(r0, c0, 16)
                            elif ty_s == "ptr":
                                _inv_rng(r0, c0, 8)
                            else:
                                byte_src.pop(r0, None)
                        elif dp in dyn_ptr_root:
                            byte_src.pop(dyn_ptr_root[dp], None)
                        else:
                            for er in list(escaped):
                                byte_src.pop(er, None)
                        if vc in ptr_loc:
                            escaped.add(ptr_loc[vc][0])
                        elif vc in dyn_ptr_root:
                            escaped.add(dyn_ptr_root[vc])
                    else:
                        byte_src.clear()
                    new_bls.append(bln)
                    continue

                # `load` (try exact byte coalescing!)
                if " = load " in bs and "volatile" not in bs and "atomic" not in bs:
                    mld = re_load.match(bln)
                    if mld:
                        indent, dst, b_s, sp = mld.groups()
                        bits = int(b_s)
                        nb = bits // 8
                        if sp in ptr_loc:
                            r0, c0 = ptr_loc[sp]
                            bm = byte_src.get(r0)
                            if bm is not None and all((c0 + k) in bm for k in range(nb)):
                                srcs = [bm[c0 + k] for k in range(nb)]
                                repl = _synthesize(indent, dst, bits, srcs)
                                if repl is not None:
                                    new_bls.extend(repl)
                                    total_changes += 1
                                    continue
                    new_bls.append(bln)
                    continue

                # `call` (sound invalidation!)
                if "call " in bs:
                    if (
                        "@__artex_vm_bail(" in bs
                        or "@__artex_keep_scratch(" in bs
                        or "@__artex_ind_jmp(" in bs
                        or any(pfx in bs for pfx in _PURE_INTRINSIC_PREFIXES)
                    ):
                        new_bls.append(bln)
                        continue
                    mc_call = re_call.match(bln)
                    if mc_call:
                        cname_l = mc_call.group(1).lower()
                        raw_args = [
                            p.strip().split()[-1]
                            for p in mc_call.group(2).split(",")
                            if p.strip()
                        ]
                        csum = summaries_l.get(cname_l)
                        if cname_l in _WIN32_STACK_READONLY_APIS:
                            new_bls.append(bln)
                            continue
                        if csum is not None and not getattr(csum, "captures", True):
                            wbs = getattr(csum, "write_bounds", None) or {}
                            if not wbs:
                                new_bls.append(bln)
                                continue
                            exact_ok = True
                            for aidx, bspec in wbs.items():
                                if aidx >= len(raw_args):
                                    continue
                                atok = raw_args[aidx]
                                loc_o = ptr_loc.get(atok) or int_loc.get(atok)
                                if loc_o is not None:
                                    if isinstance(bspec, tuple) and len(bspec) == 2:
                                        _inv_rng(loc_o[0], loc_o[1] + int(bspec[0]), max(0, int(bspec[1]) - int(bspec[0])))
                                    else:
                                        _inv_rng(loc_o[0], loc_o[1], int(bspec))
                                elif atok in dyn_ptr_root:
                                    byte_src.pop(dyn_ptr_root[atok], None)
                                else:
                                    exact_ok = False
                            if exact_ok:
                                new_bls.append(bln)
                                continue
                        elif cname_l in _WIN32_OUT_PTR_APIS:
                            out_map = _WIN32_OUT_PTR_APIS[cname_l]
                            exact_ok = True
                            for aidx, msz in out_map.items():
                                if aidx >= len(raw_args):
                                    continue
                                atok = raw_args[aidx]
                                loc_o = ptr_loc.get(atok) or int_loc.get(atok)
                                if loc_o is not None:
                                    _inv_rng(loc_o[0], loc_o[1], int(msz))
                                elif atok in dyn_ptr_root:
                                    byte_src.pop(dyn_ptr_root[atok], None)
                                else:
                                    exact_ok = False
                            if exact_ok:
                                new_bls.append(bln)
                                continue
                        # Unknown / capturing call: invalidate all escaped allocas + any passed local ptr
                        for tok in re_ssa_tok.findall(mc_call.group(2)):
                            if tok in ptr_loc:
                                escaped.add(ptr_loc[tok][0])
                            elif tok in dyn_ptr_root:
                                escaped.add(dyn_ptr_root[tok])
                            elif tok in int_loc:
                                escaped.add(int_loc[tok][0])
                        for er in list(escaped):
                            byte_src.pop(er, None)
                    else:
                        byte_src.clear()
                    new_bls.append(bln)
                    continue

                new_bls.append(bln)

            blk_out[blbl] = (byte_src, escaped)
            rewritten_blocks[blbl] = new_bls

        out_module.append(fn_hdr)
        for blbl, bhdr, _orig_bls in fn_blocks:
            if bhdr:
                out_module.append(bhdr)
            out_module.extend(rewritten_blocks[blbl])
        out_module.append(fn_end_ln)

    return "\n".join(out_module) + "\n", total_changes


# ---------------------------------------------------------------------------
# 4. Mergen-Style Stack Pointer-Provenance Recovery (`promote_stack_ptrtoint`)
#    & Concrete PE / ROData Load Folding (`fold_concrete_ir_loads`)
# ---------------------------------------------------------------------------

_GEP_STACK_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr\s+(?:inbounds\s+|nuw\s+|nsw\s+|nusw\s+)*i8,\s*ptr\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+([^\s,;]+)"
)
_GEP_ARR_STACK_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*getelementptr\s+(?:inbounds\s+|nuw\s+|nsw\s+|nusw\s+)*\[\d+\s*x\s*i8\],\s*ptr\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+0,\s*i64\s+([^\s,;]+)"
)
_PTRTOINT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*ptrtoint\s+ptr\s+(%[A-Za-z0-9_.\-]+)\s+to\s+i64\b"
)
_ADD_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:add(?:\s+nuw|\s+nsw)*|or\s+disjoint)\s+i64\s+([^,]+),\s*([^\s;]+)"
)
_SUB_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*sub\s+(?:nuw\s+|nsw\s+)*i64\s+([^,]+),\s*([^\s;]+)"
)
_OV_CALL_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+\{\s*i64,\s*i1\s*\}\s*@llvm\.(uadd|sadd|usub|ssub)\.with\.overflow\.i64\(i64\s+([^,]+),\s*i64\s+([^)]+)\)"
)
_EXTRACT_OV0_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*extractvalue\s+\{\s*i64,\s*i1\s*\}\s+(%[A-Za-z0-9_.\-]+),\s*0\b"
)
_AND_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*and\s+i64\s+([^,]+),\s*([^\s;]+)"
)
_INTTOPTR_SSA_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*inttoptr\s+i64\s+(%[A-Za-z0-9_.\-]+)\s+to\s+ptr\b"
)
_INTTOPTR_DEF_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*inttoptr\s+i64\s+(-?\d+)\s+to\s+ptr\b"
)
_LOAD_INLINE_INTTOPTR_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+(?:volatile\s+)?i(8|16|32|64),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)"
)
_LOAD_PTR_SSA_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+(?:volatile\s+)?i(8|16|32|64),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
)
_PARAM_PTR_RE = re.compile(r"ptr(?:\s+[a-z0-9_()]+)*\s+(%(?:stack|vm_scratch)[A-Za-z0-9_.\-]*)")


_INLINE_INTTOPTR_USE_RE = re.compile(r"ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)")


def promote_stack_ptrtoint(
    ll_text: str,
    scratch_va_ranges: Optional[Sequence[Tuple[int, int, str]]] = None,
    scratch_init_map: Optional[Dict[str, bytes]] = None,
) -> Tuple[str, int]:
    """
    Mergen-style `PromotePseudoStackPass` on LLVM IR text:
    recovers pointer provenance across `lea reg, [rsp+off]` / `ptrtoint(%stack)` ->
    `add`/`sub`/`or disjoint`/`and -align`/`@llvm.uadd.with.overflow` -> `inttoptr`
    chains back into direct `getelementptr i8, ptr %stack, i64 <off>` instructions so
    LLVM SROA/GVN/mem2reg can promote stack-allocated VM structs (`VM* rcx`), virtual
    register/stack arrays, and promoted `%vm_scratch_*` buffers completely into SSA!
    When `scratch_va_ranges` (`[(lo, hi, "%vm_scratch_0"), ...]`) is provided, also
    redirects constant `inttoptr (i64 <va> to ptr)` accesses inside promoted VM
    scratch pages (e.g. Themida `.vlizer` write pages) directly onto `%vm_scratch_*`,
    re-materializing `%vm_scratch_*` allocas on demand if an earlier `-O2` pass
    dead-store-eliminated them before their register-indirect addresses folded!
    """
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    promoted = 0
    existing_s = [int(m) for m in re.findall(r"%__stk_(\d+)", ll_text)]
    tmp_id = max(existing_s, default=0)
    s_ranges = list(scratch_va_ranges or ())
    init_blobs = dict(scratch_init_map or {})
    range_by_name = {sname: (lo, hi) for lo, hi, sname in s_ranges}

    def next_tmp() -> str:
        nonlocal tmp_id
        tmp_id += 1
        return f"%__stk_{tmp_id}"

    def match_scratch(va_u64: int) -> Optional[Tuple[str, int]]:
        for lo, hi, sname in s_ranges:
            if lo <= va_u64 < hi:
                return sname, va_u64 - lo
        return None

    # Track ptr SSA values known to be `(base_alloca, const_off, dyn_ssa_terms)`
    ptr_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    alloca_align: Dict[str, int] = {}
    # Track i64 SSA values derived from `ptrtoint` of a stack/scratch alloca
    int_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    # Track `{i64, i1}` overflow-intrinsic results whose lane 0 carries stack provenance
    ov_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    # Track which scratch allocas/params exist (or are newly materialized) in current function
    avail_scratch: Set[str] = set()
    can_materialize_in_fn = False
    fn_entry_idx: Optional[int] = None
    fn_materialized: List[str] = []
    module_needed_globals: Dict[str, bytes] = {}
    existing_globals = set(re.findall(r"^(@[A-Za-z0-9_.\-]+)\s*=", ll_text, flags=re.MULTILINE))
    has_memcpy_decl = "@llvm.memcpy.p0.p0.i64(" in ll_text

    def ensure_scratch_avail(sname: str) -> bool:
        if sname in avail_scratch:
            return True
        if not can_materialize_in_fn or fn_entry_idx is None:
            return False
        lo, hi = range_by_name[sname]
        gname = f"@__vm_scratch_init_{lo:x}"
        blob = init_blobs.get(gname) or init_blobs.get(f"@rodata_{lo:x}")
        if blob is None:
            return False
        avail_scratch.add(sname)
        ptr_origin[sname] = (sname, 0, ())
        fn_materialized.append(sname)
        module_needed_globals[gname] = blob
        return True

    def flush_materialized() -> None:
        nonlocal fn_entry_idx, fn_materialized
        if fn_materialized and fn_entry_idx is not None:
            inject: List[str] = []
            for sname in fn_materialized:
                lo, hi = range_by_name[sname]
                sz = hi - lo
                gname = f"@__vm_scratch_init_{lo:x}"
                inject.append(f"  {sname} = alloca [{sz} x i8], align 16")
                inject.append(
                    f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {sname}, ptr align 16 {gname}, i64 {sz}, i1 false)"
                )
            out_lines[fn_entry_idx + 1 : fn_entry_idx + 1] = inject
        fn_materialized = []
        fn_entry_idx = None

    def _parse_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    for ln in lines:
        s = ln.strip()
        if s.startswith("define "):
            ptr_origin.clear()
            int_origin.clear()
            ov_origin.clear()
            avail_scratch.clear()
            fn_materialized = []
            fn_entry_idx = None
            has_param_scratch = False
            for pm in _PARAM_PTR_RE.finditer(ln):
                pname = pm.group(1)
                ptr_origin[pname] = (pname, 0, ())
                if pname.startswith("%vm_scratch"):
                    avail_scratch.add(pname)
                    has_param_scratch = True
            # Only materialize local allocas in top-level owner function (not chunk helpers taking %vm_scratch params)
            can_materialize_in_fn = (not has_param_scratch) and ("%st_regs" not in ln)
            out_lines.append(ln)
            continue
        if s == "}":
            flush_materialized()
            ptr_origin.clear()
            alloca_align.clear()
            int_origin.clear()
            ov_origin.clear()
            avail_scratch.clear()
            can_materialize_in_fn = False
            out_lines.append(ln)
            continue
        if fn_entry_idx is None and s.endswith(":") and not s.startswith(";"):
            fn_entry_idx = len(out_lines)
            out_lines.append(ln)
            continue

        if " = alloca " in ln:
            lhs = s.split("=", 1)[0].strip()
            if lhs.startswith("%stack") or lhs.startswith("%vm_scratch"):
                ptr_origin[lhs] = (lhs, 0, ())
                m_al = re.search(r",\s*align\s+(\d+)", s)
                alloca_align[lhs] = int(m_al.group(1)) if m_al else 1
                if lhs.startswith("%vm_scratch"):
                    avail_scratch.add(lhs)
            out_lines.append(ln)
            continue

        # Redirect constant `%p = inttoptr i64 <const_va> to ptr` inside promoted scratch ranges
        if s_ranges:
            m_cdef = _INTTOPTR_DEF_RE.match(ln)
            if m_cdef:
                dst = m_cdef.group(1)
                cva = int(m_cdef.group(2)) & 0xFFFFFFFFFFFFFFFF
                ms = match_scratch(cva)
                if ms is not None and ensure_scratch_avail(ms[0]):
                    sname, soff = ms
                    out_lines.append(f"  {dst} = getelementptr i8, ptr {sname}, i64 {soff} ; promoted scratch va 0x{cva:x}")
                    ptr_origin[dst] = (sname, soff, ())
                    promoted += 1
                    continue
            if "inttoptr (" in ln and not s.startswith(";"):
                replaced = False
                def _repl_inline(m: re.Match) -> str:
                    nonlocal promoted, replaced
                    cva = int(m.group(1)) & 0xFFFFFFFFFFFFFFFF
                    ms = match_scratch(cva)
                    if ms is not None and ensure_scratch_avail(ms[0]):
                        sname, soff = ms
                        gt = next_tmp()
                        out_lines.append(f"  {gt} = getelementptr i8, ptr {sname}, i64 {soff} ; promoted inline scratch va 0x{cva:x}")
                        promoted += 1
                        replaced = True
                        return f"ptr {gt}"
                    return m.group(0)
                new_ln = _INLINE_INTTOPTR_USE_RE.sub(_repl_inline, ln)
                if replaced:
                    out_lines.append(new_ln)
                    continue

        m_gep = _GEP_STACK_RE.match(ln) or _GEP_ARR_STACK_RE.match(ln)
        if m_gep:
            dst, base_p, off_tok = m_gep.groups()
            if base_p in ptr_origin:
                root, c0, dyns = ptr_origin[base_p]
                ci = _parse_int(off_tok)
                if ci is not None:
                    ptr_origin[dst] = (root, c0 + ci, dyns)
                else:
                    ptr_origin[dst] = (root, c0, dyns + (off_tok.strip(),))
            out_lines.append(ln)
            continue

        m_p2i = _PTRTOINT_RE.match(ln)
        if m_p2i:
            dst, src_p = m_p2i.groups()
            if src_p in ptr_origin:
                int_origin[dst] = ptr_origin[src_p]
            out_lines.append(ln)
            continue

        m_add = _ADD_I64_RE.match(ln)
        if m_add:
            dst, a_tok, b_tok = m_add.groups()
            a_tok, b_tok = a_tok.strip(), b_tok.strip()
            if a_tok in int_origin and b_tok not in int_origin:
                root, c0, dyns = int_origin[a_tok]
                ci = _parse_int(b_tok)
                if ci is not None:
                    int_origin[dst] = (root, c0 + ci, dyns)
                else:
                    int_origin[dst] = (root, c0, dyns + (b_tok,))
            elif b_tok in int_origin and a_tok not in int_origin:
                root, c0, dyns = int_origin[b_tok]
                ci = _parse_int(a_tok)
                if ci is not None:
                    int_origin[dst] = (root, c0 + ci, dyns)
                else:
                    int_origin[dst] = (root, c0, dyns + (a_tok,))
            out_lines.append(ln)
            continue

        m_sub = _SUB_I64_RE.match(ln)
        if m_sub:
            dst, a_tok, b_tok = m_sub.groups()
            a_tok, b_tok = a_tok.strip(), b_tok.strip()
            if a_tok in int_origin and b_tok not in int_origin:
                root, c0, dyns = int_origin[a_tok]
                ci = _parse_int(b_tok)
                if ci is not None:
                    int_origin[dst] = (root, c0 - ci, dyns)
            elif a_tok in int_origin and b_tok in int_origin:
                ra, ca, da = int_origin[a_tok]
                rb, cb, db = int_origin[b_tok]
                if ra == rb and da == db:
                    out_lines.append(f"  {dst} = add i64 {ca - cb}, 0 ; folded stack ptr diff")
                    promoted += 1
                    continue
            out_lines.append(ln)
            continue

        # Handle overflow-intrinsic add/sub on stack pointers (`@llvm.uadd/usub.with.overflow.i64`)
        m_ov = _OV_CALL_I64_RE.match(ln)
        if m_ov:
            dst, op, a_tok, b_tok = m_ov.groups()
            a_tok, b_tok = a_tok.strip(), b_tok.strip()
            is_add = op in ("uadd", "sadd")
            if a_tok in int_origin and b_tok not in int_origin:
                root, c0, dyns = int_origin[a_tok]
                ci = _parse_int(b_tok)
                if ci is not None:
                    ov_origin[dst] = (root, c0 + ci if is_add else c0 - ci, dyns)
                elif is_add:
                    ov_origin[dst] = (root, c0, dyns + (b_tok,))
            elif is_add and b_tok in int_origin and a_tok not in int_origin:
                root, c0, dyns = int_origin[b_tok]
                ci = _parse_int(a_tok)
                if ci is not None:
                    ov_origin[dst] = (root, c0 + ci, dyns)
                else:
                    ov_origin[dst] = (root, c0, dyns + (a_tok,))
            out_lines.append(ln)
            continue

        m_ex0 = _EXTRACT_OV0_I64_RE.match(ln)
        if m_ex0:
            dst, pair_ssa = m_ex0.groups()
            if pair_ssa in ov_origin:
                int_origin[dst] = ov_origin[pair_ssa]
            out_lines.append(ln)
            continue

        # Handle stack-alignment masks like `and rsp, -16` (exact because %stack is align 64!)
        m_and = _AND_I64_RE.match(ln)
        if m_and:
            dst, a_tok, b_tok = m_and.groups()
            a_tok, b_tok = a_tok.strip(), b_tok.strip()
            src_tok, mask_tok = (a_tok, b_tok) if a_tok in int_origin else ((b_tok, a_tok) if b_tok in int_origin else ("", ""))
            if src_tok:
                root, c0, dyns = int_origin[src_tok]
                mi = _parse_int(mask_tok)
                if mi is not None and not dyns:
                    u_mask = mi & 0xFFFFFFFFFFFFFFFF
                    cleared = (~u_mask) & 0xFFFFFFFFFFFFFFFF
                    # Exact for ANY mask whose cleared bits lie strictly below proven power-of-2 alignment
                    # (e.g. `-16`, `-64`, AND non-contiguous masks like `-48` on align-64 allocas!)
                    avail_al = alloca_align.get(root, 64 if root.startswith("%stack") else 16)
                    if cleared < avail_al and (avail_al & (avail_al - 1)) == 0:
                        aligned_c0 = c0 & _signed(u_mask, 64)
                        int_origin[dst] = (root, aligned_c0, ())
                        out_lines.append(ln)
                        continue
            out_lines.append(ln)
            continue

        m_i2p = _INTTOPTR_SSA_RE.match(ln)
        if m_i2p:
            dst, src_i = m_i2p.groups()
            if src_i in int_origin:
                root, c0, dyns = int_origin[src_i]
                # Reconstruct exact byte offset on `root` alloca!
                if not dyns:
                    off_val = str(c0)
                else:
                    cur = dyns[0]
                    for dt in dyns[1:]:
                        nt = next_tmp()
                        out_lines.append(f"  {nt} = add i64 {cur}, {dt}")
                        cur = nt
                    if c0 != 0:
                        nt = next_tmp()
                        out_lines.append(f"  {nt} = add i64 {cur}, {c0}")
                        cur = nt
                    off_val = cur
                out_lines.append(f"  {dst} = getelementptr i8, ptr {root}, i64 {off_val} ; promoted stack ptr")
                ptr_origin[dst] = (root, c0, dyns)
                promoted += 1
                continue

        out_lines.append(ln)

    if module_needed_globals:
        extra_top: List[str] = []
        if not has_memcpy_decl:
            extra_top.append(
                "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)"
            )
        for gname, blob in sorted(module_needed_globals.items()):
            if gname not in existing_globals:
                esc = "".join(f"\\{b:02X}" for b in blob)
                extra_top.append(f'{gname} = private unnamed_addr constant [{len(blob)} x i8] c"{esc}", align 16')
        if extra_top:
            # Insert right after target triple/datalayout header lines
            ins_at = 0
            for idx, l in enumerate(out_lines):
                st = l.strip()
                if st.startswith((";", "source_filename", "target ")) or not st:
                    ins_at = idx + 1
                else:
                    break
            out_lines[ins_at:ins_at] = extra_top + [""]

    return "\n".join(out_lines) + "\n", promoted


def _read_ro_int(
    image: Optional[CodeImage],
    va: int,
    bits: int,
    extra_ro_ranges: Sequence[Tuple[int, int]],
    extra_mem_blobs: Sequence[Tuple[int, bytes]] = (),
) -> Optional[int]:
    nbytes = bits // 8
    fmt = {8: "<b", 16: "<h", 32: "<i", 64: "<q"}[bits]
    for bbase, bdata in extra_mem_blobs:
        if bbase <= va and va + nbytes <= bbase + len(bdata):
            return struct.unpack_from(fmt, bdata, va - bbase)[0]
    if image is None:
        return None
    in_ro = any(lo <= va and va + nbytes <= hi for lo, hi in image.ro_ranges)
    if not in_ro:
        in_ro = any(lo <= va and va + nbytes <= hi for lo, hi in extra_ro_ranges)
    if not in_ro:
        return None
    for base, data in image.segments:
        if base <= va and va + nbytes <= base + len(data):
            off = va - base
            return struct.unpack_from(fmt, data, off)[0]
    return None


_ZEXT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*zext\s+(?:nneg\s+)?i(\d+)\s+(%[A-Za-z0-9_.\-]+)\s+to\s+i(\d+)\b"
)
_SEXT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*sext\s+i(\d+)\s+(%[A-Za-z0-9_.\-]+)\s+to\s+i(\d+)\b"
)
_TRUNC_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*trunc\s+(?:nuw\s+|nsw\s+)*i(\d+)\s+(%[A-Za-z0-9_.\-]+)\s+to\s+i(\d+)\b"
)
_BIT_BINOP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr|ashr)(?:\s+(?:nuw|nsw|exact|disjoint))*\s+i(8|16|32|64)\s+([^,]+),\s*([^\s;]+)"
)


def fold_concrete_ir_loads(
    ll_text: str,
    image: Optional[CodeImage],
    extra_ro_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    extra_mem_blobs: Optional[Sequence[Tuple[int, bytes]]] = None,
) -> Tuple[str, int]:
    """
    Mergen-style `GEPLoadPass` operating directly on LLVM IR text:
    whenever `clang -O2/-O3` (or intra-pass constant propagation across integer ops)
    resolves an address to a constant VA inside a concrete read-only PE/bytecode
    section or immutable synthetic blob (e.g. TEB/PEB), replace the load with the
    exact integer constant.
    """
    if image is None and not extra_mem_blobs:
        return ll_text, 0

    ro_extra = list(extra_ro_ranges or ())
    blobs = list(extra_mem_blobs or ())
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    ptr_consts: Dict[str, int] = {}
    int_consts: Dict[str, Tuple[int, int]] = {}  # ssa -> (val_unsigned, bits)
    folds = 0

    def eval_int(tok: str, bits: int = 64) -> Optional[int]:
        tok = tok.strip()
        if tok in int_consts:
            return int_consts[tok][0] & _mask(bits)
        try:
            return int(tok, 0) & _mask(bits)
        except ValueError:
            return None

    for ln in lines:
        stripped = ln.strip()
        if stripped.startswith("define ") or stripped == "}":
            ptr_consts.clear()
            int_consts.clear()
            out_lines.append(ln)
            continue

        m_def = _INTTOPTR_DEF_RE.match(ln)
        if m_def:
            ptr_consts[m_def.group(1)] = int(m_def.group(2)) & 0xFFFFFFFFFFFFFFFF
            out_lines.append(ln)
            continue

        m_i2p = _INTTOPTR_SSA_RE.match(ln)
        if m_i2p:
            dst, src = m_i2p.groups()
            cv = eval_int(src, 64)
            if cv is not None:
                ptr_consts[dst] = cv
            out_lines.append(ln)
            continue

        m_zx = _ZEXT_RE.match(ln)
        if m_zx:
            dst, b1, src, b2 = m_zx.groups()
            if src in int_consts:
                v = int_consts[src][0] & _mask(int(b1))
                int_consts[dst] = (v, int(b2))
            out_lines.append(ln)
            continue

        m_sx = _SEXT_RE.match(ln)
        if m_sx:
            dst, b1, src, b2 = m_sx.groups()
            if src in int_consts:
                sv = _signed(int_consts[src][0], int(b1))
                int_consts[dst] = (sv & _mask(int(b2)), int(b2))
            out_lines.append(ln)
            continue

        m_tr = _TRUNC_RE.match(ln)
        if m_tr:
            dst, _b1, src, b2 = m_tr.groups()
            if src in int_consts:
                int_consts[dst] = (int_consts[src][0] & _mask(int(b2)), int(b2))
            out_lines.append(ln)
            continue

        m_bin = _BIT_BINOP_RE.match(ln)
        if m_bin:
            dst, op, bits_s, a_t, b_t = m_bin.groups()
            bits = int(bits_s)
            av, bv = eval_int(a_t, bits), eval_int(b_t, bits)
            if av is not None and bv is not None:
                m = _mask(bits)
                res: Optional[int] = None
                if op == "add":
                    res = (av + bv) & m
                elif op == "sub":
                    res = (av - bv) & m
                elif op == "mul":
                    res = (av * bv) & m
                elif op == "xor":
                    res = (av ^ bv) & m
                elif op == "and":
                    res = (av & bv) & m
                elif op == "or":
                    res = (av | bv) & m
                elif op == "shl" and bv < bits:
                    res = (av << bv) & m
                elif op == "lshr" and bv < bits:
                    res = (av >> bv) & m
                elif op == "ashr" and bv < bits:
                    res = (_signed(av, bits) >> bv) & m
                if res is not None:
                    int_consts[dst] = (res, bits)
            out_lines.append(ln)
            continue

        m_inl = _LOAD_INLINE_INTTOPTR_RE.match(ln)
        if m_inl:
            dst, bits_s, va_s = m_inl.groups()
            bits = int(bits_s)
            va = int(va_s) & 0xFFFFFFFFFFFFFFFF
            val = _read_ro_int(image, va, bits, ro_extra, blobs)
            if val is not None:
                out_lines.append(f"  {dst} = add i{bits} {val}, 0 ; folded concrete load @ 0x{va:x}")
                int_consts[dst] = (val & _mask(bits), bits)
                folds += 1
                continue

        m_ssa = _LOAD_PTR_SSA_RE.match(ln)
        if m_ssa:
            dst, bits_s, ptr_ssa = m_ssa.groups()
            if ptr_ssa in ptr_consts:
                bits = int(bits_s)
                va = ptr_consts[ptr_ssa]
                val = _read_ro_int(image, va, bits, ro_extra, blobs)
                if val is not None:
                    out_lines.append(f"  {dst} = add i{bits} {val}, 0 ; folded concrete load @ 0x{va:x}")
                    int_consts[dst] = (val & _mask(bits), bits)
                    folds += 1
                    continue

        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", folds


_STORE_RE = re.compile(
    r"^\s*store\s+(?:volatile\s+)?i(8|16|32|64|128)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
)
_MEMSET_CALL_RE = re.compile(
    r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.memset\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i8\s+(-?\d+),\s*i64\s+(\d+),"
)
_MEMCPY_INIT_RE = re.compile(
    r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*ptr(?:\s+[a-z0-9_()]+)*\s+(@[A-Za-z0-9_.\-]+),\s*i64\s+(\d+),"
)
_MEMCPY_LOCAL_RE = re.compile(
    r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+(\d+),"
)
_MEMCPY_ANY_DST_RE = re.compile(
    r"^\s*(?:tail\s+)?call\s+void\s+@llvm\.(?:memcpy|memmove)\.p0\.p0\.i64\(ptr(?:\s+[a-z0-9_()]+)*\s+(%[A-Za-z0-9_.\-]+),\s*ptr[^,]*,\s*i64\s+([^,\s]+),"
)
# Win32 / NTDLL APIs that NEVER write to caller `%stack` memory (safe to preserve
# local stack `byte_mem` / `ptr_slot_mem` / `ssa_slot_mem` across calls).
_WIN32_STACK_READONLY_APIS: Set[str] = {
    "getcurrentprocess", "getcurrentprocessid", "getcurrentthread", "getcurrentthreadid",
    "getlasterror", "setlasterror", "closehandle", "createtoolhelp32snapshot",
    "openprocess", "getfileattributesw", "getfileattributesa", "copyfilew", "copyfilea",
    "messageboxw", "messageboxa", "rtlallocateheap", "heapalloc", "rtlfreeheap", "heapfree",
    "flssetvalue", "flsgetvalue", "tlssetvalue", "tlsgetvalue",
    "rtlacquiresrwlockexclusive", "rtlreleasesrwlockexclusive",
    "rtlentercriticalsection", "rtlleavecriticalsection",
    "sethandleinformation", "waitforsingleobject", "findclose",
    "gettickcount", "gettickcount64", "sleep", "virtualalloc", "virtualfree",
    "getstdhandle",
}
# Win32 APIs that write ONLY to bounded caller out-pointer arguments:
#   api_lower -> {arg_idx: max_bytes_written}
_WIN32_OUT_PTR_APIS: Dict[str, Dict[int, int]] = {
    "getsystemtimeasfiletime": {0: 8},
    "openprocesstoken": {2: 8},
    "lookupprivilegevaluew": {2: 8},
    "lookupprivilegevaluea": {2: 8},
    "adjusttokenprivileges": {4: 256, 5: 4},
    "createpipe": {0: 8, 1: 8},
    "createprocessa": {9: 24},
    "createprocessw": {9: 24},
    "process32firstw": {1: 568},
    "process32nextw": {1: 568},
    "process32first": {1: 304},
    "process32next": {1: 304},
    "k32enumprocessmodules": {1: 8192, 3: 4},
    "enumprocessmodules": {1: 8192, 3: 4},
    "getmodulefilenamew": {1: 1024},
    "getmodulefilenamea": {1: 520},
    "gettemppathw": {1: 1024},
    "gettemppatha": {1: 520},
    "findfirstfilew": {1: 600},
    "findfirstfilea": {1: 320},
    "findnextfilew": {1: 600},
    "findnextfilea": {1: 320},
    "readfile": {1: 4096, 3: 4},
    "writefile": {3: 4},
    "readconsolea": {1: 4096, 3: 4},
    "readconsolew": {1: 4096, 3: 4},
    "writeconsolea": {3: 4},
    "writeconsolew": {3: 4},
    "widechartomultibyte": {4: 4096},
    "multibytetowidechar": {4: 4096},
    "getenvironmentvariablew": {1: 2048},
    "getenvironmentvariablea": {1: 1024},
    "queryperformancecounter": {0: 8},
    "getexitcodeprocess": {1: 4},
    "virtualprotect": {3: 4},
    "systemfunction036": {0: 1024},
}
_PURE_INTRINSIC_PREFIXES = (
    "@llvm.uadd.", "@llvm.sadd.", "@llvm.usub.", "@llvm.ssub.",
    "@llvm.smul.", "@llvm.umul.", "@llvm.ctpop.", "@llvm.bswap.",
    "@llvm.fshl.", "@llvm.fshr.", "@llvm.cttz.", "@llvm.ctlz.",
    "@llvm.bitreverse.", "@llvm.abs.", "@llvm.smin.", "@llvm.smax.",
    "@llvm.umin.", "@llvm.umax.",
)
# Sound Win32 / NTDLL non-capturing API arity & caller-memory read bounds:
@dataclass(frozen=True)
class CalleeSummary:
    """
    Agent-supplied or auto-probed memory-access summary for an internal `.text`
    callee (e.g. static CRT `memset`/`memcpy`/`memmove` or a C++ helper like
    `std::wstring::assign`). Enables sound DSE, stack compaction, and cleanliness
    diagnostics without assuming every unknown `sub_xxxxxx` escapes `%stack`.
    """
    arity: int = 4
    read_bounds: Dict[int, int] = field(default_factory=dict)
    write_bounds: Dict[int, int] = field(default_factory=dict)
    captures: bool = True
    size_arg_for_read: Dict[int, int] = field(default_factory=dict)
    size_arg_for_write: Dict[int, int] = field(default_factory=dict)
    crt_kind: str = ""  # "", "memset", "memcpy", "memmove"
    returns_value: bool = True


def _normalize_callee_summaries(
    callee_summaries: Optional[Dict[str, CalleeSummary]],
) -> Dict[str, CalleeSummary]:
    if not callee_summaries:
        return {}
    return {k.lower().lstrip("@"): v for k, v in callee_summaries.items()}


#   api_lower -> (num_args_read, {arg_idx: max_bytes_read_from_arg_ptr})
# Out-only pointers (e.g. GetSystemTimeAsFileTime, OpenProcessToken TokenHandle,
# GetTempPathW lpBuffer, GetModuleFileNameW lpFilename) do NOT read caller stack
# before writing, so they map to {} or omit that arg from `read_bounds`!
_WIN32_NONCAPTURING_APIS: Dict[str, Tuple[int, Dict[int, int]]] = {
    "getcurrentprocess": (0, {}),
    "getcurrentprocessid": (0, {}),
    "getcurrentthread": (0, {}),
    "getcurrentthreadid": (0, {}),
    "getlasterror": (0, {}),
    "setlasterror": (1, {}),
    "closehandle": (1, {}),
    "getsystemtimeasfiletime": (1, {}),  # out-only LPFILETIME (8B)
    "openprocesstoken": (3, {}),         # arg2 is out-only PHANDLE (8B)
    "lookupprivilegevaluew": (3, {0: 520, 1: 520}),  # arg2 out-only PLUID
    "lookupprivilegevaluea": (3, {0: 260, 1: 260}),
    "adjusttokenprivileges": (6, {2: 128}),  # arg2 in PTOKEN_PRIVILEGES
    "createtoolhelp32snapshot": (2, {}),
    "process32firstw": (2, {1: 4}),      # reads dwSize (4B at +0); fills rest as out
    "process32nextw": (2, {1: 4}),
    "process32first": (2, {1: 4}),
    "process32next": (2, {1: 4}),
    "openprocess": (3, {}),
    "k32enumprocessmodules": (4, {}),    # arg1/arg3 out-only
    "enumprocessmodules": (4, {}),
    "getmodulefilenamew": (3, {}),       # arg1 out-only WCHAR[nSize]
    "getmodulefilenamea": (3, {}),
    "gettemppathw": (2, {}),             # arg1 out-only WCHAR[nBufLen]
    "gettemppatha": (2, {}),
    "getfileattributesw": (1, {0: 520}),
    "getfileattributesa": (1, {0: 260}),
    "copyfilew": (3, {0: 520, 1: 520}),
    "copyfilea": (3, {0: 260, 1: 260}),
    "messageboxw": (4, {1: 1024, 2: 520}),
    "messageboxa": (4, {1: 1024, 2: 260}),
    "rtlallocateheap": (3, {}),
    "heapalloc": (3, {}),
    "rtlfreeheap": (3, {}),
    "heapfree": (3, {}),
    "flssetvalue": (2, {}),
    "flsgetvalue": (1, {}),
    "tlssetvalue": (2, {}),
    "tlsgetvalue": (1, {}),
    "rtlacquiresrwlockexclusive": (1, {0: 8}),
    "rtlreleasesrwlockexclusive": (1, {0: 8}),
    "rtlentercriticalsection": (1, {0: 40}),
    "rtlleavecriticalsection": (1, {0: 40}),
    "createpipe": (4, {2: 24}),          # arg0/arg1 out PHANDLE, arg2 in LPSECURITY_ATTRIBUTES
    "sethandleinformation": (3, {}),
    "systemfunction036": (2, {}),        # RtlGenRandom(out buf, len)
    "widechartomultibyte": (8, {2: 2048}),
    "multibytetowidechar": (6, {2: 2048}),
    "queryperformancecounter": (1, {}),  # out-only LARGE_INTEGER
    "gettickcount": (0, {}),
    "gettickcount64": (0, {}),
    "sleep": (1, {}),
    "virtualalloc": (4, {}),
    "virtualfree": (3, {}),
    "virtualprotect": (4, {}),           # arg3 out-only PDWORD
    "findfirstfilew": (2, {0: 520}),     # arg1 out-only LPWIN32_FIND_DATAW
    "findfirstfilea": (2, {0: 260}),
    "findnextfilew": (2, {}),            # arg1 out-only LPWIN32_FIND_DATAW
    "findnextfilea": (2, {}),
    "findclose": (1, {}),
    "createprocessa": (10, {0: 260, 1: 1024, 2: 24, 3: 24, 6: 1024, 7: 260, 8: 104}),
    "createprocessw": (10, {0: 520, 1: 2048, 2: 24, 3: 24, 6: 2048, 7: 520, 8: 104}),
    "readfile": (5, {4: 32}),
    "writefile": (5, {1: 4096, 4: 32}),
    "waitforsingleobject": (2, {}),
    "getexitcodeprocess": (2, {}),
    "getstdhandle": (1, {}),
    "getenvironmentvariablew": (3, {0: 260}),
    "getenvironmentvariablea": (3, {0: 260}),
    "callwindowprocw": (5, {}),
    "callwindowproca": (5, {}),
    "ntdlldefwindowproc_w": (4, {}),
    "ntdlldefwindowproc_a": (4, {}),
    "defwindowprocw": (4, {}),
    "defwindowproca": (4, {}),
    "createdirectoryw": (2, {0: 520, 1: 24}),
    "createdirectorya": (2, {0: 260, 1: 24}),
    "terminateprocess": (2, {}),
    "zwqueryinformationprocess": (5, {}),
    "ntqueryinformationprocess": (5, {}),
    "k32getmodulebasenamew": (4, {}),
    "k32getmodulebasenamea": (4, {}),
    "getmodulebasenamew": (4, {}),
    "getmodulebasenamea": (4, {}),
    "getmodulehandlew": (1, {0: 520}),
    "getmodulehandlea": (1, {0: 260}),
    "getprocaddress": (2, {1: 260}),
    "openclipboard": (1, {}),
    "closeclipboard": (0, {}),
    "getclipboarddata": (1, {}),
    "getkeystate": (1, {}),
    "getasynckeystate": (1, {}),
    "deviceiocontrol": (8, {2: 4096}),
    "regopenkeyexw": (5, {1: 520}),
    "regopenkeyexa": (5, {1: 260}),
    "regqueryvalueexw": (6, {1: 520}),
    "regqueryvalueexa": (6, {1: 260}),
    "regsetvalueexw": (6, {1: 520, 4: 4096}),
    "regsetvalueexa": (6, {1: 260, 4: 4096}),
    "regclosekey": (1, {}),
}
_EXT_CALL_PARSE_RE = re.compile(
    r"^\s*(?:%[A-Za-z0-9_.\-]+\s*=\s*)?(?:(?:tail|musttail)\s+)?call\s+[^\s@]+(?:\s+[a-z0-9_()]+)*\s+@([A-Za-z0-9_.\-]+)\(([^)]*)\)"
)


def forward_const_alloca_loads(
    ll_text: str,
    scratch_init_map: Optional[Dict[str, bytes]] = None,
) -> Tuple[str, int]:
    """
    Sound per-basic-block byte-level store-to-load forwarder for `%stack` and
    `%vm_scratch_*` allocas.
    Overcomes two classic LLVM limitations on giant devirtualized VM traces:
      1. Overlapping unaligned sub-word virtual stack writes/reads (e.g. VMP3
         `store i64` at `stack+7118` followed by `load i32` at `stack+7124`),
         which LLVM SROA/GVN fail to forward cleanly.
      2. Giant basic blocks exceeding LLVM's MemoryDependence scan limits.
    Strictly sound: symbolic stores invalidate exact written bytes; dynamic-offset
    stores invalidate their root alloca; unknown pointer stores or non-intrinsic
    calls invalidate all tracked allocas; every label/function boundary resets state.
    """
    init_blobs = dict(scratch_init_map or {})
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    forwards = 0

    ptr_loc: Dict[str, Tuple[str, Optional[int]]] = {}
    byte_mem: Dict[str, Dict[int, int]] = {}
    int_consts: Dict[str, Tuple[int, int]] = {}

    def _parse_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    def _eval_int(tok: str, bits: int) -> Optional[int]:
        tok = tok.strip()
        if tok in int_consts:
            return int_consts[tok][0] & _mask(bits)
        iv = _parse_int(tok)
        return (iv & _mask(bits)) if iv is not None else None

    for ln in lines:
        s = ln.strip()
        if s.startswith("define ") or s == "}":
            ptr_loc.clear()
            byte_mem.clear()
            int_consts.clear()
            out_lines.append(ln)
            continue
        if s.endswith(":") and not s.startswith(";"):
            byte_mem.clear()
            int_consts.clear()
            out_lines.append(ln)
            continue

        if " = alloca " in ln:
            lhs = s.split("=", 1)[0].strip()
            if lhs.startswith("%stack") or lhs.startswith("%vm_scratch"):
                ptr_loc[lhs] = (lhs, 0)
                byte_mem[lhs] = {}
            out_lines.append(ln)
            continue

        m_gep = _GEP_STACK_RE.match(ln) or _GEP_ARR_STACK_RE.match(ln)
        if m_gep:
            dst, base_p, off_tok = m_gep.groups()
            if base_p in ptr_loc:
                root, c0 = ptr_loc[base_p]
                ci = _eval_int(off_tok, 64)
                if c0 is not None and ci is not None:
                    ptr_loc[dst] = (root, c0 + _signed(ci, 64))
                else:
                    ptr_loc[dst] = (root, None)
            out_lines.append(ln)
            continue

        m_ms = _MEMSET_CALL_RE.match(ln)
        if m_ms:
            dst_p, val_s, sz_s = m_ms.groups()
            if dst_p in ptr_loc:
                root, off = ptr_loc[dst_p]
                sz = int(sz_s)
                if off is not None and 0 <= sz <= 65536:
                    bval = int(val_s) & 0xFF
                    bm = byte_mem.setdefault(root, {})
                    for i in range(sz):
                        bm[off + i] = bval
                else:
                    byte_mem[root] = {}
            else:
                byte_mem.clear()
            out_lines.append(ln)
            continue

        m_mc = _MEMCPY_INIT_RE.match(ln)
        if m_mc:
            dst_p, src_g, sz_s = m_mc.groups()
            if dst_p in ptr_loc:
                root, off = ptr_loc[dst_p]
                sz = int(sz_s)
                blob = init_blobs.get(src_g)
                if off is not None and blob is not None and len(blob) >= sz:
                    bm = byte_mem.setdefault(root, {})
                    for i in range(sz):
                        bm[off + i] = blob[i]
                else:
                    byte_mem[root] = {}
            else:
                byte_mem.clear()
            out_lines.append(ln)
            continue

        m_mcl = _MEMCPY_LOCAL_RE.match(ln)
        if m_mcl:
            dst_p, src_p, sz_s = m_mcl.groups()
            sz = int(sz_s)
            if dst_p in ptr_loc and src_p in ptr_loc and 0 <= sz <= 65536:
                d_root, d_off = ptr_loc[dst_p]
                s_root, s_off = ptr_loc[src_p]
                if d_off is not None and s_off is not None:
                    s_bm = byte_mem.get(s_root, {})
                    snap = [s_bm.get(s_off + i) for i in range(sz)]
                    d_bm = byte_mem.setdefault(d_root, {})
                    for i, bval in enumerate(snap):
                        if bval is not None:
                            d_bm[d_off + i] = bval
                        else:
                            d_bm.pop(d_off + i, None)
                else:
                    byte_mem[d_root] = {}
            else:
                byte_mem.clear()
            out_lines.append(ln)
            continue

        if "call " in s and not s.startswith(";"):
            if not any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES):
                byte_mem.clear()
            out_lines.append(ln)
            continue

        m_st = _STORE_RE.match(ln)
        if m_st:
            bits_s, val_tok, dst_p = m_st.groups()
            bits = int(bits_s)
            nbytes = bits // 8
            if dst_p in ptr_loc:
                root, off = ptr_loc[dst_p]
                if off is not None:
                    bm = byte_mem.setdefault(root, {})
                    cv = _eval_int(val_tok, bits)
                    if cv is not None:
                        for i in range(nbytes):
                            bm[off + i] = (cv >> (8 * i)) & 0xFF
                    else:
                        for i in range(nbytes):
                            bm.pop(off + i, None)
                else:
                    byte_mem[root] = {}
            else:
                byte_mem.clear()
            out_lines.append(ln)
            continue
        if s.startswith("store "):
            byte_mem.clear()
            out_lines.append(ln)
            continue

        m_ld = _LOAD_PTR_SSA_RE.match(ln)
        if m_ld:
            dst, bits_s, src_p = m_ld.groups()
            if src_p in ptr_loc:
                root, off = ptr_loc[src_p]
                if off is not None:
                    bits = int(bits_s)
                    nbytes = bits // 8
                    bm = byte_mem.get(root)
                    if bm is not None and all((off + i) in bm for i in range(nbytes)):
                        uval = 0
                        for i in range(nbytes):
                            uval |= bm[off + i] << (8 * i)
                        sval = _signed(uval, bits)
                        out_lines.append(
                            f"  {dst} = add i{bits} {sval}, 0 ; forwarded const alloca ({root}+{off})"
                        )
                        int_consts[dst] = (uval, bits)
                        forwards += 1
                        continue
            out_lines.append(ln)
            continue

        m_zx = _ZEXT_RE.match(ln)
        if m_zx:
            dst, b1, src, b2 = m_zx.groups()
            if src in int_consts:
                int_consts[dst] = (int_consts[src][0] & _mask(int(b1)), int(b2))
            out_lines.append(ln)
            continue
        m_sx = _SEXT_RE.match(ln)
        if m_sx:
            dst, b1, src, b2 = m_sx.groups()
            if src in int_consts:
                int_consts[dst] = (_signed(int_consts[src][0], int(b1)) & _mask(int(b2)), int(b2))
            out_lines.append(ln)
            continue
        m_tr = _TRUNC_RE.match(ln)
        if m_tr:
            dst, _b1, src, b2 = m_tr.groups()
            if src in int_consts:
                int_consts[dst] = (int_consts[src][0] & _mask(int(b2)), int(b2))
            out_lines.append(ln)
            continue
        m_bin = _BIT_BINOP_RE.match(ln)
        if m_bin:
            dst, op, bits_s, a_t, b_t = m_bin.groups()
            bits = int(bits_s)
            av, bv = _eval_int(a_t, bits), _eval_int(b_t, bits)
            if av is not None and bv is not None:
                m = _mask(bits)
                res: Optional[int] = None
                if op == "add":
                    res = (av + bv) & m
                elif op == "sub":
                    res = (av - bv) & m
                elif op == "mul":
                    res = (av * bv) & m
                elif op == "xor":
                    res = (av ^ bv) & m
                elif op == "and":
                    res = (av & bv) & m
                elif op == "or":
                    res = (av | bv) & m
                elif op == "shl" and bv < bits:
                    res = (av << bv) & m
                elif op == "lshr" and bv < bits:
                    res = (av >> bv) & m
                elif op == "ashr" and bv < bits:
                    res = (_signed(av, bits) >> bv) & m
                if res is not None:
                    int_consts[dst] = (res, bits)
            out_lines.append(ln)
            continue

        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", forwards


_SELECT_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*i(8|16|32|64)\s+([^,]+),\s*i\3\s+([^\s,;]+)"
)
_SELECT_PTR_SSA_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)(?:\s*,.*|\s*;.*)?$"
)
_SELECT_PTR_I2P_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)(?:\s*,.*|\s*;.*)?$"
)
_PHI_ANY_RE = re.compile(r"^\s*%[A-Za-z0-9_.\-]+\s*=\s*phi\b")
_PHI_PTR_I64_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*phi\s+(ptr|i64)\s+(.+)$"
)
_PHI_PAIR_RE = re.compile(r"\[\s*([^,\]]+?)\s*,\s*%([A-Za-z0-9_.\-]+)\s*\]")


def _pow2_delta_align(root_align: int, deltas: Sequence[int]) -> int:
    """Largest power-of-two alignment preserved by `root + d` across all `d` in `deltas`."""
    g = max(1, root_align)
    for d in deltas:
        if d != 0:
            g = math.gcd(g, abs(d))
    return (g & -g) if g > 0 else 1


def _ssa_reaching_inttoptr(fn_blocks: Sequence[Tuple[str, Optional[str], List[str]]]) -> Set[str]:
    """Return SSA names in `fn_blocks` that transitively flow into an `inttoptr i64 %x to ptr`."""
    seeds: List[str] = []
    def_deps: Dict[str, List[str]] = {}
    ssa_re = re.compile(r"%[A-Za-z0-9_.\-]+")
    for _blbl, _bhdr, bls in fn_blocks:
        for ln in bls:
            s = ln.strip()
            if not s or s.startswith(";"):
                continue
            m_i2p = _INTTOPTR_SSA_RE.match(ln)
            if m_i2p:
                seeds.append(m_i2p.group(2))
                continue
            if " = " in s:
                lhs, rhs = s.split(" = ", 1)
                lhs = lhs.strip()
                if lhs.startswith("%") and "%" in rhs:
                    if rhs.startswith((
                        "add ", "sub ", "or ", "and ", "xor ", "phi ", "select ",
                        "extractvalue ", "call ", "tail call ", "load ",
                    )):
                        def_deps[lhs] = ssa_re.findall(rhs)
    if not seeds:
        return set()
    seen: Set[str] = set(seeds)
    q = list(seeds)
    head = 0
    while head < len(q):
        cur = q[head]
        head += 1
        for dep in def_deps.get(cur, ()):
            if dep not in seen:
                seen.add(dep)
                q.append(dep)
    return seen
_ICMP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*icmp\s+(?:samesign\s+)?(eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge)\s+i(8|16|32|64)\s+([^,]+),\s*([^\s;]+)"
)
_INTR_UNARY_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+(?:range\([^)]*\)\s+)?i(8|16|32|64)\s+@llvm\.(bswap|ctpop)\.i\2\(i\2\s+([^)]+)\)"
)
_INTR_MINMAX_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+i(8|16|32|64)\s+@llvm\.(umax|umin|smax|smin)\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)
_INTR_FSH_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+i(8|16|32|64)\s+@llvm\.(fshl|fshr)\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)
_OV_CALL_ANY_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:tail\s+)?call\s+\{\s*i(8|16|32|64),\s*i1\s*\}\s*@llvm\.(uadd|sadd|usub|ssub)\.with\.overflow\.i\2\(i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
)
_EXTRACT_OV_ANY_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*extractvalue\s+\{\s*i(8|16|32|64),\s*i1\s*\}\s+(%[A-Za-z0-9_.\-]+),\s*(0|1)\b"
)


def _collect_non_deref_callees(lines: Sequence[str]) -> Set[str]:
    """Collect declared callees marked `memory(none)` or `memory(inaccessiblemem:...)` inline OR via `attributes #N`."""
    attr_non_deref: Set[str] = set()
    for ln in lines:
        s = ln.strip()
        if s.startswith("attributes #"):
            m_a = re.match(r"^attributes\s+(#\d+)\s*=\s*\{([^}]*)\}", s)
            if m_a and ("memory(none)" in m_a.group(2) or "memory(inaccessiblemem:" in m_a.group(2)):
                attr_non_deref.add(m_a.group(1))
    out: Set[str] = set()
    for ln in lines:
        s = ln.strip()
        if not s.startswith("declare "):
            continue
        is_nd = ("memory(none)" in s or "memory(inaccessiblemem:" in s) or any(
            re.search(rf"(?:^|\s){re.escape(aid)}(?:\s|$)", s) for aid in attr_non_deref
        )
        if is_nd:
            m_dn = re.search(r"@([A-Za-z0-9_.\-]+)\(", s)
            if m_dn:
                out.add(m_dn.group(1).lower())
    return out


def unified_vm_propagate_pass(
    ll_text: str,
    image: Optional[CodeImage] = None,
    extra_ro_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    extra_mem_blobs: Optional[Sequence[Tuple[int, bytes]]] = None,
    scratch_va_ranges: Optional[Sequence[Tuple[int, int, str]]] = None,
    scratch_init_map: Optional[Dict[str, bytes]] = None,
    fold_small_ro: bool = True,
) -> Tuple[str, int]:
    """
    Single-pass unified VM devirtualization propagator combining:
      1. Stack/scratch pointer provenance (`ptrtoint(%stack)` -> `add/sub/or/and/uadd.with.overflow` -> `inttoptr`)
      2. Register-indirect & inline scratch VA promotion (`inttoptr(va in scratch)` -> `gep %vm_scratch_k`)
      3. Sound per-basic-block byte-level `%stack` & `%vm_scratch_*` store-to-load forwarding
      4. Concrete PE / unwritten-RWX / synthetic TEB-PEB RO-load folding
      5. Intra-pass integer constant propagation (`add/sub/mul/xor/and/or/shifts/zext/sext/trunc/icmp/select/umax/bswap/fshl/overflow`)

    Because all 5 operate synchronously in ONE linear scan, multi-hundred-iteration
    unrolled VM loops (such as Themida's 400-entry `.vlizer` decryption loop and VMP3's
    800-handler bytecode dispatch stream) collapse in milliseconds with ~2-3 Clang calls
    instead of hundreds of sequential fixpoint rounds!
    """
    ro_extra = list(extra_ro_ranges or ())
    blobs = list(extra_mem_blobs or ())
    s_ranges = list(scratch_va_ranges or ())
    init_blobs = dict(scratch_init_map or {})
    range_by_name = {sname: (lo, hi) for lo, hi, sname in s_ranges}

    lines = ll_text.splitlines()
    final_out_lines: List[str] = []
    out_lines: List[str] = final_out_lines
    changes = 0
    existing_s = [
        int(m)
        for m in re.findall(r"%__(?:stk|sphi_d|sphi_base|ssel_d|ssel_base)_(\d+)", ll_text)
    ]
    tmp_id = max(existing_s, default=0)
    _ssa_tok_re = re.compile(r"%[A-Za-z0-9_.\-]+")
    _any_store_re = re.compile(
        r"^\s*store\s+(?:volatile\s+)?(i\d+|ptr|<[^>]+>)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
    )

    def next_tmp(prefix: str = "%__stk_") -> str:
        nonlocal tmp_id
        tmp_id += 1
        return f"{prefix}{tmp_id}"

    def match_scratch(va_u64: int) -> Optional[Tuple[str, int]]:
        for lo, hi, sname in s_ranges:
            if lo <= va_u64 < hi:
                return sname, va_u64 - lo
        return None

    # Pointer provenance for `%stack` / `%vm_scratch_*`: ssa -> (root, const_off, dyn_terms)
    ptr_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    int_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    ov_ptr_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    # Signed-negated affine provenance (`val == -root + c0`, zero dyn terms) for MBA stack
    # arithmetic such as VMP 3.5.0's `~((~rsp) + N)` and `-9 - ((~rsp) + N)` (F1B).
    neg_int_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    ov_neg_ptr_origin: Dict[str, Tuple[str, int, Tuple[str, ...]]] = {}
    # Concrete external addresses: ptr_ssa -> va_u64
    ptr_consts: Dict[str, int] = {}
    # Concrete integers: ssa -> (unsigned_val, bits)  (bits == 1 for i1 booleans!)
    int_consts: Dict[str, Tuple[int, int]] = {}
    # Mathematically exact small value sets (2..4 unsigned values) from bitmask ops
    # like VMP3's `or %x, -9` ({-9, -1}) or `and %x, 8` ({0, 8}): ssa -> (bits, tuple(uvals))
    small_vals: Dict[str, Tuple[int, Tuple[int, ...]]] = {}
    # Dynamic GEP with small-value-set offset on tracked alloca:
    # ptr_ssa -> (root, off_ssa, tuple(byte_offs), tuple(raw_signed_vals))
    ptr_small_offs: Dict[str, Tuple[str, str, Tuple[int, ...], Tuple[int, ...]]] = {}
    # `inttoptr` of a 2..4-way constant-set RO address (e.g. `select` between two bytecode VAs):
    # ptr_ssa -> (va_ssa, tuple(ro_vas))
    ptr_small_ro: Dict[str, Tuple[str, Tuple[int, ...]]] = {}
    # Concrete overflow-intrinsic pairs: pair_ssa -> (res_u, bits, ov_bit)
    ov_consts: Dict[str, Tuple[int, int, int]] = {}
    # Per-alloca byte-level concrete memory: root -> {byte_off: byte_val}
    byte_mem: Dict[str, Dict[int, int]] = {}
    # Per-alloca 8-byte spilled stack/scratch pointer provenance: root -> {byte_off: (orig_root, c0, dyns)}
    ptr_slot_mem: Dict[str, Dict[int, Tuple[str, int, Tuple[str, ...]]]] = {}
    # Per-alloca 8-byte spilled non-constant i64 SSA values (survives `store -> memmove(328) -> load`!)
    ssa_slot_mem: Dict[str, Dict[int, str]] = {}
    # Capture-sound local alloca taint tracking (allows preserving `%stack` across
    # provably disjoint external stores to caller `%arg_*` / heap buffers!)
    local_allocas_fn: Set[str] = set()
    entry_roots_fn: Set[str] = set()
    # Factored stack-PHI / stack-select derived base pointers:
    # child_base -> (parent_entry_root, eff_shifts_tuple, base_c_shift, delta_align)
    # Semantics: runtime address of `child_base` is `parent_entry_root + s` for some `s` in `eff_shifts_tuple`,
    # where `s = base_c_shift + d` and every `d` preserves `delta_align`.
    derived_base_info: Dict[str, Tuple[str, Tuple[int, ...], int, int]] = {}
    root_children: Dict[str, List[str]] = {}
    alloca_sizes: Dict[str, int] = {}
    alloca_align_u: Dict[str, int] = {}
    cur_fn_blocks_ref: Sequence[Tuple[str, Optional[str], List[str]]] = ()
    cur_fn_i2p_deps: Optional[Set[str]] = None
    cur_is_entry_blk = False
    blk_sel_emitted: Dict[Tuple[str, str, int], str] = {}
    blk_sel_pending: Dict[Tuple[str, str, int], Tuple[int, str, int]] = {}
    tainted_by_alloca: Dict[str, Set[str]] = {}
    tainted_slots: Dict[str, Dict[Optional[int], Set[str]]] = {}
    globally_escaped: Set[str] = set()
    # Provably non-negative unsigned upper bounds (`0 <= val <= u_bound[ssa] < 2^63`)
    # derived from zext/and/lshr/shl/memmove-len and dominating `icmp ult/ule/ugt/uge` edges.
    u_bound: Dict[str, int] = {}
    icmp_defs: Dict[str, Tuple[str, str, int]] = {}  # cond_ssa -> (pred, var_ssa, const_u64)
    ov_usub_defs: Dict[str, Tuple[str, int]] = {}    # pair_ssa -> (var_ssa, const_u64)
    blk_edge_bounds: Dict[Tuple[str, str], Dict[str, int]] = {}
    avail_scratch: Set[str] = set()
    non_deref_callees = _collect_non_deref_callees(lines)
    _br_cond_u_re = re.compile(
        r"^\s*br\s+i1\s+(%[A-Za-z0-9_.\-]+),\s*label\s+%([A-Za-z0-9_.\-]+),\s*label\s+%([A-Za-z0-9_.\-]+)\b"
    )
    _U63_MAX = (1 << 63) - 1

    # Pre-partition module into per-function DAG topological work stream so inter-block
    # single-predecessor & multi-predecessor intersection joins work across arbitrary block layouts!
    work_stream: List[Tuple[Any, ...]] = []
    idx_scan = 0
    n_lines = len(lines)
    while idx_scan < n_lines:
        raw_ln = lines[idx_scan]
        if not raw_ln.strip().startswith("define "):
            work_stream.append(("TOP", raw_ln))
            idx_scan += 1
            continue
        fn_end = idx_scan + 1
        while fn_end < n_lines and lines[fn_end].strip() != "}":
            fn_end += 1
        if fn_end >= n_lines:
            for rem_ln in lines[idx_scan:]:
                work_stream.append(("TOP", rem_ln))
            break
        work_stream.append(("FN_START", raw_ln))
        body_slice = lines[idx_scan + 1 : fn_end]
        fn_blocks: List[Tuple[str, Optional[str], List[str]]] = []
        cur_b_lbl = "__entry__"
        cur_b_hdr: Optional[str] = None
        cur_b_lines: List[str] = []
        started_blk = False
        for bln in body_slice:
            bs = bln.strip()
            if not bs.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", bs):
                if started_blk or cur_b_lines:
                    fn_blocks.append((cur_b_lbl, cur_b_hdr, cur_b_lines))
                cur_b_lbl = bs.split(":", 1)[0].strip()
                cur_b_hdr = bln
                cur_b_lines = []
                started_blk = True
            else:
                cur_b_lines.append(bln)
                started_blk = True
        if started_blk or cur_b_lines:
            fn_blocks.append((cur_b_lbl, cur_b_hdr, cur_b_lines))

        blk_info = {b[0]: b for b in fn_blocks}
        entry_blk_lbl = fn_blocks[0][0] if fn_blocks else ""
        blk_preds: Dict[str, List[str]] = {b[0]: [] for b in fn_blocks}
        blk_succs: Dict[str, List[str]] = {b[0]: [] for b in fn_blocks}
        for blbl, _bhdr, bls in fn_blocks:
            succs: List[str] = []
            in_switch = False
            for bln in bls:
                bs = bln.strip()
                if in_switch:
                    for t in re.findall(r"label\s+%([A-Za-z0-9_.\-]+)", bs):
                        if t in blk_info and t not in succs:
                            succs.append(t)
                    if "]" in bs:
                        in_switch = False
                    continue
                if bs.startswith(("br ", "switch ", "indirectbr ", "invoke ")):
                    for t in re.findall(r"label\s+%([A-Za-z0-9_.\-]+)", bs):
                        if t in blk_info and t not in succs:
                            succs.append(t)
                    if bs.startswith("switch ") and "[" in bs and "]" not in bs:
                        in_switch = True
            blk_succs[blbl] = succs
            for sc in succs:
                if blbl not in blk_preds[sc]:
                    blk_preds[sc].append(blbl)

        in_deg = {b[0]: len(blk_preds[b[0]]) for b in fn_blocks}
        q_t = [b[0] for b in fn_blocks if in_deg[b[0]] == 0]
        q_head = 0
        visit_order: List[str] = []
        visited_set: Set[str] = set()
        while q_head < len(q_t):
            u = q_t[q_head]
            q_head += 1
            if u in visited_set:
                continue
            visited_set.add(u)
            visit_order.append(u)
            for v in blk_succs.get(u, ()):
                in_deg[v] -= 1
                if in_deg[v] == 0:
                    q_t.append(v)
        for b in fn_blocks:
            if b[0] not in visited_set:
                visit_order.append(b[0])

        # Exact O(V+E) backward liveness for tracked memory state (`byte_mem`, `ptr_slot_mem`,
        # `ssa_slot_mem`, `tainted_slots`, `globally_escaped`, `u_bound`):
        # Cold `@__artex_vm_bail` blocks and `chunk_bail_ret` / `common.ret` sinks never read
        # tracked `%stack`/`%vm_scratch` memory, eliminating O(B*S) dict copies & joins!
        _non_tracked_load_re = re.compile(r",\s*ptr\s+%(?:st_regs|st_flags|st_xmms)(?:[,;\s]|$)")
        blk_needs_mem: Dict[str, bool] = {b[0]: False for b in fn_blocks}
        nm_q: List[str] = []
        for blbl, _bhdr, bls in fn_blocks:
            has_mem = False
            for bln in bls:
                bs = bln.strip()
                if not bs or bs.startswith(";"):
                    continue
                if (
                    "store " in bs
                    or "inttoptr" in bs
                    or "ptrtoint" in bs
                    or "@llvm.memset." in bs
                    or "@llvm.memcpy." in bs
                    or "@llvm.memmove." in bs
                ):
                    has_mem = True
                    break
                if "load " in bs and not _non_tracked_load_re.search(bs):
                    has_mem = True
                    break
                if (
                    "call " in bs
                    and "@__artex_vm_bail(" not in bs
                    and "@__artex_keep_scratch(" not in bs
                    and "@__artex_ind_jmp(" not in bs
                    and not any(pfx in bs for pfx in _PURE_INTRINSIC_PREFIXES)
                ):
                    has_mem = True
                    break
            if has_mem:
                blk_needs_mem[blbl] = True
                nm_q.append(blbl)
        nm_head = 0
        while nm_head < len(nm_q):
            cur_m = nm_q[nm_head]
            nm_head += 1
            for pr_m in blk_preds.get(cur_m, ()):
                if not blk_needs_mem[pr_m]:
                    blk_needs_mem[pr_m] = True
                    nm_q.append(pr_m)

        visit_pos = {blbl: i_vp for i_vp, blbl in enumerate(visit_order)}
        rem_consumers: Dict[str, int] = {b[0]: 0 for b in fn_blocks}
        for v_idx, v_lbl in enumerate(visit_order):
            if not blk_needs_mem[v_lbl]:
                continue
            for p_lbl in blk_preds.get(v_lbl, ()):
                if blk_needs_mem.get(p_lbl, False) and visit_pos.get(p_lbl, -1) < v_idx:
                    rem_consumers[p_lbl] += 1

        # Patch the FN_START tuple just appended with per-function liveness metadata
        work_stream[-1] = ("FN_START", raw_ln, blk_needs_mem, rem_consumers, fn_blocks)

        for blbl in visit_order:
            _, bhdr, bls = blk_info[blbl]
            phi_lines: List[str] = []
            body_start = 0
            for i_ln, bln in enumerate(bls):
                bs = bln.strip()
                if not bs or bs.startswith(";") or _PHI_ANY_RE.match(bln):
                    phi_lines.append(bln)
                    body_start = i_ln + 1
                else:
                    break
            work_stream.append(("BLK_START", blbl, bhdr, blk_preds[blbl], blbl == entry_blk_lbl, phi_lines))
            for bln in bls[body_start:]:
                work_stream.append(("INSN", bln))
            work_stream.append(("BLK_END", blbl))
        work_stream.append(("FN_END", [b[0] for b in fn_blocks], lines[fn_end]))
        idx_scan = fn_end + 1

    def _enum_bitmask_set(fixed: int, vary_mask: int, bits: int) -> Optional[Tuple[int, ...]]:
        """Enumerate all values `(fixed | subset(vary_mask))` when vary_mask has 1..2 set bits."""
        m = _mask(bits)
        vm = vary_mask & m
        if vm == 0 or bin(vm).count("1") > 2:
            return None
        bit_vals = []
        tmp = vm
        while tmp:
            lsb = tmp & -tmp
            bit_vals.append(lsb)
            tmp ^= lsb
        vals = [fixed & m]
        for b in bit_vals:
            vals = vals + [(v | b) & m for v in vals]
        uniq = tuple(dict.fromkeys(vals))
        return uniq if 2 <= len(uniq) <= 4 else None

    def _get_val_set(tok: str, bits: int) -> Optional[Tuple[int, ...]]:
        cv = _eval_int(tok, bits)
        if cv is not None:
            return (cv,)
        t = tok.strip()
        if t in small_vals and small_vals[t][0] == bits:
            return small_vals[t][1]
        return None

    def _parse_int(tok: str) -> Optional[int]:
        t = tok.strip()
        if t == "true":
            return 1
        if t == "false":
            return 0
        try:
            return int(t, 0)
        except ValueError:
            return None

    def _eval_int(tok: str, bits: int) -> Optional[int]:
        t = tok.strip()
        if t in int_consts:
            return int_consts[t][0] & _mask(bits)
        iv = _parse_int(t)
        return (iv & _mask(bits)) if iv is not None else None

    def _read_alloca_const(root: str, off: int, bits: int) -> Optional[int]:
        bm = byte_mem.get(root)
        nbytes = bits // 8
        if bm is None or not all((off + i) in bm for i in range(nbytes)):
            return None
        uval = 0
        for i in range(nbytes):
            uval |= bm[off + i] << (8 * i)
        return uval

    def _get_fn_i2p_deps() -> Set[str]:
        nonlocal cur_fn_i2p_deps
        if cur_fn_i2p_deps is None:
            cur_fn_i2p_deps = _ssa_reaching_inttoptr(cur_fn_blocks_ref)
        return cur_fn_i2p_deps

    def _clear_single_root(root: str) -> None:
        byte_mem.pop(root, None)
        ptr_slot_mem.pop(root, None)
        ssa_slot_mem.pop(root, None)

    def _invalidate_range_one(root: str, off: int, nbytes: int) -> None:
        bm = byte_mem.get(root)
        if bm:
            for i in range(nbytes):
                bm.pop(off + i, None)
        pm = ptr_slot_mem.get(root)
        if pm:
            for soff in [k for k in pm if k < off + nbytes and off < k + 8]:
                del pm[soff]
        sm = ssa_slot_mem.get(root)
        if sm:
            for soff in [k for k in sm if k < off + nbytes and off < k + 8]:
                del sm[soff]

    def _propagate_alias_invalidation(root: str, off: int, nbytes: int) -> None:
        if root in root_children:
            for ch in root_children[root]:
                _, ch_shifts, _, _ = derived_base_info[ch]
                for s_off in ch_shifts:
                    _invalidate_range_one(ch, off - s_off, nbytes)
        if root in derived_base_info:
            parent, my_shifts, _, _ = derived_base_info[root]
            for s_off in my_shifts:
                _invalidate_range_one(parent, off + s_off, nbytes)
            for sib in root_children.get(parent, ()):
                if sib == root:
                    continue
                _, sib_shifts, _, _ = derived_base_info[sib]
                if len(my_shifts) * len(sib_shifts) <= 16:
                    for s1 in my_shifts:
                        for s2 in sib_shifts:
                            _invalidate_range_one(sib, off + s1 - s2, nbytes)
                else:
                    _clear_single_root(sib)

    def _invalidate_range(root: str, off: int, nbytes: int) -> None:
        _invalidate_range_one(root, off, nbytes)
        _propagate_alias_invalidation(root, off, nbytes)

    def _write_alloca_const(root: str, off: int, bits: int, uval: Optional[int]) -> None:
        bm = byte_mem.setdefault(root, {})
        nbytes = bits // 8
        if uval is not None:
            for i in range(nbytes):
                bm[off + i] = (uval >> (8 * i)) & 0xFF
        else:
            for i in range(nbytes):
                bm.pop(off + i, None)
        pm = ptr_slot_mem.get(root)
        if pm:
            for soff in [k for k in pm if k < off + nbytes and off < k + 8]:
                del pm[soff]
        sm = ssa_slot_mem.get(root)
        if sm:
            for soff in [k for k in sm if k < off + nbytes and off < k + 8]:
                del sm[soff]
        _propagate_alias_invalidation(root, off, nbytes)

    def _clear_mem_state() -> None:
        byte_mem.clear()
        ptr_slot_mem.clear()
        ssa_slot_mem.clear()

    def _clear_roots(roots: Iterable[str]) -> None:
        expanded: Set[str] = set()
        for r in roots:
            expanded.add(r)
            if r in derived_base_info:
                p = derived_base_info[r][0]
                expanded.add(p)
                expanded.update(root_children.get(p, ()))
            if r in root_children:
                expanded.update(root_children[r])
        for r in expanded:
            _clear_single_root(r)

    def _invalidate_from_one(root: str, min_off: int, max_end: Optional[int] = None) -> None:
        if max_end is not None and max_end >= min_off and (max_end - min_off) <= 65536:
            _invalidate_range_one(root, min_off, max_end - min_off)
            return
        bm = byte_mem.get(root)
        if bm:
            for k in [k for k in bm if k >= min_off]:
                del bm[k]
        pm = ptr_slot_mem.get(root)
        if pm:
            for k in [k for k in pm if k + 8 > min_off]:
                del pm[k]
        sm = ssa_slot_mem.get(root)
        if sm:
            for k in [k for k in sm if k + 8 > min_off]:
                del sm[k]

    def _invalidate_from(root: str, min_off: int, max_end: Optional[int] = None) -> None:
        _invalidate_from_one(root, min_off, max_end)
        if root in root_children:
            for ch in root_children[root]:
                _, ds, _, _ = derived_base_info[ch]
                min_d, max_d = min(ds), max(ds)
                _invalidate_from_one(
                    ch,
                    min_off - max_d,
                    (max_end - min_d) if max_end is not None else None,
                )
        if root in derived_base_info:
            parent, ds, _, _ = derived_base_info[root]
            min_d, max_d = min(ds), max(ds)
            _invalidate_from_one(
                parent,
                min_off + min_d,
                (max_end + max_d) if max_end is not None else None,
            )
            for sib in root_children.get(parent, ()):
                if sib == root:
                    continue
                _, sds, _, _ = derived_base_info[sib]
                smin, smax = min(sds), max(sds)
                _invalidate_from_one(
                    sib,
                    min_off + min_d - smax,
                    (max_end + max_d - smin) if max_end is not None else None,
                )

    def _dyn_terms_upper_bound(dyns: Tuple[str, ...]) -> Optional[int]:
        tot = 0
        for d in dyns:
            ub = u_bound.get(d)
            if ub is None:
                return None
            tot += ub
            if tot > _U63_MAX:
                return None
        return tot

    def _clone_mem_snap() -> Tuple[Any, Any, Any, Any, Set[str], Dict[str, int]]:
        return (
            {r: dict(m) for r, m in byte_mem.items()},
            {r: dict(m) for r, m in ptr_slot_mem.items()},
            {r: dict(m) for r, m in ssa_slot_mem.items()},
            {r: {k: set(v) for k, v in m.items()} for r, m in tainted_slots.items()},
            set(globally_escaped),
            dict(u_bound),
        )

    def _restore_or_join_preds(
        blbl: str,
        preds: List[str],
        blk_out_state: Dict[str, Any],
        is_entry: bool = False,
        needs_mem: bool = True,
        rem_consumers: Optional[Dict[str, int]] = None,
    ) -> None:
        nonlocal byte_mem, ptr_slot_mem, ssa_slot_mem, tainted_slots, globally_escaped, u_bound
        if not needs_mem:
            if not is_entry:
                byte_mem = {}
                ptr_slot_mem = {}
                ssa_slot_mem = {}
                tainted_slots = {}
                globally_escaped = set()
                u_bound = {}
            return
        if not preds:
            if not is_entry:
                # Never inherit an unrelated previously-visited block's memory state!
                byte_mem = {}
                ptr_slot_mem = {}
                ssa_slot_mem = {}
                tainted_slots = {}
                globally_escaped = set(local_allocas_fn)
                u_bound = {}
            return
        if all(p in blk_out_state for p in preds):
            if len(preds) == 1:
                p0 = preds[0]
                if rem_consumers is not None:
                    rem_consumers[p0] = rem_consumers.get(p0, 1) - 1
                    take_ownership = rem_consumers[p0] <= 0
                else:
                    take_ownership = False
                if take_ownership:
                    byte_mem, ptr_slot_mem, ssa_slot_mem, tainted_slots, globally_escaped, u_bound = blk_out_state.pop(p0)
                else:
                    bm0, pm0, sm0, ts0, ge0, ub0 = blk_out_state[p0]
                    byte_mem = {r: dict(m) for r, m in bm0.items()}
                    ptr_slot_mem = {r: dict(m) for r, m in pm0.items()}
                    ssa_slot_mem = {r: dict(m) for r, m in sm0.items()}
                    tainted_slots = {r: {k: set(v) for k, v in m.items()} for r, m in ts0.items()}
                    globally_escaped = set(ge0)
                    u_bound = dict(ub0)
                for vk, vb in blk_edge_bounds.get((p0, blbl), {}).items():
                    u_bound[vk] = min(u_bound.get(vk, vb), vb)
            else:
                snaps = [blk_out_state[p] for p in preds]
                all_roots = set(local_allocas_fn)
                for sp in snaps:
                    all_roots.update(sp[0].keys())
                    all_roots.update(sp[1].keys())
                    all_roots.update(sp[2].keys())
                new_bm: Dict[str, Dict[int, int]] = {}
                new_pm: Dict[str, Dict[int, Tuple[str, int, Tuple[str, ...]]]] = {}
                new_sm: Dict[str, Dict[int, str]] = {}
                new_ts: Dict[str, Dict[Optional[int], Set[str]]] = {}
                new_ge: Set[str] = set()
                for sp in snaps:
                    new_ge.update(sp[4])
                for r in all_roots:
                    bm_list = [sp[0].get(r, {}) for sp in snaps]
                    common_b = set(bm_list[0].keys())
                    for d in bm_list[1:]:
                        if not common_b:
                            break
                        common_b.intersection_update(d.keys())
                    if common_b:
                        joined_b = {k: bm_list[0][k] for k in common_b if all(d[k] == bm_list[0][k] for d in bm_list[1:])}
                        if joined_b:
                            new_bm[r] = joined_b
                    pm_list = [sp[1].get(r, {}) for sp in snaps]
                    common_p = set(pm_list[0].keys())
                    for d in pm_list[1:]:
                        if not common_p:
                            break
                        common_p.intersection_update(d.keys())
                    if common_p:
                        joined_p = {k: pm_list[0][k] for k in common_p if all(d[k] == pm_list[0][k] for d in pm_list[1:])}
                        if joined_p:
                            new_pm[r] = joined_p
                    sm_list = [sp[2].get(r, {}) for sp in snaps]
                    common_s = set(sm_list[0].keys())
                    for d in sm_list[1:]:
                        if not common_s:
                            break
                        common_s.intersection_update(d.keys())
                    if common_s:
                        joined_s = {k: sm_list[0][k] for k in common_s if all(d[k] == sm_list[0][k] for d in sm_list[1:])}
                        if joined_s:
                            new_sm[r] = joined_s
                    jts: Dict[Optional[int], Set[str]] = {}
                    for sp in snaps:
                        for ok, sv in sp[3].get(r, {}).items():
                            jts.setdefault(ok, set()).update(sv)
                    if jts:
                        new_ts[r] = jts
                # Join upper bounds: variable is bounded iff EVERY incoming edge proves a bound (`max` of bounds)
                ub_maps = []
                for p, sp in zip(preds, snaps):
                    m_ub = dict(sp[5])
                    for vk, vb in blk_edge_bounds.get((p, blbl), {}).items():
                        m_ub[vk] = min(m_ub.get(vk, vb), vb)
                    ub_maps.append(m_ub)
                common_ub = set(ub_maps[0].keys())
                for m_ub in ub_maps[1:]:
                    if not common_ub:
                        break
                    common_ub.intersection_update(m_ub.keys())
                u_bound = {vk: max(m_ub[vk] for m_ub in ub_maps) for vk in common_ub}
                byte_mem = new_bm
                ptr_slot_mem = new_pm
                ssa_slot_mem = new_sm
                tainted_slots = new_ts
                globally_escaped = new_ge
                if rem_consumers is not None:
                    for p in preds:
                        rem_consumers[p] = rem_consumers.get(p, 1) - 1
                        if rem_consumers[p] <= 0:
                            blk_out_state.pop(p, None)
        else:
            # Loop header (unseen back-edge predecessor): conservatively clear & mark escaped
            byte_mem = {}
            ptr_slot_mem = {}
            ssa_slot_mem = {}
            tainted_slots = {}
            globally_escaped = set(local_allocas_fn)
            u_bound = {}
            if rem_consumers is not None:
                for p in preds:
                    if p in blk_out_state:
                        rem_consumers[p] = rem_consumers.get(p, 1) - 1
                        if rem_consumers[p] <= 0:
                            blk_out_state.pop(p, None)

    def _update_taint_for_insn(ln_i: str, s_i: str) -> None:
        if not local_allocas_fn or not s_i or s_i.startswith(";"):
            return
        if " = " in s_i:
            lhs, rhs = s_i.split(" = ", 1)
            lhs = lhs.strip()
            if rhs.startswith("alloca "):
                return
            m_ec_t = _EXT_CALL_PARSE_RE.match(ln_i)
            if m_ec_t:
                cn_l = m_ec_t.group(1).lower()
                if cn_l in _WIN32_NONCAPTURING_APIS or cn_l in non_deref_callees:
                    return
                if not any(pfx in s_i for pfx in _PURE_INTRINSIC_PREFIXES):
                    for tok in _ssa_tok_re.findall(m_ec_t.group(2)):
                        if tok in tainted_by_alloca:
                            globally_escaped.update(tainted_by_alloca[tok])
                    if globally_escaped:
                        tainted_by_alloca[lhs] = set(globally_escaped)
                return
            m_ld_t = _LOAD_PTR_SSA_RE.match(ln_i)
            if m_ld_t:
                src_p = m_ld_t.group(3)
                if src_p in ptr_origin:
                    r_ld, o_ld, d_ld = ptr_origin[src_p]
                    if r_ld in derived_base_info:
                        p_ld, ds_ld, _, _ = derived_base_info[r_ld]
                        ts = tainted_slots.get(p_ld)
                        if ts:
                            t_out = set(ts.get(None, ()))
                            if d_ld:
                                for sv in ts.values():
                                    t_out.update(sv)
                            else:
                                nb = int(m_ld_t.group(2)) // 8
                                for d_cur in ds_ld:
                                    for b in range(nb):
                                        if (o_ld + d_cur + b) in ts:
                                            t_out.update(ts[o_ld + d_cur + b])
                            if t_out:
                                tainted_by_alloca[lhs] = t_out
                        return
                    ts = tainted_slots.get(r_ld)
                    if ts:
                        t_out: Set[str] = set(ts.get(None, ()))
                        if d_ld:
                            for sv in ts.values():
                                t_out.update(sv)
                        else:
                            nb = int(m_ld_t.group(2)) // 8
                            for b in range(nb):
                                if (o_ld + b) in ts:
                                    t_out.update(ts[o_ld + b])
                        if t_out:
                            tainted_by_alloca[lhs] = t_out
                elif globally_escaped:
                    tainted_by_alloca[lhs] = set(globally_escaped)
                return
            if "%" in rhs:
                t_out = set()
                for tok in _ssa_tok_re.findall(rhs):
                    if tok in tainted_by_alloca:
                        t_out.update(tainted_by_alloca[tok])
                if t_out:
                    tainted_by_alloca[lhs] = t_out
            return
        if s_i.startswith("store "):
            m_as = _any_store_re.match(ln_i)
            if m_as:
                ty_s, vtok, dst_p = m_as.groups()
                vtok = vtok.strip()
                if dst_p in ptr_origin:
                    r_s, o_s, d_s = ptr_origin[dst_p]
                    if r_s in derived_base_info:
                        p_s, ds_s, _, _ = derived_base_info[r_s]
                        if vtok in tainted_by_alloca:
                            ts = tainted_slots.setdefault(p_s, {})
                            vt = tainted_by_alloca[vtok]
                            if d_s:
                                ts.setdefault(None, set()).update(vt)
                            else:
                                nb = int(ty_s[1:]) // 8 if ty_s.startswith("i") else 8
                                for d_cur in ds_s:
                                    for b in range(nb):
                                        ts.setdefault(o_s + d_cur + b, set()).update(vt)
                        return
                    ts = tainted_slots.setdefault(r_s, {})
                    nb = int(ty_s[1:]) // 8 if ty_s.startswith("i") else 8
                    if vtok in tainted_by_alloca:
                        vt = tainted_by_alloca[vtok]
                        if d_s:
                            ts.setdefault(None, set()).update(vt)
                        else:
                            for b in range(nb):
                                ts[o_s + b] = set(vt)
                    elif not d_s:
                        for b in range(nb):
                            ts.pop(o_s + b, None)
                else:
                    if vtok in tainted_by_alloca:
                        globally_escaped.update(tainted_by_alloca[vtok])
            else:
                for tok in _ssa_tok_re.findall(s_i):
                    if tok in tainted_by_alloca:
                        globally_escaped.update(tainted_by_alloca[tok])
            return
        if "call " in s_i:
            if "@llvm.memset." in s_i:
                m_ms_t = _MEMSET_CALL_RE.match(ln_i)
                if m_ms_t and m_ms_t.group(1) in ptr_origin and not ptr_origin[m_ms_t.group(1)][2]:
                    rm, om, _ = ptr_origin[m_ms_t.group(1)]
                    if rm in derived_base_info:
                        return
                    sz = int(m_ms_t.group(3))
                    ts = tainted_slots.get(rm)
                    if ts and 0 <= sz <= 65536:
                        for b in range(sz):
                            ts.pop(om + b, None)
                return
            if "@llvm.memcpy." in s_i or "@llvm.memmove." in s_i:
                m_mcl_t = _MEMCPY_LOCAL_RE.match(ln_i)
                if m_mcl_t:
                    dp, sp2, sz_s = m_mcl_t.groups()
                    sz = int(sz_s)
                    if dp in ptr_origin and sp2 in ptr_origin and 0 <= sz <= 65536:
                        dr, do, dd = ptr_origin[dp]
                        sr, so, sd = ptr_origin[sp2]
                        dr_p = derived_base_info[dr][0] if dr in derived_base_info else dr
                        sr_p = derived_base_info[sr][0] if sr in derived_base_info else sr
                        s_ts = tainted_slots.get(sr_p, {})
                        d_ts = tainted_slots.setdefault(dr_p, {})
                        if dd or sd or (dr in derived_base_info) or (sr in derived_base_info):
                            all_t: Set[str] = set()
                            for sv in s_ts.values():
                                all_t.update(sv)
                            if all_t:
                                d_ts.setdefault(None, set()).update(all_t)
                        else:
                            dyn_t = s_ts.get(None, set())
                            snap = [set(s_ts.get(so + b, set()) | dyn_t) for b in range(sz)]
                            for b, sv in enumerate(snap):
                                if sv:
                                    d_ts[do + b] = sv
                                else:
                                    d_ts.pop(do + b, None)
                    return
                lp = s_i.find("(")
                rp = s_i.rfind(")")
                if lp != -1 and rp != -1:
                    cargs_t = [p.strip().split()[-1] for p in s_i[lp + 1 : rp].split(",") if p.strip()]
                    if len(cargs_t) >= 2 and cargs_t[0] not in ptr_origin:
                        src_t = cargs_t[1]
                        if src_t in ptr_origin:
                            s_ts = tainted_slots.get(ptr_origin[src_t][0], {})
                            for sv in s_ts.values():
                                globally_escaped.update(sv)
                        elif src_t in tainted_by_alloca:
                            globally_escaped.update(tainted_by_alloca[src_t])
                return
            if (
                not any(pfx in s_i for pfx in _PURE_INTRINSIC_PREFIXES)
                and "@__artex_keep_scratch" not in s_i
                and "@__artex_vm_bail" not in s_i
                and "@__artex_ind_jmp" not in s_i
            ):
                m_ec_v = _EXT_CALL_PARSE_RE.match(ln_i)
                if m_ec_v:
                    cn_l = m_ec_v.group(1).lower()
                    if cn_l in _WIN32_NONCAPTURING_APIS or cn_l in non_deref_callees:
                        return
                    for tok in _ssa_tok_re.findall(m_ec_v.group(2)):
                        if tok in tainted_by_alloca:
                            globally_escaped.update(tainted_by_alloca[tok])

    blk_bufs: Dict[str, List[str]] = {}
    blk_out_state: Dict[str, Any] = {}
    cur_blk_needs_mem: Dict[str, bool] = {}
    cur_rem_consumers: Dict[str, int] = {}

    for item in work_stream:
        tag = item[0]
        if tag == "TOP":
            final_out_lines.append(item[1])
            continue
        if tag == "FN_START":
            ln = item[1]
            cur_blk_needs_mem = item[2]
            cur_rem_consumers = dict(item[3])
            cur_fn_blocks_ref = item[4]
            cur_fn_i2p_deps = None
            cur_is_entry_blk = False
            ptr_origin.clear()
            int_origin.clear()
            ov_ptr_origin.clear()
            neg_int_origin.clear()
            ov_neg_ptr_origin.clear()
            ptr_consts.clear()
            int_consts.clear()
            small_vals.clear()
            ptr_small_offs.clear()
            ptr_small_ro.clear()
            ov_consts.clear()
            byte_mem = {}
            ptr_slot_mem = {}
            ssa_slot_mem = {}
            local_allocas_fn.clear()
            entry_roots_fn.clear()
            derived_base_info.clear()
            root_children.clear()
            alloca_sizes.clear()
            alloca_align_u.clear()
            tainted_by_alloca.clear()
            tainted_slots = {}
            globally_escaped = set()
            u_bound = {}
            icmp_defs.clear()
            ov_usub_defs.clear()
            blk_edge_bounds.clear()
            avail_scratch.clear()
            cur_blk_lbl = ""
            blk_bufs = {}
            blk_out_state = {}
            for pm in _PARAM_PTR_RE.finditer(ln):
                pname = pm.group(1)
                ptr_origin[pname] = (pname, 0, ())
                byte_mem[pname] = {}
                ptr_slot_mem[pname] = {}
                local_allocas_fn.add(pname)
                entry_roots_fn.add(pname)
                tainted_by_alloca[pname] = {pname}
                # Parameter pointers (e.g. chunk helper `ptr %stack`) without `noalias`
                # may already have been escaped in an earlier chunk -> conservatively escaped!
                if "noalias" not in pm.group(0):
                    globally_escaped.add(pname)
                if pname.startswith("%vm_scratch"):
                    avail_scratch.add(pname)
            final_out_lines.append(ln)
            continue
        if tag == "BLK_START":
            _, blbl, bhdr, bpreds, is_entry_blk, phi_lines = item
            cur_blk_lbl = blbl
            cur_is_entry_blk = is_entry_blk
            blk_sel_emitted = {}
            blk_sel_pending = {}
            out_lines = []
            blk_bufs[blbl] = out_lines
            if bhdr is not None:
                out_lines.append(bhdr)
            # Capture lightweight references to predecessor memory states before join pops them
            pred_mem_snaps = {p: blk_out_state[p] for p in bpreds if p in blk_out_state}
            _restore_or_join_preds(
                blbl,
                bpreds,
                blk_out_state,
                is_entry=is_entry_blk,
                needs_mem=cur_blk_needs_mem.get(blbl, True),
                rem_consumers=cur_rem_consumers,
            )
            if phi_lines:
                # 0. Block-level Stack-PHI Offset Factorization (arbitrary-depth cascading merges!)
                #    + constant-PHI convergence:
                #    Factor groups of `phi ptr` / `phi i64` sharing `(common_entry_root, preds, bases, deltas)`
                #    (including multi-level cascading merges where one incoming arm is itself a derived
                #    stack-PHI base from an earlier merge!) onto ONE shared base pointer so store-to-load
                #    forwarding, GVN, `icmp` bounds folding, and `inttoptr` promotion collapse them!
                def _insert_before_blk_term(pred_lbl: str, new_insn: str) -> bool:
                    pbuf = blk_bufs.get(pred_lbl)
                    if not pbuf:
                        return False
                    # Find the block's terminator (walking past trailing comments/blanks and multi-line switch arms)
                    ins_idx = None
                    for idx_p in range(len(pbuf) - 1, -1, -1):
                        ps = pbuf[idx_p].strip()
                        if not ps or ps.startswith(";"):
                            continue
                        if ps.startswith(("br ", "switch ", "indirectbr ", "invoke ")):
                            ins_idx = idx_p
                            break
                        if ps.startswith(("ret ", "unreachable", "resume ")):
                            ins_idx = idx_p
                            break
                    if ins_idx is None:
                        return False
                    pbuf.insert(ins_idx, new_insn)
                    return True

                zero_delta_ptrs: Dict[int, Tuple[str, str, int]] = {}
                # group_key = (common_root, preds_key, bases_key, deltas) -> list of (line_idx, ty, dst, c0)
                delta_groups: Dict[
                    Tuple[str, Tuple[str, ...], Tuple[str, ...], Tuple[int, ...]],
                    List[Tuple[int, str, str, int]],
                ] = {}
                for i_pl, pln in enumerate(phi_lines):
                    m_p = _PHI_PTR_I64_RE.match(pln)
                    if not m_p:
                        continue
                    dst_p, pty, pairs_s = m_p.groups()
                    raw_pairs = [(v.strip(), p.strip()) for v, p in _PHI_PAIR_RE.findall(pairs_s)]
                    if not raw_pairs:
                        continue
                    orig_map = ptr_origin if pty == "ptr" else int_origin
                    if all(v in orig_map for v, _ in raw_pairs):
                        if len({p for _, p in raw_pairs}) == len(raw_pairs):
                            norm_pairs = sorted(raw_pairs, key=lambda vp: vp[1])
                        else:
                            norm_pairs = raw_pairs
                        o0 = orig_map[norm_pairs[0][0]]
                        r0, c0, d0 = o0
                        if all(orig_map[v] == o0 for v, _ in norm_pairs[1:]):
                            if pty == "ptr" and r0 in entry_roots_fn and not d0:
                                zero_delta_ptrs[i_pl] = (dst_p, r0, c0)
                            elif pty == "ptr":
                                ptr_origin[dst_p] = o0
                            else:
                                int_origin[dst_p] = o0
                            continue
                        if len(norm_pairs) >= 2 and all(not orig_map[v][2] for v, _ in norm_pairs):
                            bases_list = [orig_map[v][0] for v, _ in norm_pairs]
                            anc_roots = [
                                (derived_base_info[b][0] if b in derived_base_info else b)
                                for b in bases_list
                            ]
                            common_r = anc_roots[0]
                            if common_r in entry_roots_fn and all(ar == common_r for ar in anc_roots[1:]):
                                offs = [orig_map[v][1] for v, _ in norm_pairs]
                                deltas = tuple(off_k - offs[0] for off_k in offs)
                                preds_key = tuple(p for _, p in norm_pairs)
                                bases_key = tuple(bases_list)
                                gkey = (common_r, preds_key, bases_key, deltas)
                                delta_groups.setdefault(gkey, []).append((i_pl, pty, dst_p, offs[0]))
                    elif pty == "i64":
                        evs = [_eval_int(v, 64) for v, _ in raw_pairs]
                        if all(e is not None for e in evs) and len(set(evs)) == 1:
                            int_consts[dst_p] = (int(evs[0]), 64)

                # Decide which non-zero / multi-base delta groups should be factored (monotone, zero dead-PHI churn)
                factored_phi_ptrs: Dict[int, Tuple[str, str, int, str]] = {}
                extra_phi_lines: List[str] = []
                post_phi_insns: List[str] = []
                arm_gep_cache: Dict[Tuple[str, str, int], str] = {}
                for gkey, members in delta_groups.items():
                    root_g, preds_g, bases_g, deltas_g = gkey
                    ptr_mems = [m for m in members if m[1] == "ptr"]
                    i64_mems = [m for m in members if m[1] == "i64"]
                    root_al = alloca_align_u.get(root_g, 64 if root_g.startswith("%stack") else 16)

                    def _compute_eff_shifts_and_align(c_sh: int) -> Tuple[Tuple[int, ...], int]:
                        arm_sh: List[int] = []
                        for bk, dk in zip(bases_g, deltas_g):
                            if bk in derived_base_info:
                                for s_parent in derived_base_info[bk][1]:
                                    arm_sh.append(s_parent + c_sh + dk)
                            else:
                                arm_sh.append(c_sh + dk)
                        eff_s = tuple(dict.fromkeys(arm_sh))
                        rel_s = tuple(s - c_sh for s in eff_s)
                        return eff_s, _pow2_delta_align(root_al, rel_s)

                    def _preseed_rel_mem(base_ssa_p: str, c_sh: int) -> None:
                        if not (
                            cur_blk_needs_mem.get(blbl, True)
                            and len(bpreds) >= 2
                            and set(preds_g) == set(bpreds)
                            and all(p in pred_mem_snaps for p in preds_g)
                        ):
                            return
                        p0, b0 = preds_g[0], bases_g[0]
                        bm0 = pred_mem_snaps[p0][0].get(b0, {})
                        if bm0:
                            seeded_bm: Dict[int, int] = {}
                            for x_abs, bval in bm0.items():
                                x_rel = x_abs - c_sh
                                if all(
                                    pred_mem_snaps[pk][0].get(bk, {}).get(x_abs + dk) == bval
                                    for pk, bk, dk in zip(preds_g[1:], bases_g[1:], deltas_g[1:])
                                ):
                                    seeded_bm[x_rel] = bval
                            if seeded_bm:
                                byte_mem[base_ssa_p] = seeded_bm
                        sm0 = pred_mem_snaps[p0][2].get(b0, {})
                        if sm0:
                            seeded_sm: Dict[int, str] = {}
                            for x_abs, sv in sm0.items():
                                x_rel = x_abs - c_sh
                                if all(
                                    pred_mem_snaps[pk][2].get(bk, {}).get(x_abs + dk) == sv
                                    for pk, bk, dk in zip(preds_g[1:], bases_g[1:], deltas_g[1:])
                                ):
                                    seeded_sm[x_rel] = sv
                            if seeded_sm:
                                ssa_slot_mem[base_ssa_p] = seeded_sm
                        pm0 = pred_mem_snaps[p0][1].get(b0, {})
                        if pm0:
                            seeded_pm: Dict[int, Tuple[str, int, Tuple[str, ...]]] = {}
                            for x_abs, po0 in pm0.items():
                                x_rel = x_abs - c_sh
                                if all(
                                    pred_mem_snaps[pk][1].get(bk, {}).get(x_abs + dk) == po0
                                    for pk, bk, dk in zip(preds_g[1:], bases_g[1:], deltas_g[1:])
                                ):
                                    seeded_pm[x_rel] = po0
                                elif (
                                    po0[0] == b0
                                    and not po0[2]
                                    and all(
                                        pred_mem_snaps[pk][1].get(bk, {}).get(x_abs + dk)
                                        == (bk, po0[1] + dk, ())
                                        for pk, bk, dk in zip(preds_g[1:], bases_g[1:], deltas_g[1:])
                                    )
                                ):
                                    seeded_pm[x_rel] = (base_ssa_p, po0[1] - c_sh, ())
                            if seeded_pm:
                                ptr_slot_mem[base_ssa_p] = seeded_pm

                    if len(ptr_mems) == 1:
                        # Adopt the existing single `phi ptr` (e.g. Clang SROA's `.sroa.phi`) in place
                        # with ZERO IR rewrite so we never oscillate with Clang SROA!
                        _i0, _ty0, base_ssa, c_shift = ptr_mems[0]
                        eff_shifts, d_al = _compute_eff_shifts_and_align(c_shift)
                        derived_base_info[base_ssa] = (root_g, eff_shifts, c_shift, d_al)
                        root_children.setdefault(root_g, []).append(base_ssa)
                        alloca_align_u[base_ssa] = d_al
                        tainted_by_alloca[base_ssa] = {root_g}
                        ptr_origin[base_ssa] = (base_ssa, 0, ())
                        for _i_pl, _pty, dst_i, c0_i in i64_mems:
                            int_origin[dst_i] = (base_ssa, c0_i - c_shift, ())
                        _preseed_rel_mem(base_ssa, c_shift)
                        continue

                    should_factor = len(ptr_mems) >= 2
                    if not should_factor and i64_mems:
                        i2p_deps = _get_fn_i2p_deps()
                        if any(m[2] in i2p_deps for m in i64_mems):
                            should_factor = True
                    if not should_factor:
                        continue

                    all_direct_root = all(bk == root_g for bk in bases_g)
                    eff_shifts, d_al = _compute_eff_shifts_and_align(0)
                    if all_direct_root:
                        d_ssa = next_tmp("%__sphi_d_")
                        base_ssa = next_tmp("%__sphi_base_")
                        pair_txt = ", ".join(f"[ {dk}, %{pk} ]" for dk, pk in zip(deltas_g, preds_g))
                        extra_phi_lines.append(f"  {d_ssa} = phi i64 {pair_txt}")
                        post_phi_insns.append(
                            f"  {base_ssa} = getelementptr i8, ptr {root_g}, i64 {d_ssa} ; unified stack-phi base ({root_g})"
                        )
                    else:
                        # Cascading multi-level stack-PHI merge: emit ONE `phi ptr` selecting each arm's
                        # already-dominating base pointer (shifted by `dk` in `pk` right before terminator if `dk != 0`).
                        if any(dk != 0 and pk not in blk_bufs for pk, dk in zip(preds_g, deltas_g)):
                            continue
                        arm_ptrs: List[str] = []
                        ok_arms = True
                        for pk, bk, dk in zip(preds_g, bases_g, deltas_g):
                            if dk == 0:
                                arm_ptrs.append(bk)
                            else:
                                ckey = (pk, bk, dk)
                                a_ssa = arm_gep_cache.get(ckey)
                                if a_ssa is None:
                                    a_ssa = next_tmp("%__sphi_base_")
                                    ins_ok = _insert_before_blk_term(
                                        pk,
                                        f"  {a_ssa} = getelementptr i8, ptr {bk}, i64 {dk} ; unified cascade stack-phi arm",
                                    )
                                    if not ins_ok:
                                        ok_arms = False
                                        break
                                    arm_gep_cache[ckey] = a_ssa
                                    ptr_origin[a_ssa] = (bk, dk, ())
                                    tainted_by_alloca[a_ssa] = {root_g}
                                arm_ptrs.append(a_ssa)
                        if not ok_arms:
                            continue
                        base_ssa = next_tmp("%__sphi_base_")
                        pair_txt = ", ".join(f"[ {ap}, %{pk} ]" for ap, pk in zip(arm_ptrs, preds_g))
                        extra_phi_lines.append(
                            f"  {base_ssa} = phi ptr {pair_txt} ; unified cascade stack-phi base ({root_g})"
                        )

                    alloca_align_u[base_ssa] = d_al
                    derived_base_info[base_ssa] = (root_g, eff_shifts, 0, d_al)
                    root_children.setdefault(root_g, []).append(base_ssa)
                    tainted_by_alloca[base_ssa] = {root_g}
                    ptr_origin[base_ssa] = (base_ssa, 0, ())
                    _preseed_rel_mem(base_ssa, 0)

                    for i_pl, _pty, dst_p, c0_p in ptr_mems:
                        factored_phi_ptrs[i_pl] = (dst_p, base_ssa, c0_p, root_g)
                        ptr_origin[dst_p] = (base_ssa, c0_p, ())
                        tainted_by_alloca[dst_p] = {root_g}
                    for _i_pl, _pty, dst_i, c0_i in i64_mems:
                        int_origin[dst_i] = (base_ssa, c0_i, ())

                # Emit remaining original PHIs first, then new `%__sphi_d_*` PHIs, then post-PHI GEPs
                for i_pl, pln in enumerate(phi_lines):
                    if i_pl in zero_delta_ptrs:
                        dst_p, r0, c0 = zero_delta_ptrs[i_pl]
                        post_phi_insns.append(
                            f"  {dst_p} = getelementptr i8, ptr {r0}, i64 {c0} ; unified zero-delta stack phi"
                        )
                        ptr_origin[dst_p] = (r0, c0, ())
                        tainted_by_alloca[dst_p] = {r0}
                        changes += 1
                        continue
                    if i_pl in factored_phi_ptrs:
                        dst_p, base_ssa, c0_p, _rg = factored_phi_ptrs[i_pl]
                        post_phi_insns.append(
                            f"  {dst_p} = getelementptr i8, ptr {base_ssa}, i64 {c0_p} ; unified factored stack phi"
                        )
                        changes += 1
                        continue
                    _update_taint_for_insn(pln, pln.strip())
                    out_lines.append(pln)
                out_lines.extend(extra_phi_lines)
                out_lines.extend(post_phi_insns)
            continue
        if tag == "BLK_END":
            blbl_e = item[1]
            if cur_blk_needs_mem.get(blbl_e, False) and cur_rem_consumers.get(blbl_e, 0) > 0:
                blk_out_state[blbl_e] = (
                    byte_mem,
                    ptr_slot_mem,
                    ssa_slot_mem,
                    tainted_slots,
                    globally_escaped,
                    u_bound,
                )
                byte_mem = {}
                ptr_slot_mem = {}
                ssa_slot_mem = {}
                tainted_slots = {}
                globally_escaped = set()
                u_bound = {}
            continue
        if tag == "FN_END":
            _, orig_order, close_ln = item
            for blbl in orig_order:
                final_out_lines.extend(blk_bufs.get(blbl, ()))
            final_out_lines.append(close_ln)
            out_lines = final_out_lines
            ptr_origin.clear()
            int_origin.clear()
            ov_ptr_origin.clear()
            neg_int_origin.clear()
            ov_neg_ptr_origin.clear()
            ptr_consts.clear()
            int_consts.clear()
            small_vals.clear()
            ptr_small_offs.clear()
            ptr_small_ro.clear()
            ov_consts.clear()
            _clear_mem_state()
            local_allocas_fn.clear()
            entry_roots_fn.clear()
            derived_base_info.clear()
            root_children.clear()
            alloca_sizes.clear()
            alloca_align_u.clear()
            cur_fn_blocks_ref = ()
            cur_fn_i2p_deps = None
            tainted_by_alloca.clear()
            tainted_slots.clear()
            globally_escaped.clear()
            avail_scratch.clear()
            continue

        ln = item[1]
        s = ln.strip()

        if " = alloca " in ln:
            lhs = s.split("=", 1)[0].strip()
            if lhs.startswith("%stack") or lhs.startswith("%vm_scratch"):
                ptr_origin[lhs] = (lhs, 0, ())
                byte_mem[lhs] = {}
                local_allocas_fn.add(lhs)
                if cur_is_entry_blk:
                    entry_roots_fn.add(lhs)
                m_asz = re.search(r"alloca\s+\[\s*(\d+)\s*x\s*i8\s*\]", s)
                if m_asz:
                    alloca_sizes[lhs] = int(m_asz.group(1))
                m_aal = re.search(r",\s*align\s+(\d+)", s)
                alloca_align_u[lhs] = int(m_aal.group(1)) if m_aal else 1
                tainted_by_alloca[lhs] = {lhs}
                if lhs.startswith("%vm_scratch"):
                    avail_scratch.add(lhs)
            out_lines.append(ln)
            continue

        _update_taint_for_insn(ln, s)

        # 1. GEPs on `%stack` / `%vm_scratch_*`
        m_gep = _GEP_STACK_RE.match(ln) or _GEP_ARR_STACK_RE.match(ln)
        if m_gep:
            dst, base_p, off_tok = m_gep.groups()
            off_clean = off_tok.strip()
            if base_p in ptr_small_offs:
                ci = _eval_int(off_clean, 64)
                if ci is not None:
                    r_b, o_ssa, b_offs, r_vals = ptr_small_offs[base_p]
                    sci = _signed(ci, 64)
                    ptr_small_offs[dst] = (r_b, o_ssa, tuple(o + sci for o in b_offs), r_vals)
            if base_p in ptr_origin:
                root, c0, dyns = ptr_origin[base_p]
                ci = _eval_int(off_clean, 64)
                if ci is not None:
                    ptr_origin[dst] = (root, c0 + _signed(ci, 64), dyns)
                else:
                    ptr_origin[dst] = (root, c0, dyns + (off_clean,))
                    if not dyns and off_clean in small_vals and small_vals[off_clean][0] == 64:
                        raw_svals = tuple(_signed(v, 64) for v in small_vals[off_clean][1])
                        byte_offs = tuple(c0 + sv for sv in raw_svals)
                        ptr_small_offs[dst] = (root, off_clean, byte_offs, raw_svals)
            out_lines.append(ln)
            continue

        # 2. `ptrtoint` on tracked alloca pointers
        m_p2i = _PTRTOINT_RE.match(ln)
        if m_p2i:
            dst, src_p = m_p2i.groups()
            if src_p in ptr_origin:
                int_origin[dst] = ptr_origin[src_p]
            out_lines.append(ln)
            continue

        # 3. `memset` / `memcpy` initializing `%stack` / `%vm_scratch_*`
        m_ms = _MEMSET_CALL_RE.match(ln)
        if m_ms:
            dst_p, val_s, sz_s = m_ms.groups()
            if dst_p in ptr_origin and not ptr_origin[dst_p][2]:
                root, off, _ = ptr_origin[dst_p]
                sz = int(sz_s)
                if 0 <= sz <= 65536:
                    bval = int(val_s) & 0xFF
                    bm = byte_mem.setdefault(root, {})
                    for i in range(sz):
                        bm[off + i] = bval
                    pm = ptr_slot_mem.get(root)
                    if pm:
                        for soff in [k for k in pm if k < off + sz and off < k + 8]:
                            del pm[soff]
                    sm = ssa_slot_mem.get(root)
                    if sm:
                        for soff in [k for k in sm if k < off + sz and off < k + 8]:
                            del sm[soff]
                    _propagate_alias_invalidation(root, off, sz)
                else:
                    _invalidate_from(root, off, (off + sz) if sz > 0 else None)
            else:
                _clear_mem_state()
            out_lines.append(ln)
            continue

        m_mc = _MEMCPY_INIT_RE.match(ln)
        if m_mc:
            dst_p, src_g, sz_s = m_mc.groups()
            if dst_p in ptr_origin and not ptr_origin[dst_p][2]:
                root, off, _ = ptr_origin[dst_p]
                sz = int(sz_s)
                blob = init_blobs.get(src_g)
                if blob is not None and len(blob) >= sz:
                    bm = byte_mem.setdefault(root, {})
                    for i in range(sz):
                        bm[off + i] = blob[i]
                    pm = ptr_slot_mem.get(root)
                    if pm:
                        for soff in [k for k in pm if k < off + sz and off < k + 8]:
                            del pm[soff]
                    sm = ssa_slot_mem.get(root)
                    if sm:
                        for soff in [k for k in sm if k < off + sz and off < k + 8]:
                            del sm[soff]
                    _propagate_alias_invalidation(root, off, sz)
                else:
                    _invalidate_from(root, off, (off + sz) if sz > 0 else None)
            else:
                _clear_mem_state()
            out_lines.append(ln)
            continue

        m_mcl = _MEMCPY_LOCAL_RE.match(ln)
        if m_mcl:
            dst_p, src_p, sz_s = m_mcl.groups()
            sz = int(sz_s)
            if (
                dst_p in ptr_origin
                and not ptr_origin[dst_p][2]
                and src_p in ptr_origin
                and not ptr_origin[src_p][2]
                and 0 <= sz <= 65536
            ):
                d_root, d_off, _ = ptr_origin[dst_p]
                s_root, s_off, _ = ptr_origin[src_p]
                s_bm = byte_mem.get(s_root, {})
                snap_bytes = [s_bm.get(s_off + i) for i in range(sz)]
                s_pm = ptr_slot_mem.get(s_root, {})
                snap_ptrs = [
                    (d_off + (k - s_off), v)
                    for k, v in s_pm.items()
                    if s_off <= k and k + 8 <= s_off + sz
                ]
                s_sm = ssa_slot_mem.get(s_root, {})
                snap_ssas = [
                    (d_off + (k - s_off), v)
                    for k, v in s_sm.items()
                    if s_off <= k and k + 8 <= s_off + sz
                ]
                d_bm = byte_mem.setdefault(d_root, {})
                for i, bval in enumerate(snap_bytes):
                    if bval is not None:
                        d_bm[d_off + i] = bval
                    else:
                        d_bm.pop(d_off + i, None)
                d_pm = ptr_slot_mem.setdefault(d_root, {})
                for soff in [k for k in d_pm if k < d_off + sz and d_off < k + 8]:
                    del d_pm[soff]
                for new_k, orig_v in snap_ptrs:
                    d_pm[new_k] = orig_v
                d_sm = ssa_slot_mem.setdefault(d_root, {})
                for soff in [k for k in d_sm if k < d_off + sz and d_off < k + 8]:
                    del d_sm[soff]
                for new_k, orig_ssa in snap_ssas:
                    d_sm[new_k] = orig_ssa
                _propagate_alias_invalidation(d_root, d_off, sz)
            elif dst_p in ptr_origin and not ptr_origin[dst_p][2] and 0 <= sz <= 65536:
                d_root, d_off, _ = ptr_origin[dst_p]
                _invalidate_range(d_root, d_off, sz)
            else:
                _clear_mem_state()
            out_lines.append(ln)
            continue

        m_mca = _MEMCPY_ANY_DST_RE.match(ln)
        if m_mca:
            dst_p, sz_tok = m_mca.groups()
            sz_tok_c = sz_tok.strip()
            if dst_p in ptr_origin:
                d_root, d_off, d_dyns = ptr_origin[dst_p]
                sz_c = _eval_int(sz_tok_c, 64)
                # LLVM semantics: valid memmove/memcpy into a local alloca implies `0 <= sz <= 65536`!
                if sz_c is None and sz_tok_c.startswith("%"):
                    u_bound[sz_tok_c] = min(u_bound.get(sz_tok_c, 65536), 65536)
                if not d_dyns and sz_c is not None and 0 <= sz_c <= 65536:
                    _invalidate_range(d_root, d_off, sz_c)
                elif not d_dyns:
                    _invalidate_from(d_root, d_off)
                else:
                    dyn_ub = _dyn_terms_upper_bound(d_dyns)
                    if dyn_ub is not None:
                        max_e = (d_off + dyn_ub + sz_c) if (sz_c is not None and 0 <= sz_c <= 65536) else None
                        _invalidate_from(d_root, d_off, max_e)
                    else:
                        _clear_roots((d_root,))
            else:
                alias_roots = set(globally_escaped) | set(tainted_by_alloca.get(dst_p, ()))
                if alias_roots:
                    _clear_roots(alias_roots)
            out_lines.append(ln)
            continue

        # 4. Standalone `inttoptr` (constant literal OR propagated constant SSA OR stack/scratch int_origin)
        m_cdef = _INTTOPTR_DEF_RE.match(ln)
        if m_cdef:
            dst = m_cdef.group(1)
            cva = int(m_cdef.group(2)) & 0xFFFFFFFFFFFFFFFF
            ms = match_scratch(cva) if s_ranges else None
            if ms is not None and ms[0] in avail_scratch:
                sname, soff = ms
                out_lines.append(f"  {dst} = getelementptr i8, ptr {sname}, i64 {soff} ; unified scratch va 0x{cva:x}")
                ptr_origin[dst] = (sname, soff, ())
                changes += 1
                continue
            ptr_consts[dst] = cva
            out_lines.append(ln)
            continue

        m_i2p = _INTTOPTR_SSA_RE.match(ln)
        if m_i2p:
            dst, src_i = m_i2p.groups()
            if src_i in int_origin:
                root, c0, dyns = int_origin[src_i]
                if not dyns:
                    off_val = str(c0)
                else:
                    cur = dyns[0]
                    for dt in dyns[1:]:
                        nt = next_tmp()
                        out_lines.append(f"  {nt} = add i64 {cur}, {dt}")
                        cur = nt
                    if c0 != 0:
                        nt = next_tmp()
                        out_lines.append(f"  {nt} = add i64 {cur}, {c0}")
                        cur = nt
                    off_val = cur
                out_lines.append(f"  {dst} = getelementptr i8, ptr {root}, i64 {off_val} ; unified stack ptr")
                ptr_origin[dst] = (root, c0, dyns)
                changes += 1
                continue
            cva = _eval_int(src_i, 64)
            if cva is not None:
                ms = match_scratch(cva) if s_ranges else None
                if ms is not None and ms[0] in avail_scratch:
                    sname, soff = ms
                    out_lines.append(f"  {dst} = getelementptr i8, ptr {sname}, i64 {soff} ; unified const scratch va 0x{cva:x}")
                    ptr_origin[dst] = (sname, soff, ())
                    changes += 1
                    continue
                ptr_consts[dst] = cva
            elif src_i in small_vals and small_vals[src_i][0] == 64:
                ptr_small_ro[dst] = (src_i, small_vals[src_i][1])
            out_lines.append(ln)
            continue

        # 5. Inline `load ... ptr inttoptr (i64 <va> to ptr)` -> scratch forward OR RO fold
        m_inl = _LOAD_INLINE_INTTOPTR_RE.match(ln)
        if m_inl:
            dst, bits_s, va_s = m_inl.groups()
            bits = int(bits_s)
            va = int(va_s) & 0xFFFFFFFFFFFFFFFF
            ms = match_scratch(va) if s_ranges else None
            if ms is not None and ms[0] in avail_scratch:
                sname, soff = ms
                uval = _read_alloca_const(sname, soff, bits)
                if uval is not None:
                    sval = _signed(uval, bits)
                    out_lines.append(f"  {dst} = add i{bits} {sval}, 0 ; unified inline scratch load ({sname}+{soff})")
                    int_consts[dst] = (uval, bits)
                    changes += 1
                    continue
                gt = next_tmp()
                out_lines.append(f"  {gt} = getelementptr i8, ptr {sname}, i64 {soff} ; unified inline scratch va 0x{va:x}")
                new_ln = _INLINE_INTTOPTR_USE_RE.sub(f"ptr {gt}", ln, count=1)
                out_lines.append(new_ln)
                changes += 1
                continue
            val = _read_ro_int(image, va, bits, ro_extra, blobs)
            if val is not None:
                out_lines.append(f"  {dst} = add i{bits} {val}, 0 ; unified RO load @ 0x{va:x}")
                int_consts[dst] = (val & _mask(bits), bits)
                changes += 1
                continue
            out_lines.append(ln)
            continue

        # 6. Inline `store iN <val>, ptr inttoptr (i64 <va> to ptr)` -> scratch GEP + byte_mem update
        if s.startswith("store ") and "inttoptr (" in s:
            m_ist = re.match(
                r"^\s*store\s+(?:volatile\s+)?i(8|16|32|64)\s+([^,]+),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)",
                ln,
            )
            if m_ist:
                bits_s, val_tok, va_s = m_ist.groups()
                bits = int(bits_s)
                va = int(va_s) & 0xFFFFFFFFFFFFFFFF
                ms = match_scratch(va) if s_ranges else None
                if ms is not None and ms[0] in avail_scratch:
                    sname, soff = ms
                    gt = next_tmp()
                    out_lines.append(f"  {gt} = getelementptr i8, ptr {sname}, i64 {soff} ; unified inline scratch store 0x{va:x}")
                    new_ln = _INLINE_INTTOPTR_USE_RE.sub(f"ptr {gt}", ln, count=1)
                    out_lines.append(new_ln)
                    cv = _eval_int(val_tok, bits)
                    _write_alloca_const(sname, soff, bits, cv)
                    changes += 1
                    continue
            _clear_mem_state()
            out_lines.append(ln)
            continue

        # 7. Regular `store` to SSA pointer (including `i128`/vector stores & capture-sound external store exemption!)
        m_st = _STORE_RE.match(ln)
        if m_st:
            bits_s, val_tok, dst_p = m_st.groups()
            bits = int(bits_s)
            val_clean = val_tok.strip()
            if dst_p in ptr_origin:
                root, off, dyns = ptr_origin[dst_p]
                if not dyns:
                    cv = _eval_int(val_clean, bits)
                    _write_alloca_const(root, off, bits, cv)
                    if bits == 64:
                        if val_clean in int_origin:
                            ptr_slot_mem.setdefault(root, {})[off] = int_origin[val_clean]
                        if cv is None and val_clean.startswith("%"):
                            ssa_slot_mem.setdefault(root, {})[off] = val_clean
                else:
                    dyn_ub = _dyn_terms_upper_bound(dyns)
                    if dyn_ub is not None:
                        _invalidate_from(root, off, off + dyn_ub + (bits // 8))
                    else:
                        _clear_roots((root,))
            else:
                # Capture-sound: an external store can ONLY alias a local alloca if
                # that alloca has already globally escaped OR taints `dst_p`!
                alias_roots = set(globally_escaped) | set(tainted_by_alloca.get(dst_p, ()))
                if alias_roots:
                    _clear_roots(alias_roots)
            out_lines.append(ln)
            continue
        if s.startswith("store "):
            m_as = _any_store_re.match(ln)
            if m_as:
                ty_s, val_tok, dst_p = m_as.groups()
                val_clean = val_tok.strip()
                if dst_p in ptr_origin:
                    root, off, dyns = ptr_origin[dst_p]
                    if not dyns and ty_s == "i128":
                        if val_clean == "0":
                            bm = byte_mem.setdefault(root, {})
                            for b in range(16):
                                bm[off + b] = 0
                            pm = ptr_slot_mem.get(root)
                            if pm:
                                for soff in [k for k in pm if k < off + 16 and off < k + 8]:
                                    del pm[soff]
                            sm = ssa_slot_mem.get(root)
                            if sm:
                                for soff in [k for k in sm if k < off + 16 and off < k + 8]:
                                    del sm[soff]
                            _propagate_alias_invalidation(root, off, 16)
                        else:
                            _invalidate_range(root, off, 16)
                    else:
                        _clear_roots((root,))
                else:
                    alias_roots = set(globally_escaped) | set(tainted_by_alloca.get(dst_p, ()))
                    if alias_roots:
                        _clear_roots(alias_roots)
            else:
                _clear_mem_state()
            out_lines.append(ln)
            continue

        # 8. Regular `load` from SSA pointer (alloca byte-forward, pointer-slot reload, 2..4-way table select, OR RO fold)
        m_ld = _LOAD_PTR_SSA_RE.match(ln)
        if m_ld:
            dst, bits_s, src_p = m_ld.groups()
            bits = int(bits_s)
            if src_p in ptr_origin and not ptr_origin[src_p][2]:
                root, off, _ = ptr_origin[src_p]
                uval = _read_alloca_const(root, off, bits)
                if uval is not None:
                    sval = _signed(uval, bits)
                    out_lines.append(f"  {dst} = add i{bits} {sval}, 0 ; unified alloca forward ({root}+{off})")
                    int_consts[dst] = (uval, bits)
                    changes += 1
                    continue
                if bits == 64 and off in ptr_slot_mem.get(root, {}):
                    int_origin[dst] = ptr_slot_mem[root][off]
                if bits == 64 and off in ssa_slot_mem.get(root, {}):
                    fwd_ssa = ssa_slot_mem[root][off]
                    out_lines.append(f"  {dst} = add i64 {fwd_ssa}, 0 ; unified ssa forward ({root}+{off})")
                    if fwd_ssa in int_origin:
                        int_origin[dst] = int_origin[fwd_ssa]
                    if fwd_ssa in small_vals:
                        small_vals[dst] = small_vals[fwd_ssa]
                    changes += 1
                    continue
            if src_p in ptr_small_offs:
                root, off_ssa, byte_offs, raw_svals = ptr_small_offs[src_p]
                cand_uvals = [_read_alloca_const(root, bo, bits) for bo in byte_offs]
                if all(v is not None for v in cand_uvals):
                    uvals = [int(v) for v in cand_uvals if v is not None]
                    if len(set(uvals)) == 1:
                        sval = _signed(uvals[0], bits)
                        out_lines.append(f"  {dst} = add i{bits} {sval}, 0 ; unified invariant small-set load ({root})")
                        int_consts[dst] = (uvals[0], bits)
                        changes += 1
                        continue
                    # Sound exact rewrite into nested `icmp eq` + `select` (eliminates dynamic %stack alias!)
                    acc = str(_signed(uvals[-1], bits))
                    for k in range(len(uvals) - 2, -1, -1):
                        cmp_t = next_tmp()
                        out_lines.append(f"  {cmp_t} = icmp eq i64 {off_ssa}, {raw_svals[k]}")
                        sel_t = dst if k == 0 else next_tmp()
                        sval_k = _signed(uvals[k], bits)
                        out_lines.append(
                            f"  {sel_t} = select i1 {cmp_t}, i{bits} {sval_k}, i{bits} {acc} ; unified VM table select ({root})"
                        )
                        acc = sel_t
                    small_vals[dst] = (bits, tuple(dict.fromkeys(uvals)))
                    changes += 1
                    continue
            if src_p in ptr_consts:
                va = ptr_consts[src_p]
                val = _read_ro_int(image, va, bits, ro_extra, blobs)
                if val is not None:
                    out_lines.append(f"  {dst} = add i{bits} {val}, 0 ; unified RO load @ 0x{va:x}")
                    int_consts[dst] = (val & _mask(bits), bits)
                    changes += 1
                    continue
            if fold_small_ro and src_p in ptr_small_ro:
                va_ssa, cand_vas = ptr_small_ro[src_p]
                ro_vals = [_read_ro_int(image, va, bits, ro_extra, blobs) for va in cand_vas]
                if all(v is not None for v in ro_vals):
                    iv_list = [int(v) for v in ro_vals if v is not None]
                    if len(set(iv_list)) == 1:
                        out_lines.append(f"  {dst} = add i{bits} {iv_list[0]}, 0 ; unified invariant small-set RO load")
                        int_consts[dst] = (iv_list[0] & _mask(bits), bits)
                        changes += 1
                        continue
                    acc = str(iv_list[-1])
                    for k in range(len(iv_list) - 2, -1, -1):
                        cmp_t = next_tmp()
                        out_lines.append(f"  {cmp_t} = icmp eq i64 {va_ssa}, {_signed(cand_vas[k], 64)}")
                        sel_t = dst if k == 0 else next_tmp()
                        out_lines.append(
                            f"  {sel_t} = select i1 {cmp_t}, i{bits} {iv_list[k]}, i{bits} {acc} ; unified RO table select"
                        )
                        acc = sel_t
                    small_vals[dst] = (bits, tuple(dict.fromkeys(v & _mask(bits) for v in iv_list)))
                    changes += 1
                    continue
            out_lines.append(ln)
            continue

        # 9. Overflow intrinsics (both pointer provenance AND constant propagation!)
        m_ov = _OV_CALL_ANY_RE.match(ln)
        if m_ov:
            dst, bits_s, op, a_tok, b_tok = m_ov.groups()
            bits = int(bits_s)
            a_tok, b_tok = a_tok.strip(), b_tok.strip()
            is_add = op in ("uadd", "sadd")
            if bits == 64:
                if a_tok in int_origin and b_tok not in int_origin:
                    root, c0, dyns = int_origin[a_tok]
                    ci = _eval_int(b_tok, 64)
                    if ci is not None:
                        sci = _signed(ci, 64)
                        ov_ptr_origin[dst] = (root, c0 + sci if is_add else c0 - sci, dyns)
                    elif is_add:
                        ov_ptr_origin[dst] = (root, c0, dyns + (b_tok,))
                elif is_add and b_tok in int_origin and a_tok not in int_origin:
                    root, c0, dyns = int_origin[b_tok]
                    ci = _eval_int(a_tok, 64)
                    if ci is not None:
                        ov_ptr_origin[dst] = (root, c0 + _signed(ci, 64), dyns)
                    else:
                        ov_ptr_origin[dst] = (root, c0, dyns + (a_tok,))
                elif (not is_add) and b_tok in int_origin and a_tok not in int_origin:
                    root, c0, dyns = int_origin[b_tok]
                    ci = _eval_int(a_tok, 64)
                    if ci is not None and not dyns:
                        ov_neg_ptr_origin[dst] = (root, _signed(ci, 64) - c0, ())
                elif a_tok in neg_int_origin and b_tok not in neg_int_origin:
                    root, c0, dyns = neg_int_origin[a_tok]
                    ci = _eval_int(b_tok, 64)
                    if ci is not None and not dyns:
                        sci = _signed(ci, 64)
                        ov_neg_ptr_origin[dst] = (root, c0 + sci if is_add else c0 - sci, ())
                elif b_tok in neg_int_origin and a_tok not in neg_int_origin:
                    root, c0, dyns = neg_int_origin[b_tok]
                    ci = _eval_int(a_tok, 64)
                    if ci is not None and not dyns:
                        sci = _signed(ci, 64)
                        if is_add:
                            ov_neg_ptr_origin[dst] = (root, c0 + sci, ())
                        else:
                            # K - (-root + c0) == +root + (K - c0)
                            ov_ptr_origin[dst] = (root, sci - c0, ())
            if bits == 64 and op == "usub":
                bc = _eval_int(b_tok, 64)
                if bc is not None and 0 < bc <= _U63_MAX and a_tok.startswith("%"):
                    ov_usub_defs[dst] = (a_tok, bc)
            av, bv = _eval_int(a_tok, bits), _eval_int(b_tok, bits)
            if av is not None and bv is not None:
                m = _mask(bits)
                if op == "uadd":
                    tot = av + bv
                    ov_consts[dst] = (tot & m, bits, 1 if tot > m else 0)
                elif op == "usub":
                    ov_consts[dst] = ((av - bv) & m, bits, 1 if av < bv else 0)
                elif op == "sadd":
                    sa, sb = _signed(av, bits), _signed(bv, bits)
                    sr = sa + sb
                    lo_s, hi_s = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
                    ov_consts[dst] = (sr & m, bits, 1 if (sr < lo_s or sr > hi_s) else 0)
                else:
                    sa, sb = _signed(av, bits), _signed(bv, bits)
                    sr = sa - sb
                    lo_s, hi_s = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
                    ov_consts[dst] = (sr & m, bits, 1 if (sr < lo_s or sr > hi_s) else 0)
            out_lines.append(ln)
            continue

        m_ex = _EXTRACT_OV_ANY_RE.match(ln)
        if m_ex:
            dst, bits_s, pair_ssa, idx_s = m_ex.groups()
            if idx_s == "0" and bits_s == "64" and pair_ssa in ov_ptr_origin:
                int_origin[dst] = ov_ptr_origin[pair_ssa]
            if idx_s == "0" and bits_s == "64" and pair_ssa in ov_neg_ptr_origin:
                neg_int_origin[dst] = ov_neg_ptr_origin[pair_ssa]
            if idx_s == "1" and pair_ssa in ov_usub_defs:
                vx, vc = ov_usub_defs[pair_ssa]
                icmp_defs[dst] = ("ult", vx, vc)
            if pair_ssa in ov_consts:
                ru, b, ovb = ov_consts[pair_ssa]
                if idx_s == "0":
                    int_consts[dst] = (ru, b)
                else:
                    int_consts[dst] = (ovb, 1)
            out_lines.append(ln)
            continue

        # 10. Pure scalar intrinsics (umax/umin/smax/smin/bswap/ctpop/fshl/fshr) & external calls
        m_mm = _INTR_MINMAX_RE.match(ln)
        if m_mm:
            dst, bits_s, op, a_t, b_t = m_mm.groups()
            bits = int(bits_s)
            av, bv = _eval_int(a_t, bits), _eval_int(b_t, bits)
            if av is not None and bv is not None:
                if op == "umax":
                    rv = max(av, bv)
                elif op == "umin":
                    rv = min(av, bv)
                elif op == "smax":
                    rv = (max(_signed(av, bits), _signed(bv, bits))) & _mask(bits)
                else:
                    rv = (min(_signed(av, bits), _signed(bv, bits))) & _mask(bits)
                int_consts[dst] = (rv, bits)
            out_lines.append(ln)
            continue

        m_un = _INTR_UNARY_RE.match(ln)
        if m_un:
            dst, bits_s, op, a_t = m_un.groups()
            bits = int(bits_s)
            av = _eval_int(a_t, bits)
            if av is not None:
                if op == "ctpop":
                    int_consts[dst] = (bin(av).count("1"), bits)
                elif op == "bswap":
                    nb = bits // 8
                    bs = av.to_bytes(nb, "little")[::-1]
                    int_consts[dst] = (int.from_bytes(bs, "little"), bits)
            out_lines.append(ln)
            continue

        m_fsh = _INTR_FSH_RE.match(ln)
        if m_fsh:
            dst, bits_s, op, a_t, b_t, c_t = m_fsh.groups()
            bits = int(bits_s)
            av, bv, cv = _eval_int(a_t, bits), _eval_int(b_t, bits), _eval_int(c_t, bits)
            if av is not None and bv is not None and cv is not None:
                sh = cv % bits
                comb = (av << bits) | bv
                if op == "fshl":
                    rv = ((comb << sh) >> bits) & _mask(bits)
                else:
                    rv = (comb >> sh) & _mask(bits)
                int_consts[dst] = (rv, bits)
            out_lines.append(ln)
            continue

        if "call " in s and not s.startswith(";"):
            m_ij = _IND_JMP_ANCHOR_RE.match(ln)
            if m_ij:
                t_tok, e_tok = m_ij.groups()
                tv, ev = _eval_int(t_tok, 64), _eval_int(e_tok, 64)
                if tv is not None and ev is not None and tv == ev:
                    changes += 1
                    continue
                out_lines.append(ln)
                continue
            if (
                not any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES)
                and "@__artex_keep_scratch" not in s
                and "@__artex_vm_bail" not in s
                and "@__artex_ind_jmp" not in s
            ):
                m_ec = _EXT_CALL_PARSE_RE.match(ln)
                cname_l = m_ec.group(1).lower() if m_ec else ""
                if cname_l in _WIN32_STACK_READONLY_APIS or cname_l in non_deref_callees:
                    pass  # Provably never mutates caller `%stack` slots!
                elif m_ec and cname_l in _WIN32_OUT_PTR_APIS:
                    out_map = _WIN32_OUT_PTR_APIS[cname_l]
                    raw_args = [p.strip().split()[-1] for p in m_ec.group(2).split(",") if p.strip()]
                    exact_ok = True
                    for aidx, msz in out_map.items():
                        if aidx >= len(raw_args):
                            continue
                        atok = raw_args[aidx]
                        loc_o = ptr_origin.get(atok) or int_origin.get(atok)
                        if loc_o is not None:
                            r_o, c_o, d_o = loc_o
                            if not d_o:
                                _invalidate_range(r_o, c_o, msz)
                            else:
                                _clear_roots((r_o,))
                        elif atok in int_consts and int_consts[atok][0] == 0:
                            pass  # NULL optional out-pointer
                        elif _parse_int(atok) == 0:
                            pass
                        else:
                            # Sound: only invalidate allocas that have escaped or taint `atok`!
                            bad_r = set(globally_escaped) | set(tainted_by_alloca.get(atok, ()))
                            if bad_r:
                                _clear_roots(bad_r)
                    if not exact_ok:
                        _clear_mem_state()
                else:
                    if globally_escaped:
                        _clear_roots(globally_escaped)
            out_lines.append(ln)
            continue

        # 11. Integer arithmetic/bitwise/cast/icmp/select (both stack provenance AND constant prop!)
        m_add = _ADD_I64_RE.match(ln)
        if m_add:
            dst, a_t, b_t = m_add.groups()
            a_t, b_t = a_t.strip(), b_t.strip()
            if a_t in int_origin and b_t in neg_int_origin:
                ra, ca, da = int_origin[a_t]
                rb, cb, db = neg_int_origin[b_t]
                if ra == rb and not da and not db:
                    s_val = ca + cb
                    out_lines.append(f"  {dst} = add i64 {s_val}, 0 ; unified signed stack ptr cancel")
                    int_consts[dst] = (s_val & 0xFFFFFFFFFFFFFFFF, 64)
                    changes += 1
                    continue
            elif b_t in int_origin and a_t in neg_int_origin:
                ra, ca, da = int_origin[b_t]
                rb, cb, db = neg_int_origin[a_t]
                if ra == rb and not da and not db:
                    s_val = ca + cb
                    out_lines.append(f"  {dst} = add i64 {s_val}, 0 ; unified signed stack ptr cancel")
                    int_consts[dst] = (s_val & 0xFFFFFFFFFFFFFFFF, 64)
                    changes += 1
                    continue
            elif a_t in int_origin and b_t not in int_origin:
                root, c0, dyns = int_origin[a_t]
                ci = _eval_int(b_t, 64)
                if ci is not None:
                    int_origin[dst] = (root, c0 + _signed(ci, 64), dyns)
                else:
                    int_origin[dst] = (root, c0, dyns + (b_t,))
            elif b_t in int_origin and a_t not in int_origin:
                root, c0, dyns = int_origin[b_t]
                ci = _eval_int(a_t, 64)
                if ci is not None:
                    int_origin[dst] = (root, c0 + _signed(ci, 64), dyns)
                else:
                    int_origin[dst] = (root, c0, dyns + (a_t,))
            elif a_t in neg_int_origin and b_t not in neg_int_origin:
                root, c0, dyns = neg_int_origin[a_t]
                ci = _eval_int(b_t, 64)
                if ci is not None and not dyns:
                    neg_int_origin[dst] = (root, c0 + _signed(ci, 64), ())
            elif b_t in neg_int_origin and a_t not in neg_int_origin:
                root, c0, dyns = neg_int_origin[b_t]
                ci = _eval_int(a_t, 64)
                if ci is not None and not dyns:
                    neg_int_origin[dst] = (root, c0 + _signed(ci, 64), ())
            else:
                av, bv = _eval_int(a_t, 64), _eval_int(b_t, 64)
                if av is not None and bv is not None:
                    int_consts[dst] = ((av + bv) & 0xFFFFFFFFFFFFFFFF, 64)
                else:
                    sa, sb = _get_val_set(a_t, 64), _get_val_set(b_t, 64)
                    if sa and sb and len(sa) * len(sb) <= 4:
                        comb = tuple(dict.fromkeys(((x + y) & 0xFFFFFFFFFFFFFFFF) for x in sa for y in sb))
                        if len(comb) == 1:
                            int_consts[dst] = (comb[0], 64)
                        elif 2 <= len(comb) <= 4:
                            small_vals[dst] = (64, comb)
            out_lines.append(ln)
            continue

        m_sub = _SUB_I64_RE.match(ln)
        if m_sub:
            dst, a_t, b_t = m_sub.groups()
            a_t, b_t = a_t.strip(), b_t.strip()
            if a_t in int_origin and b_t not in int_origin:
                root, c0, dyns = int_origin[a_t]
                ci = _eval_int(b_t, 64)
                if ci is not None:
                    int_origin[dst] = (root, c0 - _signed(ci, 64), dyns)
            elif a_t in int_origin and b_t in int_origin:
                ra, ca, da = int_origin[a_t]
                rb, cb, db = int_origin[b_t]
                if ra == rb and da == db:
                    diff = ca - cb
                    out_lines.append(f"  {dst} = add i64 {diff}, 0 ; unified stack ptr diff")
                    int_consts[dst] = (diff & 0xFFFFFFFFFFFFFFFF, 64)
                    changes += 1
                    continue
            elif b_t in neg_int_origin and a_t not in neg_int_origin:
                # K - (-root + c0) == +root + (K - c0)  (e.g. `-9 - ((~rsp) + 56) == rsp - 64`)
                root, c0, dyns = neg_int_origin[b_t]
                ci = _eval_int(a_t, 64)
                if ci is not None and not dyns:
                    int_origin[dst] = (root, _signed(ci, 64) - c0, ())
            elif b_t in int_origin and a_t not in int_origin:
                # K - (+root + c0) == -root + (K - c0)
                root, c0, dyns = int_origin[b_t]
                ci = _eval_int(a_t, 64)
                if ci is not None and not dyns:
                    neg_int_origin[dst] = (root, _signed(ci, 64) - c0, ())
            elif a_t in neg_int_origin and b_t not in neg_int_origin:
                root, c0, dyns = neg_int_origin[a_t]
                ci = _eval_int(b_t, 64)
                if ci is not None and not dyns:
                    neg_int_origin[dst] = (root, c0 - _signed(ci, 64), ())
            elif a_t in neg_int_origin and b_t in neg_int_origin:
                ra, ca, da = neg_int_origin[a_t]
                rb, cb, db = neg_int_origin[b_t]
                if ra == rb and not da and not db:
                    diff = ca - cb
                    out_lines.append(f"  {dst} = add i64 {diff}, 0 ; unified neg stack ptr diff")
                    int_consts[dst] = (diff & 0xFFFFFFFFFFFFFFFF, 64)
                    changes += 1
                    continue
            else:
                av, bv = _eval_int(a_t, 64), _eval_int(b_t, 64)
                if av is not None and bv is not None:
                    int_consts[dst] = ((av - bv) & 0xFFFFFFFFFFFFFFFF, 64)
                else:
                    sa, sb = _get_val_set(a_t, 64), _get_val_set(b_t, 64)
                    if sa and sb and len(sa) * len(sb) <= 4:
                        comb = tuple(dict.fromkeys(((x - y) & 0xFFFFFFFFFFFFFFFF) for x in sa for y in sb))
                        if len(comb) == 1:
                            int_consts[dst] = (comb[0], 64)
                        elif 2 <= len(comb) <= 4:
                            small_vals[dst] = (64, comb)
            out_lines.append(ln)
            continue

        m_and = _AND_I64_RE.match(ln)
        if m_and:
            dst, a_t, b_t = m_and.groups()
            a_t, b_t = a_t.strip(), b_t.strip()
            _ca, _cb = _eval_int(a_t, 64), _eval_int(b_t, 64)
            for _cm in (_ca, _cb):
                if _cm is not None and 0 <= _cm <= _U63_MAX:
                    u_bound[dst] = min(u_bound.get(dst, _cm), _cm)
            if a_t in int_origin and b_t in int_origin and int_origin[a_t] == int_origin[b_t]:
                int_origin[dst] = int_origin[a_t]
                out_lines.append(ln)
                continue
            if a_t in neg_int_origin and b_t in neg_int_origin and neg_int_origin[a_t] == neg_int_origin[b_t]:
                neg_int_origin[dst] = neg_int_origin[a_t]
                out_lines.append(ln)
                continue
            src_tok, mask_tok = (a_t, b_t) if a_t in int_origin else ((b_t, a_t) if b_t in int_origin else ("", ""))
            if src_tok:
                root, c0, dyns = int_origin[src_tok]
                mi = _eval_int(mask_tok, 64)
                if mi is not None and not dyns:
                    cleared = (~mi) & 0xFFFFFFFFFFFFFFFF
                    s_mi = _signed(mi, 64)
                    if root in derived_base_info:
                        _pr, _esh, c_sh, d_al = derived_base_info[root]
                        if cleared < d_al and (d_al & (d_al - 1)) == 0:
                            int_origin[dst] = (root, ((c0 + c_sh) & s_mi) - c_sh, ())
                            out_lines.append(ln)
                            continue
                    else:
                        avail_al = alloca_align_u.get(root, 64 if root.startswith("%stack") else 16)
                        if cleared < avail_al and (avail_al & (avail_al - 1)) == 0:
                            int_origin[dst] = (root, c0 & s_mi, ())
                            out_lines.append(ln)
                            continue
            av, bv = _eval_int(a_t, 64), _eval_int(b_t, 64)
            if av is not None and bv is not None:
                int_consts[dst] = (av & bv, 64)
            else:
                c_mask = av if av is not None else bv
                if c_mask is not None:
                    sv = _enum_bitmask_set(0, c_mask, 64)
                    if sv is not None:
                        small_vals[dst] = (64, sv)
                else:
                    sa, sb = _get_val_set(a_t, 64), _get_val_set(b_t, 64)
                    if sa and sb and len(sa) * len(sb) <= 4:
                        comb = tuple(dict.fromkeys((x & y) for x in sa for y in sb))
                        if len(comb) == 1:
                            int_consts[dst] = (comb[0], 64)
                        elif 2 <= len(comb) <= 4:
                            small_vals[dst] = (64, comb)
            out_lines.append(ln)
            continue

        m_zx = _ZEXT_RE.match(ln)
        if m_zx:
            dst, b1, src, b2 = m_zx.groups()
            b1i, b2i = int(b1), int(b2)
            if b2i == 64 and b1i < 63:
                u_bound[dst] = (1 << b1i) - 1
            sv = _eval_int(src, b1i)
            if sv is not None:
                int_consts[dst] = (sv, b2i)
            elif b1i == 1:
                small_vals[dst] = (b2i, (0, 1))
            elif src in small_vals and small_vals[src][0] == b1i:
                small_vals[dst] = (b2i, tuple(dict.fromkeys(v & _mask(b1i) for v in small_vals[src][1])))
            out_lines.append(ln)
            continue

        m_sx = _SEXT_RE.match(ln)
        if m_sx:
            dst, b1, src, b2 = m_sx.groups()
            b1i, b2i = int(b1), int(b2)
            sv = _eval_int(src, b1i)
            if sv is not None:
                int_consts[dst] = (_signed(sv, b1i) & _mask(b2i), b2i)
            elif b1i == 1:
                small_vals[dst] = (b2i, (0, _mask(b2i)))
            elif src in small_vals and small_vals[src][0] == b1i:
                small_vals[dst] = (b2i, tuple(dict.fromkeys((_signed(v, b1i) & _mask(b2i)) for v in small_vals[src][1])))
            out_lines.append(ln)
            continue

        m_tr = _TRUNC_RE.match(ln)
        if m_tr:
            dst, _b1, src, b2 = m_tr.groups()
            b2i = int(b2)
            sv = _eval_int(src, b2i)
            if sv is not None:
                int_consts[dst] = (sv, b2i)
            elif src in small_vals:
                comb = tuple(dict.fromkeys(v & _mask(b2i) for v in small_vals[src][1]))
                if len(comb) == 1:
                    int_consts[dst] = (comb[0], b2i)
                elif 2 <= len(comb) <= 4:
                    small_vals[dst] = (b2i, comb)
            out_lines.append(ln)
            continue

        m_ic = _ICMP_RE.match(ln)
        if m_ic:
            dst, pred, bits_s, a_t, b_t = m_ic.groups()
            bits = int(bits_s)
            a_t_c, b_t_c = a_t.strip(), b_t.strip()
            if bits == 64 and pred in ("eq", "ne", "ult", "ule", "ugt", "uge"):
                if a_t_c in int_origin and b_t_c in int_origin:
                    ra, oa, da = int_origin[a_t_c]
                    rb, ob, db = int_origin[b_t_c]
                    if not da and not db:
                        pa, sa_list = (
                            (derived_base_info[ra][0], derived_base_info[ra][1])
                            if ra in derived_base_info
                            else (ra, (0,))
                        )
                        pb, sb_list = (
                            (derived_base_info[rb][0], derived_base_info[rb][1])
                            if rb in derived_base_info
                            else (rb, (0,))
                        )
                        asz = alloca_sizes.get(pa)
                        if pa == pb and asz is not None:
                            if ra == rb:
                                if all(0 <= oa + s <= asz and 0 <= ob + s <= asz for s in sa_list):
                                    res_b = {
                                        "eq": oa == ob, "ne": oa != ob,
                                        "ult": oa < ob, "ule": oa <= ob, "ugt": oa > ob, "uge": oa >= ob,
                                    }[pred]
                                    out_lines.append(
                                        f"  {dst} = icmp eq i1 {'true' if res_b else 'false'}, true "
                                        f"; unified same-alloca bounds fold ({ra}+{oa} {pred} {ra}+{ob})"
                                    )
                                    int_consts[dst] = (1 if res_b else 0, 1)
                                    changes += 1
                                    continue
                            elif (
                                len(sa_list) * len(sb_list) <= 32
                                and all(0 <= oa + sa <= asz for sa in sa_list)
                                and all(0 <= ob + sb <= asz for sb in sb_list)
                            ):
                                cmp_map = {
                                    "eq": lambda x, y: x == y,
                                    "ne": lambda x, y: x != y,
                                    "ult": lambda x, y: x < y,
                                    "ule": lambda x, y: x <= y,
                                    "ugt": lambda x, y: x > y,
                                    "uge": lambda x, y: x >= y,
                                }
                                cmp_fn = cmp_map[pred]
                                outs = {cmp_fn(oa + sa, ob + sb) for sa in sa_list for sb in sb_list}
                                if len(outs) == 1:
                                    res_b = next(iter(outs))
                                    out_lines.append(
                                        f"  {dst} = icmp eq i1 {'true' if res_b else 'false'}, true "
                                        f"; unified derived-alloca bounds fold ({ra}+{oa} {pred} {rb}+{ob})"
                                    )
                                    int_consts[dst] = (1 if res_b else 0, 1)
                                    changes += 1
                                    continue
            if bits == 64 and pred in ("ult", "ule", "ugt", "uge"):
                bc_i = _eval_int(b_t_c, 64)
                if bc_i is not None and 0 <= bc_i <= _U63_MAX and a_t_c.startswith("%"):
                    icmp_defs[dst] = (pred, a_t_c, bc_i)
            av, bv = _eval_int(a_t, bits), _eval_int(b_t, bits)
            if av is not None and bv is not None:
                sa, sb = _signed(av, bits), _signed(bv, bits)
                res_b = {
                    "eq": av == bv, "ne": av != bv,
                    "ult": av < bv, "ule": av <= bv, "ugt": av > bv, "uge": av >= bv,
                    "slt": sa < sb, "sle": sa <= sb, "sgt": sa > sb, "sge": sa >= sb,
                }[pred]
                int_consts[dst] = (1 if res_b else 0, 1)
            out_lines.append(ln)
            continue

        m_sel_i2p = _SELECT_PTR_I2P_RE.match(ln)
        if m_sel_i2p:
            dst, cond_t, a_va_s, b_va_s = m_sel_i2p.groups()
            cv = _eval_int(cond_t, 1)
            if cv is not None:
                va = (int(a_va_s) if cv else int(b_va_s)) & 0xFFFFFFFFFFFFFFFF
                ms = match_scratch(va) if s_ranges else None
                if ms is not None and ms[0] in avail_scratch:
                    sname, soff = ms
                    out_lines.append(
                        f"  {dst} = getelementptr i8, ptr {sname}, i64 {soff} ; unified const-select scratch va 0x{va:x}"
                    )
                    ptr_origin[dst] = (sname, soff, ())
                    changes += 1
                    continue
                ptr_consts[dst] = va
            out_lines.append(ln)
            continue

        m_sel_ptr = _SELECT_PTR_SSA_RE.match(ln)
        if m_sel_ptr:
            dst, cond_t, t_t, f_t = m_sel_ptr.groups()
            cond_c, t_c, f_c = cond_t.strip(), t_t.strip(), f_t.strip()
            cv = _eval_int(cond_c, 1)
            if cv is not None:
                pick = t_c if cv else f_c
                if pick in ptr_origin:
                    ptr_origin[dst] = ptr_origin[pick]
                elif pick in ptr_consts:
                    ptr_consts[dst] = ptr_consts[pick]
                elif pick in ptr_small_offs:
                    ptr_small_offs[dst] = ptr_small_offs[pick]
                elif pick in ptr_small_ro:
                    ptr_small_ro[dst] = ptr_small_ro[pick]
                out_lines.append(ln)
                continue
            if t_c in ptr_origin and f_c in ptr_origin:
                rt, ct, dt = ptr_origin[t_c]
                rf, cf, df = ptr_origin[f_c]
                if rt == rf and rt in entry_roots_fn and not dt and not df:
                    if ct == cf:
                        out_lines.append(
                            f"  {dst} = getelementptr i8, ptr {rt}, i64 {ct} ; unified zero-delta stack select"
                        )
                        ptr_origin[dst] = (rt, ct, ())
                        tainted_by_alloca[dst] = {rt}
                        changes += 1
                        continue
                    skey = (rt, cond_c, cf - ct)
                    if skey in blk_sel_emitted:
                        base_ssa = blk_sel_emitted[skey]
                        out_lines.append(
                            f"  {dst} = getelementptr i8, ptr {base_ssa}, i64 {ct} ; unified factored stack select"
                        )
                        ptr_origin[dst] = (base_ssa, ct, ())
                        tainted_by_alloca[dst] = {rt}
                        changes += 1
                        continue
                    if skey in blk_sel_pending:
                        p_idx, p_dst, p_ct = blk_sel_pending.pop(skey)
                        d_ssa = next_tmp("%__ssel_d_")
                        base_ssa = next_tmp("%__ssel_base_")
                        blk_sel_emitted[skey] = base_ssa
                        root_al = alloca_align_u.get(rt, 64 if rt.startswith("%stack") else 16)
                        uniq_d = (0, cf - ct)
                        d_al_s = _pow2_delta_align(root_al, uniq_d)
                        alloca_align_u[base_ssa] = d_al_s
                        derived_base_info[base_ssa] = (rt, uniq_d, 0, d_al_s)
                        root_children.setdefault(rt, []).append(base_ssa)
                        tainted_by_alloca[base_ssa] = {rt}
                        ptr_origin[base_ssa] = (base_ssa, 0, ())
                        out_lines[p_idx] = "\n".join([
                            f"  {d_ssa} = select i1 {cond_c}, i64 0, i64 {cf - ct}",
                            f"  {base_ssa} = getelementptr i8, ptr {rt}, i64 {d_ssa} ; unified stack-select base ({rt})",
                            f"  {p_dst} = getelementptr i8, ptr {base_ssa}, i64 {p_ct} ; unified factored stack select",
                        ])
                        ptr_origin[p_dst] = (base_ssa, p_ct, ())
                        tainted_by_alloca[p_dst] = {rt}
                        out_lines.append(
                            f"  {dst} = getelementptr i8, ptr {base_ssa}, i64 {ct} ; unified factored stack select"
                        )
                        ptr_origin[dst] = (base_ssa, ct, ())
                        tainted_by_alloca[dst] = {rt}
                        changes += 2
                        continue
                    blk_sel_pending[skey] = (len(out_lines), dst, ct)
            out_lines.append(ln)
            continue

        m_sel = _SELECT_RE.match(ln)
        if m_sel:
            dst, cond_t, bits_s, t_t, f_t = m_sel.groups()
            bits = int(bits_s)
            cond_c, t_c, f_c = cond_t.strip(), t_t.strip(), f_t.strip()
            cv = _eval_int(cond_c, 1)
            if cv is not None:
                pick = t_c if cv else f_c
                chosen = _eval_int(pick, bits)
                if chosen is not None:
                    int_consts[dst] = (chosen, bits)
                elif bits == 64 and pick in int_origin:
                    int_origin[dst] = int_origin[pick]
            else:
                if bits == 64 and t_c in int_origin and f_c in int_origin:
                    rt, ct, dt = int_origin[t_c]
                    rf, cf, df = int_origin[f_c]
                    if rt == rf and rt in entry_roots_fn and not dt and not df:
                        if ct == cf:
                            int_origin[dst] = (rt, ct, ())
                        else:
                            skey = (rt, cond_c, cf - ct)
                            if skey in blk_sel_emitted:
                                int_origin[dst] = (blk_sel_emitted[skey], ct, ())
                            elif skey in blk_sel_pending:
                                p_idx, p_dst, p_ct = blk_sel_pending.pop(skey)
                                d_ssa = next_tmp("%__ssel_d_")
                                base_ssa = next_tmp("%__ssel_base_")
                                blk_sel_emitted[skey] = base_ssa
                                root_al = alloca_align_u.get(rt, 64 if rt.startswith("%stack") else 16)
                                uniq_d = (0, cf - ct)
                                alloca_align_u[base_ssa] = _pow2_delta_align(root_al, uniq_d)
                                derived_base_info[base_ssa] = (rt, uniq_d)
                                root_children.setdefault(rt, []).append(base_ssa)
                                tainted_by_alloca[base_ssa] = {rt}
                                ptr_origin[base_ssa] = (base_ssa, 0, ())
                                out_lines[p_idx] = "\n".join([
                                    f"  {d_ssa} = select i1 {cond_c}, i64 0, i64 {cf - ct}",
                                    f"  {base_ssa} = getelementptr i8, ptr {rt}, i64 {d_ssa} ; unified stack-select base ({rt})",
                                    f"  {p_dst} = getelementptr i8, ptr {base_ssa}, i64 {p_ct} ; unified factored stack select",
                                ])
                                ptr_origin[p_dst] = (base_ssa, p_ct, ())
                                tainted_by_alloca[p_dst] = {rt}
                                int_origin[dst] = (base_ssa, ct, ())
                                changes += 1
                            elif dst in _get_fn_i2p_deps():
                                d_ssa = next_tmp("%__ssel_d_")
                                base_ssa = next_tmp("%__ssel_base_")
                                blk_sel_emitted[skey] = base_ssa
                                root_al = alloca_align_u.get(rt, 64 if rt.startswith("%stack") else 16)
                                uniq_d = (0, cf - ct)
                                alloca_align_u[base_ssa] = _pow2_delta_align(root_al, uniq_d)
                                derived_base_info[base_ssa] = (rt, uniq_d)
                                root_children.setdefault(rt, []).append(base_ssa)
                                tainted_by_alloca[base_ssa] = {rt}
                                ptr_origin[base_ssa] = (base_ssa, 0, ())
                                out_lines.append(f"  {d_ssa} = select i1 {cond_c}, i64 0, i64 {cf - ct}")
                                out_lines.append(
                                    f"  {base_ssa} = getelementptr i8, ptr {rt}, i64 {d_ssa} ; unified stack-select base ({rt})"
                                )
                                int_origin[dst] = (base_ssa, ct, ())
                tv, fv = _eval_int(t_c, bits), _eval_int(f_c, bits)
                if tv is not None and fv is not None:
                    comb = tuple(dict.fromkeys((tv, fv)))
                    if len(comb) == 1:
                        int_consts[dst] = (comb[0], bits)
                    else:
                        small_vals[dst] = (bits, comb)
            out_lines.append(ln)
            continue

        m_bin = _BIT_BINOP_RE.match(ln)
        if m_bin:
            dst, op, bits_s, a_t, b_t = m_bin.groups()
            bits = int(bits_s)
            a_t_c, b_t_c = a_t.strip(), b_t.strip()
            av, bv = _eval_int(a_t, bits), _eval_int(b_t, bits)
            if bits == 64:
                if op == "or":
                    if a_t_c in int_origin and b_t_c in int_origin and int_origin[a_t_c] == int_origin[b_t_c]:
                        int_origin[dst] = int_origin[a_t_c]
                    elif a_t_c in neg_int_origin and b_t_c in neg_int_origin and neg_int_origin[a_t_c] == neg_int_origin[b_t_c]:
                        neg_int_origin[dst] = neg_int_origin[a_t_c]
                    else:
                        s_tok, k_val = (a_t_c, bv) if (a_t_c in int_origin and bv is not None) else ((b_t_c, av) if (b_t_c in int_origin and av is not None) else ("", None))
                        if s_tok and k_val is not None and not int_origin[s_tok][2]:
                            r0, c0, _ = int_origin[s_tok]
                            if r0 in derived_base_info:
                                _pr, _esh, c_sh, d_al = derived_base_info[r0]
                                if k_val < d_al and (d_al & (d_al - 1)) == 0:
                                    int_origin[dst] = (r0, ((c0 + c_sh) | k_val) - c_sh, ())
                            else:
                                avail_al = alloca_align_u.get(r0, 64 if r0.startswith("%stack") else 16)
                                if k_val < avail_al and (avail_al & (avail_al - 1)) == 0:
                                    int_origin[dst] = (r0, c0 | k_val, ())
                elif op == "xor":
                    # Exact two's-complement bitwise NOT involution: `~x == -x - 1 (mod 2^64)`
                    if bv == 0xFFFFFFFFFFFFFFFF:
                        if a_t_c in int_origin and not int_origin[a_t_c][2]:
                            r0, c0, _ = int_origin[a_t_c]
                            neg_int_origin[dst] = (r0, -1 - c0, ())
                        elif a_t_c in neg_int_origin and not neg_int_origin[a_t_c][2]:
                            r0, c0, _ = neg_int_origin[a_t_c]
                            int_origin[dst] = (r0, -1 - c0, ())
                    elif av == 0xFFFFFFFFFFFFFFFF:
                        if b_t_c in int_origin and not int_origin[b_t_c][2]:
                            r0, c0, _ = int_origin[b_t_c]
                            neg_int_origin[dst] = (r0, -1 - c0, ())
                        elif b_t_c in neg_int_origin and not neg_int_origin[b_t_c][2]:
                            r0, c0, _ = neg_int_origin[b_t_c]
                            int_origin[dst] = (r0, -1 - c0, ())
                    else:
                        s_tok, k_val = (a_t_c, bv) if (a_t_c in int_origin and bv is not None) else ((b_t_c, av) if (b_t_c in int_origin and av is not None) else ("", None))
                        if s_tok and k_val is not None and not int_origin[s_tok][2]:
                            r0, c0, _ = int_origin[s_tok]
                            if r0 in derived_base_info:
                                _pr, _esh, c_sh, d_al = derived_base_info[r0]
                                if k_val < d_al and (d_al & (d_al - 1)) == 0:
                                    int_origin[dst] = (r0, ((c0 + c_sh) ^ k_val) - c_sh, ())
                            else:
                                avail_al = alloca_align_u.get(r0, 64 if r0.startswith("%stack") else 16)
                                if k_val < avail_al and (avail_al & (avail_al - 1)) == 0:
                                    int_origin[dst] = (r0, c0 ^ k_val, ())
                if op == "lshr" and bv is not None and 1 <= bv < 64:
                    u_bound[dst] = (1 << (64 - bv)) - 1
                elif op == "shl" and bv is not None and 0 <= bv < 63 and a_t_c in u_bound:
                    sb_u = u_bound[a_t_c] << bv
                    if sb_u <= _U63_MAX:
                        u_bound[dst] = sb_u
                elif op == "add":
                    ua = av if (av is not None and 0 <= av <= _U63_MAX) else u_bound.get(a_t_c)
                    ub = bv if (bv is not None and 0 <= bv <= _U63_MAX) else u_bound.get(b_t_c)
                    if ua is not None and ub is not None and (ua + ub) <= _U63_MAX:
                        u_bound[dst] = ua + ub
            m = _mask(bits)
            if av is not None and bv is not None:
                res: Optional[int] = None
                if op == "add":
                    res = (av + bv) & m
                elif op == "sub":
                    res = (av - bv) & m
                elif op == "mul":
                    res = (av * bv) & m
                elif op == "xor":
                    res = (av ^ bv) & m
                elif op == "and":
                    res = (av & bv) & m
                elif op == "or":
                    res = (av | bv) & m
                elif op == "shl" and bv < bits:
                    res = (av << bv) & m
                elif op == "lshr" and bv < bits:
                    res = (av >> bv) & m
                elif op == "ashr" and bv < bits:
                    res = (_signed(av, bits) >> bv) & m
                if res is not None:
                    int_consts[dst] = (res, bits)
            else:
                # Track small value sets (size 2..4) through `or %x, -9`, `and %x, 8`, `shl`, `xor`, etc.
                c_known = av if av is not None else bv
                sv_mask: Optional[Tuple[int, ...]] = None
                if op == "or" and c_known is not None:
                    sv_mask = _enum_bitmask_set(c_known, (~c_known) & m, bits)
                elif op == "and" and c_known is not None:
                    sv_mask = _enum_bitmask_set(0, c_known, bits)
                if sv_mask is not None:
                    small_vals[dst] = (bits, sv_mask)
                else:
                    sa, sb = _get_val_set(a_t, bits), _get_val_set(b_t, bits)
                    if sa and sb and len(sa) * len(sb) <= 4:
                        vals_out: List[int] = []
                        ok_op = True
                        for x in sa:
                            for y in sb:
                                if op == "add":
                                    vals_out.append((x + y) & m)
                                elif op == "sub":
                                    vals_out.append((x - y) & m)
                                elif op == "mul":
                                    vals_out.append((x * y) & m)
                                elif op == "xor":
                                    vals_out.append((x ^ y) & m)
                                elif op == "and":
                                    vals_out.append((x & y) & m)
                                elif op == "or":
                                    vals_out.append((x | y) & m)
                                elif op == "shl" and y < bits:
                                    vals_out.append((x << y) & m)
                                elif op == "lshr" and y < bits:
                                    vals_out.append((x >> y) & m)
                                elif op == "ashr" and y < bits:
                                    vals_out.append((_signed(x, bits) >> y) & m)
                                else:
                                    ok_op = False
                                    break
                            if not ok_op:
                                break
                        if ok_op and vals_out:
                            comb = tuple(dict.fromkeys(vals_out))
                            if len(comb) == 1:
                                int_consts[dst] = (comb[0], bits)
                            elif 2 <= len(comb) <= 4:
                                small_vals[dst] = (bits, comb)
            out_lines.append(ln)
            continue

        m_brc = _br_cond_u_re.match(ln)
        if m_brc and cur_blk_lbl:
            c_ssa, lbl_t, lbl_f = m_brc.groups()
            if c_ssa in icmp_defs:
                pr, vx, vc = icmp_defs[c_ssa]
                if pr == "ult" and vc > 0:
                    blk_edge_bounds.setdefault((cur_blk_lbl, lbl_t), {})[vx] = vc - 1
                elif pr == "ule":
                    blk_edge_bounds.setdefault((cur_blk_lbl, lbl_t), {})[vx] = vc
                elif pr == "ugt":
                    blk_edge_bounds.setdefault((cur_blk_lbl, lbl_f), {})[vx] = vc
                elif pr == "uge" and vc > 0:
                    blk_edge_bounds.setdefault((cur_blk_lbl, lbl_f), {})[vx] = vc - 1
        out_lines.append(ln)

    return "\n".join(final_out_lines) + "\n", changes


# ---------------------------------------------------------------------------
# 5. Clang -O3 Runner & Mergen Fixpoint Driver
# ---------------------------------------------------------------------------

def find_windows_clang() -> Optional[str]:
    for cand in (r"C:\Program Files\LLVM\bin\clang.exe", shutil.which("clang")):
        if cand and os.path.exists(cand):
            return cand
    return None


def run_llvm_opt(ll_text: str, opt_level: str = "-O3", timeout_s: int = 45) -> str:
    clang = find_windows_clang()
    with tempfile.TemporaryDirectory(prefix="artex_ir_fp_") as td:
        in_ll = os.path.join(td, "in.ll")
        out_ll = os.path.join(td, "out.ll")
        with open(in_ll, "w", encoding="utf-8") as f:
            f.write(ll_text)
        if clang:
            cmd = [
                clang, "-x", "ir", opt_level,
                "-fno-slp-vectorize", "-fno-vectorize", "-fno-unroll-loops",
                "-mllvm", "-memdep-block-scan-limit=100000",
                "-mllvm", "-dse-memoryssa-walklimit=100000",
                "-mllvm", "-gvn-max-num-deps=100000",
                "-S", "-emit-llvm", in_ll, "-o", out_ll,
                "-Wno-override-module",
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            if r.returncode == 0 and os.path.exists(out_ll):
                return Path(out_ll).read_text(encoding="utf-8")
            raise RuntimeError(f"clang {opt_level} IR optimization failed:\n{r.stderr}")
        wsl_in = "/mnt/" + in_ll[0].lower() + in_ll[2:].replace("\\", "/")
        wsl_out = "/mnt/" + out_ll[0].lower() + out_ll[2:].replace("\\", "/")
        r = subprocess.run(
            ["wsl.exe", "-e", "opt", opt_level, "-S", wsl_in, "-o", wsl_out],
            capture_output=True, text=True, timeout=timeout_s,
        )
        if r.returncode != 0:
            raise RuntimeError(f"WSL opt {opt_level} failed:\n{r.stderr}")
        return Path(out_ll).read_text(encoding="utf-8")


def count_ir_instructions(ll_text: str) -> int:
    cnt = 0
    in_fn = False
    for ln in ll_text.splitlines():
        s = ln.strip()
        if s.startswith("define "):
            in_fn = True
            continue
        if in_fn and s == "}":
            in_fn = False
            continue
        if in_fn and s and not s.startswith(";") and not s.endswith(":"):
            cnt += 1
    return cnt


def eliminate_dead_local_alloca_stores(
    ll_text: str,
    callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
) -> Tuple[str, int]:
    """
    Sound per-block backward byte-level Dead Store Elimination for local `%stack`
    and `%vm_scratch_*` allocas.
    Overcomes LLVM DSE refusing to delete dead stores to `%stack` whenever
    `%rsp_i64_0 = ptrtoint ptr %rsp_ptr0 to i64` is spilled onto `%stack` itself
    (triggering LLVM's conservative `PointerMayBeCaptured`), which otherwise leaves
    thousands of dead VMP stack stores alive before `ret`!
    Strictly sound:
      - Only marks a local alloca dead-at-exit on blocks ending in `ret` or jumping
        exclusively to pure-return blocks (`phi` + `ret`, no loads/calls).
      - Only assumes non-aliasing with external loads if the local alloca never
        escapes via a non-local `store`, non-intrinsic `call`, or `ret`.
      - Any dynamic GEP load or non-intrinsic call conservatively marks the entire
        alloca live.
    """
    sum_map = _normalize_callee_summaries(callee_summaries)
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    removed = 0

    def _parse_int(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        if not ln.strip().startswith("define "):
            out_lines.append(ln)
            i += 1
            continue
        # Collect entire function [i .. fn_end]
        fn_end = i + 1
        while fn_end < n and lines[fn_end].strip() != "}":
            fn_end += 1
        if fn_end >= n:
            out_lines.extend(lines[i:])
            break
        fn_lines = lines[i : fn_end + 1]
        i = fn_end + 1

        # 1. Identify local allocas (`%stack`, `%vm_scratch_*`, or spliced `%*_stack`),
        #    constant-offset GEPs, multi-offset `phi ptr`/`select ptr` (e.g. merged stack
        #    alignment depths), AND integer pointer provenance (`ptrtoint(%stack) + const`)
        #    so we know exact `%stack` offsets across arbitrary CFG block layouts!
        local_allocas: Set[str] = set()
        ptr_loc: Dict[str, Tuple[str, Optional[int]]] = {}  # ptr_ssa -> (root, const_off or None)
        ptr_multi_loc: Dict[str, Tuple[str, Tuple[int, ...]]] = {}  # ptr_ssa -> (root, exact_offs)
        int_loc: Dict[str, Tuple[str, Optional[int]]] = {}  # i64_ssa -> (root, const_off or None)
        for _loc_round in range(8):
            _loc_chg = False
            for fl in fn_lines[1:-1]:
                s = fl.strip()
                if " = alloca " in fl:
                    lhs = s.split("=", 1)[0].strip()
                    if (
                        lhs.startswith("%stack")
                        or lhs.startswith("%vm_scratch")
                        or lhs.endswith("_stack")
                        or "_vm_scratch" in lhs
                    ):
                        if lhs not in local_allocas:
                            local_allocas.add(lhs)
                            ptr_loc[lhs] = (lhs, 0)
                            _loc_chg = True
                    continue
                m_gep = _GEP_STACK_RE.match(fl) or _GEP_ARR_STACK_RE.match(fl)
                if m_gep:
                    dst, base_p, off_tok = m_gep.groups()
                    if base_p in ptr_loc:
                        ci = _parse_int(off_tok)
                        if base_p in ptr_multi_loc and ci is not None:
                            root, base_offs = ptr_multi_loc[base_p]
                            new_mo = (root, tuple(o + ci for o in base_offs))
                            if ptr_loc.get(dst) != (root, None) or ptr_multi_loc.get(dst) != new_mo:
                                ptr_loc[dst] = (root, None)
                                ptr_multi_loc[dst] = new_mo
                                _loc_chg = True
                        else:
                            root, c0 = ptr_loc[base_p]
                            new_loc = (root, (c0 + ci) if (c0 is not None and ci is not None) else None)
                            if ptr_loc.get(dst) != new_loc:
                                ptr_loc[dst] = new_loc
                                ptr_multi_loc.pop(dst, None)
                                _loc_chg = True
                    continue
                m_pphi = _PHI_PTR_I64_RE.match(fl)
                if m_pphi and m_pphi.group(2) == "ptr":
                    dst_pp, _pty, pairs_s = m_pphi.groups()
                    inc_vs = [v.strip() for v, _ in _PHI_PAIR_RE.findall(pairs_s)]
                    if inc_vs and all(v in ptr_loc for v in inc_vs):
                        r0 = ptr_loc[inc_vs[0]][0]
                        if all(ptr_loc[v][0] == r0 for v in inc_vs[1:]):
                            all_offs: List[int] = []
                            unk_off = False
                            for v in inc_vs:
                                if v in ptr_multi_loc:
                                    all_offs.extend(ptr_multi_loc[v][1])
                                elif ptr_loc[v][1] is not None:
                                    all_offs.append(int(ptr_loc[v][1]))
                                else:
                                    unk_off = True
                                    break
                            if not unk_off:
                                uniq_o = tuple(dict.fromkeys(all_offs))
                                if len(uniq_o) == 1:
                                    if ptr_loc.get(dst_pp) != (r0, uniq_o[0]):
                                        ptr_loc[dst_pp] = (r0, uniq_o[0])
                                        ptr_multi_loc.pop(dst_pp, None)
                                        _loc_chg = True
                                elif 2 <= len(uniq_o) <= 16:
                                    if ptr_loc.get(dst_pp) != (r0, None) or ptr_multi_loc.get(dst_pp) != (r0, uniq_o):
                                        ptr_loc[dst_pp] = (r0, None)
                                        ptr_multi_loc[dst_pp] = (r0, uniq_o)
                                        _loc_chg = True
                                elif ptr_loc.get(dst_pp) != (r0, None):
                                    ptr_loc[dst_pp] = (r0, None)
                                    ptr_multi_loc.pop(dst_pp, None)
                                    _loc_chg = True
                            elif ptr_loc.get(dst_pp) != (r0, None):
                                ptr_loc[dst_pp] = (r0, None)
                                ptr_multi_loc.pop(dst_pp, None)
                                _loc_chg = True
                    continue
                m_sp = _SELECT_PTR_SSA_RE.match(fl)
                if m_sp:
                    dst_sp, _c_sp, t_sp, f_sp = m_sp.groups()
                    t_sp, f_sp = t_sp.strip(), f_sp.strip()
                    if t_sp in ptr_loc and f_sp in ptr_loc and ptr_loc[t_sp][0] == ptr_loc[f_sp][0]:
                        r0 = ptr_loc[t_sp][0]
                        all_offs = []
                        unk_off = False
                        for v in (t_sp, f_sp):
                            if v in ptr_multi_loc:
                                all_offs.extend(ptr_multi_loc[v][1])
                            elif ptr_loc[v][1] is not None:
                                all_offs.append(int(ptr_loc[v][1]))
                            else:
                                unk_off = True
                                break
                        if not unk_off:
                            uniq_o = tuple(dict.fromkeys(all_offs))
                            if len(uniq_o) == 1:
                                if ptr_loc.get(dst_sp) != (r0, uniq_o[0]):
                                    ptr_loc[dst_sp] = (r0, uniq_o[0])
                                    ptr_multi_loc.pop(dst_sp, None)
                                    _loc_chg = True
                            elif 2 <= len(uniq_o) <= 16:
                                if ptr_loc.get(dst_sp) != (r0, None) or ptr_multi_loc.get(dst_sp) != (r0, uniq_o):
                                    ptr_loc[dst_sp] = (r0, None)
                                    ptr_multi_loc[dst_sp] = (r0, uniq_o)
                                    _loc_chg = True
                            elif ptr_loc.get(dst_sp) != (r0, None):
                                ptr_loc[dst_sp] = (r0, None)
                                ptr_multi_loc.pop(dst_sp, None)
                                _loc_chg = True
                        elif ptr_loc.get(dst_sp) != (r0, None):
                            ptr_loc[dst_sp] = (r0, None)
                            ptr_multi_loc.pop(dst_sp, None)
                            _loc_chg = True
                    continue
                m_p2i = _PTRTOINT_RE.match(fl)
                if m_p2i and m_p2i.group(2) in ptr_loc:
                    new_il = ptr_loc[m_p2i.group(2)]
                    if int_loc.get(m_p2i.group(1)) != new_il:
                        int_loc[m_p2i.group(1)] = new_il
                        _loc_chg = True
                    continue
                m_add = _ADD_I64_RE.match(fl)
                if m_add:
                    dst, a_t, b_t = m_add.groups()
                    a_t, b_t = a_t.strip(), b_t.strip()
                    if a_t in int_loc:
                        r0, c0 = int_loc[a_t]
                        ci = _parse_int(b_t)
                        new_il = (r0, (c0 + ci) if (c0 is not None and ci is not None) else None)
                        if int_loc.get(dst) != new_il:
                            int_loc[dst] = new_il
                            _loc_chg = True
                    elif b_t in int_loc:
                        r0, c0 = int_loc[b_t]
                        ci = _parse_int(a_t)
                        new_il = (r0, (c0 + ci) if (c0 is not None and ci is not None) else None)
                        if int_loc.get(dst) != new_il:
                            int_loc[dst] = new_il
                            _loc_chg = True
                    continue
                m_sub = _SUB_I64_RE.match(fl)
                if m_sub:
                    dst, a_t, b_t = m_sub.groups()
                    a_t, b_t = a_t.strip(), b_t.strip()
                    if a_t in int_loc:
                        r0, c0 = int_loc[a_t]
                        ci = _parse_int(b_t)
                        new_il = (r0, (c0 - ci) if (c0 is not None and ci is not None) else None)
                        if int_loc.get(dst) != new_il:
                            int_loc[dst] = new_il
                            _loc_chg = True
                    continue
            if not _loc_chg:
                break

        if not local_allocas:
            out_lines.extend(fn_lines)
            continue

        def _parse_call_arg_tokens(arg_str: str) -> List[str]:
            if not arg_str.strip():
                return []
            toks_out: List[str] = []
            for part in arg_str.split(","):
                p = part.strip()
                if not p:
                    continue
                toks_out.append(p.split()[-1])
            return toks_out

        # 2. Partition function body into basic blocks first so taint analysis can run
        #    flow-sensitively on EVERY acyclic DAG (single-block or multi-branch)!
        blocks: List[Tuple[str, int, int]] = []
        cur_lbl = "entry"
        cur_start = 1
        for k in range(1, len(fn_lines) - 1):
            s = fn_lines[k].strip()
            if not s.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", s):
                if k > cur_start:
                    blocks.append((cur_lbl, cur_start, k))
                cur_lbl = s.split(":", 1)[0].strip()
                cur_start = k + 1
        if cur_start < len(fn_lines) - 1:
            blocks.append((cur_lbl, cur_start, len(fn_lines) - 1))

        blk_succs: Dict[str, List[str]] = {lbl: [] for lbl, _, _ in blocks}
        blk_preds: Dict[str, List[str]] = {lbl: [] for lbl, _, _ in blocks}
        blk_map: Dict[str, Tuple[int, int]] = {lbl: (bs, be) for lbl, bs, be in blocks}
        for lbl, bs, be in blocks:
            succs_d: List[str] = []
            in_sw_d = False
            for fl in fn_lines[bs:be]:
                s = fl.strip()
                if in_sw_d:
                    for t in re.findall(r"label\s+%([A-Za-z0-9_.\-]+)", s):
                        if t in blk_map and t not in succs_d:
                            succs_d.append(t)
                    if "]" in s:
                        in_sw_d = False
                    continue
                if s.startswith(("br ", "switch ", "indirectbr ", "invoke ")):
                    for t in re.findall(r"label\s+%([A-Za-z0-9_.\-]+)", s):
                        if t in blk_map and t not in succs_d:
                            succs_d.append(t)
                    if s.startswith("switch ") and "[" in s and "]" not in s:
                        in_sw_d = True
            blk_succs[lbl] = succs_d
            for sc in succs_d:
                if lbl not in blk_preds[sc]:
                    blk_preds[sc].append(lbl)

        # Kahn's topological sort to test whether CFG is an acyclic DAG
        in_deg: Dict[str, int] = {lbl: len(blk_preds[lbl]) for lbl, _, _ in blocks}
        q_dag: List[str] = [lbl for lbl, _, _ in blocks if in_deg[lbl] == 0]
        topo_order: List[str] = []
        while q_dag:
            u = q_dag.pop(0)
            topo_order.append(u)
            for v in blk_succs.get(u, ()):
                in_deg[v] -= 1
                if in_deg[v] == 0:
                    q_dag.append(v)
        _is_acyclic_dag = (len(topo_order) == len(blocks) and len(blocks) > 0)

        # 2b. Sound forward per-offset taint escape analysis:
        #     An external call or external load can ONLY observe a local alloca `A` if
        #     a pointer or `ptrtoint` derived from `A` escaped via:
        #       (a) an argument to an UNKNOWN / capturing external call,
        #       (b) a `store` to external (non-local) memory,
        #       (c) a `ret` value, or
        #       (d) an unpromoted `inttoptr` of a `tainted[A]` value.
        #     CRITICAL PRECISION: Loading FROM `ptr %stack_slot` does NOT taint the loaded
        #     value merely because `%stack_slot` is a `%stack` GEP — it ONLY propagates
        #     taint if a tainted value was actually stored at an overlapping offset of
        #     `%stack`! On acyclic DAGs, overwriting a constant offset with a non-tainted
        #     value sounds kills prior taint at that offset (merged via union at joins).
        ssa_ref_re = re.compile(r"%[A-Za-z0-9_.\-]+")
        tainted: Dict[str, Set[str]] = {a: {a} for a in local_allocas}

        def _process_taint_line(
            fl: str,
            cur_stb: Dict[str, Dict[Optional[int], Set[str]]],
            allow_kill: bool,
        ) -> bool:
            s = fl.strip()
            if not s or s.startswith(";"):
                return False
            chg = False
            if " = " in s:
                lhs, rhs = s.split(" = ", 1)
                lhs = lhs.strip()
                if rhs.startswith("alloca "):
                    return False
                m_ec_t = _EXT_CALL_PARSE_RE.match(fl)
                if m_ec_t:
                    cn_t = m_ec_t.group(1).lower()
                    if cn_t in _WIN32_NONCAPTURING_APIS:
                        return False
                    cs_t = sum_map.get(cn_t)
                    if cs_t is not None and not cs_t.captures:
                        # CRT memset/memcpy/memmove return dst (arg0) in RAX -> propagate taint from arg0!
                        if cs_t.crt_kind in ("memset", "memcpy", "memmove"):
                            ca_t = _parse_call_arg_tokens(m_ec_t.group(2))
                            if ca_t and ca_t[0] in tainted:
                                prev = tainted.get(lhs)
                                if prev is None or not tainted[ca_t[0]].issubset(prev):
                                    tainted.setdefault(lhs, set()).update(tainted[ca_t[0]])
                                    return True
                        return False
                m_ld_t = _LOAD_PTR_SSA_RE.match(fl)
                if m_ld_t:
                    src_p = m_ld_t.group(3)
                    t_set: Set[str] = set()
                    if src_p in ptr_loc:
                        r_ld, o_ld = ptr_loc[src_p]
                        stb = cur_stb[r_ld]
                        if None in stb:
                            t_set.update(stb[None])
                        nb = int(m_ld_t.group(2)) // 8
                        if src_p in ptr_multi_loc:
                            for o_m in ptr_multi_loc[src_p][1]:
                                for b in range(nb):
                                    if (o_m + b) in stb:
                                        t_set.update(stb[o_m + b])
                        elif o_ld is None:
                            for st_s in stb.values():
                                t_set.update(st_s)
                        else:
                            for b in range(nb):
                                if (o_ld + b) in stb:
                                    t_set.update(stb[o_ld + b])
                    if t_set:
                        prev = tainted.get(lhs)
                        if prev is None or not t_set.issubset(prev):
                            tainted.setdefault(lhs, set()).update(t_set)
                            chg = True
                    return chg
                t_set = set()
                for tok in ssa_ref_re.findall(rhs):
                    if tok in tainted:
                        t_set.update(tainted[tok])
                if t_set:
                    prev = tainted.get(lhs)
                    if prev is None or not t_set.issubset(prev):
                        tainted.setdefault(lhs, set()).update(t_set)
                        chg = True
                return chg
            if s.startswith("store "):
                m_st_t = _STORE_RE.match(fl)
                if m_st_t and m_st_t.group(3) in ptr_loc:
                    vtok = m_st_t.group(2).strip()
                    dst_pt = m_st_t.group(3)
                    root_s, off_s = ptr_loc[dst_pt]
                    stb = cur_stb[root_s]
                    nb = int(m_st_t.group(1)) // 8
                    if vtok in tainted:
                        vt = tainted[vtok]
                        if dst_pt in ptr_multi_loc:
                            for o_m in ptr_multi_loc[dst_pt][1]:
                                for b in range(nb):
                                    cur_s = stb.setdefault(o_m + b, set())
                                    if not vt.issubset(cur_s):
                                        cur_s.update(vt)
                                        chg = True
                        elif off_s is None:
                            cur_s = stb.setdefault(None, set())
                            if not vt.issubset(cur_s):
                                cur_s.update(vt)
                                chg = True
                        else:
                            for b in range(nb):
                                if allow_kill:
                                    stb[off_s + b] = set(vt)
                                else:
                                    cur_s = stb.setdefault(off_s + b, set())
                                    if not vt.issubset(cur_s):
                                        cur_s.update(vt)
                                        chg = True
                    elif allow_kill and off_s is not None:
                        for b in range(nb):
                            stb.pop(off_s + b, None)
                return chg
            if "@llvm.memset." in s and allow_kill:
                m_ms_t = _MEMSET_CALL_RE.match(fl)
                if m_ms_t and m_ms_t.group(1) in ptr_loc:
                    rm, om = ptr_loc[m_ms_t.group(1)]
                    sz = int(m_ms_t.group(3))
                    if om is not None and 0 <= sz <= 65536:
                        stb = cur_stb[rm]
                        for b in range(sz):
                            stb.pop(om + b, None)
                return False
            if "@llvm.memcpy." in s or "@llvm.memmove." in s:
                m_mcl_t = _MEMCPY_LOCAL_RE.match(fl)
                if m_mcl_t:
                    dst_p, src_p, sz_s = m_mcl_t.groups()
                    sz = int(sz_s)
                    if dst_p in ptr_loc and src_p in ptr_loc and 0 <= sz <= 65536:
                        dr, do = ptr_loc[dst_p]
                        sr, so = ptr_loc[src_p]
                        s_stb = cur_stb[sr]
                        d_stb = cur_stb[dr]
                        if do is None or so is None:
                            all_t: Set[str] = set()
                            for st_s in s_stb.values():
                                all_t.update(st_s)
                            if all_t:
                                cur_s = d_stb.setdefault(None, set())
                                if not all_t.issubset(cur_s):
                                    cur_s.update(all_t)
                                    chg = True
                        else:
                            dyn_t = s_stb.get(None, set())
                            snap_t = [set(s_stb.get(so + b, set()) | dyn_t) for b in range(sz)]
                            for b, src_t in enumerate(snap_t):
                                if src_t:
                                    if allow_kill:
                                        d_stb[do + b] = src_t
                                    else:
                                        cur_s = d_stb.setdefault(do + b, set())
                                        if not src_t.issubset(cur_s):
                                            cur_s.update(src_t)
                                            chg = True
                                elif allow_kill:
                                    d_stb.pop(do + b, None)
                return chg
            return False

        if _is_acyclic_dag:
            blk_out_stb: Dict[str, Dict[str, Dict[Optional[int], Set[str]]]] = {}
            for lbl in topo_order:
                cur_stb: Dict[str, Dict[Optional[int], Set[str]]] = {a: {} for a in local_allocas}
                for pred in blk_preds[lbl]:
                    p_stb = blk_out_stb.get(pred)
                    if not p_stb:
                        continue
                    for a in local_allocas:
                        dst_m = cur_stb[a]
                        for off_k, t_s in p_stb[a].items():
                            dst_m.setdefault(off_k, set()).update(t_s)
                bs, be = blk_map[lbl]
                for fl in fn_lines[bs:be]:
                    _process_taint_line(fl, cur_stb, allow_kill=True)
                blk_out_stb[lbl] = cur_stb
        else:
            stored_tainted_bytes: Dict[str, Dict[Optional[int], Set[str]]] = {a: {} for a in local_allocas}
            changed_t = True
            while changed_t:
                changed_t = False
                for fl in fn_lines[1:-1]:
                    if _process_taint_line(fl, stored_tainted_bytes, allow_kill=False):
                        changed_t = True

        non_deref_callees = _collect_non_deref_callees(lines)

        # Refine `int_loc` through `select` (e.g. MSVC SSO `c_str()`: `select %is_sso, %stack+off, %heap_ptr`)
        # and through static CRT `memset`/`memcpy`/`memmove` return values (`rax == arg0`)!
        for fl in fn_lines[1:-1]:
            m_sel_i = _SELECT_I64_GEN_RE.match(fl)
            if m_sel_i:
                dst_s, _c_s, t_t, f_t = m_sel_i.groups()
                t_t, f_t = t_t.strip(), f_t.strip()
                if t_t in int_loc and f_t not in tainted:
                    int_loc[dst_s] = int_loc[t_t]
                elif f_t in int_loc and t_t not in tainted:
                    int_loc[dst_s] = int_loc[f_t]
                continue
            if sum_map and " = " in fl and "call " in fl:
                m_ec_r = _EXT_CALL_PARSE_RE.match(fl)
                if m_ec_r:
                    cs_r = sum_map.get(m_ec_r.group(1).lower())
                    if cs_r is not None and cs_r.crt_kind in ("memset", "memcpy", "memmove"):
                        ca_r = _parse_call_arg_tokens(m_ec_r.group(2))
                        if ca_r and ca_r[0] in int_loc:
                            int_loc[fl.strip().split("=", 1)[0].strip()] = int_loc[ca_r[0]]

        escaped_allocas: Set[str] = set()
        for fl in fn_lines[1:-1]:
            s = fl.strip()
            if not s or s.startswith(";"):
                continue
            if "call " in s:
                if (
                    any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES)
                    or "@llvm.memset." in s
                    or "@llvm.memcpy." in s
                    or "@llvm.memmove." in s
                    or "@__artex_keep_scratch" in s
                    or "@__artex_vm_bail" in s
                    or "@__artex_ind_jmp" in s
                ):
                    continue
                m_ec = _EXT_CALL_PARSE_RE.match(fl)
                if m_ec:
                    cname_low = m_ec.group(1).lower()
                    cs_e = sum_map.get(cname_low)
                    if (
                        cname_low in _WIN32_NONCAPTURING_APIS
                        or cname_low in non_deref_callees
                        or (cs_e is not None and not cs_e.captures)
                    ):
                        continue
                lp = s.find("(")
                rp = s.rfind(")")
                if lp != -1 and rp != -1:
                    for tok in ssa_ref_re.findall(s[lp : rp + 1]):
                        if tok in tainted:
                            escaped_allocas.update(tainted[tok])
                continue
            if s.startswith("store "):
                m_st = _STORE_RE.match(fl)
                if not m_st or m_st.group(3) not in ptr_loc:
                    vtok = m_st.group(2).strip() if m_st else ""
                    if vtok in tainted:
                        escaped_allocas.update(tainted[vtok])
                    elif not m_st:
                        for tok in ssa_ref_re.findall(s):
                            if tok in tainted:
                                escaped_allocas.update(tainted[tok])
                continue
            if s.startswith("ret "):
                # Returning a scalar/cookie derived from `%stack` cannot make `%stack`
                # visible to earlier loads/calls inside this function, and `%stack` dies at `ret`!
                continue
            m_i2p = _INTTOPTR_SSA_RE.match(fl)
            if m_i2p and m_i2p.group(2) in tainted:
                escaped_allocas.update(tainted[m_i2p.group(2)])

        # 3. Determine which blocks are pure-return blocks (only `phi` / `ret` / cold `@__artex_vm_bail`, zero loads/calls)
        pure_ret_blocks: Set[str] = set()
        for lbl, bs, be in blocks:
            ok_pure = True
            has_ret = False
            for fl in fn_lines[bs:be]:
                s = fl.strip()
                if not s or s.startswith(";"):
                    continue
                if s.startswith("ret "):
                    has_ret = True
                elif (
                    " = phi " in s
                    or " = select " in s
                    or " = sext " in s
                    or " = zext " in s
                    or "@__artex_vm_bail(" in s
                ):
                    continue
                else:
                    ok_pure = False
                    break
            if ok_pure and has_ret:
                pure_ret_blocks.add(lbl)

        # Build set of blocks that are dead-at-exit (end with `ret` or jump ONLY to `pure_ret_blocks`)
        dead_at_exit_blocks: Set[str] = set()
        for lbl, bs, be in blocks:
            term = ""
            for k in range(be - 1, bs - 1, -1):
                s = fn_lines[k].strip()
                if s and not s.startswith(";"):
                    term = s
                    break
            if term.startswith("ret "):
                dead_at_exit_blocks.add(lbl)
            elif term.startswith("br "):
                targets = re.findall(r"label\s+%([A-Za-z0-9_.\-]+)", term)
                if targets and all(t in pure_ret_blocks for t in targets):
                    dead_at_exit_blocks.add(lbl)

        # 4. Sound byte-level inter-block backward liveness fixpoint + dead-store / memset shrinking!
        #    `live_bytes[root]` = None means ALL bytes live; otherwise Set[int] of live byte offsets.
        def _merge_live_maps(
            maps: Sequence[Dict[str, Optional[Set[int]]]]
        ) -> Dict[str, Optional[Set[int]]]:
            res: Dict[str, Optional[Set[int]]] = {r: set() for r in local_allocas}
            for mp in maps:
                for r in local_allocas:
                    cur = res[r]
                    if cur is None:
                        continue
                    v = mp[r]
                    if v is None:
                        res[r] = None
                    else:
                        cur.update(v)
                        if len(cur) > 65536:
                            res[r] = None
            return res

        def _clone_live_map(mp: Dict[str, Optional[Set[int]]]) -> Dict[str, Optional[Set[int]]]:
            return {r: (None if v is None else set(v)) for r, v in mp.items()}

        def _live_maps_eq(
            a: Dict[str, Optional[Set[int]]],
            b: Dict[str, Optional[Set[int]]],
        ) -> bool:
            for r in local_allocas:
                va, vb = a[r], b[r]
                if (va is None) != (vb is None):
                    return False
                if va is not None and va != vb:
                    return False
            return True

        dse_ms_seq = [0]

        def _block_backward_transfer(
            bs: int,
            be: int,
            exit_live: Dict[str, Optional[Set[int]]],
            record_edits: bool,
        ) -> Tuple[Dict[str, Optional[Set[int]]], Set[int], Dict[int, List[str]], int]:
            live_bytes = _clone_live_map(exit_live)
            del_idx: Set[int] = set()
            rep_map: Dict[int, List[str]] = {}
            rem_cnt = 0

            for k in range(be - 1, bs - 1, -1):
                fl = fn_lines[k]
                s = fl.strip()
                if not s or s.startswith(";"):
                    continue
                m_st = _STORE_RE.match(fl)
                if m_st:
                    bits = int(m_st.group(1))
                    dst_p = m_st.group(3)
                    if dst_p in ptr_loc:
                        root, off = ptr_loc[dst_p]
                        lb = live_bytes[root]
                        nbytes = bits // 8
                        if off is not None:
                            if lb is not None:
                                if not any((off + b) in lb for b in range(nbytes)):
                                    if record_edits:
                                        del_idx.add(k)
                                        rem_cnt += 1
                                else:
                                    for b in range(nbytes):
                                        lb.discard(off + b)
                        elif dst_p in ptr_multi_loc and lb is not None:
                            offs_m = ptr_multi_loc[dst_p][1]
                            if not any((o_m + b) in lb for o_m in offs_m for b in range(nbytes)):
                                if record_edits:
                                    del_idx.add(k)
                                    rem_cnt += 1
                    continue
                m_ms = _MEMSET_CALL_RE.match(fl)
                if m_ms:
                    dst_p, val_s, sz_s = m_ms.groups()
                    if dst_p in ptr_loc:
                        root, off = ptr_loc[dst_p]
                        sz = int(sz_s)
                        if 0 <= sz <= 65536:
                            lb = live_bytes[root]
                            if off is not None and lb is not None:
                                needed = [b for b in range(sz) if (off + b) in lb]
                                if not needed:
                                    if record_edits:
                                        del_idx.add(k)
                                        rem_cnt += 1
                                else:
                                    lo_b, hi_b = needed[0], needed[-1]
                                    new_sz = hi_b - lo_b + 1
                                    if record_edits and new_sz < sz:
                                        start_off = off + lo_b
                                        if start_off == 0:
                                            rep_map[k] = [
                                                f"  call void @llvm.memset.p0.i64(ptr align 1 {root}, i8 {val_s}, i64 {new_sz}, i1 false) ; trimmed memset ({sz}->{new_sz}B)"
                                            ]
                                        else:
                                            dse_ms_seq[0] += 1
                                            gt = f"%__dse_ms_{dse_ms_seq[0]}"
                                            rep_map[k] = [
                                                f"  {gt} = getelementptr i8, ptr {root}, i64 {start_off}",
                                                f"  call void @llvm.memset.p0.i64(ptr align 1 {gt}, i8 {val_s}, i64 {new_sz}, i1 false) ; trimmed memset ({sz}->{new_sz}B)",
                                            ]
                                        rem_cnt += 1
                                    for b in range(sz):
                                        lb.discard(off + b)
                            elif dst_p in ptr_multi_loc and lb is not None:
                                offs_m = ptr_multi_loc[dst_p][1]
                                if not any((o_m + b) in lb for o_m in offs_m for b in range(sz)):
                                    if record_edits:
                                        del_idx.add(k)
                                        rem_cnt += 1
                    continue
                m_mc = _MEMCPY_INIT_RE.match(fl)
                if m_mc:
                    dst_p, _sg, sz_s = m_mc.groups()
                    if dst_p in ptr_loc:
                        root, off = ptr_loc[dst_p]
                        sz = int(sz_s)
                        if off is not None and 0 <= sz <= 65536:
                            lb = live_bytes[root]
                            if lb is not None:
                                if not any((off + b) in lb for b in range(sz)):
                                    if record_edits:
                                        del_idx.add(k)
                                        rem_cnt += 1
                                else:
                                    for b in range(sz):
                                        lb.discard(off + b)
                    continue
                m_mcl = _MEMCPY_LOCAL_RE.match(fl)
                if m_mcl:
                    dst_p, src_p, sz_s = m_mcl.groups()
                    sz = int(sz_s)
                    if dst_p in ptr_loc and src_p in ptr_loc and 0 <= sz <= 65536:
                        d_root, d_off = ptr_loc[dst_p]
                        s_root, s_off = ptr_loc[src_p]
                        d_lb = live_bytes[d_root]
                        if d_off is not None and d_lb is not None and not any((d_off + b) in d_lb for b in range(sz)):
                            if record_edits:
                                del_idx.add(k)
                                rem_cnt += 1
                            continue
                        if d_off is not None and d_lb is not None:
                            needed_rel = [b for b in range(sz) if (d_off + b) in d_lb]
                            for b in range(sz):
                                d_lb.discard(d_off + b)
                            if s_off is not None and live_bytes[s_root] is not None:
                                for b in needed_rel:
                                    live_bytes[s_root].add(s_off + b)
                                if len(live_bytes[s_root]) > 65536:
                                    live_bytes[s_root] = None
                            else:
                                live_bytes[s_root] = None
                        else:
                            live_bytes[s_root] = None
                    else:
                        for root in local_allocas:
                            live_bytes[root] = None
                    continue
                if "@llvm.memcpy." in s or "@llvm.memmove." in s:
                    # Non-local or dynamic-size memcpy/memmove: conservatively mark any local src live!
                    lp = s.find("(")
                    rp = s.rfind(")")
                    if lp != -1 and rp != -1:
                        cargs = _parse_call_arg_tokens(s[lp + 1 : rp])
                        src_tok = cargs[1] if len(cargs) >= 2 else ""
                        if src_tok in ptr_loc:
                            live_bytes[ptr_loc[src_tok][0]] = None
                        elif src_tok in tainted:
                            for ra in tainted[src_tok]:
                                live_bytes[ra] = None
                        else:
                            for root in escaped_allocas:
                                live_bytes[root] = None
                        dst_tok = cargs[0] if len(cargs) >= 1 else ""
                        sz_tok = cargs[2] if len(cargs) >= 3 else ""
                        sz_i = _parse_int(sz_tok)
                        if dst_tok in ptr_loc and sz_i is not None and 0 <= sz_i <= 65536:
                            dr, do = ptr_loc[dst_tok]
                            if do is not None and live_bytes[dr] is not None:
                                for b in range(sz_i):
                                    live_bytes[dr].discard(do + b)
                    else:
                        for root in local_allocas:
                            live_bytes[root] = None
                    continue
                m_ld = _LOAD_PTR_SSA_RE.match(fl)
                if m_ld:
                    bits = int(m_ld.group(2))
                    src_p = m_ld.group(3)
                    if src_p in ptr_loc:
                        root, off = ptr_loc[src_p]
                        lb = live_bytes[root]
                        if lb is not None:
                            if src_p in ptr_multi_loc:
                                for o_m in ptr_multi_loc[src_p][1]:
                                    for b in range(bits // 8):
                                        lb.add(o_m + b)
                                if len(lb) > 65536:
                                    live_bytes[root] = None
                            elif off is None:
                                live_bytes[root] = None
                            else:
                                for b in range(bits // 8):
                                    lb.add(off + b)
                                if len(lb) > 65536:
                                    live_bytes[root] = None
                    else:
                        for root in escaped_allocas:
                            live_bytes[root] = None
                    continue
                if _LOAD_INLINE_INTTOPTR_RE.match(fl):
                    # Constant PE global address (e.g. __security_cookie, __acrt_heap) can NEVER alias `%stack`!
                    for root in escaped_allocas:
                        if not (root.startswith("%stack") or root.endswith("_stack")):
                            live_bytes[root] = None
                    continue
                if " = load " in s:
                    for root in escaped_allocas:
                        live_bytes[root] = None
                    continue
                if (
                    "call " in s
                    and not any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES)
                    and "@__artex_keep_scratch" not in s
                    and "@__artex_vm_bail" not in s
                    and "@__artex_ind_jmp" not in s
                ):
                    m_ec = _EXT_CALL_PARSE_RE.match(fl)
                    if m_ec and m_ec.group(1).lower() in non_deref_callees:
                        # Provably `memory(none)` or `memory(inaccessiblemem: read)` — never reads `%stack`!
                        pass
                    elif m_ec and m_ec.group(1).lower() in _WIN32_NONCAPTURING_APIS:
                        _ar, read_b = _WIN32_NONCAPTURING_APIS[m_ec.group(1).lower()]
                        cargs = _parse_call_arg_tokens(m_ec.group(2))
                        if _ar > 4 and len(cargs) < _ar:
                            # Fallback only if caller emitted a truncated 4-arg call whose
                            # extra Win64 stack args still live implicitly on `%stack`!
                            for root in local_allocas:
                                live_bytes[root] = None
                        else:
                            for aidx, max_sz in read_b.items():
                                if aidx >= len(cargs):
                                    continue
                                atok = cargs[aidx]
                                loc = ptr_loc.get(atok) or int_loc.get(atok)
                                if loc is not None:
                                    r_a, o_a = loc
                                    if o_a is not None and live_bytes[r_a] is not None:
                                        for b in range(max_sz):
                                            live_bytes[r_a].add(o_a + b)
                                        if len(live_bytes[r_a]) > 65536:
                                            live_bytes[r_a] = None
                                    else:
                                        live_bytes[r_a] = None
                                elif atok in tainted:
                                    for r_a in tainted[atok]:
                                        live_bytes[r_a] = None
                    elif m_ec and m_ec.group(1).lower() in sum_map and not sum_map[m_ec.group(1).lower()].captures:
                        cs_b = sum_map[m_ec.group(1).lower()]
                        cargs = _parse_call_arg_tokens(m_ec.group(2))
                        if cs_b.arity > 4 and len(cargs) < cs_b.arity:
                            for root in local_allocas:
                                live_bytes[root] = None
                        else:
                            # Unconditional CRT fill/copy overwrites exact const range -> kills earlier stores
                            if cs_b.crt_kind in ("memset", "memcpy", "memmove"):
                                for pidx, sidx in cs_b.size_arg_for_write.items():
                                    if pidx < len(cargs) and sidx < len(cargs):
                                        sz_w = _parse_int(cargs[sidx])
                                        loc_w = ptr_loc.get(cargs[pidx]) or int_loc.get(cargs[pidx])
                                        if (
                                            sz_w is not None
                                            and 0 <= sz_w <= 65536
                                            and loc_w is not None
                                            and loc_w[1] is not None
                                            and live_bytes[loc_w[0]] is not None
                                        ):
                                            for b in range(sz_w):
                                                live_bytes[loc_w[0]].discard(loc_w[1] + b)
                            # Mark all read_bounds & size_arg_for_read ranges live
                            for aidx, max_sz in cs_b.read_bounds.items():
                                if aidx >= len(cargs):
                                    continue
                                atok = cargs[aidx]
                                loc = ptr_loc.get(atok) or int_loc.get(atok)
                                if loc is not None:
                                    r_a, o_a = loc
                                    if o_a is not None and live_bytes[r_a] is not None:
                                        for b in range(max_sz):
                                            live_bytes[r_a].add(o_a + b)
                                        if len(live_bytes[r_a]) > 65536:
                                            live_bytes[r_a] = None
                                    else:
                                        live_bytes[r_a] = None
                                elif atok in tainted:
                                    for r_a in tainted[atok]:
                                        live_bytes[r_a] = None
                            for pidx, sidx in cs_b.size_arg_for_read.items():
                                if pidx >= len(cargs):
                                    continue
                                atok = cargs[pidx]
                                sz_r = _parse_int(cargs[sidx]) if sidx < len(cargs) else None
                                loc = ptr_loc.get(atok) or int_loc.get(atok)
                                if loc is not None:
                                    r_a, o_a = loc
                                    if (
                                        sz_r is not None
                                        and 0 <= sz_r <= 65536
                                        and o_a is not None
                                        and live_bytes[r_a] is not None
                                    ):
                                        for b in range(sz_r):
                                            live_bytes[r_a].add(o_a + b)
                                        if len(live_bytes[r_a]) > 65536:
                                            live_bytes[r_a] = None
                                    else:
                                        live_bytes[r_a] = None
                                elif atok in tainted:
                                    for r_a in tainted[atok]:
                                        live_bytes[r_a] = None
                    else:
                        for root in escaped_allocas:
                            live_bytes[root] = None
                    continue

            return live_bytes, del_idx, rep_map, rem_cnt

        live_in_bytes: Dict[str, Dict[str, Optional[Set[int]]]] = {
            lbl: {r: set() for r in local_allocas} for lbl, _, _ in blocks
        }
        live_out_bytes: Dict[str, Dict[str, Optional[Set[int]]]] = {
            lbl: {r: set() for r in local_allocas} for lbl, _, _ in blocks
        }
        converged = False
        for _it in range(16):
            any_chg = False
            for lbl, bs, be in reversed(blocks):
                succs = blk_succs.get(lbl, [])
                if not succs or lbl in dead_at_exit_blocks:
                    lo = {
                        r: (set() if (lbl in dead_at_exit_blocks or r not in escaped_allocas) else None)
                        for r in local_allocas
                    }
                else:
                    lo = _merge_live_maps([live_in_bytes[sc] for sc in succs])
                live_out_bytes[lbl] = lo
                new_li, _, _, _ = _block_backward_transfer(bs, be, lo, record_edits=False)
                if not _live_maps_eq(new_li, live_in_bytes[lbl]):
                    live_in_bytes[lbl] = new_li
                    any_chg = True
            if not any_chg:
                converged = True
                break
        if not converged:
            for lbl, _, _ in blocks:
                if blk_succs.get(lbl):
                    live_out_bytes[lbl] = {r: None for r in local_allocas}

        delete_indices: Set[int] = set()
        replace_lines: Dict[int, List[str]] = {}
        for lbl, bs, be in blocks:
            _, di, rm, rc = _block_backward_transfer(bs, be, live_out_bytes[lbl], record_edits=True)
            delete_indices.update(di)
            replace_lines.update(rm)
            removed += rc

        for k, fl in enumerate(fn_lines):
            if k in delete_indices:
                continue
            if k in replace_lines:
                out_lines.extend(replace_lines[k])
            else:
                out_lines.append(fl)

    return "\n".join(out_lines) + "\n", removed


def _try_window_compact_stack_fn(
    fn_lines: Sequence[str],
    stack_alloca: str,
    stack_alloca_idx: int,
    orig_sz: int,
    orig_align: int,
) -> Optional[List[str]]:
    """
    Level-1 Sound Stack Window Compaction (handles functions with `dyn_gep`!):
    When Level-2 disjoint cluster splitting cannot run because of a dynamic
    stack index (e.g. `%3 = gep i8, ptr %stack, i64 %len; %p = gep i8, ptr %3, i64 6840`),
    shift the base of `%stack` upward by an alignment-preserving multiple
    `base_shift = (min_off // max(64, orig_align)) * max(64, orig_align)` so the
    entire dead lower prefix `[0 .. base_shift)` vanishes while every relative
    address, dynamic index offset, and alignment annotation stays 100% identical!
    """
    ssa_re = re.compile(r"%[A-Za-z0-9_.\-]+")
    tok_pat = re.compile(rf"{re.escape(stack_alloca)}(?![A-Za-z0-9_.\-])")

    def _pi(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    direct_const_geps: Dict[int, Tuple[str, int]] = {}
    direct_dyn_geps: Dict[str, int] = {}            # dyn_ssa -> def_idx
    dyn_const_children: Dict[int, Tuple[str, str, int]] = {}
    dyn_child_uses: Dict[str, Set[int]] = {}
    ptr_off_w: Dict[str, int] = {}
    int_off_w: Dict[str, int] = {}
    const_offs: List[int] = []

    for idx in range(1, len(fn_lines) - 1):
        if idx == stack_alloca_idx:
            continue
        fl = fn_lines[idx]
        s = fl.strip()
        if not s or s.startswith(";"):
            continue
        mg = _GEP_STACK_RE.match(fl) or _GEP_ARR_STACK_RE.match(fl)
        if mg:
            dst, base_p, off_t = mg.groups()
            ci = _pi(off_t)
            if base_p == stack_alloca:
                if ci is not None:
                    direct_const_geps[idx] = (dst, ci)
                    ptr_off_w[dst] = ci
                    const_offs.append(ci)
                else:
                    direct_dyn_geps[dst] = idx
                    dyn_child_uses[dst] = set()
                continue
            if base_p in direct_dyn_geps:
                if ci is None:
                    return None
                dyn_const_children[idx] = (dst, base_p, ci)
                dyn_child_uses[base_p].add(idx)
                const_offs.append(ci)
                continue
            if base_p in ptr_off_w:
                if ci is not None:
                    ptr_off_w[dst] = ptr_off_w[base_p] + ci
                    const_offs.append(ptr_off_w[dst])
                continue
            if tok_pat.search(s):
                return None
            continue

        # Any other use of bare `%stack` -> abort safely!
        if tok_pat.search(s):
            return None

        mp = _PTRTOINT_RE.match(fl)
        if mp:
            dst, src_p = mp.groups()
            if src_p in direct_dyn_geps:
                return None
            if src_p in ptr_off_w:
                int_off_w[dst] = ptr_off_w[src_p]
            continue

        madd = _ADD_I64_RE.match(fl)
        if madd:
            dst, a_t, b_t = madd.groups()
            a_t, b_t = a_t.strip(), b_t.strip()
            if a_t in int_off_w and b_t in int_off_w:
                return None
            if a_t in int_off_w:
                ci = _pi(b_t)
                if ci is None:
                    return None
                int_off_w[dst] = int_off_w[a_t] + ci
                const_offs.append(int_off_w[dst])
                continue
            if b_t in int_off_w:
                ci = _pi(a_t)
                if ci is None:
                    return None
                int_off_w[dst] = int_off_w[b_t] + ci
                const_offs.append(int_off_w[dst])
                continue

        msub = _SUB_I64_RE.match(fl)
        if msub:
            dst, a_t, b_t = msub.groups()
            a_t, b_t = a_t.strip(), b_t.strip()
            if a_t in int_off_w and b_t not in int_off_w:
                ci = _pi(b_t)
                if ci is None:
                    return None
                int_off_w[dst] = int_off_w[a_t] - ci
                const_offs.append(int_off_w[dst])
                continue
            if a_t in int_off_w or b_t in int_off_w:
                return None

    if not const_offs:
        return None

    # Verify every `direct_dyn_geps` SSA is ONLY consumed by its constant-offset child GEPs
    for d_ssa, def_idx in direct_dyn_geps.items():
        allowed = dyn_child_uses.get(d_ssa, set())
        if not allowed:
            return None
        d_pat = re.compile(rf"{re.escape(d_ssa)}(?![A-Za-z0-9_.\-])")
        for idx in range(1, len(fn_lines) - 1):
            if idx == def_idx or idx in allowed:
                continue
            if d_pat.search(fn_lines[idx]):
                return None

    min_off = min(const_offs)
    if min_off < 512:
        return None
    align_gran = max(64, orig_align)
    base_shift = (min_off // align_gran) * align_gran
    new_sz = orig_sz - base_shift
    if base_shift < 512 or new_sz < 64:
        return None

    def _shift_gep_line(line: str, old_c: int, new_c: int) -> str:
        out_l = line.replace(f"[{orig_sz} x i8]", f"[{new_sz} x i8]")
        return re.sub(rf"(,\s*i(?:32|64)\s+){old_c}(\b)", rf"\g<1>{new_c}\2", out_l, count=1)

    new_fn = list(fn_lines)
    new_fn[stack_alloca_idx] = (
        f"  {stack_alloca} = alloca [{new_sz} x i8], align {orig_align} "
        f"; window-compacted stack [{base_shift}..{orig_sz})"
    )
    for idx, (_dst, old_c) in direct_const_geps.items():
        new_fn[idx] = _shift_gep_line(new_fn[idx], old_c, old_c - base_shift)
    for idx, (_dst, _d_ssa, old_c) in dyn_const_children.items():
        new_fn[idx] = _shift_gep_line(new_fn[idx], old_c, old_c - base_shift)
    return new_fn


def compact_local_stack_frame(
    ll_text: str,
    callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
) -> Tuple[str, int]:
    """
    Sound Post-DSE Stack Frame Compaction:
      - Level 2 (Disjoint-Range Alloca Splitting): replaces flat `%stack = alloca [8192 x i8]`
        with minimal per-cluster `alloca [sz_k x i8]` slots covering ONLY accessed ranges.
      - Level 1 (Window Compaction fallback for `dyn_gep`): when a dynamic stack index
        prevents cluster splitting, shifts the dead lower prefix `[0 .. base_shift)` away
        while preserving every relative offset and alignment!
    """
    sum_map = _normalize_callee_summaries(callee_summaries)
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    compacted_funcs = 0
    non_deref_callees = _collect_non_deref_callees(lines)
    alloca_arr_re = re.compile(
        r"^\s*(%(?:stack|[A-Za-z0-9_.\-]+_stack))\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\](?:,\s*align\s+(\d+))?"
    )
    ssa_re = re.compile(r"%[A-Za-z0-9_.\-]+")
    any_store_re = re.compile(
        r"^\s*store\s+(?:volatile\s+)?(i\d+|ptr)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
    )
    any_load_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+(?:volatile\s+)?(i\d+|ptr),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
    )
    xor_i64_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*xor\s+i64\s+([^,]+),\s*([^\s;]+)"
    )

    def _pi(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        if not ln.strip().startswith("define "):
            out_lines.append(ln)
            i += 1
            continue
        fn_end = i + 1
        while fn_end < n and lines[fn_end].strip() != "}":
            fn_end += 1
        if fn_end >= n:
            out_lines.extend(lines[i:])
            break
        fn_lines = lines[i : fn_end + 1]
        i = fn_end + 1

        # 1. Locate single candidate `%stack = alloca [N x i8]` (N >= 512)
        stack_alloca: Optional[str] = None
        stack_alloca_idx = -1
        orig_sz = 0
        orig_align = 64
        for idx, fl in enumerate(fn_lines[1:-1], 1):
            ma = alloca_arr_re.match(fl)
            if ma and int(ma.group(2)) >= 512:
                if stack_alloca is not None:
                    stack_alloca = None
                    break
                stack_alloca = ma.group(1)
                stack_alloca_idx = idx
                orig_sz = int(ma.group(2))
                orig_align = int(ma.group(3)) if ma.group(3) else 16
        if stack_alloca is None:
            out_lines.extend(fn_lines)
            continue

        # 2. Trace EVERY constant-offset GEP & integer pointer provenance from `stack_alloca`,
        #    and verify fail-closed safety preconditions!
        ptr_off: Dict[str, int] = {stack_alloca: 0}
        int_off: Dict[str, int] = {}
        select_int_defs: Set[str] = set()  # `select` SSAs that take a stack ptr on one arm (do NOT rewrite as ptrtoint)
        cookie_xor_ssas: Set[str] = set()  # `xor` results derived from stack (only scalar cookie, never deref)
        ptr_def_idx: Dict[str, int] = {stack_alloca: stack_alloca_idx}
        int_def_idx: Dict[str, int] = {}
        intervals: List[Tuple[int, int]] = []
        deref_int_leaves: Dict[str, int] = {}  # int_ssa -> byte_off (leaves passed to Win32 API or select)
        cookie_int_uses: Set[str] = set()      # int_ssas used inside `xor` (e.g. security cookie)
        safe = True

        for idx in range(1, len(fn_lines) - 1):
            fl = fn_lines[idx]
            s = fl.strip()
            if not s or s.startswith(";") or idx == stack_alloca_idx:
                continue
            if re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", s):
                continue

            # Check GEPs
            mg = _GEP_STACK_RE.match(fl) or _GEP_ARR_STACK_RE.match(fl)
            if mg:
                dst, base_p, off_t = mg.groups()
                if base_p in ptr_off:
                    ci = _pi(off_t)
                    if ci is None:
                        safe = False
                        break
                    ptr_off[dst] = ptr_off[base_p] + ci
                    ptr_def_idx[dst] = idx
                continue
            if " = getelementptr " in s:
                if any(t in ptr_off for t in ssa_re.findall(s.split("=", 1)[1])):
                    safe = False
                    break
                continue

            # `ptrtoint`
            mp = _PTRTOINT_RE.match(fl)
            if mp:
                dst, src_p = mp.groups()
                if src_p in ptr_off:
                    int_off[dst] = ptr_off[src_p]
                    int_def_idx[dst] = idx
                continue

            # `add` / `sub` i64 with constant
            madd = _ADD_I64_RE.match(fl)
            if madd:
                dst, a_t, b_t = madd.groups()
                a_t, b_t = a_t.strip(), b_t.strip()
                in_a, in_b = (a_t in int_off), (b_t in int_off)
                if in_a and in_b:
                    safe = False
                    break
                if in_a:
                    ci = _pi(b_t)
                    if ci is None:
                        safe = False
                        break
                    int_off[dst] = int_off[a_t] + ci
                    int_def_idx[dst] = idx
                    continue
                if in_b:
                    ci = _pi(a_t)
                    if ci is None:
                        safe = False
                        break
                    int_off[dst] = int_off[b_t] + ci
                    int_def_idx[dst] = idx
                    continue
                if a_t in cookie_xor_ssas or b_t in cookie_xor_ssas:
                    safe = False
                    break
                continue

            msub = _SUB_I64_RE.match(fl)
            if msub:
                dst, a_t, b_t = msub.groups()
                a_t, b_t = a_t.strip(), b_t.strip()
                if a_t in int_off and b_t not in int_off:
                    ci = _pi(b_t)
                    if ci is None:
                        safe = False
                        break
                    int_off[dst] = int_off[a_t] - ci
                    int_def_idx[dst] = idx
                    continue
                if a_t in int_off or b_t in int_off:
                    safe = False
                    break
                continue

            # `xor i64` (MSVC `__security_cookie` XOR with stack address)
            mxor = xor_i64_re.match(fl)
            if mxor:
                dst, a_t, b_t = mxor.groups()
                a_t, b_t = a_t.strip(), b_t.strip()
                if a_t in int_off and b_t in int_off:
                    safe = False
                    break
                if a_t in int_off:
                    cookie_int_uses.add(a_t)
                    cookie_xor_ssas.add(dst)
                    continue
                if b_t in int_off:
                    cookie_int_uses.add(b_t)
                    cookie_xor_ssas.add(dst)
                    continue
                continue

            # `select i1` (e.g. MSVC SSO `c_str()`: one arm in `int_off`, other non-stack)
            msel = _SELECT_I64_GEN_RE.match(fl)
            if msel:
                dst, _c, t_t, f_t = msel.groups()
                t_t, f_t = t_t.strip(), f_t.strip()
                if t_t in int_off and f_t in int_off:
                    safe = False
                    break
                if t_t in int_off:
                    int_off[dst] = int_off[t_t]
                    select_int_defs.add(dst)
                    deref_int_leaves[t_t] = int_off[t_t]
                    continue
                if f_t in int_off:
                    int_off[dst] = int_off[f_t]
                    select_int_defs.add(dst)
                    deref_int_leaves[f_t] = int_off[f_t]
                    continue
                continue

            # `load`
            mld = any_load_re.match(fl)
            if mld:
                dst, ty_s, src_p = mld.groups()
                if src_p in ptr_off:
                    nb = int(ty_s[1:]) // 8 if ty_s.startswith("i") else 8
                    off = ptr_off[src_p]
                    intervals.append((off, off + nb))
                continue

            # `store`
            mst = any_store_re.match(fl)
            if mst:
                ty_s, vtok, dst_p = mst.groups()
                vtok = vtok.strip()
                # Never allow storing a raw stack pointer/int anywhere (could be reloaded!)
                if vtok in ptr_off or vtok in int_off:
                    safe = False
                    break
                if dst_p in ptr_off:
                    nb = int(ty_s[1:]) // 8 if ty_s.startswith("i") else 8
                    off = ptr_off[dst_p]
                    intervals.append((off, off + nb))
                continue
            if s.startswith("store "):
                if any((t in ptr_off or t in int_off) for t in ssa_re.findall(s)):
                    safe = False
                    break
                continue

            # `memset` / `memcpy` / `memmove`
            mms = _MEMSET_CALL_RE.match(fl)
            if mms:
                dp, _v, sz_s = mms.groups()
                if dp in ptr_off:
                    off = ptr_off[dp]
                    sz = int(sz_s)
                    intervals.append((off, off + sz))
                continue
            if "@llvm.memset." in s:
                if any((t in ptr_off or t in int_off) for t in ssa_re.findall(s)):
                    safe = False
                    break
                continue
            if "@llvm.memcpy." in s or "@llvm.memmove." in s:
                lp, rp = s.find("("), s.rfind(")")
                if lp != -1 and rp != -1:
                    cargs = [p.strip().split()[-1] for p in s[lp + 1 : rp].split(",") if p.strip()]
                    dp = cargs[0] if len(cargs) >= 1 else ""
                    sp2 = cargs[1] if len(cargs) >= 2 else ""
                    sz_c = _pi(cargs[2]) if len(cargs) >= 3 else None
                    if dp in ptr_off or sp2 in ptr_off:
                        if sz_c is None or sz_c < 0:
                            safe = False
                            break
                        if dp in ptr_off:
                            intervals.append((ptr_off[dp], ptr_off[dp] + sz_c))
                        if sp2 in ptr_off:
                            intervals.append((ptr_off[sp2], ptr_off[sp2] + sz_c))
                    elif any((t in ptr_off or t in int_off) for t in cargs):
                        safe = False
                        break
                continue

            # External calls
            if "call " in s:
                if any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES) or "@__artex_vm_bail" in s:
                    if any((t in ptr_off or t in int_off) for t in ssa_re.findall(s)):
                        safe = False
                        break
                    continue
                m_ec = _EXT_CALL_PARSE_RE.match(fl)
                if not m_ec:
                    if any((t in ptr_off or t in int_off) for t in ssa_re.findall(s)):
                        safe = False
                        break
                    continue
                cn_l = m_ec.group(1).lower()
                cargs = [p.strip().split()[-1] for p in m_ec.group(2).split(",") if p.strip()]
                if cn_l in non_deref_callees:
                    for atok in cargs:
                        if atok in ptr_off:
                            safe = False
                            break
                        if atok in int_off:
                            cookie_int_uses.add(atok)
                    if not safe:
                        break
                    continue
                cs_c = sum_map.get(cn_l)
                if cs_c is not None and not cs_c.captures:
                    if cs_c.arity > 4 and len(cargs) < cs_c.arity:
                        safe = False
                        break
                    for aidx, atok in enumerate(cargs):
                        if aidx >= cs_c.arity:
                            continue
                        if atok in ptr_off or atok in int_off:
                            def _norm_bound(bv: Any) -> int:
                                if isinstance(bv, (tuple, list)) and len(bv) >= 2:
                                    return int(bv[1])
                                return int(bv)
                            span = max(
                                _norm_bound(cs_c.read_bounds.get(aidx, 0)),
                                _norm_bound(cs_c.write_bounds.get(aidx, 0)),
                            )
                            if aidx in cs_c.size_arg_for_read and cs_c.size_arg_for_read[aidx] < len(cargs):
                                sz_i = _pi(cargs[cs_c.size_arg_for_read[aidx]])
                                if sz_i is None or sz_i < 0:
                                    safe = False
                                    break
                                span = max(span, sz_i)
                            if aidx in cs_c.size_arg_for_write and cs_c.size_arg_for_write[aidx] < len(cargs):
                                sz_i = _pi(cargs[cs_c.size_arg_for_write[aidx]])
                                if sz_i is None or sz_i < 0:
                                    safe = False
                                    break
                                span = max(span, sz_i)
                            if span <= 0:
                                safe = False
                                break
                            off = ptr_off[atok] if atok in ptr_off else int_off[atok]
                            lo_c = max(0, off)
                            hi_c = min(orig_sz, off + span)
                            if hi_c <= lo_c:
                                safe = False
                                break
                            intervals.append((lo_c, hi_c))
                            if atok in int_off and atok not in select_int_defs:
                                deref_int_leaves[atok] = off
                    if not safe:
                        break
                    # If static CRT memset/memcpy/memmove returns arg0, track return SSA too
                    if cs_c.crt_kind in ("memset", "memcpy", "memmove") and " = " in s and cargs:
                        lhs_c = s.split("=", 1)[0].strip()
                        if cargs[0] in int_off:
                            int_off[lhs_c] = int_off[cargs[0]]
                            select_int_defs.add(lhs_c)
                    continue
                if cn_l not in _WIN32_NONCAPTURING_APIS and cn_l not in _WIN32_OUT_PTR_APIS:
                    if any((t in ptr_off or t in int_off) for t in cargs):
                        safe = False
                        break
                    continue
                ar_info = _WIN32_NONCAPTURING_APIS.get(cn_l, (4, {}))
                if ar_info[0] > 4 and len(cargs) < ar_info[0]:
                    safe = False
                    break
                read_b = ar_info[1]
                out_b = _WIN32_OUT_PTR_APIS.get(cn_l, {})
                for aidx, atok in enumerate(cargs):
                    if aidx >= ar_info[0]:
                        # Dead leftover Win64 register beyond API's real arity (e.g. `rdx`
                        # left over in `CloseHandle(h)` or `GetLastError()`): never read!
                        continue
                    if atok in ptr_off or atok in int_off:
                        span = max(read_b.get(aidx, 0), out_b.get(aidx, 0))
                        if span <= 0:
                            safe = False
                            break
                        off = ptr_off[atok] if atok in ptr_off else int_off[atok]
                        lo_c = max(0, off)
                        hi_c = min(orig_sz, off + span)
                        if hi_c <= lo_c:
                            safe = False
                            break
                        intervals.append((lo_c, hi_c))
                        if atok in int_off and atok not in select_int_defs:
                            deref_int_leaves[atok] = off
                if not safe:
                    break
                continue

            # Any other instruction referencing a `%stack` ptr or int -> bail safely!
            rhs_part = s.split("=", 1)[1] if "=" in s else s
            if any((t in ptr_off or t in int_off) for t in ssa_re.findall(rhs_part)):
                safe = False
                break

        if not safe:
            # Level-1 fallback: Window Compaction shrinks dead lower `[0..base_shift)`
            # prefix even when `dyn_gep` prevents Level-2 disjoint cluster splitting!
            win_fn = _try_window_compact_stack_fn(
                fn_lines, stack_alloca, stack_alloca_idx, orig_sz, orig_align
            )
            if win_fn is not None:
                out_lines.extend(win_fn)
                compacted_funcs += 1
            else:
                out_lines.extend(fn_lines)
            continue

        # 3. Merge strictly overlapping intervals (`lo < cur_hi`) into disjoint clusters!
        intervals = [(max(0, lo), min(orig_sz, hi)) for lo, hi in intervals if hi > lo]
        intervals.sort()
        clusters: List[Tuple[int, int]] = []
        for lo, hi in intervals:
            if clusters and lo < clusters[-1][1]:
                clusters[-1] = (clusters[-1][0], max(clusters[-1][1], hi))
            else:
                clusters.append((lo, hi))

        total_kept = sum(hi - lo for lo, hi in clusters)
        if len(clusters) == 1 and total_kept >= orig_sz - 128:
            out_lines.extend(fn_lines)
            continue

        # Ensure at least one tiny 8B anchor if only cookie XOR uses exist
        if not clusters:
            clusters = [(0, 8)]

        def _find_cluster(off: int) -> Optional[Tuple[int, int]]:
            for ci_idx, (clo, chi) in enumerate(clusters):
                if clo <= off < chi:
                    return ci_idx, off - clo
            return None

        # Verify every dereferenced GEP (except pure `rsp_ptr0` used only for `ptrtoint`)
        # and every `deref_int_leaves` maps cleanly inside a cluster!
        used_as_mem_ptr: Set[str] = set()
        for idx in range(1, len(fn_lines) - 1):
            fl = fn_lines[idx]
            mld = any_load_re.match(fl)
            if mld and mld.group(3) in ptr_off:
                used_as_mem_ptr.add(mld.group(3))
            mst = any_store_re.match(fl)
            if mst and mst.group(3) in ptr_off:
                used_as_mem_ptr.add(mst.group(3))
            mms = _MEMSET_CALL_RE.match(fl)
            if mms and mms.group(1) in ptr_off:
                used_as_mem_ptr.add(mms.group(1))
            if "@llvm.memcpy." in fl or "@llvm.memmove." in fl:
                lp, rp = fl.find("("), fl.rfind(")")
                if lp != -1 and rp != -1:
                    cargs = [p.strip().split()[-1] for p in fl[lp + 1 : rp].split(",") if p.strip()]
                    for tok in cargs[:2]:
                        if tok in ptr_off:
                            used_as_mem_ptr.add(tok)

        mapping_ok = True
        for p_ssa in used_as_mem_ptr:
            if p_ssa == stack_alloca:
                if _find_cluster(0) is None:
                    mapping_ok = False
                    break
            elif _find_cluster(ptr_off[p_ssa]) is None:
                mapping_ok = False
                break
        if mapping_ok:
            for i_ssa, ioff in deref_int_leaves.items():
                if _find_cluster(ioff) is None:
                    mapping_ok = False
                    break
        if not mapping_ok:
            out_lines.extend(fn_lines)
            continue

        # 4. Rewrite function cleanly with per-cluster compact allocas!
        slot_names = [f"%__stk_slot_{ci_idx}" for ci_idx in range(len(clusters))]
        new_fn: List[str] = []
        cmp_seq = 0
        for idx, fl in enumerate(fn_lines):
            if idx == stack_alloca_idx:
                for ci_idx, (clo, chi) in enumerate(clusters):
                    sz_k = chi - clo
                    al_k = 16 if sz_k >= 16 else (8 if sz_k >= 8 else (4 if sz_k >= 4 else 1))
                    new_fn.append(
                        f"  {slot_names[ci_idx]} = alloca [{sz_k} x i8], align {al_k} ; compacted stack [{clo}..{chi})"
                    )
                continue
            if idx == 0 or idx == len(fn_lines) - 1:
                new_fn.append(fl)
                continue

            # Rewrite direct GEP definitions on `%stack`
            mg = _GEP_STACK_RE.match(fl) or _GEP_ARR_STACK_RE.match(fl)
            if mg and mg.group(2) in ptr_off:
                dst = mg.group(1)
                off = ptr_off[dst]
                fc = _find_cluster(off)
                if fc is not None:
                    c_idx, rel = fc
                    new_fn.append(f"  {dst} = getelementptr inbounds i8, ptr {slot_names[c_idx]}, i64 {rel}")
                else:
                    # Pure address-anchor GEP (e.g. `%rsp_ptr0` for cookie XOR)
                    new_fn.append(f"  {dst} = getelementptr i8, ptr {slot_names[0]}, i64 0")
                continue

            # Rewrite `deref_int_leaves` (`add/sub` or `ptrtoint`) directly to cluster pointer!
            if " = " in fl:
                lhs_tok = fl.strip().split("=", 1)[0].strip()
                if lhs_tok in deref_int_leaves:
                    c_idx, rel = _find_cluster(deref_int_leaves[lhs_tok])  # type: ignore[misc]
                    cmp_seq += 1
                    gp = f"%__cmp_p_{cmp_seq}"
                    new_fn.append(f"  {gp} = getelementptr inbounds i8, ptr {slot_names[c_idx]}, i64 {rel}")
                    new_fn.append(f"  {lhs_tok} = ptrtoint ptr {gp} to i64")
                    continue

            # Replace any bare direct reference to `stack_alloca` (e.g. `memset(%stack, ...)`)
            if stack_alloca in fl:
                fc0 = _find_cluster(0)
                if fc0 is not None:
                    fl = re.sub(rf"{re.escape(stack_alloca)}(?![A-Za-z0-9_.\-])", slot_names[fc0[0]], fl)
            new_fn.append(fl)

        out_lines.extend(new_fn)
        compacted_funcs += 1

    return "\n".join(out_lines) + "\n", compacted_funcs


def _is_in_ro_ranges(
    va: int,
    image: Optional[CodeImage],
    extra_ro_ranges: Sequence[Tuple[int, int]] = (),
) -> bool:
    if image is not None:
        if any(lo <= va < hi for lo, hi in image.ro_ranges):
            return True
    return any(lo <= va < hi for lo, hi in extra_ro_ranges)


_SELECT_I64_CONST_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+(-?\d+),\s*i64\s+(-?\d+)\b"
)
_SELECT_I64_GEN_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_.\-]+),\s*i64\s+([^,]+),\s*i64\s+([^\s;]+)"
)
_SELECT_PTR_INTTOPTR_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_.\-]+),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\),\s*ptr\s+inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)"
)
_IND_JMP_ANCHOR_RE = re.compile(
    r"^\s*(?:tail\s+)?call\s+void\s+@__artex_ind_jmp\(\s*i64\s+([^,]+),\s*i64\s+([^\s)]+)\s*\)"
)
_VM_BAIL_DECL = "declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)"


def canonicalize_bool_mux_to_select_pass(ll_text: str) -> Tuple[str, int]:
    """
    100%-sound finite-domain Boolean-slice canonicalizer (F1A):
    Detects `i64`/`i32` arithmetic/bitwise muxes (e.g., VMP 3.5.0's branchless `VM_JCC`
    `((bit - 1) & VIP_F) + ((0 - bit) & VIP_T)`, `@llvm.uadd.with.overflow` mask variants,
    `and i64 %flags, 1` 1-bit leaves, and LLVM DemandedBits `add %b, 8589934591` that
    InstCombine refuses to fold due to multi-use EFLAGS stores) whose pure backward
    SSA slice depends ONLY on 1 or 2 provably 1-bit Boolean leaves (`icmp`, overflow
    carry `extractvalue ..., 1`, `and iN _, 1`, or `lshr iN _, N-1`) in the same block
    or `entry`.

    Performs an exhaustive truth-table evaluation over `{0, 1}` (2 points) or `{0, 1}^2`
    (4 points) with strict poison guards (rejects shifts >= width, loads, arbitrary calls,
    phis, ptrtoint, divisions) and skips trivial EFLAGS bit-packing `or disjoint` chains
    so LLVM `-O3` rounds stay fast. When the output takes <= 2 distinct constants, rewrites
    the instruction directly to a canonical `select i1 %cond, iN V_t, iN V_f` (or constant),
    exposing it cleanly to `guard_symbolic_vm_jcc_pass` and LLVM `-O3`.
    """
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    rewrites = 0
    existing_ids = [int(m) for m in re.findall(r"%__bmux_c_(\d+)", ll_text)]
    cond_id = max(existing_ids, default=0)

    _bin_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub|mul|and|or|xor|shl|lshr|ashr)\s+"
        r"(?:(?:nuw|nsw|exact|disjoint)\s+)*i(\d+)\s+([^,]+),\s*([^\s;]+)"
    )
    _cast_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(zext|sext|trunc)\s+"
        r"(?:(?:nneg|nuw|nsw)\s+)*i(\d+)\s+([^\s]+)\s+to\s+i(\d+)\b"
    )
    _sel_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*select\s+i1\s+([^,]+),\s*i(\d+)\s+([^,]+),\s*i\d+\s+([^\s;]+)"
    )
    _icmp_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*icmp\s+(eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge)\s+i(\d+)\s+([^,]+),\s*([^\s;]+)"
    )
    _ov_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:(?:tail|musttail|notail)\s+)?call\s+"
        r"\{\s*i(\d+),\s*i1\s*\}\s*@llvm\.(uadd|sadd|usub|ssub)\.with\.overflow\.i\2"
        r"\(\s*i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
    )
    _ev_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*extractvalue\s+\{\s*i(\d+),\s*i1\s*\}\s+"
        r"(%[A-Za-z0-9_.\-]+),\s*(0|1)(?=[,\s;]|$)"
    )
    _fsh_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:(?:tail|musttail|notail)\s+)?call\s+"
        r"i(8|16|32|64)\s+@llvm\.(fshl|fshr)\.i\2\(\s*i\2\s+([^,]+),\s*i\2\s+([^,]+),\s*i\2\s+([^)]+)\)"
    )
    _bsw_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(?:(?:tail|musttail|notail)\s+)?call\s+"
        r"i(16|32|64)\s+@llvm\.bswap\.i\2\(\s*i\2\s+([^)]+)\)"
    )
    _lbl_re = re.compile(r"^([A-Za-z0-9_.\-]+):\s*(?:;.*)?$")

    def _parse_c(tok: str, bits: int) -> Optional[int]:
        t = tok.strip()
        if t == "true" and bits == 1:
            return 1
        if t == "false" and bits == 1:
            return 0
        try:
            return int(t) & ((1 << bits) - 1)
        except ValueError:
            return None

    def _sval(v: int, bits: int) -> int:
        sign = 1 << (bits - 1)
        return (v - (1 << bits)) if (v & sign) else v

    def _eval_icmp(pred: str, av: int, bv: int, bits: int) -> int:
        if pred == "eq":
            return 1 if av == bv else 0
        if pred == "ne":
            return 1 if av != bv else 0
        if pred == "ult":
            return 1 if av < bv else 0
        if pred == "ule":
            return 1 if av <= bv else 0
        if pred == "ugt":
            return 1 if av > bv else 0
        if pred == "uge":
            return 1 if av >= bv else 0
        sa, sb = _sval(av, bits), _sval(bv, bits)
        if pred == "slt":
            return 1 if sa < sb else 0
        if pred == "sle":
            return 1 if sa <= sb else 0
        if pred == "sgt":
            return 1 if sa > sb else 0
        if pred == "sge":
            return 1 if sa >= sb else 0
        return 0

    def _eval_ov(op: str, av: int, bv: int, bits: int, ev_idx: int) -> int:
        mask = (1 << bits) - 1
        if op == "uadd":
            s = av + bv
            return (s & mask) if ev_idx == 0 else (1 if s > mask else 0)
        if op == "usub":
            return ((av - bv) & mask) if ev_idx == 0 else (1 if av < bv else 0)
        sa, sb = _sval(av, bits), _sval(bv, bits)
        lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        if op == "sadd":
            ss = sa + sb
            return (ss & mask) if ev_idx == 0 else (1 if (ss < lo or ss > hi) else 0)
        ss = sa - sb
        return (ss & mask) if ev_idx == 0 else (1 if (ss < lo or ss > hi) else 0)

    idx = 0
    n = len(lines)
    while idx < n:
        ln = lines[idx]
        if not ln.strip().startswith("define "):
            out_lines.append(ln)
            idx += 1
            continue
        fn_end = idx + 1
        while fn_end < n and lines[fn_end].strip() != "}":
            fn_end += 1
        if fn_end >= n:
            out_lines.extend(lines[idx:])
            break

        out_lines.append(ln)
        body = lines[idx + 1 : fn_end]

        # Parse pure integer defs & overflow intrinsics and record defining block & order index
        # node: (kind, bits, op, args_tuple, blk_name, order_idx)
        defs: Dict[str, Tuple[Any, ...]] = {}
        ov_defs: Dict[str, Tuple[int, str, Tuple[str, str], str, int]] = {}
        entry_blk: Optional[str] = None
        cur_blk = "__entry__"
        blk_of_line: List[str] = []
        for bi, bln in enumerate(body):
            bs = bln.strip()
            ml = _lbl_re.match(bs) if (bs and not bs.startswith(";")) else None
            if ml:
                cur_blk = ml.group(1)
                if entry_blk is None:
                    entry_blk = cur_blk
                blk_of_line.append(cur_blk)
                continue
            blk_of_line.append(cur_blk)
            if not bs or bs.startswith(";"):
                continue
            m = _bin_re.match(bln)
            if m:
                dst, op, bs_w, a, b = m.groups()
                defs[dst] = ("bin", int(bs_w), op, (a.strip(), b.strip()), cur_blk, bi)
                continue
            m = _cast_re.match(bln)
            if m:
                dst, op, b1, src, b2 = m.groups()
                defs[dst] = ("cast", int(b2), op, (src.strip(), int(b1)), cur_blk, bi)
                continue
            m = _sel_re.match(bln)
            if m:
                dst, c, bw, t, f = m.groups()
                defs[dst] = ("sel", int(bw), "select", (c.strip(), t.strip(), f.strip()), cur_blk, bi)
                continue
            m = _icmp_re.match(bln)
            if m:
                dst, pred, bw, a, b = m.groups()
                defs[dst] = ("icmp", 1, pred, (a.strip(), b.strip(), int(bw)), cur_blk, bi)
                continue
            m = _ov_re.match(bln)
            if m:
                dst, bw, ov_op, a, b = m.groups()
                ov_defs[dst] = (int(bw), ov_op, (a.strip(), b.strip()), cur_blk, bi)
                continue
            m = _ev_re.match(bln)
            if m:
                dst, bw, src_ov, ev_i_s = m.groups()
                ev_i = int(ev_i_s)
                defs[dst] = ("ev", int(bw) if ev_i == 0 else 1, f"ev{ev_i}", (src_ov.strip(), int(bw), ev_i), cur_blk, bi)
                continue
            m = _fsh_re.match(bln)
            if m:
                dst, bw, fop, fa, fb, fc = m.groups()
                defs[dst] = ("fsh", int(bw), fop, (fa.strip(), fb.strip(), fc.strip()), cur_blk, bi)
                continue
            m = _bsw_re.match(bln)
            if m:
                dst, bw, ba = m.groups()
                defs[dst] = ("bsw", int(bw), "bswap", (ba.strip(),), cur_blk, bi)
                continue

        if entry_blk is None:
            entry_blk = "__entry__"

        def _dom_ok(def_blk: str, def_ord: int, cur_b: str, cur_ord: int) -> bool:
            return def_blk == entry_blk or (def_blk == cur_b and def_ord <= cur_ord)

        def _is_provably_1bit_bin(op: str, bits: int, a: str, b: str) -> bool:
            """True iff `op i<bits> a, b` is provably constrained to `{0, 1}` for all inputs."""
            if bits < 2:
                return False
            if op == "and":
                return _parse_c(b, bits) == 1 or _parse_c(a, bits) == 1
            if op == "lshr":
                return _parse_c(b, bits) == (bits - 1)
            return False

        def _collect_slice(
            root_ssa: str, cur_b: str, cur_ord: int
        ) -> Optional[Tuple[List[Tuple[str, str, int]], List[str], int, bool]]:
            """
            Return `(leaves, topo_nodes, non_triv_ops, has_mux_op)` or None if impure / >2 leaves.
            Each leaf is `(leaf_ssa, kind, bits)` where `kind` is:
              - `"i1"` (`bits == 1`, already an `i1` SSA)
              - `"int1"` (`bits >= 2`, provably in `{0, 1}`, e.g. `and i64 %x, 1` or `lshr i64 %x, 63`)
            """
            # Mutable traversal state packaged so speculative sub-slice expansions can roll back cleanly!
            st: Dict[str, Any] = {
                "leaves": [],        # List[Tuple[str, str, int]]
                "leaf_set": set(),   # Set[str]
                "visited": set(),    # Set[str]
                "order": [],         # List[str]
                "non_triv": 0,
                "has_mux": False,
            }

            def _add_leaf(ssa: str, lkind: str, lbits: int) -> bool:
                if ssa in st["leaf_set"]:
                    return True
                if len(st["leaves"]) >= 2:
                    return False
                st["leaf_set"].add(ssa)
                st["leaves"].append((ssa, lkind, lbits))
                return True

            def _snapshot() -> Dict[str, Any]:
                return {
                    "leaves": list(st["leaves"]),
                    "leaf_set": set(st["leaf_set"]),
                    "visited": set(st["visited"]),
                    "order": list(st["order"]),
                    "non_triv": st["non_triv"],
                    "has_mux": st["has_mux"],
                }

            def _restore(snap: Dict[str, Any]) -> None:
                st.update(snap)

            def _dfs(tok: str, expected_bits: int) -> bool:
                t = tok.strip()
                if _parse_c(t, expected_bits) is not None:
                    return True
                if not t.startswith("%"):
                    return False
                if t in st["visited"] or t in st["leaf_set"]:
                    return True
                if len(st["visited"]) >= 48:
                    return False
                nd = defs.get(t)
                if nd is None:
                    return False
                kind, bits, op, args, def_blk, def_ord = nd
                if bits != expected_bits:
                    return False
                if not _dom_ok(def_blk, def_ord, cur_b, cur_ord):
                    return False

                if kind == "icmp":
                    # Speculatively expand `icmp` over 1-bit / pure-slice operands (e.g.
                    # `icmp eq i64 (and %x, 1), 0` used alongside `add (and %x, 1), -1`) so
                    # correlated expressions share ONE leaf instead of 2 uncorrelated leaves!
                    a_tok, b_tok, cmp_w = args
                    a_in = a_tok.startswith("%") and a_tok in defs
                    b_in = b_tok.startswith("%") and b_tok in defs
                    if a_in or b_in:
                        snap = _snapshot()
                        st["visited"].add(t)
                        if _dfs(a_tok, cmp_w) and _dfs(b_tok, cmp_w):
                            st["order"].append(t)
                            return True
                        _restore(snap)
                    return _add_leaf(t, "i1", 1)

                if kind == "ev":
                    src_ov, ov_w, ev_i = args
                    ov_nd = ov_defs.get(src_ov)
                    if ov_nd is None:
                        return False
                    o_bw, _o_op, (oa, ob), o_blk, o_ord = ov_nd
                    if o_bw != ov_w or not _dom_ok(o_blk, o_ord, cur_b, cur_ord):
                        return False
                    if ev_i == 1:
                        # Carry/overflow `i1` bit: try expanding inside slice; else treat as `i1` leaf!
                        snap = _snapshot()
                        st["visited"].add(t)
                        if _dfs(oa, ov_w) and _dfs(ob, ov_w):
                            st["order"].append(t)
                            return True
                        _restore(snap)
                        return _add_leaf(t, "i1", 1)
                    # ev_i == 0 (wrapping arithmetic result): must stay inside bool slice!
                    st["visited"].add(t)
                    st["non_triv"] += 1
                    st["has_mux"] = True
                    if not (_dfs(oa, ov_w) and _dfs(ob, ov_w)):
                        return False
                    st["order"].append(t)
                    return True

                if kind == "bin":
                    a_tok, b_tok = args
                    # Provably 1-bit integer op (`and _, 1` or `lshr _, bits-1`):
                    # First try expanding inside slice (in case operand already derives from a slice leaf);
                    # if not, soundly treat `t` itself as a 1-bit `{0, 1}` Boolean leaf!
                    if _is_provably_1bit_bin(op, bits, a_tok, b_tok):
                        snap = _snapshot()
                        st["visited"].add(t)
                        st["non_triv"] += 1
                        if _dfs(a_tok, bits) and _dfs(b_tok, bits):
                            st["order"].append(t)
                            return True
                        _restore(snap)
                        return _add_leaf(t, "int1", bits)

                    st["visited"].add(t)
                    st["non_triv"] += 1
                    if (
                        op in ("sub", "mul", "shl", "lshr", "ashr")
                        or (op == "and" and _parse_c(b_tok, bits) != 1 and _parse_c(a_tok, bits) != 1)
                        or (op == "add" and _parse_c(b_tok, bits) != 0 and _parse_c(a_tok, bits) != 0)
                    ):
                        st["has_mux"] = True
                    if not (_dfs(a_tok, bits) and _dfs(b_tok, bits)):
                        return False
                    st["order"].append(t)
                    return True

                if kind == "cast":
                    src_tok, src_bits = args
                    st["visited"].add(t)
                    if not _dfs(src_tok, src_bits):
                        return False
                    st["order"].append(t)
                    return True

                if kind == "sel":
                    c_tok, t_tok, f_tok = args
                    st["visited"].add(t)
                    if not (_dfs(c_tok, 1) and _dfs(t_tok, bits) and _dfs(f_tok, bits)):
                        return False
                    st["order"].append(t)
                    return True

                if kind == "fsh":
                    fa, fb, fc = args
                    st["visited"].add(t)
                    st["non_triv"] += 1
                    st["has_mux"] = True
                    if not (_dfs(fa, bits) and _dfs(fb, bits) and _dfs(fc, bits)):
                        return False
                    st["order"].append(t)
                    return True

                if kind == "bsw":
                    (ba,) = args
                    st["visited"].add(t)
                    st["non_triv"] += 1
                    st["has_mux"] = True
                    if not _dfs(ba, bits):
                        return False
                    st["order"].append(t)
                    return True

                return False

            if not _dfs(root_ssa, defs[root_ssa][1]):
                return None
            if not st["leaves"] or len(st["leaves"]) > 2:
                return None
            return st["leaves"], st["order"], st["non_triv"], st["has_mux"]

        def _eval_slice(root_ssa: str, order: List[str], env: Dict[str, int]) -> Optional[int]:
            vals: Dict[str, int] = dict(env)

            def _get(tok: str, bits: int) -> Optional[int]:
                c = _parse_c(tok, bits)
                if c is not None:
                    return c
                return vals.get(tok)

            for ssa in order:
                kind, bits, op, args, _, _ = defs[ssa]
                mask = (1 << bits) - 1
                if kind == "bin":
                    av, bv = _get(args[0], bits), _get(args[1], bits)
                    if av is None or bv is None:
                        return None
                    if op == "add":
                        r = (av + bv) & mask
                    elif op == "sub":
                        r = (av - bv) & mask
                    elif op == "mul":
                        r = (av * bv) & mask
                    elif op == "and":
                        r = (av & bv) & mask
                    elif op == "or":
                        r = (av | bv) & mask
                    elif op == "xor":
                        r = (av ^ bv) & mask
                    elif op == "shl":
                        if bv >= bits:
                            return None  # poison shift guard
                        r = (av << bv) & mask
                    elif op == "lshr":
                        if bv >= bits:
                            return None
                        r = (av >> bv) & mask
                    elif op == "ashr":
                        if bv >= bits:
                            return None
                        r = (_sval(av, bits) >> bv) & mask
                    else:
                        return None
                    vals[ssa] = r
                elif kind == "cast":
                    src_tok, src_bits = args
                    sv = _get(src_tok, src_bits)
                    if sv is None:
                        return None
                    if op == "zext":
                        vals[ssa] = sv & ((1 << src_bits) - 1)
                    elif op == "sext":
                        vals[ssa] = _sval(sv, src_bits) & mask
                    elif op == "trunc":
                        vals[ssa] = sv & mask
                    else:
                        return None
                elif kind == "sel":
                    cv = _get(args[0], 1)
                    tv = _get(args[1], bits)
                    fv = _get(args[2], bits)
                    if cv is None or tv is None or fv is None:
                        return None
                    vals[ssa] = tv if cv else fv
                elif kind == "icmp":
                    a_tok, b_tok, cmp_w = args
                    av, bv = _get(a_tok, cmp_w), _get(b_tok, cmp_w)
                    if av is None or bv is None:
                        return None
                    vals[ssa] = _eval_icmp(op, av, bv, cmp_w)
                elif kind == "ev":
                    src_ov, ov_w, ev_i = args
                    ov_nd = ov_defs.get(src_ov)
                    if ov_nd is None:
                        return None
                    _, ov_op, (oa, ob), _, _ = ov_nd
                    av, bv = _get(oa, ov_w), _get(ob, ov_w)
                    if av is None or bv is None:
                        return None
                    vals[ssa] = _eval_ov(ov_op, av, bv, ov_w, ev_i)
                elif kind == "fsh":
                    av, bv, cv = _get(args[0], bits), _get(args[1], bits), _get(args[2], bits)
                    if av is None or bv is None or cv is None:
                        return None
                    sh = cv % bits
                    comb = (av << bits) | bv
                    vals[ssa] = (((comb << sh) >> bits) & mask) if op == "fshl" else ((comb >> sh) & mask)
                elif kind == "bsw":
                    av = _get(args[0], bits)
                    if av is None:
                        return None
                    nb = bits // 8
                    vals[ssa] = int.from_bytes(av.to_bytes(nb, "little")[::-1], "little")
                else:
                    return None
            return vals.get(root_ssa)

        def _materialize_i1(leaf: Tuple[str, str, int]) -> Tuple[str, List[str]]:
            nonlocal cond_id
            lssa, lkind, lbits = leaf
            if lkind == "i1":
                return lssa, []
            cond_id += 1
            cname = f"%__bmux_c_{cond_id}"
            return cname, [f"  {cname} = icmp ne i{lbits} {lssa}, 0"]

        # Rewrite eligible `add`/`sub`/`or`/`xor` i64/i32 root muxes in this function
        for bi, bln in enumerate(body):
            m = _bin_re.match(bln)
            if not m:
                out_lines.append(bln)
                continue
            dst, op, bw_s, _a, _b = m.groups()
            bw = int(bw_s)
            if bw not in (32, 64) or op not in ("add", "sub", "or", "xor"):
                out_lines.append(bln)
                continue
            sl = _collect_slice(dst, blk_of_line[bi], bi)
            if sl is None:
                out_lines.append(bln)
                continue
            leaves, order, non_triv, has_mux = sl
            if non_triv < 2:
                out_lines.append(bln)
                continue

            if len(leaves) == 1:
                l0 = leaves[0]
                v_t = _eval_slice(dst, order, {l0[0]: 1})
                v_f = _eval_slice(dst, order, {l0[0]: 0})
                if v_t is None or v_f is None:
                    out_lines.append(bln)
                    continue
                if v_t == v_f:
                    out_lines.append(f"  {dst} = add i{bw} 0, {v_t} ; canonicalized constant bool-slice")
                    defs[dst] = ("bin", bw, "add", ("0", str(v_t)), blk_of_line[bi], bi)
                    rewrites += 1
                    continue
                if not has_mux:
                    out_lines.append(bln)
                    continue
                c0, pre_lines = _materialize_i1(l0)
                out_lines.extend(pre_lines)
                out_lines.append(f"  {dst} = select i1 {c0}, i{bw} {v_t}, i{bw} {v_f} ; canonicalized 1-bool bitmask mux")
                defs[dst] = ("sel", bw, "select", (c0, str(v_t), str(v_f)), blk_of_line[bi], bi)
                rewrites += 1
                continue

            # 2-bool leaves: exhaustive 4-point truth table -> rewrite iff <= 2 distinct outputs
            l1, l2 = leaves[0], leaves[1]
            v00 = _eval_slice(dst, order, {l1[0]: 0, l2[0]: 0})
            v01 = _eval_slice(dst, order, {l1[0]: 0, l2[0]: 1})
            v10 = _eval_slice(dst, order, {l1[0]: 1, l2[0]: 0})
            v11 = _eval_slice(dst, order, {l1[0]: 1, l2[0]: 1})
            if None in (v00, v01, v10, v11):
                out_lines.append(bln)
                continue
            uniq = sorted({int(v00), int(v01), int(v10), int(v11)})
            if len(uniq) == 1:
                out_lines.append(f"  {dst} = add i{bw} 0, {uniq[0]} ; canonicalized constant 2-bool slice")
                defs[dst] = ("bin", bw, "add", ("0", str(uniq[0])), blk_of_line[bi], bi)
                rewrites += 1
                continue
            if len(uniq) == 2 and has_mux:
                v_f, v_t = uniq[0], uniq[1]
                tmask = (
                    (1 if v00 == v_t else 0)
                    | (2 if v01 == v_t else 0)
                    | (4 if v10 == v_t else 0)
                    | (8 if v11 == v_t else 0)
                )
                if tmask & 1:
                    v_t, v_f = v_f, v_t
                    tmask ^= 0xF
                c1, pre1 = _materialize_i1(l1)
                c2, pre2 = _materialize_i1(l2)
                cond_ssa: Optional[str] = None
                extra_lines: List[str] = []
                if tmask == 0b1100:
                    cond_ssa = c1
                    extra_lines = pre1
                elif tmask == 0b1010:
                    cond_ssa = c2
                    extra_lines = pre2
                elif tmask == 0b1000:
                    cond_id += 1
                    cond_ssa = f"%__bmux_c_{cond_id}"
                    extra_lines = pre1 + pre2 + [f"  {cond_ssa} = and i1 {c1}, {c2}"]
                elif tmask == 0b1110:
                    cond_id += 1
                    cond_ssa = f"%__bmux_c_{cond_id}"
                    extra_lines = pre1 + pre2 + [f"  {cond_ssa} = or i1 {c1}, {c2}"]
                elif tmask == 0b0110:
                    cond_id += 1
                    cond_ssa = f"%__bmux_c_{cond_id}"
                    extra_lines = pre1 + pre2 + [f"  {cond_ssa} = xor i1 {c1}, {c2}"]
                elif tmask == 0b0100:
                    cond_id += 1
                    n_c2 = f"%__bmux_c_{cond_id}"
                    cond_id += 1
                    cond_ssa = f"%__bmux_c_{cond_id}"
                    extra_lines = pre1 + pre2 + [
                        f"  {n_c2} = xor i1 {c2}, true",
                        f"  {cond_ssa} = and i1 {c1}, {n_c2}",
                    ]
                elif tmask == 0b0010:
                    cond_id += 1
                    n_c1 = f"%__bmux_c_{cond_id}"
                    cond_id += 1
                    cond_ssa = f"%__bmux_c_{cond_id}"
                    extra_lines = pre1 + pre2 + [
                        f"  {n_c1} = xor i1 {c1}, true",
                        f"  {cond_ssa} = and i1 {n_c1}, {c2}",
                    ]
                if cond_ssa is not None:
                    out_lines.extend(extra_lines)
                    out_lines.append(f"  {dst} = select i1 {cond_ssa}, i{bw} {v_t}, i{bw} {v_f} ; canonicalized 2-bool bitmask mux")
                    defs[dst] = ("sel", bw, "select", (cond_ssa, str(v_t), str(v_f)), blk_of_line[bi], bi)
                    rewrites += 1
                    continue
            out_lines.append(bln)

        out_lines.append(lines[fn_end])
        idx = fn_end + 1

    return ("\n".join(out_lines) + ("\n" if ll_text.endswith("\n") else "")), rewrites


def guard_symbolic_vm_jcc_pass(
    ll_text: str,
    image: Optional[CodeImage],
    resolve_taken_vip: Callable[[Tuple[int, int]], Optional[int]],
    extra_ro_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    guard_bail_ret: int = -1,
    guard_id: int = 0,
    bail_marker_call: bool = False,
    resolve_cond_on_seed: Optional[Callable[[str, str, int], Optional[bool]]] = None,
) -> Tuple[str, Optional[Tuple[int, int]]]:
    """
    Detect a branchless VM conditional jump (`VM_JCC`) whose next virtual
    instruction pointer (`VIP`) became a 2-way (or nested 3..4-way)
    `select i1 %cond, i64 V_t, i64 V_f` feeding an `inttoptr -> load` bytecode
    fetch in read-only VM code/data.
    Uses `resolve_taken_vip((va_t, va_f))` (concrete Unicorn trace RO reads) to
    identify which VIP was executed along the traced path, then emits a 100% SOUND
    branch guard:
      - If `%cond` matches the traced branch -> enter `%__vm_jcc_taken_<id>` with
        `%vip` specialized to the exact constant (or inner select) so LLVM folds
        all subsequent VM bytecode fetches on this path!
      - Otherwise -> return `guard_bail_ret` (or call `@__artex_vm_bail(guard_id,
        taken_va, untaken_va)` when `bail_marker_call=True` for multi-branch CFG
        stitching) immediately without executing mismatched handler code.
    Returns `(new_ll, (taken_va, untaken_va))` or `(ll_text, None)` if none found.
    """
    if image is None:
        return ll_text, None
    ro_extra = list(extra_ro_ranges or ())
    lines = ll_text.splitlines()

    # Locate top-level i64 function bounds
    fn_start: Optional[int] = None
    fn_end: Optional[int] = None
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("define ") and " i64 @" in s:
            fn_start = idx
        elif fn_start is not None and s == "}":
            fn_end = idx
            break
    if fn_start is None or fn_end is None:
        return ll_text, None

    body = lines[fn_start:fn_end]

    # Collect RO-VIP sets for nested 2..4-way `select` trees (`ssa -> tuple(ro_vas)`)
    def _parse_i64_tok(tok: str) -> Optional[int]:
        try:
            return int(tok.strip(), 0)
        except ValueError:
            return None

    ro_sel_leaves: Dict[str, Tuple[int, ...]] = {}
    for ln in body:
        mg = _SELECT_I64_GEN_RE.match(ln)
        if not mg:
            continue
        dst_s, _c_s, t_tok, f_tok = mg.groups()
        t_tok, f_tok = t_tok.strip(), f_tok.strip()
        t_i, f_i = _parse_i64_tok(t_tok), _parse_i64_tok(f_tok)
        t_set: Optional[Tuple[int, ...]] = None
        f_set: Optional[Tuple[int, ...]] = None
        if t_i is not None and _is_in_ro_ranges(t_i & 0xFFFFFFFFFFFFFFFF, image, ro_extra):
            t_set = (t_i & 0xFFFFFFFFFFFFFFFF,)
        elif t_tok in ro_sel_leaves:
            t_set = ro_sel_leaves[t_tok]
        if f_i is not None and _is_in_ro_ranges(f_i & 0xFFFFFFFFFFFFFFFF, image, ro_extra):
            f_set = (f_i & 0xFFFFFFFFFFFFFFFF,)
        elif f_tok in ro_sel_leaves:
            f_set = ro_sel_leaves[f_tok]
        if t_set and f_set:
            ro_sel_leaves[dst_s] = tuple(dict.fromkeys(t_set + f_set))

    def _emit_guard_at(
        rel_i: int,
        vip_ssa: str,
        cond_ssa: str,
        taken_is_true: bool,
        taken_replacement: str,
        taken_va: int,
        untaken_va: int,
    ) -> Tuple[str, Tuple[int, int]]:
        abs_idx = fn_start + rel_i
        lbl_taken = f"__vm_jcc_taken_{guard_id}"
        lbl_bail = f"__vm_jcc_bail_{guard_id}"
        # Find the label of the basic block being split so any `phi` referencing it
        # gets updated to the new fallthrough block `lbl_taken`!
        enclosing_lbl = "entry"
        for k in range(rel_i, 0, -1):
            sk = body[k].strip()
            if not sk.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", sk):
                enclosing_lbl = sk.split(":", 1)[0].strip()
                break

        br_line = (
            f"  br i1 {cond_ssa}, label %{lbl_taken}, label %{lbl_bail}"
            if taken_is_true
            else f"  br i1 {cond_ssa}, label %{lbl_bail}, label %{lbl_taken}"
        )
        # Update `phi` incoming predecessor `%enclosing_lbl` -> `%lbl_taken` across the whole function
        pat_phi_pred = re.compile(rf"(,\s*)%{re.escape(enclosing_lbl)}(\s*\])")
        def _upd_phi(line: str) -> str:
            return pat_phi_pred.sub(rf"\1%{lbl_taken}\2", line) if " = phi " in line else line

        # Substitute `%vip_ssa` -> constant `taken_replacement` inside the guarded tail
        pat_ssa = re.compile(rf"{re.escape(vip_ssa)}(?![A-Za-z0-9_.\-])")
        tail_lines = [_upd_phi(pat_ssa.sub(taken_replacement, l)) for l in lines[abs_idx + 1 : fn_end]]
        if bail_marker_call:
            bail_body = [
                f"  %__vm_bail_{guard_id} = call i64 @__artex_vm_bail(i32 {guard_id}, i64 {taken_va}, i64 {untaken_va})",
                f"  ret i64 %__vm_bail_{guard_id}",
            ]
        else:
            bail_body = [f"  ret i64 {guard_bail_ret}"]

        prefix_lines = [
            _upd_phi(l) if idx >= fn_start else l
            for idx, l in enumerate(lines[: abs_idx + 1])
        ]
        if bail_marker_call and "@__artex_vm_bail(" not in ll_text:
            prefix_lines.insert(fn_start, _VM_BAIL_DECL)
        new_lines = (
            prefix_lines
            + [
                f"  ; Sound VM_JCC guard #{guard_id}: taken=0x{taken_va:x}, untaken=0x{untaken_va:x}",
                br_line,
                f"{lbl_bail}:",
            ]
            + bail_body
            + [f"{lbl_taken}:"]
            + tail_lines
            + lines[fn_end:]
        )
        return "\n".join(new_lines) + "\n", (taken_va, untaken_va)

    # Pass 1: Look for nested 3..4-way RO VIP `select`s feeding `inttoptr` (decompose outer guard first!)
    for rel_i, ln in enumerate(body):
        mg = _SELECT_I64_GEN_RE.match(ln)
        if not mg:
            continue
        vip_ssa, cond_ssa, t_tok, f_tok = mg.groups()
        t_tok, f_tok = t_tok.strip(), f_tok.strip()
        if vip_ssa not in ro_sel_leaves or len(ro_sel_leaves[vip_ssa]) <= 2:
            continue
        tail_txt = "\n".join(body[rel_i + 1 :])
        if (
            f"inttoptr i64 {vip_ssa} to ptr" not in tail_txt
            and not re.search(
                rf"=\s*(?:add|sub|or|xor)\s+(?:(?:nuw|nsw|disjoint)\s+)*i64\s+{re.escape(vip_ssa)},\s*-?\d+",
                tail_txt,
            )
        ):
            continue
        t_i, f_i = _parse_i64_tok(t_tok), _parse_i64_tok(f_tok)
        t_vas = (t_i & 0xFFFFFFFFFFFFFFFF,) if t_i is not None else ro_sel_leaves.get(t_tok, ())
        f_vas = (f_i & 0xFFFFFFFFFFFFFFFF,) if f_i is not None else ro_sel_leaves.get(f_tok, ())
        if not t_vas or not f_vas:
            continue
        # Prefer 100%-sound concrete seed evaluation of `cond_ssa` (immune to CRC32 RO-read pollution!)
        if resolve_cond_on_seed is not None:
            c_eval = resolve_cond_on_seed(ll_text, cond_ssa, fn_start + rel_i)
            if c_eval is True:
                return _emit_guard_at(rel_i, vip_ssa, cond_ssa, True, t_tok, t_vas[0], f_vas[0])
            if c_eval is False:
                return _emit_guard_at(rel_i, vip_ssa, cond_ssa, False, f_tok, f_vas[0], t_vas[0])
        # Test each leaf in t_vas against each leaf in f_vas via resolve_taken_vip
        hit_t_va: Optional[int] = None
        hit_f_va: Optional[int] = None
        for tv in t_vas:
            for fv in f_vas:
                chosen = resolve_taken_vip((tv, fv))
                if chosen == tv:
                    hit_t_va = tv
                elif chosen == fv:
                    hit_f_va = fv
        if hit_t_va is not None and hit_f_va is None:
            return _emit_guard_at(rel_i, vip_ssa, cond_ssa, True, t_tok, hit_t_va, f_vas[0])
        if hit_f_va is not None and hit_t_va is None:
            return _emit_guard_at(rel_i, vip_ssa, cond_ssa, False, f_tok, hit_f_va, t_vas[0])

    # Pass 2: Standard 2-way RO VIP `select` (i64 direct, i64 folded add/sub/xor/or delta,
    #         OR LLVM 19 `select i1 %c, ptr inttoptr(i64 C_t to ptr), ptr inttoptr(i64 C_f to ptr)`)
    for rel_i, ln in enumerate(body):
        m_psel = _SELECT_PTR_INTTOPTR_RE.match(ln)
        if m_psel:
            vip_ssa, cond_ssa, ct_s, cf_s = m_psel.groups()
            ct_raw, cf_raw = int(ct_s), int(cf_s)
            ct_va = ct_raw & 0xFFFFFFFFFFFFFFFF
            cf_va = cf_raw & 0xFFFFFFFFFFFFFFFF
            if ct_va != cf_va and _is_in_ro_ranges(ct_va, image, ro_extra) and _is_in_ro_ranges(cf_va, image, ro_extra):
                c_eval = resolve_cond_on_seed(ll_text, cond_ssa, fn_start + rel_i) if resolve_cond_on_seed is not None else None
                if c_eval is not None:
                    taken_is_true = bool(c_eval)
                    taken_va = ct_va if taken_is_true else cf_va
                    untaken_va = cf_va if taken_is_true else ct_va
                    taken_raw = ct_raw if taken_is_true else cf_raw
                    return _emit_guard_at(
                        rel_i,
                        vip_ssa,
                        cond_ssa,
                        taken_is_true,
                        f"inttoptr (i64 {taken_raw} to ptr)",
                        taken_va,
                        untaken_va,
                    )
                taken_va = resolve_taken_vip((ct_va, cf_va))
                if taken_va in (ct_va, cf_va):
                    taken_is_true = taken_va == ct_va
                    untaken_va = cf_va if taken_is_true else ct_va
                    taken_raw = ct_raw if taken_is_true else cf_raw
                    return _emit_guard_at(
                        rel_i,
                        vip_ssa,
                        cond_ssa,
                        taken_is_true,
                        f"inttoptr (i64 {taken_raw} to ptr)",
                        taken_va,
                        untaken_va,
                    )

        m = _SELECT_I64_CONST_RE.match(ln)
        if not m:
            continue
        vip_ssa, cond_ssa, ct_s, cf_s = m.groups()
        ct_raw, cf_raw = int(ct_s), int(cf_s)
        ct_va = ct_raw & 0xFFFFFFFFFFFFFFFF
        cf_va = cf_raw & 0xFFFFFFFFFFFFFFFF
        if ct_va == cf_va:
            continue

        # Case A: direct RO VIP select (`select %c, VIP_T, VIP_F` -> `inttoptr %vip`)
        direct_ro = _is_in_ro_ranges(ct_va, image, ro_extra) and _is_in_ro_ranges(cf_va, image, ro_extra)
        cand_pair: Optional[Tuple[int, int]] = None
        if direct_ro:
            tail_txt = "\n".join(body[rel_i + 1 :])
            if (
                f"inttoptr i64 {vip_ssa} to ptr" in tail_txt
                or re.search(
                    rf"=\s*(?:add|sub|or|xor)\s+(?:(?:nuw|nsw|disjoint)\s+)*i64\s+{re.escape(vip_ssa)},\s*-?\d+",
                    tail_txt,
                )
            ):
                cand_pair = (ct_va, cf_va)
        else:
            # Case B: LLVM folded `VIP_base (+|-|^||) select(%c, delta_t, delta_f)` -> `inttoptr`
            window = "\n".join(body[rel_i + 1 : min(len(body), rel_i + 80)])
            m_op = re.search(
                rf"(%[A-Za-z0-9_.\-]+)\s*=\s*(add|xor|sub|or)\s+(?:(?:nuw|nsw|disjoint)\s+)*i64\s+{re.escape(vip_ssa)},\s*(-?\d+)",
                window,
            )
            if m_op:
                op_ssa, op_name, base_s = m_op.groups()
                base_v = int(base_s)
                if op_name == "add":
                    va_t = (ct_raw + base_v) & 0xFFFFFFFFFFFFFFFF
                    va_f = (cf_raw + base_v) & 0xFFFFFFFFFFFFFFFF
                elif op_name == "sub":
                    va_t = (ct_raw - base_v) & 0xFFFFFFFFFFFFFFFF
                    va_f = (cf_raw - base_v) & 0xFFFFFFFFFFFFFFFF
                elif op_name == "or":
                    va_t = (ct_va | (base_v & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
                    va_f = (cf_va | (base_v & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
                else:
                    va_t = (ct_va ^ (base_v & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
                    va_f = (cf_va ^ (base_v & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
                if (
                    _is_in_ro_ranges(va_t, image, ro_extra)
                    and _is_in_ro_ranges(va_f, image, ro_extra)
                    and f"inttoptr i64 {op_ssa} to ptr" in "\n".join(body[rel_i + 1 :])
                ):
                    cand_pair = (va_t, va_f)

        if cand_pair is None:
            continue

        c_eval = resolve_cond_on_seed(ll_text, cond_ssa, fn_start + rel_i) if resolve_cond_on_seed is not None else None
        if c_eval is not None:
            taken_is_true = bool(c_eval)
            taken_va = cand_pair[0] if taken_is_true else cand_pair[1]
            untaken_va = cand_pair[1] if taken_is_true else cand_pair[0]
            taken_const_str = str(ct_raw if taken_is_true else cf_raw)
            return _emit_guard_at(rel_i, vip_ssa, cond_ssa, taken_is_true, taken_const_str, taken_va, untaken_va)

        taken_va = resolve_taken_vip(cand_pair)
        if taken_va is None or taken_va not in cand_pair:
            continue

        taken_is_true = taken_va == cand_pair[0]
        untaken_va = cand_pair[1] if taken_is_true else cand_pair[0]
        taken_const_str = str(ct_raw if taken_is_true else cf_raw)
        return _emit_guard_at(rel_i, vip_ssa, cond_ssa, taken_is_true, taken_const_str, taken_va, untaken_va)

    # Pass 3: Direct symbolic indirect-jump anchor (`call void @__artex_ind_jmp(i64 %tgt, i64 <exp_va>)`)
    # ONLY guard when `%tgt` is genuinely input-dependent (tainted by function args or external
    # call results); input-invariant concrete VM internal table loads (e.g. Themida `.vlizer`
    # handler dispatch tables) cannot diverge across inputs and are safely DCE'd after Phase 2a.
    if "@__artex_ind_jmp(" in "\n".join(body):
        ssa_re = re.compile(r"%[A-Za-z0-9_.\-]+")
        input_tainted: Set[str] = set(re.findall(r"(?:i\d+|ptr)\s+(%[A-Za-z0-9_.\-]+)", lines[fn_start]))
        tainted_allocas: Set[str] = set()
        for ln in body[1:]:
            s = ln.strip()
            if not s or s.startswith(";"):
                continue
            if " = " in s:
                lhs, rhs = s.split(" = ", 1)
                lhs = lhs.strip()
                if "call " in rhs and (
                    not any(pfx in rhs for pfx in _PURE_INTRINSIC_PREFIXES)
                    and "@__artex_" not in rhs
                ):
                    input_tainted.add(lhs)
                    continue
                if any(tok in input_tainted for tok in ssa_re.findall(rhs)):
                    input_tainted.add(lhs)
                elif " = load " in s and tainted_allocas and any(a in rhs for a in tainted_allocas):
                    input_tainted.add(lhs)
            elif s.startswith("store "):
                m_st_t = _STORE_RE.match(ln)
                if m_st_t and m_st_t.group(2).strip() in input_tainted:
                    tainted_allocas.add(m_st_t.group(3))

        for rel_i, ln in enumerate(body):
            m_ij = _IND_JMP_ANCHOR_RE.match(ln)
            if not m_ij:
                continue
            tgt_tok, exp_tok = m_ij.group(1).strip(), m_ij.group(2).strip()
            if not tgt_tok.startswith("%") or tgt_tok not in input_tainted:
                continue
            try:
                exp_va = int(exp_tok, 0) & 0xFFFFFFFFFFFFFFFF
            except ValueError:
                continue
            abs_idx = fn_start + rel_i
            lbl_taken = f"__vm_jcc_taken_{guard_id}"
            lbl_bail = f"__vm_jcc_bail_{guard_id}"
            enclosing_lbl = "entry"
            for k in range(rel_i, 0, -1):
                sk = body[k].strip()
                if not sk.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", sk):
                    enclosing_lbl = sk.split(":", 1)[0].strip()
                    break
            pat_phi_pred = re.compile(rf"(,\s*)%{re.escape(enclosing_lbl)}(\s*\])")
            def _upd_phi3(line: str) -> str:
                return pat_phi_pred.sub(rf"\1%{lbl_taken}\2", line) if " = phi " in line else line
            pat_ssa = re.compile(rf"{re.escape(tgt_tok)}(?![A-Za-z0-9_.\-])")
            tail_lines = [_upd_phi3(pat_ssa.sub(exp_tok, l)) for l in lines[abs_idx + 1 : fn_end]]
            if bail_marker_call:
                bail_body = [
                    f"  %__vm_bail_{guard_id} = call i64 @__artex_vm_bail(i32 {guard_id}, i64 {exp_va}, i64 0)",
                    f"  ret i64 %__vm_bail_{guard_id}",
                ]
            else:
                bail_body = [f"  ret i64 {guard_bail_ret}"]
            prefix_lines = [
                _upd_phi3(l) if idx >= fn_start else l
                for idx, l in enumerate(lines[:abs_idx])  # drops the satisfied `@__artex_ind_jmp` line!
            ]
            if bail_marker_call and "@__artex_vm_bail(" not in ll_text:
                prefix_lines.insert(fn_start, _VM_BAIL_DECL)
            cmp_ssa = f"%__ijmp_ok_{guard_id}"
            new_lines = (
                prefix_lines
                + [
                    f"  ; Sound indirect-jmp guard #{guard_id}: expected=0x{exp_va:x}",
                    f"  {cmp_ssa} = icmp eq i64 {tgt_tok}, {exp_tok}",
                    f"  br i1 {cmp_ssa}, label %{lbl_taken}, label %{lbl_bail}",
                    f"{lbl_bail}:",
                ]
                + bail_body
                + [f"{lbl_taken}:"]
                + tail_lines
                + lines[fn_end:]
            )
            return "\n".join(new_lines) + "\n", (exp_va, 0)

    return ll_text, None


@dataclass
class CleanlinessReport:
    """
    Machine-readable IR cleanliness & soundness diagnostics for agent consumption.
    Eliminates manual IR inspection by pinpointing exact remaining stack escapes,
    uncompacted allocas, leftover memset sizes, leaked VMP addresses, and guards.
    """
    clean: bool
    opt_ir_insns: int
    total_stores: int
    stack_allocas: List[Tuple[str, int]] = field(default_factory=list)
    remaining_memset_bytes: int = 0
    leaked_vmp_addr_stores: int = 0
    stack_escaped: bool = False
    escape_causes: List[str] = field(default_factory=list)
    uncovered_guards: int = 0

    def summary(self) -> str:
        alloc_s = ", ".join(f"{nm}:{sz}B" for nm, sz in self.stack_allocas) or "none"
        status = "CLEAN" if self.clean else "DIRTY"
        causes = f" causes={self.escape_causes[:3]}" if self.escape_causes else ""
        return (
            f"[{status}] optIR={self.opt_ir_insns} stores={self.total_stores} "
            f"allocas=[{alloc_s}] memset={self.remaining_memset_bytes}B "
            f"vmp_stores={self.leaked_vmp_addr_stores} escaped={self.stack_escaped} "
            f"guards={self.uncovered_guards}{causes}"
        )


def analyze_ir_cleanliness(
    ll_text: str,
    vm_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    uncovered_guards: int = 0,
    callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
) -> CleanlinessReport:
    """
    Audit a devirtualized LLVM IR module for Hex-Rays cleanliness and explain
    exact root causes (unknown callee, dynamic inttoptr, dynamic GEP, external
    stack-pointer store) whenever `%stack` remains escaped or uncompacted.
    """
    sum_map = _normalize_callee_summaries(callee_summaries)
    lines = ll_text.splitlines()
    opt_insns = count_ir_instructions(ll_text)
    total_stores = 0
    stack_allocas: List[Tuple[str, int]] = []
    remaining_memset_bytes = 0
    leaked_vmp_addr_stores = 0
    escape_causes: List[str] = []
    non_deref_callees = _collect_non_deref_callees(lines)
    ssa_re = re.compile(r"%[A-Za-z0-9_.\-]+")
    alloca_re = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\]")
    alloca_scalar_re = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*alloca\s+i(\d+)\b")
    store_const_i64_re = re.compile(r"^\s*store\s+i64\s+(-?\d+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b")
    clean_store_re = re.compile(
        r"^\s*store\s+(?:volatile\s+)?(i(?:8|16|32|64|128)|ptr)\s+([^,]+),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
    )
    clean_load_re = re.compile(
        r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*load\s+(?:volatile\s+)?(i(?:8|16|32|64|128)|ptr|<[^>]+>|float|double),\s*ptr\s+(%[A-Za-z0-9_.\-]+)\b"
    )
    clean_ptr_op_re = re.compile(
        r"^\s*(?:ptrtoint\b|select\b|phi\b|add(?:\s+nuw|\s+nsw)*\s+i64\b|sub(?:\s+nuw|\s+nsw)*\s+i64\b|getelementptr\b|bitcast\b|freeze\b)"
    )
    v_ranges = list(vm_ranges or ())

    def _type_byte_width(ty: str) -> int:
        t_s = ty.strip()
        if t_s == "ptr" or t_s == "double":
            return 8
        if t_s == "float":
            return 4
        if t_s.startswith("i") and t_s[1:].isdigit():
            return max(1, (int(t_s[1:]) + 7) // 8)
        return 16

    local_roots: Set[str] = set()
    ptr_loc: Dict[str, str] = {}
    ptr_off: Dict[str, Optional[int]] = {}
    tainted: Dict[str, Set[str]] = {}
    clean_ptr_ssa: Set[str] = set()
    stored_tainted_ranges: Dict[str, List[Tuple[int, int]]] = {}
    stored_tainted_wild: Set[str] = set()
    inttoptr_defs: List[Tuple[str, str, str]] = []  # (lhs, src, stripped_line)

    def _add_cause(msg: str) -> None:
        if msg not in escape_causes and len(escape_causes) < 8:
            escape_causes.append(msg)

    def _ranges_overlap(root: str, off: int, width: int) -> bool:
        lo, hi = off, off + width
        for s_lo, s_hi in stored_tainted_ranges.get(root, ()):
            if s_lo < hi and lo < s_hi:
                return True
        return False

    # Pass 1: Collect allocas, GEPs, memsets, VMP-addr stores, and fixed-point
    # per-offset taint + clean pointer-derivation sets (handles loop PHIs cleanly).
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith(";"):
            continue
        ma = alloca_re.match(ln)
        if ma:
            nm, sz = ma.group(1), int(ma.group(2))
            if nm.startswith("%stack") or nm.startswith("%__stk_slot") or nm.endswith("_stack"):
                stack_allocas.append((nm, sz))
                local_roots.add(nm)
                ptr_loc[nm] = nm
                ptr_off[nm] = 0
                tainted[nm] = {nm}
                clean_ptr_ssa.add(nm)
            continue
        mas = alloca_scalar_re.match(ln)
        if mas:
            nm, bits = mas.group(1), int(mas.group(2))
            if nm.startswith("%stack") or nm.startswith("%__stk_slot") or nm.endswith("_stack"):
                stack_allocas.append((nm, bits // 8))
                local_roots.add(nm)
                ptr_loc[nm] = nm
                ptr_off[nm] = 0
                tainted[nm] = {nm}
                clean_ptr_ssa.add(nm)
            continue
        mg = _GEP_STACK_RE.match(ln) or _GEP_ARR_STACK_RE.match(ln)
        if mg and mg.group(2) in ptr_loc:
            base = mg.group(2)
            root = ptr_loc[base]
            ptr_loc[mg.group(1)] = root
            tainted[mg.group(1)] = {root}
            clean_ptr_ssa.add(mg.group(1))
            try:
                delta = int(mg.group(3).strip(), 0)
                base_off = ptr_off.get(base)
                ptr_off[mg.group(1)] = (base_off + delta) if base_off is not None else None
            except ValueError:
                ptr_off[mg.group(1)] = None
                _add_cause(f"dyn_gep: {s[:90]}")
            continue
        mms = _MEMSET_CALL_RE.match(ln)
        if mms and mms.group(1) in ptr_loc:
            remaining_memset_bytes += int(mms.group(3))
            continue
        if s.startswith("store "):
            total_stores += 1
            mc64 = store_const_i64_re.match(ln)
            if mc64 and mc64.group(2) in ptr_loc:
                cval = int(mc64.group(1)) & 0xFFFFFFFFFFFFFFFF
                if v_ranges and any(lo <= cval < hi for lo, hi in v_ranges):
                    leaked_vmp_addr_stores += 1

    # Propagate taint & clean-pointer derivation to a fixpoint (handles loop PHIs).
    for _ in range(4):
        changed = False
        for ln in lines:
            s = ln.strip()
            if not s or s.startswith(";") or s.startswith("define "):
                continue
            if s.startswith("store "):
                mst = clean_store_re.match(ln)
                if mst:
                    sty, vtok, dp = mst.group(1), mst.group(2).strip(), mst.group(3)
                    if dp in ptr_loc and vtok in tainted:
                        root = ptr_loc[dp]
                        off = ptr_off.get(dp)
                        if off is None:
                            if root not in stored_tainted_wild:
                                stored_tainted_wild.add(root)
                                changed = True
                        else:
                            rng = (off, off + _type_byte_width(sty))
                            bucket = stored_tainted_ranges.setdefault(root, [])
                            if rng not in bucket:
                                bucket.append(rng)
                                changed = True
                continue
            if " = " not in s:
                continue
            lhs, rhs = s.split("=", 1)
            lhs = lhs.strip()
            rhs_s = rhs.strip()
            if lhs in ptr_loc:
                continue
            if _EXT_CALL_PARSE_RE.match(ln):
                continue
            mld = clean_load_re.match(ln)
            if mld:
                lty, sp = mld.group(2), mld.group(3)
                lw = _type_byte_width(lty)
                if sp in ptr_loc and lw >= 8:
                    root = ptr_loc[sp]
                    loff = ptr_off.get(sp)
                    is_tainted_slot = (
                        root in stored_tainted_wild
                        or loff is None
                        or _ranges_overlap(root, loff, lw)
                    )
                    if is_tainted_slot and lhs not in tainted:
                        tainted[lhs] = {root}
                        changed = True
                continue
            if "%" not in rhs_s:
                continue
            t_u: Set[str] = set()
            tainted_toks: List[str] = []
            for tok in ssa_re.findall(rhs_s):
                if tok in tainted:
                    t_u.update(tainted[tok])
                    tainted_toks.append(tok)
            if t_u:
                prev = tainted.get(lhs)
                if prev != t_u:
                    tainted[lhs] = set(t_u)
                    changed = True
                m_i2p = _INTTOPTR_SSA_RE.match(ln)
                if m_i2p:
                    if m_i2p.group(2) in clean_ptr_ssa and lhs not in clean_ptr_ssa:
                        clean_ptr_ssa.add(lhs)
                        changed = True
                elif clean_ptr_op_re.match(rhs_s):
                    # Clean pointer arithmetic (`ptrtoint`/`select`/`phi`/`add`/`sub`):
                    # every tainted input must itself be cleanly derived (not MBA/bitwise).
                    if all(tok in clean_ptr_ssa for tok in tainted_toks):
                        if lhs not in clean_ptr_ssa:
                            clean_ptr_ssa.add(lhs)
                            changed = True
                    elif lhs in clean_ptr_ssa:
                        clean_ptr_ssa.discard(lhs)
                        changed = True
                else:
                    if lhs in clean_ptr_ssa:
                        clean_ptr_ssa.discard(lhs)
                        changed = True
        if not changed:
            break

    # Pass 2: Audit real escapes — external stores, unknown capturing callees, and
    # dynamic `inttoptr` (exempting strictly local-dereference clean pointer selections
    # such as MSVC `std::wstring` SSO `select(is_heap, heap_ptr, stack_buf)`).
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith(";") or s.startswith("define "):
            continue
        if s.startswith("store "):
            mst = clean_store_re.match(ln)
            if mst:
                vtok, dp = mst.group(2).strip(), mst.group(3)
                if dp not in ptr_loc and vtok in tainted:
                    _add_cause(f"ext_store_of_stack_ptr: {s[:90]}")
            continue
        if " = " not in s:
            continue
        lhs, rhs = s.split("=", 1)
        lhs = lhs.strip()
        m_ec = _EXT_CALL_PARSE_RE.match(ln)
        if m_ec:
            cn = m_ec.group(1)
            cn_l = cn.lower()
            cs_a = sum_map.get(cn_l)
            if (
                cn_l not in _WIN32_NONCAPTURING_APIS
                and cn_l not in non_deref_callees
                and not (cs_a is not None and not cs_a.captures)
                and not any(pfx in s for pfx in _PURE_INTRINSIC_PREFIXES)
            ):
                if any(tok in tainted for tok in ssa_re.findall(m_ec.group(2))):
                    _add_cause(f"unknown_callee: @{cn}")
            continue
        m_i2p = _INTTOPTR_SSA_RE.match(ln)
        if m_i2p and m_i2p.group(2) in tainted:
            inttoptr_defs.append((m_i2p.group(1), m_i2p.group(2), s))

    def _is_local_deref_only_ptr(ptr_ssa: str) -> bool:
        """
        Return True iff `ptr_ssa` (and any GEPs derived from it) is used ONLY as a
        memory-address operand of `load`/`store` or in `icmp`/non-capturing calls —
        never stored as a value, returned, or converted back via `ptrtoint`.
        """
        tracked: Set[str] = {ptr_ssa}
        # Expand GEP chains derived from `ptr_ssa`.
        for _ in range(3):
            added = False
            for ln2 in lines:
                mg2 = _GEP_STACK_RE.match(ln2) or _GEP_ARR_STACK_RE.match(ln2)
                if mg2 and mg2.group(2) in tracked and mg2.group(1) not in tracked:
                    tracked.add(mg2.group(1))
                    added = True
            if not added:
                break
        used_anywhere = False
        for ln2 in lines:
            s2 = ln2.strip()
            if not s2 or s2.startswith(";") or s2.startswith("define "):
                continue
            # Skip defining line of `ptr_ssa` or its derived GEPs
            if " = " in s2:
                lhs2 = s2.split("=", 1)[0].strip()
                rhs2 = s2.split("=", 1)[1].strip()
                if lhs2 in tracked and (lhs2 == ptr_ssa or rhs2.startswith("getelementptr")):
                    continue
                if not any(tok in tracked for tok in ssa_re.findall(rhs2)):
                    continue
                used_anywhere = True
                mld2 = clean_load_re.match(ln2)
                if mld2 and mld2.group(3) in tracked:
                    continue
                if rhs2.startswith("icmp "):
                    continue
                m_ec2 = _EXT_CALL_PARSE_RE.match(ln2)
                if m_ec2:
                    cn2 = m_ec2.group(1).lower()
                    cs2 = sum_map.get(cn2)
                    if (
                        cn2 in _WIN32_NONCAPTURING_APIS
                        or cn2 in non_deref_callees
                        or (cs2 is not None and not cs2.captures)
                        or any(pfx in s2 for pfx in _PURE_INTRINSIC_PREFIXES)
                    ):
                        continue
                return False
            else:
                if not any(tok in tracked for tok in ssa_re.findall(s2)):
                    continue
                used_anywhere = True
                mst2 = clean_store_re.match(ln2)
                if mst2 and mst2.group(3) in tracked and mst2.group(2).strip() not in tracked:
                    continue
                if s2.startswith("call void @llvm.mem"):
                    continue
                return False
        return used_anywhere

    for i2p_lhs, i2p_src, i2p_s in inttoptr_defs:
        if i2p_src in clean_ptr_ssa and _is_local_deref_only_ptr(i2p_lhs):
            continue
        _add_cause(f"dyn_inttoptr: {i2p_s[:90]}")

    stack_escaped = any(
        c.startswith(("unknown_callee:", "dyn_inttoptr:", "ext_store_of_stack_ptr:"))
        for c in escape_causes
    )
    has_giant_alloca = any(sz >= 4096 for _, sz in stack_allocas)
    clean = (
        (not stack_escaped)
        and remaining_memset_bytes < 4096
        and leaked_vmp_addr_stores == 0
        and (not (has_giant_alloca and remaining_memset_bytes >= 2048))
    )
    return CleanlinessReport(
        clean=clean,
        opt_ir_insns=opt_insns,
        total_stores=total_stores,
        stack_allocas=stack_allocas,
        remaining_memset_bytes=remaining_memset_bytes,
        leaked_vmp_addr_stores=leaked_vmp_addr_stores,
        stack_escaped=stack_escaped,
        escape_causes=escape_causes,
        uncovered_guards=uncovered_guards,
    )


@dataclass
class FixpointResult:
    opt_ll: str
    rounds: int
    total_mba_rewrites: int
    total_load_folds: int
    raw_insns: int
    opt_insns: int
    vm_jccs_guarded: int = 0
    vm_jcc_branches: Tuple[Tuple[int, int], ...] = ()
    phase_status: Dict[str, str] = field(default_factory=dict)
    converged: bool = True
    pre_opt_bails: int = 0
    post_opt_bails: int = 0


_BAIL_CALL_COUNT_RE = re.compile(r"\bcall\s+(?:noundef\s+)?i64\s+@__artex_vm_bail\s*\(")


def optimize_ir_fixpoint(
    raw_ll: str,
    image: Optional[CodeImage] = None,
    extra_ro_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    extra_mem_blobs: Optional[Sequence[Tuple[int, bytes]]] = None,
    scratch_va_ranges: Optional[Sequence[Tuple[int, int, str]]] = None,
    scratch_init_map: Optional[Dict[str, bytes]] = None,
    run_mba: bool = True,
    max_rounds: int = 32,
    mba_timeout_ms: int = 1500,
    opt_timeout_s: int = 90,
    resolve_taken_vip: Optional[Callable[[Tuple[int, int]], Optional[int]]] = None,
    guard_vm_jcc: bool = False,
    guard_bail_ret: int = -1,
    max_vm_jcc_guards: int = 12,
    bail_marker_call: bool = False,
    compact_stack: Optional[bool] = None,
    callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
    resolve_cond_on_seed: Optional[Callable[[str, str, int], Optional[bool]]] = None,
) -> FixpointResult:
    """
    Mergen-inspired two-phase fixpoint optimization loop (`ARCHITECTURE.md` `run_opts`):
      Phase 1 (fast O2 fixpoint):
        loop { unified_vm_propagate_pass -> clang -O2 }
        until no promotions/forwards/table-selects/folds remain.
      Phase 2a (O3 + optional sound VM_JCC guard fixpoint):
        clang -O3 + unified_vm_propagate_pass (+ guard_symbolic_vm_jcc_pass when
        enabled) until completely stabilized.
      Phase 2b (GAMBA MBA fixpoint):
        GAMBA non-linear/linear MBA + Z3 -> clang -O3 (when IR is compact enough).
    K09: Records explicit per-phase convergence status (`converged | budget_exhausted |
    skipped_size_limit | disabled`) and pre/post `@__artex_vm_bail` call counts.
    """
    raw_insns = count_ir_instructions(raw_ll)
    pre_opt_bails = len(_BAIL_CALL_COUNT_RE.findall(raw_ll))
    cur_ll = run_llvm_opt(raw_ll, "-O2", timeout_s=opt_timeout_s)
    total_mba = 0
    total_folds = 0
    rounds = 0
    jcc_branches: List[Tuple[int, int]] = []
    phase_status: Dict[str, str] = {
        "phase1_o2": "budget_exhausted" if max_rounds > 0 else "disabled",
        "phase2a_o3": "budget_exhausted" if max_rounds > 0 else "disabled",
        "phase2b_mba": "disabled",
        "phase3_compact": "disabled",
    }

    # Phase 1: O2 (GVN + SROA + InstCombine) + unified single-pass pointer/alloca/RO propagator
    for r in range(1, max_rounds + 1):
        rounds = r
        cur_ll, n_uni = unified_vm_propagate_pass(
            cur_ll,
            image=image,
            extra_ro_ranges=extra_ro_ranges,
            extra_mem_blobs=extra_mem_blobs,
            scratch_va_ranges=scratch_va_ranges,
            scratch_init_map=scratch_init_map,
            fold_small_ro=(not guard_vm_jcc),
        )
        total_folds += n_uni
        if n_uni == 0:
            phase_status["phase1_o2"] = "converged"
            break
        cur_ll = run_llvm_opt(cur_ll, "-O2", timeout_s=opt_timeout_s)

    # Phase 2a: Aggressive O3 + unified propagator (+ iterative sound VM_JCC branch guarding)
    cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
    for _ in range(max_rounds):
        cur_ll, n_uni = unified_vm_propagate_pass(
            cur_ll,
            image=image,
            extra_ro_ranges=extra_ro_ranges,
            extra_mem_blobs=extra_mem_blobs,
            scratch_va_ranges=scratch_va_ranges,
            scratch_init_map=scratch_init_map,
            fold_small_ro=(not guard_vm_jcc),
        )
        total_folds += n_uni
        if n_uni > 0:
            rounds += 1
            cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            continue
        cur_ll, n_dse = eliminate_dead_local_alloca_stores(cur_ll, callee_summaries=callee_summaries)
        if n_dse > 0:
            rounds += 1
            cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            continue
        cur_ll, n_bmux = canonicalize_bool_mux_to_select_pass(cur_ll)
        if n_bmux > 0:
            total_folds += n_bmux
        did_guard = False
        if (
            guard_vm_jcc
            and (resolve_taken_vip is not None or resolve_cond_on_seed is not None)
            and len(jcc_branches) < max_vm_jcc_guards
        ):
            cur_ll, br_info = guard_symbolic_vm_jcc_pass(
                cur_ll,
                image=image,
                resolve_taken_vip=resolve_taken_vip or (lambda _p: None),
                extra_ro_ranges=extra_ro_ranges,
                guard_bail_ret=guard_bail_ret,
                guard_id=len(jcc_branches),
                bail_marker_call=bail_marker_call,
                resolve_cond_on_seed=resolve_cond_on_seed,
            )
            if br_info is not None:
                jcc_branches.append(br_info)
                did_guard = True
        if n_bmux > 0 or did_guard:
            rounds += 1
            cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            continue
        phase_status["phase2a_o3"] = "converged"
        break

    # Release `%vm_scratch_*` anchor and any residual `@__artex_ind_jmp` anchors now that
    # all indirect addresses & VM_JCC guards have been resolved!
    if "__artex_keep_scratch" in cur_ll or "__artex_ind_jmp" in cur_ll:
        cur_ll = "\n".join(
            ln for ln in cur_ll.splitlines()
            if "@__artex_keep_scratch" not in ln and "@__artex_ind_jmp" not in ln
        ) + "\n"
        cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)

    # Phase 2b: Local byte-exact stack coalescing + GAMBA MBA + single-var Z3 icmp fixpoint
    if not run_mba:
        phase_status["phase2b_mba"] = "disabled"
    elif count_ir_instructions(cur_ll) > 3000:
        phase_status["phase2b_mba"] = "skipped_size_limit"
    else:
        phase_status["phase2b_mba"] = "budget_exhausted"
        for _ in range(3):
            cur_ll, n_coal = coalesce_local_stack_loads_pass(cur_ll, callee_summaries=callee_summaries)
            if n_coal > 0:
                total_folds += n_coal
                cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            cur_ll, n_mba = simplify_llvm_ir_mba_gamba(cur_ll, timeout_ms=mba_timeout_ms)
            cur_ll, n_ic = simplify_single_var_icmp_z3(cur_ll, timeout_ms=min(mba_timeout_ms, 500))
            cur_ll, n_ic2v = simplify_flag_and_bool_icmp_z3(cur_ll, timeout_ms=min(mba_timeout_ms, 500))
            n_mba += n_ic + n_ic2v
            total_mba += n_mba
            if n_mba > 0:
                cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
                cur_ll, n_bm2 = canonicalize_bool_mux_to_select_pass(cur_ll)
                if n_bm2 > 0:
                    total_folds += n_bm2
                    cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            n_dse2 = 0
            if n_coal > 0 or n_mba > 0:
                cur_ll, n_dse2 = eliminate_dead_local_alloca_stores(cur_ll, callee_summaries=callee_summaries)
                if n_dse2 > 0:
                    total_folds += n_dse2
                    cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            if n_mba == 0 and n_coal == 0 and n_dse2 == 0:
                phase_status["phase2b_mba"] = "converged"
                break
            cur_ll, n_u2 = unified_vm_propagate_pass(
                cur_ll,
                image=image,
                extra_ro_ranges=extra_ro_ranges,
                extra_mem_blobs=extra_mem_blobs,
                scratch_va_ranges=scratch_va_ranges,
                scratch_init_map=scratch_init_map,
            )
            total_folds += n_u2
            if n_u2 > 0:
                cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)

    # Phase 3: Sound Post-DSE Stack Frame Compaction / Disjoint-Range Alloca Splitting
    # (Disabled automatically while `bail_marker_call=True` so multi-branch stitching
    # aligns identical `%stack` layouts, then applied once on the final stitched IR!)
    do_compact = (not bail_marker_call) if compact_stack is None else compact_stack
    if do_compact:
        cur_ll, n_cmp = compact_local_stack_frame(cur_ll, callee_summaries=callee_summaries)
        if n_cmp > 0:
            cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
            if run_mba and count_ir_instructions(cur_ll) <= 3000:
                cur_ll, n_c2 = coalesce_local_stack_loads_pass(cur_ll, callee_summaries=callee_summaries)
                if n_c2 > 0:
                    total_folds += n_c2
                    cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
                cur_ll, n_ic2 = simplify_single_var_icmp_z3(cur_ll, timeout_ms=min(mba_timeout_ms, 500))
                cur_ll, n_ic2v2 = simplify_flag_and_bool_icmp_z3(cur_ll, timeout_ms=min(mba_timeout_ms, 500))
                n_ic2 += n_ic2v2
                if n_ic2 > 0:
                    total_mba += n_ic2
                    cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
                if n_c2 > 0 or n_ic2 > 0:
                    cur_ll, n_d3 = eliminate_dead_local_alloca_stores(cur_ll, callee_summaries=callee_summaries)
                    if n_d3 > 0:
                        total_folds += n_d3
                        cur_ll = run_llvm_opt(cur_ll, "-O3", timeout_s=opt_timeout_s)
        phase_status["phase3_compact"] = "converged"
    else:
        phase_status["phase3_compact"] = "disabled"

    converged = all(st != "budget_exhausted" for st in phase_status.values())
    post_opt_bails = len(_BAIL_CALL_COUNT_RE.findall(cur_ll))
    return FixpointResult(
        opt_ll=cur_ll,
        rounds=rounds,
        total_mba_rewrites=total_mba,
        total_load_folds=total_folds,
        raw_insns=raw_insns,
        opt_insns=count_ir_instructions(cur_ll),
        vm_jccs_guarded=len(jcc_branches),
        vm_jcc_branches=tuple(jcc_branches),
        phase_status=phase_status,
        converged=converged,
        pre_opt_bails=pre_opt_bails,
        post_opt_bails=post_opt_bails,
    )
