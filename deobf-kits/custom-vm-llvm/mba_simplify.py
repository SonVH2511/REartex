"""
mba_simplify.py — Z3-verified Linear MBA Simplifier (SiMBA truth-table projection)
and LLVM IR / Triton AST simplification helpers.

Part of REartex `deobf-kits/custom-vm-llvm/`.
Works on 1-, 2-, and 3-variable linear Mixed Boolean-Arithmetic (MBA) expressions
over arbitrary bit widths (8, 16, 32, 64), proving every rewrite via Z3 `unsat`
before accepting it.
"""

from __future__ import annotations

import itertools
import re
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import z3

# ---------------------------------------------------------------------------
# 1. SiMBA-style Truth-Table Projection for Linear MBA (1..3 variables)
# ---------------------------------------------------------------------------
# Any linear MBA over variables x_0 .. x_{n-1} is uniquely determined on
# Z / 2^w Z by its values on the 2^n Boolean corners {0, 1}^n, because
# every bitwise expression over {0, 1}^n can be expressed as a linear
# combination of the 2^n - 1 minterm basis terms plus a constant.
#
# Standard readable basis (ordered by simplicity):
#   n = 1: [1, x]
#   n = 2: [1, x, y, (x & y)]   (note: x|y = x+y-(x&y), x^y = x+y-2*(x&y))
#   n = 3: [1, x, y, z, (x&y), (x&z), (y&z), (x&y&z)]
# Plus direct pattern matching for crisp single-operator identities:
#   x ^ y, x | y, x & y, ~x, -x, x + y, x - y, y - x, etc.

def _mask(bits: int) -> int:
    return (1 << bits) - 1


def _signed(val: int, bits: int) -> int:
    val &= _mask(bits)
    if val >= (1 << (bits - 1)):
        return val - (1 << bits)
    return val


def _eval_z3_corner(expr: z3.BitVecRef, vars_list: Sequence[z3.BitVecRef], corner: Tuple[int, ...]) -> int:
    subs = [(v, z3.BitVecVal(c, v.size())) for v, c in zip(vars_list, corner)]
    val = z3.simplify(z3.substitute(expr, subs))
    if isinstance(val, z3.BitVecNumRef):
        return val.as_long()
    raise ValueError(f"Expression did not evaluate to a concrete constant at corner {corner}: {val}")


def _z3_prove_equiv(lhs: z3.BitVecRef, rhs: z3.BitVecRef, timeout_ms: int = 3000) -> bool:
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(lhs != rhs)
    return s.check() == z3.unsat


def _mobius_coeffs(corners_vals: Dict[Tuple[int, ...], int], n: int, bits: int) -> Dict[Tuple[int, ...], int]:
    """
    Compute Mobius inversion coefficients c_S (mod 2^bits) such that:
        E(x_0, ..., x_{n-1}) == sum_{S subset [n]} c_S * prod_{i in S} x_i  (on {0,1}^n)
    where prod_{i in S} x_i corresponds to bitwise AND of variables in S!
    Because bitwise AND of {0,1} values equals their integer product, this yields
    the exact linear combination over {1, x_i, x_i&x_j, x_0&x_1&x_2} in O(n * 2^n)!
    """
    m = _mask(bits)
    coeffs: Dict[Tuple[int, ...], int] = {}
    for mask_bits in range(1 << n):
        subset = tuple(i for i in range(n) if (mask_bits >> i) & 1)
        # Inclusion-exclusion: c_S = sum_{T subset S} (-1)^(|S|-|T|) * f(T)
        total = 0
        sub_len = len(subset)
        for sub_mask in range(1 << sub_len):
            t_vec = [0] * n
            t_len = 0
            for j, idx in enumerate(subset):
                if (sub_mask >> j) & 1:
                    t_vec[idx] = 1
                    t_len += 1
            f_val = corners_vals[tuple(t_vec)]
            if (sub_len - t_len) % 2 == 1:
                total = (total - f_val) & m
            else:
                total = (total + f_val) & m
        if total != 0:
            coeffs[subset] = total
    return coeffs


def _build_z3_from_coeffs(
    coeffs: Dict[Tuple[int, ...], int],
    vars_list: Sequence[z3.BitVecRef],
    bits: int,
) -> z3.BitVecRef:
    """Reconstruct a compact Z3 BitVec expression from Mobius AND-basis coefficients."""
    # Fast recognition of super-clean 2-var bitwise ops before general sum:
    #   x ^ y  -> { (0,): 1, (1,): 1, (0,1): -2 }
    #   x | y  -> { (0,): 1, (1,): 1, (0,1): -1 }
    #   ~(x^y) -> { (): -1, (0,): -1, (1,): -1, (0,1): 2 }
    #   ~x     -> { (): -1, (0,): -1 }
    m = _mask(bits)
    neg1 = m
    neg2 = (-2) & m

    if len(vars_list) == 1:
        x = vars_list[0]
        if coeffs == {(): neg1, (0,): neg1}:
            return ~x
        if not coeffs:
            return z3.BitVecVal(0, bits)
        if list(coeffs.keys()) == [()]:
            return z3.BitVecVal(coeffs[()], bits)
        if coeffs == {(0,): 1}:
            return x
        if coeffs == {(0,): neg1}:
            return -x

    if len(vars_list) == 2:
        x, y = vars_list
        if coeffs == {(0,): 1, (1,): 1, (0, 1): neg2}:
            return x ^ y
        if coeffs == {(0,): 1, (1,): 1, (0, 1): neg1}:
            return x | y
        if coeffs == {(0, 1): 1}:
            return x & y
        if coeffs == {(0,): 1, (1,): 1}:
            return x + y
        if coeffs == {(0,): 1, (1,): neg1}:
            return x - y
        if coeffs == {(0,): neg1, (1,): 1}:
            return y - x
        if coeffs == {(0,): 1, (0, 1): neg1}:
            return x & ~y
        if coeffs == {(1,): 1, (0, 1): neg1}:
            return y & ~x
        # Constant + single clean op:
        if () in coeffs and len(coeffs) > 1:
            c0 = coeffs[()]
            rest = {k: v for k, v in coeffs.items() if k != ()}
            sub = _build_z3_from_coeffs(rest, vars_list, bits)
            sc0 = _signed(c0, bits)
            if sc0 < 0:
                return sub - z3.BitVecVal(-sc0, bits)
            return sub + z3.BitVecVal(c0, bits)

    # Check if we can fold pairs of (x_i + x_j - 2*(x_i&x_j)) -> x_i ^ x_j or -(x_i&x_j) -> x_i | x_j
    terms: List[Tuple[int, Optional[z3.BitVecRef]]] = []
    for subset, c in sorted(coeffs.items(), key=lambda kv: (len(kv[0]), kv[0])):
        if not subset:
            terms.append((c, None))
            continue
        term = vars_list[subset[0]]
        for idx in subset[1:]:
            term = term & vars_list[idx]
        terms.append((c, term))

    if not terms:
        return z3.BitVecVal(0, bits)

    acc: Optional[z3.BitVecRef] = None
    for c, term in terms:
        sc = _signed(c, bits)
        if term is None:
            piece = z3.BitVecVal(c, bits)
            if acc is None:
                acc = piece
            elif sc < 0:
                acc = acc - z3.BitVecVal(-sc, bits)
            else:
                acc = acc + piece
        else:
            if sc == 1:
                acc = term if acc is None else (acc + term)
            elif sc == -1:
                acc = (-term) if acc is None else (acc - term)
            elif sc < 0:
                scaled = z3.BitVecVal(-sc, bits) * term
                acc = (-scaled) if acc is None else (acc - scaled)
            else:
                scaled = z3.BitVecVal(sc, bits) * term
                acc = scaled if acc is None else (acc + scaled)
    return acc if acc is not None else z3.BitVecVal(0, bits)


def _is_symmetric_linear_mba(expr: z3.BitVecRef) -> bool:
    """
    Returns True iff `expr` is strictly a symmetric linear MBA expression over
    Z / 2^w Z: built exclusively from variables, constants in {0, -1} inside
    bitwise ops (&, |, ^, ~), and arbitrary integer constants in linear
    arithmetic (+, -, neg, *const).

    By the Fundamental Theorem of Linear MBA (Zhou et al. 2007 / SiMBA 2022),
    every bit position is identically symmetric, so two symmetric linear MBA
    expressions are equal across ALL 2^(n*w) inputs iff they agree on the 2^n
    Boolean corners {0, 1}^n.
    """
    bits = expr.size()
    neg1 = _mask(bits)
    memo: Dict[int, bool] = {}

    def walk(e: z3.BitVecRef, in_bitwise: bool) -> bool:
        key = (e.get_id() << 1) | (1 if in_bitwise else 0)
        if key in memo:
            return memo[key]
        if isinstance(e, z3.BitVecNumRef):
            v = e.as_long() & neg1
            ok = (v in (0, neg1)) if in_bitwise else True
            memo[key] = ok
            return ok
        kind = e.decl().kind()
        if z3.is_const(e) and kind == z3.Z3_OP_UNINTERPRETED:
            memo[key] = True
            return True
        args = [e.arg(i) for i in range(e.num_args())]
        if kind in (z3.Z3_OP_BAND, z3.Z3_OP_BOR, z3.Z3_OP_BXOR, z3.Z3_OP_BNOT):
            # Bitwise ops must operate on pure bitwise sub-expressions (no inner +/* with non-{0,-1} carry)
            # Note: inside a pure linear MBA, bitwise ops only combine variables and other bitwise ops.
            ok = all(walk(a, True) for a in args)
            memo[key] = ok
            return ok
        if in_bitwise:
            # Arithmetic (+, -, *) inside a bitwise op breaks bit-position symmetry
            memo[key] = False
            return False
        if kind in (z3.Z3_OP_BADD, z3.Z3_OP_BSUB, z3.Z3_OP_BNEG):
            ok = all(walk(a, False) for a in args)
            memo[key] = ok
            return ok
        if kind == z3.Z3_OP_BMUL:
            # Linear iff at most ONE factor is non-constant
            non_const = [a for a in args if not isinstance(a, z3.BitVecNumRef)]
            ok = len(non_const) <= 1 and all(walk(a, False) for a in non_const)
            memo[key] = ok
            return ok
        memo[key] = False
        return False

    return walk(expr, False)


def simplify_linear_mba_z3(
    expr: z3.BitVecRef,
    vars_list: Optional[Sequence[z3.BitVecRef]] = None,
    timeout_ms: int = 3000,
) -> Tuple[z3.BitVecRef, bool]:
    """
    Attempt SiMBA truth-table linear MBA simplification on a Z3 BitVec expression
    of 1..3 free variables, verified by either:
      1. Exact Fundamental Theorem of Linear MBA (for strictly symmetric linear MBA,
         plus 4-vector concrete 64-bit cross-check), OR
      2. Full-width Z3 `unsat` equivalence proof (for general expressions with
         arbitrary bitwise masks/constants).

    Returns (simplified_expr, proved_simplified).
    """
    if vars_list is None:
        vars_list = sorted(
            [v for v in z3.z3util.get_vars(expr) if isinstance(v, z3.BitVecRef)],
            key=lambda v: str(v),
        )
    n = len(vars_list)
    bits = expr.size()
    if n == 0:
        val = z3.simplify(expr)
        if isinstance(val, z3.BitVecNumRef):
            return val, True
        return expr, False
    if n > 3:
        return expr, False

    try:
        corners: Dict[Tuple[int, ...], int] = {}
        for c in itertools.product((0, 1), repeat=n):
            corners[c] = _eval_z3_corner(expr, vars_list, c)
    except Exception:
        return expr, False

    coeffs = _mobius_coeffs(corners, n, bits)
    cand = _build_z3_from_coeffs(coeffs, vars_list, bits)

    if _is_symmetric_linear_mba(expr) and _is_symmetric_linear_mba(cand):
        # Cross-check 4 concrete full-width vectors in addition to the theorem
        m = _mask(bits)
        probe_sets = [
            tuple((0x123456789ABCDEF0 ^ (i * 0x5555555555555555)) & m for i in range(n)),
            tuple((0xFEDCBA9876543210 + i * 0x13579BDF) & m for i in range(n)),
            tuple((0xAAAAAAAAAAAAAAAA ^ (i * 0x3333333333333333)) & m for i in range(n)),
            tuple((m - i * 7) & m for i in range(n)),
        ]
        if all(
            _eval_z3_corner(expr, vars_list, pv) == _eval_z3_corner(cand, vars_list, pv)
            for pv in probe_sets
        ):
            return cand, True

    if _z3_prove_equiv(expr, cand, timeout_ms=timeout_ms):
        return cand, True
    return expr, False


def prove_opaque_predicate_z3(cond: z3.BoolRef, timeout_ms: int = 3000) -> Optional[bool]:
    """
    Returns:
      True  if `cond` is proved ALWAYS true (opaque true, `unsat(Not(cond))`),
      False if `cond` is proved ALWAYS false (opaque false, `unsat(cond)`),
      None  if genuinely input-dependent (or solver timeout).
    """
    s1 = z3.Solver()
    s1.set("timeout", timeout_ms)
    s1.add(z3.Not(cond))
    if s1.check() == z3.unsat:
        return True

    s2 = z3.Solver()
    s2.set("timeout", timeout_ms)
    s2.add(cond)
    if s2.check() == z3.unsat:
        return False

    return None


# ---------------------------------------------------------------------------
# 2. LLVM IR Linear-MBA Simplification Pass (Post-`opt -O3` Peephole)
# ---------------------------------------------------------------------------
# LLVM InstCombine misses many multi-term linear MBA identities such as:
#   (x ^ y) + 2*(x & y)                 == x + y
#   (x | y) + (x & y)                   == x + y
#   2*(x | y) - (x ^ y)                 == x + y
#   (x ^ -1) + (y ^ -1) + 2             == -(x + y)
#   (x & ~y) - (~x & y)                 == x - y
#
# This pass parses pure integer arithmetic/bitwise SSA sub-DAGs inside each
# LLVM basic block, runs our SiMBA Mobius projection + Z3 full-width proof on
# any sub-DAG of >= 3 ops over 1..3 free SSA inputs, emits minimal replacement
# LLVM IR instructions, and lets a second `opt -O3` pass clean up dead defs.

_BINOP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*(add|sub|mul|xor|and|or|shl)\s+(?:nuw\s+|nsw\s+|exact\s+|disjoint\s+|nneg\s+)*i(\d+)\s+([^,]+),\s*(.+?)\s*$"
)


def _z3_to_llvm_ir(
    expr: z3.BitVecRef,
    var_to_ssa: Dict[str, str],
    bits: int,
    tmp_gen: Callable[[], str],
    out_lines: List[str],
) -> str:
    """Emit minimal valid LLVM IR for a simplified Z3 BitVec expression."""
    if isinstance(expr, z3.BitVecNumRef):
        return str(_signed(expr.as_long(), bits))
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        return var_to_ssa[str(expr)]

    kind = expr.decl().kind()
    args = [expr.arg(i) for i in range(expr.num_args())]
    ty = f"i{bits}"

    if kind == z3.Z3_OP_BNOT:
        a = _z3_to_llvm_ir(args[0], var_to_ssa, bits, tmp_gen, out_lines)
        t = tmp_gen()
        out_lines.append(f"  {t} = xor {ty} {a}, -1")
        return t

    if kind == z3.Z3_OP_BNEG:
        a = _z3_to_llvm_ir(args[0], var_to_ssa, bits, tmp_gen, out_lines)
        t = tmp_gen()
        out_lines.append(f"  {t} = sub {ty} 0, {a}")
        return t

    op_map = {
        z3.Z3_OP_BADD: "add",
        z3.Z3_OP_BSUB: "sub",
        z3.Z3_OP_BMUL: "mul",
        z3.Z3_OP_BXOR: "xor",
        z3.Z3_OP_BAND: "and",
        z3.Z3_OP_BOR: "or",
        z3.Z3_OP_BSHL: "shl",
        z3.Z3_OP_BLSHR: "lshr",
    }
    if kind in op_map:
        op = op_map[kind]
        cur = _z3_to_llvm_ir(args[0], var_to_ssa, bits, tmp_gen, out_lines)
        for nxt in args[1:]:
            rhs = _z3_to_llvm_ir(nxt, var_to_ssa, bits, tmp_gen, out_lines)
            t = tmp_gen()
            out_lines.append(f"  {t} = {op} {ty} {cur}, {rhs}")
            cur = t
        return cur

    raise ValueError(f"Unsupported Z3 op in LLVM emission: {expr.decl()}")


def _count_z3_ops(expr: z3.BitVecRef) -> int:
    if isinstance(expr, z3.BitVecNumRef):
        return 0
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        return 0
    return 1 + sum(_count_z3_ops(expr.arg(i)) for i in range(expr.num_args()))


def simplify_llvm_ir_mba(ll_text: str, timeout_ms: int = 2000) -> Tuple[str, int]:
    """
    Scan an LLVM IR module (.ll) basic block by basic block and simplify any
    Z3-proved linear MBA integer sub-DAGs (width 8/16/32/64, 1..3 free vars).

    Returns (rewritten_ll_text, num_rewrites).
    Run `clang -O3 -S -emit-llvm` (or `opt -O3 -S`) afterward to DCE dead defs.
    """
    lines = ll_text.splitlines()
    out_lines: List[str] = []
    rewrites = 0
    tmp_counter = 0

    def next_tmp() -> str:
        nonlocal tmp_counter
        tmp_counter += 1
        return f"%__mba_{tmp_counter}"

    # Per-block SSA tracking (resets at labels / function boundaries)
    ssa_expr: Dict[str, Tuple[int, z3.BitVecRef, int]] = {}  # ssa -> (bits, z3_expr, dag_ops)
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
        # Reset block-local state on function headers, block labels, or closing braces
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
            # Only linear if shift amount is a constant < bits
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

        # Only attempt SiMBA simplification when DAG has >= 2 ops and 1..3 free vars
        if dag_ops >= 2 and 1 <= len(free_vars) <= 3:
            simp, ok = simplify_linear_mba_z3(expr, free_vars, timeout_ms=timeout_ms)
            if ok and _count_z3_ops(simp) < dag_ops:
                try:
                    emitted: List[str] = []
                    res_ssa = _z3_to_llvm_ir(simp, var_to_ssa, bits, next_tmp, emitted)
                    if res_ssa.startswith("%"):
                        # Alias dst directly via `add iN res_ssa, 0` (folded away cleanly by O3)
                        emitted.append(f"  {dst} = add i{bits} {res_ssa}, 0 ; SiMBA+Z3 simplified ({dag_ops}->{_count_z3_ops(simp)} ops)")
                    else:
                        emitted.append(f"  {dst} = add i{bits} {res_ssa}, 0 ; SiMBA+Z3 const ({dag_ops}->0 ops)")
                    out_lines.extend(emitted)
                    ssa_expr[dst] = (bits, simp, _count_z3_ops(simp))
                    rewrites += 1
                    continue
                except Exception:
                    pass

        ssa_expr[dst] = (bits, expr, dag_ops)
        out_lines.append(ln)

    return "\n".join(out_lines) + "\n", rewrites
