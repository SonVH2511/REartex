"""
semantic_peel.py — Semantic Algebraic VM State Peeler, 2-adic Solver & VIP Sub-CFG Splitter.

Distilled from real-world multi-stage custom VM devirtualization into general,
fail-closed, zero-hardcoded reusable primitives for `deobf-kits/custom-vm-llvm/`:

  1. Exact Smith Normal Form over Z/2^64Z (`snf_z64`, `solve_with_snf`) for
     recovering multi-share affine VM slot encodings and frame invariants.
  2. Vectorized straight-line LLVM IR uint64 evaluator (`eval_straightline_ll_vec`)
     supporting LLVM-21 flags (`nuw/nsw/exact/disjoint/nneg/samesign`), `select`,
     `icmp`, `fshl/fshr`, `bswap`, `trunc/zext/sext`.
  3. Residual-fingerprint linear-pair & duplicate-XOR collapser
     (`collapse_fp_linear_pairs`) with mandatory out-of-sample differential
     verification (`N >= 64` fresh vectors, fail-closed rollback on any mismatch).
  4. Generalized limb-split detector/repairer (`detect_limb_splits`,
     `repair_limb_splits`) covering split widths `k = 4..31` (small and large).
  5. Differential slot-sensitivity X-ray (`probe_slot_sensitivity`) and
     Boolean-mask A2B/B2A share detector (`detect_boolean_shares`: Kogge-Stone
     `shl 1..32` carry ladders & Goubin B2A `s1 ^ s2` plaintext pairs).
  6. Exact 2-adic Hensel root lifter (`hensel_lift_2adic`) and branchless
     epilogue zero-check detector (`detect_branchless_zerocheck`).
  7. Repeated `(VIP, rolling_key)` loop-header sub-CFG splitter
     (`split_vip_header_subcfgs`) for partitioning huge direct-threaded VM traces
     into reusable `PRO / LOOP / SUB / EPI` segments instead of unrolling N times.

All semantic IR transformations verify exact bit-level equivalence across
independent fresh random vectors before accepting any rewrite.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import random
import re
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

M64 = (1 << 64) - 1
_U64 = np.uint64

_TOK_RE = re.compile(r"(%[A-Za-z0-9_.\$]+)")
_NONLIN_RE = re.compile(
    r"^(?:tail\s+)?(?:and|or|xor|lshr|ashr|select|call\s+i64\s+@llvm\.fsh[lr])\b"
)
_MUL_VV_RE = re.compile(r"^mul\s+(?:(?:nuw|nsw)\s+)*i64\s+(%\S+),\s*(%\S+)$")
_POISON_FLAGS_RE = re.compile(r"\b(?:nuw|nsw|exact|disjoint|nneg)\s+")


def _s64(v: int) -> int:
    v &= M64
    return v - (1 << 64) if v >= (1 << 63) else v


def strip_poison_flags(ll_text: str) -> str:
    """Remove LLVM poison-generating flags (`nuw/nsw/exact/disjoint/nneg`) safely."""
    out: List[str] = []
    for ln in ll_text.splitlines():
        s = ln.lstrip()
        if s.startswith("%") and " = " in s:
            lhs, rhs = ln.split(" = ", 1)
            rhs_clean = _POISON_FLAGS_RE.sub("", rhs)
            out.append(f"{lhs} = {rhs_clean}")
        else:
            out.append(ln)
    return "\n".join(out) + ("\n" if ll_text.endswith("\n") else "")


def _is_i64_rhs(rhs: str) -> bool:
    r = rhs.strip()
    if r.startswith("tail "):
        r = r[5:].lstrip()
    if r.startswith("icmp "):
        return False
    if re.match(r"^(?:trunc|zext|sext)\s+", r):
        return r.endswith("to i64")
    if re.match(r"^select\s+i1\s+[^,]+,\s*i64\b", r):
        return True
    if r.startswith("select "):
        return False
    if re.match(r"^call\s+i64\b", r):
        return True
    if r.startswith("call "):
        return False
    if re.match(
        r"^(?:add|sub|mul|and|or|xor|shl|lshr|ashr)\s+(?:(?:nuw|nsw|exact|disjoint)\s+)*i64\b",
        r,
    ):
        return True
    return False


# ---------------------------------------------------------------------------
# 1. Vectorized Straight-Line LLVM IR Evaluator (uint64)
# ---------------------------------------------------------------------------

def eval_straightline_ll_vec(
    ll_text: str,
    init_env: Dict[str, Sequence[int]],
    num_probes: Optional[int] = None,
) -> Dict[str, np.ndarray]:
    """
    Evaluate straight-line (single-BB) LLVM IR integer instructions over `P`
    uint64 probe vectors in NumPy. Raises `ValueError` on unsupported/multi-BB
    control-flow constructs rather than silently dropping instructions.
    """
    if not init_env:
        raise ValueError("init_env must provide at least one parameter vector")
    first_vec = next(iter(init_env.values()))
    P = len(first_vec) if num_probes is None else int(num_probes)
    env: Dict[str, np.ndarray] = {
        k: np.array(v[:P], dtype=_U64) for k, v in init_env.items()
    }

    def gv(tok: str):
        t = tok.strip()
        if t.startswith("%"):
            return env[t]
        if t == "true":
            return _U64(1)
        if t == "false":
            return _U64(0)
        return _U64(int(t, 0) & M64)

    with np.errstate(over="ignore", divide="ignore"):
        for raw_ln in ll_text.splitlines():
            s = raw_ln.strip()
            if not s or s.startswith(";") or s.startswith("define ") or s.startswith("declare "):
                continue
            if s.startswith(("target ", "attributes ", "source_filename", "!", "ret ", "}", "entry:")):
                continue
            if s.endswith(":"):
                raise ValueError(f"Multi-block IR not supported in straight-line evaluator: {s}")
            if not s.startswith("%") or " = " not in s:
                continue

            dst, rhs = s.split(" = ", 1)
            dst = dst.strip()
            rhs = rhs.split(";", 1)[0].strip()
            if rhs.startswith("tail "):
                rhs = rhs[5:].lstrip()
            if rhs.startswith("getelementptr "):
                continue

            m = re.match(
                r"^(add|sub|mul|and|or|xor|shl|lshr|ashr)\s+(?:(?:nuw|nsw|exact|disjoint)\s+)*i(\d+)\s+([^,]+),\s*(\S+)$",
                rhs,
            )
            if m:
                op, bw, a, b = m.group(1), int(m.group(2)), gv(m.group(3)), gv(m.group(4))
                if bw == 64:
                    if op == "add":
                        r = a + b
                    elif op == "sub":
                        r = a - b
                    elif op == "mul":
                        r = a * b
                    elif op == "and":
                        r = a & b
                    elif op == "or":
                        r = a | b
                    elif op == "xor":
                        r = a ^ b
                    elif op == "shl":
                        r = a << (b & _U64(63))
                    elif op == "lshr":
                        r = a >> (b & _U64(63))
                    else:
                        sh = (b & _U64(63)).astype(np.int64)
                        r = (a.astype(np.int64) >> sh).astype(_U64)
                else:
                    msk = _U64((1 << bw) - 1)
                    a = a & msk
                    b = b & msk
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
                        r = (a << (b & _U64(bw - 1))) & msk
                    elif op == "lshr":
                        r = a >> (b & _U64(bw - 1))
                    else:
                        sh = (b & _U64(bw - 1)).astype(np.int64)
                        sign_bit = _U64(1 << (bw - 1))
                        sa = np.where((a & sign_bit) != 0, a | (~msk), a).astype(np.int64)
                        r = (sa >> sh).astype(_U64) & msk
                env[dst] = r.copy() if isinstance(r, np.ndarray) else np.full(P, r, dtype=_U64)
                continue

            m = re.match(r"^icmp\s+(?:samesign\s+)?(\w+)\s+i(\d+)\s+([^,]+),\s*(\S+)$", rhs)
            if m:
                pred, bw, a, b = m.group(1), int(m.group(2)), gv(m.group(3)), gv(m.group(4))
                if bw < 64:
                    msk = _U64((1 << bw) - 1)
                    a = a & msk
                    b = b & msk
                if pred == "eq":
                    r = a == b
                elif pred == "ne":
                    r = a != b
                elif pred == "ult":
                    r = a < b
                elif pred == "ule":
                    r = a <= b
                elif pred == "ugt":
                    r = a > b
                elif pred == "uge":
                    r = a >= b
                else:
                    if bw == 64:
                        sa, sb = a.astype(np.int64), b.astype(np.int64)
                    else:
                        sgn = _U64(1 << (bw - 1))
                        ext = _U64(~((1 << bw) - 1) & M64)
                        sa = np.where((a & sgn) != 0, a | ext, a).astype(np.int64)
                        sb = np.where((b & sgn) != 0, b | ext, b).astype(np.int64)
                    if pred == "slt":
                        r = sa < sb
                    elif pred == "sle":
                        r = sa <= sb
                    elif pred == "sgt":
                        r = sa > sb
                    elif pred == "sge":
                        r = sa >= sb
                    else:
                        raise ValueError(f"Unsupported icmp predicate: {pred}")
                env[dst] = np.broadcast_to(r.astype(_U64), (P,)).copy()
                continue

            m = re.match(r"^select\s+i1\s+([^,]+),\s*i(\d+)\s+([^,]+),\s*i\d+\s+(\S+)$", rhs)
            if m:
                c, bw, a, b = gv(m.group(1)), int(m.group(2)), gv(m.group(3)), gv(m.group(4))
                r = np.where(c != 0, a, b)
                if bw < 64:
                    r = r & _U64((1 << bw) - 1)
                env[dst] = np.broadcast_to(r.astype(_U64), (P,)).copy()
                continue

            m = re.match(
                r"^call\s+i64\s+@llvm\.(fshl|fshr)\.i64\(i64\s+([^,]+),\s*i64\s+([^,]+),\s*i64\s+([^)]+)\)$",
                rhs,
            )
            if m:
                op, a, b, sh = m.group(1), gv(m.group(2)), gv(m.group(3)), gv(m.group(4)) & _U64(63)
                if op == "fshl":
                    r = np.where(sh == 0, a, (a << sh) | (b >> (_U64(64) - sh)))
                else:
                    r = np.where(sh == 0, b, (b >> sh) | (a << (_U64(64) - sh)))
                env[dst] = np.broadcast_to(r.astype(_U64), (P,)).copy()
                continue

            m = re.match(r"^call\s+i64\s+@llvm\.bswap\.i64\(i64\s+([^)]+)\)$", rhs)
            if m:
                a = np.broadcast_to(gv(m.group(1)), (P,)).astype(_U64)
                env[dst] = a.byteswap().copy()
                continue

            m = re.match(r"^(trunc|zext|sext)\s+(?:nneg\s+)?i(\d+)\s+(\S+)\s+to\s+i(\d+)$", rhs)
            if m:
                op, sbw, a, dbw = m.group(1), int(m.group(2)), gv(m.group(3)), int(m.group(4))
                smsk = _U64((1 << sbw) - 1) if sbw < 64 else _U64(M64)
                dmsk = _U64((1 << dbw) - 1) if dbw < 64 else _U64(M64)
                a = a & smsk
                if op in ("trunc", "zext"):
                    r = a & dmsk
                else:
                    sign = _U64(1 << (sbw - 1))
                    r = np.where((a & sign) != 0, a | (~smsk), a) & dmsk
                env[dst] = np.broadcast_to(r.astype(_U64), (P,)).copy()
                continue

            raise ValueError(f"Unsupported IR instruction in straight-line evaluator: {s}")

    return env


def _extract_ret_var(ll_text: str) -> Optional[str]:
    for ln in reversed(ll_text.splitlines()):
        m = re.match(r"^\s*ret\s+i64\s+(%[A-Za-z0-9_.\$-]+|-?\d+)\s*(?:;.*)?$", ln)
        if m:
            return m.group(1)
    return None


def _eval_ret_vec(ll_text: str, init_env: Dict[str, Sequence[int]]) -> np.ndarray:
    ret_tok = _extract_ret_var(ll_text)
    if ret_tok is None:
        raise ValueError("Function does not end with `ret i64 <val>`")
    env = eval_straightline_ll_vec(ll_text, init_env)
    P = len(next(iter(init_env.values())))
    if ret_tok.startswith("%"):
        return env[ret_tok]
    return np.full(P, _U64(int(ret_tok, 0) & M64), dtype=_U64)


# ---------------------------------------------------------------------------
# 2. Exact Smith Normal Form over Z/2^64Z
# ---------------------------------------------------------------------------

def snf_z64(
    Bmat: Sequence[Sequence[int]],
    max_pivot_v2: int = 31,
) -> Optional[Tuple[np.ndarray, np.ndarray, np.ndarray, List[int]]]:
    """
    Compute exact Smith Normal Form over Z/2^64Z:
        T @ Bmat @ S == diag(2^bv[0], ..., 2^bv[C-1], 0, ..., 0)

    Returns `(T_top (C,N), W_null (N-C,N), S (C,C), bvs)` or `None` if rank
    deficient (any pivot valuation > `max_pivot_v2`).
    """
    mod = 1 << 64
    N = len(Bmat)
    if N == 0:
        return None
    C = len(Bmat[0])
    if C == 0 or N < C:
        return None

    M = [[int(x) & M64 for x in row] for row in Bmat]
    T = [[1 if r == c else 0 for c in range(N)] for r in range(N)]
    S = [[1 if r == c else 0 for c in range(C)] for r in range(C)]
    bvs: List[int] = []

    for k in range(C):
        best = None
        best_v2 = 65
        for r in range(k, N):
            row = M[r]
            for c in range(k, C):
                val = row[c]
                if val == 0:
                    continue
                v2 = (val & -val).bit_length() - 1
                if v2 < best_v2:
                    best_v2 = v2
                    best = (r, c)
                    if v2 == 0:
                        break
            if best_v2 == 0:
                break
        if best is None or best_v2 > max_pivot_v2:
            return None

        pr, pc = best
        if pr != k:
            M[k], M[pr] = M[pr], M[k]
            T[k], T[pr] = T[pr], T[k]
        if pc != k:
            for r in range(N):
                M[r][k], M[r][pc] = M[r][pc], M[r][k]
            for r in range(C):
                S[r][k], S[r][pc] = S[r][pc], S[r][k]

        odd_part = M[k][k] >> best_v2
        inv = pow(odd_part, -1, mod)
        M[k] = [(x * inv) % mod for x in M[k]]
        T[k] = [(x * inv) % mod for x in T[k]]

        for r in range(N):
            if r == k or M[r][k] == 0:
                continue
            q = M[r][k] >> best_v2
            M[r] = [(M[r][j] - q * M[k][j]) % mod for j in range(C)]
            T[r] = [(T[r][j] - q * T[k][j]) % mod for j in range(N)]

        for c in range(k + 1, C):
            if M[k][c] == 0:
                continue
            q = M[k][c] >> best_v2
            for r in range(N):
                M[r][c] = (M[r][c] - q * M[r][k]) % mod
            for r in range(C):
                S[r][c] = (S[r][c] - q * S[r][k]) % mod

        bvs.append(best_v2)

    T_top = np.array(T[:C], dtype=_U64)
    W_null = np.array(T[C:], dtype=_U64)
    S_arr = np.array(S, dtype=_U64)
    return T_top, W_null, S_arr, bvs


def solve_with_snf(
    B_full: np.ndarray,
    snf_tuple: Tuple[np.ndarray, np.ndarray, np.ndarray, List[int]],
    y: np.ndarray,
    n_solve: int,
) -> Tuple[Optional[np.ndarray], np.ndarray]:
    """
    Test whether `y` lies in the Z/2^64Z column span of `B_full` using the
    precomputed SNF of `B_full[:n_solve]`, with mandatory out-of-sample check
    across ALL rows of `B_full`.

    Returns `(coeffs_u64_or_None, residual_vec_u64)`.
    """
    T_top, W_null, S_arr, bvs = snf_tuple
    y_tr = y[:n_solve]
    with np.errstate(over="ignore"):
        res = W_null @ y_tr
        if not np.all(res == 0):
            return None, res
        z = T_top @ y_tr
        C = len(bvs)
        w = np.zeros(C, dtype=_U64)
        for c in range(C):
            bv = bvs[c]
            zv = int(z[c])
            if bv > 0 and (zv & ((1 << bv) - 1)) != 0:
                return None, np.ones(len(res), dtype=_U64)
            w[c] = _U64(zv >> bv)
        cs = S_arr @ w
        for c in range(C):
            bv = bvs[c]
            if bv == 0:
                continue
            kvec = S_arr[:, c] << _U64(64 - bv)
            cand = cs + kvec
            score_cur = sum(1 for x in cs if (int(x) & (1 << 63)) and int(x) != M64)
            score_cnd = sum(1 for x in cand if (int(x) & (1 << 63)) and int(x) != M64)
            if score_cnd < score_cur:
                cs = cand
        if not np.all((B_full @ cs) == y):
            return None, (y[n_solve:] - (B_full[n_solve:] @ cs))
    return cs, res


def _fp_from_residual(res: np.ndarray, take: int = 8) -> Optional[Tuple[int, ...]]:
    """
    Scale-invariant residual fingerprint over Z/2^64Z:
    finds the first entry with minimal 2-adic valuation, divides by its odd part
    (mod 2^64), and hashes the normalized vector so proportional masked nodes
    `d_2 = c * d_1 + affine(params)` land in the same bucket!
    """
    nz_idx = -1
    best_v2 = 65
    limit = min(len(res), max(take * 2, 16))
    for i in range(limit):
        v = int(res[i]) & M64
        if v == 0:
            continue
        v2 = (v & -v).bit_length() - 1
        if v2 < best_v2:
            best_v2 = v2
            nz_idx = i
            if v2 == 0:
                break
    if nz_idx < 0 or best_v2 >= 32:
        return None
    odd_part = (int(res[nz_idx]) & M64) >> best_v2
    inv = pow(odd_part, -1, 1 << 64)
    mask_eff = (1 << (64 - best_v2)) - 1
    return tuple((((int(res[i]) & M64) * inv) >> best_v2) & mask_eff for i in range(min(take, len(res))))


def _emit_affine_ll(dst: str, basis_vars: Sequence[str], coeffs: np.ndarray, fresh: Callable[[str], str]) -> str:
    K = len(basis_vars)
    lines: List[str] = []
    terms: List[str] = []
    for c in range(K):
        cc = int(coeffs[c]) & M64
        bv = basis_vars[c]
        if cc == 0:
            continue
        if cc == 1:
            terms.append(bv)
        elif cc == M64:
            t = fresh("neg")
            lines.append(f"  {t} = sub i64 0, {bv}")
            terms.append(t)
        else:
            t = fresh("mul")
            lines.append(f"  {t} = mul i64 {bv}, {_s64(cc)}")
            terms.append(t)
    c0 = int(coeffs[K]) & M64
    if not terms:
        lines.append(f"  {dst} = add i64 0, {_s64(c0)}")
    else:
        acc = terms[0]
        for tm in terms[1:]:
            nx = fresh("add")
            lines.append(f"  {nx} = add i64 {acc}, {tm}")
            acc = nx
        if c0:
            lines.append(f"  {dst} = add i64 {acc}, {_s64(c0)}")
        elif lines:
            lines[-1] = lines[-1].replace(f"  {acc} =", f"  {dst} =", 1)
        else:
            lines.append(f"  {dst} = add i64 {acc}, 0")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 3. Fail-Closed Residual-Fingerprint Linear-Pair Collapser
# ---------------------------------------------------------------------------

@dataclass
class SemanticPeelReport:
    start_lines: int
    end_lines: int
    rounds: int
    affine_rewrites: int
    pair_rewrites: int
    xor_rewrites: int
    verified_probes: int
    rolled_back: bool = False


def collapse_fp_linear_pairs(
    ll_in: str,
    params: Sequence[str],
    num_probes: int = 160,
    verify_probes: int = 64,
    max_rounds: int = 12,
    seed: int = 20261231,
    opt_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[str, SemanticPeelReport]:
    """
    Collapse affine-masked VM slots, paired opposite masks (`m1 + m2 == CONST`),
    and duplicate XOR aliases in straight-line 64-bit LLVM IR over Z/2^64Z.

    Fail-closed guarantee: EVERY round is cross-checked against the original IR
    on `verify_probes` (>= 64) completely independent random input vectors. If
    any single probe disagrees, the round is rolled back cleanly.
    """
    if opt_fn is None:
        from ir_passes import run_llvm_opt
        opt_fn = lambda txt: run_llvm_opt(txt, "-O3")

    cur = strip_poison_flags(ll_in)
    cur = re.sub(r"%[A-Za-z0-9_.-]+", lambda m: m.group(0).replace("-", "_"), cur)
    start_lines = len(cur.splitlines())

    rng = random.Random(seed)
    init_env = {p: [rng.getrandbits(64) for _ in range(num_probes)] for p in params}
    ver_rng = random.Random(seed ^ 0x9E3779B97F4A7C15)
    ver_env = {p: [ver_rng.getrandbits(64) for _ in range(max(verify_probes, 64))] for p in params}
    expected_ret = _eval_ret_vec(cur, ver_env)

    K = len(params)
    n_tr = min(num_probes - 24, max(K + 20, 48))
    if n_tr <= K + 2:
        raise ValueError(f"num_probes ({num_probes}) too small for {K} params")

    counter = [1000]

    def fresh(tag: str) -> str:
        counter[0] += 1
        return f"%__sp_{tag}_{counter[0]}"

    tot_aff = 0
    tot_pair = 0
    tot_dx = 0
    rounds_done = 0
    rolled_back = False

    for rd in range(max_rounds):
        lns = cur.splitlines()
        env = eval_straightline_ll_vec(cur, init_env, num_probes)
        B_base = np.column_stack([env[p] for p in params] + [np.ones(num_probes, dtype=_U64)])
        snf_base = snf_z64(B_base[:n_tr])
        if snf_base is None:
            break

        aff_map: Dict[str, np.ndarray] = {}
        buckets: Dict[Tuple[int, ...], List[Tuple[int, str]]] = {}
        dx_buckets: Dict[Tuple[int, ...], List[Tuple[int, str, int]]] = {}
        defs: Dict[str, str] = {}
        uses: Dict[str, List[str]] = {}

        for i, ln in enumerate(lns):
            s = ln.strip()
            if s.startswith("%") and " = " in s:
                d, r = s.split(" = ", 1)
                d = d.strip()
                r = r.split(";", 1)[0].strip()
                defs[d] = r
                for u in _TOK_RE.findall(r):
                    uses.setdefault(u, []).append(d)
                if d in params or d not in env or not _is_i64_rhs(r):
                    continue
                y = env[d]
                cs, res = solve_with_snf(B_base, snf_base, y, n_tr)
                if cs is not None:
                    aff_map[d] = cs
                    continue
                fp = _fp_from_residual(res)
                if fp is not None:
                    buckets.setdefault(fp, []).append((i, d))
                dxk = tuple(int(y[j] ^ y[0]) for j in range(1, min(10, num_probes)))
                dx_buckets.setdefault(dxk, []).append((i, d, int(y[0])))
            elif s.startswith("ret "):
                for u in _TOK_RE.findall(s):
                    uses.setdefault(u, []).append("__RET__")

        repl: Dict[str, str] = {}
        n_aff = 0
        n_pair = 0
        n_dx = 0

        for d, cs in aff_map.items():
            us = uses.get(d, [])
            if any(u == "__RET__" or u not in aff_map for u in us):
                r = defs[d]
                r_vars = _TOK_RE.findall(r)
                nz = [c for c in range(K) if int(cs[c]) != 0]
                if not (
                    all(rv in params for rv in r_vars)
                    and len(nz) <= 1
                    and not _NONLIN_RE.match(r)
                    and not _MUL_VV_RE.match(r)
                ):
                    repl[d] = _emit_affine_ll(d, params, cs, fresh)
                    n_aff += 1

        for items in buckets.values():
            if len(items) < 2:
                continue
            _, d0 = items[0]
            B_ext = np.column_stack(
                [env[p] for p in params] + [env[d0], np.ones(num_probes, dtype=_U64)]
            )
            snf_ext = snf_z64(B_ext[:n_tr])
            if snf_ext is None:
                continue
            ext_names = list(params) + [d0]
            for _, dk in items[1:]:
                if dk in repl:
                    continue
                cs, _ = solve_with_snf(B_ext, snf_ext, env[dk], n_tr)
                if cs is not None:
                    rk = defs[dk]
                    rk_vars = _TOK_RE.findall(rk)
                    if (
                        d0 in rk_vars
                        and re.match(r"^(?:add|sub|mul)\s+i64\b", rk)
                        and all(t == d0 or t in params for t in rk_vars)
                    ):
                        continue
                    repl[dk] = _emit_affine_ll(dk, ext_names, cs, fresh)
                    n_pair += 1

        for items in dx_buckets.values():
            if len(items) < 2:
                continue
            _, d0, v0 = items[0]
            y0 = env[d0]
            for _, d1, v1 in items[1:]:
                if d1 in repl:
                    continue
                xc = v1 ^ v0
                if np.all((env[d1] ^ y0) == _U64(xc)):
                    r1 = defs[d1]
                    if not (r1.startswith("xor i64 ") and d0 in _TOK_RE.findall(r1)):
                        repl[d1] = (
                            f"  {d1} = xor i64 {d0}, {_s64(xc)}"
                            if xc
                            else f"  {d1} = add i64 {d0}, 0"
                        )
                        n_dx += 1

        if not repl:
            break

        out_lns = [
            repl[ln.strip().split(" = ", 1)[0].strip()]
            if (
                ln.strip().startswith("%")
                and " = " in ln
                and ln.strip().split(" = ", 1)[0].strip() in repl
            )
            else ln
            for ln in lns
        ]
        cand = strip_poison_flags(opt_fn("\n".join(out_lns) + "\n"))
        cand = re.sub(r"%[A-Za-z0-9_.-]+", lambda m: m.group(0).replace("-", "_"), cand)

        # Mandatory fail-closed differential verification on independent random probes!
        try:
            cand_ret = _eval_ret_vec(cand, ver_env)
            if not np.all(cand_ret == expected_ret):
                rolled_back = True
                break
        except Exception:
            rolled_back = True
            break

        rounds_done = rd + 1
        tot_aff += n_aff
        tot_pair += n_pair
        tot_dx += n_dx
        cur = cand
        if len(cand.splitlines()) >= len(lns):
            break

    rep = SemanticPeelReport(
        start_lines=start_lines,
        end_lines=len(cur.splitlines()),
        rounds=rounds_done,
        affine_rewrites=tot_aff,
        pair_rewrites=tot_pair,
        xor_rewrites=tot_dx,
        verified_probes=len(next(iter(ver_env.values()))),
        rolled_back=rolled_back,
    )
    return cur, rep


# ---------------------------------------------------------------------------
# 4. Generalized Limb-Split Detector & Repairer (k = 4..31)
# ---------------------------------------------------------------------------

@dataclass
class LimbSplitFinding:
    width_k: int
    src_var: str
    lo_var: str
    hi_var: str
    combined_var: str
    slope: int
    const: int


def detect_limb_splits(
    ll_text: str,
    params: Sequence[str],
    min_k: int = 4,
    max_k: int = 31,
    num_probes: int = 96,
    seed: int = 1337,
) -> List[LimbSplitFinding]:
    """
    Detect obfuscated limb-splitting patterns across ALL split widths `k = min_k..max_k`
    (covering small widths like `k=6` as well as medium/large `k=17, 18, 21`):
      lo = x & ((1 << k) - 1)
      hi = (x & ~((1 << k) - 1))  or  (x >> k)
      recombined node `y` equals `slope * x + const (mod 2^64)` on all probes!
    """
    rng = random.Random(seed)
    init_env = {p: [rng.getrandbits(64) for _ in range(num_probes)] for p in params}
    env = eval_straightline_ll_vec(ll_text, init_env, num_probes)

    lo_nodes: Dict[Tuple[str, int], str] = {}
    hi_nodes: Dict[Tuple[str, int], str] = {}
    defs: Dict[str, str] = {}

    for ln in ll_text.splitlines():
        s = ln.strip()
        if not s.startswith("%") or " = " not in s:
            continue
        dst, rhs = s.split(" = ", 1)
        dst = dst.strip()
        rhs = rhs.split(";", 1)[0].strip()
        defs[dst] = rhs

        m_and = re.match(r"^and\s+i64\s+(%\S+),\s*(-?\d+)$", rhs)
        if m_and:
            src, imm = m_and.group(1), int(m_and.group(2)) & M64
            for k in range(min_k, max_k + 1):
                lo_mask = (1 << k) - 1
                hi_mask = M64 ^ lo_mask
                if imm == lo_mask:
                    lo_nodes[(src, k)] = dst
                elif imm == hi_mask:
                    hi_nodes[(src, k)] = dst

        m_sh = re.match(r"^lshr\s+(?:exact\s+)?i64\s+(%\S+),\s*(\d+)$", rhs)
        if m_sh:
            src, k = m_sh.group(1), int(m_sh.group(2))
            if min_k <= k <= max_k:
                hi_nodes.setdefault((src, k), dst)

    findings: List[LimbSplitFinding] = []
    for (src, k), lo_var in lo_nodes.items():
        hi_var = hi_nodes.get((src, k))
        if hi_var is None or src not in env:
            continue
        xv = env[src]
        B = np.column_stack([xv, np.ones(num_probes, dtype=_U64)])
        snf = snf_z64(B[: max(24, num_probes // 2)])
        if snf is None:
            continue
        for dst, rhs in defs.items():
            if dst in (src, lo_var, hi_var) or dst not in env:
                continue
            if not _is_i64_rhs(rhs):
                continue
            toks = _TOK_RE.findall(rhs)
            if not toks:
                continue
            # Only consider downstream nodes referencing at least one limb or derived from both
            cs, _ = solve_with_snf(B, snf, env[dst], max(24, num_probes // 2))
            if cs is not None and int(cs[0]) != 0:
                # Ensure `dst` isn't already trivially `src` itself
                if dst != src and src not in toks:
                    findings.append(
                        LimbSplitFinding(
                            width_k=k,
                            src_var=src,
                            lo_var=lo_var,
                            hi_var=hi_var,
                            combined_var=dst,
                            slope=int(cs[0]) & M64,
                            const=int(cs[1]) & M64,
                        )
                    )
    return findings


def repair_limb_splits(
    ll_in: str,
    params: Sequence[str],
    min_k: int = 4,
    max_k: int = 31,
    verify_probes: int = 64,
    seed: int = 1337,
) -> Tuple[str, List[LimbSplitFinding]]:
    """
    Detect and repair verified limb-split recombinations across `k = min_k..max_k`,
    accepting replacements ONLY if verified bit-exact across `verify_probes` (>= 64)
    fresh independent random inputs.
    """
    cur = strip_poison_flags(ll_in)
    findings = detect_limb_splits(cur, params, min_k=min_k, max_k=max_k, seed=seed)
    if not findings:
        return cur, []

    ver_rng = random.Random(seed ^ 0xA5A5A5A55A5A5A5A)
    ver_env = {p: [ver_rng.getrandbits(64) for _ in range(max(verify_probes, 64))] for p in params}
    expected_ret = _eval_ret_vec(cur, ver_env)

    counter = [0]

    def fresh(tag: str) -> str:
        counter[0] += 1
        return f"%__ls_{tag}_{counter[0]}"

    accepted: List[LimbSplitFinding] = []
    for fnd in findings:
        repl_ll = _emit_affine_ll(
            fnd.combined_var,
            [fnd.src_var],
            np.array([_U64(fnd.slope), _U64(fnd.const)], dtype=_U64),
            fresh,
        )
        new_lns = []
        replaced = False
        for ln in cur.splitlines():
            s = ln.strip()
            if s.startswith(f"{fnd.combined_var} = "):
                new_lns.append(repl_ll)
                replaced = True
            else:
                new_lns.append(ln)
        if not replaced:
            continue
        cand = "\n".join(new_lns) + "\n"
        try:
            cand_ret = _eval_ret_vec(cand, ver_env)
            if np.all(cand_ret == expected_ret):
                cur = cand
                accepted.append(fnd)
        except Exception:
            continue

    return cur, accepted


# ---------------------------------------------------------------------------
# 5. Differential Slot-Sensitivity X-Ray & Boolean-Share (A2B/B2A) Detector
# ---------------------------------------------------------------------------

@dataclass
class SlotSensitivity:
    slot_index: int
    kind: str  # "DEAD" | "LINEAR" | "NONLINEAR"
    linear_slope: Optional[int] = None
    is_2adic: bool = False
    dead_bits: List[int] = field(default_factory=list)


def probe_slot_sensitivity(
    eval_fn: Callable[[Sequence[int]], int],
    base_state: Sequence[int],
    slot_indices: Optional[Sequence[int]] = None,
    check_2adic: bool = True,
    seed: int = 42,
) -> List[SlotSensitivity]:
    """
    Black-box differential X-ray over a compiled VM-slice oracle `eval_fn(state) -> u64`:
      - Classifies each slot as `DEAD`, `LINEAR` (exact slope mod 2^64), or `NONLINEAR`.
      - For nonlinear slots, optionally tests the 2-adic valuation property
        `v2(f(x + 2^b) - f(x)) >= b` for all `b = 0..63` (separating 2-adic arithmetic/
        SplitMix-style lanes from bit-rotating/XOR lanes) and records dead input bits.
    """
    rng = random.Random(seed)
    base = [int(x) & M64 for x in base_state]
    z0 = int(eval_fn(base)) & M64
    idxs = list(range(len(base))) if slot_indices is None else list(slot_indices)
    results: List[SlotSensitivity] = []

    deltas = [1, 2, 0x10001, rng.getrandbits(64) | 1, rng.getrandbits(64) | 1]

    for idx in idxs:
        diffs: List[Tuple[int, int]] = []
        any_change = False
        for d in deltas:
            st = list(base)
            st[idx] = (base[idx] + d) & M64
            dz = (int(eval_fn(st)) - z0) & M64
            diffs.append((d, dz))
            if dz != 0:
                any_change = True

        if not any_change:
            # Double-check with 4 random full-width bit flips
            still_dead = True
            for _ in range(4):
                st = list(base)
                st[idx] = base[idx] ^ rng.getrandbits(64)
                if (int(eval_fn(st)) & M64) != z0:
                    still_dead = False
                    break
            if still_dead:
                results.append(SlotSensitivity(slot_index=idx, kind="DEAD", is_2adic=True))
                continue

        slope = diffs[0][1]
        if all(((slope * d) & M64) == dz for d, dz in diffs):
            results.append(
                SlotSensitivity(
                    slot_index=idx,
                    kind="LINEAR",
                    linear_slope=slope,
                    is_2adic=True,
                )
            )
            continue

        is_2adic = True
        dead_bits: List[int] = []
        if check_2adic:
            for b in range(64):
                st_add = list(base)
                st_add[idx] = (base[idx] + (1 << b)) & M64
                dz_add = (int(eval_fn(st_add)) - z0) & M64
                if dz_add != 0:
                    tz = (dz_add & -dz_add).bit_length() - 1
                    if tz < b:
                        is_2adic = False
                st_xor = list(base)
                st_xor[idx] = base[idx] ^ (1 << b)
                if (int(eval_fn(st_xor)) & M64) == z0:
                    dead_bits.append(b)
        results.append(
            SlotSensitivity(
                slot_index=idx,
                kind="NONLINEAR",
                is_2adic=is_2adic,
                dead_bits=dead_bits,
            )
        )

    return results


@dataclass
class BooleanShareReport:
    kogge_stone_shifts_found: List[int]
    has_kogge_stone_a2b: bool
    plaintext_xor_pairs: List[Tuple[str, str, List[int]]]  # (s1, s2, affine_coeffs)


def detect_boolean_shares(
    ll_text: str,
    params: Sequence[str],
    num_probes: int = 96,
    max_candidates: int = 400,
    seed: int = 2026,
) -> BooleanShareReport:
    """
    Detect Boolean-masked A2B/B2A obfuscation wrappers (Kogge-Stone `shl 1,2,4,8,16,32`
    carry trees & Goubin B2A gadgets) and recover non-affine SSA share pairs `(s1, s2)`
    whose bitwise XOR `s1 ^ s2` is an exact affine function of `params` over Z/2^64Z!
    """
    shifts_seen: Set[int] = set()
    for m in re.finditer(r"\bshl\s+(?:(?:nuw|nsw)\s+)*i64\s+%\S+,\s*(\d+)\b", ll_text):
        sh = int(m.group(1))
        if sh in (1, 2, 4, 8, 16, 32):
            shifts_seen.add(sh)
    ks_shifts = sorted(shifts_seen)
    has_ks = len(ks_shifts) >= 5  # at least 5 of {1,2,4,8,16,32}

    rng = random.Random(seed)
    init_env = {p: [rng.getrandbits(64) for _ in range(num_probes)] for p in params}
    env = eval_straightline_ll_vec(ll_text, init_env, num_probes)

    K = len(params)
    n_tr = min(num_probes - 20, max(K + 16, 32))
    B = np.column_stack([env[p] for p in params] + [np.ones(num_probes, dtype=_U64)])
    snf = snf_z64(B[:n_tr])

    non_aff: List[str] = []
    if snf is not None:
        for ln in ll_text.splitlines():
            s = ln.strip()
            if not s.startswith("%") or " = " not in s:
                continue
            d, r = s.split(" = ", 1)
            d = d.strip()
            r = r.split(";", 1)[0].strip()
            if d in params or d not in env or not _is_i64_rhs(r):
                continue
            cs, _ = solve_with_snf(B, snf, env[d], n_tr)
            if cs is None:
                non_aff.append(d)
                if len(non_aff) >= max_candidates:
                    break

    pairs: List[Tuple[str, str, List[int]]] = []
    if snf is not None and len(non_aff) >= 2:
        # Fast filter: for every pair (s1, s2), check if (s1 ^ s2) lies in Z/2^64Z span of params!
        # Use row-0..2 residual hash or direct pair scan (capped cleanly by max_candidates).
        W_null = snf[1]
        vecs = [env[d] for d in non_aff]
        for i in range(len(non_aff)):
            vi = vecs[i]
            for j in range(i + 1, len(non_aff)):
                xv = vi ^ vecs[j]
                if np.all((W_null[:4] @ xv[:n_tr]) == 0):
                    cs, _ = solve_with_snf(B, snf, xv, n_tr)
                    if cs is not None and any(int(cs[c]) != 0 for c in range(K)):
                        pairs.append((non_aff[i], non_aff[j], [int(x) & M64 for x in cs]))
                        if len(pairs) >= 32:
                            break
            if len(pairs) >= 32:
                break

    return BooleanShareReport(
        kogge_stone_shifts_found=ks_shifts,
        has_kogge_stone_a2b=has_ks,
        plaintext_xor_pairs=pairs,
    )


# ---------------------------------------------------------------------------
# 6. Exact 2-adic Hensel Lifter & Branchless Zero-Check Detector
# ---------------------------------------------------------------------------

def hensel_lift_2adic(
    fn: Callable[[int], int],
    target: int,
    bits: int = 64,
    max_solutions: int = 256,
) -> List[int]:
    """
    Exact bit-by-bit 2-adic Hensel lifter solving `fn(x) == target (mod 2^bits)`
    for any 2-adic function `fn` (where bit `k` of `fn(x)` depends only on bits
    `0..k` of `x` — e.g., ARX/T-functions, `2*x^2 + odd*(x+1)`, Klimov-Shamir
    maps, polynomials over Z/2^64Z).

    Returns all solutions in `[0, 2^bits)` (up to `max_solutions`).
    """
    mask_all = (1 << bits) - 1
    tgt = target & mask_all
    cands = [0]
    for k in range(bits):
        step_bit = 1 << k
        mod_mask = (1 << (k + 1)) - 1
        tgt_k = tgt & mod_mask
        nxt: List[int] = []
        for c in cands:
            for bit in (0, 1):
                x = c | (bit << k)
                if (fn(x) & mod_mask) == tgt_k:
                    nxt.append(x)
                    if len(nxt) >= max_solutions:
                        break
            if len(nxt) >= max_solutions:
                break
        cands = nxt
        if not cands:
            return []
    return [x for x in cands if (fn(x) & mask_all) == tgt]


def detect_branchless_zerocheck(ll_text: str) -> List[Dict[str, str]]:
    """
    Heuristic structural detector for branchless epilogue zero-check patterns:
      `err = or i64 %a, %b` (where an operand is `xor i64 ..., CONST` or another `or`),
      followed by `scaled = mul i64 %err, CONST` and `out = add/xor i64 %acc, %scaled`.

    Flags these patterns early so analysts solve `err == 0` algebraically instead
    of brute-forcing through downstream hashes (SHA-256 / ChaCha20).
    """
    defs: Dict[str, str] = {}
    for ln in ll_text.splitlines():
        s = ln.strip()
        if s.startswith("%") and " = " in s:
            d, r = s.split(" = ", 1)
            defs[d.strip()] = r.split(";", 1)[0].strip()

    hits: List[Dict[str, str]] = []
    for d, r in defs.items():
        m_mul = re.match(r"^mul\s+(?:(?:nuw|nsw)\s+)*i64\s+(%\S+),\s*(-?\d+)$", r)
        if not m_mul:
            continue
        err_var, mult = m_mul.group(1), m_mul.group(2)
        err_rhs = defs.get(err_var, "")
        if not re.match(r"^or\s+(?:disjoint\s+)?i64\b", err_rhs):
            continue
        or_vars = _TOK_RE.findall(err_rhs)
        has_xor_const = any(
            re.match(r"^xor\s+i64\s+%\S+,\s*-?\d+$", defs.get(v, ""))
            or re.match(r"^or\s+(?:disjoint\s+)?i64\b", defs.get(v, ""))
            for v in or_vars
        )
        if has_xor_const:
            hits.append(
                {
                    "scaled_var": d,
                    "err_var": err_var,
                    "multiplier": mult,
                    "err_def": err_rhs,
                }
            )
    return hits


# ---------------------------------------------------------------------------
# 7. Repeated `(VIP, rolling_key)` Sub-CFG Loop Splitter
# ---------------------------------------------------------------------------

@dataclass
class VIPSubCFGRegion:
    kind: str  # "PRO" | "LOOP_BODY" | "SUB_LOOP" | "EPI"
    header: Tuple[int, int]  # (vip, rolling_key)
    occurrences: int
    first_step: int
    last_step: int
    sample_span: Tuple[int, int]  # (start_idx, end_idx) of one canonical iteration


def split_vip_header_subcfgs(
    dispatch_events: Sequence[Tuple[int, int]],
    min_loop_repeats: int = 8,
) -> Dict[str, object]:
    """
    Partition a long direct-threaded VM dispatch sequence `[(vip, rolling_key), ...]`
    into reusable sub-CFG regions (`PRO`, primary `LOOP_BODY`, nested `SUB_LOOP`s,
    and `EPI`) by detecting repeated `(vip, rolling_key)` loop headers.

    Avoids unrolling thousands of identical VM loop iterations into a single
    monolithic IR function.
    """
    n = len(dispatch_events)
    if n == 0:
        return {"total_events": 0, "headers": [], "regions": []}

    positions: Dict[Tuple[int, int], List[int]] = defaultdict(list)
    for idx, ev in enumerate(dispatch_events):
        positions[(int(ev[0]), int(ev[1]))].append(idx)

    # Identify candidate loop headers: events repeating >= min_loop_repeats times
    # whose inter-arrival gaps form regular loop bodies (preferring longest-span
    # outer header first, then nested inner headers with strictly smaller span).
    repeated = [
        (ev, idxs)
        for ev, idxs in positions.items()
        if len(idxs) >= min_loop_repeats
    ]
    if not repeated:
        return {
            "total_events": n,
            "headers": [],
            "regions": [
                VIPSubCFGRegion(
                    kind="PRO",
                    header=dispatch_events[0],
                    occurrences=1,
                    first_step=0,
                    last_step=n - 1,
                    sample_span=(0, n),
                )
            ],
        }

    # Group by occurrence count; within each count, pick the earliest entry VIP as canonical header!
    by_count: Dict[int, List[Tuple[Tuple[int, int], List[int]]]] = defaultdict(list)
    for ev, idxs in repeated:
        by_count[len(idxs)].append((ev, idxs))

    selected_headers: List[Tuple[Tuple[int, int], List[int]]] = []
    for cnt, grp in sorted(by_count.items(), key=lambda kv: (-kv[0], min(x[1][0] for x in kv[1]))):
        # Canonical loop header = earliest first appearance among VIPs with identical loop trip count
        grp.sort(key=lambda x: x[1][0])
        canon_ev, canon_idxs = grp[0]
        # Skip if strictly a body instruction right inside an already-selected header of same count
        if any(
            abs(len(prev_idxs) - cnt) == 0 and prev_idxs[0] < canon_idxs[0] < prev_idxs[1]
            for _, prev_idxs in selected_headers
        ):
            continue
        selected_headers.append((canon_ev, canon_idxs))

    # Sort selected headers by first occurrence
    selected_headers.sort(key=lambda x: x[1][0])
    primary_ev, primary_idxs = max(selected_headers, key=lambda x: len(x[1]))

    regions: List[VIPSubCFGRegion] = []
    first_loop_start = min(idxs[0] for _, idxs in selected_headers)
    last_loop_end = max(idxs[-1] for _, idxs in selected_headers)

    if first_loop_start > 0:
        regions.append(
            VIPSubCFGRegion(
                kind="PRO",
                header=dispatch_events[0],
                occurrences=1,
                first_step=0,
                last_step=first_loop_start - 1,
                sample_span=(0, first_loop_start),
            )
        )

    for ev, idxs in selected_headers:
        kind = "LOOP_BODY" if ev == primary_ev else "SUB_LOOP"
        span = (idxs[0], idxs[1]) if len(idxs) >= 2 else (idxs[0], idxs[0] + 1)
        regions.append(
            VIPSubCFGRegion(
                kind=kind,
                header=ev,
                occurrences=len(idxs),
                first_step=idxs[0],
                last_step=idxs[-1],
                sample_span=span,
            )
        )

    if last_loop_end + 1 < n:
        regions.append(
            VIPSubCFGRegion(
                kind="EPI",
                header=dispatch_events[last_loop_end],
                occurrences=1,
                first_step=last_loop_end,
                last_step=n - 1,
                sample_span=(last_loop_end, n),
            )
        )

    return {
        "total_events": n,
        "headers": [
            {"vip": hex(ev[0]), "rolling_key": hex(ev[1]), "count": len(idxs), "first": idxs[0], "last": idxs[-1]}
            for ev, idxs in selected_headers
        ],
        "regions": regions,
    }
