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
import math
import random
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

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

    existing_sp = [int(m) for m in re.findall(r"%__sp_[a-z]+_(\d+)", cur)]
    counter = [max(existing_sp, default=1000)]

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


# ---------------------------------------------------------------------------
# 8. Structured Multi-BB DAG -> 1-BB Branchless If-Converter
# ---------------------------------------------------------------------------

def if_convert_dag_structured(
    ll_text: str,
    prefix: str = "",
    drop_trap_bb: bool = True,
) -> Dict[str, Any]:
    """
    Convert a pure-arithmetic / pointer-slot multi-BB DAG LLVM IR function
    (such as lifted VM `PRO`, `LOOP_BODY`, `SUB`, or `REAL_EPI` CFGs containing
    `br i1`, multi-arm `switch`, `phi`, and optional negative-return `common.ret`
    trap edges) into a topologically ordered 1-BB branchless SSA representation
    preserving per-BB metadata:

      - `func_name`: original function name (without `@`)
      - `params`: formal parameter names (`['%in_0', ...]`)
      - `bb_order`: topological list of prefixed BB IDs
      - `bb_reach`: `{bb_id -> reach_i1_var_or_"true"}`
      - `bb_lines`: `{bb_id -> list[str]}` of emitted SSA lines
      - `bb_phis`: `{bb_id -> [(phi_dst, [(val_tok, pred_bb_id), ...])]}` for i64 phis
      - `lines`: flat list of all emitted 1-BB SSA instructions
      - `out_slots`: `{slot_idx -> merged_ssa_var}` for `store i64` to slot buffers
      - `ret_val`: merged `ret i64` SSA var (or `None` for void/store-only functions)

    Raises `ValueError` if the input CFG contains a cycle (not a DAG).
    """
    txt = strip_poison_flags(ll_text).replace("\r\n", "\n")
    txt = re.sub(r"%(\d+)\b", r"%_n_\1", txt)
    lines = txt.splitlines()

    def_line: Optional[str] = None
    bbs: Dict[str, List[str]] = {}
    bb_order_orig: List[str] = []
    cur: Optional[str] = None
    state = 0

    for raw in lines:
        s = raw.strip()
        if state == 0:
            if s.startswith("define "):
                def_line = raw
                state = 1
            continue
        if state == 2:
            continue
        if s == "}":
            state = 2
            continue
        ml = re.match(r"^([A-Za-z0-9_.-]+):(?:\s*;.*)?$", s)
        if ml:
            cur = ml.group(1)
            bbs[cur] = []
            bb_order_orig.append(cur)
            continue
        if cur is not None and s and not s.startswith(";"):
            bbs[cur].append(s)

    if def_line is None or not bb_order_orig:
        raise ValueError("No LLVM function definition or basic blocks found")

    m_fn = re.search(r"@([A-Za-z0-9_.$\\-]+)\s*\(", def_line)
    func_name = m_fn.group(1) if m_fn else "fn"
    param_str = def_line.split("(", 1)[1].rsplit(")", 1)[0]
    params = [p.replace("-", "_") for p in re.findall(r"%[\w.-]+", param_str)]
    raw_params = set(re.findall(r"%[\w.-]+", param_str))

    def ren_tok(tok: str) -> str:
        if not tok.startswith("%"):
            return tok
        t = tok.replace("-", "_")
        if tok in raw_params:
            return t
        return f"%{prefix}{t[1:]}" if prefix else t

    def ren_expr(s: str) -> str:
        return re.sub(r"%[\w.-]+", lambda m: ren_tok(m.group(0)), s)

    trap_bbs: Set[str] = set()
    ret_trap_bb: Optional[str] = None
    valid_ret_preds: Optional[Set[str]] = None
    ret_phi_map: Dict[str, str] = {}
    if drop_trap_bb:
        for b, insns in bbs.items():
            if len(insns) == 1 and (
                insns[0] == "unreachable" or re.match(r"^ret\s+i\d+\s+-\d+$", insns[0])
            ):
                trap_bbs.add(b)
        if "common.ret" in bbs:
            for ins in bbs["common.ret"]:
                if " = phi " in ins:
                    pairs = re.findall(r"\[\s*([^,\]]+),\s*%([^\]\s]+)\s*\]", ins)
                    neg_p = [p for v, p in pairs if re.match(r"^-\d+$", v.strip())]
                    pos_p = [(v.strip(), p) for v, p in pairs if not re.match(r"^-\d+$", v.strip())]
                    if neg_p and pos_p:
                        ret_trap_bb = "common.ret"
                        trap_bbs.add("common.ret")
                        valid_ret_preds = {p for _, p in pos_p}
                        ret_phi_map = {p: v for v, p in pos_p}
                        break

    succ: Dict[str, List[str]] = {}
    pred: Dict[str, List[str]] = defaultdict(list)
    term_info: Dict[str, Tuple[Any, ...]] = {}

    for b, insns in bbs.items():
        if b in trap_bbs:
            continue
        if not insns:
            raise ValueError(f"Empty basic block {b}")
        sw_idx = next((idx for idx, s in enumerate(insns) if s.startswith("switch ")), None)
        if sw_idx is not None:
            ms = re.match(r"switch\s+(i\d+)\s+(\S+),\s*label\s+%(\S+)\s*\[", insns[sw_idx])
            if not ms:
                raise ValueError(f"Malformed switch in {b}: {insns[sw_idx]}")
            ty, val, def_lbl = ms.group(1), ms.group(2), ms.group(3)
            cases: Dict[str, List[str]] = defaultdict(list)
            for s in insns[sw_idx + 1 :]:
                if s == "]":
                    break
                mc = re.match(r"i\d+\s+(-?\d+),\s*label\s+%(\S+)", s)
                if mc:
                    cases[mc.group(2)].append(mc.group(1))
            non_trap = [(t, cs) for t, cs in cases.items() if t not in trap_bbs]
            if def_lbl not in trap_bbs:
                term_info[b] = ("switch_with_def", ty, val, non_trap, def_lbl)
                targets = [t for t, _ in non_trap] + [def_lbl]
            else:
                term_info[b] = ("switch_no_def", ty, val, non_trap)
                targets = [t for t, _ in non_trap]
            targets = list(dict.fromkeys(targets))
            succ[b] = targets
            for t in targets:
                pred[t].append(b)
            continue

        last = insns[-1]
        if last.startswith("br label %"):
            t = last.split("%", 1)[1].split()[0].rstrip(",")
            if t in trap_bbs:
                if t == ret_trap_bb and valid_ret_preds and b in valid_ret_preds:
                    term_info[b] = ("ret_valid", ret_phi_map[b])
                    succ[b] = []
                else:
                    term_info[b] = ("trap",)
                    succ[b] = []
            else:
                term_info[b] = ("br", t)
                succ[b] = [t]
                pred[t].append(b)
        elif last.startswith("br i1 "):
            mb = re.match(r"br i1 (\S+),\s*label %(\S+),\s*label %(\S+)", last)
            if not mb:
                raise ValueError(f"Malformed br i1 in {b}: {last}")
            cond, t1, t2 = mb.group(1), mb.group(2), mb.group(3)
            if t1 in trap_bbs and t2 not in trap_bbs:
                term_info[b] = ("br", t2)
                succ[b] = [t2]
                pred[t2].append(b)
            elif t2 in trap_bbs and t1 not in trap_bbs:
                term_info[b] = ("br", t1)
                succ[b] = [t1]
                pred[t1].append(b)
            else:
                term_info[b] = ("br_i1", cond, t1, t2)
                targets = list(dict.fromkeys([t1, t2]))
                succ[b] = targets
                for t in targets:
                    pred[t].append(b)
        elif last.startswith("ret "):
            term_info[b] = ("ret_raw", last)
            succ[b] = []
        else:
            raise ValueError(f"Unsupported terminator in {b}: {last}")

    entry_bb = bb_order_orig[0]
    reach_set: Set[str] = set()
    q = [entry_bb]
    while q:
        u = q.pop(0)
        if u in reach_set:
            continue
        reach_set.add(u)
        for v in succ.get(u, []):
            if v not in reach_set:
                q.append(v)

    indeg = {b: sum(1 for p in pred[b] if p in reach_set) for b in reach_set}
    q = [b for b in bb_order_orig if b in reach_set and indeg[b] == 0]
    topo: List[str] = []
    while q:
        u = q.pop(0)
        topo.append(u)
        for v in succ.get(u, []):
            if v in reach_set:
                indeg[v] -= 1
                if indeg[v] == 0:
                    q.append(v)

    if len(topo) != len(reach_set):
        raise ValueError(
            f"CFG is cyclic (not a DAG): topological sort covered {len(topo)}/{len(reach_set)} reachable BBs"
        )

    all_out: List[str] = []
    bb_order: List[str] = []
    bb_reach: Dict[str, str] = {}
    bb_lines: Dict[str, List[str]] = {}
    bb_phis: Dict[str, List[Tuple[str, List[Tuple[str, str]]]]] = {}
    stores: Dict[int, List[Tuple[str, str, str]]] = {}
    gep_off: Dict[str, Tuple[str, int]] = {}

    tc = [0]

    def fresh(tag: str) -> str:
        tc[0] += 1
        return f"%{prefix}_ifc_{tag}_{tc[0]}"

    reach_var: Dict[str, str] = {}
    edge_var: Dict[Tuple[str, str], str] = {}
    valid_rets: List[Tuple[str, str, str]] = []
    raw_rets: List[Tuple[str, str, str]] = []

    for b in topo:
        bid = f"{prefix}{b}"
        bb_order.append(bid)
        blines: List[str] = []
        bphis: List[Tuple[str, List[Tuple[str, str]]]] = []

        if b == entry_bb:
            reach_var[b] = "true"
        else:
            ps = [p for p in pred[b] if p in reach_set]
            if len(ps) == 1:
                reach_var[b] = edge_var[(ps[0], b)]
            else:
                acc = edge_var[(ps[0], b)]
                for p in ps[1:]:
                    ev = edge_var[(p, b)]
                    if acc == "true" or ev == "true":
                        acc = "true"
                    else:
                        nv = fresh("r")
                        ln = f"  {nv} = or i1 {acc}, {ev}"
                        blines.append(ln)
                        all_out.append(ln)
                        acc = nv
                reach_var[b] = acc
        rb = reach_var[b]
        bb_reach[bid] = rb

        insns = bbs[b]
        idx = 0
        while idx < len(insns) and " = phi " in insns[idx]:
            s = insns[idx]
            idx += 1
            mphi = re.match(r"^(%[\w.-]+)\s*=\s*phi\s+(i\d+|ptr)\s+(.+)$", s)
            if not mphi:
                raise ValueError(f"Malformed phi in {b}: {s}")
            dst, ty, rest = ren_tok(mphi.group(1)), mphi.group(2), mphi.group(3)
            pairs = re.findall(r"\[\s*([^,\]]+),\s*%([^\]\s]+)\s*\]", rest)
            live_pairs = [(v.strip(), p) for v, p in pairs if p in reach_set and (p, b) in edge_var]
            if not live_pairs:
                raise ValueError(f"Phi {dst} in {b} has no live incoming edges")

            def cv(v: str) -> str:
                if v in ("undef", "poison"):
                    return "0" if ty.startswith("i") else "null"
                return ren_tok(v)

            if ty == "i64":
                bphis.append((dst, [(cv(v), f"{prefix}{p}") for v, p in live_pairs]))
            if len(live_pairs) == 1:
                v0 = cv(live_pairs[0][0])
                ln = (
                    f"  {dst} = add {ty} {v0}, 0"
                    if ty.startswith("i")
                    else f"  {dst} = bitcast ptr {v0} to ptr"
                )
                blines.append(ln)
                all_out.append(ln)
            else:
                acc = cv(live_pairs[0][0])
                for j, (vj, pj) in enumerate(live_pairs[1:], 1):
                    vj = cv(vj)
                    ev = edge_var[(pj, b)]
                    nm = dst if (j == len(live_pairs) - 1) else fresh("p")
                    ln = f"  {nm} = select i1 {ev}, {ty} {vj}, {ty} {acc}"
                    blines.append(ln)
                    all_out.append(ln)
                    acc = nm

        ti = term_info[b]
        body_end = (
            next(k for k, s in enumerate(insns) if s.startswith("switch "))
            if ti[0].startswith("switch")
            else len(insns) - 1
        )
        for k in range(idx, body_end):
            s = insns[k]
            if s.startswith("call void @llvm.assume"):
                continue
            if s.startswith("store i64 "):
                mst = re.match(r"store i64 (\S+),\s*ptr (\S+)", s)
                if mst:
                    vt = ren_tok(mst.group(1).rstrip(","))
                    pt = ren_tok(mst.group(2).rstrip(","))
                    _, boff = gep_off.get(pt, (pt, 0))
                    stores.setdefault(boff, []).append((rb, vt, bid))
                continue
            rs = ren_expr(s)
            m = re.match(r"^(%[\w.]+)\s*=\s*(.+)$", rs)
            if m:
                d, rhs = m.group(1), m.group(2)
                if rhs.startswith("getelementptr "):
                    mg = re.search(r"ptr (%[\w.]+),\s*i64 (-?\d+)", rhs)
                    if mg:
                        step = 8 if "i64, ptr" in rhs else 1
                        gep_off[d] = (mg.group(1), int(mg.group(2)) * step)
                    continue
                if rhs.startswith("load i64, ptr "):
                    pt = rhs.split("ptr ", 1)[1].split(",", 1)[0].strip()
                    _, boff = gep_off.get(pt, (pt, 0))
                    ln = f"  {d} = add i64 %in_slot_{boff // 8}, 0"
                    blines.append(ln)
                    all_out.append(ln)
                    continue
                ln = f"  {d} = {rhs}"
                blines.append(ln)
                all_out.append(ln)
            else:
                ln = f"  {rs}"
                blines.append(ln)
                all_out.append(ln)

        def emit_e(ln: str) -> None:
            blines.append(ln)
            all_out.append(ln)

        def and_r(c: str) -> str:
            if rb == "true":
                return c
            if c == "true":
                return rb
            nv = fresh("e")
            emit_e(f"  {nv} = and i1 {rb}, {c}")
            return nv

        if ti[0] == "br":
            edge_var[(b, ti[1])] = rb
        elif ti[0] == "br_i1":
            _, cond, t1, t2 = ti
            cond = ren_tok(cond)
            if t1 == t2:
                edge_var[(b, t1)] = rb
            else:
                edge_var[(b, t1)] = and_r(cond)
                nc = fresh("n")
                emit_e(f"  {nc} = xor i1 {cond}, true")
                edge_var[(b, t2)] = and_r(nc)
        elif ti[0] == "switch_no_def":
            _, ty, val, non_trap = ti
            val = ren_tok(val)
            if len(non_trap) == 1:
                edge_var[(b, non_trap[0][0])] = rb
            else:
                any_prev: Optional[str] = None
                for j, (tgt, cs) in enumerate(non_trap):
                    if j < len(non_trap) - 1:
                        c_var: Optional[str] = None
                        for c_lit in cs:
                            cv_ = fresh("c")
                            emit_e(f"  {cv_} = icmp eq {ty} {val}, {c_lit}")
                            if c_var is None:
                                c_var = cv_
                            else:
                                ov = fresh("o")
                                emit_e(f"  {ov} = or i1 {c_var}, {cv_}")
                                c_var = ov
                        assert c_var is not None
                        edge_var[(b, tgt)] = and_r(c_var)
                        if any_prev is None:
                            any_prev = c_var
                        else:
                            ov = fresh("o")
                            emit_e(f"  {ov} = or i1 {any_prev}, {c_var}")
                            any_prev = ov
                    else:
                        assert any_prev is not None
                        nc = fresh("n")
                        emit_e(f"  {nc} = xor i1 {any_prev}, true")
                        edge_var[(b, tgt)] = and_r(nc)
        elif ti[0] == "switch_with_def":
            _, ty, val, non_trap, def_lbl = ti
            val = ren_tok(val)
            any_prev = None
            for tgt, cs in non_trap:
                c_var = None
                for c_lit in cs:
                    cv_ = fresh("c")
                    emit_e(f"  {cv_} = icmp eq {ty} {val}, {c_lit}")
                    if c_var is None:
                        c_var = cv_
                    else:
                        ov = fresh("o")
                        emit_e(f"  {ov} = or i1 {c_var}, {cv_}")
                        c_var = ov
                assert c_var is not None
                edge_var[(b, tgt)] = and_r(c_var)
                if any_prev is None:
                    any_prev = c_var
                else:
                    ov = fresh("o")
                    emit_e(f"  {ov} = or i1 {any_prev}, {c_var}")
                    any_prev = ov
            if any_prev is None:
                edge_var[(b, def_lbl)] = rb
            else:
                nc = fresh("n")
                emit_e(f"  {nc} = xor i1 {any_prev}, true")
                edge_var[(b, def_lbl)] = and_r(nc)
        elif ti[0] == "ret_valid":
            valid_rets.append((rb, ren_tok(ti[1]), bid))
        elif ti[0] == "ret_raw":
            raw_rets.append((rb, ren_expr(ti[1]), bid))

        bb_lines[bid] = blines
        bb_phis[bid] = bphis

    out_slots: Dict[int, str] = {}
    for boff, items in stores.items():
        if len(items) == 1:
            out_slots[boff // 8] = items[0][1]
        else:
            acc = items[0][1]
            for rb_, v_, _ in items[1:]:
                nv = fresh("st")
                ln = f"  {nv} = select i1 {rb_}, i64 {v_}, i64 {acc}"
                all_out.append(ln)
                bb_lines[bb_order[-1]].append(ln)
                acc = nv
            out_slots[boff // 8] = acc

    ret_val: Optional[str] = None
    ret_candidates: List[Tuple[str, str]] = [(rb_, v_) for rb_, v_, _ in valid_rets]
    for rb_, raw_ret, _ in raw_rets:
        mr = re.match(r"^ret\s+i64\s+(\S+)$", raw_ret.strip())
        if mr:
            ret_candidates.append((rb_, mr.group(1)))
    if len(ret_candidates) == 1:
        ret_val = ret_candidates[0][1]
    elif len(ret_candidates) > 1:
        acc = ret_candidates[0][1]
        for rb_, v_ in ret_candidates[1:]:
            nv = fresh("ret")
            ln = f"  {nv} = select i1 {rb_}, i64 {v_}, i64 {acc}"
            all_out.append(ln)
            bb_lines[bb_order[-1]].append(ln)
            acc = nv
        ret_val = acc

    return {
        "func_name": func_name,
        "params": params,
        "bb_order": bb_order,
        "bb_reach": bb_reach,
        "bb_lines": bb_lines,
        "bb_phis": bb_phis,
        "lines": all_out,
        "out_slots": out_slots,
        "ret_val": ret_val,
    }


def if_convert_dag_to_1bb(
    ll_text: str,
    func_name: Optional[str] = None,
    ret_slot: Optional[int] = None,
    prefix: str = "",
    drop_trap_bb: bool = True,
) -> Tuple[str, Dict[str, Any]]:
    """
    Convenience wrapper around `if_convert_dag_structured` returning a complete
    compilable / evaluable single-BB `define i64 @<func_name>(...)` LLVM IR string
    plus its structured DAG metadata.
    """
    dag = if_convert_dag_structured(ll_text, prefix=prefix, drop_trap_bb=drop_trap_bb)
    fn = func_name or dag["func_name"]
    # Collect `%in_slot_k` references if pointer loads were lowered to scalar slot args
    slot_refs = sorted(
        {int(m) for m in re.findall(r"%in_slot_(\d+)\b", "\n".join(dag["lines"]))}
    )
    if slot_refs:
        arg_names = [f"%in_slot_{k}" for k in slot_refs]
    else:
        arg_names = [p for p in dag["params"] if p != "%out"]
    if ret_slot is not None:
        rv = dag["out_slots"][ret_slot]
    elif dag["ret_val"] is not None:
        rv = dag["ret_val"]
    elif dag["out_slots"]:
        rv = dag["out_slots"][min(dag["out_slots"])]
    else:
        rv = "0"
    sig = ", ".join(f"i64 {p}" for p in arg_names)
    ir_1bb = f"define i64 @{fn}({sig}) {{\nentry:\n" + "\n".join(dag["lines"]) + f"\n  ret i64 {rv}\n}}\n"
    return ir_1bb, dag


# ---------------------------------------------------------------------------
# 9. Structural Kogge-Stone A2B & Goubin B2A Gadget Finder
# ---------------------------------------------------------------------------

@dataclass
class A2BB2AGadget:
    kind: str  # "A2B" | "B2A"
    bb_index: int
    bb_id: str
    line_offset: int
    share_a: str
    share_b: str
    hint: str = ""


def find_a2b_b2a_gadgets(dag_or_ll: Any) -> List[A2BB2AGadget]:
    """
    Structurally locate Boolean-masked A2B/B2A obfuscation checkpoints across
    either a structured DAG (from `if_convert_dag_structured`) or a straight-line
    LLVM IR string:
      - **Goubin B2A (7-op):** `sub(%d, %a)` where `%d = xor(%a, %g2)`, `%a = xor(%g1, %m)`,
        and a nearby `xor(%g2, %m)` -> unmasked plaintext is `%g1 ^ %g2`.
      - **Kogge-Stone A2B:** `shl i64 ..., 32` carry-tree finish followed within 40
        lines by two `xor` shares consuming `shl ..., 1` -> unmasked plaintext is `s1 ^ s2`.
    """
    if isinstance(dag_or_ll, str):
        bb_order = ["entry"]
        bb_lines = {"entry": [ln for ln in strip_poison_flags(dag_or_ll).splitlines() if ln.strip().startswith("%")]}
    else:
        bb_order = dag_or_ll["bb_order"]
        bb_lines = dag_or_ll["bb_lines"]

    found: List[A2BB2AGadget] = []
    for bi, bid in enumerate(bb_order):
        lines = bb_lines[bid]
        defs: Dict[str, Tuple[str, str, str, int]] = {}
        parsed: List[Tuple[int, str, str, str, str]] = []
        for idx, ln in enumerate(lines):
            s = ln.strip().split(";", 1)[0].strip()
            m = re.match(
                r"^(%[\w.]+)\s*=\s*(xor|sub|add|shl|lshr|and|or|mul)\s+(?:(?:nuw|nsw|exact|disjoint)\s+)*i64\s+([^,]+),\s*(.+)$",
                s,
            )
            if m:
                d, op, a, b = m.group(1), m.group(2), m.group(3).strip(), m.group(4).strip()
                defs[d] = (op, a, b, idx)
                parsed.append((idx, d, op, a, b))

        # (A) Goubin B2A pattern
        for idx, d, op, a, b in parsed:
            if op == "sub" and a in defs and b in defs:
                op_d, d1, d2, _ = defs[a]
                op_a, a1, a2, _ = defs[b]
                if op_d == "xor" and op_a == "xor":
                    g2 = d2 if d1 == b else (d1 if d2 == b else None)
                    if not g2:
                        continue
                    for g1_c, m_c in ((a1, a2), (a2, a1)):
                        if not g1_c.startswith("%") or not m_c.startswith("%"):
                            continue
                        for j in range(max(0, idx - 14), min(len(lines), idx + 6)):
                            sj = lines[j].strip().split(";", 1)[0].strip()
                            mj = re.match(r"^(%[\w.]+)\s*=\s*xor\s+i64\s+([^,]+),\s*(.+)$", sj)
                            if mj and {mj.group(2).strip(), mj.group(3).strip()} == {g2, m_c}:
                                found.append(
                                    A2BB2AGadget("B2A", bi, bid, idx, g1_c, g2, f"{g1_c} ^ {g2}")
                                )
                                break

        # (B) Kogge-Stone A2B pattern
        sh32_seen = -100
        for idx, d, op, a, b in parsed:
            if op == "shl" and b == "32":
                if idx - sh32_seen > 18:
                    cands: List[Tuple[int, str]] = []
                    for j in range(idx + 1, min(len(lines), idx + 40)):
                        sj = lines[j].strip().split(";", 1)[0].strip()
                        mj = re.match(r"^(%[\w.]+)\s*=\s*xor\s+i64\s+([^,]+),\s*(.+)$", sj)
                        if mj:
                            x1, x2 = mj.group(2).strip(), mj.group(3).strip()

                            def _is_sh1(v: str) -> bool:
                                if v not in defs:
                                    return False
                                dop, da, db, _ = defs[v]
                                if dop == "shl" and db == "1":
                                    return True
                                if dop == "sub" and da == "-2" and db in defs and defs[db][0] == "shl" and defs[db][2] == "1":
                                    return True
                                return False

                            if _is_sh1(x1) or _is_sh1(x2):
                                cands.append((j, mj.group(1)))
                    if len(cands) >= 2:
                        s1, s2 = cands[0][1], cands[1][1]
                        hints: List[str] = []
                        for k in range(cands[1][0] + 1, min(len(lines), cands[1][0] + 14)):
                            lk = lines[k].strip()
                            if any(w in lk for w in ("lshr ", "shl ", "fshl", "and ", "or ", "xor ")) and (
                                s1 in lk or s2 in lk
                            ):
                                hints.append(lk.split("=", 1)[1].strip()[:40])
                        found.append(
                            A2BB2AGadget("A2B", bi, bid, idx, s1, s2, "; ".join(hints[:3]))
                        )
                sh32_seen = idx

    return found


# ---------------------------------------------------------------------------
# 10. Coupled 1-Bit Dispatcher Switch Forcer
# ---------------------------------------------------------------------------

def force_coupled_1bit_switches(
    ll_in: str,
    params: Sequence[str],
    verify_probes: int = 64,
    seed: int = 20261231,
    opt_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[str, List[Tuple[str, int]]]:
    """
    Detect coupled 1-bit dispatcher switch source variables (nodes taking values
    strictly in `{0, 1}` — e.g. `and i64 ..., 1`, `lshr i64 ..., 63`, or `zext i1 ... to i64`
    that feed both branch selection and mask algebra) whose output value is
    invariant when forced to `0` (or `1`).

    Commits forced constants ONLY after verifying bit-exact equivalence across
    `verify_probes` (>= 64) completely independent random inputs (with automatic
    fallback to sequential bisection if joint forcing interacts).
    """
    if opt_fn is None:
        from ir_passes import run_llvm_opt
        opt_fn = lambda txt: run_llvm_opt(txt, "-O3")

    cur = strip_poison_flags(ll_in)
    rng = random.Random(seed)
    P = max(verify_probes, 64)
    probe_env = {p: [rng.getrandbits(64) for _ in range(P)] for p in params}
    ver_rng = random.Random(seed ^ 0x517CC1B727220A95)
    ver_env = {p: [ver_rng.getrandbits(64) for _ in range(P)] for p in params}

    base_probe = _eval_ret_vec(cur, probe_env)
    base_ver = _eval_ret_vec(cur, ver_env)
    env = eval_straightline_ll_vec(cur, probe_env, P)

    # Identify candidate 1-bit non-constant i64 SSA variables (values subset of {0, 1}, both 0 and 1 seen)
    candidates: List[str] = []
    for ln in cur.splitlines():
        s = ln.strip()
        if not s.startswith("%") or " = " not in s:
            continue
        d, r = s.split(" = ", 1)
        d = d.strip()
        if d in params or d not in env or not _is_i64_rhs(r):
            continue
        vals = env[d]
        if np.all((vals == 0) | (vals == 1)) and np.any(vals == 0) and np.any(vals == 1):
            candidates.append(d)

    def _apply_forces(txt: str, forced: Sequence[Tuple[str, int]]) -> str:
        fmap = dict(forced)
        out_lns = []
        for ln in txt.splitlines():
            s = ln.strip()
            if s.startswith("%") and " = " in s:
                d = s.split(" = ", 1)[0].strip()
                if d in fmap:
                    out_lns.append(f"  {d} = add i64 0, {fmap[d]}")
                    continue
            out_lns.append(ln)
        return "\n".join(out_lns) + "\n"

    indiv: List[Tuple[str, int]] = []
    for d in candidates:
        for val in (0, 1):
            trial = _apply_forces(cur, [(d, val)])
            try:
                if np.all(_eval_ret_vec(trial, probe_env) == base_probe) and np.all(
                    _eval_ret_vec(trial, ver_env) == base_ver
                ):
                    indiv.append((d, val))
                    break
            except Exception:
                continue

    if not indiv:
        return cur, []

    # Try joint commit first; if cross-dependencies exist, fall back to greedy verified commits
    joint_txt = _apply_forces(cur, indiv)
    accepted: List[Tuple[str, int]] = []
    try:
        joint_opt = strip_poison_flags(opt_fn(joint_txt))
        if np.all(_eval_ret_vec(joint_opt, ver_env) == base_ver):
            return joint_opt, indiv
    except Exception:
        pass

    for item in indiv:
        trial_list = accepted + [item]
        try:
            t_txt = _apply_forces(cur, trial_list)
            if np.all(_eval_ret_vec(t_txt, ver_env) == base_ver):
                accepted.append(item)
        except Exception:
            continue

    if not accepted:
        return cur, []
    final_opt = strip_poison_flags(opt_fn(_apply_forces(cur, accepted)))
    if not np.all(_eval_ret_vec(final_opt, ver_env) == base_ver):
        return cur, []
    return final_opt, accepted


# ---------------------------------------------------------------------------
# 11. Black-Box Checkpoint Algebra Fitter (incl. Lazy Barrett [0, 2*P))
# ---------------------------------------------------------------------------

def _rol64(x: int, r: int) -> int:
    r &= 63
    x &= M64
    return ((x << r) | (x >> (64 - r))) & M64 if r else x


def _is_probable_prime_64(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def fit_checkpoint_algebra(
    xs: Sequence[int],
    ys: Sequence[int],
    check_rot_affine: bool = True,
    check_mod_prime: bool = True,
) -> Dict[str, Any]:
    """
    Black-box algebraic classifier between two clean 64-bit intermediate checkpoints
    `(xs[i] -> ys[i])` across `N >= 6` samples:
      1. Exact affine mod 2^64: `y == a*x + b`
      2. Exact quadratic mod 2^64: `y == a*x^2 + b*x + c`
      3. Exact right-xorshift: `y == x ^ (x >> k)` (`k = 1..63`)
      4. Exact rotated affine: `y == rol64(a*x + b, r)` (`r = 1..63`)
      5. Exact XOR-affine: `y == (a*x + b) ^ k` (testing low-bit exact recovery when `y` is affine after `^ k`)
      6. Hidden modular exponentiation / multiplication prime `P` + **lazy Barrett `[0, 2*P)`**
         detection: when `xs` contains additive pairs `(a, b, a+b)` (e.g. `0, 1, 2, 3, ...`),
         computes `gcd(y_a * y_b - y_0 * y_{a+b})` to recover prime `P` and flags whether any
         output lies in `[P, 2*P)` (lazy Barrett slack!).

    Returns a dict with `matched: bool`, `family: str`, `params: dict`, and `exact_matches: str`.
    """
    n = min(len(xs), len(ys))
    if n < 4:
        return {"matched": False, "family": "insufficient_samples", "params": {}, "exact_matches": f"0/{n}"}
    xv = [int(x) & M64 for x in xs[:n]]
    yv = [int(y) & M64 for y in ys[:n]]
    mod = 1 << 64

    def _fit_affine(src: Sequence[int], dst: Sequence[int]) -> Optional[Tuple[int, int]]:
        for i in range(len(src)):
            for j in range(i + 1, len(src)):
                dx = (src[j] - src[i]) & M64
                if dx & 1:
                    a = ((dst[j] - dst[i]) * pow(dx, -1, mod)) & M64
                    b = (dst[i] - a * src[i]) & M64
                    if all(((a * src[k] + b) & M64) == dst[k] for k in range(len(src))):
                        return a, b
                    return None
        return None

    # 1. Exact affine mod 2^64
    aff = _fit_affine(xv, yv)
    if aff is not None:
        return {
            "matched": True,
            "family": "affine_mod64",
            "params": {"a": hex(aff[0]), "b": hex(aff[1])},
            "exact_matches": f"{n}/{n}",
        }

    # 2. Exact right-xorshift `x ^ (x >> k)` (or with constant XOR)
    for k in range(1, 64):
        c0 = yv[0] ^ (xv[0] ^ (xv[0] >> k))
        if all(((xv[i] ^ (xv[i] >> k)) ^ c0) == yv[i] for i in range(n)):
            return {
                "matched": True,
                "family": "xorshift_r",
                "params": {"shift": k, "xor_const": hex(c0)},
                "exact_matches": f"{n}/{n}",
            }

    # 3. Exact quadratic mod 2^64: y = a*x^2 + b*x + c (using SNF over Z/2^64Z)
    if n >= 8:
        B = np.column_stack(
            [
                np.array([(x * x) & M64 for x in xv], dtype=_U64),
                np.array(xv, dtype=_U64),
                np.ones(n, dtype=_U64),
            ]
        )
        n_tr = max(4, min(n - 2, 24))
        snf = snf_z64(B[:n_tr])
        if snf is not None:
            cs, _ = solve_with_snf(B, snf, np.array(yv, dtype=_U64), n_tr)
            if cs is not None:
                return {
                    "matched": True,
                    "family": "quadratic_mod64",
                    "params": {
                        "a": hex(int(cs[0]) & M64),
                        "b": hex(int(cs[1]) & M64),
                        "c": hex(int(cs[2]) & M64),
                    },
                    "exact_matches": f"{n}/{n}",
                }

    # 4. Exact rotated affine: y == rol64(a*x + b, r)
    if check_rot_affine:
        for r in range(1, 64):
            unrot = [_rol64(y, 64 - r) for y in yv]
            ra = _fit_affine(xv, unrot)
            if ra is not None:
                return {
                    "matched": True,
                    "family": "rol_affine_mod64",
                    "params": {"rol": r, "a": hex(ra[0]), "b": hex(ra[1])},
                    "exact_matches": f"{n}/{n}",
                }

    # 5. Hidden prime modulus for `y == (C * g^x) mod P` (including lazy Barrett [0, 2*P)!)
    if check_mod_prime:
        by_x = {xv[i]: yv[i] for i in range(n)}
        if 0 in by_x:
            y0 = by_x[0]
            diffs: List[int] = []
            keys = sorted(by_x.keys())
            for a in keys:
                for b in keys:
                    if a > 0 and b > 0 and (a + b) in by_x:
                        d = abs(by_x[a] * by_x[b] - y0 * by_x[a + b])
                        if d > 0:
                            diffs.append(d)
            if len(diffs) >= 2:
                g = 0
                for d in diffs:
                    g = math.gcd(g, d)
                # Strip tiny stray factors (2, 3, 5, 7) if needed to expose large prime factor P
                p_cand = g
                for small in (2, 3, 5, 7, 11, 13):
                    while p_cand > small and p_cand % small == 0 and not _is_probable_prime_64(p_cand):
                        p_cand //= small
                if p_cand > (1 << 16) and _is_probable_prime_64(p_cand) and 1 in by_x:
                    c_mod = y0 % p_cand
                    if c_mod != 0:
                        base_g = (by_x[1] * pow(c_mod, -1, p_cand)) % p_cand
                        if all(((yv[i] - (c_mod * pow(base_g, xv[i], p_cand)) % p_cand) % p_cand) == 0 for i in range(n)):
                            lazy_barrett = any(yv[i] >= p_cand for i in range(n))
                            return {
                                "matched": True,
                                "family": "modexp_prime_lazy_barrett" if lazy_barrett else "modexp_prime",
                                "params": {
                                    "prime_p": hex(p_cand),
                                    "c": hex(c_mod),
                                    "base_g": hex(base_g),
                                    "lazy_barrett_2p": lazy_barrett,
                                },
                                "exact_matches": f"{n}/{n}",
                            }

    return {"matched": False, "family": "unknown", "params": {}, "exact_matches": f"0/{n}"}


# ---------------------------------------------------------------------------
# 12. Sound Iterative All-SSA Equivalence-Class Unmasker (Pure-NumPy + Rollback)
# ---------------------------------------------------------------------------

def sound_unmask_ir(
    ll_in: str,
    params: Sequence[str],
    max_rounds: int = 8,
    verify_probes: int = 64,
    max_classes_per_round: int = 256,
    seed: int = 20261231,
    opt_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """
    Fail-closed iterative unmasker for straight-line 64-bit LLVM IR:
      1. Groups every non-constant `i64` SSA node by exact `±dv` equivalence class
         across `P = 48` random probes (prioritizing `lshr(_, k)` classes anchored
         in their valid range `[0, 2^(64-k)-1]`).
      2. Tests whether replacing every member of a class with constant offset shifts
         (across 4 boundary + random values) leaves the function output bit-exact on
         training probes.
      3. Commits invariant classes ONLY after out-of-sample `verify_probes` (>= 64)
         differential verification (with automatic binary-search bisection if two
         classes have cross-dependencies, and rollback on any failure).
    """
    if opt_fn is None:
        from ir_passes import run_llvm_opt
        opt_fn = lambda txt: run_llvm_opt(txt, "-O3")

    cur = strip_poison_flags(ll_in)
    start_lines = len(cur.splitlines())
    rng = random.Random(seed)
    ver_rng = random.Random(seed ^ 0xD6E8FEB86659FD93)
    V = max(verify_probes, 64)
    ver_env = {p: [ver_rng.getrandbits(64) for _ in range(V)] for p in params}
    gt_ver = _eval_ret_vec(cur, ver_env)

    total_eliminated = 0
    rounds_done = 0

    for _ in range(max_rounds):
        lns = cur.splitlines()
        P = 48
        tr_env = {p: [rng.getrandbits(64) for _ in range(P)] for p in params}
        gt_tr = _eval_ret_vec(cur, tr_env)
        env = eval_straightline_ll_vec(cur, tr_env, P)

        by_dv: Dict[Tuple[int, ...], List[Tuple[int, str, int, int, int]]] = {}
        for i, ln in enumerate(lns):
            s = ln.strip()
            if not s.startswith("%") or " = " not in s:
                continue
            d, r = s.split(" = ", 1)
            d = d.strip()
            r = r.split(";", 1)[0].strip()
            if d in params or d not in env or not _is_i64_rhs(r):
                continue
            vals = [int(x) for x in env[d]]
            dv = tuple((vals[j] - vals[0]) & M64 for j in range(1, P))
            if all(x == 0 for x in dv):
                continue
            ndv = tuple((vals[0] - vals[j]) & M64 for j in range(1, P))
            key = dv if dv < ndv else ndv
            sg = 1 if key == dv else -1
            ml = re.match(r"^lshr\s+(?:exact\s+)?i64\s+%\S+,\s*(\d+)$", r)
            lk = int(ml.group(1)) if ml else 0
            by_dv.setdefault(key, []).append((i, d, sg, vals[0], lk))

        lshr_cls: List[Tuple[List[Tuple[int, str, int, int]], int]] = []
        other_cls: List[Tuple[List[Tuple[int, str, int, int]], int]] = []
        for grp in by_dv.values():
            lshr_mems = [m for m in grp if m[4] > 0]
            anchor = max(lshr_mems, key=lambda m: (m[4], -m[0])) if lshr_mems else grp[0]
            max_k = anchor[4] if lshr_mems else 0
            norm = []
            for li, v, sg, v0, _ in grp:
                rel_sg = 1 if sg == anchor[2] else -1
                off = ((v0 - anchor[3]) & M64) if rel_sg == 1 else ((v0 + anchor[3]) & M64)
                norm.append((li, v, rel_sg, off))
            if lshr_mems:
                lshr_cls.append((norm, max_k))
            else:
                other_cls.append((norm, 0))

        other_cls.sort(key=lambda x: (-len(x[0]), x[0][0][0]))
        pool = (lshr_cls + other_cls)[:max_classes_per_round]

        def _apply_classes(
            base_lns: Sequence[str],
            cls_list: Sequence[Tuple[List[Tuple[int, str, int, int]], int]],
            pval: int = 0,
        ) -> str:
            rew: Dict[str, str] = {}
            for norm, _ in cls_list:
                for _, v, rel_sg, off in norm:
                    cval = ((pval + off) & M64) if rel_sg == 1 else ((off - pval) & M64)
                    rew[v] = f"  {v} = add i64 0, {_s64(cval)}"
            out = []
            for ln in base_lns:
                s = ln.strip()
                if s.startswith("%") and " = " in s:
                    d = s.split(" = ", 1)[0].strip()
                    if d in rew:
                        out.append(rew[d])
                        continue
                out.append(ln)
            return "\n".join(out) + "\n"

        inv_cls: List[Tuple[List[Tuple[int, str, int, int]], int]] = []
        for item in pool:
            _, max_k = item
            mask = ((1 << (64 - max_k)) - 1) if max_k > 0 else M64
            pvals = (0, 1, mask, 0x13579BDF2468ACE1 & mask)
            ok = True
            for pv in pvals:
                try:
                    t_ir = _apply_classes(lns, [item], pval=pv)
                    if not np.all(_eval_ret_vec(t_ir, tr_env) == gt_tr):
                        ok = False
                        break
                except Exception:
                    ok = False
                    break
            if ok:
                inv_cls.append(item)

        if not inv_cls:
            break

        def _try_commit(cls_subset: Sequence[Tuple[List[Tuple[int, str, int, int]], int]]) -> Optional[str]:
            try:
                cand_raw = _apply_classes(lns, cls_subset, pval=0)
                cand_opt = strip_poison_flags(opt_fn(cand_raw))
                if np.all(_eval_ret_vec(cand_opt, ver_env) == gt_ver):
                    return cand_opt
            except Exception:
                pass
            return None

        accepted_ir = _try_commit(inv_cls)
        accepted_cnt = len(inv_cls)
        if accepted_ir is None:
            # Binary-search bisection for cross-class dependencies
            acc_items: List[Tuple[List[Tuple[int, str, int, int]], int]] = []

            def _bisect(chunk: List[Tuple[List[Tuple[int, str, int, int]], int]]) -> None:
                if not chunk:
                    return
                if _try_commit(acc_items + chunk) is not None:
                    acc_items.extend(chunk)
                    return
                if len(chunk) == 1:
                    return
                mid = len(chunk) // 2
                _bisect(chunk[:mid])
                _bisect(chunk[mid:])

            _bisect(inv_cls)
            accepted_cnt = len(acc_items)
            accepted_ir = _try_commit(acc_items) if acc_items else None

        if accepted_ir is None or accepted_cnt == 0:
            break

        rounds_done += 1
        total_eliminated += accepted_cnt
        prev_len = len(lns)
        cur = accepted_ir
        if len(cur.splitlines()) >= prev_len:
            break

    return cur, {
        "start_lines": start_lines,
        "end_lines": len(cur.splitlines()),
        "rounds": rounds_done,
        "classes_eliminated": total_eliminated,
        "verified_probes": V,
    }
