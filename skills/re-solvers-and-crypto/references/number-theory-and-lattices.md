# Number-Theory Preconditions, Solver Runtimes & Weighted Lattice Formulation

## 1. Attack Precondition Reference Table

| Family / Representation | Required Precondition (When It Applies) | Common Trap / Counter-Example (When to Reject) |
|---|---|---|
| **Montgomery CIOS (`mod P`)** | **Representation only**, not a vulnerability (`x -> x*R mod P` with `R = 2^k mod P`). | Confusing Montgomery form with ECC/DLP. Convert constants out (`a = a_mont * R^-1 mod P`), verify `x >= P` edge behavior, then classify the underlying map. |
| **Truncated LCG / HNP (`LLL`/`BKZ`/`CVP`)** | Unknown `x` evolves affinely (`s_{i+1} = a*s_i + b mod M`) and leaked observations give linear/near-linear modular relations with bounded error (`|e_i| < B_i`, leaked info `> log2(M)`, target norm below Gaussian heuristic). | Naive HNP fails when bitwise ops mix nonlinearly with multi-limb modular math or state degree explodes — test linearization/carry-splitting on a toy scale before full BKZ. |
| **Factorization / DLP (`P-1`, Pohlig-Hellman, BSGS)** | Explicit group equation `g^x ≡ y (mod P)` where smooth factors of `P-1` yield `x mod q^e` via CRT. | Factoring `P-1` or `P+1` when `x` never appears as an exponent or group scalar linked to known outputs yields zero bits of `x`. |
| **Elliptic Curves / Twists / Pairings** | Real group operation `Q = x*G` on `E(F_p)` — check anomalous (`#E == p`), singular (`4a^3 + 27b^2 ≡ 0`), small embedding degree (MOV/Frey-Rück), smooth `#E` or twist order. | Treating arbitrary constants `(A, B)` as curve parameters without evidence of a group law or witness equation. |
| **Coppersmith / Small Roots (`mod N` / `mod p`)** | Low-degree polynomial `f(x) ≡ 0 (mod N)` with root `|x| < N^(1/d - eps)`. | Uniform full-width secret `|x| ~ P` or high-degree (`d >= 16`) iterated maps. |
| **Algebraic / Polynomial / LFSR** | Low-degree polynomial system over `F_p` (resultant/GCD/Gröbner), `mod p^k` (Hensel lifting), binary linear recurrence (Berlekamp-Massey on `2L` bits). | After truncation or domain crossing, verify which relation still holds and derive/measure degree under that representation. |
| **Weak Seed / Generator Trapdoor** | Constants/keystream from small seed (`time()`, short passphrase, standard LCG/MT19937/SplitMix64) or Dual_EC-style `Q = d*P`. | Record exact PRNG family, seed range, and endianness tested when logging a negative result. |

---

## 2. Solver Runtimes & Practical Hygiene

Inspect `GET /api/tasks/{id}/re/solver-env` or `handoff.solver_env` before selecting packages:
- **`runtime="python"`**: `flint` (`python-flint`: C-speed `fmpz_mat.lll()`, `fmpz_mod_poly`, `snf`/`hnf`, `fmpz.factor()`), `galois` (`GF(p^m)` linear algebra, Berlekamp-Massey, LFSR, Reed-Solomon/BCH), `gmpy2`, `sympy`, `z3`, `scipy`, `numpy`, `Crypto`, `unicorn`, `capstone`.
- **`runtime="sage"`**: executes via `sage --python` (**standard Python 3 syntax**: `**` for power, `^` stays bitwise XOR). Provides `sage.all` (`Matrix`, `ZZ`, `GF`, `PolynomialRing`, `EllipticCurve`, `Zmod`, `Ideal`) and `fpylll` (`IntegerMatrix`, `LLL`, `BKZ`, `CVP`) for BKZ-20..40, Babai CVP, Coppersmith `small_roots()`, Gröbner bases, and ECC/number fields.
- **`runtime="wsl_python"`**: fast-startup Linux Python with native `fpylll` when only `fpylll` LLL/BKZ/CVP is needed.
- **Sage/multiprocessing traps**:
  - Cast to plain Python `int` before calling `.bit_length()`, `pow(..., -1, mod)`, or populating `fpylll.IntegerMatrix` (Sage `Integer` uses `.nbits()`).
  - Cap `multiprocessing.Pool` workers near physical cores (`min(8..12, os.cpu_count())`) to avoid cache thrashing during concurrent LLL reductions.

---

## 3. General Weighted Lattice Formulation (HNP / Bounded Modular Congruences)

To recover bounded secret `x` (`|x| < X`) from `a_i * x + b_i ≡ e_i (mod M)` with `|e_i| < E` (`i = 0..m-1`):
1. **Balance Column Weights**: choose `W = lcm(X, E)` (or divide common factors to keep entries small), scale error columns by `W/E`, secret column by `W/X`, and embedding magnitude `K ≈ W`.
2. **Gaussian Heuristic Check**: dimension `d = m + 2`, `det(L) = (M * error_weight)^m * secret_weight * K`, expected shortest non-target vector `λ_1 ≈ sqrt(d / (2*pi*e)) * det(L)^(1/d)`, target norm `<= sqrt(d) * W`. Escalate `LLL` -> `BKZ(15 -> 25 -> 35)` only when target norm sits safely below `λ_1`.
3. Verify both `+row` and `-row` candidates against the original forward equation. See runnable script in `references/lattice-example.md`.
