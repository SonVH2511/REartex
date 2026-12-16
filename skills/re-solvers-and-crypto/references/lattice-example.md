# General Weighted Lattice Formulation (HNP / Bounded Modular Congruences)

```python
import flint

# Self-contained runnable lattice HNP toy example (C-speed LLL via python-flint):
# Recover a 64-bit secret x from m=6 linear congruences mod a 64-bit prime M
# where each step leaks the top 16 bits (unknown error 0 <= e_i < 2^48).
M = (1 << 64) - 59  # 64-bit prime
SECRET_X = 0x51A2B3C4D5E6F708
E_BOUND = 1 << 48
A_COEFFS = [pow(0x5851F42D4C957F2D, i + 1, M) for i in range(6)]
B_CONSTS = [pow(0x9E3779B97F4A7C15, i + 1, M) for i in range(6)]

# Simulate top-16-bit observations: s_i = (a_i * x + b_i) mod M = hi_i * E_BOUND + e_i
obs_hi = [((a * SECRET_X + b) % M) // E_BOUND for a, b in zip(A_COEFFS, B_CONSTS)]
# Rewrite as: a_i * x + d_i ≡ e_i (mod M), with d_i = (b_i - hi_i * E_BOUND) mod M and 0 <= e_i < E_BOUND
d_vec = [(b - hi * E_BOUND) % M for b, hi in zip(B_CONSTS, obs_hi)]

# Center errors around 0: e'_i = e_i - E_BOUND//2 in [-E_BOUND//2, E_BOUND//2)
# The secret coordinate is uncentered and bounded by M.
m = len(A_COEFFS)
dim = m + 2
# Leave the secret column unscaled and enlarge the shorter error coordinates.
# Here X = M (~2^64) > E_BOUND (2^48), so scale error & embedding cols by 2^16 to match X!
SCALE = 1 << 16
rows = [[0] * dim for _ in range(dim)]
for i in range(m):
    rows[i][i] = M * SCALE
for i in range(m):
    rows[m][i] = A_COEFFS[i] * SCALE
rows[m][m] = 1
for i in range(m):
    rows[m + 1][i] = ((d_vec[i] - E_BOUND // 2) % M) * SCALE
rows[m + 1][m + 1] = (E_BOUND // 2) * SCALE

red = flint.fmpz_mat(rows).lll()
recovered = None
for r_idx in range(dim):
    emb = int(red[r_idx, m + 1])
    if abs(emb) == (E_BOUND // 2) * SCALE:
        sign = 1 if emb > 0 else -1
        cand = (sign * int(red[r_idx, m])) % M
        if all(((a * cand + b) % M) // E_BOUND == hi for a, b, hi in zip(A_COEFFS, B_CONSTS, obs_hi)):
            recovered = cand
            break

assert recovered == SECRET_X, f"lattice HNP failed: got {recovered}"
```
