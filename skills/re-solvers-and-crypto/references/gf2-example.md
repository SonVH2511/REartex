# 3. GF(2) & GF(2^8) Linear Algebra Solver

```python
def solve_gf2_blackbox(forward_bytes_fn, n_in_bytes: int, target_out: bytes) -> bytes:
    """Return one checked candidate, with no claim about uniqueness."""
    n_in_bits = n_in_bytes * 8
    y0 = forward_bytes_fn(bytes(n_in_bytes))
    n_out_bits = len(y0) * 8

    def to_bits(b: bytes) -> int:
        return int.from_bytes(b, "little")

    base = to_bits(y0)
    rhs = to_bits(target_out) ^ base

    # Build augmented matrix rows: one row per output bit, columns = n_in_bits + 1 (RHS)
    cols = []
    for bit in range(n_in_bits):
        inp = bytearray(n_in_bytes)
        inp[bit // 8] |= 1 << (bit % 8)
        cols.append(to_bits(forward_bytes_fn(bytes(inp))) ^ base)

    rows = []
    for out_bit in range(n_out_bits):
        row = 0
        for in_bit in range(n_in_bits):
            if (cols[in_bit] >> out_bit) & 1:
                row |= 1 << in_bit
        if (rhs >> out_bit) & 1:
            row |= 1 << n_in_bits
        rows.append(row)

    # Gaussian elimination over GF(2)
    pivot_col_to_row = {}
    r = 0
    for c in range(n_in_bits):
        piv = next((i for i in range(r, len(rows)) if (rows[i] >> c) & 1), None)
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        for i in range(len(rows)):
            if i != r and ((rows[i] >> c) & 1):
                rows[i] ^= rows[r]
        pivot_col_to_row[c] = r
        r += 1

    sol_bits = 0
    for c, row_idx in pivot_col_to_row.items():
        if (rows[row_idx] >> n_in_bits) & 1:
            sol_bits |= 1 << c
    cand = sol_bits.to_bytes(n_in_bytes, "little")
    if forward_bytes_fn(cand) != target_out:
        raise ValueError("Candidate failed replay. Review model assumptions and target consistency.")
    return cand
```
