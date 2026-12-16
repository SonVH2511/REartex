# 4. Production Z3 `BitVec` Discipline

```python
import z3

# Self-contained runnable example: 4-byte raw checker with a non-ASCII byte (0xFE)
# and an unconstrained/multi-solution check.
TARGET = bytes([0x39, 0x7E, 0x00, 0xA5])  # matches raw secret b"\xfe\x10\x00\x7f"

def forward_check(raw: bytes) -> bytes:
    assert len(raw) == 4
    b0, b1, b2, b3 = raw
    return bytes([
        ((b0 + 0x3B) & 0xFF),           # non-ASCII 0xFE wraps cleanly to 0x39
        ((b1 ^ 0x6E) & 0xFF),           # 0x10 ^ 0x6E = 0x7E
        ((b2 >> 1) & 0xFF),             # unsigned shift: 0x00 and 0x01 BOTH give 0x00!
        ((b3 + b0 + 0x28) & 0xFF),      # (0x7F + 0xFE + 0x28) & 0xFF = 0xA5
    ])

def solve_example(constrain_b2_lsb: bool = False) -> tuple[bytes | None, str]:
    s = z3.Solver()
    flag = [z3.BitVec(f"b_{i}", 8) for i in range(4)]

    # 1. DEFAULT TO RAW BYTES (0x00..0xFF)!
    # NEVER constrain printable ASCII unless the binary explicitly checks/requires it
    # AFTER parsing (e.g. hex/base64 decoding yields RAW bytes `0x00..0xFF`, NOT printable ASCII!).
    CONFIRMED_PRINTABLE_ASCII = False
    if CONFIRMED_PRINTABLE_ASCII:
        for b in flag:
            s.add(b >= 0x20, b <= 0x7E)

    # 1b. Before modeling multi-limb / >64-bit nonlinear arithmetic in Z3:
    #     Run a small reduced-scale probe (e.g. 16-bit or 1-round slice), log
    #     variable count, nonlinear mul count, and solve time. "Encodable" != "solvable"!

    # 2. CRITICAL Z3 BitVec rules:
    #    - Widening before 32/64-bit math: z3.ZeroExt(24, flag[i]) vs z3.SignExt(24, flag[i])
    #    - Unsigned right shift (`shr` in asm / `uint32_t >>` in C): MUST use z3.LShR(x, k)! (`x >> k` is signed `sar`!)
    #    - Unsigned comparisons (`jb`/`ja`/`jbe`/`jae`): MUST use z3.ULT, z3.UGT, z3.ULE, z3.UGE!
    s.add(flag[0] + z3.BitVecVal(0x3B, 8) == TARGET[0])
    s.add(flag[1] ^ z3.BitVecVal(0x6E, 8) == TARGET[1])
    s.add(z3.LShR(flag[2], 1) == TARGET[2])
    s.add(flag[3] + flag[0] + z3.BitVecVal(0x28, 8) == TARGET[3])
    if constrain_b2_lsb:
        s.add((flag[2] & z3.BitVecVal(1, 8)) == 0)

    first = s.check()
    if first == z3.unsat:
        return None, "unsat_in_model"
    if first == z3.unknown:
        print(s.reason_unknown())
        return None, "unknown"
    m = s.model()
    # Always use model_completion=True so unconstrained BitVecs never return None!
    sol = bytes(m.eval(b, model_completion=True).as_long() for b in flag)
    assert forward_check(sol) == TARGET

    # 3. For this example the question is uniqueness of the four input bytes.
    s.add(z3.Or([flag[i] != sol[i] for i in range(4)]))
    second = s.check()
    if second == z3.sat:
        return sol, "multiple_inputs"
    if second == z3.unsat:
        return sol, "unique_in_model"
    print(s.reason_unknown())
    return sol, "uniqueness_unknown"

sol_multi, status_multi = solve_example(constrain_b2_lsb=False)
sol_uniq, status_uniq = solve_example(constrain_b2_lsb=True)
assert status_multi == "multiple_inputs" and sol_multi[0] == 0xFE
assert status_uniq == "unique_in_model" and sol_uniq == b"\xfe\x10\x00\x7f"
```
