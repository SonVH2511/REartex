---
name: re-solvers-and-crypto
description: "Playbook for cryptographic primitive recognition, RE-to-math model handoff with static-safe test vectors, exact bit-width algebraic inversion, GF(2)/GF(2^8) linear systems, Z3 BitVec modeling (raw-byte default), toy-scale experimental cryptanalysis for unknown/hybrid crypto, lattice/algebraic cookbooks (python-flint / SageMath / fpylll), large-integer precondition gates, STOP & PIVOT discipline, and async checkpointed solvers via re_python_solve."
---

# Crypto Identification, Algebraic Inversion & Solver Playbook

Never try to invert a cipher or constraint system in your head, and never throw Z3 blindly at standard cryptographic hashes or 10-round block ciphers. Identify the mathematical family first, extract **exact concrete tables/keys from the binary**, validate forward on a test vector, then invert with the right tool.

> **Reading rule (Proof vs Heuristic vs Example):**
> - **Proof criteria** (must hold before claiming a conclusion): exact bit-width/endianness match, independent forward verification on raw/boundary vectors, and explicit scope/bounds on negative claims.
> - **Heuristics** (adapt freely to artifact evidence): order of methods, choice of solver backend, and when to run small probes. Cheap 2-second probes are encouraged *while building* the model; full handoff specs apply before expensive sweeps or cross-worker handoff.
> - **Examples** (illustrative only): specific byte lengths, moduli, bit-widths, or formulas are concrete illustrations — never force an example's assumptions onto an unrelated target, and never treat a negative example as proof that a similar-looking target cannot be solved.

---

## 1. Binary Magic Constant & Structural Fingerprint Table

Scan artifact bytes in `re_python_solve` or `re_read_bytes` before reading 500 lines of loop assembly:

| Algorithm / Primitive | Signature Constants (Little-Endian Bytes / Hex Literals) | Structural Idiom & Reverser Trap |
|---|---|---|
| **AES (Rijndael)** | Forward S-Box starts `63 7c 77 7b f2 6b 6f c5`; Inv S-Box starts `52 09 6a d5 30 36 a5 38`; T-table `Te0[0]` = `0xc66363a5` (`a5 63 63 c6`); `Rcon` = `01 02 04 08 10 20 40 80 1b 36` | Check for **custom/permuted S-box** or **modified `MixColumns` / round count**! Hardware AES-NI uses `aesenc` (`66 0f 38 dc`) / `aeskeygenassist` (`66 0f 3a df`) with **no S-box in `.rodata`**! |
| **ChaCha20 / Salsa20** | 16-byte sigma `"expand 32-byte k"` (`65 78 70 61 6e 64 20 33 32 2d 62 79 74 65 20 6b`) or `"expand 16-byte k"` | Quarter-round ARX (`add, xor, rol 16, 12, 8, 7` for ChaCha; `7, 9, 13, 18` for Salsa). Stream cipher: `ciphertext ^ keystream == plaintext`! Reused `(key, nonce)` breaks via `C1 ^ C2 == P1 ^ P2`! |
| **TEA / XTEA / XXTEA** | Golden-ratio delta `0x9E3779B9` (`b9 79 37 9e`), or signed `-0x61C88647` (`b9 79 37 9e` in 32-bit two's complement!), 32 rounds (`sum_final = 0xC6EF3720`) | **Critical CTF trap**: authors change `delta` (e.g. `0x1337BEEF`), swap shift counts `(<<4, >>5)` -> `(<<5, >>3)`, or accumulate `sum` in a **64-bit signed `int64`** in C! Always verify exact bit-masking (`& 0xFFFFFFFF`) against disassembly! |
| **RC4 (ARC4)** | No magic constant! Loop 1: `for i in 0..255: S[i] = i`; Loop 2 (KSA): `j = (j + S[i] + key[i % klen]) & 0xff; swap(S[i], S[j])`; Loop 3 (PRGA): `i=(i+1)&0xff; j=(j+S[i])&0xff; swap; out ^= S[(S[i]+S[j])&0xff]` | **Trap**: custom RC4 variants often add `+ i` or `^ const` to the PRGA byte, or keep `S[]` state **un-reset across multiple calls**! |
| **DES / 3DES** | Initial Permutation table or S1 table (`14, 4, 13, 1, 2, 15, 11, 8...`) | Look for 56/64-bit bit-slice tables |
| **SHA-256 / MD5 / SHA-1** | SHA-256 IV: `0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a`; K[0]=`0x428a2f98`. MD5 IV: `0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476` | **NEVER put SHA-256/MD5 into Z3 over full flag!** Check if it hashes **1–3 bytes at a time** (prefix/chunk hash -> table lookup!), or if a customized IV/round count makes it non-standard, or trace what generates the key from the digest |
| **CRC32 / CRC64** | `0xEDB88320` (reflected IEEE), `0x04C11DB7` (normal), `0x82F63B78` (Castagnoli / `crc32` insn), `0xC96C5795D7870F42` (CRC64) | For fixed parameters, length and bit positions, the CRC is affine over `GF(2)`. The rank and input constraints determine whether a given result has zero, one or multiple preimages. |
| **PRNGs (Xorshift / MT19937 / LCG)** | Xorshift32 shifts `(13, 17, 5)`; Xorshift64* mult `0x2545F4914F6CDD1D`; SplitMix64 `0x9E3779B97F4A7C15`, `0xBF58476D1CE4E5B9`; MSVC `rand()` `s = s * 214013 + 2531011; (s >> 16) & 0x7fff`; glibc `s * 1103515245 + 12345`; MT19937 `0x9908B0DF` (`624` state words) | Time-seeded PRNG (`srand(time(0))`) encrypting a known header (PNG `89 50 4e 47`, ZIP `50 4b 03 04`, `flag{`) -> test timestamp window or invert Xorshift state algebraically! |
| **Custom Base64 / Base85 / Base58** | 64-char (`A-Za-z0-9+/` shuffled) or 85-char printable string in `.rodata`, plus 6-bit (`>> 18, >> 12, >> 6, & 0x3f`) pack/unpack loop | Always extract the **exact 64-byte alphabet at its VA** via `re_read_bytes`; check if a runtime constructor shuffles the alphabet before `main`! |

---

## 2. Exact Bit-Width Algebraic Inversion & x86-64 Gotchas

Before writing an inverse function in `re_python_solve`, audit these 4 assembly traps:

1. **Reverse Order of Composed Operations**:
   - Forward: `x = rol8((x + k1) & 0xff, 3) ^ k2`
   - Inverse: undo **last-to-first**: `x = (ror8(y ^ k2, 3) - k1) & 0xff`.
2. **Modular Multiplication Width & Non-Coprime Multipliers**:
   - `y = (a * x + b) & 0xff`:
     - If `gcd(a, 256) == 1` (`a` is odd): unique inverse `x = ((y - b) * pow(a, -1, 256)) & 0xff`.
     - If `gcd(a, 256) == g = 2^k > 1` (`a` is even, e.g. `a = 4` so `g = 4, k = 2`): multiplying `x` by `2^k` shifts it left mod 256, so **the `k = log2(g)` HIGH bits of input `x` cannot be recovered from `y`**, while **the `k` LOW bits of `(y - b)` are always `0`** (equivalently `(y - b) % g == 0`; if `(y - b) % g != 0`, there are **0 solutions**). For example, with `a = 4, b = 0`, inputs `x ∈ {0, 64, 128, 192}` (`0b00_000000`, `0b01_000000`, `0b10_000000`, `0b11_000000`) all produce `y = 0`: the 6 low bits of `x` are fixed (`0`), and the 2 high bits of `x` are lost. Compute `m = 256 // g`, `x0 = (((y - b) // g) * pow(a // g, -1, m)) % m`, yielding **`g` candidate bytes** `[(x0 + j * m) & 0xff for j in range(g)]`. Keep all `g` candidates and let caller/neighbor constraints prune the missing high bits:
     ```python
     from math import gcd

     def invert_affine_mod256(a: int, b: int, y: int) -> list[int]:
         a, b, y = a & 0xff, b & 0xff, y & 0xff
         rhs = (y - b) & 0xff
         g = gcd(a, 256)
         if rhs % g != 0:
             return []  # no solution
         if a == 0:
             return list(range(256))  # rhs == 0
         m = 256 // g
         x0 = ((rhs // g) * pow(a // g, -1, m)) % m
         return sorted((x0 + j * m) & 0xff for j in range(g))

     # Verified test vectors: (1) unique solution, (2) multi-solution, (3) no solution
     assert invert_affine_mod256(5, 7, (5 * 0x41 + 7) & 0xff) == [0x41]
     assert invert_affine_mod256(4, 0, 0) == [0, 64, 128, 192]
     assert invert_affine_mod256(4, 3, (4 * 0x15 + 3) & 0xff) == [0x15, 0x55, 0x95, 0xd5]
     assert invert_affine_mod256(4, 0, 2) == []
     for a, b, y in [(5, 7, (5 * 0x41 + 7) & 0xff), (4, 0, 0), (4, 3, (4 * 0x15 + 3) & 0xff), (4, 0, 2)]:
         sols = invert_affine_mod256(a, b, y)
         assert sols == [x for x in range(256) if (a * x + b) & 0xff == y]
     ```
3. **x86-64 Sign-Extension (`movsx` / `cdqe`) vs Zero-Extension (`movzx` / `mov eax, ...`)**:
   - Writing to a 32-bit register (`add eax, edx`) **zero-extends** into `rax`, whereas `movsx eax, byte ptr [rdi]` (`char` in C!) **sign-extends** bytes `>= 0x80` to `0xFFFFFF80..0xFFFFFFFF`!
   - If a C routine computes `hash = hash * 31 + (char)buf[i]`, bytes `>= 0x80` subtract from `hash`! In Python, `c_signed = b - 256 if b >= 0x80 else b`.
4. **Loop-Boundary State Carry**:
   - Check whether state variable `prev` is updated with the **plaintext** byte `input[i]` (autokey / CFB-like) or the **transformed/ciphertext** byte `out[i]` (CBC-like)! Confusing the two makes byte `0` decode cleanly and bytes `1..N` turn into garbage.

---

## 2B. RE → Math Model Handoff (Before Expensive Sweeps or Worker Handoff)

Cheap 2-second exploratory probes (`re_python_solve`) are fine *while discovering and verifying* the checker. Once reversing is done — and **before** launching expensive crypto/number-theory sweeps or handing off to another worker — record a self-contained **math model** (`fact_type="math_model"` with `structured` JSON, plus a reproducible verifier script saved as an artifact when non-trivial) containing:

1. **Unknowns & Domains (Pre-Parse vs Post-Parse)**:
   - Always separate the **input encoding** (e.g. hex, Base64, decimal, ASCII framing) from the **post-parse value domain** (e.g. raw binary bytes `0x00..0xFF` have domain `256^N`, **NOT** printable ASCII `95^N`!).
2. **State Layout & Representation**:
   - Exact byte/limb endianness (`big` vs `little`), limb count & width (`k x w-bit limbs`), modulus `M`, and any representation transform (e.g. Montgomery form `x * R mod M` where `R = 2^(kw) mod M`, Barrett/Karatsuba reduction, signed vs unsigned limbs). Verify whether stored constants are encoded in the transformed representation or standard form!
3. **State and observations.** Record what is observed, at which step, and which values or history reach subsequent steps. Include a branch when it changes the set of admissible inputs, the observations, or the verdict.
4. **Discriminating inputs.** Choose vectors on which plausible translations disagree, including a boundary when relevant. Record where each expected value came from. Count test inputs and independent sources separately. Changing the implementation while reusing the same parsed table tests the calculation conditional on that table.
5. **Report three distinct fidelity layers separately**:
   1. *Forward state or observation.* Compare predictions at the earliest point where a modeling mistake would change the value being analyzed.
   2. *Inputs to the model.* Check the extraction of constants and observations against artifact bytes or listing coordinates. Models sharing a parser can also share its mistakes.
   3. *Acceptance.* Check the recovered candidate at the original comparison when available. Pick a negative control predicted to change that verdict and say which assumption it tests. State the scope of a synthetic oracle explicitly.
6. **Claim-by-Claim Corrections & Unverified Assumptions**:
   - When correcting a prior fact that disagrees with a new finding, adjudicate **clause by clause** against the exact disassembly lines / raw bytes (citing coordinates, differing predictions, and verified output) — preserve true clauses of the older fact rather than overwriting an entire multi-clause fact from memory.
   - List any runtime constant/flag not yet proven by data-flow (e.g., environment check return value mixed into `A`, TLS/constructor initialization, folded listing lines).

---

## 3. GF(2) & GF(2^8) Linear Algebra Solver

For a fixed input width, fixed initial state and fixed operation sequence, XOR, constant shifts and rotations, bit permutations, fixed-tap LFSR steps and multiplication by a field constant compose to an affine map `F(x) = M * x ^ F(0)` over `GF(2)`. Account for any data-dependent selection separately.

> **Precondition check (Input-Dependent Shift/Rotate & Epistemic Boundary):** Check which parameters depend on the unknown input *before* building the matrix, and keep the epistemic claim honest:
> - **Treat input-dependent shift/rotate counts as an OPEN question — neither automatically affine NOR automatically non-affine**:
>   - *Non-affine example*: `F(x) = rol8(x, x % 8)` fails `F(1) ^ F(2) ^ F(0) == F(3)` (`10 != 24`), so **a single counterexample pair disproves global GF(2)-affineness**.
>   - *Degenerate affine counterexample*: `F(x) = rol8(x, 2 if x == 255 else 1)` has an input-dependent count yet still equals `rol8(x, 1)` on all 256 byte values (`0xFF` rotated by 1 or 2 is still `0xFF`), so it IS globally GF(2)-affine!
> - **Why 2–3 random pairs NEVER prove global affineness (Sparse-Defect Trap)**: a function with a single-point defect such as `G(x) = (x ^ 1) if x == 0xAB else x` violates `G(a ^ b) ^ G(0) == G(a) ^ G(b)` on only `762 / 65,536` byte pairs (`~1.16%`), so 3 independent random pairs have a **`~96.55%` chance of missing the defect**.
> - **Decision rule**: Use 1 failing pair to **reject** global affineness. To **claim** global affineness over the full domain, justify it from the exact operations/algebra or exhaustively test the relevant domain. Conversely, when the goal only requires recovering **one valid input**, running the candidate returned by `solve_gf2_blackbox` back through the unmodified checker is sufficient to confirm that candidate even without proving global affineness.

The zero input and one unit vector per bit define a provisional affine model. Many other functions agree at those points. A replay through the original function checks one candidate. A mismatch leaves existence of other solutions open unless the model is independently established.

Runnable example and edge cases are in [references/gf2-example.md](references/gf2-example.md).

---

## 4. Production Z3 `BitVec` Discipline

For a bit-vector model, state which input variables define a distinct answer. Blocking just that input leaves auxiliary variables free. A second `sat` gives an alternative input, `unsat` establishes uniqueness within the encoded domain, and `unknown` leaves uniqueness undecided. Keep the first witness in the last case. A different encoding of the same value may be a different answer for one goal and equivalent for another.

Keep `CONFIRMED_PRINTABLE_ASCII = False` unless the original checker proves that restriction. Runnable example and edge cases are in [references/z3-example.md](references/z3-example.md).

---

## 4B. Auto-Promoted Solver Runs & Atomic Checkpoints

`run-solve` (`POST /api/tasks/{id}/re/solve`) normally waits up to `wait_seconds` (default 30 s). With `auto_promote` enabled, a still-running job returns HTTP `202` and a `job_id`. The same job continues within its execution budget (`timeout_seconds`, default 600 s). With promotion disabled the timeout is capped at 180 s. Check `job-status` for the actual outcome. `job-resume` starts a new execution using the saved directory.

Runnable example and edge cases are in [references/checkpoint-example.md](references/checkpoint-example.md).

Atomic replacement in the same directory protects readers from partial writes. Work since the last successful save may repeat. Equivalent results also require compatible code, inputs, order, accumulator and random state. Include an input digest when processing external data. Reconcile side effects separately. A checkpoint preview only shows what was saved.

To check recovery, compare a continuous run with a restart from a saved prefix in a separate directory. Compare the result and final state, then change the seed to check that incompatible state is rejected.

---

## 5. Large-Integer Arithmetic, Number Theory & Attack Precondition Gate

Before an expensive solve, use the following questions to decide whether it can answer the problem. Record the assumption or measurement that drives the decision.

1. **Exact Equation**: Write the explicit mathematical equation connecting the unknown input `x` to known constants / target observations `T`.
2. **Exploited Property**: What exact precondition does the chosen algorithm require, and is it satisfied by this equation?
3. **Toy Witness Check**: When the reduction is uncertain, generate a target with a known witness. Keep the witness in the evaluator and give the inverse the same observations it will have on the real task.
4. **Flip Criterion & Honesty**: State what outcome would advance to recovery vs reject the hypothesis. Concluding `unknown` with exact tested bounds is better than burning 100 steps on unlinked math.

| Family / Representation | Required Precondition (When It ACTUALLY Applies) | Common CTF Trap / Counter-Example (When to REJECT) |
|---|---|---|
| **Montgomery CIOS (`mod P`)** | **Representation only**, NOT a vulnerability or attack! Speeds up modular multiplication via `R = 2^k mod P`, converting `x -> xR mod P`. | Confusing Montgomery arithmetic with ECC/DLP. Convert constants out (`a = a_mont * R^-1 mod P`), verify `x >= P` edge behavior, then classify the *underlying* algebraic map. |
| **Truncated LCG / HNP (`LLL` / `BKZ` / `CVP`)** | Unknown `x` evolves **affinely** (`s_{i+1} = a*s_i + b mod M`) AND leaked observations yield **linear or near-linear modular relations** with bounded error (`|e_i| < B_i`, total leaked information exceeding `log2(M)` and target norm well below the Gaussian heuristic). | Naive HNP embedding fails when observations mix incompatible domains nonlinearly (e.g. bitwise operations interleaved with multi-limb modular arithmetic) or when state degree grows rapidly across short stretches — **before rejecting or running full-size BKZ**, test on a toy scale (`§5A`) whether linearization, approximation, carry-splitting, or guess-and-determine recovers a solvable lattice! |
| **Factorization / DLP (`P-1`, Pohlig-Hellman, BSGS)** | **Positive example**: checker verifies `g^x ≡ y (mod P)` with known `g, y, P` — factoring `P-1` into smooth primes yields `x mod q^e` via CRT. | **Negative trap**: factoring `P-1` or `P+1` when `x` never enters as an exponent or group scalar in an equation connecting `x` to known outputs. Complete `P-1` factorization yields **zero bits of `x`** unless you first write the explicit group equation linking `x` to the group order! |
| **Elliptic Curves / Twists / Pairings** | Checker computes real point arithmetic `Q = x*G` on `E(F_p)` — check anomalous (`#E == p`, Smart's attack), singular (`4a^3 + 27b^2 ≡ 0`, node/cusp map), small embedding degree (MOV/Frey-Rück), smooth `#E` / twist order (Pohlig-Hellman / invalid-curve). | Treating arbitrary constants `(A, B)` or two unreferenced 256-bit words `(V1, V2)` as curve parameters without evidence of a group operation or explicit witness equation. |
| **Coppersmith / Small Roots (`mod N` or `mod p`)** | Low-degree univariate/bivariate polynomial `f(x) ≡ 0 (mod N)` where root `|x| < N^(1/d - eps)` (e.g. stereotyped RSA padding, partial key exposure, small `e`). | Full 256-bit uniform random `x` (`|x| ~ P`) or high-degree (`d >= 16`) iterated maps. |
| **Algebraic / Polynomial / LFSR** | Exact low-degree polynomial system over `F_p` -> resultant / `gcd` / Gröbner basis; `mod p^k` -> Hensel lifting; binary linear recurrence -> Berlekamp-Massey (`2L` output bits recover degree-`L` LFSR). | After truncation or a domain change, check which relation still holds for the observed output. Measure or derive the degree under that representation. |
| **Weak Seed / Generator Trapdoor** | Constants or keystream generated from small seed (`time()`, small int, short passphrase, standard `rand()`/MT19937/SplitMix64) or Dual_EC-style backdoor (`Q = d*P`). | Always record the **exact PRNG family, seed range, and byte endianness** tested when logging a negative result. |

**Mandatory Negative-Result Scope, Epistemic Calibration & Activity-Attribution Rule**: Whenever a sweep or attack fails (`fact_type="dead_end"`), preserve the **exact bounds, variants, and limits** inside both `scope` JSON and the `summary` (e.g., `"BSGS tested [0, 2^28) on base A mod P -> no match"` — never compress it into `"BSGS ruled out"`). **Keep three claims strictly separate**: (1) *attack class X's precondition failed* (with explicit equation/reason), (2) *finite probes/sweeps Y returned 0 hits* (with exact bounds), and (3) *overall problem hardness* — **never** equate an unanalyzed custom verifier with a standardized hash (like SHA-256) or assert an unproven exponential lower bound; phrase remaining obstacles as open questions! **Never cite a backend `activity_id` for bounds wider than that activity actually ran** — if part of a sweep ran locally (`external_reported`, e.g. limit `2,000,000`) and a smaller check ran on the backend (`backend_executed`, e.g. limit `500,000`), attribute each bound separately to its exact run/origin.

---

## 5A. Unknown & Hybrid Crypto — Choosing a Discriminating Experiment

Start from the decision the caller makes. What reaches the comparison, what did it discard, and which quantities can be read, chosen, or changed independently? Distinguish *any accepted input* from *the original input*. A collision somewhere disproves global injectivity. Ambiguity for a specific observation requires two distinct admissible inputs that match **that target** and all the other retained evidence under the same conditions. Reassess if the domain or side information changes.

**Domain-Crossing Map & Obstruction Isolation.** Trace just the operations between the unknown and a retained observation. Mark widths, arithmetic domains, truncations and state carried across calls. Work backwards through reversible steps even when their implementations look nonlinear. For a lossy step, describe the set of possible predecessors and which other observation could split it. A long output can contain repeated or dependent constraints.

**Choose the experiment by its prediction.** When more than one explanation fits, name a case where they predict different outcomes and test that case. For suspected coupling, vary one input or one piece of history while holding the rest fixed. For a proposed inverse, use a fresh target generated from a hidden input and replay a recovered candidate through the original observation path. For a proposed search, measure how many candidates survive the next independent constraint and why. A replay model may expose internal state for diagnosis; only observations available in the actual task can be supplied to the inverse.

**Build a Scaled-Down Toy Laboratory when it answers an open question.** Preserve the mechanism on which the prediction depends. Shrinking widths can make a rotation the identity, remove a carry, or change the order of a group element. Check for such changes before transferring a result to production width. When the next decision depends on scaling, compare another width or a slice at the real width. A direct inverse or a proof of ambiguity can already settle the task at full width.

Use a technique when its prerequisites follow from that trace:

- For low-bit lifting, verify that later bits cannot alter the prefix under test. Count surviving prefixes at successive depths. Efficient recovery requires bounded branching or an effective way to merge equivalent states.
- For a meet-in-the-middle search, show how each side independently computes a comparable intermediate value from the available data. Estimate table size and the number of matches that will need full verification.
- For a linear, lattice, or polynomial model, show where the measured outputs restrict the unknowns. Identify the source and bound of any approximation error. For a statistical signal, describe how it ranks candidates on fresh data.

Carry forward what the observation established: an inverse, a reduced candidate set, a rejected explanation, or a remaining ambiguity. Switch techniques when a different assumption gives a different testable prediction. If a test fails, state the branch, width and data it covered so a later analyst can tell what would reopen it.

---

## 5B. Lattice Reduction & Algebraic Solver Cookbook (Runtime-Aware)

Check `GET /api/tasks/{id}/re/solver-env` or `handoff.solver_env` for available runtimes and packages. The following are examples. Confirm availability on this host and measure any performance claim on a representative input.

- **`runtime="python"` (default)**:
  - **`flint` (`python-flint`)**: C-speed integer lattice reduction (`flint.fmpz_mat.lll()`), fast modular/integer polynomial factoring & roots (`fmpz_mod_poly`, `fmpz_poly`), Smith/Hermite Normal Form (`snf`, `hnf`), and fast integer factorization (`fmpz.factor()`).
  - **`galois`**: Numba-accelerated `GF(2^m)` / `GF(p^m)` linear algebra, irreducible polynomials, Berlekamp-Massey, LFSR, Reed-Solomon/BCH.
  - **`gmpy2` / `sympy` / `z3` / `scipy` / `numpy` / `Crypto` / `unicorn` / `capstone`**.
- **`runtime="sage"`** (when `sage` is listed in `solver_env.runtimes`):
  - Runs under `sage --python` (**standard Python 3 syntax**: use `**` for exponentiation; `^` stays bitwise XOR). Import `from sage.all import Matrix, ZZ, Integer, GF, PolynomialRing, EllipticCurve, Zmod, Ideal` and/or `from fpylll import IntegerMatrix, LLL, BKZ, CVP`.
  - Use `runtime="sage"` whenever you need **BKZ-20..40**, **Babai CVP / enumeration**, **Coppersmith `small_roots()`**, **Gröbner bases**, or **elliptic-curve / number-field attacks**.
- **`runtime="wsl_python"`** (when listed in `solver_env.runtimes`): lightweight Linux Python with native `fpylll` (fast startup when only `fpylll` BKZ/CVP is needed without full SageMath).

### Runtime Commit, Anti-Over-Benchmarking & Execution Budget

- **Commit to ONE runtime by problem class — do NOT benchmark-hop across all 3 runtimes**:
  - **Coppersmith / Howgrave-Graham (`small_roots()`, `ZZ[x].roots()`), BKZ / CVP, Gröbner bases, ECC / number fields** → commit directly to **`runtime="sage"`** (it already includes `fpylll`, polynomial root-finding, and `multiprocessing.Pool`). Do **not** bounce between `python` (`flint`), `wsl_python`, and `sage` comparing LLL timings.
  - **Pure `fpylll` LLL / BKZ / CVP without polynomial root-finding** → **`runtime="wsl_python"`** (or `sage`).
  - **Fast native LLL (`dim <= 40`), modular polynomial GCD/factoring, `GF(p^m)` linear algebra** → **`runtime="python"`** (`flint` / `galois`).
- **Timing budget for comparing equivalent backends**:
  - Verify your exact algebraic/basis invariants on a synthetic witness first (e.g., assert every basis polynomial evaluates to `0 mod M` at the witness root *before* tuning LLL!).
  - Run **at most ONE short timing probe (`<= 20s`)** across 1–2 candidate dimensions when the remaining question is backend speed. A test that distinguishes different mathematical assumptions serves a separate purpose.
  - Estimate the cost from measured work and the remaining budget. For jobs that may be interrupted, check resume equivalence on a small example first (§4B).
- **Practical `sage --python` / multiprocessing hygiene**:
  - Keep plain Python `int` (not Sage `Integer`) when calling `.bit_length()`, `pow(..., -1, mod)`, or populating `fpylll.IntegerMatrix` (Sage `Integer` has `.nbits()`, not `.bit_length()`).
  - Under `multiprocessing.Pool`, cap workers near physical cores (e.g. `min(8..12, os.cpu_count())`) rather than oversubscribing hyperthreads so concurrent LLL reductions do not thrash cache.

### General Weighted Lattice Formulation (HNP / Bounded Modular Congruences)

To recover a bounded secret `x` (`|x| < X`) from modular linear relations `a_i * x + b_i ≡ e_i (mod M)` with bounded remainders `|e_i| < E` (for `i = 0..m-1`):

1. **Balance Column Weights**: Choose integer weights so bounded coordinates have comparable magnitudes. For positive integer bounds choose, for example, W = lcm(X, E), scale each error column by W/E and the secret column by W/X, and choose embedding magnitude K comparable to W. Approximate ratios or divide out common factors to keep entries small. Recompute lengths for the actual basis.
2. **Check the Gaussian Heuristic BEFORE Running BKZ**:
   - Lattice dimension `d = m + 2`, determinant `det(L) = (M * error_weight)^m * secret_weight * K` for this diagonal construction, expected shortest non-target vector length `λ_1 ≈ sqrt(d / (2*pi*e)) * det(L)^(1/d)`.
   - Estimate the target norm from the weighted bounds (at most about sqrt(d) * W when K is near W). A gap below the heuristic length motivates trying reduction. Uniqueness and recovery still require verification.
3. **Escalate Reduction Methodically**: Run `LLL` first (`flint.fmpz_mat.lll()` or `fpylll.LLL`), then escalate to `BKZ(block_size=15 -> 25 -> 35)` in `runtime="sage"` / `runtime="wsl_python"` only when the heuristic is satisfied and `LLL` falls short. Always check both `+row` and `-row` signs and verify recovered candidates against the original forward equation!

Runnable example and edge cases are in [references/lattice-example.md](references/lattice-example.md).

---

## 6. STOP & PIVOT — One-Way Verifier & Lateral-Thinking Gate

A repetition warning describes visible records. Check whether the work answered the question, ruled out an explanation or simply repeated a measurement. For an open question, identify a prediction that differs between explanations and what each outcome would change. If no available measurement can distinguish them, give the missing evidence once and leave the question open. The prompts below are optional.

- **Review progress** after roughly 10–15 steps on one question. A verified counterexample can refute an explanation without shrinking the input set. Record that once as a `milestone` linked to the relevant intent, with the prediction, observation and scope. Repeating an unchanged measurement adds no new conclusion. Reserve `dead_end` for a bounded negative result with its tested limits and reopen condition. If only the budget expired, report what remains unknown and where work stopped.
- **Candidate pivot axes (heuristic menu — NOT a mandatory checklist!)**: Select **only** the axes where a concrete check can plausibly change your decision about the requested deliverable; before launching any pivot probe or sweep, explicitly state **what outcome would change your decision**. You may skip any axis already eliminated by control-flow/complexity or unlinked to the deliverable:
  1. **One-Way Verifier vs Hidden Secret**: Is `F(x)` merely verifying an input whose secret/hint is embedded elsewhere (companion files, archive metadata/comments, HTML/CSS/whitespace/tags in exported listings, unreferenced `.rdata` tables, padding/alignment bytes, dead `black_box(...)` values)?
  2. **Reversed Assumption in Reversing**: Could an anti-debug/environment branch be **inverted** (non-clean path is real, or a mask/token differs from `0xFFFFFFFF`), or did a `.init_array` / `.CRT$XCU` / TLS callback / SEH handler / folded listing line mutate a global before `main`?
  3. **Misclassified "Decoy" Branch (Eliminate by Control-Flow & Complexity — Do NOT Brute-Force Confirmed Honeypots)**: Re-audit exact branch conditions of skipped/fallback paths with data-flow, not intuition. Check (a) reachability on the clean execution path, (b) consumer/output message semantics, and (c) primitive hardness (e.g., standard RFC-1321 MD5/SHA-256 over a 64-bit unknown suffix). **Once control-flow + primitive inspection prove a fallback branch is unreachable on the clean path or is a honeypot, record that static elimination as a fact and STOP — do NOT waste time running speculative integer or `.rdata` brute-force sweeps against an already-identified decoy/honeypot just to manufacture a `backend_executed` `dead_end`!**
  4. **Low-Entropy / Structured Preimage**: Only sweep structured seeds/dictionary candidates when concrete binary/metadata evidence motivates the seed family (never grind arbitrary integer/PRNG sweeps without a hypothesis); always bound and record exact ranges tested.
  5. **Model Fidelity Bug**: Revisit the earliest intermediate value where the model and the artifact could disagree. Choose a vector that would expose that specific discrepancy (§2B).
  6. **Backend Tooling & Runtime Audit**: Check `GET /api/tasks/{id}/re/solver-env` before assuming `flint`, `galois`, `gmpy2`, `sympy`, `fpylll`, or `sagemath` is available — and switch to `runtime="sage"` or `runtime="wsl_python"` when BKZ/CVP/Coppersmith/Gröbner engines are available via an alternate runtime rather than giving up because native Python lacked `fpylll`/`sage`.

---

## 7. Non-Standard Challenge Archetypes (Visual, Key-Chain & Bounded Linear Sums)

- **Bitmap / Pixel / Font Rendering Comparison**:
  - If the binary renders user text via GDI / FreeType / SDF / mathematical convergence (Newton fractal / Mandelbrot) and compares against a buffer in `.rdata`, **extract and decode the expected pixel buffer directly** into an image or ASCII grid instead of inverting the renderer!
- **Sequential Block Key-Chain (`K_{i+1} = H(K_i, block_i)`)**:
  - When a checker validates 2–3 byte blocks sequentially where each block passes a gate (`check(K_i, block_i) == expected_i`) before updating `K_{i+1}`, solve block `0` (`2^16` or `2^24` space), obtain concrete `K_1`, then solve block `1` — `O(K * 2^16)` instead of `O(2^(16*K))`!
- **Large Integer Linear Combination (`sum(a_i * flag[i]) == S` with huge moduli)**:
  - Check if consecutive constraints form a triangular or banded system first; if severely underdetermined (`1` equation over `20` bounded bytes with 256-bit weights), verify the size bound `|flag[i]|` first, then model with integer `LLL` lattice reduction (requiring exact density `< 1`) or meet-in-the-middle (`10 + 10` split).
