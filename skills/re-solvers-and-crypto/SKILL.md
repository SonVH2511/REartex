---
name: re-solvers-and-crypto
description: "Playbook for cryptographic primitive recognition, RE-to-math model handoff, exact bit-width algebraic inversion, GF(2) linear systems, Z3 BitVec discipline, unknown/hybrid cryptanalysis, lattice/algebraic runtime selection, and STOP & PIVOT gates."
---

# Crypto Identification, Algebraic Inversion & Solver Playbook

Never invert a cipher or constraint system in your head, and never feed standard hashes or 10-round block ciphers straight into Z3. Identify the mathematical family, extract concrete tables/keys from the binary, validate forward on a test vector, then invert with the right tool.

> **Reading rule (Proof vs Heuristic vs Example)**:
> - **Proof criteria**: exact bit-width/endianness match, independent forward verification on raw/boundary vectors, and explicit scope/bounds on negative claims.
> - **Heuristics**: method order, solver backend choice, and cheap 2-second exploratory probes *while building* the model; full handoff specs apply before expensive sweeps or cross-worker handoff.
> - **Examples**: illustrative only — never force an example's assumptions onto an unrelated target.

> **Bundled References (load on demand via `SkillReference(skill="re-solvers-and-crypto", path="references/...")`)**:
> - `references/crypto-fingerprints-and-inversion.md` — Magic constant table (AES/ChaCha/TEA/RC4/DES/SHA/CRC/PRNG/Base64), x86-64 sign/zero-extension gotchas, non-coprime affine inversion (`mod 256`), and non-standard challenge archetypes (bitmap renderers, sequential block key-chains, bounded integer linear sums).
> - `references/number-theory-and-lattices.md` — Attack precondition table (Montgomery, HNP/LLL/BKZ, DLP, ECC, Coppersmith, LFSR, weak PRNG), runtime packages (`flint`/`galois`/`sage`/`wsl_python`), `sage` multiprocessing hygiene, and weighted HNP lattice construction.
> - Runnable examples: `references/gf2-example.md`, `references/z3-example.md`, `references/checkpoint-example.md`, `references/lattice-example.md`.

---

## 1. Primitive Recognition & Exact Bit-Width Inversion

Before reading 500 lines of loop assembly, scan artifact bytes for standard magic constants (`references/crypto-fingerprints-and-inversion.md`). Before writing an inverse in `re_python_solve`, audit five assembly traps:
1. **Reverse composition order** (undo last-to-first).
2. **Non-coprime modular multipliers** (`y = (a*x + b) mod 2^k` with `gcd(a, 2^k) = g > 1` yields `g` candidates per byte — keep all `g` for neighbor constraints; see `references/crypto-fingerprints-and-inversion.md`).
3. **Sign-extension vs zero-extension** (`movsx` / signed `char` vs `movzx` / 32-bit zero-extending writes).
4. **Loop-boundary carry** (autokey/CFB using plaintext vs CBC using ciphertext).
5. **Lazy Barrett / non-canonical modular reduction (`[0, 2*P)`)**: obfuscated modular arithmetic (especially mod prime `P`) frequently omits the final conditional subtraction, leaving outputs in `[0, 2*P)` rather than `[0, P)` — always test `(got - pred) % P == 0` and allow `+P` slack before blaming your model.

### Pre-Brute-Force & Native-Seed Gate (Before Any Search `> 2^24`)
Downstream `SHA-256` / `ChaCha20` tags or `2,000..6,500` loop rounds are usually an **anti-brute-force wall**, not proof of one-wayness. Before running any search `> 2^24`:
1. **Audit for designed invertibility**: check epilogues for **branchless zero-checks** (`err = A | (B ^ CONST)`, adding `C * err` into output -> solve `err == 0`) and round bodies for invertible algebra (`| 1` odd masks, `2*x^2 + odd*(x+1)` 2-adic Hensel/Newton bijections, unbalanced Feistel leaving top/bottom bits intact, or smooth-totient prime modexp for Pohlig-Hellman).
2. **Verify OS/API seeds natively**: when seeds come from nontrivial Win32/OS API chains (`InitOnceExecuteOnce`, `LCMapStringEx`, `FlsAlloc`, `FormatMessageW`), verify them with a tiny standalone native C mirror of **only those OS APIs** (never executing the target binary). **Never call `mu.emu_start()` recursively inside a Unicorn hook** — nested emulation silently corrupts CPU/callback state.

---

## 2B. RE → Math Model Handoff (Before Expensive Sweeps or Worker Handoff)

Once reversing is complete — and **before** launching expensive crypto/number-theory sweeps or handing off to another worker — record a self-contained `fact_type="math_model"` (`structured` JSON + reproducible verifier script when non-trivial) specifying:
1. **Unknowns & Domains**: separate input encoding (hex/Base64/ASCII framing) from post-parse value domain (raw bytes = `256^N`, **not** printable ASCII `95^N`).
2. **State Layout & Representation**: byte/limb endianness, limb width/count, modulus `M`, and representation transform (e.g. Montgomery `x*R mod M`, signed vs unsigned limbs).
3. **State and Observations**: what is observed, at which step, what history reaches subsequent steps, and any branch altering admissible inputs or verdict.
4. **Discriminating Inputs**: vectors where plausible translations disagree (including boundaries). Record where each expected value came from; count tested inputs and independent sources separately.
5. **Report three distinct fidelity layers separately**:
   - *Forward state or observation* (earliest point where a modeling error diverges).
   - *Inputs to the model* (constants/observations checked against artifact bytes; models sharing a parser can share its mistakes).
   - *Acceptance* (replay recovered candidate at the original comparison + a targeted negative control naming which assumption it tests).
6. **Claim-by-Claim Corrections & Unverified Assumptions**: adjudicate conflicting facts clause by clause against exact disassembly/bytes (preserving valid clauses), and list any runtime constants/flags not yet proven by data-flow.

---

## 3. GF(2) & GF(2^8) Linear Algebra Solver

For a fixed input width, initial state, and operation sequence, XOR, constant shifts/rotations, bit permutations, fixed-tap LFSRs, and constant field multiplications compose to an affine map `F(x) = M * x ^ F(0)` over `GF(2)`.

> **Precondition check (Input-Dependent Shift/Rotate & Epistemic Boundary)**:
> - **Treat input-dependent shift/rotate counts as an OPEN question — neither automatically affine NOR automatically non-affine**:
>   - *Non-affine*: `F(x) = rol8(x, x % 8)` fails `F(1) ^ F(2) ^ F(0) == F(3)` (`10 != 24`) — one counterexample disproves global affineness.
>   - *Degenerate affine*: `F(x) = rol8(x, 2 if x == 255 else 1)` still equals `rol8(x, 1)` on all 256 bytes, so it IS globally GF(2)-affine.
> - **Sparse-Defect Trap**: `G(x) = (x ^ 1) if x == 0xAB else x` violates affineness on only `762 / 65,536` pairs (`~1.16%`), so 3 random pairs miss it `~96.55%` of the time.
> - **Decision rule**: 1 failing pair rejects global affineness; claiming global affineness requires algebraic justification or exhaustive check. For one valid input, replaying `solve_gf2_blackbox`'s candidate through the unmodified checker confirms that candidate without claiming global affineness.

Runnable example and edge cases: [references/gf2-example.md](references/gf2-example.md).

---

## 4. Production Z3 `BitVec` Discipline

State which input variables define a distinct answer (blocking only those leaves auxiliary variables free). A second `sat` yields an alternative input, `unsat` establishes uniqueness within the encoded domain, and `unknown` leaves uniqueness undecided (keep the first witness). Keep `CONFIRMED_PRINTABLE_ASCII = False` unless the unmodified checker proves printable-ASCII constraints. Runnable example: [references/z3-example.md](references/z3-example.md).

---

## 4B. Auto-Promoted Solver Runs & Atomic Checkpoints

`run-solve` (`POST /api/tasks/{id}/re/solve`) waits up to `wait_seconds` (default 30s). With `auto_promote`, a still-running job returns HTTP `202` + `job_id` and continues within `timeout_seconds` (default 600s; capped at 180s without promotion). Poll `job-status` (`stdout_tail`, `result_activity_id`) for the actual result; `job-resume` starts a new run from the saved checkpoint directory. For multi-stage Unicorn E2E verifications (positive + negative controls), split them into **parallel** async jobs with explicit `timeout_seconds >= 1200` rather than running everything serially in one 600s job. Use atomic same-directory replacement, include an input digest/seed guard, and verify resume equivalence against a continuous run before long sweeps. Runnable example: [references/checkpoint-example.md](references/checkpoint-example.md).

---

## 5. Large-Integer Arithmetic, Number Theory & Attack Precondition Gate

Before launching an expensive attack (detailed family preconditions in `references/number-theory-and-lattices.md`), verify four gates:
1. **Exact Equation**: explicit equation linking unknown `x` to known constants / target observations `T`.
2. **Exploited Property**: exact precondition required by the attack (e.g. factoring `P-1` yields zero bits of `x` without an explicit group equation linking `x` to the group order; Montgomery CIOS is representation only, not a vulnerability).
3. **Toy Witness Check**: verify the reduction on a synthetic target with known witness before full-size execution.
4. **Flip Criterion & Honesty**: state what outcome advances recovery vs rejects the hypothesis.

**Negative-Result Scope & Activity Attribution**: whenever a sweep fails (`fact_type="dead_end"`), preserve exact bounds/variants in both `scope` JSON and `summary`. **Keep three claims strictly separate**: (1) *attack precondition failed*, (2) *finite sweep returned 0 hits with exact bounds*, and (3) *overall problem hardness* (never equate an unanalyzed custom verifier with SHA-256 or claim an unproven exponential lower bound). **Never cite a backend `activity_id` for bounds wider than that activity actually ran** — attribute `external_reported` and `backend_executed` bounds separately.

---

## 5A. Unknown & Hybrid Crypto — Choosing a Discriminating Experiment

Start from what reaches the caller's comparison, what was discarded, and which quantities can be varied independently. Distinguish *any accepted input* from *the original input*.

- **Domain-Crossing Map & Obstruction Isolation**: trace operations between the unknown and retained observations, marking widths, arithmetic domains, truncations, and cross-call state. Work backward through reversible steps; for lossy steps, describe candidate predecessors and what observation splits them.
- **Choose the experiment by its prediction**: test cases where rival explanations predict different outcomes; validate proposed inverses on fresh synthetic targets and replay through the original observation path.
- **Build a Scaled-Down Toy Laboratory** when it answers an open question — preserving the tested mechanism (verify shrinking widths does not collapse carries, rotations, or group order before scaling back up). Apply low-bit lifting, meet-in-the-middle, or linear/lattice/polynomial models only when their prerequisites follow from that trace.

---

## 5B. Lattice Reduction & Algebraic Solver Cookbook (Runtime-Aware)

Check `GET /api/tasks/{id}/re/solver-env` or `handoff.solver_env` for installed packages (`python`: `flint`/`galois`/`gmpy2`/`sympy`/`z3`/`unicorn`; `sage`: `BKZ`/`CVP`/`small_roots`/Gröbner/ECC; `wsl_python`: lightweight native `fpylll`). Full package details and weighted HNP formulas: `references/number-theory-and-lattices.md` and [references/lattice-example.md](references/lattice-example.md).

### Runtime Commit, Anti-Over-Benchmarking & Execution Budget
- **Commit to ONE runtime by problem class** (do not benchmark-hop across runtimes): Coppersmith/BKZ/CVP/Gröbner/ECC → `runtime="sage"`; pure `fpylll` BKZ/CVP → `runtime="wsl_python"` (or `sage`); fast native LLL (`dim <= 40`), modular poly GCD/factoring, `GF(p^m)` → `runtime="python"` (`flint`/`galois`).
- Verify exact algebraic/basis invariants on a synthetic witness first, and run **at most ONE short timing probe (`<= 20s`)** across 1–2 dimensions when only backend speed is in question.
- **Check the Gaussian Heuristic BEFORE Running BKZ**: balance column weights (`W = lcm(X, E)`), compare target norm against `λ_1 ≈ sqrt(d / (2*pi*e)) * det(L)^(1/d)`, run `LLL` first, and escalate to `BKZ` only when the heuristic gap holds. Always check `±row` signs against the original forward equation.

---

## 6. STOP & PIVOT — One-Way Verifier & Lateral-Thinking Gate

Review progress after ~10–15 steps on one question: record verified refutations once as `fact_type="milestone"` and bounded negative sweeps as `fact_type="dead_end"`. If no available observation separates rival explanations, name the missing evidence once and leave the question open.

**Candidate pivot axes (heuristic menu — NOT a mandatory checklist!)** — select only axes where a concrete probe can change your decision:
1. **One-Way Verifier vs Hidden Secret**: secret/hint embedded in companion files, archive metadata, padding, or dead tables rather than invertible from `F(x)`.
2. **Reversed Assumption**: inverted anti-debug/env branch, or pre-`main` `.init_array`/TLS/SEH mutating globals.
3. **Misclassified Decoy (Do NOT Brute-Force Confirmed Honeypots)**: once control-flow + primitive inspection prove a branch is unreachable or a honeypot, record static elimination as a fact and STOP — never grind speculative brute-force sweeps just to manufacture a `dead_end`.
4. **Low-Entropy / Structured Preimage**: sweep only when concrete binary/metadata evidence motivates the seed family, with explicit recorded bounds.
5. **Model Fidelity Bug**: re-check the earliest intermediate value where model and binary can diverge (§2B).
6. **Backend Runtime Audit**: inspect `solver_env` before assuming `flint`/`fpylll`/`sage` is missing.
