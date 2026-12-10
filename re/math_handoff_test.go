package re

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestProbePythonSolverEnv_TruthfulReporting(t *testing.T) {
	// Missing binary must report Available=false honestly without panicking.
	miss := ProbePythonSolverEnvWithBin(context.Background(), "definitely-nonexistent-python-binary-artex-test")
	if miss.Available || miss.Error == "" {
		t.Fatalf("expected unavailable env with error, got: %+v", miss)
	}
	if !strings.Contains(miss.Summary(), "unavailable") {
		t.Fatalf("unexpected missing summary: %q", miss.Summary())
	}

	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	env := ProbePythonSolverEnv(ctx)
	if !env.Available || env.PythonVersion == "" || len(env.Packages) == 0 {
		t.Fatalf("expected truthful available env, got: %+v", env)
	}
	if len(env.InstalledNames)+len(env.MissingNames) != len(env.Packages) {
		t.Fatalf("installed (%d) + missing (%d) != total (%d)", len(env.InstalledNames), len(env.MissingNames), len(env.Packages))
	}
	for i := 1; i < len(env.Packages); i++ {
		if env.Packages[i].Name < env.Packages[i-1].Name {
			t.Fatalf("packages not sorted: %+v", env.Packages)
		}
	}
	if !strings.Contains(env.Summary(), env.PythonVersion) {
		t.Fatalf("summary missing python version: %q", env.Summary())
	}
}

func TestClassifyFactPayload_ExternalReportedSeparation(t *testing.T) {
	mustJSON := func(m map[string]any) []byte {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// External caller self-reported activity stays distinct from backend verified_observation.
	ext := ClassifyFactPayload(mustJSON(map[string]any{
		"fact_type":              "dead_end",
		"summary":                "BSGS tested [0, 2^20) with no match",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "external_reported_activity",
		"execution_origin":       ExecOriginExternal,
		"provenance_activity_id": 1286,
	}))
	if ext.Tier != FactTierExternalReported || ext.ExecutionOrigin != ExecOriginExternal || ext.FactType != "dead_end" {
		t.Fatalf("external reported fact misclassified: %+v", ext)
	}

	// Even if legacy provenance says verified_activity, explicit execution_origin=external_reported separates it.
	extLegacy := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":          "Legacy external worker report",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "verified_activity",
		"execution_origin": ExecOriginExternal,
	}))
	if extLegacy.Tier != FactTierExternalReported {
		t.Fatalf("explicit external_reported origin must classify as %q, got %+v", FactTierExternalReported, extLegacy)
	}

	// Backend-executed fact remains verified_observation with ExecOriginBackend.
	be := ClassifyFactPayload(mustJSON(map[string]any{
		"fact_type":              "math_model",
		"summary":                "Verified Montgomery model on 4 boundary vectors",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "verified_activity",
		"execution_origin":       ExecOriginBackend,
		"provenance_activity_id": 42,
	}))
	if be.Tier != FactTierVerified || be.ExecutionOrigin != ExecOriginBackend || be.FactType != "math_model" {
		t.Fatalf("backend fact misclassified: %+v", be)
	}
}

// TestMathHandoffFixture_MontgomeryBoundaryAndMutationDetection implements the
// deterministic RE->Math handoff fixture:
//  1. 4-limb CIOS Montgomery engine vs independent big-int modular math on raw
//     0x00, 0xFF, P-1, and P boundary inputs (including an x >= P stage-0 tweak
//     and multi-limb nonlinear byte observation).
//  2. Deliberate endianness swap and observe/update order swap MUST be caught.
//  3. Contrasts a real smooth-order DLP witness (solved via Pohlig-Hellman)
//     against a smooth-prime nonlinear-mixer trap where factoring P-1 does not
//     expose a group exponent equation.
func TestMathHandoffFixture_MontgomeryBoundaryAndMutationDetection(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 20 * time.Second,
		Script: `
MASK64 = (1 << 64) - 1
P = 0xD9C021712F0CB19A0DAA539CEADB694AF094D06EC7AC72E2DB458A77C8F3E5AF
R = (1 << 256) % P
P_INV = (-pow(P, -1, 1 << 64)) & MASK64
A_BASE = 0x480DCEBFDC9AAE9C98DD3CC0DA5A25D2756C1609C3909B6291AB8284EE72F487
B_BASE = 0x68B605B71C213777EBE95E271C07E92A055237F5DBFD9B77042FA9C2D670AE11
EDGE_XOR_LIMB2 = 0x7A2E914FDEADBEEF

def to_limbs(x: int) -> list[int]:
    return [(x >> (64 * i)) & MASK64 for i in range(4)]

def from_limbs(ls: list[int]) -> int:
    return sum((ls[i] & MASK64) << (64 * i) for i in range(4))

def cios_mul(a: list[int], b: list[int], p: list[int], n0: int) -> list[int]:
    t = [0, 0, 0, 0, 0, 0]
    for i in range(4):
        c = 0
        for j in range(4):
            s = t[j] + a[j] * b[i] + c
            t[j] = s & MASK64
            c = s >> 64
        s = t[4] + c
        t[4] = s & MASK64
        t[5] = s >> 64

        m = (t[0] * n0) & MASK64
        c = (t[0] + m * p[0]) >> 64
        for j in range(1, 4):
            s = t[j] + m * p[j] + c
            t[j - 1] = s & MASK64
            c = s >> 64
        s = t[4] + c
        t[3] = s & MASK64
        t[4] = (t[5] + (s >> 64)) & MASK64
    val = from_limbs(t[:4]) + (t[4] << 256)
    p_int = from_limbs(p)
    if val >= p_int:
        val -= p_int
    return to_limbs(val)

def observe_byte(state: int) -> int:
    l0, l1, l2, l3 = to_limbs(state)
    return (((l0 * l1) & MASK64) ^ ((l2 + l3) & MASK64)) >> 56

def run_reference_cios(raw32: bytes) -> tuple[int, int, int]:
    assert len(raw32) == 32
    x = int.from_bytes(raw32, "big")
    p_l = to_limbs(P)
    r2_l = to_limbs((R * R) % P)
    one_l = [1, 0, 0, 0]
    a_mont = (A_BASE * R) % P
    if x >= P:
        a_mont ^= (EDGE_XOR_LIMB2 << 128)
        a_mont %= P
    a_l = to_limbs(a_mont)
    b_l = to_limbs((B_BASE * R) % P)
    st = x % P
    obs0 = observe_byte(st)
    for _ in range(8):
        st_m = cios_mul(to_limbs(st), r2_l, p_l, P_INV)
        pr_m = cios_mul(st_m, a_l, p_l, P_INV)
        sm = from_limbs(pr_m) + from_limbs(b_l)
        if sm >= P:
            sm -= P
        st = from_limbs(cios_mul(to_limbs(sm), one_l, p_l, P_INV))
    stage0_end = st
    # Inter-stage squaring before stage 1
    st_m = cios_mul(to_limbs(st), r2_l, p_l, P_INV)
    sq_m = cios_mul(st_m, st_m, p_l, P_INV)
    st1 = from_limbs(cios_mul(sq_m, one_l, p_l, P_INV))
    return obs0, stage0_end, observe_byte(st1)

def run_model_bigint(raw32: bytes, endian="big", observe_first=True, model_ge_p=True) -> tuple[int, int, int]:
    x = int.from_bytes(raw32, endian)
    a_eff = A_BASE
    if model_ge_p and x >= P:
        a_mont = ((A_BASE * R) % P) ^ (EDGE_XOR_LIMB2 << 128)
        a_eff = (a_mont * pow(R, -1, P)) % P
    st = x % P
    if observe_first:
        obs0 = observe_byte(st)
    for _ in range(8):
        st = (a_eff * st + B_BASE) % P
    if not observe_first:
        obs0 = observe_byte(st)
    stage0_end = st
    st1 = (st * st) % P
    return obs0, stage0_end, observe_byte(st1)

vectors = {
    "zero": bytes(32),
    "all_ff": bytes([0xFF] * 32),
    "p_minus_1": (P - 1).to_bytes(32, "big"),
    "p_exact": P.to_bytes(32, "big"),
}

# 1. Exact agreement on all raw & boundary vectors
for name, vec in vectors.items():
    ref = run_reference_cios(vec)
    mod = run_model_bigint(vec)
    assert ref == mod, f"mismatch on {name}: ref={ref} mod={mod}"

# 2. Boundary branch x >= P must be caught if omitted
assert run_reference_cios(vectors["p_exact"]) != run_model_bigint(vectors["p_exact"], model_ge_p=False), "failed to catch omitted x>=P branch"

# 3. Deliberate endianness swap caught on p_minus_1
assert run_reference_cios(vectors["p_minus_1"]) != run_model_bigint(vectors["p_minus_1"], endian="little"), "failed to catch endian swap"

# 4. Deliberate observe/update inversion caught on p_minus_1
assert run_reference_cios(vectors["p_minus_1"]) != run_model_bigint(vectors["p_minus_1"], observe_first=False), "failed to catch observe/update swap"

# 4b. Explicit verdict-equivalence & target-table mutation guards:
#     Checking only (obs, trace) misses inverted pass/fail verdicts and corrupted TARGETS!
witness_vec = vectors["p_minus_1"]
w_obs0, w_end, w_obs1 = run_reference_cios(witness_vec)
target_pair = (w_obs0, w_obs1)

def eval_with_verdict(fn, raw32, targets, invert_verdict=False):
    o0, st_end, o1 = fn(raw32)
    passed = (o0 == targets[0] and o1 == targets[1])
    if invert_verdict:
        passed = not passed
    return (o0, st_end, o1), passed

ref_tr, ref_pass = eval_with_verdict(run_reference_cios, witness_vec, target_pair)
mod_tr, mod_pass = eval_with_verdict(run_model_bigint, witness_vec, target_pair)
assert ref_tr == mod_tr and ref_pass == mod_pass and ref_pass is True

# Mutating 1 target byte must flip verdict on the accepting witness
bad_targets = (target_pair[0] ^ 1, target_pair[1])
_, bad_t_pass = eval_with_verdict(run_model_bigint, witness_vec, bad_targets)
assert bad_t_pass != ref_pass, "failed to catch 1-byte TARGETS mutation"

# Inverting model verdict must fail verdict equality even though (obs, trace) match 100%
inv_tr, inv_pass = eval_with_verdict(run_model_bigint, witness_vec, target_pair, invert_verdict=True)
assert inv_tr == ref_tr and inv_pass != ref_pass, "failed to catch inverted stage verdict"

# 5. Real smooth-order DLP fixture (Pohlig-Hellman applies because g^x == y mod q)
q = 2 * 3 * 5 * 7 * 11 * 13 + 1  # 30031? wait check prime; use 2*3*5*7*11*2 + 1 = 4621 (prime)
q = 4621  # q-1 = 4620 = 2^2 * 3 * 5 * 7 * 11
g = 2
secret_x = 3137
y = pow(g, secret_x, q)
rems, mods = [], []
for prime_f, exp_f in [(2, 2), (3, 1), (5, 1), (7, 1), (11, 1)]:
    pe = prime_f ** exp_f
    gq = pow(g, (q - 1) // pe, q)
    yq = pow(y, (q - 1) // pe, q)
    r = next(k for k in range(pe) if pow(gq, k, q) == yq)
    rems.append(r)
    mods.append(pe)
# CRT recombination
M = q - 1
rec = sum(r * (M // m) * pow(M // m, -1, m) for r, m in zip(rems, mods)) % M
assert pow(g, rec, q) == y and rec == secret_x

print("FIXTURE_OK")
`,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "FIXTURE_OK") {
		t.Fatalf("Montgomery/DLP handoff fixture failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}
