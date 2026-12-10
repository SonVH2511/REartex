package re

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMBASkillIdentities_ParsedDirectlyFromMarkdown reads the actual MBA table
// from skills/re-packers-and-obfuscation/SKILL.md and proves every identity on
// all 65,536 8-bit pairs plus 64-bit Z3 equivalence — and confirms a deliberate
// wrong-identity mutation ((x ^ (~y)) + 2*(x | y) + 1 == x - y) fails cleanly.
func TestMBASkillIdentities_ParsedDirectlyFromMarkdown(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "skills", "re-packers-and-obfuscation", "SKILL.md"))
	if err != nil {
		t.Fatalf("read re-packers-and-obfuscation skill: %v", err)
	}
	md := string(raw)
	anchor := "### 4.3 Common MBA Algebraic Identities"
	idx := strings.Index(md, anchor)
	if idx < 0 {
		t.Fatalf("missing section %q in SKILL.md", anchor)
	}
	block := extractFirstFencedBlock(md[idx:], "text")
	if block == "" {
		t.Fatalf("missing ```text block under %q", anchor)
	}

	var exprLines []string
	for _, ln := range strings.Split(block, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && strings.Contains(ln, "==") {
			exprLines = append(exprLines, ln)
		}
	}
	if len(exprLines) < 7 {
		t.Fatalf("expected >=7 MBA identities in SKILL.md, got %d: %v", len(exprLines), exprLines)
	}

	pyLines := strings.Join(exprLines, "\n")
	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 25 * time.Second,
		Script: `
import z3

IDENTITIES = """` + pyLines + `""".strip().splitlines()

def check_8bit(lhs_s: str, rhs_s: str) -> int:
    bad = 0
    for x in range(256):
        for y in range(256):
            lv = eval(lhs_s, {"__builtins__": {}}, {"x": x, "y": y}) & 0xFF
            rv = eval(rhs_s, {"__builtins__": {}}, {"x": x, "y": y}) & 0xFF
            if lv != rv:
                bad += 1
    return bad

def check_z3_64(lhs_s: str, rhs_s: str) -> bool:
    x, y = z3.BitVecs("x y", 64)
    s = z3.Solver()
    lv = eval(lhs_s, {"__builtins__": {}}, {"x": x, "y": y})
    rv = eval(rhs_s, {"__builtins__": {}}, {"x": x, "y": y})
    s.add(lv != rv)
    return s.check() == z3.unsat

for line in IDENTITIES:
    lhs, rhs = [p.strip() for p in line.split("==", 1)]
    bad = check_8bit(lhs, rhs)
    assert bad == 0, f"8-bit failure ({bad}/65536) on: {line}"
    assert check_z3_64(lhs, rhs), f"64-bit Z3 counterexample on: {line}"

# Mutation guard: the old buggy identity MUST be caught by both checks!
mut_lhs, mut_rhs = "(x ^ (~y)) + 2 * (x | y) + 1", "x - y"
mut_bad = check_8bit(mut_lhs, mut_rhs)
assert mut_bad == 65024, f"expected 65024 failing 8-bit pairs on mutated identity, got {mut_bad}"
assert not check_z3_64(mut_lhs, mut_rhs), "Z3 failed to catch mutated MBA identity"

print(f"MBA_VERIFIED count={len(IDENTITIES)} mut_bad={mut_bad}")
`,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "MBA_VERIFIED") {
		t.Fatalf("MBA verification failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}

// TestCryptoSkillZ3Example_RunsVerbatimAndChecksRawAndMultiSolution extracts
// the exact Z3 code block from skills/re-solvers-and-crypto/SKILL.md and runs
// it directly in Python so doc regressions fail CI immediately.
func TestCryptoSkillZ3Example_RunsVerbatimAndChecksRawAndMultiSolution(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "skills", "re-solvers-and-crypto", "SKILL.md"))
	if err != nil {
		t.Fatalf("read re-solvers-and-crypto skill: %v", err)
	}
	md := string(raw)
	anchor := "## 4. Production Z3 `BitVec` Discipline"
	idx := strings.Index(md, anchor)
	if idx < 0 {
		t.Fatalf("missing section %q in SKILL.md", anchor)
	}
	code := extractFirstFencedBlock(md[idx:], "python")
	if code == "" {
		t.Fatalf("missing ```python block under %q", anchor)
	}
	if !strings.Contains(code, "CONFIRMED_PRINTABLE_ASCII = False") {
		t.Fatalf("Z3 block must default CONFIRMED_PRINTABLE_ASCII = False")
	}

	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 20 * time.Second,
		Script:  code + "\nprint('Z3_DOC_BLOCK_OK')\n",
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "Z3_DOC_BLOCK_OK") {
		t.Fatalf("verbatim Z3 skill block failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}

func extractFirstFencedBlock(s, lang string) string {
	openFence := "```" + lang
	start := strings.Index(s, openFence)
	if start < 0 {
		return ""
	}
	rest := s[start+len(openFence):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[nl+1:]
	}
	end := strings.Index(rest, "\n```")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(rest[:end], "\r\n", "\n"))
}

// TestCryptoSkillGF2Fixtures_DegenerateAndSparseDefect verifies the exact byte-domain
// fixtures documented in skills/re-solvers-and-crypto/SKILL.md §3:
//  1. Input-dependent rotation count does NOT automatically imply non-affineness:
//     F(x) = rol8(x, 2 if x==255 else 1) equals rol8(x, 1) on all 256 bytes (0/65,536 violations).
//  2. Sparse-defect trap: G(x) = (x^1) if x==0xAB else x violates GF(2)-affineness on
//     exactly 762/65,536 pairs (~1.16%), so 3 independent random pairs miss it ~96.55% of the time.
func TestCryptoSkillGF2Fixtures_DegenerateAndSparseDefect(t *testing.T) {
	rol8 := func(x byte, r uint) byte {
		r &= 7
		return byte((uint(x) << r) | (uint(x) >> (8 - r)))
	}

	// Fixture 1: input-dependent count that is still globally GF(2)-affine.
	fDegenerate := func(x byte) byte {
		if x == 255 {
			return rol8(x, 2)
		}
		return rol8(x, 1)
	}
	for i := 0; i < 256; i++ {
		x := byte(i)
		if fDegenerate(x) != rol8(x, 1) {
			t.Fatalf("fDegenerate(%d)=%d != rol8(%d,1)=%d", x, fDegenerate(x), x, rol8(x, 1))
		}
	}
	f0 := fDegenerate(0)
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			lhs := fDegenerate(byte(a^b)) ^ f0
			rhs := fDegenerate(byte(a)) ^ fDegenerate(byte(b))
			if lhs != rhs {
				t.Fatalf("unexpected affine violation in fDegenerate at (%d,%d)", a, b)
			}
		}
	}

	// Fixture 2: single-point defect at 0xAB -> exactly 762 / 65,536 violating pairs.
	gSparse := func(x byte) byte {
		if x == 0xAB {
			return x ^ 1
		}
		return x
	}
	g0 := gSparse(0)
	violations := 0
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if (gSparse(byte(a^b)) ^ g0) != (gSparse(byte(a)) ^ gSparse(byte(b))) {
				violations++
			}
		}
	}
	if violations != 762 {
		t.Fatalf("sparse defect violation count = %d, want 762 out of 65536", violations)
	}
	miss1 := 1.0 - float64(violations)/65536.0
	miss3 := miss1 * miss1 * miss1
	if miss3 < 0.965 || miss3 > 0.966 {
		t.Fatalf("3-pair miss probability = %.6f, want ~0.9655", miss3)
	}

	// Ensure skill doc reflects the calibrated epistemic rule and anti-decoy-brute rule.
	raw, err := os.ReadFile(filepath.Join("..", "skills", "re-solvers-and-crypto", "SKILL.md"))
	if err != nil {
		t.Fatalf("read crypto skill: %v", err)
	}
	txt := string(raw)
	for _, want := range []string{
		"Treat input-dependent shift/rotate counts as an OPEN question",
		"rol8(x, 2 if x == 255 else 1)",
		"762 / 65,536",
		"96.55%",
		"Do NOT Brute-Force Confirmed Honeypots",
		"NOT a mandatory checklist",
		"Report three distinct fidelity layers separately",
		"Claim-by-Claim Corrections",
		"Never cite a backend `activity_id` for bounds wider than that activity actually ran",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("skills/re-solvers-and-crypto/SKILL.md missing expected guidance %q", want)
		}
	}
	if strings.Contains(txt, "Check these **6 pivot axes** before declaring a dead end") {
		t.Errorf("skills/re-solvers-and-crypto/SKILL.md should not mandate checking all 6 pivot axes as a checklist")
	}
}

// TestCryptoSkillLatticeExample_RunsVerbatimAndNoChallengeOverfit verifies:
//  1. The runnable lattice HNP example under §5B executes verbatim in Python via python-flint.
//  2. General unknown/hybrid cryptanalysis thinking guidance (§5A, §5B, epistemic calibration) is present.
//  3. Challenge-specific formula hints/anchors (e.g. exact custom mixer formulas) are NOT baked into the skill.
func TestCryptoSkillLatticeExample_RunsVerbatimAndNoChallengeOverfit(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "skills", "re-solvers-and-crypto", "SKILL.md"))
	if err != nil {
		t.Fatalf("read re-solvers-and-crypto skill: %v", err)
	}
	md := string(raw)

	for _, want := range []string{
		"## 4B. Auto-Promoted Solver Runs & Atomic Checkpoints",
		"## 5A. Unknown & Hybrid Crypto",
		"## 5B. Lattice Reduction & Algebraic Solver Cookbook (Runtime-Aware)",
		"Runtime Commit, Anti-Over-Benchmarking & Execution Budget",
		"Commit to ONE runtime by problem class",
		"at most ONE short timing probe (`<= 20s`)",
		"auto-promotes it seamlessly to a live background solver job",
		"Domain-Crossing Map & Obstruction Isolation",
		"Build a Scaled-Down Toy Laboratory",
		"Check the Gaussian Heuristic BEFORE Running BKZ",
		"Keep three claims strictly separate",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("skills/re-solvers-and-crypto/SKILL.md missing general methodology marker %q", want)
		}
	}
	for _, overfit := range []string{
		"(((l0*l1) mod 2^64) ^ ((l2+l3) mod 2^64)) >> 56",
		"64-hex / 32-byte Montgomery",
		"affine+squaring iteration with nonlinear byte leakage",
		"synthetic-private-fixture",
	} {
		if strings.Contains(md, overfit) {
			t.Errorf("skills/re-solvers-and-crypto/SKILL.md contains overfit challenge-specific hint %q", overfit)
		}
	}

	anchor := "## 5B. Lattice Reduction & Algebraic Solver Cookbook (Runtime-Aware)"
	idx := strings.Index(md, anchor)
	if idx < 0 {
		t.Fatalf("missing section %q", anchor)
	}
	code := extractFirstFencedBlock(md[idx:], "python")
	if code == "" {
		t.Fatalf("missing ```python block under %q", anchor)
	}

	env := ProbePythonSolverEnv(context.Background())
	hasFlint := false
	for _, p := range env.Packages {
		if p.Name == "python-flint" && p.Installed {
			hasFlint = true
			break
		}
	}
	if !hasFlint {
		t.Skip("python-flint not installed; skipping verbatim lattice HNP execution")
	}

	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 20 * time.Second,
		Script:  code + "\nprint('LATTICE_DOC_BLOCK_OK', hex(recovered))\n",
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "LATTICE_DOC_BLOCK_OK") {
		t.Fatalf("verbatim lattice skill block failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}
