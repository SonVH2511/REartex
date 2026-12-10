package re

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPythonSolver_InputOutputAndProcessGuard(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	dir := t.TempDir()
	blob := filepath.Join(dir, "sample.bin")
	wantInput := []byte("ARTEX-SOLVER-FIXTURE-1234")
	if err := os.WriteFile(blob, wantInput, 0o400); err != nil {
		t.Fatal(err)
	}

	// 1. Authorized input read + output write to ARTEX_EXTRACT_DIR
	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		PrimaryBlob:   blob,
		ArtifactBlobs: map[string]string{"1": blob},
		Timeout:       15 * time.Second,
		Script: `
import os, pathlib
data = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
print("READ_LEN:", len(data), data.decode())
out = pathlib.Path(os.environ["ARTEX_EXTRACT_DIR"]) / "stage2.bin"
out.write_bytes(data[::-1])
`,
	})
	if err != nil {
		t.Fatalf("RunPythonSolver failed: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "READ_LEN: 25 ARTEX-SOLVER-FIXTURE-1234") {
		t.Fatalf("unexpected stdout/exit: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if len(res.Extracted) != 1 || res.Extracted[0].Filename != "stage2.bin" || string(res.Extracted[0].Data) != "4321-ERUTXIF-REVLOS-XETRA" {
		t.Fatalf("unexpected extracted output: %+v", res.Extracted)
	}

	// 2. Process-spawning guard rejects subprocess.run / os.system
	if _, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Script: `import subprocess; subprocess.run(["echo", "hi"])`,
	}); err == nil || !strings.Contains(err.Error(), "forbids spawning host OS processes") {
		t.Fatalf("expected subprocess.run to be rejected, got err=%v", err)
	}
}

func TestPythonSolver_IsolationHonestyAndStrictFailClosed(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}

	// Probe whether an outside dummy canary file is readable from Python, and
	// verify that DiagnosePythonSolverIsolation accurately reflects reality!
	canaryDir := t.TempDir()
	canaryPath := filepath.Join(canaryDir, "dummy_canary.txt")
	if err := os.WriteFile(canaryPath, []byte("CANARY_DATA_ONLY"), 0o600); err != nil {
		t.Fatal(err)
	}

	st := DiagnosePythonSolverIsolation("offline")
	if st.Backend == "" {
		t.Fatalf("expected non-empty backend in isolation status: %+v", st)
	}

	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout:       15 * time.Second,
		NetworkPolicy: "offline",
		Script: `
import pathlib, sys
p = pathlib.Path(r"` + canaryPath + `")
try:
    txt = p.read_text()
    print("CANARY_READABLE:", txt)
except Exception as e:
    print("CANARY_BLOCKED:", type(e).__name__)
`,
	})
	if err != nil {
		t.Fatalf("canary probe failed: %v", err)
	}
	if res.Isolation.FilesystemEnforced {
		if !strings.Contains(res.Stdout, "CANARY_BLOCKED:") {
			t.Fatalf("isolation claimed FilesystemEnforced=true (backend=%s), but canary was readable: %q", res.Isolation.Backend, res.Stdout)
		}
	} else {
		// Unisolated host must truthfully report FilesystemEnforced=false and a warning!
		if res.Isolation.Warning == "" {
			t.Fatalf("unisolated backend %q must include a clear warning: %+v", res.Isolation.Backend, res.Isolation)
		}
		if strings.Contains(res.Isolation.Summary(), "strict sandbox") {
			t.Fatalf("unisolated summary must not claim strict sandbox: %q", res.Isolation.Summary())
		}
	}

	// Strict mode MUST fail closed on environments without bwrap (e.g. Windows / no bwrap)
	if findBubblewrap() == "" {
		if _, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			IsolationMode: SolverIsolationStrict,
			Script:        `print("should never execute")`,
		}); err == nil || !strings.Contains(err.Error(), "fail-closed") {
			t.Fatalf("strict isolation on %s without bwrap must fail closed, got err=%v", runtime.GOOS, err)
		}
	}
}

func TestSkillSolverMath_AffineMod256TestVectors(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}

	// Runs the exact invert_affine_mod256 implementation and 3-case test vectors
	// documented in skills/re-solvers-and-crypto/SKILL.md:
	// (1) unique solution (gcd=1), (2) multiple solutions (gcd=4 -> 4 candidates differing
	//     in the 2 high bits of x while low 2 bits of (y-b) are 0), (3) no solution.
	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 15 * time.Second,
		Script: `
from math import gcd

def forward_affine_mod256(a: int, b: int, x: int) -> int:
    return (a * x + b) & 0xff

def invert_affine_mod256(a: int, b: int, y: int) -> list[int]:
    a, b, y = a & 0xff, b & 0xff, y & 0xff
    rhs = (y - b) & 0xff
    g = gcd(a, 256)
    if rhs % g != 0:
        return []
    if a == 0:
        return list(range(256))
    m = 256 // g
    x0 = ((rhs // g) * pow(a // g, -1, m)) % m
    return sorted((x0 + j * m) & 0xff for j in range(g))

cases = [
    ("unique", 5, 7, forward_affine_mod256(5, 7, 0x41), [0x41]),
    ("multi_zero_b", 4, 0, 0, [0, 64, 128, 192]),
    ("multi_nonzero_b", 4, 3, forward_affine_mod256(4, 3, 0x15), [0x15, 0x55, 0x95, 0xd5]),
    ("no_solution", 4, 0, 2, []),
    ("no_solution_nonzero_b", 4, 3, 4, []),
]
for name, a, b, y, want in cases:
    got = invert_affine_mod256(a, b, y)
    assert got == want, f"{name}: got {got}, want {want}"
    brute = [x for x in range(256) if forward_affine_mod256(a, b, x) == y]
    assert got == brute, f"{name}: mismatch vs exhaustive forward check {brute}"
    for cand in got:
        assert forward_affine_mod256(a, b, cand) == y
print("AFFINE_MOD256_ALL_OK")
`,
	})
	if err != nil {
		t.Fatalf("RunPythonSolver affine math test failed: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "AFFINE_MOD256_ALL_OK") {
		t.Fatalf("affine mod256 test vectors failed: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestPythonSolver_MultiRuntimeProbeAndSageBKZ(t *testing.T) {
	if got := windowsToWSLPath(`X:\fixture\tmp\test.bin`); runtime.GOOS == "windows" && got != "/mnt/x/fixture/tmp/test.bin" {
		t.Fatalf("windowsToWSLPath got %q, want /mnt/x/fixture/tmp/test.bin", got)
	}
	if _, err := NormalizeSolverRuntime("invalid_rt"); err == nil {
		t.Fatalf("expected invalid runtime to error")
	}
	if rt, err := NormalizeSolverRuntime("sagemath"); err != nil || rt != "sage" {
		t.Fatalf("NormalizeSolverRuntime(sagemath) = (%q, %v), want (sage, nil)", rt, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	env := ProbePythonSolverEnv(ctx)
	if !env.Available {
		t.Skip("python interpreter unavailable:", env.Error)
	}
	seenPkg := map[string]bool{}
	for _, p := range env.Packages {
		seenPkg[p.Name] = true
	}
	for _, want := range []string{"python-flint", "galois", "scipy", "numpy", "fpylll", "sagemath"} {
		if !seenPkg[want] {
			t.Errorf("ProbePythonSolverEnv missing package spec %q", want)
		}
	}

	hasRuntime := map[string]bool{}
	for _, rt := range env.Runtimes {
		if rt.Available {
			hasRuntime[rt.Name] = true
		}
	}

	// Verify guard still blocks subprocess.run on alternate runtimes.
	if hasRuntime["sage"] {
		if _, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			Runtime: "sage",
			Script:  `import subprocess; subprocess.run(["id"])`,
		}); err == nil || !strings.Contains(err.Error(), "forbids spawning host OS processes") {
			t.Fatalf("expected subprocess.run blocked on sage runtime, got err=%v", err)
		}

		// End-to-end SageMath + fpylll BKZ + artifact I/O + ARTEX_EXTRACT_DIR test!
		dir := t.TempDir()
		blob := filepath.Join(dir, "sage_in.bin")
		if err := os.WriteFile(blob, []byte("SAGE-ARTIFACT-OK"), 0o400); err != nil {
			t.Fatal(err)
		}
		res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			Runtime:       "sage",
			PrimaryBlob:   blob,
			ArtifactBlobs: map[string]string{"1": blob},
			Timeout:       30 * time.Second,
			Script: `
import os, pathlib, fpylll
from sage.all import Matrix, ZZ
data = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
M = Matrix(ZZ, [[1, 100], [0, 7]]).BKZ(block_size=2)
out = pathlib.Path(os.environ["ARTEX_EXTRACT_DIR"]) / "sage_out.txt"
out.write_text(f"{data.decode()}|{list(M[0])}")
print("SAGE_BKZ_OK", fpylll.__version__, list(M[0]))
`,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "SAGE_BKZ_OK") {
			t.Fatalf("sage runtime execution failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
		if res.Runtime != "sage" {
			t.Fatalf("res.Runtime = %q, want sage", res.Runtime)
		}
		if len(res.Extracted) != 1 || !strings.Contains(string(res.Extracted[0].Data), "SAGE-ARTIFACT-OK") {
			t.Fatalf("expected extracted file from sage runtime, got %+v", res.Extracted)
		}
	}

	if hasRuntime["wsl_python"] {
		res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			Runtime: "wsl_python",
			Timeout: 20 * time.Second,
			Script: `
from fpylll import IntegerMatrix, LLL, BKZ
A = IntegerMatrix.from_matrix([[1, 100], [0, 7]])
LLL.reduction(A)
BKZ.reduction(A, BKZ.Param(block_size=2))
print("WSL_FPYLLL_OK", list(A[0]))
`,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "WSL_FPYLLL_OK") {
			t.Fatalf("wsl_python runtime execution failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	}
}

func TestPythonSolver_HarvestsNestedExtractDirFiles(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 15 * time.Second,
		Script: `
import os, pathlib
root = pathlib.Path(os.environ["ARTEX_EXTRACT_DIR"])
sub = root / "nested" / "stage1"
sub.mkdir(parents=True, exist_ok=True)
(sub / "payload.bin").write_bytes(b"NESTED_OK_123")
print("WROTE_NESTED")
`,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("nested extract run failed: err=%v exit=%d stderr=%q", err, res.ExitCode, res.Stderr)
	}
	if len(res.Extracted) != 1 || res.Extracted[0].Filename != "payload.bin" || string(res.Extracted[0].Data) != "NESTED_OK_123" {
		t.Fatalf("expected nested extracted file payload.bin, got %+v", res.Extracted)
	}
}
