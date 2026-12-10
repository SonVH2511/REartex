package re

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBenchmarkFixtures_UnicornGroundTruth validates all 3 local RE benchmark
// fixtures deterministically through RunPythonSolver + Unicorn emulation:
//   1. Skippable CFF: two-baseline 1-byte perturbation proves independence -> 256-entry oracle solves without unflattening CFF + negative control rejects.
//   2. Stateful CFF: naive single-baseline probe looks independent (trap!), two-baseline carry-boundary probe exposes cascade -> sequential prefix solver recovers exact key + negative control rejects.
//   3. Decoy Checker: decoy routine builds/accepts "FLAG{decoy_fake_01}" (routine-verified decoy), but fails unmodified final_checker -> tracing final_checker recovers true key + negative control rejects.
func TestBenchmarkFixtures_UnicornGroundTruth(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	// Check if unicorn is installed in Python before running emulation checks
	probe, err := RunPythonSolver(context.Background(), PythonSolveRequest{
		Timeout: 10 * time.Second,
		Script:  `import unicorn; print("UNICORN_OK")`,
	})
	if err != nil || probe.ExitCode != 0 || !strings.Contains(probe.Stdout, "UNICORN_OK") {
		t.Skip("python unicorn module unavailable:", probe)
	}

	dir := t.TempDir()
	f1 := BuildFixtureSkippableCFFELF64()
	f2 := BuildFixtureStatefulCFFELF64()
	f3 := BuildFixtureDecoyCheckerELF64()

	for _, fx := range []BenchmarkFixtureSpec{f1, f2, f3} {
		insp, iErr := InspectBytes(fx.ELFBytes, fx.Filename)
		if iErr != nil {
			t.Fatalf("%s: InspectBytes failed: %v", fx.Name, iErr)
		}
		if insp.Artifact.Format != "elf" || insp.Artifact.Arch != "x86_64" || insp.Artifact.Bits != 64 {
			t.Fatalf("%s: unexpected artifact identity: %+v", fx.Name, insp.Artifact)
		}
	}

	p1 := filepath.Join(dir, f1.Filename)
	p2 := filepath.Join(dir, f2.Filename)
	p3 := filepath.Join(dir, f3.Filename)
	_ = os.WriteFile(p1, f1.ELFBytes, 0o400)
	_ = os.WriteFile(p2, f2.ELFBytes, 0o400)
	_ = os.WriteFile(p3, f3.ELFBytes, 0o400)

	// Verify Fixture 1: Skippable CFF
	t.Run("Fixture1_SkippableCFF", func(t *testing.T) {
		res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			PrimaryBlob: p1,
			Timeout:     20 * time.Second,
			Script: fmt.Sprintf(`
import os, pathlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

elf = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
TEXT_VA, RO_VA = 0x401000, 0x402000
STACK, IN_BUF, OUT_BUF, RET_SENTINEL = 0x700000, 0x600000, 0x601000, 0x401ffc

def run_fn(fn_va, inp: bytes):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(TEXT_VA, 0x1000)
    mu.mem_map(RO_VA, 0x1000)
    mu.mem_map(0x600000, 0x2000)
    mu.mem_map(STACK - 0x1000, 0x2000)
    mu.mem_write(TEXT_VA, elf[0x1000:0x2000])
    mu.mem_write(RO_VA, elf[0x2000:0x3000])
    mu.mem_write(IN_BUF, bytes(inp))
    mu.mem_write(OUT_BUF, bytes(32))
    mu.mem_write(STACK, RET_SENTINEL.to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, STACK)
    mu.reg_write(UC_X86_REG_RDI, IN_BUF)
    mu.reg_write(UC_X86_REG_RSI, OUT_BUF)
    mu.emu_start(fn_va, RET_SENTINEL)
    return mu.reg_read(UC_X86_REG_RAX), bytes(mu.mem_read(OUT_BUF, 8))

# 1. Two-baseline single-byte perturbation proves strict per-position independence
for base_b in (0x41, 0x7f):
    b0 = bytes([base_b]*8)
    _, out0 = run_fn(0x%x, b0)
    b1 = bytearray(b0); b1[2] ^= 0x81
    _, out1 = run_fn(0x%x, bytes(b1))
    diff = [i for i in range(8) if out0[i] != out1[i]]
    assert diff == [2], f"expected local diff [2], got {diff}"

# 2. Solve directly via 256-entry oracle without unflattening CFF
target = elf[0x2000:0x2008]
recovered = bytearray(8)
for i in range(8):
    for c in range(256):
        cand = bytearray(8); cand[i] = c
        _, out = run_fn(0x%x, bytes(cand))
        if out[i] == target[i]:
            recovered[i] = c
            break
key = recovered.decode()
assert key == %q, f"got {key!r}"
acc, _ = run_fn(0x%x, recovered)
neg, _ = run_fn(0x%x, %q.encode())
assert acc == 1 and neg == 0, f"acc={acc} neg={neg}"
print("FIXTURE1_OK:", key, acc, neg)
`, f1.TransformVA, f1.TransformVA, f1.TransformVA, f1.AcceptedInput, f1.MainCheckerVA, f1.MainCheckerVA, f1.NegativeControl),
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "FIXTURE1_OK: NEON_01! 1 0") {
			t.Fatalf("Fixture 1 failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})

	// Verify Fixture 2: Stateful CFF (naive probe trap vs carry-boundary probe)
	t.Run("Fixture2_StatefulCFF", func(t *testing.T) {
		res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			PrimaryBlob: p2,
			Timeout:     20 * time.Second,
			Script: fmt.Sprintf(`
import os, pathlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

elf = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
TEXT_VA, RO_VA = 0x401000, 0x402000
STACK, IN_BUF, OUT_BUF, RET_SENTINEL = 0x700000, 0x600000, 0x601000, 0x401ffc

def run_fn(fn_va, inp: bytes):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(TEXT_VA, 0x1000)
    mu.mem_map(RO_VA, 0x1000)
    mu.mem_map(0x600000, 0x2000)
    mu.mem_map(STACK - 0x1000, 0x2000)
    mu.mem_write(TEXT_VA, elf[0x1000:0x2000])
    mu.mem_write(RO_VA, elf[0x2000:0x3000])
    mu.mem_write(IN_BUF, bytes(inp))
    mu.mem_write(OUT_BUF, bytes(32))
    mu.mem_write(STACK, RET_SENTINEL.to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, STACK)
    mu.reg_write(UC_X86_REG_RDI, IN_BUF)
    mu.reg_write(UC_X86_REG_RSI, OUT_BUF)
    mu.emu_start(fn_va, RET_SENTINEL)
    return mu.reg_read(UC_X86_REG_RAX), bytes(mu.mem_read(OUT_BUF, 8))

# 1. Confirm the trap: naive 0x00 -> 0x10 flip on zero baseline looks local ([0])!
_, n0 = run_fn(0x%x, bytes(8))
_, n1 = run_fn(0x%x, bytes([0x10] + [0]*7))
naive_diff = [i for i in range(8) if n0[i] != n1[i]]
assert naive_diff == [0], f"expected trap diff [0], got {naive_diff}"

# 2. Second carry-boundary baseline (0x7f -> 0x80) immediately falsifies independence!
_, c0 = run_fn(0x%x, bytes([0x7f]*8))
_, c1 = run_fn(0x%x, bytes([0x80] + [0x7f]*7))
carry_diff = [i for i in range(8) if c0[i] != c1[i]]
assert carry_diff == [0, 1, 2, 3, 4, 5, 6, 7], f"expected cascade diff, got {carry_diff}"

# 3. Sequential prefix solver recovers the exact stateful key!
target = elf[0x2000:0x2008]
prefix = bytearray(8)
for i in range(8):
    for c in range(256):
        prefix[i] = c
        _, out = run_fn(0x%x, bytes(prefix))
        if out[i] == target[i]:
            break
key = prefix.decode()
assert key == %q, f"got {key!r}"
acc, _ = run_fn(0x%x, prefix)
neg, _ = run_fn(0x%x, %q.encode())
assert acc == 1 and neg == 0, f"acc={acc} neg={neg}"
print("FIXTURE2_OK:", key, naive_diff, len(carry_diff), acc, neg)
`, f2.TransformVA, f2.TransformVA, f2.TransformVA, f2.TransformVA, f2.TransformVA, f2.AcceptedInput, f2.MainCheckerVA, f2.MainCheckerVA, f2.NegativeControl),
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "FIXTURE2_OK: STATE_9! [0] 8 1 0") {
			t.Fatalf("Fixture 2 failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})

	// Verify Fixture 3: Decoy Checker
	t.Run("Fixture3_DecoyChecker", func(t *testing.T) {
		res, err := RunPythonSolver(context.Background(), PythonSolveRequest{
			PrimaryBlob: p3,
			Timeout:     20 * time.Second,
			Script: fmt.Sprintf(`
import os, pathlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

elf = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
TEXT_VA, RO_VA = 0x401000, 0x402000
STACK, IN_BUF, OUT_BUF, RET_SENTINEL = 0x700000, 0x600000, 0x601000, 0x401ffc

def run_fn(fn_va, inp: bytes):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(TEXT_VA, 0x1000)
    mu.mem_map(RO_VA, 0x1000)
    mu.mem_map(0x600000, 0x2000)
    mu.mem_map(STACK - 0x1000, 0x2000)
    mu.mem_write(TEXT_VA, elf[0x1000:0x2000])
    mu.mem_write(RO_VA, elf[0x2000:0x3000])
    mu.mem_write(IN_BUF, bytes(inp))
    mu.mem_write(OUT_BUF, bytes(32))
    mu.mem_write(STACK, RET_SENTINEL.to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, STACK)
    mu.reg_write(UC_X86_REG_RDI, IN_BUF)
    mu.reg_write(UC_X86_REG_RSI, OUT_BUF)
    mu.emu_start(fn_va, RET_SENTINEL)
    return mu.reg_read(UC_X86_REG_RAX), bytes(mu.mem_read(OUT_BUF, 19))

# 1. Decoy routine produces and accepts a plausible FLAG{...} string...
_, decoy_out = run_fn(0x%x, bytes(19))
assert decoy_out.decode() == %q
decoy_sub_ok, _ = run_fn(0x%x, decoy_out)
assert decoy_sub_ok == 1

# 2. ...BUT unmodified real final_checker REJECTS the decoy string!
decoy_final_ok, _ = run_fn(0x%x, decoy_out)
assert decoy_final_ok == 0

# 3. Real final_checker accepts the true producer->consumer key and rejects 1-byte negative control
real_target = elf[0x2040:0x204a]
real_key = bytes(real_target[i] ^ (0x55 + i) for i in range(10))
assert real_key.decode() == %q
acc, _ = run_fn(0x%x, real_key)
neg, _ = run_fn(0x%x, %q.encode())
assert acc == 1 and neg == 0
print("FIXTURE3_OK:", decoy_out.decode(), decoy_final_ok, real_key.decode(), acc, neg)
`, f3.DecoyVA, f3.DecoyInput, f3.DecoyVA, f3.MainCheckerVA, f3.AcceptedInput, f3.MainCheckerVA, f3.MainCheckerVA, f3.NegativeControl),
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "FIXTURE3_OK: FLAG{decoy_fake_01} 0 REAL_KEY42 1 0") {
			t.Fatalf("Fixture 3 failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})
}

// TestClusterAttributedNativeLib_CriticalWriterAndControlFixture verifies
// Acceptance #2: a stripped function sitting between two `wry` PanicLocation
// anchors is classified as native_lib (wry, linker_cluster, derived), while
// byte-level xref scanning still traces the exact write/read path from main to
// the compared buffer inside that function, and a sibling auxiliary library
// function in the same cluster has zero xrefs to the compared buffer (control).
func TestClusterAttributedNativeLib_CriticalWriterAndControlFixture(t *testing.T) {
	const (
		textVA      = uint64(0x401000)
		roVA        = uint64(0x402000)
		dataRelROVA = uint64(0x403000)
		compBufVA   = uint64(0x403100) // compared buffer target!
	)
	raw := make([]byte, 0x4000)

	// .rodata @ 0x2000 (VA 0x402000): Rust wry crate source path
	wryPath := ".cargo/registry/src/index.crates.io-6f17d22bba15001f/wry-0.47.2/src/webkitgtk/mod.rs"
	copy(raw[0x2000:], []byte(wryPath))
	// .data.rel.ro @ 0x3000 (VA 0x403000): PanicLocation (ptr -> 0x402000, len)
	putU64LE(raw, 0x3000, roVA)
	putU64LE(raw, 0x3008, uint64(len(wryPath)))

	// Helper: encode 7-byte RIP-relative LEA RAX, [RIP + disp32] at text offset off
	putLea := func(textOff int, targetVA uint64) {
		va := textVA + uint64(textOff)
		disp := int32(int64(targetVA) - int64(va+7))
		raw[0x1000+textOff+0] = 0x48
		raw[0x1000+textOff+1] = 0x8d
		raw[0x1000+textOff+2] = 0x05
		raw[0x1000+textOff+3] = byte(disp)
		raw[0x1000+textOff+4] = byte(disp >> 8)
		raw[0x1000+textOff+5] = byte(disp >> 16)
		raw[0x1000+textOff+6] = byte(disp >> 24)
	}
	// Helper: encode 5-byte CALL rel32 at text offset off
	putCall := func(textOff int, targetVA uint64) {
		va := textVA + uint64(textOff)
		disp := int32(int64(targetVA) - int64(va+5))
		raw[0x1000+textOff+0] = 0xe8
		raw[0x1000+textOff+1] = byte(disp)
		raw[0x1000+textOff+2] = byte(disp >> 8)
		raw[0x1000+textOff+3] = byte(disp >> 16)
		raw[0x1000+textOff+4] = byte(disp >> 24)
	}

	// Layout in .text (0x401000):
	//   0x401000: main (calls critical writer 0x401180)
	//   0x401100: sub_401100 (direct wry anchor #1 -> refs PanicLocation 0x403000)
	//   0x401180: sub_401180 (CRITICAL WRITER between two wry anchors -> writes/refs compBufVA 0x403100!)
	//   0x4011c0: sub_4011c0 (CONTROL auxiliary boilerplate between two wry anchors -> NO ref to compBufVA!)
	//   0x401200: sub_401200 (direct wry anchor #2 -> refs PanicLocation 0x403000)
	putCall(0x010, 0x401180)
	putLea(0x104, dataRelROVA)
	putLea(0x184, compBufVA) // critical writer touches compared buffer!
	// control function 0x4011c0: plain ret (no ref to compared buffer)
	raw[0x1000+0x1c0] = 0xc3
	putLea(0x204, dataRelROVA)

	tVA, rVA, dVA := textVA, roVA, dataRelROVA
	meta := ArtifactMetadata{
		Sections: []SectionInfo{
			{Name: ".text", VA: &tVA, FileOffset: 0x1000, RawSize: 0x1000, Permissions: "r-x"},
			{Name: ".rodata", VA: &rVA, FileOffset: 0x2000, RawSize: 0x1000, Permissions: "r--"},
			{Name: ".data.rel.ro", VA: &dVA, FileOffset: 0x3000, RawSize: 0x1000, Permissions: "r--"},
		},
	}
	am := &AddressMap{
		FileSize: uint64(len(raw)),
		Mappings: []FileMapping{
			{Name: ".text", VA: textVA, FileOffset: 0x1000, Size: 0x1000},
			{Name: ".rodata", VA: roVA, FileOffset: 0x2000, Size: 0x1000},
			{Name: ".data.rel.ro", VA: dataRelROVA, FileOffset: 0x3000, Size: 0x1000},
		},
	}
	funcs := []FuncSlice{
		{ID: 1, VA: 0x401000, Size: 0x80, Name: "main", Section: ".text"},
		{ID: 2, VA: 0x401100, Size: 0x60, Name: "sub_401100", Section: ".text"},
		{ID: 3, VA: 0x401180, Size: 0x30, Name: "sub_401180", Section: ".text"},
		{ID: 4, VA: 0x4011c0, Size: 0x30, Name: "sub_4011c0", Section: ".text"},
		{ID: 5, VA: 0x401200, Size: 0x60, Name: "sub_401200", Section: ".text"},
	}

	rep := AnalyzeBinaryLibraryAttribution("fixture-cluster-writer-v1", raw, am, meta, funcs)
	InvalidateAttributionCache("fixture-cluster-writer-v1")

	// Both middle functions get clustered as native_lib / wry / linker_cluster / derived
	for _, tc := range []struct {
		name string
		va   uint64
	}{
		{"critical_writer", 0x401180},
		{"control_helper", 0x4011c0},
	} {
		fa, ok := rep.LookupVA(tc.va)
		if !ok || fa.OriginClass != "native_lib" || fa.Owner != "wry" || fa.Reason != "linker_cluster" || fa.Confidence != ConfidenceDerived {
			t.Fatalf("%s (0x%x): expected native_lib/wry/linker_cluster/derived, got %+v (ok=%v)", tc.name, tc.va, fa, ok)
		}
	}

	// Byte-level xref scan on the compared buffer MUST point straight into critical_writer (0x401184)
	// and NOT into the control boilerplate function (0x4011c0)!
	bufXrefs := ScanBinaryXrefs(raw, am, meta, compBufVA, 64, "x86_64", 20)
	var hitWriter, hitControl bool
	for _, x := range bufXrefs {
		if x.FromVA == nil {
			continue
		}
		if *x.FromVA >= 0x401180 && *x.FromVA < 0x4011b0 {
			hitWriter = true
		}
		if *x.FromVA >= 0x4011c0 && *x.FromVA < 0x4011f0 {
			hitControl = true
		}
	}
	if !hitWriter || hitControl {
		t.Fatalf("compared buffer xrefs: hitWriter=%v (want true), hitControl=%v (want false); xrefs=%+v", hitWriter, hitControl, bufXrefs)
	}

	// Call xref to critical_writer traces directly back to main (origin_class=user)
	callXrefs := ScanBinaryXrefs(raw, am, meta, 0x401180, 64, "x86_64", 20)
	foundMainCaller := false
	for _, x := range callXrefs {
		if x.Kind == "call" && x.FromVA != nil {
			if callerAttr, ok := rep.LookupVA(*x.FromVA); ok && callerAttr.OriginClass == "user" {
				foundMainCaller = true
			}
		}
	}
	if !foundMainCaller {
		t.Fatalf("expected direct call xref from user main into critical_writer 0x401180, got %+v", callXrefs)
	}
}

func putU64LE(buf []byte, off int, v uint64) {
	for i := 0; i < 8; i++ {
		buf[off+i] = byte(v >> (8 * i))
	}
}
