package re

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxWholeBinaryDecompileBytes (5 MiB) guards slow JVM/CLI analyzers (Ghidra, Rizin)
// against hanging on giant embedded runtimes. IDA Pro uses persistent .i64 whole-binary
// caching instead and has NO 5 MiB limit!
const MaxWholeBinaryDecompileBytes = 5 << 20

var idaArtifactLocks sync.Map // map[string]*sync.Mutex

// StaticRunOptions bounds external host static analyzer invocations.
// Target artifacts are NEVER executed; only approved static inspection binaries
// receive the read-only artifact path inside an isolated temporary directory.
type StaticRunOptions struct {
	Timeout         time.Duration
	TaskID          int64    // optional task scope so hydration reads task-private .i64 overlay when present
	TargetAddresses string   // comma-separated hex VAs/RVAs (e.g. "0x67e81e,0x67eb83") for fast targeted IDA Hex-Rays or Kuna decompilation/devirtualization
	StartAddress    string   // optional hex VA for bounded llvm-objdump disassembly
	StopAddress     string   // optional hex VA for bounded llvm-objdump disassembly
	TypeFilter      string   // optional .NET type filter for dnSpy.Console
	ScriptDir       string   // optional directory containing scripts/re/*.py
	Deobfuscate     string   // optional Kuna --deobfuscate selector ("auto", "off", "devirtualize", or comma-separated techniques)
	Assertions      []string // optional Kuna --assert inline directives (@file paths forbidden)
}

const maxStaticToolOutput = 16 << 20 // 16 MiB cap per invocation

// RunStaticProvider executes an approved, strictly static, read-only host
// analysis engine against blobPath and returns a normalized ImportedAnalysisBundle.
func RunStaticProvider(ctx context.Context, provider, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" {
		return nil, errors.New("provider is required (supported: die, rizin, llvm-objdump, ghidra, jadx, dnspy, upx, ida, kuna)")
	}
	st, err := os.Stat(blobPath)
	if err != nil || st.IsDir() {
		return nil, fmt.Errorf("artifact blob is unavailable: %s", blobPath)
	}
	timeout := opts.Timeout
	isIDA := prov == "ida" || prov == "ida-import" || prov == "idat"
	if timeout <= 0 {
		if isIDA {
			if HasCachedIDADatabase(blobPath) {
				timeout = 120 * time.Second
			} else {
				timeout = 480 * time.Second
			}
		} else if prov == "ghidra" || prov == "kuna" {
			timeout = 180 * time.Second
		} else {
			timeout = 90 * time.Second
		}
	}
	maxCap := 300 * time.Second
	if isIDA {
		maxCap = 600 * time.Second
	} else if prov == "kuna" {
		maxCap = 360 * time.Second
	}
	if timeout > maxCap {
		timeout = maxCap
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch prov {
	case "die", "diec":
		return runDIE(runCtx, blobPath)
	case "rizin", "radare2", "r2":
		return runRizin(runCtx, blobPath, am)
	case "llvm-objdump", "llvm-binutils", "objdump":
		return runLLVMObjdump(runCtx, blobPath, am, opts)
	case "ghidra":
		return runGhidraHeadless(runCtx, blobPath, am, opts)
	case "jadx":
		return runJADX(runCtx, blobPath)
	case "dnspy", "ilspy":
		return runDotNetDecompiler(runCtx, blobPath, opts)
	case "upx":
		return runUPXUnpack(runCtx, blobPath)
	case "ida", "ida-import", "idat":
		return runIDAHeadless(runCtx, blobPath, am, opts)
	case "kuna":
		return runKuna(runCtx, blobPath, am, opts)
	default:
		return nil, fmt.Errorf("unsupported static provider %q (supported: die, rizin, llvm-objdump, ghidra, jadx, dnspy, upx, ida, kuna)", provider)
	}
}

func runDIE(ctx context.Context, blobPath string) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("die")
	if !ok {
		return nil, errors.New("Detect It Easy CLI (diec) not found in PATH or ARTEX_TOOLS_DIR")
	}
	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	out, stderr, err := runBoundedCmd(ctx, bin, "-j", "-d", "-u", toolPath)
	if err != nil && len(bytes.TrimSpace(out)) == 0 {
		return nil, fmt.Errorf("diec failed: %v (%s)", err, trimSnippet(stderr, 400))
	}
	var parsed map[string]any
	if jErr := json.Unmarshal(bytes.TrimSpace(out), &parsed); jErr != nil {
		parsed = map[string]any{"raw_output": trimSnippet(out, 16384)}
	}
	return &ImportedAnalysisBundle{
		Provider: "die",
		Summary: map[string]any{
			"tool":    filepath.Base(bin),
			"results": parsed,
		},
	}, nil
}

func runRizin(ctx context.Context, blobPath string, am *AddressMap) (*ImportedAnalysisBundle, error) {
	if sz, err := BlobLogicalSize(blobPath); err == nil && sz > MaxWholeBinaryDecompileBytes {
		return nil, fmt.Errorf("artifact is %.1f MiB (> 5 MiB whole-binary limit); skip blind rizin 'aa' and instead request specific VAs via re_run_static_provider(provider='llvm-objdump', target_addresses='0x...') / re_python_solve(capstone), or decompile complex functions via provider='ida' with target_addresses='0x...'", float64(sz)/(1<<20))
	}
	bin, ok := FindProviderBinary("rizin")
	if !ok {
		return nil, errors.New("rizin/radare2 CLI not found in PATH or ARTEX_TOOLS_DIR")
	}
	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	// Static analysis only: load binary without executing, analyze functions, emit aflj JSON.
	out, stderr, err := runBoundedCmd(ctx, bin, "-q", "-e", "bin.relocs.apply=true", "-e", "scr.color=0", "-e", "log.quiet=true", "-c", "aa; aflj", toolPath)
	trimmed := bytes.TrimSpace(out)
	if idx := bytes.IndexByte(trimmed, '['); idx >= 0 {
		trimmed = trimmed[idx:]
	}
	if len(trimmed) == 0 || trimmed[0] != '[' {
		if err != nil {
			return nil, fmt.Errorf("rizin static analysis failed: %v (%s)", err, trimSnippet(stderr, 400))
		}
		trimmed = []byte("[]")
	}
	bundle, err := ParseAnalysisImport("rizin", trimmed, am)
	if err != nil {
		return nil, err
	}
	if bundle.Summary == nil {
		bundle.Summary = map[string]any{}
	}
	bundle.Summary["tool"] = filepath.Base(bin)
	return bundle, nil
}

func runLLVMObjdump(ctx context.Context, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("llvm-binutils")
	if !ok {
		return nil, errors.New("llvm-objdump/objdump not found in PATH or ARTEX_TOOLS_DIR")
	}
	startAddr := strings.TrimSpace(opts.StartAddress)
	stopAddr := strings.TrimSpace(opts.StopAddress)
	targetCSV := strings.TrimSpace(opts.TargetAddresses)

	if startAddr == "" && targetCSV == "" {
		if sz, err := BlobLogicalSize(blobPath); err == nil && sz > (1<<20) {
			return nil, fmt.Errorf("artifact is %.1f MiB (> 1 MiB); pass start_address + stop_address (or target_addresses='0x401000,0x402000') to llvm-objdump so it disassembles the requested ranges instead of dumping library headers", float64(sz)/(1<<20))
		}
	}
	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return nil, err
	}
	defer cleanup()

	baseArgs := []string{"-d", "--demangle", "--x86-asm-syntax=intel"}

	// Multi-slice targeted mode when caller passes target_addresses="0x...,0x..." without start_address
	if startAddr == "" && targetCSV != "" {
		parts := strings.FieldsFunc(targetCSV, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
		var combined strings.Builder
		slicesRun := 0
		for _, p := range parts {
			if slicesRun >= 16 {
				break
			}
			_, va, pErr := ParseAddressString(p)
			if pErr != nil {
				continue
			}
			// Translate RVA -> VA automatically if image_base > 0 and va looks like RVA
			if am != nil && am.ImageBase > 0 && va < am.ImageBase {
				if _, okSec := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, am.ImageBase+va, 1); okSec == nil {
					va += am.ImageBase
				}
			}
			sHex := fmt.Sprintf("0x%x", va)
			eHex := fmt.Sprintf("0x%x", va+0x300)
			sArgs := append(append([]string{}, baseArgs...), "--start-address="+sHex, "--stop-address="+eHex, toolPath)
			out, _, _ := runBoundedCmd(ctx, bin, sArgs...)
			if len(extractObjdumpLines(out, 1)) == 0 {
				// Fallback to -D on bounded ranges so executable sections without IMAGE_SCN_CNT_CODE still disassemble.
				dArgs := []string{"-D", "--demangle", "--x86-asm-syntax=intel", "--start-address=" + sHex, "--stop-address=" + eHex, toolPath}
				if outAll, _, _ := runBoundedCmd(ctx, bin, dArgs...); len(extractObjdumpLines(outAll, 1)) > 0 {
					out = outAll
				}
			}
			combined.WriteString(fmt.Sprintf("=== Slice @ %s .. %s ===\n", sHex, eHex))
			combined.Write(out)
			combined.WriteByte('\n')
			slicesRun++
		}
		text := combined.String()
		truncated := false
		if len(text) > 128*1024 {
			text = text[:128*1024]
			truncated = true
		}
		return &ImportedAnalysisBundle{
			Provider: "llvm-objdump",
			Summary: map[string]any{
				"tool":               filepath.Base(bin),
				"syntax":             "intel",
				"target_addresses":   targetCSV,
				"slices":             slicesRun,
				"truncated":          truncated,
				"disassembly_sample": text,
			},
		}, nil
	}

	args := append([]string{}, baseArgs...)
	if startAddr != "" {
		if _, sVal, pErr := ParseAddressString(startAddr); pErr == nil {
			startAddr = fmt.Sprintf("0x%x", sVal)
			if stopAddr == "" {
				stopAddr = fmt.Sprintf("0x%x", sVal+0x400)
			}
		}
		args = append(args, "--start-address="+startAddr)
	}
	if stopAddr != "" {
		if _, eVal, pErr := ParseAddressString(stopAddr); pErr == nil {
			stopAddr = fmt.Sprintf("0x%x", eVal)
		}
		args = append(args, "--stop-address="+stopAddr)
	}
	args = append(args, toolPath)
	out, stderr, err := runBoundedCmd(ctx, bin, args...)
	if err != nil && len(bytes.TrimSpace(out)) == 0 {
		return nil, fmt.Errorf("llvm-objdump failed: %v (%s)", err, trimSnippet(stderr, 400))
	}
	if startAddr != "" && stopAddr != "" && len(extractObjdumpLines(out, 1)) == 0 {
		// Bounded slice landed in a section without IMAGE_SCN_CNT_CODE (e.g. packed/custom executable section).
		dArgs := []string{"-D", "--demangle", "--x86-asm-syntax=intel", "--start-address=" + startAddr, "--stop-address=" + stopAddr, toolPath}
		if outAll, _, errAll := runBoundedCmd(ctx, bin, dArgs...); errAll == nil && len(extractObjdumpLines(outAll, 1)) > 0 {
			out = outAll
		}
	}
	text := string(out)
	truncated := false
	if len(text) > 128*1024 {
		text = text[:128*1024]
		truncated = true
	}
	return &ImportedAnalysisBundle{
		Provider: "llvm-objdump",
		Summary: map[string]any{
			"tool":               filepath.Base(bin),
			"syntax":             "intel",
			"start_address":      startAddr,
			"stop_address":       stopAddr,
			"truncated":          truncated,
			"disassembly_sample": text,
		},
	}, nil
}

// DisassembleFunctionSlice disassembles a single function range [startVA, startVA+size)
// in ~30-50ms using llvm-objdump/objdump (Intel syntax for x86/x86-64) without spinning
// up a heavy decompiler, returning clean instruction lines ready for UI/agent display.
func DisassembleFunctionSlice(ctx context.Context, blobPath string, startVA, size uint64) (string, error) {
	return disassembleRangeBounded(ctx, blobPath, startVA, size, 450)
}

// DisassembleLinearRange disassembles a larger continuous range for whole-program IDA View-A
// scrolling (up to 1,800 instructions per streamed chunk).
func DisassembleLinearRange(ctx context.Context, blobPath string, startVA, size uint64) (string, error) {
	return disassembleRangeBounded(ctx, blobPath, startVA, size, 1800)
}

func disassembleRangeBounded(ctx context.Context, blobPath string, startVA, size uint64, maxLines int) (string, error) {
	bin, ok := FindProviderBinary("llvm-binutils")
	if !ok {
		return "", errors.New("llvm-objdump not available")
	}
	span := size
	if span == 0 {
		span = 0x120
	}
	if span > 16384 {
		span = 16384
	}
	sHex := fmt.Sprintf("0x%x", startVA)
	eHex := fmt.Sprintf("0x%x", startVA+span)
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return "", err
	}
	defer cleanup()
	out, _, err := runBoundedCmd(cctx, bin, "-d", "--demangle", "--x86-asm-syntax=intel", "--start-address="+sHex, "--stop-address="+eHex, toolPath)
	if err != nil && len(bytes.TrimSpace(out)) == 0 {
		return "", err
	}
	kept := extractObjdumpLines(out, maxLines)
	if len(kept) == 0 {
		// Fallback to -D strictly within the bounded [startVA, startVA+span) range so custom/packed
		// executable sections that omit IMAGE_SCN_CNT_CODE (0x20) still disassemble cleanly.
		outAll, _, errAll := runBoundedCmd(cctx, bin, "-D", "--demangle", "--x86-asm-syntax=intel", "--start-address="+sHex, "--stop-address="+eHex, toolPath)
		if errAll != nil && len(bytes.TrimSpace(outAll)) == 0 {
			return "", errAll
		}
		kept = extractObjdumpLines(outAll, maxLines)
	}
	if maxLines > 0 && len(kept) >= maxLines {
		kept = append(kept, fmt.Sprintf("  ; ... truncated at %d instructions (range size %d bytes)", maxLines, size))
	}
	return strings.Join(kept, "\n"), nil
}

func extractObjdumpLines(out []byte, maxLines int) []string {
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	var kept []string
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" {
			continue
		}
		if strings.Contains(trim, "file format ") || strings.HasPrefix(trim, "Disassembly of section ") || strings.HasPrefix(trim, "In archive ") {
			continue
		}
		if strings.HasSuffix(trim, ">:") && strings.Contains(trim, "<.") {
			continue
		}
		kept = append(kept, strings.TrimRight(ln, " \t"))
		if maxLines > 0 && len(kept) >= maxLines {
			break
		}
	}
	return kept
}

// EnsureDisasmHasBytes inspects disassembly text (e.g. IDA headless lines like
// "0x5cba30: push rbp" that lack raw opcode bytes) and backfills exact machine
// bytes from the verified artifact blob using consecutive instruction VA deltas.
func EnsureDisasmHasBytes(raw []byte, am *AddressMap, disasm string, fnEndVA uint64) (string, bool) {
	if len(raw) == 0 || am == nil || strings.TrimSpace(disasm) == "" {
		return disasm, false
	}
	lines := strings.Split(strings.ReplaceAll(disasm, "\r\n", "\n"), "\n")

	type parsedLine struct {
		raw     string
		hasAddr bool
		va      uint64
		body    string
	}
	parsed := make([]parsedLine, len(lines))
	alreadyHasBytes := 0
	addrLines := 0

	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		colon := strings.IndexByte(trim, ':')
		if colon <= 0 || colon > 20 {
			parsed[i] = parsedLine{raw: ln}
			continue
		}
		addrStr := strings.TrimSpace(trim[:colon])
		addrClean := strings.TrimPrefix(strings.TrimPrefix(addrStr, "0x"), "0X")
		va, err := strconv.ParseUint(addrClean, 16, 64)
		if err != nil {
			parsed[i] = parsedLine{raw: ln}
			continue
		}
		after := strings.TrimLeft(trim[colon+1:], " \t")
		if after == "" {
			parsed[i] = parsedLine{raw: ln}
			continue
		}
		addrLines++
		// Check if line already starts with >=1 hex byte pairs followed by a tab (llvm-objdump format)
		if tabIdx := strings.IndexByte(after, '\t'); tabIdx > 0 {
			candBytes := strings.TrimSpace(after[:tabIdx])
			if isHexByteSequence(candBytes) {
				alreadyHasBytes++
			}
		}
		parsed[i] = parsedLine{raw: ln, hasAddr: true, va: va, body: after}
	}

	if addrLines == 0 || alreadyHasBytes*2 >= addrLines {
		return disasm, false
	}

	var out []string
	changed := false
	for i, pl := range parsed {
		if !pl.hasAddr {
			out = append(out, pl.raw)
			continue
		}
		// Find next instruction VA to compute exact instruction byte length
		insnLen := uint64(0)
		for j := i + 1; j < len(parsed); j++ {
			if parsed[j].hasAddr {
				if parsed[j].va > pl.va && parsed[j].va-pl.va <= 15 {
					insnLen = parsed[j].va - pl.va
				}
				break
			}
		}
		if insnLen == 0 {
			if fnEndVA > pl.va && fnEndVA-pl.va <= 15 {
				insnLen = fnEndVA - pl.va
			} else {
				lowBody := strings.ToLower(pl.body)
				switch {
				case strings.HasPrefix(lowBody, "ret"), strings.HasPrefix(lowBody, "nop"), strings.HasPrefix(lowBody, "leave"), strings.HasPrefix(lowBody, "push "), strings.HasPrefix(lowBody, "pop "):
					insnLen = 1
				case strings.HasPrefix(lowBody, "syscall"), strings.HasPrefix(lowBody, "ud2"):
					insnLen = 2
				default:
					insnLen = 4
				}
			}
		}

		hexBytes := ""
		if tr, err := am.Translate(AddrVA, pl.va, insnLen); err == nil && tr.FileOffset != nil {
			off := *tr.FileOffset
			if off+insnLen <= uint64(len(raw)) {
				parts := make([]string, insnLen)
				for bIdx := uint64(0); bIdx < insnLen; bIdx++ {
					parts[bIdx] = fmt.Sprintf("%02x", raw[off+bIdx])
				}
				hexBytes = strings.Join(parts, " ")
			}
		}
		if hexBytes != "" {
			out = append(out, fmt.Sprintf("  %x:\t%s\t%s", pl.va, hexBytes, pl.body))
			changed = true
		} else {
			out = append(out, pl.raw)
		}
	}
	return strings.Join(out, "\n"), changed
}

func isHexByteSequence(s string) bool {
	if len(s) < 2 {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields) > 16 {
		return false
	}
	for _, f := range fields {
		if len(f) != 2 {
			return false
		}
		for i := 0; i < 2; i++ {
			c := f[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func runGhidraHeadless(ctx context.Context, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	if sz, err := BlobLogicalSize(blobPath); err == nil && sz > MaxWholeBinaryDecompileBytes {
		return nil, fmt.Errorf("artifact is %.1f MiB (> 5 MiB whole-binary limit) and Ghidra is reserved for game ROMs / exotic architectures IDA cannot load. For standard PE/ELF/Mach-O, find target VAs via strings/xrefs/capstone and call re_run_static_provider(provider='ida', target_addresses='0x...') for fast 3-second Hex-Rays decompilation", float64(sz)/(1<<20))
	}
	bin, ok := FindProviderBinary("ghidra")
	if !ok {
		return nil, errors.New("Ghidra analyzeHeadless not found (set GHIDRA_INSTALL_DIR or place under ARTEX_TOOLS_DIR)")
	}
	scriptPath, err := locateREScript("ghidra_headless_export.py", opts.ScriptDir)
	if err != nil {
		return nil, err
	}
	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	tmpDir, err := MkdirScratchForBlob(blobPath, "artex-ghidra-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	outJSON := filepath.Join(tmpDir, "export.json")
	args := []string{
		tmpDir, "artex_proj",
		"-import", toolPath,
		"-readOnly",
		"-deleteProject",
		"-scriptPath", filepath.Dir(scriptPath),
		"-postScript", filepath.Base(scriptPath), outJSON,
	}
	_, stderr, runErr := runBoundedCmdEnv(ctx, tempDirEnv(tmpDir), bin, args...)
	raw, readErr := os.ReadFile(outJSON)
	if readErr != nil {
		return nil, fmt.Errorf("ghidra headless produced no JSON export (%v): %s", runErr, trimSnippet(stderr, 500))
	}
	return ParseAnalysisImport("ghidra", raw, am)
}

func runJADX(ctx context.Context, blobPath string) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("jadx")
	if !ok {
		return nil, errors.New("jadx CLI not found in PATH or ARTEX_TOOLS_DIR")
	}
	cacheDir := ManagedSourceCacheDir(blobPath, "jadx")
	var out, stderr []byte
	var runErr error
	if !managedCacheReady(cacheDir) {
		tmpDir, err := os.MkdirTemp(filepath.Dir(blobPath), ".artex-jadx-*")
		if err != nil {
			tmpDir, err = MkdirScratchForBlob(blobPath, "artex-jadx-*")
			if err != nil {
				return nil, err
			}
		}
		// Pick an extension JADX recognizes cleanly (.apk for ZIP/APK, .dex for DEX) when decrypting a vault blob.
		extHint := ".apk"
		if br, bErr := OpenBlobReader(blobPath); bErr == nil {
			var mag [4]byte
			if n, _ := br.ReadAt(mag[:], 0); n == 4 && bytes.Equal(mag[:], []byte("dex\n")) {
				extHint = ".dex"
			}
			_ = br.Close()
		}
		toolPath, cleanup, prepErr := PrepareReadableBlobForTool(blobPath, extHint)
		if prepErr != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, prepErr
		}
		out, stderr, runErr = runBoundedCmd(ctx, bin, "--threads-count", "4", "-d", tmpDir, toolPath)
		cleanup()
		_ = os.WriteFile(filepath.Join(tmpDir, ".artex_extracted"), []byte("ok\n"), 0o644)
		_ = os.RemoveAll(cacheDir)
		if mvErr := os.Rename(tmpDir, cacheDir); mvErr != nil {
			// Fallback if rename across volumes fails: scan tmpDir directly and clean up
			defer os.RemoveAll(tmpDir)
			cacheDir = tmpDir
		}
	}

	var userFiles, libFiles []string
	var manifestPath string
	_ = filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(cacheDir, path)
		relSlash := filepath.ToSlash(rel)
		low := strings.ToLower(d.Name())
		if low == "androidmanifest.xml" && manifestPath == "" {
			manifestPath = path
			return nil
		}
		if strings.HasSuffix(low, ".java") {
			if isBoilerplateManagedPath(relSlash) {
				libFiles = append(libFiles, relSlash)
			} else {
				userFiles = append(userFiles, relSlash)
			}
		}
		return nil
	})
	allFiles := append(append([]string(nil), userFiles...), libFiles...)
	if len(allFiles) == 0 && manifestPath == "" && runErr != nil {
		return nil, fmt.Errorf("jadx failed: %v (%s)", runErr, trimSnippet(append(out, stderr...), 400))
	}

	var syms []Symbol
	var manifestBytes []byte
	manifestFallback := ""
	var apkTampering []string
	if manifestPath != "" {
		if mb, rErr := os.ReadFile(manifestPath); rErr == nil && len(mb) > 0 {
			manifestBytes = mb
		}
	}
	// If JADX truncated or failed to decode AndroidManifest.xml (e.g., poisoned AXML StringPool
	// attribute names in Android malware), automatically recover full XML via pure-Go binary AXML parser.
	if isTruncatedManifest(manifestBytes) {
		if rawAPK, rErr := ReadBlobBytes(blobPath); rErr == nil && len(rawAPK) > 0 {
			if apkMeta := InspectAPKBytes(rawAPK); apkMeta != nil && !isTruncatedManifest([]byte(apkMeta.DecodedManifestXML)) {
				manifestBytes = []byte(apkMeta.DecodedManifestXML)
				manifestFallback = "reartex-axml"
				apkTampering = apkMeta.TamperingIndicators
			}
		}
	}
	if len(manifestBytes) > 0 {
		if len(manifestBytes) > 128*1024 {
			manifestBytes = manifestBytes[:128*1024]
		}
		mVA := SyntheticManagedToken("jadx", "manifest:AndroidManifest.xml")
		attrs := map[string]any{"managed_kind": "manifest", "is_lib": false}
		if manifestFallback != "" {
			attrs["manifest_fallback"] = manifestFallback
		}
		if len(apkTampering) > 0 {
			attrs["tampering_indicators"] = apkTampering
		}
		syms = append(syms, Symbol{
			Kind:       "function",
			Name:       "AndroidManifest.xml",
			Section:    "manifest",
			VA:         &mVA,
			Size:       uint64(len(manifestBytes)),
			Signature:  "AndroidManifest.xml",
			Pseudocode: string(manifestBytes),
			Confidence: ConfidenceObserved,
			Source:     "jadx",
			Attrs:      attrs,
		})
	}

	const maxManagedSyms = 8000
	for _, relSlash := range allFiles {
		if len(syms) >= maxManagedSyms {
			break
		}
		fullPath := filepath.Join(cacheDir, filepath.FromSlash(relSlash))
		b, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		parsed := ParseJavaFileToSymbols(relSlash, string(b))
		for _, ps := range parsed {
			if len(syms) >= maxManagedSyms {
				break
			}
			syms = append(syms, ps)
		}
	}

	xrefs := ExtractManagedCallXrefs(syms, "jadx")
	summary := map[string]any{
		"tool":                  filepath.Base(bin),
		"decompiled_java_files": len(allFiles),
		"user_java_files":       len(userFiles),
		"lib_java_files":        len(libFiles),
		"has_manifest":          len(manifestBytes) > 0,
		"source_cache_dir":      cacheDir,
		"sample_files":          allFiles[:min(len(allFiles), 50)],
	}
	if manifestFallback != "" {
		summary["manifest_fallback"] = manifestFallback
	}
	if len(apkTampering) > 0 {
		summary["tampering_indicators"] = apkTampering
	}
	return &ImportedAnalysisBundle{
		Provider: "jadx",
		Scope:    "full",
		Summary:  summary,
		Symbols:  syms,
		Xrefs:    xrefs,
	}, nil
}

func runDotNetDecompiler(ctx context.Context, blobPath string, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("ilspy")
	if !ok {
		return nil, errors.New("dnSpy.Console / ilspycmd not found in PATH or ARTEX_TOOLS_DIR")
	}

	isDnSpy := strings.Contains(strings.ToLower(filepath.Base(bin)), "dnspy")
	prov := "ilspy"
	if isDnSpy {
		prov = "dnspy"
	}
	if isDnSpy && strings.TrimSpace(opts.TypeFilter) != "" {
		toolPath, cleanup, prepErr := PrepareReadableBlobForTool(blobPath, ".exe")
		if prepErr != nil {
			return nil, prepErr
		}
		defer cleanup()
		out, stderr, runErr := runBoundedCmd(ctx, bin, "--no-color", "--tokens", "-t", strings.TrimSpace(opts.TypeFilter), toolPath)
		if runErr != nil && len(bytes.TrimSpace(out)) == 0 {
			return nil, fmt.Errorf("dnSpy.Console failed: %v (%s)", runErr, trimSnippet(stderr, 400))
		}
		syms := ParseCSharpFileToSymbols(strings.TrimSpace(opts.TypeFilter)+".cs", string(out), prov)
		return &ImportedAnalysisBundle{
			Provider: prov,
			Scope:    "partial",
			Summary:  map[string]any{"tool": filepath.Base(bin), "type": opts.TypeFilter},
			Symbols:  syms,
		}, nil
	}

	cacheDir := ManagedSourceCacheDir(blobPath, prov)
	var out, stderr []byte
	var runErr error
	if !managedCacheReady(cacheDir) {
		tmpDir, err := os.MkdirTemp(filepath.Dir(blobPath), ".artex-dotnet-*")
		if err != nil {
			tmpDir, err = MkdirScratchForBlob(blobPath, "artex-dotnet-*")
			if err != nil {
				return nil, err
			}
		}
		toolPath, cleanup, prepErr := PrepareReadableBlobForTool(blobPath, ".exe")
		if prepErr != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, prepErr
		}
		var args []string
		if isDnSpy {
			args = []string{"--no-color", "--no-sln", "--no-resources", "--tokens", "-o", tmpDir, toolPath}
		} else {
			args = []string{"-p", "-o", tmpDir, toolPath}
		}
		out, stderr, runErr = runBoundedCmd(ctx, bin, args...)
		cleanup()
		_ = os.WriteFile(filepath.Join(tmpDir, ".artex_extracted"), []byte("ok\n"), 0o644)
		_ = os.RemoveAll(cacheDir)
		if mvErr := os.Rename(tmpDir, cacheDir); mvErr != nil {
			defer os.RemoveAll(tmpDir)
			cacheDir = tmpDir
		}
	}

	var userFiles, libFiles []string
	_ = filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".cs") {
			rel, _ := filepath.Rel(cacheDir, path)
			relSlash := filepath.ToSlash(rel)
			if isBoilerplateManagedPath(relSlash) {
				libFiles = append(libFiles, relSlash)
			} else {
				userFiles = append(userFiles, relSlash)
			}
		}
		return nil
	})
	csFiles := append(append([]string(nil), userFiles...), libFiles...)
	if len(csFiles) == 0 && runErr != nil {
		return nil, fmt.Errorf(".NET static decompiler failed: %v (%s)", runErr, trimSnippet(append(out, stderr...), 400))
	}

	var syms []Symbol
	const maxManagedSyms = 8000
	for _, relSlash := range csFiles {
		if len(syms) >= maxManagedSyms {
			break
		}
		fullPath := filepath.Join(cacheDir, filepath.FromSlash(relSlash))
		b, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		parsed := ParseCSharpFileToSymbols(relSlash, string(b), prov)
		for _, ps := range parsed {
			if len(syms) >= maxManagedSyms {
				break
			}
			syms = append(syms, ps)
		}
	}
	xrefs := ExtractManagedCallXrefs(syms, prov)
	return &ImportedAnalysisBundle{
		Provider: prov,
		Scope:    "full",
		Summary: map[string]any{
			"tool":                filepath.Base(bin),
			"decompiled_cs_files": len(csFiles),
			"user_cs_files":       len(userFiles),
			"lib_cs_files":        len(libFiles),
			"source_cache_dir":    cacheDir,
			"sample_files":        csFiles[:min(len(csFiles), 50)],
		},
		Symbols: syms,
		Xrefs:   xrefs,
	}, nil
}

func lockIDAArtifact(key string) *sync.Mutex {
	val, _ := idaArtifactLocks.LoadOrStore(key, &sync.Mutex{})
	mu := val.(*sync.Mutex)
	mu.Lock()
	return mu
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func resolveIDACachePaths(blobPath string) (cacheDir, i64Path string, err error) {
	base := strings.TrimSuffix(filepath.Base(blobPath), filepath.Ext(blobPath))
	sha := strings.ToLower(base)
	if !isHex64(sha) {
		f, oErr := os.Open(blobPath)
		if oErr != nil {
			return "", "", oErr
		}
		h := sha256.New()
		_, cErr := io.Copy(h, f)
		_ = f.Close()
		if cErr != nil {
			return "", "", cErr
		}
		sha = hex.EncodeToString(h.Sum(nil))
	}
	// If blobPath lives under <artifactsRoot>/blobs/<xx>/<sha>.bin, keep persistent .i64
	// under <artifactsRoot>/ida_cache/<xx>/<sha>/sample.i64; otherwise use temp cache.
	parent2 := filepath.Dir(filepath.Dir(blobPath))
	if strings.EqualFold(filepath.Base(parent2), "blobs") {
		artifactsRoot := filepath.Dir(parent2)
		cacheDir = filepath.Join(artifactsRoot, "ida_cache", sha[:2], sha)
	} else {
		baseTmp := ScratchRoot()
		if baseTmp == "" {
			baseTmp = os.TempDir()
		}
		cacheDir = filepath.Join(baseTmp, "artex-ida-cache", sha[:2], sha)
	}
	return cacheDir, filepath.Join(cacheDir, "sample.i64"), nil
}

// resolveTaskIDBCachePaths keeps the immutable clean baseline .i64 under
// <artifactsRoot>/ida_cache/<xx>/<sha>/sample.i64 and isolates task-specific mutations
// under <artifactsRoot>/ida_cache/<xx>/<sha>/tasks/task_<taskID>/sample.i64.
func resolveTaskIDBCachePaths(blobPath string, taskID int64) (baseDir, baseI64, taskDir, taskI64 string, err error) {
	baseDir, baseI64, err = resolveIDACachePaths(blobPath)
	if err != nil {
		return "", "", "", "", err
	}
	if taskID > 0 {
		taskDir = filepath.Join(baseDir, "tasks", fmt.Sprintf("task_%d", taskID))
		taskI64 = filepath.Join(taskDir, "sample.i64")
		return baseDir, baseI64, taskDir, taskI64, nil
	}
	return baseDir, baseI64, baseDir, baseI64, nil
}

// copyFileAtomic copies src to dst via a sibling temp file + rename so partial copies
// never corrupt a task-scoped .i64 overlay.
func copyFileAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// HasCachedIDADatabase reports whether a whole-binary IDA .i64 database has already
// been built and cached on disk for blobPath.
func HasCachedIDADatabase(blobPath string) bool {
	return HasCachedIDADatabaseForTask(blobPath, 0)
}

// HasCachedIDADatabaseForTask reports whether either a task-private .i64 overlay
// or the shared baseline .i64 exists for blobPath.
func HasCachedIDADatabaseForTask(blobPath string, taskID int64) bool {
	_, baseI64, _, taskI64, err := resolveTaskIDBCachePaths(blobPath, taskID)
	if err != nil {
		return false
	}
	if taskID > 0 {
		if st, sErr := os.Stat(taskI64); sErr == nil && !st.IsDir() && st.Size() > 0 {
			return isValidIDBFile(taskI64)
		}
	}
	st, err := os.Stat(baseI64)
	return err == nil && !st.IsDir() && st.Size() > 0 && isValidIDBFile(baseI64)
}

// HydrateIDASymbol opens the persistent whole-binary .i64 database for blobPath (building
// it first if needed) and runs Hex-Rays decompilation on targetVA.
func HydrateIDASymbol(ctx context.Context, blobPath string, am *AddressMap, targetVA uint64) (*ImportedAnalysisBundle, error) {
	return HydrateIDASymbolForTask(ctx, blobPath, 0, am, targetVA)
}

// HydrateIDASymbolForTask opens the task-private .i64 overlay when present (falling back
// to the clean SHA baseline .i64) and runs Hex-Rays decompilation on targetVA.
func HydrateIDASymbolForTask(ctx context.Context, blobPath string, taskID int64, am *AddressMap, targetVA uint64) (*ImportedAnalysisBundle, error) {
	return RunStaticProvider(ctx, "ida", blobPath, am, StaticRunOptions{
		TaskID:          taskID,
		TargetAddresses: fmt.Sprintf("0x%x", targetVA),
	})
}

func cleanIDAUnpackedFragments(cacheDir, i64Path string) {
	for _, pat := range []string{"*.id0", "*.id1", "*.id2", "*.nam", "*.til", "*.dmp", "sample.bin.i64"} {
		matches, _ := filepath.Glob(filepath.Join(cacheDir, pat))
		for _, m := range matches {
			if filepath.Clean(m) != filepath.Clean(i64Path) {
				_ = os.Remove(m)
			}
		}
	}
}

// prepareCleanIDAUserDir creates a minimal IDAUSR directory carrying ONLY license
// and base config files (omitting user GUI plugins like ScyllaHide, MCP servers on
// port 13337, or heavy MBA hooks that stall headless idat64 runs).
func prepareCleanIDAUserDir(cacheDir string) string {
	usrDir := filepath.Join(filepath.Dir(filepath.Dir(cacheDir)), "_idausr")
	if err := os.MkdirAll(usrDir, 0o700); err != nil {
		return ""
	}
	var srcDirs []string
	if appData, err := os.UserConfigDir(); err == nil && appData != "" {
		srcDirs = append(srcDirs, filepath.Join(appData, "Hex-Rays", "IDA Pro"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		srcDirs = append(srcDirs, filepath.Join(home, ".idapro"))
	}
	for _, sd := range srcDirs {
		for _, fname := range []string{"idapro.hexlic", "ida.key", "ida-config.json"} {
			src := filepath.Join(sd, fname)
			dst := filepath.Join(usrDir, fname)
			if st, err := os.Stat(src); err == nil && !st.IsDir() {
				if _, dErr := os.Stat(dst); dErr != nil {
					_ = copyFileReadOnly(src, dst)
				}
			}
		}
	}
	return usrDir
}

func runIDAHeadless(ctx context.Context, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("ida")
	if !ok {
		return nil, errors.New("BYO IDA headless binary (idat64/idat) not found in PATH or ARTEX_TOOLS_DIR")
	}
	return runIDAWithBinary(ctx, bin, blobPath, am, opts)
}

func runIDAWithBinary(ctx context.Context, bin, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	scriptPath, err := locateREScript("ida_headless_export.py", opts.ScriptDir)
	if err != nil {
		return nil, err
	}
	baseDir, baseI64, taskDir, taskI64, err := resolveTaskIDBCachePaths(blobPath, opts.TaskID)
	if err != nil {
		return nil, err
	}
	mu := lockIDAArtifact(baseDir)
	defer mu.Unlock()

	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, err
	}
	tmpDir, err := MkdirScratchForBlob(blobPath, "artex-ida-out-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	targets := strings.TrimSpace(opts.TargetAddresses)
	outJSON := filepath.Join(tmpDir, "export.json")
	logFile := filepath.Join(tmpDir, "ida.log")

	// Use task-private .i64 overlay when hydrating/re-reading a task that has mutations,
	// while keeping the shared SHA baseline sample.i64 clean for new tasks.
	workDir, workI64, hasCachedI64, err := resolveExportWorkIDB(baseDir, baseI64, taskDir, taskI64, opts.TaskID)
	if err != nil {
		return nil, err
	}

	// Fast path: hydrate targeted VAs through the warm persistent idalib session (~15ms).
	if hasCachedI64 && targets != "" {
		if bundle, hErr := tryHydrateViaSession(ctx, baseDir, workI64, blobPath, opts.TaskID, am, targets, opts.ScriptDir); hErr == nil && bundle != nil {
			bundle.Summary["binary_path"] = bin
			return bundle, nil
		}
	}

	var inputPath, mode string
	var cleanupSampleCopy string
	targetedFast := false
	if hasCachedI64 {
		inputPath = workI64
		if targets != "" {
			mode = "hydrate"
		} else {
			mode = "whole"
		}
	} else {
		// First time IDA touches this binary:
		// If the caller asked strictly for targeted VAs on a large binary (>= 4 MiB,
		// e.g. 30+ MiB VMP/packed images), avoid a multi-minute whole-binary auto-analysis
		// pass by opening a transient copy in tmpDir with `-a` (`targeted_fast` mode) and
		// leaving the shared sample.i64 baseline untouched for future whole-binary runs.
		if targets != "" {
			tmpSample := filepath.Join(tmpDir, "sample.bin")
			if cErr := copyFileReadOnly(blobPath, tmpSample); cErr != nil {
				return nil, cErr
			}
			if st, sErr := os.Stat(tmpSample); sErr == nil && st.Size() >= 4<<20 {
				targetedFast = true
				inputPath = tmpSample
				mode = "targeted_fast"
			} else {
				_ = os.Remove(tmpSample)
			}
		}
		if !targetedFast {
			// Materialize decrypted sample transiently into baseDir to build .i64,
			// then remove sample.bin once .i64 is packed so plaintext malware never lingers on disk.
			sampleCopy := filepath.Join(baseDir, "sample.bin")
			if cErr := copyFileReadOnly(blobPath, sampleCopy); cErr != nil {
				return nil, cErr
			}
			cleanupSampleCopy = sampleCopy
			inputPath = sampleCopy
			mode = "whole"
		}
	}

	// Whole-binary build/re-export writes workI64 via idat64; evict any warm session first.
	if (!hasCachedI64 && !targetedFast) || targets == "" {
		invalidateIDASessionByBaseDir(baseDir, opts.TaskID)
	}

	extraEnv := tempDirEnv(tmpDir)
	if cleanUsr := prepareCleanIDAUserDir(baseDir); cleanUsr != "" {
		extraEnv = append(extraEnv, "IDAUSR="+cleanUsr)
	}
	saveTmp := filepath.Join(workDir, "sample.next.i64")
	_ = os.Remove(saveTmp)
	defer os.Remove(saveTmp)
	targetSave := workI64
	if targetedFast {
		targetSave = ""
	} else if !hasCachedI64 || mode == "whole" {
		targetSave = saveTmp
	}
	scriptArg := fmt.Sprintf(`%s "%s" "%s" "%s" "%s"`, scriptPath, outJSON, targetSave, mode, targets)
	cliArgs := []string{"-A"}
	if targetedFast {
		cliArgs = append(cliArgs, "-a")
	}
	cliArgs = append(cliArgs, "-L"+logFile, "-S"+scriptArg, inputPath)
	_, stderr, runErr := runBoundedCmdEnv(ctx, extraEnv, bin, cliArgs...)

	if !targetedFast && targetSave == saveTmp && isValidIDBFile(saveTmp) {
		if rErr := os.Rename(saveTmp, workI64); rErr == nil {
			_ = os.Remove(saveTmp)
		}
	}

	// Clean up unpacked temporary IDA database fragments (.id0/.id1/.id2/.nam/.til) and transient sample.bin once .i64 is packed.
	if !targetedFast {
		if st, sErr := os.Stat(workI64); sErr == nil && st.Size() > 0 {
			cleanIDAUnpackedFragments(workDir, workI64)
			if cleanupSampleCopy != "" {
				_ = os.Remove(cleanupSampleCopy)
			}
		}
	}

	raw, readErr := os.ReadFile(outJSON)
	if readErr != nil {
		logBytes, _ := os.ReadFile(logFile)
		hint := ""
		if hasCachedI64 && isCorruptIDBOutput(stderr, logBytes) {
			quarantineCorruptIDB(workI64)
			if workI64 == baseI64 {
				hint = " (corrupted baseline .i64 quarantined; retry to rebuild)"
			} else {
				hint = " (corrupted task .i64 quarantined; baseline .i64 untouched — replay active IDB ops)"
			}
		}
		return nil, fmt.Errorf("IDA headless produced no JSON export (%v)%s: %s %s", runErr, hint, trimLogTail(stderr, 400), trimLogTail(logBytes, 1200))
	}
	bundle, pErr := ParseAnalysisImport("ida", raw, am)
	if pErr != nil {
		return nil, pErr
	}
	if bundle.Summary == nil {
		bundle.Summary = make(map[string]any)
	}
	bundle.Summary["binary_path"] = bin
	if mode == "whole" && targets == "" {
		bundle.Scope = "full"
	} else {
		bundle.Scope = "partial"
	}
	return bundle, nil
}

func runUPXUnpack(ctx context.Context, blobPath string) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("upx")
	if !ok {
		return nil, errors.New("upx CLI not found in PATH or ARTEX_TOOLS_DIR")
	}
	tmpDir, err := MkdirScratchForBlob(blobPath, "artex-upx-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	srcCopy := filepath.Join(tmpDir, "packed.bin")
	if err := copyFileReadOnly(blobPath, srcCopy); err != nil {
		return nil, err
	}
	dstFile := filepath.Join(tmpDir, "unpacked.bin")
	out, stderr, runErr := runBoundedCmdEnv(ctx, tempDirEnv(tmpDir), bin, "-d", "-q", "-o", dstFile, srcCopy)
	raw, readErr := os.ReadFile(dstFile)
	if readErr != nil || len(raw) == 0 {
		return nil, fmt.Errorf("upx -d failed (check for tampered UPX! magic, l_info/p_info headers, or non-UPX custom packer — use re_python_solve to repair headers or emulate stub): %v (%s %s)",
			runErr, trimSnippet(out, 300), trimSnippet(stderr, 300))
	}
	return &ImportedAnalysisBundle{
		Provider: "upx",
		Summary: map[string]any{
			"tool":          filepath.Base(bin),
			"unpacked_size": len(raw),
		},
		Extracted: []ExtractedArtifactFile{{
			Filename: "unpacked.bin",
			Data:     raw,
			Size:     len(raw),
		}},
	}, nil
}

func locateREScript(filename, preferredDir string) (string, error) {
	var cands []string
	if strings.TrimSpace(preferredDir) != "" {
		cands = append(cands, filepath.Join(preferredDir, filename))
	}
	if cwd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(cwd, "scripts", "re", filename))
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		cands = append(cands,
			filepath.Join(exeDir, "scripts", "re", filename),
			filepath.Join(filepath.Dir(exeDir), "scripts", "re", filename),
		)
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("helper script %s not found under scripts/re/", filename)
}

func runBoundedCmd(ctx context.Context, bin string, args ...string) (stdout, stderr []byte, err error) {
	return runBoundedCmdEnv(ctx, nil, bin, args...)
}

func mergeProcessEnv(base, overrides []string) []string {
	if len(overrides) == 0 {
		return base
	}
	normKey := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			overrideKeys[normKey(kv[:idx])] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			if _, replaced := overrideKeys[normKey(kv[:idx])]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	out = append(out, overrides...)
	return out
}

func runBoundedCmdEnv(ctx context.Context, extraEnv []string, bin string, args ...string) (stdout, stderr []byte, err error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	HideCmdWindow(cmd)
	if len(extraEnv) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), extraEnv)
	}
	if runtime.GOOS == "windows" {
		// Kill entire child process tree (e.g. cmd.exe -> java.exe -> decompile.exe) on context timeout!
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			tk := exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
			HideCmdWindow(tk)
			return tk.Run()
		}
	}
	cmd.WaitDelay = 3 * time.Second
	var outBuf, errBuf limitedBuffer
	outBuf.limit = maxStaticToolOutput
	errBuf.limit = 1 << 20
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		p = p[:rem]
	}
	_, _ = b.Buffer.Write(p)
	return len(p), nil
}

func copyFileReadOnly(src, dst string) error {
	in, err := OpenBlobReader(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func trimSnippet(b []byte, maxLen int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func trimLogTail(b []byte, maxLen int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > maxLen {
		return "..." + s[len(s)-maxLen:]
	}
	return s
}

func isCorruptIDBOutput(stderr, logBytes []byte) bool {
	combined := strings.ToLower(string(stderr) + "\n" + string(logBytes))
	return strings.Contains(combined, "database is empty") ||
		strings.Contains(combined, "open database failed with result: 4") ||
		strings.Contains(combined, "database initialization failed with error 4")
}

func quarantineCorruptIDB(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	dst := path + ".corrupt"
	if err := os.Rename(path, dst); err != nil {
		_ = os.Rename(path, fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano()))
	}
}

func resolveExportWorkIDB(baseDir, baseI64, taskDir, taskI64 string, taskID int64) (string, string, bool, error) {
	if taskID > 0 {
		if st, sErr := os.Stat(taskI64); sErr == nil && !st.IsDir() && st.Size() > 0 {
			cleanIDAUnpackedFragments(taskDir, taskI64)
			if !isValidIDBFile(taskI64) {
				quarantineCorruptIDB(taskI64)
				return "", "", false, errors.New("cached task .i64 appears corrupted or empty (missing Root Node) and was quarantined; baseline .i64 is untouched — replay active IDB ops")
			}
			return taskDir, taskI64, true, nil
		}
	}
	if st, sErr := os.Stat(baseI64); sErr == nil && !st.IsDir() && st.Size() > 0 {
		cleanIDAUnpackedFragments(baseDir, baseI64)
		if !isValidIDBFile(baseI64) {
			quarantineCorruptIDB(baseI64)
			return baseDir, baseI64, false, nil
		}
		return baseDir, baseI64, true, nil
	}
	return baseDir, baseI64, false, nil
}

func isValidIDBFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() < 256 {
		return false
	}
	var hdr [6]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	magic := [4]byte{hdr[0], hdr[1], hdr[2], hdr[3]}
	if magic != [4]byte{'I', 'D', 'A', '2'} && magic != [4]byte{'I', 'D', 'A', '1'} {
		return false
	}
	// Compressed IDA2/IDA1 databases do not store "Root Node" in plaintext; accept valid header.
	if hdr[4] != 0 || hdr[5] != 0 {
		return true
	}
	// Uncompressed IDA2 databases occasionally drop the Root Node netnode on a bad save
	// ("Database is empty / error 4" on reopen). Stream-scan with overlap to reject corrupt outputs
	// without overwriting a healthy .i64 or caching shifted pseudocode.
	needle := []byte("Root Node")
	buf := make([]byte, 256*1024)
	overlap := len(needle) - 1
	carry := 0
	for {
		n, rErr := f.Read(buf[carry:])
		if n > 0 {
			chunk := buf[:carry+n]
			if bytes.Contains(chunk, needle) {
				return true
			}
			if len(chunk) >= overlap {
				copy(buf[:overlap], chunk[len(chunk)-overlap:])
				carry = overlap
			} else {
				copy(buf, chunk)
				carry = len(chunk)
			}
		}
		if rErr != nil {
			break
		}
	}
	return false
}
