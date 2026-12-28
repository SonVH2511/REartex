package re

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	kunaDeobfPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_,-]{0,127}$`)
	kunaAtFilePattern  = regexp.MustCompile(`(?:^|\s)@`)
	kunaTempVarPattern = regexp.MustCompile(`\b(?:v|tmp_|var_)[0-9]+\b`)
)

const (
	kunaBloatByteThreshold = 120 * 1024
	kunaBloatLineThreshold = 2500
	kunaBloatTempThreshold = 400
	kunaBloatPivotHint     = "Multi-layer obfuscation or an unsupported custom VM likely resisted static devirtualization; do not retry kuna --deobfuscate blindly — pivot to bounded Unicorn/Triton concrete I/O slicing, custom decoder, or targeted Z3/LLVM lifting."
)

func isKunaHeavyDeobf(deobf string) bool {
	d := strings.ToLower(strings.TrimSpace(deobf))
	return d != "" && d != "auto" && d != "off"
}

func kunaPerFnTimeoutSecs(ctx context.Context, deobf string, targetCount int) int {
	if targetCount < 1 {
		targetCount = 1
	}
	defSecs, minSecs, maxSecs := 90, 20, 120
	if isKunaHeavyDeobf(deobf) {
		defSecs, minSecs, maxSecs = 50, 15, 60
	}
	perFnSecs := defSecs
	if dl, ok := ctx.Deadline(); ok {
		rem := int(time.Until(dl).Seconds()) / targetCount
		if rem < minSecs {
			rem = minSecs
		}
		if rem > maxSecs {
			rem = maxSecs
		}
		perFnSecs = rem
	}
	return perFnSecs
}

func assessKunaPseudocodeBloat(code string) (bloated bool, tempVars int, lineCount int, byteCount int) {
	byteCount = len(code)
	if byteCount == 0 {
		return false, 0, 0, 0
	}
	lineCount = strings.Count(code, "\n") + 1
	seen := make(map[string]struct{}, 64)
	for _, m := range kunaTempVarPattern.FindAllString(code, -1) {
		if _, ok := seen[m]; !ok {
			seen[m] = struct{}{}
			if len(seen) >= kunaBloatTempThreshold+50 {
				break
			}
		}
	}
	tempVars = len(seen)
	bloated = byteCount >= kunaBloatByteThreshold || lineCount >= kunaBloatLineThreshold || tempVars >= kunaBloatTempThreshold
	return bloated, tempVars, lineCount, byteCount
}

func isKunaTimeoutErr(err error, msg string) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "deadline exceeded") ||
		strings.Contains(low, "timed out") ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "max-fn-seconds")
}

// ValidateKunaDeobfuscate checks the optional --deobfuscate selector for Kuna.
// Empty string leaves Kuna's default ("auto") active.
func ValidateKunaDeobfuscate(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if !kunaDeobfPattern.MatchString(s) {
		return "", fmt.Errorf("invalid kuna deobfuscate mode %q (expected auto, off, devirtualize, or comma-separated technique names)", raw)
	}
	for _, part := range strings.Split(s, ",") {
		if strings.TrimSpace(part) == "" {
			return "", fmt.Errorf("invalid kuna deobfuscate mode %q (empty technique segment)", raw)
		}
	}
	return s, nil
}

// ValidateKunaAssertions validates inline --assert directives passed to Kuna and
// strictly rejects @file path arguments so callers cannot read arbitrary host files.
func ValidateKunaAssertions(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 64 {
		return nil, fmt.Errorf("too many kuna assertions (%d > max 64)", len(raw))
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := strings.TrimSpace(item)
		if d == "" {
			continue
		}
		if len(d) > 512 {
			return nil, fmt.Errorf("kuna assertion exceeds 512 bytes: %.40q...", d)
		}
		if strings.ContainsAny(d, "\x00\r\n") {
			return nil, errors.New("kuna assertions must be single-line strings without NUL bytes")
		}
		if kunaAtFilePattern.MatchString(d) {
			return nil, fmt.Errorf("kuna @file assertion paths are disallowed for security (%q); supply inline directives only", d)
		}
		out = append(out, d)
	}
	return out, nil
}

func detectKunaVersion(ctx context.Context, bin string) string {
	if test, ok := latestToolTest("kuna", bin, ""); ok && test.Version != "" {
		return test.Version
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, stderr, err := runBoundedCmd(vctx, bin, "--version")
	if err != nil && len(out) == 0 && len(stderr) == 0 {
		return ""
	}
	return versionPattern.FindString(string(out) + "\n" + string(stderr))
}

func runKuna(ctx context.Context, blobPath string, am *AddressMap, opts StaticRunOptions) (*ImportedAnalysisBundle, error) {
	bin, ok := FindProviderBinary("kuna")
	if !ok {
		return nil, errors.New("kuna CLI not found in PATH, KUNA_DIR, or ARTEX_TOOLS_DIR (e.g. <ARTEX_TOOLS_DIR>/kuna/kuna)")
	}
	deobf, err := ValidateKunaDeobfuscate(opts.Deobfuscate)
	if err != nil {
		return nil, err
	}
	assertions, err := ValidateKunaAssertions(opts.Assertions)
	if err != nil {
		return nil, err
	}

	targetSpec := strings.TrimSpace(opts.TargetAddresses)
	if targetSpec == "" {
		targetSpec = strings.TrimSpace(opts.StartAddress)
	}

	ver := detectKunaVersion(ctx, bin)
	srcLabel := "kuna"
	if ver != "" {
		srcLabel = "kuna:" + ver
	}

	// Whole-binary inventory mode when no target VAs are supplied.
	if targetSpec == "" {
		if deobf != "" && deobf != "auto" && deobf != "off" {
			return nil, fmt.Errorf("kuna deobfuscate=%q requires target_addresses (e.g. '0x140001000') so devirtualization runs on specific virtualized functions instead of scanning the entire binary", deobf)
		}
		if len(assertions) > 0 {
			return nil, errors.New("kuna assertions require target_addresses (e.g. '0x140001000')")
		}
		toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
		if err != nil {
			return nil, err
		}
		defer cleanup()

		out, stderr, runErr := runBoundedCmd(ctx, bin, "functions", toolPath, "--json")
		trimmed := trimJSONObject(out)
		var doc struct {
			Count     int     `json:"count"`
			Total     int     `json:"total"`
			Error     *string `json:"error"`
			Functions []struct {
				Name       string   `json:"name"`
				Address    uint64   `json:"address"`
				AddressHex string   `json:"address_hex"`
				Aliases    []string `json:"aliases"`
				Size       uint64   `json:"size"`
			} `json:"functions"`
		}
		if len(trimmed) == 0 || json.Unmarshal(trimmed, &doc) != nil {
			if runErr != nil {
				return nil, fmt.Errorf("kuna functions failed: %v (%s)", runErr, trimSnippet(stderr, 400))
			}
			return nil, fmt.Errorf("kuna functions returned invalid JSON (%s)", trimSnippet(out, 300))
		}
		if doc.Error != nil && strings.TrimSpace(*doc.Error) != "" && len(doc.Functions) == 0 {
			return nil, fmt.Errorf("kuna functions: %s", strings.TrimSpace(*doc.Error))
		}

		bundle := &ImportedAnalysisBundle{
			Provider:        "kuna",
			ProviderVersion: ver,
			Scope:           "partial",
			Summary: map[string]any{
				"tool":               filepath.Base(bin),
				"binary_path":        bin,
				"mode":               "functions_inventory",
				"functions_returned": doc.Count,
				"functions_total":    doc.Total,
				"hint":               "Pass target_addresses='0x...' (and optionally deobfuscate='devirtualize' or assertions=['jumptable ...']) to decompile/devirtualize specific functions.",
			},
		}
		for _, fn := range doc.Functions {
			if len(bundle.Symbols) >= 100000 {
				break
			}
			va := fn.Address
			sym := Symbol{
				Kind:       "function",
				Name:       nzStr(fn.Name, fmt.Sprintf("sub_%x", va)),
				VA:         &va,
				Size:       fn.Size,
				Confidence: ConfidenceObserved,
				Source:     srcLabel,
			}
			if len(fn.Aliases) > 0 {
				sym.Attrs = map[string]any{"aliases": fn.Aliases}
			}
			enrichSymbolCoords(&sym, am)
			bundle.Symbols = append(bundle.Symbols, sym)
		}
		bundle.Summary["symbols_imported"] = len(bundle.Symbols)
		return bundle, nil
	}

	// Targeted decompile / devirtualize mode (1..64 functions per batch).
	const kunaMaxTargetedFunctions = 64
	parts := strings.FieldsFunc(targetSpec, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	targets := make([]uint64, 0, min(len(parts), kunaMaxTargetedFunctions))
	seen := make(map[uint64]bool, len(parts))
	truncatedTargets := 0
	for _, p := range parts {
		_, va, pErr := ParseAddressString(p)
		if pErr != nil {
			continue
		}
		if am != nil && am.ImageBase > 0 && va < am.ImageBase {
			if _, okSec := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, am.ImageBase+va, 1); okSec == nil {
				va += am.ImageBase
			}
		}
		if !seen[va] {
			seen[va] = true
			if len(targets) < kunaMaxTargetedFunctions {
				targets = append(targets, va)
			} else {
				truncatedTargets++
			}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("kuna requires at least one valid hex VA in target_addresses (got %q)", targetSpec)
	}

	toolPath, cleanup, err := PrepareReadableBlobForTool(blobPath, ".bin")
	if err != nil {
		return nil, err
	}
	defer cleanup()

	perFnSecs := kunaPerFnTimeoutSecs(ctx, deobf, len(targets))

	bundle := &ImportedAnalysisBundle{
		Provider:        "kuna",
		ProviderVersion: ver,
		Scope:           "partial",
		Summary: map[string]any{
			"tool":              filepath.Base(bin),
			"binary_path":       bin,
			"mode":              "decompile",
			"deobfuscate":       nzStr(deobf, "auto"),
			"max_fn_seconds":    perFnSecs,
			"requested_targets": len(targets),
			"assertions_count":  len(assertions),
		},
	}

	var fnErrors []string
	var lastStderr []byte
	var lastRunErr error
	var assertionsReport []any
	decompiledCount := 0
	bloatWarnings := 0
	timeoutWarnings := 0

	for _, va := range targets {
		addrHex := fmt.Sprintf("0x%x", va)
		args := []string{
			"decompile", toolPath, addrHex,
			"--addr", "--json",
			"--omit", "aliases,ranges,line_mappings,variables,types",
			"--max-fn-seconds", strconv.Itoa(perFnSecs),
		}
		if deobf != "" {
			args = append(args, "--deobfuscate", deobf)
		}
		for _, a := range assertions {
			args = append(args, "--assert", a)
		}
		fnCtx, fnCancel := context.WithTimeout(ctx, time.Duration(perFnSecs+15)*time.Second)
		out, stderr, runErr := runBoundedCmd(fnCtx, bin, args...)
		fnCancel()
		if runErr != nil {
			lastRunErr = runErr
			lastStderr = stderr
		}
		trimmed := trimJSONObject(out)
		var doc struct {
			Language  string  `json:"language"`
			Count     int     `json:"count"`
			Error     *string `json:"error"`
			Functions []struct {
				Name              string           `json:"name"`
				Address           uint64           `json:"address"`
				AddressHex        string           `json:"address_hex"`
				Size              uint64           `json:"size"`
				Code              string           `json:"code"`
				Error             *string          `json:"error"`
				UnstructuredGotos int              `json:"unstructured_gotos"`
				Warnings          []map[string]any `json:"warnings"`
			} `json:"functions"`
			Assertions []any `json:"assertions"`
		}
		if len(trimmed) == 0 || json.Unmarshal(trimmed, &doc) != nil {
			msg := trimSnippet(stderr, 240)
			if msg == "" {
				msg = trimSnippet(out, 240)
			}
			if msg == "" && runErr != nil {
				msg = runErr.Error()
			}
			if isKunaTimeoutErr(runErr, msg) {
				timeoutWarnings++
			}
			fnErrors = append(fnErrors, fmt.Sprintf("%s: %s", addrHex, msg))
			continue
		}
		if len(doc.Assertions) > 0 && len(assertionsReport) < 64 {
			assertionsReport = append(assertionsReport, doc.Assertions...)
		}
		if doc.Error != nil && strings.TrimSpace(*doc.Error) != "" {
			errMsg := strings.TrimSpace(*doc.Error)
			if isKunaTimeoutErr(nil, errMsg) {
				timeoutWarnings++
			}
			fnErrors = append(fnErrors, fmt.Sprintf("%s: %s", addrHex, errMsg))
		}
		for _, fn := range doc.Functions {
			fnVA := fn.Address
			if fnVA == 0 {
				fnVA = va
			}
			code := strings.TrimSpace(fn.Code)
			if fn.Error != nil && strings.TrimSpace(*fn.Error) != "" {
				errMsg := strings.TrimSpace(*fn.Error)
				if isKunaTimeoutErr(nil, errMsg) {
					timeoutWarnings++
				}
				fnErrors = append(fnErrors, fmt.Sprintf("%s: %s", addrHex, errMsg))
			}
			var attrs map[string]any
			if code != "" {
				decompiledCount++
				attrs = map[string]any{
					"kuna_deobfuscate": nzStr(deobf, "auto"),
				}
				if doc.Language != "" {
					attrs["kuna_language"] = doc.Language
				}
				if fn.UnstructuredGotos > 0 {
					attrs["unstructured_gotos"] = fn.UnstructuredGotos
				}
				var warnings []map[string]any
				if len(fn.Warnings) > 0 {
					warnings = append(warnings, fn.Warnings...)
				}
				if bloated, tempVars, lineCount, byteCount := assessKunaPseudocodeBloat(code); bloated {
					bloatWarnings++
					warnings = append(warnings, map[string]any{
						"kind":       "deobfuscation_bloat",
						"bytes":      byteCount,
						"lines":      lineCount,
						"temp_vars":  tempVars,
						"message":    fmt.Sprintf("Pseudocode appears unsimplified/bloated (%d bytes, %d lines, %d unique temp vars)", byteCount, lineCount, tempVars),
						"pivot_hint": kunaBloatPivotHint,
					})
				}
				if len(warnings) > 0 {
					attrs["kuna_warnings"] = warnings
				}
				if fn.Error != nil && strings.TrimSpace(*fn.Error) != "" {
					attrs["kuna_error"] = strings.TrimSpace(*fn.Error)
				}
			}
			sym := Symbol{
				Kind:       "function",
				Name:       nzStr(fn.Name, fmt.Sprintf("sub_%x", fnVA)),
				VA:         &fnVA,
				Size:       fn.Size,
				Pseudocode: code,
				Confidence: ConfidenceDerived,
				Source:     srcLabel,
				Attrs:      attrs,
			}
			enrichSymbolCoords(&sym, am)
			bundle.Symbols = append(bundle.Symbols, sym)
		}
	}

	if len(bundle.Symbols) == 0 && len(fnErrors) > 0 {
		hintSuffix := ""
		if timeoutWarnings > 0 {
			hintSuffix = " — " + kunaBloatPivotHint
		}
		if lastRunErr != nil && len(lastStderr) > 0 {
			return nil, fmt.Errorf("kuna decompile failed: %s (%s)%s", strings.Join(fnErrors, "; "), trimSnippet(lastStderr, 300), hintSuffix)
		}
		return nil, fmt.Errorf("kuna decompile failed: %s%s", strings.Join(fnErrors, "; "), hintSuffix)
	}

	bundle.Summary["decompiled_count"] = decompiledCount
	bundle.Summary["symbols_imported"] = len(bundle.Symbols)
	if bloatWarnings > 0 {
		bundle.Summary["bloat_warnings"] = bloatWarnings
	}
	if timeoutWarnings > 0 {
		bundle.Summary["timeout_warnings"] = timeoutWarnings
	}
	if bloatWarnings > 0 || timeoutWarnings > 0 {
		bundle.Summary["pivot_hint"] = kunaBloatPivotHint
	}
	if truncatedTargets > 0 {
		bundle.Summary["truncated_targets"] = truncatedTargets
		bundle.Summary["warnings"] = []string{
			fmt.Sprintf("target_addresses contained %d unique targets; truncated to first %d (%d dropped — split remaining VAs into another batch)",
				len(targets)+truncatedTargets, kunaMaxTargetedFunctions, truncatedTargets),
		}
	}
	if len(fnErrors) > 0 {
		bundle.Summary["errors"] = fnErrors
	}
	if len(assertionsReport) > 0 {
		bundle.Summary["assertions"] = assertionsReport
	}
	return bundle, nil
}

func trimJSONObject(out []byte) []byte {
	trimmed := bytes.TrimSpace(out)
	if idx := bytes.IndexByte(trimmed, '{'); idx >= 0 {
		return trimmed[idx:]
	}
	return nil
}
