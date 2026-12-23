// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/application/DoctorDiagnostics.ts, src/ghidra/GhidraDoctor.ts.

package re

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// ProviderStatus enumerates readiness states for static analysis providers.
const (
	ProviderHealthy       = "healthy"
	ProviderMissingEngine = "missing_analysis_engine"
	ProviderConfigNotice  = "byo_external"
)

// ProviderDiagnostic summarizes readiness, capabilities, and license/EULA notes
// for one static analysis engine or bridge (Proposal §§6, 9, 12).
type ProviderDiagnostic struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"` // native | managed | metadata | firmware | sandbox-import
	Status        string   `json:"status"`
	Version       string   `json:"version,omitempty"`
	BinaryPath    string   `json:"binary_path,omitempty"`
	Capabilities  []string `json:"capabilities"`
	LicenseNotice string   `json:"license_notice"`
	Remediation   string   `json:"remediation,omitempty"`
}

// ToolRoots returns the ordered list of host tool root directories searched
// alongside PATH for BYO static RE providers (env ARTEX_TOOLS_DIR, plus common
// local Windows/Unix tool directories when present).
func ToolRoots() []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			seen[key] = true
			roots = append(roots, clean)
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_TOOLS_DIR")); raw != "" {
		for _, part := range filepath.SplitList(raw) {
			add(part)
		}
	}
	if runtime.GOOS == "windows" {
		add(`D:\Tools`)
		add(`C:\Tools`)
		add(`C:\Program Files\LLVM\bin`)
	} else {
		add("/opt/tools")
		add("/usr/local/bin")
	}
	return roots
}

// findToolBinary resolves a static analysis tool from explicit env dirs, PATH,
// and configured ToolRoots (matching direct relative subpaths or 1-level glob patterns).
func findToolBinary(envVar string, pathNames []string, rootGlobs []string) string {
	if envVar != "" {
		if dir := strings.TrimSpace(os.Getenv(envVar)); dir != "" {
			if st, err := os.Stat(dir); err == nil && !st.IsDir() {
				return dir
			}
			for _, pat := range rootGlobs {
				// Also try stripping the leading tool folder segment when envVar points directly inside it.
				if matches, err := filepath.Glob(filepath.Join(dir, pat)); err == nil {
					for _, m := range matches {
						if st, err := os.Stat(m); err == nil && !st.IsDir() {
							return m
						}
					}
				}
				if idx := strings.IndexAny(pat, `/\`); idx >= 0 {
					sub := pat[idx+1:]
					if matches, err := filepath.Glob(filepath.Join(dir, sub)); err == nil {
						for _, m := range matches {
							if st, err := os.Stat(m); err == nil && !st.IsDir() {
								return m
							}
						}
					}
				}
			}
		}
	}
	for _, b := range pathNames {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	for _, root := range ToolRoots() {
		for _, pat := range rootGlobs {
			if matches, err := filepath.Glob(filepath.Join(root, pat)); err == nil {
				for _, m := range matches {
					if st, err := os.Stat(m); err == nil && !st.IsDir() {
						return m
					}
				}
			}
		}
	}
	return ""
}

// FindProviderBinary returns the resolved local binary path for an external
// static RE provider ID (ghidra, rizin, llvm-binutils, die, ilspy, jadx, yara, ida).
func FindProviderBinary(id string) (string, bool) {
	if entry, ok := selectedTool(id); ok {
		return entry.Path, checkToolFile(entry.Path) == nil
	}
	return detectProvider(id)
}

func detectProvider(id string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "ghidra":
		p := findToolBinary("GHIDRA_INSTALL_DIR",
			[]string{"analyzeHeadless", "analyzeHeadless.bat"},
			[]string{
				"support/analyzeHeadless.bat",
				"support/analyzeHeadless",
				"ghidra*/support/analyzeHeadless.bat",
				"ghidra*/support/analyzeHeadless",
			})
		return p, p != ""
	case "rizin", "radare2", "r2":
		p := findToolBinary("RIZIN_DIR",
			[]string{"rizin", "rizin.exe", "radare2", "r2"},
			[]string{
				"rizin/bin/rizin.exe",
				"rizin/*/bin/rizin.exe",
				"rizin/bin/rizin",
				"rizin/*/bin/rizin",
			})
		return p, p != ""
	case "llvm-binutils", "llvm-objdump", "objdump":
		p := findToolBinary("LLVM_DIR",
			[]string{"llvm-objdump", "llvm-objdump.exe", "objdump"},
			[]string{
				"llvm-objdump.exe",
				"bin/llvm-objdump.exe",
				"llvm/bin/llvm-objdump.exe",
			})
		return p, p != ""
	case "die", "diec":
		p := findToolBinary("DIE_DIR",
			[]string{"diec", "diec.exe"},
			[]string{"die/diec.exe", "die/diec", "die*/diec.exe"})
		return p, p != ""
	case "ilspy", "dnspy", "dotnet-decompiler":
		p := findToolBinary("DNSPY_DIR",
			[]string{"ilspycmd", "ilspycmd.exe", "dnSpy.Console.exe"},
			[]string{"dnSpy/dnSpy.Console.exe", "dnSpy*/dnSpy.Console.exe", "ilspy/ilspycmd.exe"})
		return p, p != ""
	case "jadx":
		p := findToolBinary("JADX_DIR",
			[]string{"jadx", "jadx.bat"},
			[]string{"jadx/bin/jadx.bat", "jadx/bin/jadx", "jadx*/bin/jadx.bat"})
		return p, p != ""
	case "yara", "yara-x", "yr":
		p := findToolBinary("YARA_DIR",
			[]string{"yr", "yr.exe", "yara", "yara.exe"},
			[]string{"yara-x/yr.exe", "yara/yr.exe", "yara/yara.exe", "yara*/yr.exe"})
		return p, p != ""
	case "upx":
		p := findToolBinary("UPX_DIR",
			[]string{"upx", "upx.exe"},
			[]string{"upx/upx.exe", "upx/upx", "upx*/upx.exe"})
		return p, p != ""
	case "ida", "ida-import", "idat":
		p := findToolBinary("IDA_DIR",
			[]string{"idat64", "idat64.exe", "idat", "idat.exe"},
			[]string{"ida*/idat64.exe", "ida*/idat.exe", "ida*/idat64", "ida*/idat"})
		return p, p != ""
	case "kuna":
		p := findToolBinary("KUNA_DIR",
			[]string{"kuna", "kuna.exe"},
			[]string{"kuna/kuna.exe", "kuna/kuna", "kuna*/kuna.exe", "kuna*/kuna"})
		return p, p != ""
	default:
		return "", false
	}
}

// DiagnoseEnvironment checks built-in and optional BYO static analysis tools on
// the current host without launching commercial GUIs or executing any target.
func DiagnoseEnvironment() []ProviderDiagnostic {
	out := []ProviderDiagnostic{
		{
			ID:            "go-native",
			Name:          "ARTEX Native Static Inspector (Go)",
			Category:      "metadata",
			Status:        ProviderHealthy,
			Capabilities:  []string{"format-id", "hashes", "imphash", "sections", "va-rva-offset", "imports", "exports", "hardening", "pe-unwind", "dotnet-cli", "go-buildinfo", "rust-crates", "strings", "hexdump", "archives", "firmware-headers"},
			LicenseNotice: "Built-in pure Go (AGPL-3.0 + MIT-adapted recognizers; zero external binary required).",
		},
	}

	// Primary Native Decompiler: IDA Pro + Hex-Rays Headless (BYO local install — preferred over Ghidra!)
	idaPath, idaOK := FindProviderBinary("ida")
	idaStatus := ProviderConfigNotice
	idaRem := "Set IDA_DIR or place IDA under ARTEX_TOOLS_DIR (e.g. <ARTEX_TOOLS_DIR>/ida), or import JSON via re_import_analysis."
	if idaOK {
		idaStatus = ProviderHealthy
		idaRem = ""
	}
	out = append(out, ProviderDiagnostic{
		ID:            "ida",
		Name:          "IDA Pro + Hex-Rays Headless Decompiler (Primary)",
		Category:      "native",
		Status:        idaStatus,
		BinaryPath:    idaPath,
		Capabilities:  []string{"whole-binary-i64-cache", "functions", "hexrays-decompile", "lazy-symbol-hexrays", "disasm", "xrefs"},
		LicenseNotice: "Proprietary BYO user license; runs headless idat64 on isolated read-only cache copy (never launches GUI).",
		Remediation:   idaRem,
	})

	// Fallback Native Analyzer: Ghidra Headless (ONLY for game ROMs, exotic MCUs/DSPs, or formats IDA cannot load)
	ghidraPath, ghidraOK := FindProviderBinary("ghidra")
	ghidraStatus := ProviderMissingEngine
	ghidraRem := "Set GHIDRA_INSTALL_DIR or place Ghidra under ARTEX_TOOLS_DIR."
	if ghidraOK {
		ghidraStatus = ProviderHealthy
		ghidraRem = ""
	}
	out = append(out, ProviderDiagnostic{
		ID:            "ghidra",
		Name:          "Ghidra Headless Analyzer (Fallback: Game ROMs / Exotic Archs Only)",
		Category:      "native",
		Status:        ghidraStatus,
		BinaryPath:    ghidraPath,
		Capabilities:  []string{"game-roms", "exotic-mcu-dsp", "fallback-decompile"},
		LicenseNotice: "Apache-2.0 (NSA Ghidra; use ONLY when IDA lacks loader/CPU support such as retro game ROMs or custom firmware).",
		Remediation:   ghidraRem,
	})

	// Optional CLI static tools
	optionalCLIs := []struct {
		id, name, cat string
		caps          []string
		license       string
		hint          string
	}{
		{"kuna", "Kuna Static Decompiler & Devirtualizer (Pushan)", "native", []string{"functions", "decompile", "devirtualize", "vm-devirt", "assertions"}, "Apache-2.0 (Noelo-Lab/kuna CLI with Pushan devirtualizer; read-only subprocess boundary).", "kuna"},
		{"rizin", "Rizin / Radare2 Static CLI", "native", []string{"functions", "disasm", "xrefs", "strings"}, "LGPL-3.0 (subprocess/JSON import boundary only).", "rizin"},
		{"llvm-binutils", "LLVM / Binutils Disassembler", "native", []string{"disasm", "symbols", "relocations"}, "Apache-2.0 / GPL-3.0 CLI boundary.", "llvm-objdump"},
		{"die", "Detect It Easy (DIE) Static Scanner", "metadata", []string{"packers", "compilers", "linkers", "protectors", "heuristics"}, "MIT (horsicq Detect-It-Easy CLI).", "diec"},
		{"ilspy", "dnSpy / ILSpy .NET Static Decompiler CLI", "managed", []string{"cil-decompile", "dotnet-types", "metadata-tokens"}, "GPL-3.0 / MIT (external host CLI boundary).", "dnSpy.Console / ilspycmd"},
		{"jadx", "JADX Android DEX/APK Decompiler", "managed", []string{"apk-manifest", "dex-decompile", "smali"}, "Apache-2.0.", "jadx"},
		{"upx", "UPX Static Unpacker", "native", []string{"upx-unpack"}, "GPL-2.0+ with UPX exception (CLI boundary).", "upx"},
		{"yara", "YARA / YARA-X Pattern Scanner", "metadata", []string{"yara-rules"}, "BSD-3-Clause.", "yr / yara"},
	}
	for _, tool := range optionalCLIs {
		foundPath, ok := FindProviderBinary(tool.id)
		st := ProviderMissingEngine
		rem := fmt.Sprintf("Optional: install %s in PATH or ARTEX_TOOLS_DIR, or import static JSON exports via re_import_analysis.", tool.hint)
		if ok {
			st = ProviderHealthy
			rem = ""
		}
		out = append(out, ProviderDiagnostic{
			ID:            tool.id,
			Name:          tool.name,
			Category:      tool.cat,
			Status:        st,
			BinaryPath:    foundPath,
			Capabilities:  tool.caps,
			LicenseNotice: tool.license,
			Remediation:   rem,
		})
	}

	// External Sandbox Report Importer (never executes target binaries directly)
	out = append(out,
		ProviderDiagnostic{
			ID:            "sandbox-import",
			Name:          "External Sandbox Report Importer",
			Category:      "sandbox-import",
			Status:        ProviderHealthy,
			Capabilities:  []string{"behavioral-observations", "iocs", "process-tree-summary"},
			LicenseNotice: "Imports pre-generated reports from isolated sandboxes (CAPE/Cuckoo/Triage JSON); ARTEX never executes target binaries directly.",
		},
	)
	for i := range out {
		d := &out[i]
		if entry, ok := selectedTool(d.ID); ok {
			if err := checkToolFile(entry.Path); err != nil {
				d.Status = ProviderMissingEngine
				d.Remediation = err.Error()
			} else if entry.current() {
				d.Version = entry.Version
			}
		}
		if test, ok := latestToolTest(d.ID, d.BinaryPath, ""); ok {
			d.Version = test.Version
		}
	}
	return out
}

// ImportedAnalysisBundle is the normalized result of parsing an external static
// analysis export (Ghidra, IDA, ILSpy, Rizin, UPX unpack, or external sandbox summary).
type ImportedAnalysisBundle struct {
	Provider        string                  `json:"provider"`
	ProviderVersion string                  `json:"provider_version,omitempty"`
	Scope           string                  `json:"scope,omitempty"` // "full" | "partial" (controls xref replacement scope)
	SharingNotice   string                  `json:"sharing_notice,omitempty"`
	Summary         map[string]any          `json:"summary,omitempty"`
	Symbols         []Symbol                `json:"symbols,omitempty"`
	Xrefs           []Xref                  `json:"xrefs,omitempty"`
	Extracted       []ExtractedArtifactFile `json:"extracted,omitempty"`
}

// ParseAnalysisImport parses a JSON document exported from Ghidra, IDA, ILSpy,
// Rizin (`aflj`), or an external sandbox report into normalized ARTEX RE entities.
func ParseAnalysisImport(providerHint string, rawJSON []byte, am *AddressMap) (*ImportedAnalysisBundle, error) {
	trimmed := strings.TrimSpace(string(rawJSON))
	if trimmed == "" {
		return nil, errors.New("empty analysis JSON payload")
	}

	// Case 1: JSON array (e.g. Rizin/radare2 `aflj` function list)
	if strings.HasPrefix(trimmed, "[") {
		var rizinFuncs []struct {
			Name      string `json:"name"`
			Offset    uint64 `json:"offset"`
			Size      uint64 `json:"size"`
			Signature string `json:"signature"`
			CallRefs  []struct {
				Addr uint64 `json:"addr"`
				Type string `json:"type"`
			} `json:"callrefs"`
		}
		if err := json.Unmarshal(rawJSON, &rizinFuncs); err != nil {
			return nil, fmt.Errorf("parse function array JSON: %w", err)
		}
		prov := nzStr(providerHint, "rizin")
		bundle := &ImportedAnalysisBundle{
			Provider: prov,
			Summary:  map[string]any{"format": "function-array", "functions_imported": len(rizinFuncs)},
		}
		for _, fn := range rizinFuncs {
			if len(bundle.Symbols) >= 100000 {
				break
			}
			va := fn.Offset
			sym := Symbol{
				Kind:       "function",
				Name:       nzStr(fn.Name, fmt.Sprintf("fcn_%x", va)),
				VA:         &va,
				Size:       fn.Size,
				Signature:  fn.Signature,
				Confidence: ConfidenceObserved,
				Source:     prov,
			}
			enrichSymbolCoords(&sym, am)
			bundle.Symbols = append(bundle.Symbols, sym)
			for _, cr := range fn.CallRefs {
				if len(bundle.Xrefs) >= 300000 {
					break
				}
				to := cr.Addr
				kind := "call"
				if strings.EqualFold(cr.Type, "J") {
					kind = "jump"
				} else if strings.EqualFold(cr.Type, "D") {
					kind = "data_read"
				}
				bundle.Xrefs = append(bundle.Xrefs, Xref{
					FromSymbol: sym.Name,
					FromVA:     &va,
					ToVA:       &to,
					Kind:       kind,
					Resolution: ConfidenceObserved,
					Source:     prov,
				})
			}
		}
		return bundle, nil
	}

	// Case 2: Structured JSON object (ARTEX/Ghidra/IDA/ILSpy/Sandbox schema)
	type importSymbolDTO struct {
		Kind          string         `json:"kind"`
		Name          string         `json:"name"`
		DemangledName string         `json:"demangled_name"`
		Section       string         `json:"section"`
		Address       any            `json:"address"` // hex string ("0x401000") or uint64
		VA            any            `json:"va"`      // hex string ("0x401000") or uint64
		RVA           any            `json:"rva"`     // hex string or uint64
		FileOffset    any            `json:"file_offset"`
		Size          any            `json:"size"`
		Signature     string         `json:"signature"`
		Pseudocode    string         `json:"pseudocode"`
		Disasm        string         `json:"disasm"`
		Confidence    string         `json:"confidence"`
		Source        string         `json:"source"`
		Attrs         map[string]any `json:"attrs"`
	}
	var doc struct {
		Provider        string            `json:"provider"`
		ProviderVersion string            `json:"provider_version"`
		Summary         map[string]any    `json:"summary"`
		Functions       []importSymbolDTO `json:"functions"`
		Symbols         []importSymbolDTO `json:"symbols"`
		Xrefs           []struct {
			FromSymbol string `json:"from_symbol"`
			FromAddr   any    `json:"from"`
			FromVA     any    `json:"from_va"`
			ToSymbol   string `json:"to_symbol"`
			ToAddr     any    `json:"to"`
			ToVA       any    `json:"to_va"`
			Kind       string `json:"kind"`
			Resolution string `json:"resolution"`
		} `json:"xrefs"`
		// External sandbox report fields (optional)
		Signatures []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Severity    int    `json:"severity"`
		} `json:"signatures"`
		Network map[string]any `json:"network"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse analysis object JSON: %w", err)
	}

	prov := strings.ToLower(strings.TrimSpace(nzStr(doc.Provider, providerHint)))
	if prov == "" {
		if len(doc.Signatures) > 0 || len(doc.Network) > 0 {
			prov = "sandbox-import"
		} else {
			prov = "external-static"
		}
	}

	var notice string
	if strings.Contains(prov, "jeb") {
		notice = "Commercial EULA Warning: PNF Software JEB EULA may restrict third-party/public disclosure of JEB-generated decompiled output and derived reports; verify your license edition before external export."
	} else if strings.Contains(prov, "ida") {
		notice = "Imported from user-licensed IDA Pro / Hex-Rays session (BYO engine)."
	}

	summary := doc.Summary
	if summary == nil {
		summary = map[string]any{}
	}
	if len(doc.Signatures) > 0 {
		summary["sandbox_signatures"] = doc.Signatures
	}
	if len(doc.Network) > 0 {
		summary["sandbox_network_summary"] = doc.Network
	}

	bundle := &ImportedAnalysisBundle{
		Provider:        prov,
		ProviderVersion: doc.ProviderVersion,
		SharingNotice:   notice,
		Summary:         summary,
	}

	srcLabel := prov
	if doc.ProviderVersion != "" {
		srcLabel = prov + ":" + doc.ProviderVersion
	}

	coerceOptAddr := func(v any) *uint64 {
		if v == nil {
			return nil
		}
		if parsed, ok := coerceAddr(v); ok {
			return &parsed
		}
		return nil
	}

	for _, fn := range doc.Functions {
		if len(bundle.Symbols) >= 100000 {
			break
		}
		va := coerceOptAddr(fn.VA)
		if va == nil {
			va = coerceOptAddr(fn.Address)
		}
		var sz uint64
		if fn.Size != nil {
			if parsed, ok := coerceAddr(fn.Size); ok {
				sz = parsed
			}
		}
		conf := ConfidenceObserved
		if fn.Pseudocode != "" && fn.Disasm == "" {
			conf = ConfidenceDerived // decompiler reconstruction is derived, not raw bytes
		}
		sym := Symbol{
			Kind:          "function",
			Name:          nzStr(fn.Name, fmtAddrFallback("sub_", va)),
			DemangledName: fn.DemangledName,
			Section:       fn.Section,
			VA:            va,
			RVA:           coerceOptAddr(fn.RVA),
			FileOffset:    coerceOptAddr(fn.FileOffset),
			Size:          sz,
			Signature:     fn.Signature,
			Pseudocode:    fn.Pseudocode,
			Disasm:        fn.Disasm,
			Confidence:    conf,
			Source:        srcLabel,
			Attrs:         fn.Attrs,
		}
		enrichSymbolCoords(&sym, am)
		bundle.Symbols = append(bundle.Symbols, sym)
	}

	for _, rawSym := range doc.Symbols {
		if len(bundle.Symbols) >= 100000 {
			break
		}
		va := coerceOptAddr(rawSym.VA)
		if va == nil {
			va = coerceOptAddr(rawSym.Address)
		}
		var sz uint64
		if rawSym.Size != nil {
			if parsed, ok := coerceAddr(rawSym.Size); ok {
				sz = parsed
			}
		}
		s := Symbol{
			Kind:          nzStr(rawSym.Kind, "symbol"),
			Name:          nzStr(rawSym.Name, fmtAddrFallback("sym_", va)),
			DemangledName: rawSym.DemangledName,
			Section:       rawSym.Section,
			VA:            va,
			RVA:           coerceOptAddr(rawSym.RVA),
			FileOffset:    coerceOptAddr(rawSym.FileOffset),
			Size:          sz,
			Signature:     rawSym.Signature,
			Pseudocode:    rawSym.Pseudocode,
			Disasm:        rawSym.Disasm,
			Confidence:    nzStr(rawSym.Confidence, ConfidenceObserved),
			Source:        nzStr(rawSym.Source, srcLabel),
			Attrs:         rawSym.Attrs,
		}
		enrichSymbolCoords(&s, am)
		bundle.Symbols = append(bundle.Symbols, s)
	}

	for _, xr := range doc.Xrefs {
		if len(bundle.Xrefs) >= 300000 {
			break
		}
		var fva, tva *uint64
		if xr.FromVA != nil {
			if v, ok := coerceAddr(xr.FromVA); ok {
				fva = &v
			}
		}
		if fva == nil && xr.FromAddr != nil {
			if v, ok := coerceAddr(xr.FromAddr); ok {
				fva = &v
			}
		}
		if xr.ToVA != nil {
			if v, ok := coerceAddr(xr.ToVA); ok {
				tva = &v
			}
		}
		if tva == nil && xr.ToAddr != nil {
			if v, ok := coerceAddr(xr.ToAddr); ok {
				tva = &v
			}
		}
		if fva == nil && tva == nil && xr.FromSymbol == "" && xr.ToSymbol == "" {
			continue
		}
		bundle.Xrefs = append(bundle.Xrefs, Xref{
			FromSymbol: xr.FromSymbol,
			FromVA:     fva,
			ToSymbol:   xr.ToSymbol,
			ToVA:       tva,
			Kind:       nzStr(xr.Kind, "call"),
			Resolution: nzStr(xr.Resolution, ConfidenceObserved),
			Source:     srcLabel,
		})
	}

	summary["symbols_imported"] = len(bundle.Symbols)
	summary["xrefs_imported"] = len(bundle.Xrefs)
	return bundle, nil
}

func enrichSymbolCoords(s *Symbol, am *AddressMap) {
	if am == nil {
		return
	}
	if s.VA != nil && (s.RVA == nil || s.FileOffset == nil || s.Section == "") {
		if tr, err := am.Translate(AddrVA, *s.VA, 1); err == nil {
			if s.RVA == nil {
				s.RVA = tr.RVA
			}
			if s.FileOffset == nil {
				s.FileOffset = tr.FileOffset
			}
			if s.Section == "" {
				s.Section = tr.Section
			}
		}
	} else if s.RVA != nil && s.VA == nil {
		if tr, err := am.Translate(AddrRVA, *s.RVA, 1); err == nil {
			s.VA = tr.VA
			if s.FileOffset == nil {
				s.FileOffset = tr.FileOffset
			}
			if s.Section == "" {
				s.Section = tr.Section
			}
		}
	}
}

func coerceAddr(v any) (uint64, bool) {
	switch x := v.(type) {
	case string:
		_, addr, err := ParseAddressString(x)
		return addr, err == nil
	case float64:
		if x < 0 {
			return 0, false
		}
		return uint64(x), true
	case json.Number:
		if u, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
			return u, true
		}
		_, addr, err := ParseAddressString(x.String())
		return addr, err == nil
	default:
		return 0, false
	}
}

func fmtAddrFallback(prefix string, va *uint64) string {
	if va == nil {
		return prefix + "unknown"
	}
	return fmt.Sprintf("%s%x", prefix, *va)
}

func nzStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}
