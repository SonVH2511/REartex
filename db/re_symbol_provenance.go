package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"strings"

	"github.com/Autumn-27/artex/re"
)

// pseudocodeOwnedAttrKeys enumerates diagnostic and decompiler-pass metadata keys
// that describe the current pseudocode body. Whenever a newer provider run (or a
// task-scoped override) supplies a replacement pseudocode body, these keys are
// cleared before copying the replacement's attrs so resolved warnings/errors from
// an earlier run or another provider never linger on clean output.
var pseudocodeOwnedAttrKeys = []string{
	"kuna_deobfuscate",
	"kuna_language",
	"kuna_warnings",
	"kuna_error",
	"unstructured_gotos",
	"pseudocode_warnings",
	"decompiler_warnings",
	"provider_warnings",
	"warnings",
}

var pseudocodeOwnedAttrSet = func() map[string]bool {
	m := make(map[string]bool, len(pseudocodeOwnedAttrKeys))
	for _, k := range pseudocodeOwnedAttrKeys {
		m[k] = true
	}
	return m
}()

const (
	pseudocodeRunKey = "pseudocode_analysis_id"
	disasmRunKey     = "disasm_analysis_id"
)

var provenanceManagedAttrSet = map[string]bool{
	"pseudocode_source": true,
	"disasm_source":     true,
	"signature_source":  true,
	"name_source":       true,
	"override_source":   true,
	pseudocodeRunKey:    true,
	disasmRunKey:        true,
}

// Replacing a body also replaces its analysis reference. A lazy read or an
// analyst edit has no run, so it must not inherit the previous body's ID.
func setSymbolRun(attrs map[string]any, key string, id *int64) *int64 {
	if id == nil || *id <= 0 {
		delete(attrs, key)
		return nil
	}
	attrs[key] = *id
	return id
}

func symbolRun(attrs map[string]any, key string) *int64 {
	id, ok := attrs[key].(int64)
	if !ok {
		id, ok = jsonInt64(attrs[key])
	}
	if !ok || id <= 0 {
		return nil
	}
	return &id
}

func cloneAttrsMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return map[string]any{}
	}
	dst := make(map[string]any, len(src))
	maps.Copy(dst, src)
	return dst
}

func attrString(attrs map[string]any, key string) string {
	if len(attrs) == 0 {
		return ""
	}
	s, _ := attrs[key].(string)
	return strings.TrimSpace(s)
}

func isPlaceholderSymbolName(name string) bool {
	n := strings.TrimSpace(name)
	return n == "" ||
		strings.HasPrefix(n, "sub_") ||
		strings.HasPrefix(n, "fcn_") ||
		strings.HasPrefix(n, "unwind_") ||
		strings.HasPrefix(n, "fn_")
}

func effectivePseudocodeSource(sym re.Symbol) string {
	if strings.TrimSpace(sym.Pseudocode) == "" {
		return ""
	}
	if s := attrString(sym.Attrs, "pseudocode_source"); s != "" {
		return s
	}
	return strings.TrimSpace(sym.Source)
}

func effectiveDisasmSource(sym re.Symbol) string {
	if strings.TrimSpace(sym.Disasm) == "" {
		return ""
	}
	if s := attrString(sym.Attrs, "disasm_source"); s != "" {
		return s
	}
	return strings.TrimSpace(sym.Source)
}

func effectiveSignatureSource(sym re.Symbol) string {
	if strings.TrimSpace(sym.Signature) == "" {
		return ""
	}
	if s := attrString(sym.Attrs, "signature_source"); s != "" {
		return s
	}
	return strings.TrimSpace(sym.Source)
}

func effectiveNameSource(sym re.Symbol) string {
	if strings.TrimSpace(sym.Name) == "" {
		return ""
	}
	if s := attrString(sym.Attrs, "name_source"); s != "" {
		return s
	}
	return strings.TrimSpace(sym.Source)
}

func clearPseudocodeOwnedAttrs(attrs map[string]any) {
	for _, k := range pseudocodeOwnedAttrKeys {
		delete(attrs, k)
	}
}

func copyNonManagedAttrs(dst, src map[string]any, skipPseudocodeOwned bool) {
	for k, v := range src {
		if provenanceManagedAttrSet[k] {
			continue
		}
		if skipPseudocodeOwned && pseudocodeOwnedAttrSet[k] {
			continue
		}
		dst[k] = v
	}
}

// stampNewSymbolProvenance initializes per-field source provenance on a freshly
// inserted symbol so subsequent merges and API reads know the exact origin of
// pseudocode, disassembly, signature, and name.
func stampNewSymbolProvenance(sym *re.Symbol, analysisID int64, fallbackSource string) {
	if sym == nil {
		return
	}
	src := strings.TrimSpace(utf8Clean(nzDefault(sym.Source, fallbackSource)))
	attrs := cloneAttrsMap(sym.Attrs)
	if strings.TrimSpace(sym.Pseudocode) != "" {
		if attrString(attrs, "pseudocode_source") == "" && src != "" {
			attrs["pseudocode_source"] = src
		}
		setSymbolRun(attrs, pseudocodeRunKey, &analysisID)
	} else {
		clearPseudocodeOwnedAttrs(attrs)
		delete(attrs, "pseudocode_source")
		delete(attrs, pseudocodeRunKey)
	}
	if strings.TrimSpace(sym.Disasm) != "" {
		if attrString(attrs, "disasm_source") == "" && src != "" {
			attrs["disasm_source"] = src
		}
		setSymbolRun(attrs, disasmRunKey, &analysisID)
	} else {
		delete(attrs, "disasm_source")
		delete(attrs, disasmRunKey)
	}
	if strings.TrimSpace(sym.Signature) != "" && attrString(attrs, "signature_source") == "" && src != "" {
		attrs["signature_source"] = src
	}
	if strings.TrimSpace(sym.Name) != "" && attrString(attrs, "name_source") == "" && src != "" {
		attrs["name_source"] = src
	}
	if len(attrs) > 0 {
		sym.Attrs = attrs
	} else {
		sym.Attrs = nil
	}
}

// mergeSharedSymbol merges an incoming provider update or lazy hydration onto an
// existing shared re_symbols row without mixing provider provenance or leaking
// stale pseudocode warnings.
func mergeSharedSymbol(base re.Symbol, incoming re.Symbol, incomingAnalysisID int64, fallbackSource string) re.Symbol {
	out := base
	attrs := cloneAttrsMap(base.Attrs)

	basePseudo := strings.TrimSpace(base.Pseudocode)
	baseDisasm := strings.TrimSpace(base.Disasm)
	basePseudoSrc := effectivePseudocodeSource(base)
	baseDisasmSrc := effectiveDisasmSource(base)
	baseSigSrc := effectiveSignatureSource(base)
	baseNameSrc := effectiveNameSource(base)

	incPseudo := strings.TrimSpace(utf8Clean(incoming.Pseudocode))
	incDisasm := strings.TrimSpace(utf8Clean(incoming.Disasm))
	incSig := strings.TrimSpace(utf8Clean(incoming.Signature))
	incName := strings.TrimSpace(utf8Clean(incoming.Name))
	incDemangled := strings.TrimSpace(utf8Clean(incoming.DemangledName))
	incSection := strings.TrimSpace(utf8Clean(incoming.Section))
	incKind := strings.TrimSpace(utf8Clean(incoming.Kind))
	incConf := strings.TrimSpace(utf8Clean(incoming.Confidence))
	// A coalesced batch may have a different provider for each field.
	incoming.Source = strings.TrimSpace(utf8Clean(nzDefault(incoming.Source, fallbackSource)))

	// Preserve existing inferred field provenance explicitly before any updates.
	if basePseudo != "" && basePseudoSrc != "" {
		attrs["pseudocode_source"] = basePseudoSrc
	}
	if baseDisasm != "" && baseDisasmSrc != "" {
		attrs["disasm_source"] = baseDisasmSrc
	}
	if strings.TrimSpace(base.Signature) != "" && baseSigSrc != "" {
		attrs["signature_source"] = baseSigSrc
	}
	if strings.TrimSpace(base.Name) != "" && baseNameSrc != "" {
		attrs["name_source"] = baseNameSrc
	}

	if incKind != "" {
		out.Kind = incKind
	} else if out.Kind == "" {
		out.Kind = "function"
	}
	if incName != "" && isPlaceholderSymbolName(base.Name) {
		out.Name = incName
		if src := effectiveNameSource(incoming); src != "" {
			attrs["name_source"] = src
		}
	}
	if incDemangled != "" {
		out.DemangledName = incDemangled
	}
	if incSection != "" {
		out.Section = incSection
	}
	if incoming.RVA != nil {
		v := *incoming.RVA
		out.RVA = &v
	}
	if incoming.FileOffset != nil {
		v := *incoming.FileOffset
		out.FileOffset = &v
	}
	if incoming.Size > 0 && (base.Size == 0 || incPseudo != "" || incDisasm != "" || base.Kind == "unwind_function") {
		out.Size = incoming.Size
	}
	if incSig != "" {
		out.Signature = incSig
		if src := effectiveSignatureSource(incoming); src != "" {
			attrs["signature_source"] = src
		}
	}

	hasIncPseudo := incPseudo != ""
	hasIncDisasm := incDisasm != ""
	baseHadCode := basePseudo != "" || baseDisasm != ""

	if hasIncPseudo {
		out.Pseudocode = utf8Clean(incoming.Pseudocode)
		clearPseudocodeOwnedAttrs(attrs)
		copyNonManagedAttrs(attrs, incoming.Attrs, false)
		if src := effectivePseudocodeSource(incoming); src != "" {
			attrs["pseudocode_source"] = src
			out.Source = src
		}
		out.AnalysisID = setSymbolRun(attrs, pseudocodeRunKey, &incomingAnalysisID)
		if incConf != "" {
			out.Confidence = incConf
		}
	}

	if hasIncDisasm {
		out.Disasm = utf8Clean(incoming.Disasm)
		if !hasIncPseudo {
			copyNonManagedAttrs(attrs, incoming.Attrs, true)
		}
		src := effectiveDisasmSource(incoming)
		if src != "" {
			attrs["disasm_source"] = src
		}
		run := setSymbolRun(attrs, disasmRunKey, &incomingAnalysisID)
		// Only let a disasm-only update become primary source when no pseudocode exists.
		if !hasIncPseudo && basePseudo == "" {
			if src != "" {
				out.Source = src
			}
			out.AnalysisID = run
			if incConf != "" {
				out.Confidence = incConf
			}
		}
	}

	if !hasIncPseudo && !hasIncDisasm {
		// Inventory-only update: NEVER overwrite source/analysis_id/confidence of a
		// symbol that already holds code from another provider, and never inject
		// pseudocode-scoped diagnostics.
		copyNonManagedAttrs(attrs, incoming.Attrs, true)
		if !baseHadCode {
			promotingStub := base.Kind == "unwind_function" || strings.TrimSpace(base.Source) == "" || strings.EqualFold(strings.TrimSpace(base.Source), "go-native")
			if promotingStub {
				if incoming.Source != "" {
					out.Source = incoming.Source
				}
				if incomingAnalysisID > 0 {
					out.AnalysisID = &incomingAnalysisID
				}
				if incConf != "" {
					out.Confidence = incConf
				}
			}
		}
	}

	mergeSymbolAliases(attrs, out.Name, base, incoming)
	if len(attrs) > 0 {
		out.Attrs = attrs
	} else {
		out.Attrs = nil
	}
	return out
}

// Collect both stored JSON arrays and in-memory provider lists. The primary
// name can come from either side (shared import vs. task override).
func mergeSymbolAliases(attrs map[string]any, primary string, base, incoming re.Symbol) {
	seen := map[string]bool{primary: true, "": true}
	var aliases []string
	addAlias := func(name string) {
		name = strings.TrimSpace(utf8Clean(name))
		if !seen[name] {
			seen[name] = true
			aliases = append(aliases, name)
		}
	}
	for _, raw := range []any{base.Attrs["aliases"], incoming.Attrs["aliases"]} {
		switch items := raw.(type) {
		case []string:
			for _, name := range items {
				addAlias(name)
			}
		case []any:
			for _, item := range items {
				if name, ok := item.(string); ok {
					addAlias(name)
				}
			}
		}
	}
	for _, name := range []string{base.Name, incoming.Name} {
		if !isPlaceholderSymbolName(name) {
			addAlias(name)
		}
	}
	if len(aliases) > 0 {
		attrs["aliases"] = aliases
	} else {
		delete(attrs, "aliases")
	}
}

// mergeTaskOverrideSymbol merges an incoming task-scoped override onto any
// existing re_task_symbol_overrides row for (task_id, artifact_id, va).
func mergeTaskOverrideSymbol(existing re.Symbol, hasExisting bool, incoming re.Symbol, fallbackSource string) re.Symbol {
	var out re.Symbol
	var attrs map[string]any
	if hasExisting {
		out = existing
		attrs = cloneAttrsMap(existing.Attrs)
	} else {
		out = re.Symbol{VA: incoming.VA}
		attrs = map[string]any{}
	}

	prevPseudo := strings.TrimSpace(out.Pseudocode)
	prevDisasm := strings.TrimSpace(out.Disasm)
	prevPseudoSrc := effectivePseudocodeSource(out)
	prevDisasmSrc := effectiveDisasmSource(out)
	prevSigSrc := effectiveSignatureSource(out)
	prevNameSrc := effectiveNameSource(out)

	if prevPseudo != "" && prevPseudoSrc != "" {
		attrs["pseudocode_source"] = prevPseudoSrc
	}
	if prevDisasm != "" && prevDisasmSrc != "" {
		attrs["disasm_source"] = prevDisasmSrc
	}
	if strings.TrimSpace(out.Signature) != "" && prevSigSrc != "" {
		attrs["signature_source"] = prevSigSrc
	}
	if strings.TrimSpace(out.Name) != "" && prevNameSrc != "" {
		attrs["name_source"] = prevNameSrc
	}

	incKind := strings.TrimSpace(utf8Clean(incoming.Kind))
	incName := strings.TrimSpace(utf8Clean(incoming.Name))
	incDemangled := strings.TrimSpace(utf8Clean(incoming.DemangledName))
	incSection := strings.TrimSpace(utf8Clean(incoming.Section))
	incPseudo := strings.TrimSpace(utf8Clean(incoming.Pseudocode))
	incDisasm := strings.TrimSpace(utf8Clean(incoming.Disasm))
	incSig := strings.TrimSpace(utf8Clean(incoming.Signature))
	incConf := strings.TrimSpace(utf8Clean(incoming.Confidence))
	incoming.Source = strings.TrimSpace(utf8Clean(nzDefault(incoming.Source, fallbackSource)))

	if incKind != "" {
		out.Kind = incKind
	}
	// Imports should not replace a useful name with a generated placeholder.
	// Explicit edits (no analysis ID) must still be able to restore any name.
	if incName != "" && (incoming.AnalysisID == nil || isPlaceholderSymbolName(out.Name) || !isPlaceholderSymbolName(incName)) {
		out.Name = incName
		if src := effectiveNameSource(incoming); src != "" {
			attrs["name_source"] = src
		}
	}
	if incDemangled != "" {
		out.DemangledName = incDemangled
	}
	if incSection != "" {
		out.Section = incSection
	}
	if incoming.RVA != nil {
		v := *incoming.RVA
		out.RVA = &v
	}
	if incoming.FileOffset != nil {
		v := *incoming.FileOffset
		out.FileOffset = &v
	}
	if incoming.Size > 0 {
		out.Size = incoming.Size
	}
	if incSig != "" {
		out.Signature = incSig
		if src := effectiveSignatureSource(incoming); src != "" {
			attrs["signature_source"] = src
		}
	}

	hasIncPseudo := incPseudo != ""
	hasIncDisasm := incDisasm != ""

	if hasIncPseudo {
		out.Pseudocode = utf8Clean(incoming.Pseudocode)
		clearPseudocodeOwnedAttrs(attrs)
		copyNonManagedAttrs(attrs, incoming.Attrs, false)
		setSymbolRun(attrs, pseudocodeRunKey, incoming.AnalysisID)
		if src := effectivePseudocodeSource(incoming); src != "" {
			attrs["pseudocode_source"] = src
			out.Source = src
		}
		if incConf != "" {
			out.Confidence = incConf
		}
	}

	if hasIncDisasm {
		out.Disasm = utf8Clean(incoming.Disasm)
		setSymbolRun(attrs, disasmRunKey, incoming.AnalysisID)
		if !hasIncPseudo {
			copyNonManagedAttrs(attrs, incoming.Attrs, true)
		}
		src := effectiveDisasmSource(incoming)
		if src != "" {
			attrs["disasm_source"] = src
		}
		if !hasIncPseudo && prevPseudo == "" {
			if src != "" {
				out.Source = src
			}
			if incConf != "" {
				out.Confidence = incConf
			}
		}
	}

	if !hasIncPseudo && !hasIncDisasm {
		copyNonManagedAttrs(attrs, incoming.Attrs, true)
		if incoming.Source != "" {
			attrs["override_source"] = incoming.Source
		}
		if prevPseudo == "" && prevDisasm == "" {
			if incoming.Source != "" && strings.TrimSpace(out.Source) == "" {
				out.Source = incoming.Source
			}
			if incConf != "" && strings.TrimSpace(out.Confidence) == "" {
				out.Confidence = incConf
			}
		}
	}

	if incoming.AnalysisID != nil {
		mergeSymbolAliases(attrs, out.Name, existing, incoming)
	}
	if len(attrs) > 0 {
		out.Attrs = attrs
	} else {
		out.Attrs = nil
	}
	return out
}

// mergeReadSymbolWithOverride overlays a task-scoped override row onto a baseline
// re_symbols row (or formats an override-only row when hasBase is false) so that
// primary Source, Confidence, and per-field provenance/warnings in Attrs always
// match the actual pseudocode and disassembly returned to callers.
func mergeReadSymbolWithOverride(base re.Symbol, hasBase bool, ov re.Symbol, hasOv bool) re.Symbol {
	if !hasBase {
		out := ov
		if strings.TrimSpace(out.Kind) == "" {
			out.Kind = "function"
		}
		if strings.TrimSpace(out.Confidence) == "" {
			out.Confidence = re.ConfidenceObserved
		}
		if strings.TrimSpace(out.Source) == "" {
			out.Source = "ida"
		}
		normalizeReadSymbolProvenance(&out)
		return out
	}

	out := base
	attrs := cloneAttrsMap(base.Attrs)
	basePseudo := strings.TrimSpace(base.Pseudocode)
	baseDisasm := strings.TrimSpace(base.Disasm)
	basePseudoSrc := effectivePseudocodeSource(base)
	baseDisasmSrc := effectiveDisasmSource(base)
	baseSigSrc := effectiveSignatureSource(base)
	baseNameSrc := effectiveNameSource(base)

	if basePseudo != "" && basePseudoSrc != "" {
		attrs["pseudocode_source"] = basePseudoSrc
	}
	if baseDisasm != "" && baseDisasmSrc != "" {
		attrs["disasm_source"] = baseDisasmSrc
	}
	if strings.TrimSpace(base.Signature) != "" && baseSigSrc != "" {
		attrs["signature_source"] = baseSigSrc
	}
	if strings.TrimSpace(base.Name) != "" && baseNameSrc != "" {
		attrs["name_source"] = baseNameSrc
	}

	if !hasOv {
		if len(attrs) > 0 {
			out.Attrs = attrs
		}
		return out
	}

	ovPseudo := strings.TrimSpace(ov.Pseudocode)
	ovDisasm := strings.TrimSpace(ov.Disasm)
	ovPseudoSrc := effectivePseudocodeSource(ov)
	ovDisasmSrc := effectiveDisasmSource(ov)
	ovSigSrc := effectiveSignatureSource(ov)
	ovNameSrc := effectiveNameSource(ov)
	ovSrc := strings.TrimSpace(ov.Source)
	if ovSrc == "" {
		ovSrc = attrString(ov.Attrs, "override_source")
	}

	if strings.TrimSpace(ov.Kind) != "" {
		out.Kind = ov.Kind
	}
	if strings.TrimSpace(ov.Name) != "" {
		out.Name = ov.Name
		if ovNameSrc != "" {
			attrs["name_source"] = ovNameSrc
		} else if ovSrc != "" {
			attrs["name_source"] = ovSrc
		}
	}
	if strings.TrimSpace(ov.DemangledName) != "" {
		out.DemangledName = ov.DemangledName
	}
	if strings.TrimSpace(ov.Section) != "" {
		out.Section = ov.Section
	}
	if ov.RVA != nil {
		v := *ov.RVA
		out.RVA = &v
	}
	if ov.FileOffset != nil {
		v := *ov.FileOffset
		out.FileOffset = &v
	}
	if ov.Size > 0 {
		out.Size = ov.Size
	}
	if strings.TrimSpace(ov.Signature) != "" {
		out.Signature = ov.Signature
		if ovSigSrc != "" {
			attrs["signature_source"] = ovSigSrc
		} else if ovSrc != "" {
			attrs["signature_source"] = ovSrc
		}
	}

	if ovPseudo != "" {
		out.Pseudocode = ov.Pseudocode
		// Task override replaces pseudocode: strip baseline pseudocode diagnostics
		// (e.g. stale baseline kuna_warnings) and apply the override's own attrs.
		clearPseudocodeOwnedAttrs(attrs)
		copyNonManagedAttrs(attrs, ov.Attrs, false)
		out.AnalysisID = setSymbolRun(attrs, pseudocodeRunKey, symbolRun(ov.Attrs, pseudocodeRunKey))
		if ovPseudoSrc != "" {
			attrs["pseudocode_source"] = ovPseudoSrc
			out.Source = ovPseudoSrc
		}
		if strings.TrimSpace(ov.Confidence) != "" {
			out.Confidence = ov.Confidence
		}
	}

	if ovDisasm != "" {
		out.Disasm = ov.Disasm
		if ovPseudo == "" {
			copyNonManagedAttrs(attrs, ov.Attrs, true)
		}
		run := setSymbolRun(attrs, disasmRunKey, symbolRun(ov.Attrs, disasmRunKey))
		if ovDisasmSrc != "" {
			attrs["disasm_source"] = ovDisasmSrc
		}
		if ovPseudo == "" && basePseudo == "" {
			out.AnalysisID = run
			if ovDisasmSrc != "" {
				out.Source = ovDisasmSrc
			}
			if strings.TrimSpace(ov.Confidence) != "" {
				out.Confidence = ov.Confidence
			}
		}
	}

	if ovPseudo == "" && ovDisasm == "" {
		copyNonManagedAttrs(attrs, ov.Attrs, true)
		if ovSrc != "" {
			attrs["override_source"] = ovSrc
		}
		// Never clobber baseline Source/Confidence when baseline already owns code.
		if basePseudo == "" && baseDisasm == "" {
			if strings.TrimSpace(out.Source) == "" && ovSrc != "" {
				out.Source = ovSrc
			}
			if strings.TrimSpace(out.Confidence) == "" && strings.TrimSpace(ov.Confidence) != "" {
				out.Confidence = ov.Confidence
			}
		}
	}

	mergeSymbolAliases(attrs, out.Name, base, ov)
	if len(attrs) > 0 {
		out.Attrs = attrs
	} else {
		out.Attrs = nil
	}
	return out
}

func normalizeReadSymbolProvenance(sym *re.Symbol) {
	if sym == nil {
		return
	}
	attrs := cloneAttrsMap(sym.Attrs)
	if strings.TrimSpace(sym.Pseudocode) != "" {
		sym.AnalysisID = symbolRun(attrs, pseudocodeRunKey)
		if src := effectivePseudocodeSource(*sym); src != "" {
			attrs["pseudocode_source"] = src
			sym.Source = src
		}
	} else {
		clearPseudocodeOwnedAttrs(attrs)
		delete(attrs, "pseudocode_source")
		delete(attrs, pseudocodeRunKey)
	}
	if strings.TrimSpace(sym.Disasm) != "" {
		if strings.TrimSpace(sym.Pseudocode) == "" {
			sym.AnalysisID = symbolRun(attrs, disasmRunKey)
		}
		if src := effectiveDisasmSource(*sym); src != "" {
			attrs["disasm_source"] = src
			if strings.TrimSpace(sym.Pseudocode) == "" {
				sym.Source = src
			}
		}
	} else {
		delete(attrs, "disasm_source")
		delete(attrs, disasmRunKey)
	}
	if strings.TrimSpace(sym.Signature) != "" {
		if src := effectiveSignatureSource(*sym); src != "" {
			attrs["signature_source"] = src
		}
	}
	if strings.TrimSpace(sym.Name) != "" {
		if src := effectiveNameSource(*sym); src != "" {
			attrs["name_source"] = src
		}
	}
	if len(attrs) > 0 {
		sym.Attrs = attrs
	} else {
		sym.Attrs = nil
	}
}

func marshalSymbolAttrs(attrs map[string]any) string {
	if len(attrs) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(attrs)
	if err != nil || len(raw) == 0 || string(raw) == "null" {
		return "{}"
	}
	return string(raw)
}

func unmarshalSymbolAttrs(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func lockTaskSymbolOverride(tx *sql.Tx, taskID, artifactID int64, va uint64) (re.Symbol, error) {
	var (
		existing  re.Symbol
		rva, foff sql.NullInt64
		sz        int64
		attrsRaw  []byte
	)
	err := tx.QueryRow(`
SELECT kind, name, demangled_name, section, rva, file_offset, size,
       pseudocode, disasm, signature, confidence, source, attrs
FROM re_task_symbol_overrides
WHERE task_id = $1 AND artifact_id = $2 AND va = $3
FOR UPDATE`, taskID, artifactID, int64(va)).Scan(
		&existing.Kind, &existing.Name, &existing.DemangledName, &existing.Section,
		&rva, &foff, &sz, &existing.Pseudocode, &existing.Disasm, &existing.Signature,
		&existing.Confidence, &existing.Source, &attrsRaw,
	)
	if err != nil {
		return re.Symbol{}, err
	}
	existing.VA = &va
	existing.RVA = nullInt64ToUint64Ptr(rva)
	existing.FileOffset = nullInt64ToUint64Ptr(foff)
	if sz > 0 {
		existing.Size = uint64(sz)
	}
	existing.Attrs = unmarshalSymbolAttrs(attrsRaw)
	return existing, nil
}

func upsertTaskSymbolOverrideTx(tx *sql.Tx, taskID, artifactID int64, sym re.Symbol, fallbackSource string) error {
	if taskID <= 0 || artifactID <= 0 || sym.VA == nil {
		return errors.New("invalid task_id, artifact_id, or nil VA")
	}
	const insert = `
INSERT INTO re_task_symbol_overrides(
    task_id, artifact_id, va, kind, name, demangled_name, section,
    rva, file_offset, size, pseudocode, disasm, signature, confidence, source, attrs
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
ON CONFLICT (task_id, artifact_id, va) DO NOTHING`
	const update = `
UPDATE re_task_symbol_overrides SET
    kind=$4, name=$5, demangled_name=$6, section=$7, rva=$8, file_offset=$9,
    size=$10, pseudocode=$11, disasm=$12, signature=$13, confidence=$14, source=$15, attrs=$16
WHERE task_id=$1 AND artifact_id=$2 AND va=$3`

	// FOR UPDATE cannot lock a missing key. On a concurrent first insert, fetch
	// the winner in a new READ COMMITTED statement and merge the original edit again.
	for {
		existing, err := lockTaskSymbolOverride(tx, taskID, artifactID, *sym.VA)
		hasExisting := err == nil
		query := update
		if errors.Is(err, sql.ErrNoRows) {
			query = insert
		} else if err != nil {
			return err
		}
		merged := mergeTaskOverrideSymbol(existing, hasExisting, sym, fallbackSource)
		result, err := tx.Exec(query,
			taskID, artifactID, int64(*sym.VA),
			utf8Clean(merged.Kind), utf8Clean(merged.Name), utf8Clean(merged.DemangledName), utf8Clean(merged.Section),
			uint64PtrToNullInt64(merged.RVA), uint64PtrToNullInt64(merged.FileOffset), int64(merged.Size),
			utf8Clean(merged.Pseudocode), utf8Clean(merged.Disasm), utf8Clean(merged.Signature),
			utf8Clean(merged.Confidence), utf8Clean(merged.Source), marshalSymbolAttrs(merged.Attrs),
		)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			return nil
		}
		if hasExisting {
			return errors.New("locked symbol override was not updated")
		}
	}
}

// scanMergedRESymbol reads a paired (baseline re_symbols, optional task override)
// SQL row produced by GetRESymbol, GetRESymbolByVA, and ListRESymbols and runs
// the canonical provenance overlay.
func scanMergedRESymbol(row interface{ Scan(...any) error }) (re.Symbol, error) {
	var (
		hasBase, hasOv             bool
		base, ov                   re.Symbol
		bAnID                      sql.NullInt64
		bVA, bRVA, bFoff           sql.NullInt64
		bSz                        int64
		bAttrsRaw                  []byte
		oVA, oRVA, oFoff           sql.NullInt64
		oSz                        int64
		oAttrsRaw                  []byte
		oKind, oName, oDemangled   string
		oSection, oPseudo, oDisasm string
		oSig, oConf, oSource       string
	)
	err := row.Scan(
		&hasBase, &base.ID, &base.ArtifactID, &bAnID, &base.Kind, &base.Name, &base.DemangledName, &base.Section,
		&bVA, &bRVA, &bFoff, &bSz, &base.Pseudocode, &base.Disasm, &base.Signature, &base.Confidence, &base.Source, &bAttrsRaw,
		&hasOv, &oKind, &oName, &oDemangled, &oSection,
		&oVA, &oRVA, &oFoff, &oSz, &oPseudo, &oDisasm, &oSig, &oConf, &oSource, &oAttrsRaw,
	)
	if err != nil {
		return re.Symbol{}, err
	}
	if hasBase {
		if bAnID.Valid {
			v := bAnID.Int64
			base.AnalysisID = &v
		}
		base.VA = nullInt64ToUint64Ptr(bVA)
		base.RVA = nullInt64ToUint64Ptr(bRVA)
		base.FileOffset = nullInt64ToUint64Ptr(bFoff)
		if bSz > 0 {
			base.Size = uint64(bSz)
		}
		base.Attrs = unmarshalSymbolAttrs(bAttrsRaw)
	}
	if hasOv {
		ov = re.Symbol{
			ID:            base.ID,
			ArtifactID:    base.ArtifactID,
			Kind:          oKind,
			Name:          oName,
			DemangledName: oDemangled,
			Section:       oSection,
			VA:            nullInt64ToUint64Ptr(oVA),
			RVA:           nullInt64ToUint64Ptr(oRVA),
			FileOffset:    nullInt64ToUint64Ptr(oFoff),
			Pseudocode:    oPseudo,
			Disasm:        oDisasm,
			Signature:     oSig,
			Confidence:    oConf,
			Source:        oSource,
			Attrs:         unmarshalSymbolAttrs(oAttrsRaw),
		}
		if oSz > 0 {
			ov.Size = uint64(oSz)
		}
	}
	return mergeReadSymbolWithOverride(base, hasBase, ov, hasOv), nil
}
