package re

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// IsManagedSource reports whether a symbol/analysis source came from a managed
// bytecode decompiler (.NET dnSpy/ILSpy or Android/Java JADX) whose editable view
// is source-level rather than native IDA .i64.
func IsManagedSource(src string) bool {
	switch strings.ToLower(strings.TrimSpace(src)) {
	case "dnspy", "ilspy", "jadx":
		return true
	default:
		return false
	}
}

// ManagedSourceCacheDir returns the persistent per-blob cache directory where full
// decompiled .cs or .java sources are stored beside the immutable artifact blob.
func ManagedSourceCacheDir(blobPath, provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "ilspy" {
		p = "dnspy"
	}
	return filepath.Join(filepath.Dir(blobPath), filepath.Base(blobPath)+"."+p+"_src")
}

// SyntheticManagedToken produces a deterministic non-zero 32-bit coordinate for a
// managed class/method/manifest when the decompiler does not emit a CLR metadata token.
// Prefix: 0x0A000000 for JADX Java, 0x02F00000 for .NET fallback.
func SyntheticManagedToken(provider, key string) uint64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.TrimSpace(key)))
	v := uint64(h.Sum32() & 0x00FFFFFF)
	if v == 0 {
		v = 1
	}
	if strings.EqualFold(provider, "jadx") {
		return 0x0A000000 | v
	}
	return 0x02F00000 | v
}

var (
	reCLRTokenComment = regexp.MustCompile(`(?i)//\s*Token:\s*0x([0-9a-f]{8})`)
	reCSharpTypeDecl  = regexp.MustCompile(`(?m)^\s*(?:public|private|internal|protected|static|sealed|abstract|partial|\s)*(?:class|struct|interface|enum)\s+([A-Za-z_@][A-Za-z0-9_<>]*)`)
	reCSharpMethod    = regexp.MustCompile(`(?m)^\s*(?:public|private|internal|protected|static|virtual|override|async|extern|unsafe|sealed|new|\s)+([A-Za-z0-9_<>\[\]\.\?,]+)\s+([A-Za-z_@][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	reJavaClassDecl   = regexp.MustCompile(`(?m)^\s*(?:public|private|protected|static|final|abstract|\s)*(?:class|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	reJavaMethodDecl  = regexp.MustCompile(`(?m)^\s*(?:public|private|protected|static|final|synchronized|native|abstract|\s)+(?:<[^>]+>\s+)?([A-Za-z0-9_<>\[\]\.\?]+)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)`)
	reLineAnchor      = regexp.MustCompile(`(?i)^L(\d+)$`)
	reJADXLoadedFrom  = regexp.MustCompile(`(?m)^[ \t]*/\*\s*JADX INFO:\s*loaded from:\s*([^\r\n*]+?)\s*\*/[ \t]*\r?\n?`)
)

// SanitizeJADXLocalPaths strips leaked absolute host filesystem paths from JADX
// `/* JADX INFO: loaded from: ... */` comments (e.g. local blob cache paths like
// `X:\fixture\data\artifacts\blobs\06\...bin` or `/tmp/...`), keeping clean relative
// archive member names such as `classes.dex` intact.
func SanitizeJADXLocalPaths(src string) string {
	if !strings.Contains(src, "JADX INFO: loaded from:") {
		return src
	}
	return reJADXLoadedFrom.ReplaceAllStringFunc(src, func(match string) string {
		m := reJADXLoadedFrom.FindStringSubmatch(match)
		if len(m) < 2 {
			return match
		}
		target := strings.TrimSpace(m[1])
		isAbsWin := len(target) >= 3 && ((target[0] >= 'A' && target[0] <= 'Z') || (target[0] >= 'a' && target[0] <= 'z')) && target[1] == ':' && (target[2] == '\\' || target[2] == '/')
		isAbsUnix := strings.HasPrefix(target, "/")
		hasBlobPath := strings.Contains(strings.ToLower(strings.ReplaceAll(target, "\\", "/")), "/artifacts/blobs/")
		if isAbsWin || isAbsUnix || hasBlobPath {
			return ""
		}
		return match
	})
}

// isBoilerplateManagedPath separates third-party AndroidX/Kotlin/System framework classes
// so malware/application classes are always prioritized into the symbol catalog first.
func isBoilerplateManagedPath(relSlash string) bool {
	low := strings.ToLower(relSlash)
	for _, pfx := range []string{
		"sources/androidx/", "androidx/",
		"sources/android/support/", "android/support/",
		"sources/kotlin/", "kotlin/",
		"sources/kotlinx/", "kotlinx/",
		"sources/com/google/android/material/", "com/google/android/material/",
		"sources/com/google/gson/", "com/google/gson/",
		"sources/org/jetbrains/", "org/jetbrains/",
		"sources/okhttp3/", "okhttp3/",
		"sources/okio/", "okio/",
		"properties/assemblyinfo.cs",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// ParseCSharpFileToSymbols parses one dnSpy/ILSpy .cs file into class + method symbols
// preserving full source (up to 256 KiB) and CLR metadata tokens when emitted.
func ParseCSharpFileToSymbols(relSlash, sourceCode, provider string) []Symbol {
	if len(sourceCode) > 256*1024 {
		sourceCode = sourceCode[:256*1024] + "\n// [truncated at 256 KiB]"
	}
	className := strings.TrimSuffix(relSlash, ".cs")
	className = strings.ReplaceAll(className, "/", ".")
	if m := reCSharpTypeDecl.FindStringSubmatch(sourceCode); len(m) >= 2 && m[1] != "" {
		dir := filepath.ToSlash(filepath.Dir(relSlash))
		if dir != "." && dir != "" {
			className = strings.ReplaceAll(dir, "/", ".") + "." + m[1]
		} else {
			className = m[1]
		}
	}
	classToken := SyntheticManagedToken(provider, "type:"+className)
	lines := strings.Split(sourceCode, "\n")
	for i := 0; i < min(len(lines), 40); i++ {
		if m := reCLRTokenComment.FindStringSubmatch(lines[i]); len(m) == 2 {
			if tok, err := strconv.ParseUint(m[1], 16, 64); err == nil && (tok>>24) == 0x02 {
				classToken = tok
				break
			}
		}
	}
	isLib := isBoilerplateManagedPath(relSlash)
	classVA := classToken
	out := []Symbol{{
		Kind:       "function",
		Name:       className,
		Section:    ".cil",
		VA:         &classVA,
		Size:       uint64(len(sourceCode)),
		Signature:  "class " + className,
		Pseudocode: sourceCode,
		Confidence: ConfidenceDerived,
		Source:     provider,
		Attrs: map[string]any{
			"managed_kind": "class",
			"source_file":  relSlash,
			"is_lib":       isLib,
			"token":        fmt.Sprintf("0x%08x", classToken),
		},
	}}

	// Also extract top methods with CLR 0x06xxxxxx tokens so analysts can jump directly to
	// C2 handlers/decryptors and capture focused PoC screenshots of a single method.
	if isLib {
		return out
	}
	var lastMethodTok uint64
	methodCount := 0
	for i := 0; i < len(lines) && methodCount < 250; i++ {
		if m := reCLRTokenComment.FindStringSubmatch(lines[i]); len(m) == 2 {
			if tok, err := strconv.ParseUint(m[1], 16, 64); err == nil && (tok>>24) == 0x06 {
				lastMethodTok = tok
			}
			continue
		}
		if lastMethodTok == 0 {
			continue
		}
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		if mm := reCSharpMethod.FindStringSubmatch(lines[i]); len(mm) >= 3 {
			mName := mm[2]
			if mName == "if" || mName == "for" || mName == "while" || mName == "switch" || mName == "catch" || mName == "using" {
				lastMethodTok = 0
				continue
			}
			// Slice balanced brace body for this method (bounded to 32 KiB)
			body := extractBraceBlock(lines, max(0, i-1), 32*1024)
			if len(body) < 16 {
				lastMethodTok = 0
				continue
			}
			mVA := lastMethodTok
			fullName := className + "." + mName
			out = append(out, Symbol{
				Kind:       "function",
				Name:       fullName,
				Section:    ".cil",
				VA:         &mVA,
				Size:       uint64(len(body)),
				Signature:  strings.TrimSpace(lines[i]),
				Pseudocode: body,
				Confidence: ConfidenceDerived,
				Source:     provider,
				Attrs: map[string]any{
					"managed_kind": "method",
					"parent_class": className,
					"source_file":  relSlash,
					"is_lib":       false,
					"token":        fmt.Sprintf("0x%08x", mVA),
				},
			})
			methodCount++
		}
		lastMethodTok = 0
	}
	return out
}

// ParseJavaFileToSymbols parses one JADX .java file into class + method symbols
// preserving full source (up to 256 KiB) and deterministic coordinates for overlays & PoCs.
func ParseJavaFileToSymbols(relSlash, sourceCode string) []Symbol {
	sourceCode = SanitizeJADXLocalPaths(sourceCode)
	if len(sourceCode) > 256*1024 {
		sourceCode = sourceCode[:256*1024] + "\n// [truncated at 256 KiB]"
	}
	cleanRel := strings.TrimPrefix(relSlash, "sources/")
	className := strings.ReplaceAll(strings.TrimSuffix(cleanRel, ".java"), "/", ".")
	isLib := isBoilerplateManagedPath(relSlash)
	classVA := SyntheticManagedToken("jadx", "class:"+className)
	out := []Symbol{{
		Kind:       "function",
		Name:       className,
		Section:    ".dex",
		VA:         &classVA,
		Size:       uint64(len(sourceCode)),
		Signature:  "class " + className,
		Pseudocode: sourceCode,
		Confidence: ConfidenceDerived,
		Source:     "jadx",
		Attrs: map[string]any{
			"managed_kind": "class",
			"source_file":  relSlash,
			"is_lib":       isLib,
		},
	}}

	if isLib {
		return out
	}
	lines := strings.Split(sourceCode, "\n")
	methodCount := 0
	for i := 0; i < len(lines) && methodCount < 250; i++ {
		if mm := reJavaMethodDecl.FindStringSubmatch(lines[i]); len(mm) >= 3 {
			retType, mName := mm[1], mm[2]
			if retType == "return" || retType == "new" || retType == "throw" ||
				mName == "if" || mName == "for" || mName == "while" || mName == "switch" || mName == "catch" {
				continue
			}
			if !strings.Contains(lines[i], "{") && (i+1 >= len(lines) || !strings.Contains(lines[i+1], "{")) {
				continue
			}
			body := extractBraceBlock(lines, i, 32*1024)
			if len(body) < 24 {
				continue
			}
			fullName := className + "." + mName
			mVA := SyntheticManagedToken("jadx", fmt.Sprintf("method:%s#%d", fullName, i))
			out = append(out, Symbol{
				Kind:       "function",
				Name:       fullName,
				Section:    ".dex",
				VA:         &mVA,
				Size:       uint64(len(body)),
				Signature:  strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(lines[i]), "{")),
				Pseudocode: body,
				Confidence: ConfidenceDerived,
				Source:     "jadx",
				Attrs: map[string]any{
					"managed_kind": "method",
					"parent_class": className,
					"source_file":  relSlash,
					"is_lib":       false,
				},
			})
			methodCount++
		}
	}
	return out
}

func extractBraceBlock(lines []string, startLine, maxBytes int) string {
	var b strings.Builder
	depth := 0
	opened := false
	for i := startLine; i < len(lines); i++ {
		ln := lines[i]
		if b.Len()+len(ln)+1 > maxBytes {
			b.WriteString("// [method body truncated]\n")
			break
		}
		b.WriteString(ln)
		b.WriteByte('\n')
		for j := 0; j < len(ln); j++ {
			switch ln[j] {
			case '{':
				depth++
				opened = true
			case '}':
				if depth > 0 {
					depth--
				}
			}
		}
		if opened && depth == 0 {
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// ExtractManagedCallXrefs scans user managed symbols for simple cross-references to other
// indexed symbols (helping Binary Topology visualize .NET / Java call relationships).
func ExtractManagedCallXrefs(syms []Symbol, source string) []Xref {
	if len(syms) == 0 {
		return nil
	}
	type targetInfo struct {
		va   uint64
		name string
	}
	shortTargets := make(map[string]targetInfo)
	for _, s := range syms {
		if s.VA == nil {
			continue
		}
		if isLib, _ := s.Attrs["is_lib"].(bool); isLib {
			continue
		}
		short := s.Name
		if dot := strings.LastIndexByte(short, '.'); dot >= 0 {
			short = short[dot+1:]
		}
		if len(short) >= 3 && short != "Main" && short != "main" && short != "run" && short != "init" && short != "toString" {
			// Keep unique short names only to avoid noisy false call edges
			if _, exists := shortTargets[short]; !exists {
				shortTargets[short] = targetInfo{va: *s.VA, name: s.Name}
			} else {
				shortTargets[short] = targetInfo{} // ambiguous -> mark ignored
			}
		}
	}

	var xrefs []Xref
	for _, s := range syms {
		if s.VA == nil || len(s.Pseudocode) == 0 {
			continue
		}
		if isLib, _ := s.Attrs["is_lib"].(bool); isLib {
			continue
		}
		if mk, _ := s.Attrs["managed_kind"].(string); mk == "class" {
			// Avoid duplicating edges already emitted by method symbols when methods exist
			continue
		}
		seen := map[uint64]bool{}
		for short, tgt := range shortTargets {
			if tgt.va == 0 || tgt.va == *s.VA || seen[tgt.va] {
				continue
			}
			if strings.Contains(s.Pseudocode, short+"(") {
				seen[tgt.va] = true
				fromVA := *s.VA
				toVA := tgt.va
				xrefs = append(xrefs, Xref{
					FromVA:     &fromVA,
					FromSymbol: s.Name,
					ToVA:       &toVA,
					ToSymbol:   tgt.name,
					Kind:       "call",
					Resolution: "direct",
					Source:     source,
				})
				if len(xrefs) >= 2000 {
					return xrefs
				}
			}
		}
	}
	return xrefs
}

// ApplyManagedSourceOverlay applies task-scoped re_idb_ops (rename_symbol, rename_lvar,
// retype_lvar, retype_symbol, set_comment) onto a C# or Java symbol's source cleanly in ~1ms,
// without re-running dnSpy/JADX or mutating the shared baseline cache.
func ApplyManagedSourceOverlay(sym *Symbol, activeOps []IDBOp) (applied int) {
	if sym == nil || len(activeOps) == 0 {
		return 0
	}
	src := sym.Pseudocode
	var symVA uint64
	if sym.VA != nil {
		symVA = *sym.VA
	}
	matchesSym := func(op IDBOp) bool {
		if op.SymbolID != nil && *op.SymbolID == sym.ID && sym.ID > 0 {
			return true
		}
		if symVA != 0 && (op.VA == symVA || (op.FuncVA != nil && *op.FuncVA == symVA)) {
			return true
		}
		return false
	}

	// Pass 1: Collect effective latest renames/retypes/comments in chronological order.
	globalRenames := map[string]string{} // short/full symbol oldName -> newName across all classes
	localRenames := map[string]string{}  // target_name -> new_value scoped to sym
	localRetypes := map[string]string{}  // varName -> newType scoped to sym
	lineComments := map[int]string{}     // 1-based line -> comment
	headerComments := []string{}
	var selfRenamedFrom, selfRenamedTo string
	var selfNewSig string

	for _, op := range activeOps {
		if op.Reverted {
			continue
		}
		mine := matchesSym(op)
		switch op.OpKind {
		case "rename_symbol":
			oldName := strings.TrimSpace(op.OldValue)
			if oldName == "" {
				oldName = strings.TrimSpace(op.TargetName)
			}
			newName := strings.TrimSpace(op.NewValue)
			if newName == "" {
				continue
			}
			if oldName != "" && oldName != newName {
				globalRenames[oldName] = newName
				// Also map trailing member/class identifier if dotted (e.g. Class1.smethod_3 -> Decrypt)
				if dot := strings.LastIndexByte(oldName, '.'); dot >= 0 {
					oldShort := oldName[dot+1:]
					newShort := newName
					if ndot := strings.LastIndexByte(newName, '.'); ndot >= 0 {
						newShort = newName[ndot+1:]
					}
					if len(oldShort) >= 2 && oldShort != newShort {
						globalRenames[oldShort] = newShort
					}
					// If both oldName and newName carry a parent class segment
					// (e.g. com.apex.Mw8pwncq.dhidxu5 -> HmacAesDecryptor.verifyHmacAndDecryptAesCbc),
					// also map the obfuscated parent class identifier cleanly if not already explicitly mapped.
					oldPrefix := oldName[:dot]
					oldCls := oldPrefix
					if pdot := strings.LastIndexByte(oldPrefix, '.'); pdot >= 0 {
						oldCls = oldPrefix[pdot+1:]
					}
					if ndot := strings.LastIndexByte(newName, '.'); ndot > 0 {
						newPrefix := newName[:ndot]
						newCls := newPrefix
						if npdot := strings.LastIndexByte(newPrefix, '.'); npdot >= 0 {
							newCls = newPrefix[npdot+1:]
						}
						if len(oldCls) >= 2 && oldCls != newCls && !isGenericManagedParentName(oldCls) {
							if _, exists := globalRenames[oldCls]; !exists {
								globalRenames[oldCls] = newCls
							}
							if oldCls != oldPrefix {
								if _, exists := globalRenames[oldPrefix]; !exists {
									globalRenames[oldPrefix] = newCls
								}
							}
						}
						// Also map qualified `OldClass.oldShort` -> `NewClass.newShort` even for 1-char members (e.g. EndpointConfig.a)
						qualOld := oldCls + "." + oldShort
						qualNew := newCls + "." + newShort
						if qualOld != qualNew {
							globalRenames[qualOld] = qualNew
						}
					}
				}
			}
			if mine {
				if selfRenamedFrom == "" {
					selfRenamedFrom = firstNonEmpty(oldName, sym.Name)
				}
				selfRenamedTo = newName
				applied++
			}
		case "rename_lvar":
			if mine && strings.TrimSpace(op.TargetName) != "" && strings.TrimSpace(op.NewValue) != "" {
				localRenames[strings.TrimSpace(op.TargetName)] = strings.TrimSpace(op.NewValue)
				applied++
			}
		case "retype_lvar":
			if mine && strings.TrimSpace(op.TargetName) != "" && strings.TrimSpace(op.NewValue) != "" {
				localRetypes[strings.TrimSpace(op.TargetName)] = strings.TrimSpace(op.NewValue)
				applied++
			}
		case "retype_symbol":
			if mine && strings.TrimSpace(op.NewValue) != "" {
				selfNewSig = strings.TrimSpace(op.NewValue)
				applied++
			}
		case "set_comment":
			if !mine {
				continue
			}
			cmt := strings.TrimSpace(op.NewValue)
			tgt := strings.TrimSpace(op.TargetName)
			if m := reLineAnchor.FindStringSubmatch(tgt); len(m) == 2 {
				if ln, err := strconv.Atoi(m[1]); err == nil && ln > 0 {
					if cmt == "" {
						delete(lineComments, ln)
					} else {
						lineComments[ln] = cmt
					}
					applied++
					continue
				}
			}
			if cmt != "" {
				headerComments = append(headerComments, cmt)
				applied++
			}
		}
	}

	if selfRenamedTo != "" {
		sym.RenamedTo = selfRenamedTo
		sym.Name = selfRenamedTo
	} else if dot := strings.LastIndexByte(sym.Name, '.'); dot > 0 {
		// Propagate renamed parent class onto child method names (e.g. com.x.Lh39fb.onCreate -> com.x.Stage1LoaderApplication.onCreate)
		parent := sym.Name[:dot]
		member := sym.Name[dot+1:]
		if newParent, ok := globalRenames[parent]; ok && newParent != "" && newParent != parent {
			full := newParent + "." + member
			sym.RenamedTo = full
			sym.Name = full
		}
	}
	if selfNewSig != "" {
		sym.Signature = selfNewSig
	} else if sym.Signature != "" {
		sig := sym.Signature
		if selfRenamedTo != "" && strings.HasPrefix(sig, "class ") {
			sig = "class " + selfRenamedTo
		} else {
			if selfRenamedFrom != "" && selfRenamedTo != "" {
				oldShort := selfRenamedFrom
				if d := strings.LastIndexByte(oldShort, '.'); d >= 0 {
					oldShort = oldShort[d+1:]
				}
				newShort := selfRenamedTo
				if d := strings.LastIndexByte(newShort, '.'); d >= 0 {
					newShort = newShort[d+1:]
				}
				if oldShort != "" && newShort != "" && oldShort != newShort {
					if r, ch := replaceIdentifierWordBoundary(sig, oldShort, newShort); ch {
						sig = r
					}
				}
			}
			sigKeys := make([]string, 0, len(globalRenames))
			for k := range globalRenames {
				sigKeys = append(sigKeys, k)
			}
			sort.Slice(sigKeys, func(i, j int) bool { return len(sigKeys[i]) > len(sigKeys[j]) })
			for _, oldID := range sigKeys {
				if r, ch := replaceIdentifierWordBoundary(sig, oldID, globalRenames[oldID]); ch {
					sig = r
				}
			}
		}
		sym.Signature = sig
	}

	if src == "" {
		return applied
	}
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = SanitizeJADXLocalPaths(src)

	// Pass 2: Apply retype_lvar first (using original var names before rename_lvar changes them).
	for varName, newType := range localRetypes {
		src = retypeManagedIdentifier(src, varName, newType)
	}

	// Pass 3: Apply global symbol renames (longest identifier first so prefixes don't collide).
	globalKeys := make([]string, 0, len(globalRenames))
	for k := range globalRenames {
		globalKeys = append(globalKeys, k)
	}
	sort.Slice(globalKeys, func(i, j int) bool { return len(globalKeys[i]) > len(globalKeys[j]) })
	for _, oldID := range globalKeys {
		newID := globalRenames[oldID]
		if oldID == "" || newID == "" || oldID == newID {
			continue
		}
		if replaced, changed := replaceIdentifierWordBoundary(src, oldID, newID); changed {
			src = replaced
			applied++
		}
	}

	// Pass 4: Apply local variable/parameter renames.
	localKeys := make([]string, 0, len(localRenames))
	for k := range localRenames {
		localKeys = append(localKeys, k)
	}
	sort.Slice(localKeys, func(i, j int) bool { return len(localKeys[i]) > len(localKeys[j]) })
	for _, oldID := range localKeys {
		newID := localRenames[oldID]
		if replaced, changed := replaceIdentifierWordBoundary(src, oldID, newID); changed {
			src = replaced
		}
	}

	// Pass 5: Apply line-anchored inline comments (e.g. decoded strings) & optional signature override.
	if len(lineComments) > 0 || selfNewSig != "" || len(headerComments) > 0 || selfRenamedFrom != "" {
		lines := strings.Split(src, "\n")
		for ln, cmt := range lineComments {
			idx := ln - 1
			if idx >= 0 && idx < len(lines) {
				cleanCmt := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cmt), "//"))
				if cleanCmt != "" {
					lines[idx] = strings.TrimRight(lines[idx], " \t\r") + " // " + cleanCmt
				}
			}
		}
		if selfNewSig != "" {
			for i := 0; i < min(len(lines), 8); i++ {
				t := strings.TrimSpace(lines[i])
				if t != "" && !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "@") {
					if strings.HasSuffix(t, "{") && !strings.HasSuffix(selfNewSig, "{") {
						lines[i] = selfNewSig + " {"
					} else {
						lines[i] = selfNewSig
					}
					break
				}
			}
		}
		var prefix []string
		if selfRenamedFrom != "" && selfRenamedTo != "" && selfRenamedFrom != selfRenamedTo {
			tokNote := ""
			if symVA != 0 {
				tokNote = fmt.Sprintf(" (token 0x%08x)", symVA)
			}
			prefix = append(prefix, fmt.Sprintf("// [renamed from %s%s]", selfRenamedFrom, tokNote))
		}
		for _, hc := range headerComments {
			prefix = append(prefix, "// "+hc)
		}
		if len(prefix) > 0 {
			src = strings.Join(prefix, "\n") + "\n" + strings.Join(lines, "\n")
		} else {
			src = strings.Join(lines, "\n")
		}
	}

	sym.Pseudocode = src
	return applied
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func isGenericManagedParentName(cls string) bool {
	switch strings.ToLower(strings.TrimSpace(cls)) {
	case "com", "org", "net", "io", "java", "javax", "android", "androidx", "kotlin", "defpackage",
		"main", "app", "application", "activity", "service", "receiver", "utils", "helper", "buildconfig", "r", "program", "form1":
		return true
	default:
		return false
	}
}

func replaceIdentifierWordBoundary(src, oldID, newID string) (string, bool) {
	if oldID == "" || oldID == newID || !strings.Contains(src, oldID) {
		return src, false
	}
	var out strings.Builder
	out.Grow(len(src))
	changed := false
	i := 0
	for i < len(src) {
		idx := strings.Index(src[i:], oldID)
		if idx < 0 {
			out.WriteString(src[i:])
			break
		}
		pos := i + idx
		end := pos + len(oldID)
		leftOK := pos == 0 || !isIdentByte(src[pos-1])
		rightOK := end == len(src) || !isIdentByte(src[end])
		if leftOK && rightOK {
			out.WriteString(src[i:pos])
			out.WriteString(newID)
			changed = true
			i = end
		} else {
			out.WriteString(src[i : pos+1])
			i = pos + 1
		}
	}
	if !changed {
		return src, false
	}
	return out.String(), true
}

// retypeManagedIdentifier rewrites `<oldType> <varName>` declarations/parameters to `<newType> <varName>`.
func retypeManagedIdentifier(src, varName, newType string) string {
	escVar := regexp.QuoteMeta(varName)
	pat := regexp.MustCompile(`(\b[A-Za-z_][A-Za-z0-9_<>\[\]\.\?]*)(\s+)` + escVar + `\b`)
	return pat.ReplaceAllStringFunc(src, func(match string) string {
		subs := pat.FindStringSubmatch(match)
		if len(subs) < 3 {
			return match
		}
		oldType := subs[1]
		switch oldType {
		case "return", "new", "throw", "case", "else", "in", "out", "ref", "await", "yield", "using", "typeof", "sizeof":
			return match
		}
		return newType + subs[2] + varName
	})
}

// GenerateJADXJobf exports active managed rename operations as a JADX `.jobf` rename map
// compatible with desktop JADX-GUI.
func GenerateJADXJobf(ops []IDBOp) string {
	var b strings.Builder
	b.WriteString("# ARTEX Managed Overlay Export (.jobf for JADX-GUI)\n")
	seen := map[string]bool{}
	for _, op := range ops {
		if op.Reverted || op.OpKind != "rename_symbol" {
			continue
		}
		oldName := strings.TrimSpace(firstNonEmpty(op.OldValue, op.TargetName))
		newName := strings.TrimSpace(op.NewValue)
		if oldName == "" || newName == "" || oldName == newName {
			continue
		}
		// Use trailing simple name for JADX target
		simpleNew := newName
		if dot := strings.LastIndexByte(newName, '.'); dot >= 0 {
			simpleNew = newName[dot+1:]
		}
		prefix := "c"
		if strings.Count(oldName, ".") >= 2 {
			prefix = "m"
		}
		key := prefix + " " + oldName
		if seen[key] {
			continue
		}
		seen[key] = true
		fmt.Fprintf(&b, "%s %s = %s\n", prefix, oldName, simpleNew)
	}
	return b.String()
}

// GenerateManagedRenameMapJSON exports all active managed renames, retypes, and comments
// as structured JSON for dnSpy / de4dot / external reporting scripts.
func GenerateManagedRenameMapJSON(artifactName string, ops []IDBOp) []byte {
	type entry struct {
		OpKind     string `json:"op_kind"`
		Token      string `json:"token,omitempty"`
		OldValue   string `json:"old_value,omitempty"`
		TargetName string `json:"target_name,omitempty"`
		NewValue   string `json:"new_value"`
	}
	items := make([]entry, 0)
	for _, op := range ops {
		if op.Reverted {
			continue
		}
		tok := ""
		if op.VA != 0 {
			tok = fmt.Sprintf("0x%08x", op.VA)
		}
		items = append(items, entry{
			OpKind:     op.OpKind,
			Token:      tok,
			OldValue:   op.OldValue,
			TargetName: op.TargetName,
			NewValue:   op.NewValue,
		})
	}
	payload := map[string]any{
		"artifact": artifactName,
		"format":   "artex-managed-overlay-v1",
		"ops":      items,
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	return raw
}

// ensureDirFileExists checks whether a cached managed source directory already completed extraction.
func managedCacheReady(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, ".artex_extracted"))
	return err == nil && !fi.IsDir()
}
