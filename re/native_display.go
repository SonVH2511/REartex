package re

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Only replace complete identifiers outside quoted strings and comments.
// Keep the original line numbers used by screenshots and evidence anchors.
var nativeDisplayTokens = regexp.MustCompile(`(?s)/\*.*?(?:\*/|$)|//[^\n]*|"(?:\\.|[^"\\])*("|$)|'(?:\\.|[^'\\])*('|$)|[a-zA-Z0-9_$]+`)
var nativeDisplayName = regexp.MustCompile("^[a-zA-Z_$][a-zA-Z0-9_$]{0,159}$")

// ApplyNativeDisplayOverlay is only for a detached view after cache hydration.
// ops are active rows of ONE task/artifact in chronological order. The count
// is artifact-wide, including operations we cannot represent as annotations.
func ApplyNativeDisplayOverlay(sym *Symbol, ops []IDBOp) {
	if sym == nil || IsManagedSource(sym.Source) {
		return
	}
	globals, locals := map[string]string{}, map[string]string{}
	notes := map[int]string{}
	originalLabel := sym.RenamedTo
	// Reverse links let a second rename of a local reach its original cached name.
	localRoots := map[string]string{}
	sym.UnsyncedIDBOpsCount = 0
	for _, op := range ops {
		if op.Reverted || (op.ArtifactID != 0 && sym.ArtifactID != 0 && op.ArtifactID != sym.ArtifactID) {
			continue
		}
		if !op.SyncedToIDB {
			sym.UnsyncedIDBOpsCount++
		}
		va := op.VA
		if op.OpKind != "rename_symbol" && op.FuncVA != nil && *op.FuncVA != 0 {
			va = *op.FuncVA
		}
		mine := sym.VA != nil && va != 0 && *sym.VA == va
		if sym.VA == nil || va == 0 {
			mine = op.SymbolID != nil && sym.ID > 0 && *op.SymbolID == sym.ID
		}
		value := strings.TrimSpace(op.NewValue)
		switch op.OpKind {
		case "rename_symbol":
			if mine {
				sym.RenamedTo = originalLabel
				if !op.SyncedToIDB && nativeDisplayName.MatchString(value) {
					sym.RenamedTo = value
				}
			}
			old := strings.TrimSpace(op.OldValue)
			if old == "" {
				old = strings.TrimSpace(op.TargetName)
			}
			aliases := []string{old}
			if va != 0 {
				for _, pfx := range []string{"sub_", "qword_", "dword_", "word_", "byte_", "off_", "xmmword_", "unk_", "loc_"} {
					aliases = append(aliases, fmt.Sprintf("%s%X", pfx, va), fmt.Sprintf("%s%x", pfx, va))
				}
			}
			for _, alias := range aliases {
				if !nativeDisplayName.MatchString(alias) {
					continue
				}
				if op.SyncedToIDB || !nativeDisplayName.MatchString(value) {
					delete(globals, alias)
				} else {
					globals[alias] = value
				}
			}
		case "rename_lvar":
			if mine && nativeDisplayName.MatchString(op.TargetName) {
				root := localRoots[op.TargetName]
				if root == "" {
					root = op.TargetName
				}
				if op.SyncedToIDB || !nativeDisplayName.MatchString(value) {
					delete(locals, root)
					delete(locals, op.TargetName)
				} else {
					locals[root] = value
					locals[op.TargetName] = value
					localRoots[value] = root
				}
			}
		case "set_comment":
			if !mine {
				continue
			}
			line := 1
			if m := reLineAnchor.FindStringSubmatch(op.TargetName); m != nil {
				line, _ = strconv.Atoi(m[1])
			} else if op.TargetName != "" || (op.VA != 0 && op.VA != va) {
				continue
			}
			if op.SyncedToIDB || value == "" {
				delete(notes, line)
			} else {
				notes[line] = strings.Join(strings.Fields(value), " ")
			}
		}
	}
	if sym.UnsyncedIDBOpsCount == 0 || sym.Pseudocode == "" {
		return
	}
	if len(globals)+len(locals) > 0 {
		src := sym.Pseudocode
		if locs := nativeDisplayTokens.FindAllStringIndex(src, -1); len(locs) > 0 {
			var b strings.Builder
			b.Grow(len(src) + 64)
			prev := 0
			for _, loc := range locs {
				s, e := loc[0], loc[1]
				b.WriteString(src[prev:s])
				token := src[s:e]
				repl := ""
				if v, ok := locals[token]; ok {
					repl = v
				} else if v, ok := globals[token]; ok {
					repl = v
				}
				if repl != "" && !isProtectedDisplayToken(src, s, e) {
					b.WriteString(repl)
				} else {
					b.WriteString(token)
				}
				prev = e
			}
			b.WriteString(src[prev:])
			sym.Pseudocode = b.String()
		}
	}
	if len(notes) > 0 {
		lines := strings.Split(sym.Pseudocode, "\n")
		for n, note := range notes {
			if n < 1 || n > len(lines) {
				continue
			}
			suffix := "  // Analyst: " + note
			if !strings.HasSuffix(lines[n-1], suffix) {
				lines[n-1] = strings.TrimSuffix(lines[n-1], "\r") + suffix
			}
		}
		sym.Pseudocode = strings.Join(lines, "\n")
	}
}

// isProtectedDisplayToken keeps IDA 9.4 inline parameter-name hints (e.g. `hModule:`),
// goto/case labels (`lbl:`), and struct/namespace member names (`.x`, `->x`, `::x`) intact.
func isProtectedDisplayToken(src string, start, end int) bool {
	if start > 0 && src[start-1] == '.' {
		return true
	}
	if start >= 2 && ((src[start-2] == '-' && src[start-1] == '>') || (src[start-2] == ':' && src[start-1] == ':')) {
		return true
	}
	if end < len(src) && src[end] == ':' && (end+1 >= len(src) || src[end+1] != ':') {
		return true
	}
	return false
}
