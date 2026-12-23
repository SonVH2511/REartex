package re

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	pocRawNegConstRe   = regexp.MustCompile(`(?:\b|[^\w])-(?:[1-9]\d{6,9})\b`)
	pocRawPtrIndexRe   = regexp.MustCompile(`\b(?:a[1-9]\d*|v[1-9]\d*)\s*\[\s*\d+\s*\]|\*\*\s*(?:\([^)]+\)\s*)?a[1-9]\d*|\*\s*\(\s*_[A-Z0-9_]+\s*\*\s*\)\s*\(\s*(?:a|v)\d+\s*\+\s*\d+`)
	pocGenericVarRe    = regexp.MustCompile(`\b(?:a[1-9]|v[1-9]\d*)\b`)
	pocRawSubCallRe    = regexp.MustCompile(`\bsub_[0-9A-Fa-f]{4,16}\b`)
	pocRawLargeDecRe   = regexp.MustCompile(`\b[1-9]\d{8,9}\b`)
)

// AnalyzePoCPseudocodeQuality inspects the captured pseudocode slice [startLn..endLn]
// and returns non-blocking cleanup warnings when obvious raw Hex-Rays artifacts remain
// (negative 32-bit NTSTATUS/hash decimals, raw pointer indexing a2[50] / **a3, or dense
// unrenamed a1/v3/sub_* identifiers).
func AnalyzePoCPseudocodeQuality(code, lang string, startLn, endLn int) []string {
	if strings.ToLower(strings.TrimSpace(lang)) != "pseudocode" || strings.TrimSpace(code) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return nil
	}
	lo := startLn - 1
	if lo < 0 {
		lo = 0
	}
	hi := endLn
	if hi <= 0 || hi > len(lines) {
		hi = len(lines)
	}
	if lo >= hi {
		return nil
	}
	slice := strings.Join(lines[lo:hi], "\n")

	var warnings []string

	if negs := uniqueMatches(pocRawNegConstRe.FindAllString(slice, 6), 3); len(negs) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"Raw negative 32-bit decimal constant(s) detected (%s) — use set_num_format with 'enum:STATUS_...' / 'enum:...' (IDA M-key) or 'hex' before capturing PoC",
			strings.Join(negs, ", "),
		))
	} else if decs := uniqueMatches(pocRawLargeDecRe.FindAllString(slice, 6), 3); len(decs) >= 2 {
		warnings = append(warnings, fmt.Sprintf(
			"Large raw decimal literal(s) detected (%s) — convert API hashes/bitmasks with set_num_format ('hex' or 'enum:<Name>')",
			strings.Join(decs, ", "),
		))
	}

	if ptrs := uniqueMatches(pocRawPtrIndexRe.FindAllString(slice, 6), 3); len(ptrs) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"Raw struct/pointer arithmetic detected (%s) — define a struct with define_type (or use Windows types like PEXCEPTION_POINTERS) and apply retype_lvar so fields render cleanly",
			strings.Join(ptrs, ", "),
		))
	}

	rawVars := uniqueMatches(pocGenericVarRe.FindAllString(slice, 20), 6)
	if len(rawVars) >= 4 {
		warnings = append(warnings, fmt.Sprintf(
			"Multiple unrenamed Hex-Rays variables in PoC slice (%s) — apply rename_lvar / retype_lvar to clarify key parameters and locals instead of relying on callouts",
			strings.Join(rawVars, ", "),
		))
	}

	if subs := uniqueMatches(pocRawSubCallRe.FindAllString(slice, 8), 3); len(subs) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"Unresolved sub_* symbol(s) inside PoC slice (%s) — inspect and rename_symbol if their role is verified",
			strings.Join(subs, ", "),
		))
	}

	return warnings
}

func uniqueMatches(in []string, limit int) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, min(len(in), limit))
	for _, s := range in {
		clean := strings.TrimSpace(s)
		if idx := strings.IndexAny(clean, "(-* "); idx == 0 && !strings.HasPrefix(clean, "-") && !strings.HasPrefix(clean, "*") {
			clean = strings.TrimLeft(clean, " (")
		}
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= limit {
			break
		}
	}
	return out
}
