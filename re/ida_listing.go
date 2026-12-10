package re

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type idaParsedInsn struct {
	va       uint64
	bytes    []string
	mnemonic string
	operands string
	raw      string
}

type idaFrameVar struct {
	offset  int64 // negative for locals (var_XX), >= 0 for args (arg_XX)
	name    string
	ptrType string
	fromC   bool
}

var (
	reObjdumpFuncHdr  = regexp.MustCompile(`^[0-9a-fA-F]{6,16}\s+<[^>]+>:\s*$`)
	rePseudocodeStack = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_\s\*]*?)\s*(\**)\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*;\s*//\s*(.*)$`)
	reRbpOffset       = regexp.MustCompile(`\[(?:rbp|ebp)\s*([+-])\s*0?([0-9a-fA-F]+)h?\]`)
	reRspOffset       = regexp.MustCompile(`\[(?:rsp|esp)\s*\+\s*0?([0-9a-fA-F]+)h?\]`)
	reAutoHexVar      = regexp.MustCompile(`^v\d+$`)
	reAsmVarSlot      = regexp.MustCompile(`\bvar_([0-9a-fA-F]+)\b`)
	reAsmArgSlot      = regexp.MustCompile(`\barg_([0-9a-fA-F]+)\b`)
	reAsmRspNamedSlot = regexp.MustCompile(`\[(?:rsp|esp)\+0?([0-9a-fA-F]+)h\+([A-Za-z_][A-Za-z0-9_]*)`)
	reRawRbpDisp      = regexp.MustCompile(`\[(?:rbp|ebp)\s*-\s*0x([0-9a-fA-F]+)\]`)
	reIntraLocLabel   = regexp.MustCompile(`\b(loc_[0-9a-fA-F]+|locret_[0-9a-fA-F]+)\b`)
	reObjdumpBranch   = regexp.MustCompile(`^(0x[0-9a-fA-F]+)\s+<[^>+]+(?:\+0x[0-9a-fA-F]+)?>$`)
	reSubRspImm       = regexp.MustCompile(`^(?:rsp|esp),\s*(?:0x([0-9a-fA-F]+)|0?([0-9a-fA-F]+)h|\d+)$`)
)

var idaAsmPrefixes = map[string]bool{
	"lock": true, "rep": true, "repe": true, "repz": true,
	"repne": true, "repnz": true, "bnd": true, "notrack": true, "data16": true,
}

var idaUnconditionalBreaks = map[string]bool{
	"jmp": true, "jmpq": true, "ljmp": true,
	"ret": true, "retn": true, "retq": true,
	"ud2": true,
}

// FormatIDADisasmListing enriches raw instruction lines (from IDA headless or llvm-objdump)
// into a complete, authentic IDA Pro text disassembly view:
//   - Subroutine banner, frame attributes, and C prototype comment
//   - `func_name proc near` + sorted stack variable/argument stub definitions (`var_XX = ... ptr -0XXh`)
//   - Local basic-block labels (`loc_XXXXXX:`) with `CODE XREF` direction arrows (`↑j` / `↓j`)
//   - Tab-structured `<sec>:<ADDR>\t<UPPER_BYTES>\t<mnemonic>\t<operands>` rows for 6-byte wrapping
//   - Basic-block divider lines (`; ---------------------------------------------------------------------------`) and `endp`
func FormatIDADisasmListing(sym *Symbol) string {
	if sym == nil {
		return ""
	}
	raw := strings.TrimSpace(sym.Disasm)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "; =============== S U B R O U T I N E") || strings.Contains(raw, " proc near") {
		return sym.Disasm
	}

	lines := strings.Split(strings.ReplaceAll(sym.Disasm, "\r\n", "\n"), "\n")
	var insns []idaParsedInsn
	var trailingComments []string

	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" || reObjdumpFuncHdr.MatchString(trim) {
			continue
		}
		if strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "#") {
			trailingComments = append(trailingComments, trim)
			continue
		}
		if pi, ok := parseRawInsnLine(trim); ok {
			insns = append(insns, pi)
		}
	}
	if len(insns) == 0 {
		return sym.Disasm
	}

	startVA := insns[0].va
	if sym.VA != nil && *sym.VA > 0 {
		startVA = *sym.VA
	}
	lastVA := insns[len(insns)-1].va

	fnName := strings.TrimSpace(sym.RenamedTo)
	if fnName == "" {
		fnName = strings.TrimSpace(sym.Name)
	}
	if fnName == "" {
		fnName = fmt.Sprintf("sub_%X", startVA)
	}

	sec := strings.TrimSpace(sym.Section)
	if sec == "" {
		sec = ".text"
	}

	vaSet := make(map[uint64]bool, len(insns))
	for _, in := range insns {
		vaSet[in.va] = true
	}

	// Normalize llvm-objdump intra-function jump operands (`0x5cba82 <main+0x52>` -> `loc_5CBA82`)
	// and collect local branch labels + CODE XREF annotations.
	type labelInfo struct {
		name  string
		xrefs []string
		seen  map[string]bool
	}
	labels := make(map[uint64]*labelInfo)
	addXref := func(targetVA uint64, labelName string, fromVA uint64) {
		if targetVA == startVA || !vaSet[targetVA] {
			return
		}
		li := labels[targetVA]
		if li == nil {
			li = &labelInfo{name: labelName, seen: make(map[string]bool)}
			labels[targetVA] = li
		}
		arrow := "↓j"
		if fromVA > targetVA {
			arrow = "↑j"
		}
		var ref string
		if fromVA > startVA {
			ref = fmt.Sprintf("%s+%X%s", fnName, fromVA-startVA, arrow)
		} else {
			ref = fmt.Sprintf("%s%s", fnName, arrow)
		}
		if !li.seen[ref] && len(li.xrefs) < 4 {
			li.seen[ref] = true
			li.xrefs = append(li.xrefs, ref)
		}
	}

	for idx := range insns {
		in := &insns[idx]
		if m := reObjdumpBranch.FindStringSubmatch(strings.TrimSpace(in.operands)); m != nil {
			if targetVA, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(m[1]), "0x"), 16, 64); err == nil {
				if targetVA != startVA && vaSet[targetVA] {
					lbl := fmt.Sprintf("loc_%X", targetVA)
					in.operands = lbl
					addXref(targetVA, lbl, in.va)
					continue
				}
			}
		}
		for _, m := range reIntraLocLabel.FindAllStringSubmatch(in.operands, -1) {
			lbl := m[1]
			parts := strings.SplitN(lbl, "_", 2)
			if len(parts) == 2 {
				if targetVA, err := strconv.ParseUint(parts[1], 16, 64); err == nil {
					normLbl := parts[0] + "_" + strings.ToUpper(parts[1])
					addXref(targetVA, normLbl, in.va)
				}
			}
		}
	}

	// Detect function attributes (bp-based frame / thunk)
	var attrs []string
	isBPFrame := false
	for i := 0; i < len(insns) && i < 8; i++ {
		mn := strings.ToLower(insns[i].mnemonic)
		op := strings.ToLower(strings.TrimSpace(insns[i].operands))
		if (mn == "push" || mn == "pushq") && (op == "rbp" || op == "ebp") {
			isBPFrame = true
			break
		}
		if strings.HasPrefix(mn, "mov") && (op == "rbp, rsp" || op == "ebp, esp") {
			isBPFrame = true
			break
		}
	}
	if isBPFrame {
		attrs = append(attrs, "bp-based frame")
	}
	if len(insns) == 1 && strings.HasPrefix(strings.ToLower(insns[0].mnemonic), "jmp") {
		attrs = append(attrs, "thunk")
	}

	proto := extractCPrototype(sym, fnName)
	frameVars, extraSlots := extractIDAFrameStubs(sym, insns)

	startPrefix := fmtIDAAddr(sec, startVA)
	var out []string

	out = append(out, fmt.Sprintf("%s ; =============== S U B R O U T I N E =======================================", startPrefix))
	out = append(out, startPrefix)
	if len(attrs) > 0 {
		out = append(out, fmt.Sprintf("%s ; Attributes: %s", startPrefix, strings.Join(attrs, " ")))
		out = append(out, startPrefix)
	}
	if proto != "" {
		out = append(out, fmt.Sprintf("%s ; %s", startPrefix, proto))
	}
	out = append(out, fmt.Sprintf("%s %-17s proc near", startPrefix, fnName))

	if len(frameVars) > 0 {
		out = append(out, startPrefix)
		for _, fv := range frameVars {
			offStr := fmtIDASignedHex(fv.offset)
			out = append(out, fmt.Sprintf("%s %-17s = %s %s", startPrefix, fv.name, fv.ptrType, offStr))
		}
		if extraSlots > 0 {
			out = append(out, fmt.Sprintf("%s ; ... (+%d additional stack frame slots)", startPrefix, extraSlots))
		}
	}
	out = append(out, startPrefix)

	prevWasBlankOrSep := true
	for i, in := range insns {
		addrPfx := fmtIDAAddr(sec, in.va)
		if li, hasLbl := labels[in.va]; hasLbl {
			if !prevWasBlankOrSep {
				out = append(out, addrPfx)
			}
			lblCol := li.name + ":"
			if len(li.xrefs) > 0 {
				out = append(out, fmt.Sprintf("%s %-39s ; CODE XREF: %s", addrPfx, lblCol, strings.Join(li.xrefs, ", ")))
			} else {
				out = append(out, fmt.Sprintf("%s %s", addrPfx, lblCol))
			}
		}

		bytesCol := strings.Join(in.bytes, " ")
		if in.operands != "" {
			out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s", addrPfx, bytesCol, in.mnemonic, in.operands))
		} else {
			out = append(out, fmt.Sprintf("%s\t%s\t%s\t", addrPfx, bytesCol, in.mnemonic))
		}
		prevWasBlankOrSep = false

		primaryOp := strings.ToLower(in.mnemonic)
		if sp := strings.LastIndexByte(primaryOp, ' '); sp >= 0 {
			primaryOp = primaryOp[sp+1:]
		}
		if idaUnconditionalBreaks[primaryOp] && i < len(insns)-1 {
			out = append(out, fmt.Sprintf("%s ; ---------------------------------------------------------------------------", addrPfx))
			nextPfx := fmtIDAAddr(sec, insns[i+1].va)
			out = append(out, nextPfx)
			prevWasBlankOrSep = true
		}
	}

	endPfx := fmtIDAAddr(sec, lastVA)
	for _, tc := range trailingComments {
		out = append(out, fmt.Sprintf("%s %s", endPfx, tc))
	}
	out = append(out, fmt.Sprintf("%s %-17s endp", endPfx, fnName))

	return strings.Join(out, "\n")
}

func parseRawInsnLine(trim string) (idaParsedInsn, bool) {
	colon := strings.IndexByte(trim, ':')
	if colon <= 0 || colon > 24 {
		return idaParsedInsn{}, false
	}
	addrCand := strings.TrimSpace(trim[:colon])
	// Support optional `.text:005CBA30:` or `0x5cba30:` or `5cba30:`
	if dotColon := strings.LastIndexByte(addrCand, ':'); dotColon >= 0 {
		addrCand = addrCand[dotColon+1:]
	}
	addrClean := strings.TrimPrefix(strings.TrimPrefix(addrCand, "0x"), "0X")
	va, err := strconv.ParseUint(addrClean, 16, 64)
	if err != nil {
		return idaParsedInsn{}, false
	}

	after := strings.TrimLeft(trim[colon+1:], " \t")
	if after == "" {
		return idaParsedInsn{}, false
	}

	var byteTokens []string
	if tabParts := strings.Split(after, "\t"); len(tabParts) >= 2 && isHexByteSequence(strings.TrimSpace(tabParts[0])) {
		for _, f := range strings.Fields(tabParts[0]) {
			byteTokens = append(byteTokens, strings.ToUpper(f))
		}
		after = strings.TrimLeft(strings.Join(tabParts[1:], " "), " \t")
	} else {
		fields := strings.Fields(after)
		bEnd := 0
		for bEnd < len(fields) && bEnd < 15 && len(fields[bEnd]) == 2 && isHexByteSequence(fields[bEnd]) {
			bEnd++
		}
		// Only treat leading 2-char tokens as hex bytes if followed by a mnemonic word and separated by >=2 spaces
		if bEnd > 0 && bEnd < len(fields) {
			candidateBytes := strings.Join(fields[:bEnd], " ")
			if idx := strings.Index(after, fields[bEnd]); idx > len(candidateBytes)+1 {
				for _, f := range fields[:bEnd] {
					byteTokens = append(byteTokens, strings.ToUpper(f))
				}
				after = strings.TrimSpace(after[idx:])
			}
		}
	}

	norm := strings.Join(strings.Fields(after), " ")
	if norm == "" {
		return idaParsedInsn{}, false
	}
	words := strings.Split(norm, " ")
	if len(words) == 0 {
		return idaParsedInsn{}, false
	}
	c0 := words[0][0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '.') {
		return idaParsedInsn{}, false
	}

	mnemonic := words[0]
	restIdx := 1
	if idaAsmPrefixes[strings.ToLower(words[0])] && len(words) >= 2 {
		mnemonic = words[0] + " " + words[1]
		restIdx = 2
	}
	operands := ""
	if restIdx < len(words) {
		// Preserve spacing cleanly after mnemonic from `after`
		lastWord := words[restIdx-1]
		if pos := strings.Index(after, lastWord); pos >= 0 {
			operands = strings.TrimSpace(after[pos+len(lastWord):])
			operands = strings.Join(strings.Fields(strings.ReplaceAll(operands, "\t", " ")), " ")
		} else {
			operands = strings.Join(words[restIdx:], " ")
		}
	}

	return idaParsedInsn{
		va:       va,
		bytes:    byteTokens,
		mnemonic: mnemonic,
		operands: operands,
		raw:      trim,
	}, true
}

func extractCPrototype(sym *Symbol, fnName string) string {
	if sym.Pseudocode != "" {
		for _, ln := range strings.Split(strings.ReplaceAll(sym.Pseudocode, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") {
				continue
			}
			if t == "{" {
				break
			}
			if strings.Contains(t, "(") && strings.HasSuffix(t, ")") {
				if sym.Name != "" && fnName != sym.Name {
					t = strings.Replace(t, sym.Name+"(", fnName+"(", 1)
				}
				return t
			}
			break
		}
	}
	sig := strings.TrimSpace(sym.Signature)
	if sig != "" && !strings.HasPrefix(sig, "//") {
		return sig
	}
	return ""
}

func extractIDAFrameStubs(sym *Symbol, insns []idaParsedInsn) ([]idaFrameVar, int) {
	byOffset := make(map[int64]idaFrameVar)
	namedOffsets := make(map[string]int64)

	// Estimate frame size from IDA's `[rsp+0F8h+var_D0]` or `sub rsp, 0C8h` + pushed regs
	var frameSize int64
	var pushedBytes int64
	for i, in := range insns {
		mn := strings.ToLower(in.mnemonic)
		if i < 12 && (mn == "push" || mn == "pushq") {
			pushedBytes += 8
		}
		if i < 16 && mn == "sub" {
			if m := reSubRspImm.FindStringSubmatch(strings.TrimSpace(in.operands)); m != nil {
				hexStr := m[1]
				if hexStr == "" {
					hexStr = m[2]
				}
				if hexStr != "" {
					if v, err := strconv.ParseInt(hexStr, 16, 64); err == nil && frameSize == 0 {
						frameSize = v + pushedBytes
					}
				}
			}
		}
		if m := reAsmRspNamedSlot.FindStringSubmatch(in.operands); m != nil {
			if spVal, err := strconv.ParseInt(m[1], 16, 64); err == nil && spVal > frameSize {
				frameSize = spVal
			}
		}
	}

	// 1. Parse Hex-Rays stack variable comments (`char v28; // [rsp+Fh] [rbp-E9h] BYREF`)
	if sym.Pseudocode != "" {
		inHeader := false
		for _, ln := range strings.Split(strings.ReplaceAll(sym.Pseudocode, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(ln)
			if t == "{" {
				inHeader = true
				continue
			}
			if !inHeader {
				continue
			}
			if t == "" {
				// Hex-Rays places a blank line right after local declarations
				break
			}
			m := rePseudocodeStack.FindStringSubmatch(ln)
			if m == nil {
				if !strings.Contains(t, "//") {
					break
				}
				continue
			}
			cType := strings.TrimSpace(m[1] + " " + m[2])
			cName := strings.TrimSpace(m[3])
			cmt := m[4]

			var offset int64
			hasOff := false
			if rm := reRbpOffset.FindStringSubmatch(cmt); rm != nil {
				if v, err := strconv.ParseInt(rm[2], 16, 64); err == nil {
					if rm[1] == "-" {
						offset = -v
					} else {
						offset = v
					}
					hasOff = true
				}
			} else if sm := reRspOffset.FindStringSubmatch(cmt); sm != nil {
				if v, err := strconv.ParseInt(sm[1], 16, 64); err == nil && frameSize > v {
					offset = -(frameSize - v)
					hasOff = true
				}
			}
			if !hasOff || offset == 0 {
				continue
			}

			asmName := cName
			if reAutoHexVar.MatchString(cName) && offset < 0 {
				asmName = fmt.Sprintf("var_%X", -offset)
			}
			fv := idaFrameVar{
				offset:  offset,
				name:    asmName,
				ptrType: cTypeToIDAPtrType(cType),
				fromC:   true,
			}
			byOffset[offset] = fv
			namedOffsets[asmName] = offset
		}
	}

	// 2. Scan ASM instructions for `var_<HEX>`, `arg_<HEX>`, and raw `[rbp - 0x<HEX>]`
	for _, in := range insns {
		ptrHint := inferAsmPtrType(in.mnemonic, in.operands)

		for _, m := range reAsmVarSlot.FindAllStringSubmatch(in.operands, -1) {
			if v, err := strconv.ParseInt(m[1], 16, 64); err == nil && v > 0 {
				off := -v
				if _, exists := byOffset[off]; !exists {
					name := "var_" + strings.ToUpper(m[1])
					byOffset[off] = idaFrameVar{offset: off, name: name, ptrType: ptrHint}
					namedOffsets[name] = off
				}
			}
		}
		for _, m := range reAsmArgSlot.FindAllStringSubmatch(in.operands, -1) {
			if v, err := strconv.ParseInt(m[1], 16, 64); err == nil && v >= 0 {
				off := v
				if _, exists := byOffset[off]; !exists {
					name := "arg_" + strings.ToUpper(m[1])
					byOffset[off] = idaFrameVar{offset: off, name: name, ptrType: ptrHint}
					namedOffsets[name] = off
				}
			}
		}
		for _, m := range reRawRbpDisp.FindAllStringSubmatch(in.operands, -1) {
			if v, err := strconv.ParseInt(m[1], 16, 64); err == nil && v > 0 && v <= 0x10000 {
				off := -v
				if _, exists := byOffset[off]; !exists {
					name := fmt.Sprintf("var_%X", v)
					byOffset[off] = idaFrameVar{offset: off, name: name, ptrType: ptrHint}
					namedOffsets[name] = off
				}
			}
		}
	}

	out := make([]idaFrameVar, 0, len(byOffset))
	for _, fv := range byOffset {
		out = append(out, fv)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].offset < out[j].offset
	})

	const maxStubVars = 40
	extra := 0
	if len(out) > maxStubVars {
		extra = len(out) - maxStubVars
		out = out[:maxStubVars]
	}
	return out, extra
}

func cTypeToIDAPtrType(cType string) string {
	t := strings.TrimSpace(cType)
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "struct ") {
		fields := strings.Fields(t)
		if len(fields) >= 2 && !strings.Contains(t, "*") {
			return fields[1] + " ptr"
		}
	}
	if strings.Contains(t, "*") {
		return "qword ptr"
	}
	switch {
	case strings.Contains(low, "oword"), strings.Contains(low, "int128"), strings.Contains(low, "m128"):
		return "xmmword ptr"
	case strings.Contains(low, "int64"), strings.Contains(low, "qword"), strings.Contains(low, "size_t"),
		strings.Contains(low, "long long"), strings.Contains(low, "double"), strings.Contains(low, "pthread"):
		return "qword ptr"
	case strings.Contains(low, "short"), strings.Contains(low, "int16"), strings.Contains(low, "_word"), strings.Contains(low, "wchar"):
		return "word ptr"
	case strings.Contains(low, "char"), strings.Contains(low, "bool"), strings.Contains(low, "int8"), strings.Contains(low, "_byte"):
		return "byte ptr"
	case strings.Contains(low, "int"), strings.Contains(low, "_dword"), strings.Contains(low, "float"):
		return "dword ptr"
	default:
		return "qword ptr"
	}
}

func inferAsmPtrType(mnemonic, operands string) string {
	low := strings.ToLower(operands)
	switch {
	case strings.Contains(low, "xmmword ptr"), strings.Contains(low, "xmm"):
		return "xmmword ptr"
	case strings.Contains(low, "qword ptr"):
		return "qword ptr"
	case strings.Contains(low, "dword ptr"):
		return "dword ptr"
	case strings.Contains(low, "word ptr"):
		return "word ptr"
	case strings.Contains(low, "byte ptr"):
		return "byte ptr"
	}
	if strings.HasPrefix(strings.ToLower(mnemonic), "movdqa") || strings.HasPrefix(strings.ToLower(mnemonic), "movups") || strings.HasPrefix(strings.ToLower(mnemonic), "movaps") {
		return "xmmword ptr"
	}
	for _, r32 := range []string{"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"} {
		if strings.Contains(low, r32) {
			return "dword ptr"
		}
	}
	return "qword ptr"
}

func fmtIDAAddr(sec string, va uint64) string {
	if va > 0xffffffff {
		return fmt.Sprintf("%s:%016X", sec, va)
	}
	return fmt.Sprintf("%s:%08X", sec, va)
}

func fmtIDASignedHex(off int64) string {
	if off < 0 {
		return "-" + fmtIDAHexMag(uint64(-off))
	}
	return " " + fmtIDAHexMag(uint64(off))
}

func fmtIDAHexMag(u uint64) string {
	if u < 10 {
		return fmt.Sprintf("%d", u)
	}
	h := fmt.Sprintf("%X", u)
	if h[0] >= 'A' && h[0] <= 'F' {
		return "0" + h + "h"
	}
	return h + "h"
}
