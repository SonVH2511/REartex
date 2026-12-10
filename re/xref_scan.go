package re

import (
	"encoding/binary"
	"strings"
)

type scanSpan struct {
	name       string
	va         uint64
	fileOffset uint64
	size       uint64
	exec       bool
	data       bool
}

// ScanBinaryXrefs performs a fast (~5-15ms) pure-Go byte-level cross-reference
// scan toward targetVA across an artifact's mapped code and data spans.
// It catches:
//   - x86/x86-64 direct relative `call rel32` (E8), `jmp rel32` (E9), `jcc rel32` (0F 8x)
//   - x86-64 `RIP-relative` instructions (`lea`, `mov`, `cmp`, `call/jmp [rip+disp32]`, etc.)
//   - 64-bit / 32-bit pointer entries inside `.data.rel.ro`, `.rdata`, `.rodata`, `.data`, `.init_array`
//     (essential for Rust `(ptr, len)` fat slices and C++ vtables even before IDA runs).
func ScanBinaryXrefs(raw []byte, am *AddressMap, meta ArtifactMetadata, targetVA uint64, bits int, arch string, limit int) []Xref {
	if len(raw) == 0 || limit <= 0 {
		return nil
	}
	if limit > 500 {
		limit = 500
	}
	spans := buildScanSpans(raw, am, meta)
	if len(spans) == 0 {
		return nil
	}

	isX86 := arch == "" || strings.Contains(strings.ToLower(arch), "86") || strings.Contains(strings.ToLower(arch), "amd64")
	is64 := bits == 64 || (bits == 0 && !strings.Contains(strings.ToLower(arch), "386"))

	var out []Xref
	seen := make(map[uint64]bool)
	emit := func(fromVA uint64, fromSym, kind string) bool {
		if fromVA == targetVA || seen[fromVA] {
			return len(out) < limit
		}
		seen[fromVA] = true
		fva := fromVA
		tva := targetVA
		out = append(out, Xref{
			FromSymbol: fromSym,
			FromVA:     &fva,
			ToVA:       &tva,
			Kind:       kind,
			Resolution: ConfidenceObserved,
			Source:     "go-native:xref-scan",
		})
		return len(out) < limit
	}

	// 1. Scan executable spans for direct calls/jumps and x86-64 RIP-relative addressing
	if isX86 {
		for _, sp := range spans {
			if !sp.exec {
				continue
			}
			buf := raw[sp.fileOffset : sp.fileOffset+sp.size]
			n := len(buf)
			for i := 0; i+5 <= n; i++ {
				b0 := buf[i]
				// Direct E8 call rel32 / E9 jmp rel32
				if b0 == 0xE8 || b0 == 0xE9 {
					disp := int64(int32(binary.LittleEndian.Uint32(buf[i+1 : i+5])))
					dest := uint64(int64(sp.va) + int64(i) + 5 + disp)
					if dest == targetVA {
						kind := "call"
						if b0 == 0xE9 {
							kind = "jump"
						}
						if !emit(sp.va+uint64(i), sp.name, kind) {
							return out
						}
					}
				}
				// Conditional 0F 80..8F jcc rel32
				if b0 == 0x0F && i+6 <= n && (buf[i+1]&0xF0) == 0x80 {
					disp := int64(int32(binary.LittleEndian.Uint32(buf[i+2 : i+6])))
					dest := uint64(int64(sp.va) + int64(i) + 6 + disp)
					if dest == targetVA {
						if !emit(sp.va+uint64(i), sp.name, "jump") {
							return out
						}
					}
				}
				// x86-64 RIP-relative ModRM ([rip + disp32]: mod=00, rm=101 -> (modrm & 0xC7) == 0x05)
				if is64 && i >= 1 && (b0&0xC7) == 0x05 {
					disp := int64(int32(binary.LittleEndian.Uint32(buf[i+1 : i+5])))
					baseNext := int64(sp.va) + int64(i) + 5 + disp
					diff := int64(targetVA) - baseNext
					if diff >= 0 && diff <= 8 {
						insnOff, immLen, kind, ok := matchRIPRelInstruction(buf, i, b0)
						if ok && int64(immLen) == diff {
							if !emit(sp.va+uint64(insnOff), sp.name, kind) {
								return out
							}
						}
					}
				}
			}
		}
	}

	// 2. Scan data spans (.data.rel.ro, .rdata, .rodata, .data, .init_array, .got) for pointer entries
	ptrSize := 8
	if !is64 {
		ptrSize = 4
	}
	for _, sp := range spans {
		if !sp.data {
			continue
		}
		buf := raw[sp.fileOffset : sp.fileOffset+sp.size]
		step := 4
		if len(buf) <= (2 << 20) {
			step = 1
		}
		for i := 0; i+ptrSize <= len(buf); i += step {
			var val uint64
			if ptrSize == 8 {
				val = binary.LittleEndian.Uint64(buf[i : i+8])
			} else {
				val = uint64(binary.LittleEndian.Uint32(buf[i : i+4]))
			}
			if val == targetVA {
				if !emit(sp.va+uint64(i), sp.name, "data_read") {
					return out
				}
			}
		}
	}

	return out
}

func matchRIPRelInstruction(buf []byte, modrmIdx int, modrm byte) (insnStart int, immLen int, kind string, ok bool) {
	opIdx := modrmIdx - 1
	op := buf[opIdx]
	reg := (modrm >> 3) & 0x07

	// 2-byte 0x0F escape (e.g. movups/movaps/movdqu/movzx/cmov [rip+disp32])
	if opIdx >= 1 && buf[opIdx-1] == 0x0F {
		start := stripLegacyAndREX(buf, opIdx-1)
		switch op {
		case 0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F, 0xB6, 0xB7, 0xBE, 0xBF:
			if op == 0x11 || op == 0x29 || op == 0x7F {
				return start, 0, "data_write", true
			}
			return start, 0, "data_read", true
		}
		return 0, 0, "", false
	}

	start := stripLegacyAndREX(buf, opIdx)
	switch op {
	case 0x8D, 0x8B, 0x8A, 0x63, 0x3B, 0x3A, 0x39, 0x38, 0x03, 0x2B, 0x33, 0x23, 0x0B, 0x85, 0x84:
		// lea, mov reg<-mem, movsxd, cmp, add/sub/xor/and/or/test
		return start, 0, "data_read", true
	case 0x89, 0x88, 0x01, 0x29, 0x31, 0x21, 0x09:
		// mov mem<-reg, add/sub/xor/and/or mem<-reg
		return start, 0, "data_write", true
	case 0xFF:
		if reg == 2 {
			return start, 0, "call", true
		}
		if reg == 4 {
			return start, 0, "jump", true
		}
		if reg == 6 {
			return start, 0, "data_read", true
		}
	case 0x80, 0x83, 0xC0, 0xC1, 0x6B:
		return start, 1, "data_read", true
	case 0xC6:
		if reg == 0 {
			return start, 1, "data_write", true
		}
	case 0x81, 0x69:
		if hasOperandSize16Prefix(buf, start, opIdx) {
			return start, 2, "data_read", true
		}
		return start, 4, "data_read", true
	case 0xC7:
		if reg == 0 {
			if hasOperandSize16Prefix(buf, start, opIdx) {
				return start, 2, "data_write", true
			}
			return start, 4, "data_write", true
		}
	case 0xF6:
		if reg == 0 {
			return start, 1, "data_read", true
		}
		return start, 0, "data_read", true
	case 0xF7:
		if reg == 0 {
			if hasOperandSize16Prefix(buf, start, opIdx) {
				return start, 2, "data_read", true
			}
			return start, 4, "data_read", true
		}
		return start, 0, "data_read", true
	}
	return 0, 0, "", false
}

func stripLegacyAndREX(buf []byte, opIdx int) int {
	cur := opIdx
	// Optional REX prefix (0x40..0x4F) immediately precedes opcode (or 0x0F)
	if cur >= 1 && (buf[cur-1]&0xF0) == 0x40 {
		cur--
	}
	// Optional 1-2 legacy prefixes (0x66, 0xF2, 0xF3, 0x2E, 0x3E, 0x64, 0x65)
	for steps := 0; steps < 2 && cur >= 1; steps++ {
		p := buf[cur-1]
		if p == 0x66 || p == 0xF2 || p == 0xF3 || p == 0x64 || p == 0x65 {
			cur--
		} else {
			break
		}
	}
	return cur
}

func hasOperandSize16Prefix(buf []byte, start, opIdx int) bool {
	for i := start; i < opIdx; i++ {
		if buf[i] == 0x66 {
			return true
		}
	}
	return false
}

func buildScanSpans(raw []byte, am *AddressMap, meta ArtifactMetadata) []scanSpan {
	fileLen := uint64(len(raw))
	var out []scanSpan

	if len(meta.Sections) > 0 {
		for _, sec := range meta.Sections {
			if sec.RawSize == 0 || sec.VA == nil || sec.FileOffset >= fileLen {
				continue
			}
			sz := sec.RawSize
			if sec.FileOffset+sz > fileLen {
				sz = fileLen - sec.FileOffset
			}
			lname := strings.ToLower(sec.Name)
			lperm := strings.ToLower(sec.Permissions)
			isExec := strings.Contains(lperm, "x") || lname == ".text" || lname == "__text" || lname == "code"
			isData := !isExec || lperm == ""
			out = append(out, scanSpan{
				name:       sec.Name,
				va:         *sec.VA,
				fileOffset: sec.FileOffset,
				size:       sz,
				exec:       isExec,
				data:       isData,
			})
		}
		if len(out) > 0 {
			return out
		}
	}

	if len(meta.Segments) > 0 {
		for _, seg := range meta.Segments {
			if seg.FileSize == 0 || seg.FileOffset >= fileLen {
				continue
			}
			sz := seg.FileSize
			if seg.FileOffset+sz > fileLen {
				sz = fileLen - seg.FileOffset
			}
			lperm := strings.ToLower(seg.Permissions)
			isExec := strings.Contains(lperm, "x") || lperm == ""
			isData := !strings.Contains(lperm, "x") || strings.Contains(lperm, "r") || lperm == ""
			out = append(out, scanSpan{
				name:       nzStr(seg.Name, seg.Type),
				va:         seg.VA,
				fileOffset: seg.FileOffset,
				size:       sz,
				exec:       isExec,
				data:       isData,
			})
		}
		if len(out) > 0 {
			return out
		}
	}

	if am != nil && len(am.Mappings) > 0 {
		for _, m := range am.Mappings {
			if m.Size == 0 || m.FileOffset >= fileLen {
				continue
			}
			sz := m.Size
			if m.FileOffset+sz > fileLen {
				sz = fileLen - m.FileOffset
			}
			out = append(out, scanSpan{
				name:       m.Name,
				va:         m.VA,
				fileOffset: m.FileOffset,
				size:       sz,
				exec:       true,
				data:       true,
			})
		}
		return out
	}

	return []scanSpan{{
		name:       "raw",
		va:         0,
		fileOffset: 0,
		size:       fileLen,
		exec:       true,
		data:       true,
	}}
}
