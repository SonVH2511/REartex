package re

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// FormatHexdumpSlice formats bytes into a canonical 16-byte-per-row hex + ASCII dump
// anchored at startVA for print-ready PoC captures (raw headers, jump tables, shellcode, keys).
func FormatHexdumpSlice(data []byte, startVA uint64) string {
	if len(data) == 0 {
		return ""
	}
	var sb strings.Builder
	addrFmt := "0x%08x"
	if startVA+uint64(len(data)) > 0xFFFFFFFF {
		addrFmt = "0x%016x"
	}
	for off := 0; off < len(data); off += 16 {
		if off > 0 {
			sb.WriteByte('\n')
		}
		end := off + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		fmt.Fprintf(&sb, addrFmt+"  ", startVA+uint64(off))
		for i := 0; i < 16; i++ {
			if i == 8 {
				sb.WriteByte(' ')
			}
			if i < len(chunk) {
				fmt.Fprintf(&sb, "%02x ", chunk[i])
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString(" |")
		for _, b := range chunk {
			if b >= 0x20 && b <= 0x7e {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteByte('|')
	}
	return sb.String()
}

// BuildVARangePoCSource builds authentic disassembly or hexdump lines directly from the
// verified artifact blob for unindexed / non-makefunc code regions (e.g. shellcode, VEH stubs,
// anti-disassembly trampolines, jump tables, or raw config headers).
func BuildVARangePoCSource(ctx context.Context, blobPath string, am *AddressMap, vaInput string, byteLen int, language string) (codeText, renderLang, snippetLang string, displayVA uint64, err error) {
	kind, parsedAddr, pErr := ParseAddressString(strings.TrimSpace(vaInput))
	if pErr != nil {
		return "", "", "", 0, fmt.Errorf("invalid va: %w", pErr)
	}
	lang := strings.ToLower(strings.TrimSpace(language))
	if lang == "" {
		lang = "asm"
	}
	if lang == "hex" {
		lang = "hexdump"
	}
	if lang != "asm" && lang != "hexdump" && lang != "cfg" && lang != "cfg_overview" {
		return "", "", "", 0, errors.New("va_range language must be asm, hexdump, cfg, or cfg_overview")
	}
	maxLen := 1024
	if lang == "cfg" || lang == "cfg_overview" {
		maxLen = 4096
		if byteLen <= 0 {
			byteLen = 512
		}
	}
	if byteLen <= 0 {
		byteLen = 128
	}
	if byteLen < 16 {
		byteLen = 16
	}
	if byteLen > maxLen {
		byteLen = maxLen
	}

	displayVA = parsedAddr
	var resolvedFileOff uint64
	hasFileOff := false

	space := strings.ToLower(strings.TrimSpace(kind))
	if space == "off" || space == "offset" || space == "file_offset" || space == "file" {
		resolvedFileOff = parsedAddr
		hasFileOff = true
		if am != nil {
			if tr, tErr := am.Translate(AddrFileOffset, parsedAddr, 1); tErr == nil && tr.VA != nil {
				displayVA = *tr.VA
			}
		}
	} else if space == "rva" {
		if am == nil {
			return "", "", "", 0, errors.New("address map unavailable to translate rva")
		}
		tr, tErr := am.Translate(AddrRVA, parsedAddr, 1)
		if tErr != nil {
			return "", "", "", 0, fmt.Errorf("translate rva: %w", tErr)
		}
		if tr.VA != nil {
			displayVA = *tr.VA
		} else if am.ImageBase > 0 {
			displayVA = am.ImageBase + parsedAddr
		}
		if tr.FileOffset != nil {
			resolvedFileOff = *tr.FileOffset
			hasFileOff = true
		}
	}

	if lang == "hexdump" {
		readSize := uint64(byteLen)
		if !hasFileOff {
			if am != nil && len(am.Mappings) > 0 {
				if fo, mErr := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, displayVA, readSize); mErr == nil {
					resolvedFileOff = fo
					hasFileOff = true
				} else if fo1, mErr1 := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, displayVA, 1); mErr1 == nil {
					// Clamp to remaining contiguous bytes in the owning section mapping.
					resolvedFileOff = fo1
					hasFileOff = true
					for _, m := range am.Mappings {
						if displayVA >= m.VA && displayVA < m.VA+m.Size {
							avail := (m.VA + m.Size) - displayVA
							if avail < readSize {
								readSize = avail
							}
							break
						}
					}
				} else {
					return "", "", "", 0, fmt.Errorf("address 0x%x is not mapped to file bytes: %w", displayVA, mErr)
				}
			} else {
				resolvedFileOff = displayVA
				hasFileOff = true
			}
		}
		br, bErr := OpenBlobReader(blobPath)
		if bErr != nil {
			return "", "", "", 0, fmt.Errorf("open artifact blob: %w", bErr)
		}
		defer br.Close()
		buf := make([]byte, readSize)
		n, rErr := br.ReadAt(buf, int64(resolvedFileOff))
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return "", "", "", 0, fmt.Errorf("read artifact bytes at 0x%x: %w", resolvedFileOff, rErr)
		}
		if n == 0 {
			return "", "", "", 0, fmt.Errorf("no bytes available at 0x%x (offset 0x%x)", displayVA, resolvedFileOff)
		}
		return FormatHexdumpSlice(buf[:n], displayVA), "snippet", "hexdump", displayVA, nil
	}

	// lang == "asm" | "cfg" | "cfg_overview"
	disasm, dErr := DisassembleFunctionSlice(ctx, blobPath, displayVA, uint64(byteLen))
	if dErr != nil || strings.TrimSpace(disasm) == "" {
		if dErr != nil {
			return "", "", "", 0, fmt.Errorf("va_range disassembly at 0x%x failed (%v); try language='hexdump' or mode='snippet' with language='asm' from capstone/re_python_solve", displayVA, dErr)
		}
		return "", "", "", 0, fmt.Errorf("no instructions disassembled at 0x%x..0x%x; verify the VA is inside an executable section or use language='hexdump'", displayVA, displayVA+uint64(byteLen))
	}
	return disasm, lang, "", displayVA, nil
}
