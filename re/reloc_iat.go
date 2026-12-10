package re

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"strings"
)

// PointerSlot describes a statically resolved pointer-sized slot in a binary's
// import/relocation tables (.got.plt, .got, PE IAT/.idata, .init_array, etc.).
type PointerSlot struct {
	VA         uint64
	PtrSize    uint64  // 8 on 64-bit, 4 on 32-bit
	TargetName string  // e.g. "pthread_join", "ZSTD_trace_decompress_end", "CreateFileW"
	Library    string  // e.g. "KERNEL32.dll" (optional)
	TargetVA   *uint64 // resolved internal VA (for RELATIVE relocs or internal pointers)
	IsImport   bool    // true for external imported symbols (highlighted like IDA imports)
	SlotKind   string  // "got_plt" | "got" | "iat" | "reloc" | "init_array"
}

// ExtractPointerSlots parses ELF relocations (.rela.plt/.rel.plt/.rela.dyn/.rel.dyn)
// and PE Import Directory / IAT thunks directly from the raw binary bytes so
// whole-program IDA View-A renders `.got.plt`, `.got`, `.idata`/IAT, and pointer tables
// as authentic `dq offset <sym>` / `dd offset <sym>` rows instead of raw `db` bytes.
func ExtractPointerSlots(raw []byte, art *Artifact, am *AddressMap) map[uint64]PointerSlot {
	slots := make(map[uint64]PointerSlot)
	if len(raw) == 0 || art == nil {
		return slots
	}
	switch strings.ToLower(strings.TrimSpace(art.Format)) {
	case "elf":
		extractELFPointerSlots(raw, slots)
	case "pe":
		extractPEIATSlots(raw, art, am, slots)
	}
	return slots
}

func extractELFPointerSlots(raw []byte, out map[uint64]PointerSlot) {
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return
	}
	defer ef.Close()

	ptrSize := uint64(8)
	if ef.Class == elf.ELFCLASS32 {
		ptrSize = 4
	}
	bo := ef.ByteOrder

	// DynamicSymbols() in Go's debug/elf skips index 0 (STN_UNDEF), so ELF symIdx N maps to dynSyms[N-1].
	dynSyms, _ := ef.DynamicSymbols()
	symTab, _ := ef.Symbols()

	resolveSym := func(linkSecIdx uint32, symIdx uint32) (elf.Symbol, bool) {
		if symIdx == 0 {
			return elf.Symbol{}, false
		}
		if int(linkSecIdx) < len(ef.Sections) {
			switch ef.Sections[linkSecIdx].Type {
			case elf.SHT_DYNSYM:
				if int(symIdx-1) < len(dynSyms) {
					return dynSyms[symIdx-1], true
				}
			case elf.SHT_SYMTAB:
				if int(symIdx-1) < len(symTab) {
					return symTab[symIdx-1], true
				}
			}
		}
		if int(symIdx-1) < len(dynSyms) {
			return dynSyms[symIdx-1], true
		}
		return elf.Symbol{}, false
	}

	sectionKindAt := func(va uint64) string {
		for _, s := range ef.Sections {
			if s.Addr > 0 && va >= s.Addr && va < s.Addr+s.Size {
				n := strings.ToLower(s.Name)
				switch {
				case n == ".got.plt":
					return "got_plt"
				case n == ".got":
					return "got"
				case strings.Contains(n, "init_array") || strings.Contains(n, "fini_array"):
					return "init_array"
				}
			}
		}
		return "reloc"
	}

	addReloc := func(off uint64, symIdx uint32, rType uint32, addend int64, hasAddend bool, linkSec uint32) {
		if off == 0 {
			return
		}
		kind := sectionKindAt(off)

		// Relative relocations (x86_64 R_X86_64_RELATIVE=8, i386 R_386_RELATIVE=8, aarch64 R_AARCH64_RELATIVE=1027, arm R_ARM_RELATIVE=23)
		isRelative := false
		switch ef.Machine {
		case elf.EM_X86_64, elf.EM_386:
			isRelative = rType == 8
		case elf.EM_AARCH64:
			isRelative = rType == 1027
		case elf.EM_ARM:
			isRelative = rType == 23
		case elf.EM_RISCV:
			isRelative = rType == 3
		}
		if isRelative && hasAddend && addend > 0 {
			tva := uint64(addend)
			out[off] = PointerSlot{
				VA:       off,
				PtrSize:  ptrSize,
				TargetVA: &tva,
				IsImport: false,
				SlotKind: kind,
			}
			return
		}

		sym, ok := resolveSym(linkSec, symIdx)
		if !ok || strings.TrimSpace(sym.Name) == "" {
			return
		}

		// Clean symbol version suffix (e.g. "pthread_join@@GLIBC_2.34" -> "pthread_join")
		cleanName := sym.Name
		if at := strings.IndexByte(cleanName, '@'); at > 0 {
			cleanName = cleanName[:at]
		}
		isImport := sym.Section == elf.SHN_UNDEF || kind == "got_plt"
		var targetVA *uint64
		if !isImport && sym.Value > 0 {
			v := sym.Value
			if hasAddend && addend != 0 {
				v = uint64(int64(v) + addend)
			}
			targetVA = &v
		}
		out[off] = PointerSlot{
			VA:         off,
			PtrSize:    ptrSize,
			TargetName: cleanName,
			Library:    sym.Library,
			TargetVA:   targetVA,
			IsImport:   isImport,
			SlotKind:   kind,
		}
	}

	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_RELA && sec.Type != elf.SHT_REL {
			continue
		}
		data, err := sec.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		if ef.Class == elf.ELFCLASS64 {
			if sec.Type == elf.SHT_RELA {
				for i := 0; i+24 <= len(data); i += 24 {
					off := bo.Uint64(data[i : i+8])
					info := bo.Uint64(data[i+8 : i+16])
					addend := int64(bo.Uint64(data[i+16 : i+24]))
					addReloc(off, uint32(info>>32), uint32(info&0xffffffff), addend, true, sec.Link)
				}
			} else {
				for i := 0; i+16 <= len(data); i += 16 {
					off := bo.Uint64(data[i : i+8])
					info := bo.Uint64(data[i+8 : i+16])
					addReloc(off, uint32(info>>32), uint32(info&0xffffffff), 0, false, sec.Link)
				}
			}
		} else {
			if sec.Type == elf.SHT_RELA {
				for i := 0; i+12 <= len(data); i += 12 {
					off := uint64(bo.Uint32(data[i : i+4]))
					info := bo.Uint32(data[i+4 : i+8])
					addend := int64(int32(bo.Uint32(data[i+8 : i+12])))
					addReloc(off, info>>8, info&0xff, addend, true, sec.Link)
				}
			} else {
				for i := 0; i+8 <= len(data); i += 8 {
					off := uint64(bo.Uint32(data[i : i+4]))
					info := bo.Uint32(data[i+4 : i+8])
					addReloc(off, info>>8, info&0xff, 0, false, sec.Link)
				}
			}
		}
	}

	// Label standard 3-entry .got.plt reserved header (_GLOBAL_OFFSET_TABLE_ -> _DYNAMIC, link_map, _dl_runtime_resolve)
	if gp := ef.Section(".got.plt"); gp != nil && gp.Addr > 0 && gp.Size >= ptrSize {
		if _, exists := out[gp.Addr]; !exists {
			if dynSec := ef.Section(".dynamic"); dynSec != nil && dynSec.Addr > 0 {
				v := dynSec.Addr
				out[gp.Addr] = PointerSlot{
					VA:         gp.Addr,
					PtrSize:    ptrSize,
					TargetName: "_DYNAMIC",
					TargetVA:   &v,
					IsImport:   false,
					SlotKind:   "got_plt",
				}
			}
		}
	}
}

func extractPEIATSlots(raw []byte, art *Artifact, am *AddressMap, out map[uint64]PointerSlot) {
	if am == nil {
		return
	}
	pf, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return
	}
	defer pf.Close()

	var (
		imageBase uint64
		ptrSize   uint64
		dataDirs  []pe.DataDirectory
	)
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
		ptrSize = 8
		dataDirs = oh.DataDirectory[:]
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
		ptrSize = 4
		dataDirs = oh.DataDirectory[:]
	default:
		return
	}

	// DataDirectory[1] = Import Directory Table (IMAGE_IMPORT_DESCRIPTOR[], 20 bytes each)
	if len(dataDirs) <= 1 || dataDirs[1].VirtualAddress == 0 || dataDirs[1].Size < 20 {
		return
	}
	impDirOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(dataDirs[1].VirtualAddress), 20)
	if err != nil {
		return
	}

	const maxDescriptors = 256
	const maxThunksPerDLL = 4096

	for idx := uint64(0); idx < maxDescriptors; idx++ {
		ent := impDirOff + idx*20
		if ent+20 > uint64(len(raw)) {
			break
		}
		origFirstThunk := uint64(binary.LittleEndian.Uint32(raw[ent : ent+4]))
		nameRVA := uint64(binary.LittleEndian.Uint32(raw[ent+12 : ent+16]))
		firstThunk := uint64(binary.LittleEndian.Uint32(raw[ent+16 : ent+20]))
		if origFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			break
		}
		if firstThunk == 0 {
			continue
		}

		dllName := ""
		if nameRVA > 0 {
			if nameOff, nErr := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+nameRVA, 1); nErr == nil {
				dllName = readCString(raw, int(nameOff), 128)
			}
		}

		lookupRVA := origFirstThunk
		if lookupRVA == 0 {
			lookupRVA = firstThunk
		}
		lookupOff, lErr := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+lookupRVA, ptrSize)
		if lErr != nil {
			continue
		}

		for t := uint64(0); t < maxThunksPerDLL; t++ {
			tOff := lookupOff + t*ptrSize
			if tOff+ptrSize > uint64(len(raw)) {
				break
			}
			var val uint64
			var isOrdinal bool
			if ptrSize == 8 {
				val = binary.LittleEndian.Uint64(raw[tOff : tOff+8])
				isOrdinal = (val & (1 << 63)) != 0
			} else {
				val = uint64(binary.LittleEndian.Uint32(raw[tOff : tOff+4]))
				isOrdinal = (val & (1 << 31)) != 0
			}
			if val == 0 {
				break
			}

			slotVA := imageBase + firstThunk + t*ptrSize
			var symName string
			if isOrdinal {
				ord := val & 0xffff
				dllShort := strings.TrimSuffix(dllName, ".dll")
				dllShort = strings.TrimSuffix(dllShort, ".DLL")
				if dllShort != "" {
					symName = fmt.Sprintf("%s_Ordinal_%d", dllShort, ord)
				} else {
					symName = fmt.Sprintf("Ordinal_%d", ord)
				}
			} else {
				hintRVA := val & 0x7fffffff
				if hOff, hErr := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+hintRVA, 3); hErr == nil && hOff+2 < uint64(len(raw)) {
					symName = readCString(raw, int(hOff+2), 256)
				}
			}
			if symName == "" {
				continue
			}

			out[slotVA] = PointerSlot{
				VA:         slotVA,
				PtrSize:    ptrSize,
				TargetName: symName,
				Library:    dllName,
				IsImport:   true,
				SlotKind:   "iat",
			}
		}
	}
}

// isPointerTableSection reports whether secName is a known pointer-table segment
// (.got, .got.plt, .idata, .init_array, .fini_array, .preinit_array, .ctors, .dtors).
func isPointerTableSection(secName string) bool {
	n := strings.ToLower(strings.TrimSpace(secName))
	switch n {
	case ".got", ".got.plt", ".idata", ".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors", "__la_symbol_ptr", "__nl_symbol_ptr", "__got":
		return true
	}
	return strings.HasPrefix(n, ".got") || strings.HasPrefix(n, ".idata")
}
