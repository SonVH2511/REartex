// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/native/pe/*, src/native/elf/*, src/native/hardening/*, src/domain/go/goBinary.ts,
// src/domain/rust/rustBinary.ts, and pefile imphash normalization (MIT, Ero Carrera).

package re

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// InspectionResult returns the static metadata, address map, and initial
// symbols recovered by the built-in Go static inspector without executing the binary.
type InspectionResult struct {
	Artifact   Artifact   `json:"artifact"`
	AddressMap AddressMap `json:"address_map"`
	Symbols    []Symbol   `json:"symbols,omitempty"`
}

var rustcCommitRE = regexp.MustCompile(`/rustc/([0-9a-f]{40})/`)

// InspectFile reads path in read-only mode and performs static inspection.
func InspectFile(path string) (*InspectionResult, error) {
	data, err := ReadBlobBytes(path)
	if err != nil {
		return nil, err
	}
	return InspectBytes(data, filepath.Base(path))
}

// InspectBytes performs deterministic, execution-free static binary/container
// inspection over an in-memory byte slice.
func InspectBytes(data []byte, filename string) (*InspectionResult, error) {
	sum256 := sha256.Sum256(data)
	sum1 := sha1.Sum(data)
	sumMD5 := md5.Sum(data)
	shaHex := hex.EncodeToString(sum256[:])

	ident := IdentifyBytes(data, filename)
	meta := ArtifactMetadata{
		Category:         ident.Category,
		Subtype:          ident.Subtype,
		EmbeddedRuntimes: ident.EmbeddedRuntimes,
		Entropy:          ShannonEntropy(data),
		HighEntropySpans: HighEntropySpans(data, 4096, 7.2, 16),
		AddressMode:      "file-offset-only",
	}

	art := Artifact{
		ArtifactKey: ArtifactKey(shaHex),
		SHA256:      shaHex,
		Size:        int64(len(data)),
		Filename:    filename,
		Format:      ident.Format,
		Arch:        ident.Arch,
		Endianness:  ident.Endianness,
		Bits:        ident.Bits,
		Hashes: Hashes{
			SHA256: shaHex,
			SHA1:   hex.EncodeToString(sum1[:]),
			MD5:    hex.EncodeToString(sumMD5[:]),
		},
	}

	am := AddressMap{FileSize: uint64(len(data))}
	var syms []Symbol

	switch ident.Format {
	case "pe":
		inspectPE(data, &art, &meta, &am, &syms)
	case "elf":
		inspectELF(data, &art, &meta, &am, &syms)
	case "mach-o":
		inspectMachO(data, &art, &meta, &am, &syms)
	case "mach-o-universal":
		inspectMachOFat(data, &art, &meta, &am, &syms)
	case "zip", "apk", "ipa", "jar", "msix":
		inspectZipArchive(data, &meta)
		if ident.Format == "apk" {
			if apkMeta := InspectAPKBytes(data); apkMeta != nil {
				apkMeta.DecodedManifestXML = ""
				meta.APK = apkMeta
				for _, ind := range apkMeta.TamperingIndicators {
					meta.Anomalies = appendUnique(meta.Anomalies, ind)
				}
			}
		}
	case "tar":
		inspectTarArchive(bytes.NewReader(data), &meta)
	case "gzip":
		inspectGzipArchive(data, &meta)
	case "uimage", "android-boot-image", "uf2", "fit", "devicetree":
		inspectFirmwareHeader(ident.Format, data, &meta)
	}

	// Language-specific static metadata (Go buildinfo & Rust .dep-v0 / rustc hashes).
	if bi, err := buildinfo.Read(bytes.NewReader(data)); err == nil && bi != nil {
		gm := &GoBuildMetadata{
			GoVersion:   bi.GoVersion,
			MainPath:    bi.Main.Path,
			MainVersion: bi.Main.Version,
			Settings:    map[string]string{},
		}
		for _, dep := range bi.Deps {
			if dep == nil || len(gm.Dependencies) >= 200 {
				break
			}
			gm.Dependencies = append(gm.Dependencies, GoModuleDep{
				Path: dep.Path, Version: dep.Version, Sum: dep.Sum,
			})
		}
		for _, st := range bi.Settings {
			gm.Settings[st.Key] = st.Value
		}
		meta.GoBuild = gm
		meta.EmbeddedRuntimes = appendUnique(meta.EmbeddedRuntimes, "go")
	}
	if rm := extractRustMetadata(data, meta.Sections); rm != nil {
		meta.RustBuild = rm
		meta.EmbeddedRuntimes = appendUnique(meta.EmbeddedRuntimes, "rust")
	}

	art.Metadata = meta
	return &InspectionResult{
		Artifact:   art,
		AddressMap: am,
		Symbols:    syms,
	}, nil
}

func inspectPE(data []byte, art *Artifact, meta *ArtifactMetadata, am *AddressMap, syms *[]Symbol) {
	pf, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "PE header parse incomplete: "+err.Error())
		return
	}
	defer pf.Close()

	meta.AddressMode = "rva+imagebase"
	var (
		imageBase   uint64
		entryRVA    uint32
		dllChars    uint16
		dataDirs    []pe.DataDirectory
		sizeHeaders uint32
	)
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
		entryRVA = oh.AddressOfEntryPoint
		dllChars = oh.DllCharacteristics
		sizeHeaders = oh.SizeOfHeaders
		dataDirs = oh.DataDirectory[:]
		art.Bits = 32
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
		entryRVA = oh.AddressOfEntryPoint
		dllChars = oh.DllCharacteristics
		sizeHeaders = oh.SizeOfHeaders
		dataDirs = oh.DataDirectory[:]
		art.Bits = 64
	}

	am.HasImageBase = true
	am.ImageBase = imageBase
	meta.ImageBase = &imageBase
	if sizeHeaders > 0 {
		hdrSz := min(uint64(sizeHeaders), uint64(len(data)))
		am.Mappings = append(am.Mappings, FileMapping{
			Name: "PE_HEADERS", VA: imageBase, FileOffset: 0, Size: hdrSz,
		})
	}

	// Sections + virtual/file/BSS mappings
	for _, s := range pf.Sections {
		rva := uint64(s.VirtualAddress)
		va := imageBase + rva
		vsize := uint64(s.VirtualSize)
		rawOff := uint64(s.Offset)
		rawSz := uint64(s.Size)
		if vsize == 0 {
			vsize = rawSz
		}
		var secBytes []byte
		if rawOff < uint64(len(data)) {
			end := min(rawOff+rawSz, uint64(len(data)))
			secBytes = data[rawOff:end]
		}
		perms := peSectionPerms(s.Characteristics)
		si := SectionInfo{
			Name:        strings.TrimRight(s.Name, "\x00"),
			VA:          &va,
			RVA:         &rva,
			VirtualSize: vsize,
			FileOffset:  rawOff,
			RawSize:     rawSz,
			Permissions: perms,
			Entropy:     ShannonEntropy(secBytes),
		}
		if strings.Contains(perms, "w") && strings.Contains(perms, "x") {
			si.Anomalies = append(si.Anomalies, "writable-and-executable-section")
		}
		meta.Sections = append(meta.Sections, si)

		mappedSz := min(vsize, uint64(len(secBytes)))
		if mappedSz > 0 {
			am.Mappings = append(am.Mappings, FileMapping{
				Name: si.Name, VA: va, FileOffset: rawOff, Size: mappedSz,
			})
		}
		if vsize > mappedSz {
			am.ZeroFills = append(am.ZeroFills, ZeroFillMapping{
				Name: si.Name, VA: va + mappedSz, Size: vsize - mappedSz,
			})
		}
	}

	if entryRVA > 0 {
		rva64 := uint64(entryRVA)
		va64 := imageBase + rva64
		meta.EntryPointRVA = &rva64
		meta.EntryPointVA = &va64
		if fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va64, 1); err == nil {
			meta.EntryPointOffset = &fo
		}
		*syms = append(*syms, Symbol{
			Kind:       "function",
			Name:       "_entry",
			VA:         &va64,
			RVA:        &rva64,
			FileOffset: meta.EntryPointOffset,
			Confidence: ConfidenceObserved,
			Source:     "go-native:pe-entrypoint",
		})
	}

	// Hardening summary
	h := &HardeningInfo{
		PIEOrASLR:        boolEnabled(dllChars&0x0040 != 0), // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
		HighEntropyVA:    "n/a",
		NXOrDEP:          boolEnabled(dllChars&0x0100 != 0), // IMAGE_DLLCHARACTERISTICS_NX_COMPAT
		RELRO:            "n/a",
		StackCanary:      "unknown",
		ControlFlowGuard: boolEnabled(dllChars&0x4000 != 0), // IMAGE_DLLCHARACTERISTICS_GUARD_CF
		Stripped:         len(pf.Symbols) == 0,
		CodeSigned:       "absent",
	}
	if art.Bits == 64 {
		h.HighEntropyVA = boolEnabled(dllChars&0x0020 != 0)
	}
	if dllChars&0x0400 != 0 {
		h.Notes = append(h.Notes, "NO_SEH set (structured exception handlers disabled)")
	}
	if len(dataDirs) > 4 && dataDirs[4].VirtualAddress > 0 && dataDirs[4].Size > 0 {
		// Security directory uses a raw file offset, not RVA!
		h.CodeSigned = "present"
		h.Notes = append(h.Notes, "WIN_CERTIFICATE table present (presence observed; chain validity not asserted)")
	}
	if len(dataDirs) > 9 && dataDirs[9].VirtualAddress > 0 && dataDirs[9].Size > 0 {
		h.Notes = append(h.Notes, fmt.Sprintf("TLS directory present at RVA 0x%x (pre-entrypoint callbacks possible)", dataDirs[9].VirtualAddress))
	}
	meta.Hardening = h

	// Imports + pefile-compatible imphash
	var impEntries []ImportEntry
	if impSyms, err := pf.ImportedSymbols(); err == nil && len(impSyms) > 0 {
		for _, raw := range impSyms {
			// Go debug/pe formats ImportedSymbols as "symbol:dll"
			idx := strings.LastIndex(raw, ":")
			if idx <= 0 {
				continue
			}
			impEntries = append(impEntries, ImportEntry{Library: raw[idx+1:], Name: raw[:idx]})
		}
	} else if len(dataDirs) > 1 && dataDirs[1].VirtualAddress > 0 && dataDirs[1].Size >= 20 {
		// Spec-compliant cross-section PE32/PE32+ import table fallback.
		// Stdlib debug/pe.ImportedSymbols() assumes ILT/Name RVAs reside in the same
		// section as DataDirectory[1] and fails on rebuilt/repacked PEs (e.g. .devirt
		// or Scylla-rebuilt import tables) with "original first thunk doesn't fit".
		impEntries = parsePEImports(data, am, imageBase, art.Bits, dataDirs[1])
	}
	if len(impEntries) > 0 {
		var impTokens []string
		seenLibs := map[string]bool{}
		for _, entry := range impEntries {
			if !seenLibs[entry.Library] {
				seenLibs[entry.Library] = true
				meta.Libraries = append(meta.Libraries, entry.Library)
			}
			if len(meta.Imports) < 1000 {
				meta.Imports = append(meta.Imports, entry)
			}
			impTokens = append(impTokens, normalizeImpHashToken(entry.Library, entry.Name))
		}
		if len(impTokens) > 0 {
			sum := md5.Sum([]byte(strings.Join(impTokens, ",")))
			art.Hashes.ImpHash = hex.EncodeToString(sum[:])
		}
	}

	// Exports (DataDirectory[0])
	if len(dataDirs) > 0 && dataDirs[0].VirtualAddress > 0 && dataDirs[0].Size >= 40 {
		parsePEExports(data, am, imageBase, dataDirs[0], meta, syms)
	}

	// Debug directory (DataDirectory[6]) -> CodeView RSDS PDB path
	if len(dataDirs) > 6 && dataDirs[6].VirtualAddress > 0 && dataDirs[6].Size >= 28 {
		parsePEDebugCodeView(data, am, imageBase, dataDirs[6], meta)
	}

	// x64 Exception / Unwind directory (DataDirectory[3] .pdata RUNTIME_FUNCTION entries)
	if art.Bits == 64 && len(dataDirs) > 3 && dataDirs[3].VirtualAddress > 0 && dataDirs[3].Size >= 12 {
		parsePEUnwindFunctions(data, am, imageBase, dataDirs[3], syms)
	}

	// .NET ECMA-335 CLI Metadata (DataDirectory[14])
	if len(dataDirs) > 14 && dataDirs[14].VirtualAddress > 0 && dataDirs[14].Size >= 0x48 {
		if dn := parseDotNetCLI(data, am, imageBase, dataDirs[14]); dn != nil {
			meta.DotNet = dn
		}
	}

	// DWARF units (MinGW/Clang PEs)
	if dw, err := pf.DWARF(); err == nil {
		meta.DWARFUnits = extractDWARFCompileUnits(dw, 64)
	}
}

func parsePEImports(data []byte, am *AddressMap, imageBase uint64, bits int, dir pe.DataDirectory) []ImportEntry {
	if am == nil || dir.VirtualAddress == 0 {
		return nil
	}
	entrySize := uint64(4)
	ordFlag := uint64(0x80000000)
	if bits == 64 {
		entrySize = 8
		ordFlag = 0x8000000000000000
	}

	readThunkTable := func(dllName string, thunkRVA uint32, maxRemaining int) []ImportEntry {
		if thunkRVA == 0 || maxRemaining <= 0 {
			return nil
		}
		var out []ImportEntry
		limit := min(4096, maxRemaining)
		for j := 0; j < limit; j++ {
			tVA := imageBase + uint64(thunkRVA) + uint64(j)*entrySize
			tOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, tVA, entrySize)
			if err != nil || tOff+entrySize > uint64(len(data)) {
				break
			}
			var raw uint64
			if bits == 64 {
				raw = binary.LittleEndian.Uint64(data[tOff : tOff+8])
			} else {
				raw = uint64(binary.LittleEndian.Uint32(data[tOff : tOff+4]))
			}
			if raw == 0 {
				break
			}
			var fnName string
			if raw&ordFlag != 0 {
				fnName = fmt.Sprintf("ord%d", raw&0xFFFF)
			} else {
				nameRVA := raw & 0x7FFFFFFF
				if nameRVA == 0 {
					continue
				}
				// IMAGE_IMPORT_BY_NAME: uint16 Hint + NUL-terminated ASCII Name
				sOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+nameRVA+2, 1)
				if err != nil || sOff >= uint64(len(data)) {
					continue
				}
				fnName = readCString(data, int(sOff), 256)
			}
			if fnName != "" {
				out = append(out, ImportEntry{Library: dllName, Name: fnName})
			}
		}
		return out
	}

	var result []ImportEntry
	const maxDescriptors = 512
	const maxTotalImports = 8192
	for i := uint64(0); i < maxDescriptors && len(result) < maxTotalImports; i++ {
		descVA := imageBase + uint64(dir.VirtualAddress) + i*20
		descOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, descVA, 20)
		if err != nil || descOff+20 > uint64(len(data)) {
			break
		}
		origFirstThunk := binary.LittleEndian.Uint32(data[descOff : descOff+4])
		nameRVA := binary.LittleEndian.Uint32(data[descOff+12 : descOff+16])
		firstThunk := binary.LittleEndian.Uint32(data[descOff+16 : descOff+20])
		if origFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			break
		}
		if nameRVA == 0 {
			continue
		}
		nOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(nameRVA), 1)
		if err != nil || nOff >= uint64(len(data)) {
			continue
		}
		dllName := readCString(data, int(nOff), 256)
		if dllName == "" {
			continue
		}
		rem := maxTotalImports - len(result)
		var ents []ImportEntry
		if origFirstThunk != 0 {
			ents = readThunkTable(dllName, origFirstThunk, rem)
		}
		if len(ents) == 0 && firstThunk != 0 && firstThunk != origFirstThunk {
			ents = readThunkTable(dllName, firstThunk, rem)
		}
		result = append(result, ents...)
	}
	return result
}

func parsePEExports(data []byte, am *AddressMap, imageBase uint64, dir pe.DataDirectory, meta *ArtifactMetadata, syms *[]Symbol) {
	dirVA := imageBase + uint64(dir.VirtualAddress)
	dirOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, dirVA, 40)
	if err != nil || dirOff+40 > uint64(len(data)) {
		return
	}
	ordBase := binary.LittleEndian.Uint32(data[dirOff+16 : dirOff+20])
	numFuncs := binary.LittleEndian.Uint32(data[dirOff+20 : dirOff+24])
	numNames := binary.LittleEndian.Uint32(data[dirOff+24 : dirOff+28])
	addrFuncsRVA := binary.LittleEndian.Uint32(data[dirOff+28 : dirOff+32])
	addrNamesRVA := binary.LittleEndian.Uint32(data[dirOff+32 : dirOff+36])
	addrOrdsRVA := binary.LittleEndian.Uint32(data[dirOff+36 : dirOff+40])

	if numFuncs > 8192 {
		numFuncs = 8192
	}
	if numNames > 8192 {
		numNames = 8192
	}

	nameByIdx := map[uint16]string{}
	if numNames > 0 && addrNamesRVA > 0 && addrOrdsRVA > 0 {
		namesOff, err1 := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(addrNamesRVA), uint64(numNames)*4)
		ordsOff, err2 := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(addrOrdsRVA), uint64(numNames)*2)
		if err1 == nil && err2 == nil {
			for i := uint32(0); i < numNames; i++ {
				if namesOff+uint64(i+1)*4 > uint64(len(data)) || ordsOff+uint64(i+1)*2 > uint64(len(data)) {
					break
				}
				nRVA := binary.LittleEndian.Uint32(data[namesOff+uint64(i)*4:])
				ordIdx := binary.LittleEndian.Uint16(data[ordsOff+uint64(i)*2:])
				if sOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(nRVA), 1); err == nil {
					nameByIdx[ordIdx] = readCString(data, int(sOff), 256)
				}
			}
		}
	}

	if numFuncs > 0 && addrFuncsRVA > 0 {
		funcsOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(addrFuncsRVA), uint64(numFuncs)*4)
		if err == nil {
			for i := uint32(0); i < numFuncs && len(meta.Exports) < 1000; i++ {
				if funcsOff+uint64(i+1)*4 > uint64(len(data)) {
					break
				}
				fnRVA := binary.LittleEndian.Uint32(data[funcsOff+uint64(i)*4:])
				if fnRVA == 0 {
					continue
				}
				rva64 := uint64(fnRVA)
				va64 := imageBase + rva64
				name := nameByIdx[uint16(i)]
				exp := ExportEntry{
					Name:    name,
					Ordinal: int(ordBase + i),
					RVA:     &rva64,
					VA:      &va64,
				}
				// Forwarded export check: RVA falls inside the export directory itself.
				if fnRVA >= dir.VirtualAddress && fnRVA < dir.VirtualAddress+dir.Size {
					if fOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va64, 1); err == nil {
						exp.Forwarded = readCString(data, int(fOff), 256)
					}
				} else {
					var foPtr *uint64
					if fOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va64, 1); err == nil {
						foPtr = &fOff
					}
					symName := name
					if symName == "" {
						symName = fmt.Sprintf("ord_%d", ordBase+i)
					}
					*syms = append(*syms, Symbol{
						Kind:       "function",
						Name:       symName,
						VA:         &va64,
						RVA:        &rva64,
						FileOffset: foPtr,
						Section:    am.SectionForVA(va64),
						Confidence: ConfidenceObserved,
						Source:     "go-native:pe-export",
					})
				}
				meta.Exports = append(meta.Exports, exp)
			}
		}
	}
}

func parsePEDebugCodeView(data []byte, am *AddressMap, imageBase uint64, dir pe.DataDirectory, meta *ArtifactMetadata) {
	off, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(dir.VirtualAddress), 28)
	if err != nil {
		return
	}
	count := min(dir.Size/28, 16)
	for i := uint32(0); i < count; i++ {
		ent := off + uint64(i)*28
		if ent+28 > uint64(len(data)) {
			break
		}
		dbgType := binary.LittleEndian.Uint32(data[ent+12 : ent+16])
		dbgSz := binary.LittleEndian.Uint32(data[ent+16 : ent+20])
		rawPtr := binary.LittleEndian.Uint32(data[ent+24 : ent+28])
		if dbgType == 2 && dbgSz >= 25 && uint64(rawPtr)+uint64(dbgSz) <= uint64(len(data)) {
			cv := data[rawPtr : rawPtr+dbgSz]
			if bytes.Equal(cv[:4], []byte("RSDS")) {
				meta.PDBPath = readCString(cv, 24, int(dbgSz)-24)
				return
			}
		}
	}
}

func parsePEUnwindFunctions(data []byte, am *AddressMap, imageBase uint64, dir pe.DataDirectory, syms *[]Symbol) {
	off, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(dir.VirtualAddress), 12)
	if err != nil {
		return
	}
	seenRVA := map[uint64]bool{}
	for _, s := range *syms {
		if s.RVA != nil {
			seenRVA[*s.RVA] = true
		}
	}
	count := min(dir.Size/12, 1024)
	for i := uint32(0); i < count; i++ {
		ent := off + uint64(i)*12
		if ent+12 > uint64(len(data)) {
			break
		}
		beginRVA := uint64(binary.LittleEndian.Uint32(data[ent : ent+4]))
		endRVA := uint64(binary.LittleEndian.Uint32(data[ent+4 : ent+8]))
		if beginRVA == 0 || endRVA <= beginRVA || seenRVA[beginRVA] {
			continue
		}
		seenRVA[beginRVA] = true
		va := imageBase + beginRVA
		var foPtr *uint64
		if fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, 1); err == nil {
			foPtr = &fo
		}
		*syms = append(*syms, Symbol{
			Kind:       "unwind_function",
			Name:       fmt.Sprintf("sub_%x", va),
			VA:         &va,
			RVA:        &beginRVA,
			FileOffset: foPtr,
			Size:       endRVA - beginRVA,
			Section:    am.SectionForVA(va),
			Confidence: ConfidenceObserved,
			Source:     "go-native:pe-pdata-unwind",
		})
	}
}

func parseDotNetCLI(data []byte, am *AddressMap, imageBase uint64, dir pe.DataDirectory) *DotNetMetadata {
	cliOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(dir.VirtualAddress), 0x48)
	if err != nil || cliOff+0x48 > uint64(len(data)) {
		return nil
	}
	maj := binary.LittleEndian.Uint16(data[cliOff+4 : cliOff+6])
	minV := binary.LittleEndian.Uint16(data[cliOff+6 : cliOff+8])
	metaRVA := binary.LittleEndian.Uint32(data[cliOff+8 : cliOff+12])
	metaSz := binary.LittleEndian.Uint32(data[cliOff+12 : cliOff+16])
	flags := binary.LittleEndian.Uint32(data[cliOff+16 : cliOff+20])
	epTok := binary.LittleEndian.Uint32(data[cliOff+20 : cliOff+24])

	dn := &DotNetMetadata{
		RuntimeVersion:  fmt.Sprintf("%d.%d", maj, minV),
		Flags:           flags,
		EntryPointToken: epTok,
	}
	if metaRVA == 0 || metaSz < 16 {
		return dn
	}
	mdOff, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, imageBase+uint64(metaRVA), 16)
	if err != nil || mdOff+16 > uint64(len(data)) {
		return dn
	}
	// ECMA-335 II.24.2.1 Metadata root magic "BSJB" (0x424A5342)
	if binary.LittleEndian.Uint32(data[mdOff:mdOff+4]) != 0x424a5342 {
		return dn
	}
	verLen := binary.LittleEndian.Uint32(data[mdOff+12 : mdOff+16])
	if verLen > 256 || mdOff+16+uint64(verLen)+4 > uint64(len(data)) {
		return dn
	}
	dn.MetadataVersion = strings.TrimRight(string(data[mdOff+16:mdOff+16+uint64(verLen)]), "\x00")
	pos := mdOff + 16 + uint64(verLen)
	numStreams := binary.LittleEndian.Uint16(data[pos+2 : pos+4])
	pos += 4
	for i := uint16(0); i < numStreams && i < 16; i++ {
		if pos+8 > uint64(len(data)) {
			break
		}
		sOff := binary.LittleEndian.Uint32(data[pos : pos+4])
		sSz := binary.LittleEndian.Uint32(data[pos+4 : pos+8])
		pos += 8
		name := readCString(data, int(pos), 32)
		dn.Streams = append(dn.Streams, name)
		// Stream name is padded to 4-byte boundary including NUL.
		nameAligned := uint64((len(name) + 1 + 3) &^ 3)
		pos += nameAligned
		if name == "#Strings" && sSz > 0 && mdOff+uint64(sOff)+uint64(sSz) <= uint64(len(data)) {
			extractDotNetIdentifierSamples(data[mdOff+uint64(sOff):mdOff+uint64(sOff)+uint64(sSz)], dn)
		}
	}
	return dn
}

func extractDotNetIdentifierSamples(stringsHeap []byte, dn *DotNetMetadata) {
	cur := 1
	for cur < len(stringsHeap) && len(dn.TypeNames) < 64 {
		end := bytes.IndexByte(stringsHeap[cur:], 0)
		if end < 0 {
			break
		}
		s := string(stringsHeap[cur : cur+end])
		cur += end + 1
		if len(s) < 3 || strings.HasPrefix(s, "<") {
			continue
		}
		if strings.HasPrefix(s, "System.") || strings.HasPrefix(s, "Microsoft.") || s == "mscorlib" {
			dn.AssemblyRefs = appendUnique(dn.AssemblyRefs, s)
		} else if len(dn.TypeNames) < 48 {
			dn.TypeNames = appendUnique(dn.TypeNames, s)
		}
	}
}

func inspectELF(data []byte, art *Artifact, meta *ArtifactMetadata, am *AddressMap, syms *[]Symbol) {
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "ELF parse incomplete: "+err.Error())
		return
	}
	defer ef.Close()

	am.Relocatable = ef.Type == elf.ET_REL
	if am.Relocatable {
		meta.AddressMode = "section-offset"
	} else {
		meta.AddressMode = "linked-va"
	}

	// Program headers (PT_LOAD, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO)
	var (
		hasGNUStack  bool
		gnuStackExec bool
		hasRELRO     bool
		hasBindNow   bool
		lowestLoadVA *uint64
	)
	for _, p := range ef.Progs {
		perms := elfProgPerms(p.Flags)
		if p.Type == elf.PT_LOAD {
			meta.Segments = append(meta.Segments, SegmentInfo{
				Type: "PT_LOAD", VA: p.Vaddr, MemSize: p.Memsz,
				FileOffset: p.Off, FileSize: p.Filesz, Permissions: perms,
			})
			if lowestLoadVA == nil || p.Vaddr < *lowestLoadVA {
				v := p.Vaddr
				lowestLoadVA = &v
			}
			mapped := min(p.Filesz, p.Memsz)
			if p.Off < uint64(len(data)) {
				mapped = min(mapped, uint64(len(data))-p.Off)
			}
			if mapped > 0 {
				am.Mappings = append(am.Mappings, FileMapping{
					Name: "PT_LOAD", VA: p.Vaddr, FileOffset: p.Off, Size: mapped,
				})
			}
			if p.Memsz > mapped {
				am.ZeroFills = append(am.ZeroFills, ZeroFillMapping{
					Name: "PT_LOAD_BSS", VA: p.Vaddr + mapped, Size: p.Memsz - mapped,
				})
			}
		}
		if p.Type == elf.PT_INTERP && p.Off+p.Filesz <= uint64(len(data)) && p.Filesz <= 512 {
			meta.Interpreter = strings.TrimRight(string(data[p.Off:p.Off+p.Filesz]), "\x00")
		}
		if p.Type == elf.PT_GNU_STACK {
			hasGNUStack = true
			gnuStackExec = p.Flags&elf.PF_X != 0
		}
		if p.Type == elf.ProgType(0x6474e552) { // PT_GNU_RELRO
			hasRELRO = true
		}
	}

	if lowestLoadVA != nil && !am.Relocatable {
		am.HasImageBase = true
		am.ImageBase = *lowestLoadVA
		meta.ImageBase = lowestLoadVA
	}

	// Sections + ET_REL fallback mappings + GNU Build-ID
	for _, s := range ef.Sections {
		if s.Type == elf.SHT_NULL {
			continue
		}
		va := s.Addr
		var rvaPtr *uint64
		if am.HasImageBase && va >= am.ImageBase {
			r := va - am.ImageBase
			rvaPtr = &r
		}
		var secBytes []byte
		if s.Type != elf.SHT_NOBITS {
			if b, err := s.Data(); err == nil {
				secBytes = b
			}
		}
		si := SectionInfo{
			Name:        s.Name,
			VA:          &va,
			RVA:         rvaPtr,
			VirtualSize: s.Size,
			FileOffset:  s.Offset,
			RawSize:     uint64(len(secBytes)),
			Permissions: elfSecPerms(s.Flags),
			Entropy:     ShannonEntropy(secBytes),
			Compressed:  s.Flags&elf.SHF_COMPRESSED != 0,
		}
		meta.Sections = append(meta.Sections, si)

		if am.Relocatable && s.Flags&elf.SHF_ALLOC != 0 && len(secBytes) > 0 {
			am.Mappings = append(am.Mappings, FileMapping{
				Name: s.Name, VA: s.Offset, FileOffset: s.Offset, Size: uint64(len(secBytes)),
			})
		}
		if (s.Type == elf.SHT_NOTE || strings.Contains(s.Name, "build-id")) && len(secBytes) >= 16 {
			if bid := parseELFGNUBuildID(secBytes, ef.ByteOrder); bid != "" && art.Hashes.BuildID == "" {
				art.Hashes.BuildID = bid
			}
		}
	}

	if ef.Entry > 0 {
		ep := ef.Entry
		meta.EntryPointVA = &ep
		if am.HasImageBase && ep >= am.ImageBase {
			r := ep - am.ImageBase
			meta.EntryPointRVA = &r
		}
		if fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, ep, 1); err == nil {
			meta.EntryPointOffset = &fo
		}
	}

	if libs, err := ef.ImportedLibraries(); err == nil {
		meta.Libraries = libs
	}
	if dynFlags, err := ef.DynValue(elf.DT_FLAGS); err == nil {
		for _, v := range dynFlags {
			if v&uint64(elf.DF_BIND_NOW) != 0 {
				hasBindNow = true
			}
		}
	}
	if dynFlags1, err := ef.DynValue(elf.DT_FLAGS_1); err == nil {
		for _, v := range dynFlags1 {
			if v&uint64(elf.DF_1_NOW) != 0 {
				hasBindNow = true
			}
		}
	}

	var hasCanary, hasFortify, hasSymtab bool
	collectELFSyms := func(list []elf.Symbol, source string) {
		for _, sym := range list {
			if strings.Contains(sym.Name, "__stack_chk_fail") || strings.Contains(sym.Name, "__stack_chk_guard") {
				hasCanary = true
			}
			if strings.HasSuffix(sym.Name, "_chk") && strings.HasPrefix(sym.Name, "__") {
				hasFortify = true
			}
			if sym.Name == "" {
				continue
			}
			if sym.Section == elf.SHN_UNDEF {
				if len(meta.Imports) < 1000 {
					meta.Imports = append(meta.Imports, ImportEntry{Name: sym.Name})
				}
				continue
			}
			stType := elf.ST_TYPE(sym.Info)
			if stType != elf.STT_FUNC && stType != elf.STT_OBJECT {
				continue
			}
			va := sym.Value
			var rvaPtr, foPtr *uint64
			if am.HasImageBase && va >= am.ImageBase {
				r := va - am.ImageBase
				rvaPtr = &r
			}
			if fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, 1); err == nil {
				foPtr = &fo
			}
			kind := "symbol"
			if stType == elf.STT_FUNC {
				kind = "function"
				if elf.ST_BIND(sym.Info) == elf.STB_GLOBAL && len(meta.Exports) < 1000 {
					meta.Exports = append(meta.Exports, ExportEntry{Name: sym.Name, VA: &va, RVA: rvaPtr})
				}
			}
			if len(*syms) < 2000 {
				*syms = append(*syms, Symbol{
					Kind:       kind,
					Name:       sym.Name,
					VA:         &va,
					RVA:        rvaPtr,
					FileOffset: foPtr,
					Size:       sym.Size,
					Section:    am.SectionForVA(va),
					Confidence: ConfidenceObserved,
					Source:     source,
				})
			}
		}
	}
	if dynSyms, err := ef.DynamicSymbols(); err == nil {
		collectELFSyms(dynSyms, "go-native:elf-dynsym")
	}
	if tabSyms, err := ef.Symbols(); err == nil {
		hasSymtab = len(tabSyms) > 0
		collectELFSyms(tabSyms, "go-native:elf-symtab")
	}

	relro := "none"
	if hasRELRO {
		if hasBindNow {
			relro = "full"
		} else {
			relro = "partial"
		}
	}
	nx := "unknown"
	if hasGNUStack {
		nx = boolEnabled(!gnuStackExec)
	}
	canary := "not_observed"
	if hasCanary {
		canary = "detected"
	}
	h := &HardeningInfo{
		PIEOrASLR:     boolEnabled(ef.Type == elf.ET_DYN),
		HighEntropyVA: "n/a",
		NXOrDEP:       nx,
		RELRO:         relro,
		StackCanary:   canary,
		Stripped:      !hasSymtab,
		CodeSigned:    "absent",
	}
	if hasFortify {
		h.Notes = append(h.Notes, "FORTIFY_SOURCE *_chk symbols observed")
	}
	meta.Hardening = h

	if dw, err := ef.DWARF(); err == nil {
		meta.DWARFUnits = extractDWARFCompileUnits(dw, 64)
	}
}

func inspectMachO(data []byte, art *Artifact, meta *ArtifactMetadata, am *AddressMap, syms *[]Symbol) {
	mf, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "Mach-O parse incomplete: "+err.Error())
		return
	}
	defer mf.Close()
	populateFromMachOFile(mf, data, art, meta, am, syms)
}

func inspectMachOFat(data []byte, art *Artifact, meta *ArtifactMetadata, am *AddressMap, syms *[]Symbol) {
	ff, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "Universal Mach-O parse incomplete: "+err.Error())
		return
	}
	defer ff.Close()
	var archs []string
	for _, a := range ff.Arches {
		archs = append(archs, a.Cpu.String())
	}
	meta.Subtype = "universal-slices:" + strings.Join(archs, ",")
	if len(ff.Arches) > 0 {
		first := ff.Arches[0]
		sliceBytes := data
		if uint64(first.Offset)+uint64(first.Size) <= uint64(len(data)) {
			sliceBytes = data[first.Offset : first.Offset+first.Size]
		}
		populateFromMachOFile(first.File, sliceBytes, art, meta, am, syms)
	}
}

func populateFromMachOFile(mf *macho.File, sliceBytes []byte, art *Artifact, meta *ArtifactMetadata, am *AddressMap, syms *[]Symbol) {
	art.Arch = strings.ToLower(strings.TrimPrefix(mf.Cpu.String(), "Cpu"))
	meta.AddressMode = "linked-va"
	for _, l := range mf.Loads {
		if seg, ok := l.(*macho.Segment); ok {
			if seg.Name == "__PAGEZERO" {
				continue
			}
			meta.Segments = append(meta.Segments, SegmentInfo{
				Name: seg.Name, Type: "LC_SEGMENT", VA: seg.Addr, MemSize: seg.Memsz,
				FileOffset: seg.Offset, FileSize: seg.Filesz,
			})
			if seg.Name == "__TEXT" {
				am.HasImageBase = true
				am.ImageBase = seg.Addr
				v := seg.Addr
				meta.ImageBase = &v
			}
			mapped := min(seg.Filesz, seg.Memsz)
			if mapped > 0 && seg.Offset+mapped <= uint64(len(sliceBytes)) {
				am.Mappings = append(am.Mappings, FileMapping{
					Name: seg.Name, VA: seg.Addr, FileOffset: seg.Offset, Size: mapped,
				})
			}
			if seg.Memsz > mapped {
				am.ZeroFills = append(am.ZeroFills, ZeroFillMapping{
					Name: seg.Name + "_BSS", VA: seg.Addr + mapped, Size: seg.Memsz - mapped,
				})
			}
		}
	}
	for _, s := range mf.Sections {
		va := s.Addr
		var secBytes []byte
		if b, err := s.Data(); err == nil {
			secBytes = b
		}
		meta.Sections = append(meta.Sections, SectionInfo{
			Name: s.Seg + "," + s.Name, VA: &va, VirtualSize: s.Size,
			FileOffset: uint64(s.Offset), RawSize: uint64(len(secBytes)),
			Entropy: ShannonEntropy(secBytes),
		})
	}
	if libs, err := mf.ImportedLibraries(); err == nil {
		meta.Libraries = libs
	}
	if impSyms, err := mf.ImportedSymbols(); err == nil {
		for _, n := range impSyms {
			if len(meta.Imports) >= 1000 {
				break
			}
			meta.Imports = append(meta.Imports, ImportEntry{Name: n})
		}
	}
	hasSyms := false
	if mf.Symtab != nil {
		hasSyms = len(mf.Symtab.Syms) > 0
		for _, s := range mf.Symtab.Syms {
			if s.Name == "" || s.Value == 0 || len(*syms) >= 1500 {
				continue
			}
			va := s.Value
			var foPtr *uint64
			if fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, 1); err == nil {
				foPtr = &fo
			}
			*syms = append(*syms, Symbol{
				Kind: "symbol", Name: s.Name, VA: &va, FileOffset: foPtr,
				Confidence: ConfidenceObserved, Source: "go-native:macho-symtab",
			})
		}
	}
	meta.Hardening = &HardeningInfo{
		PIEOrASLR:     boolEnabled(mf.Flags&0x200000 != 0), // MH_PIE
		HighEntropyVA: "n/a",
		NXOrDEP:       boolEnabled(mf.Flags&0x20000 == 0), // !MH_ALLOW_STACK_EXECUTION
		RELRO:         "n/a",
		StackCanary:   "unknown",
		Stripped:      !hasSyms,
		CodeSigned:    "unknown",
	}
}

func inspectZipArchive(data []byte, meta *ArtifactMetadata) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "ZIP central directory error: "+err.Error())
		return
	}
	for i, f := range zr.File {
		if i >= 300 {
			meta.Limitations = append(meta.Limitations, fmt.Sprintf("archive_entries truncated at 300 of %d entries", len(zr.File)))
			break
		}
		meta.ArchiveEntries = append(meta.ArchiveEntries, ArchiveEntry{
			Path:             f.Name,
			UncompressedSize: f.UncompressedSize64,
			CompressedSize:   f.CompressedSize64,
		})
	}
}

func inspectTarArchive(r io.Reader, meta *ArtifactMetadata) {
	tr := tar.NewReader(r)
	for len(meta.ArchiveEntries) < 300 {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		meta.ArchiveEntries = append(meta.ArchiveEntries, ArchiveEntry{
			Path:             hdr.Name,
			UncompressedSize: uint64(max(hdr.Size, 0)),
		})
	}
}

func inspectGzipArchive(data []byte, meta *ArtifactMetadata) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		meta.Limitations = append(meta.Limitations, "gzip header error: "+err.Error())
		return
	}
	defer gr.Close()
	// Bounded peek (up to 4 MiB) to check if inner stream is a TAR archive.
	peek, _ := io.ReadAll(io.LimitReader(gr, 4<<20))
	if len(peek) >= 265 && bytes.Equal(peek[257:262], []byte("ustar")) {
		meta.Subtype = "tar.gz"
		inspectTarArchive(bytes.NewReader(peek), meta)
	}
}

func inspectFirmwareHeader(format string, data []byte, meta *ArtifactMetadata) {
	fh := &FirmwareHeaderInfo{Kind: format, Fields: map[string]string{}}
	switch format {
	case "uimage":
		if len(data) >= 64 {
			fh.DataSize = uint64(binary.BigEndian.Uint32(data[12:16]))
			load := uint64(binary.BigEndian.Uint32(data[16:20]))
			ep := uint64(binary.BigEndian.Uint32(data[20:24]))
			fh.LoadAddress = &load
			fh.EntryPoint = &ep
			fh.Fields["image_name"] = strings.TrimRight(string(data[32:64]), "\x00")
			fh.Fields["os_code"] = fmt.Sprintf("%d", data[28])
			fh.Fields["arch_code"] = fmt.Sprintf("%d", data[29])
			fh.Fields["compression_code"] = fmt.Sprintf("%d", data[31])
		}
	case "android-boot-image":
		if len(data) >= 64 {
			headerVer := binary.LittleEndian.Uint32(data[40:44])
			fh.Fields["header_version"] = fmt.Sprintf("%d", headerVer)
			fh.DataSize = uint64(binary.LittleEndian.Uint32(data[8:12])) // kernel_size
			if headerVer < 3 {
				load := uint64(binary.LittleEndian.Uint32(data[12:16]))
				fh.LoadAddress = &load
			}
		}
	case "uf2":
		if len(data) >= 512 {
			targetAddr := uint64(binary.LittleEndian.Uint32(data[12:16]))
			payloadSz := binary.LittleEndian.Uint32(data[16:20])
			numBlocks := binary.LittleEndian.Uint32(data[24:28])
			familyID := binary.LittleEndian.Uint32(data[28:32])
			fh.LoadAddress = &targetAddr
			fh.DataSize = uint64(payloadSz) * uint64(max(numBlocks, 1))
			fh.Fields["num_blocks"] = fmt.Sprintf("%d", numBlocks)
			fh.Fields["family_id"] = fmt.Sprintf("0x%08x", familyID)
		}
	case "fit", "devicetree":
		if len(data) >= 40 {
			fh.DataSize = uint64(binary.BigEndian.Uint32(data[4:8]))
			fh.Fields["fdt_version"] = fmt.Sprintf("%d", binary.BigEndian.Uint32(data[20:24]))
		}
	}
	meta.Firmware = fh
}

func extractRustMetadata(data []byte, sections []SectionInfo) *RustMetadata {
	var crates []RustCrate
	for _, s := range sections {
		if (s.Name == ".dep-v0" || s.Name == "__DATA,.dep-v0") && s.RawSize > 0 && s.FileOffset+s.RawSize <= uint64(len(data)) {
			zr, err := zlib.NewReader(bytes.NewReader(data[s.FileOffset : s.FileOffset+s.RawSize]))
			if err != nil {
				continue
			}
			rawJSON, err := io.ReadAll(io.LimitReader(zr, 4<<20))
			zr.Close()
			if err != nil {
				continue
			}
			var doc struct {
				Packages []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Kind    string `json:"kind"`
					Root    bool   `json:"root"`
				} `json:"packages"`
			}
			if json.Unmarshal(rawJSON, &doc) == nil {
				for _, p := range doc.Packages {
					if len(crates) >= 256 {
						break
					}
					crates = append(crates, RustCrate{
						Name: p.Name, Version: p.Version, Kind: p.Kind, Root: p.Root,
					})
				}
			}
		}
	}
	scanCap := min(len(data), 32<<20)
	matches := rustcCommitRE.FindAllSubmatch(data[:scanCap], 16)
	var hashes []string
	for _, m := range matches {
		hashes = appendUnique(hashes, string(m[1]))
	}
	if len(crates) == 0 && len(hashes) == 0 {
		return nil
	}
	return &RustMetadata{Crates: crates, RustcHashes: hashes}
}

func extractDWARFCompileUnits(dw *dwarf.Data, maxUnits int) []string {
	r := dw.Reader()
	var units []string
	for len(units) < maxUnits {
		ent, err := r.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag == dwarf.TagCompileUnit {
			name, _ := ent.Val(dwarf.AttrName).(string)
			prod, _ := ent.Val(dwarf.AttrProducer).(string)
			if name != "" || prod != "" {
				label := name
				if prod != "" {
					if label != "" {
						label += " (" + prod + ")"
					} else {
						label = prod
					}
				}
				units = append(units, label)
			}
			r.SkipChildren()
		}
	}
	sort.Strings(units)
	return units
}

func parseELFGNUBuildID(noteSec []byte, bo binary.ByteOrder) string {
	pos := 0
	for pos+12 <= len(noteSec) {
		namesz := int(bo.Uint32(noteSec[pos : pos+4]))
		descsz := int(bo.Uint32(noteSec[pos+4 : pos+8]))
		ntype := bo.Uint32(noteSec[pos+8 : pos+12])
		pos += 12
		nameAligned := (namesz + 3) &^ 3
		descAligned := (descsz + 3) &^ 3
		if pos+nameAligned+descAligned > len(noteSec) || namesz < 0 || descsz < 0 {
			break
		}
		owner := strings.TrimRight(string(noteSec[pos:pos+namesz]), "\x00")
		desc := noteSec[pos+nameAligned : pos+nameAligned+descsz]
		pos += nameAligned + descAligned
		if owner == "GNU" && ntype == 3 && len(desc) > 0 {
			return hex.EncodeToString(desc)
		}
	}
	return ""
}

func normalizeImpHashToken(dll, sym string) string {
	d := strings.ToLower(strings.TrimSpace(dll))
	for _, ext := range []string{".dll", ".ocx", ".sys"} {
		if strings.HasSuffix(d, ext) {
			d = strings.TrimSuffix(d, ext)
			break
		}
	}
	return d + "." + strings.ToLower(strings.TrimSpace(sym))
}

func peSectionPerms(chars uint32) string {
	r, w, x := "-", "-", "-"
	if chars&0x40000000 != 0 {
		r = "r"
	}
	if chars&0x80000000 != 0 {
		w = "w"
	}
	if chars&0x20000000 != 0 {
		x = "x"
	}
	return r + w + x
}

func elfProgPerms(f elf.ProgFlag) string {
	r, w, x := "-", "-", "-"
	if f&elf.PF_R != 0 {
		r = "r"
	}
	if f&elf.PF_W != 0 {
		w = "w"
	}
	if f&elf.PF_X != 0 {
		x = "x"
	}
	return r + w + x
}

func elfSecPerms(f elf.SectionFlag) string {
	r, w, x := "-", "-", "-"
	if f&elf.SHF_ALLOC != 0 {
		r = "r"
	}
	if f&elf.SHF_WRITE != 0 {
		w = "w"
	}
	if f&elf.SHF_EXECINSTR != 0 {
		x = "x"
	}
	return r + w + x
}

func boolEnabled(v bool) string {
	if v {
		return "enabled"
	}
	return "disabled"
}

func readCString(b []byte, start int, maxLen int) string {
	if start < 0 || start >= len(b) || maxLen <= 0 {
		return ""
	}
	end := min(start+maxLen, len(b))
	sub := b[start:end]
	if idx := bytes.IndexByte(sub, 0); idx >= 0 {
		sub = sub[:idx]
	}
	return string(sub)
}
