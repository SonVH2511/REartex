package re

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
)

var pointerSlotCache sync.Map // sha256 -> map[uint64]PointerSlot

// LinearViewExtras carries optional pre-queried database enrichment for BuildLinearViewWithExtras.
type LinearViewExtras struct {
	IncomingXrefs []Xref
	SymbolNames   map[uint64]string // target VA -> symbol name (for resolving `dq offset <sym>`)
}

type dataItemOverride struct {
	kind string // "data" | "offset" | "string"
	size uint64 // 1/2/4/8 for "data", ptrSize for "offset", optional cap for "string"
}

// BuildLinearView renders an authentic, whole-program IDA View-A window centered around
// focusVA across any mapped section (.text, .plt, .got.plt, .got, .idata, .rodata, .data, etc.),
// overlaying active byte patches, renames, comments, undefine (`U`), make_code (`C`),
// make_func (`P`), make_data (`D`: db/dw/dd/dq), make_offset (`O`), and make_string (`A`)!
func BuildLinearView(
	ctx context.Context,
	art *Artifact,
	am *AddressMap,
	raw []byte,
	blobPath string,
	focusVA uint64,
	windowBytes uint64,
	beforeBytes uint64,
	symsInRange []Symbol,
	activeOps []IDBOp,
	hasIDB bool,
) (*LinearViewResponse, error) {
	return BuildLinearViewWithExtras(ctx, art, am, raw, blobPath, focusVA, windowBytes, beforeBytes, symsInRange, activeOps, hasIDB, LinearViewExtras{})
}

// BuildLinearViewWithExtras is BuildLinearView with optional incoming DATA XREFs and cross-section symbol names.
func BuildLinearViewWithExtras(
	ctx context.Context,
	art *Artifact,
	am *AddressMap,
	raw []byte,
	blobPath string,
	focusVA uint64,
	windowBytes uint64,
	beforeBytes uint64,
	symsInRange []Symbol,
	activeOps []IDBOp,
	hasIDB bool,
	extras LinearViewExtras,
) (*LinearViewResponse, error) {
	if art == nil || (len(raw) == 0 && strings.TrimSpace(blobPath) == "") {
		return nil, fmt.Errorf("artifact bytes unavailable")
	}
	if windowBytes == 0 || windowBytes > 0x2000 {
		windowBytes = 0xC00
	}

	var fileSize uint64
	var blobFile *BlobReader
	var blobBytesRead int64
	if len(raw) > 0 {
		fileSize = uint64(len(raw))
	} else {
		br, oErr := OpenBlobReader(blobPath)
		if oErr != nil {
			return nil, fmt.Errorf("open artifact blob: %w", oErr)
		}
		fileSize = uint64(br.Size())
		blobFile = br
		defer blobFile.Close()
	}

	ptrSize := uint64(8)
	if art.Bits == 32 {
		ptrSize = 4
	}
	isBigEndian := strings.Contains(strings.ToLower(art.Endianness), "big")

	// Collect all real mapped virtual segments (omitting non-allocated VA=0 metadata like .comment/.shstrtab)
	var segments []LinearSegmentInfo
	seenSegKey := make(map[string]bool)
	for _, s := range art.Metadata.Sections {
		if s.VA == nil || s.VirtualSize == 0 {
			continue
		}
		permClean := strings.TrimSpace(strings.ToLower(s.Permissions))
		if *s.VA == 0 && (permClean == "" || permClean == "---") {
			continue
		}
		start := *s.VA
		sz := s.VirtualSize
		dedupKey := fmt.Sprintf("%x:%x", start, sz)
		if seenSegKey[dedupKey] {
			continue
		}
		seenSegKey[dedupKey] = true
		exec := strings.Contains(permClean, "x")
		segments = append(segments, LinearSegmentInfo{
			Name:        s.Name,
			Permissions: s.Permissions,
			StartVA:     start,
			EndVA:       start + sz,
			Size:        sz,
			Executable:  exec,
		})
	}
	sort.Slice(segments, func(i, j int) bool {
		if segments[i].StartVA != segments[j].StartVA {
			return segments[i].StartVA < segments[j].StartVA
		}
		return segments[i].Size > segments[j].Size
	})

	// Default focusVA to entry point or first executable segment
	if focusVA == 0 {
		if art.Metadata.EntryPointVA != nil && *art.Metadata.EntryPointVA > 0 {
			focusVA = *art.Metadata.EntryPointVA
		} else {
			for _, seg := range segments {
				if seg.Executable {
					focusVA = seg.StartVA
					break
				}
			}
			if focusVA == 0 && len(segments) > 0 {
				focusVA = segments[0].StartVA
			}
		}
	}

	// Locate active segment containing focusVA (or nearest segment)
	segIdx := -1
	for i, seg := range segments {
		if focusVA >= seg.StartVA && focusVA < seg.EndVA {
			segIdx = i
			break
		}
	}
	if segIdx < 0 && len(segments) > 0 {
		segIdx = 0
		for i, seg := range segments {
			if seg.StartVA <= focusVA {
				segIdx = i
			}
		}
		focusVA = segments[segIdx].StartVA
	}

	var curSeg LinearSegmentInfo
	if segIdx >= 0 {
		curSeg = segments[segIdx]
	} else {
		curSeg = LinearSegmentInfo{Name: ".raw", StartVA: 0, EndVA: fileSize, Size: fileSize}
	}

	startVA := focusVA
	if beforeBytes > 0 && focusVA > curSeg.StartVA {
		if focusVA-curSeg.StartVA > beforeBytes {
			startVA = focusVA - beforeBytes
		} else {
			startVA = curSeg.StartVA
		}
	}
	if startVA < curSeg.StartVA {
		startVA = curSeg.StartVA
	}
	// Align startVA cleanly to pointer boundary inside pointer-table segments (.got.plt/.got/.idata/.init_array)
	// so slots are never sliced mid-qword when jumping to an arbitrary address inside the table.
	if isPointerTableSection(curSeg.Name) && startVA > curSeg.StartVA {
		rem := (startVA - curSeg.StartVA) % ptrSize
		if rem != 0 {
			startVA -= rem
		}
	}
	endVA := startVA + windowBytes
	if endVA > curSeg.EndVA {
		endVA = curSeg.EndVA
	}
	if endVA <= startVA {
		endVA = startVA + 16
	}

	var prevVA *uint64
	if startVA > curSeg.StartVA {
		p := curSeg.StartVA
		if startVA-curSeg.StartVA > windowBytes {
			p = startVA - windowBytes
		}
		prevVA = &p
	} else if segIdx > 0 {
		prevSeg := segments[segIdx-1]
		p := prevSeg.StartVA
		if prevSeg.Size > windowBytes {
			p = prevSeg.EndVA - windowBytes
		}
		prevVA = &p
	}

	var nextVA *uint64
	if endVA < curSeg.EndVA {
		n := endVA
		nextVA = &n
	} else if segIdx >= 0 && segIdx+1 < len(segments) {
		n := segments[segIdx+1].StartVA
		nextVA = &n
	}

	// Build active overlay maps (patches, renames, comments, undefine/make_code/make_data/make_offset/make_string)
	renames := make(map[uint64]string)
	comments := make(map[uint64]string)
	patchedVAs := make(map[uint64]bool)
	undefBytes := make(map[uint64]bool)
	forceCodeVAs := make(map[uint64]bool)
	dataOverrides := make(map[uint64]dataItemOverride)
	dataCovered := make(map[uint64]bool) // tail bytes owned by a dataOverride head
	activePatches := 0

	clearDataRange := func(base, sz uint64) {
		for b := uint64(0); b < sz; b++ {
			va := base + b
			if old, had := dataOverrides[va]; had {
				osz := old.size
				if osz == 0 {
					osz = 1
				}
				for k := uint64(0); k < osz; k++ {
					delete(dataCovered, va+k)
				}
				delete(dataOverrides, va)
			}
			delete(dataCovered, va)
		}
	}

	workingRaw := raw
	patchedByteOverlay := make(map[uint64]byte)
	windowPatched := false
	for _, op := range activeOps {
		if op.Reverted {
			continue
		}
		switch op.OpKind {
		case "rename_symbol":
			if op.NewValue != "" {
				renames[op.VA] = op.NewValue
			}
		case "set_comment":
			comments[op.VA] = op.NewValue
		case "undefine":
			sz := uint64(op.ByteLen)
			if sz == 0 {
				sz = 1
			}
			clearDataRange(op.VA, sz)
			for b := uint64(0); b < sz; b++ {
				undefBytes[op.VA+b] = true
				delete(forceCodeVAs, op.VA+b)
			}
		case "make_code", "make_func":
			clearDataRange(op.VA, 16)
			for b := uint64(0); b < 16; b++ {
				delete(undefBytes, op.VA+b)
			}
			forceCodeVAs[op.VA] = true
		case "make_data":
			sz := normalizeDataSize(op.ByteLen, op.NewValue)
			clearDataRange(op.VA, sz)
			for b := uint64(0); b < sz; b++ {
				delete(undefBytes, op.VA+b)
				delete(forceCodeVAs, op.VA+b)
				if b > 0 {
					dataCovered[op.VA+b] = true
				}
			}
			dataOverrides[op.VA] = dataItemOverride{kind: "data", size: sz}
		case "make_offset":
			sz := uint64(op.ByteLen)
			if sz != 2 && sz != 4 && sz != 8 {
				sz = ptrSize
			}
			clearDataRange(op.VA, sz)
			for b := uint64(0); b < sz; b++ {
				delete(undefBytes, op.VA+b)
				delete(forceCodeVAs, op.VA+b)
				if b > 0 {
					dataCovered[op.VA+b] = true
				}
			}
			if strings.EqualFold(strings.TrimSpace(op.NewValue), "scalar") {
				dataOverrides[op.VA] = dataItemOverride{kind: "data", size: sz}
			} else {
				dataOverrides[op.VA] = dataItemOverride{kind: "offset", size: sz}
			}
		case "make_string":
			sz := uint64(op.ByteLen)
			clearDataRange(op.VA, max(sz, 1))
			delete(undefBytes, op.VA)
			delete(forceCodeVAs, op.VA)
			dataOverrides[op.VA] = dataItemOverride{kind: "string", size: sz}
		case "patch_bytes":
			activePatches++
			if pb, _, err := ParseHexByteString(op.PatchedBytes); err == nil {
				for b := uint64(0); b < uint64(len(pb)); b++ {
					patchedVAs[op.VA+b] = true
					patchedByteOverlay[op.VA+b] = pb[b]
				}
				if op.VA+uint64(len(pb)) > startVA && op.VA < endVA {
					windowPatched = true
				}
			}
		}
	}

	hasForcedCode := false
	for va := range forceCodeVAs {
		if va >= startVA && va < endVA {
			hasForcedCode = true
			break
		}
	}

	disasmTargetPath := blobPath
	var tmpPatchedFile string
	if windowPatched && (curSeg.Executable || hasForcedCode) {
		fullRaw := workingRaw
		if len(fullRaw) == 0 && blobPath != "" {
			if rb, rErr := ReadBlobBytes(blobPath); rErr == nil {
				fullRaw = rb
				blobBytesRead += int64(len(rb))
			}
		}
		if len(fullRaw) > 0 {
			if patchedBuf, _, pErr := BuildPatchedBinary(fullRaw, am, activeOps); pErr == nil {
				workingRaw = patchedBuf
				if f, tErr := CreateScratchFileForBlob(blobPath, "artex-lin-patch-*.bin"); tErr == nil {
					_, _ = f.Write(patchedBuf)
					_ = f.Close()
					tmpPatchedFile = f.Name()
					disasmTargetPath = tmpPatchedFile
					defer os.Remove(tmpPatchedFile)
				}
			}
		}
	}

	symByVA := make(map[uint64]Symbol, len(symsInRange))
	for _, s := range symsInRange {
		if s.VA != nil {
			symByVA[*s.VA] = s
		}
	}

	// Build lightweight local VA -> symbol name overrides (avoid copying 10k-entry extras.SymbolNames per scroll)
	localSymNameByVA := make(map[uint64]string, len(symsInRange)+len(art.Metadata.Exports)+len(renames))
	for _, exp := range art.Metadata.Exports {
		if exp.VA != nil && exp.Name != "" {
			localSymNameByVA[*exp.VA] = exp.Name
		}
	}
	for _, s := range symsInRange {
		if s.VA != nil {
			nm := strings.TrimSpace(s.RenamedTo)
			if nm == "" {
				nm = strings.TrimSpace(s.Name)
			}
			if nm != "" {
				localSymNameByVA[*s.VA] = nm
			}
		}
	}
	for va, rn := range renames {
		if rn != "" {
			localSymNameByVA[va] = rn
		}
	}
	lookupSymName := func(va uint64) (string, bool) {
		if nm, ok := localSymNameByVA[va]; ok && nm != "" {
			return nm, true
		}
		if extras.SymbolNames != nil {
			if nm, ok := extras.SymbolNames[va]; ok && nm != "" {
				return nm, true
			}
		}
		return "", false
	}

	// Group incoming xrefs by target VA for `; DATA XREF: ...` comments
	xrefsByToVA := make(map[uint64][]Xref)
	for _, x := range extras.IncomingXrefs {
		if x.ToVA != nil {
			xrefsByToVA[*x.ToVA] = append(xrefsByToVA[*x.ToVA], x)
		}
	}

	// Extract ELF relocations / PE IAT pointer slots lazily and cache per immutable SHA
	var pointerSlots map[uint64]PointerSlot
	if isPointerTableSection(curSeg.Name) || (!curSeg.Executable && !hasForcedCode) {
		if art.SHA256 != "" {
			if cached, ok := pointerSlotCache.Load(art.SHA256); ok {
				pointerSlots = cached.(map[uint64]PointerSlot)
			}
		}
		if pointerSlots == nil {
			if len(workingRaw) > 0 {
				pointerSlots = ExtractPointerSlots(workingRaw, art, am)
			} else if isPointerTableSection(curSeg.Name) && blobPath != "" {
				if rb, rErr := ReadBlobBytes(blobPath); rErr == nil {
					blobBytesRead += int64(len(rb))
					pointerSlots = ExtractPointerSlots(rb, art, am)
				}
			}
			if pointerSlots == nil {
				pointerSlots = map[uint64]PointerSlot{}
			}
			if art.SHA256 != "" && (len(workingRaw) > 0 || isPointerTableSection(curSeg.Name)) {
				pointerSlotCache.Store(art.SHA256, pointerSlots)
			}
		}
	}

	// Locate .plt range if ELF (helps display accurate `; DATA XREF: _<sym>↑r` on lazy .got.plt entries)
	var pltStart, pltEnd uint64
	for _, seg := range segments {
		n := strings.ToLower(seg.Name)
		if n == ".plt" || n == ".plt.sec" || n == ".plt.got" {
			if pltStart == 0 || seg.StartVA < pltStart {
				pltStart = seg.StartVA
			}
			if seg.EndVA > pltEnd {
				pltEnd = seg.EndVA
			}
		}
	}

	secName := curSeg.Name
	if secName == "" {
		secName = ".raw"
	}

	var out []string
	startPfx := fmtIDAAddr(secName, startVA)
	// Emit IDA segment header banner cleanly at segment start (keeps appended/prepended chunks continuous!)
	if startVA == curSeg.StartVA {
		segKind := "Pure data"
		if curSeg.Executable {
			segKind = "Pure code"
		} else if strings.Contains(strings.ToLower(curSeg.Permissions), "w") {
			segKind = "Read/Write data"
		}
		out = append(out, fmt.Sprintf("%s ; ===========================================================================", startPfx))
		out = append(out, fmt.Sprintf("%s ; Segment: %s (%s, %s)  %s .. %s (%d bytes)",
			startPfx, secName, segKind, curSeg.Permissions,
			fmtIDAAddr(secName, curSeg.StartVA), fmtIDAAddr(secName, curSeg.EndVA), curSeg.Size))
		out = append(out, fmt.Sprintf("%s ; ===========================================================================", startPfx))
		out = append(out, startPfx)
	}

	// When operating in streaming ReadAt mode (len(workingRaw) == 0), pre-read ONLY the tiny
	// backing file slice for [startVA, endVA + 128) so scrolling reads ~4 KiB instead of the full blob!
	var (
		winBuf     []byte
		winFileOff uint64
		winLoaded  bool
	)
	if len(workingRaw) == 0 && blobFile != nil {
		wantLen := (endVA - startVA) + 128
		if wantLen > 16384 {
			wantLen = 16384
		}
		var off uint64
		mapped := false
		if am != nil {
			if tr, err := am.Translate(AddrVA, startVA, 1); err == nil && tr.FileOffset != nil {
				off = *tr.FileOffset
				mapped = true
			}
		} else if startVA < fileSize {
			off = startVA
			mapped = true
		}
		if mapped && off < fileSize {
			avail := fileSize - off
			if wantLen > avail {
				wantLen = avail
			}
			buf := make([]byte, wantLen)
			n, rErr := blobFile.ReadAt(buf, int64(off))
			if n > 0 && (rErr == nil || errors.Is(rErr, io.EOF)) {
				winBuf = buf[:n]
				winFileOff = off
				winLoaded = true
				blobBytesRead += int64(n)
			}
		}
	}

	readByteAt := func(va uint64) (byte, bool) {
		if pb, ok := patchedByteOverlay[va]; ok {
			return pb, true
		}
		var fileOff uint64
		if am != nil {
			tr, err := am.Translate(AddrVA, va, 1)
			if err != nil || tr.FileOffset == nil || *tr.FileOffset >= fileSize {
				return 0, false
			}
			fileOff = *tr.FileOffset
		} else {
			if va >= fileSize {
				return 0, false
			}
			fileOff = va
		}
		if len(workingRaw) > 0 {
			if fileOff >= uint64(len(workingRaw)) {
				return 0, false
			}
			return workingRaw[fileOff], true
		}
		if winLoaded && fileOff >= winFileOff && fileOff < winFileOff+uint64(len(winBuf)) {
			return winBuf[fileOff-winFileOff], true
		}
		if blobFile != nil {
			var one [1]byte
			n, err := blobFile.ReadAt(one[:], int64(fileOff))
			if n == 1 && (err == nil || errors.Is(err, io.EOF)) {
				blobBytesRead += 1
				return one[0], true
			}
		}
		return 0, false
	}

	readBytesAt := func(va, sz uint64) ([]byte, []string, bool) {
		buf := make([]byte, 0, sz)
		hexes := make([]string, 0, sz)
		for i := uint64(0); i < sz; i++ {
			b, ok := readByteAt(va + i)
			if !ok {
				return nil, nil, false
			}
			buf = append(buf, b)
			hexes = append(hexes, fmt.Sprintf("%02X", b))
		}
		return buf, hexes, true
	}

	decodeUint := func(buf []byte) uint64 {
		switch len(buf) {
		case 1:
			return uint64(buf[0])
		case 2:
			if isBigEndian {
				return uint64(binary.BigEndian.Uint16(buf))
			}
			return uint64(binary.LittleEndian.Uint16(buf))
		case 4:
			if isBigEndian {
				return uint64(binary.BigEndian.Uint32(buf))
			}
			return uint64(binary.LittleEndian.Uint32(buf))
		case 8:
			if isBigEndian {
				return binary.BigEndian.Uint64(buf)
			}
			return binary.LittleEndian.Uint64(buf)
		default:
			return 0
		}
	}

	segmentContaining := func(va uint64) *LinearSegmentInfo {
		for i := range segments {
			if va >= segments[i].StartVA && va < segments[i].EndVA {
				return &segments[i]
			}
		}
		return nil
	}

	resolveOffsetTarget := func(targetVA uint64) (targetExpr string, extraNote string) {
		if nm, ok := lookupSymName(targetVA); ok {
			return nm, ""
		}
		if seg := segmentContaining(targetVA); seg != nil {
			if seg.Executable {
				return fmt.Sprintf("sub_%X", targetVA), ""
			}
			// Check if target points to a printable ASCII string (like IDA `offset aHelloWorld`)
			if b0, ok := readByteAt(targetVA); ok && isPrintableASCII(b0) {
				var preview []byte
				for k := uint64(0); k < 32; k++ {
					bk, okk := readByteAt(targetVA + k)
					if !okk || !isPrintableASCII(bk) {
						break
					}
					preview = append(preview, bk)
				}
				if len(preview) >= 4 {
					return fmt.Sprintf("asc_%X", targetVA), fmt.Sprintf("%q", string(preview))
				}
			}
			return fmt.Sprintf("unk_%X", targetVA), ""
		}
		return fmt.Sprintf("0x%X", targetVA), ""
	}

	formatXrefSuffix := func(va uint64, slot *PointerSlot, rawPtr uint64) string {
		var parts []string
		if xrs := xrefsByToVA[va]; len(xrs) > 0 {
			seen := make(map[string]bool)
			var refs []string
			for _, x := range xrs {
				if len(refs) >= 3 {
					break
				}
				src := strings.TrimSpace(x.FromSymbol)
				if src == "" && x.FromVA != nil {
					src = fmt.Sprintf("sub_%X", *x.FromVA)
				}
				if src == "" {
					continue
				}
				arrow := "↑"
				if x.FromVA != nil && *x.FromVA > va {
					arrow = "↓"
				}
				rw := "r"
				switch strings.ToLower(x.Kind) {
				case "data_write":
					rw = "w"
				case "string_ref", "offset_ref":
					rw = "o"
				}
				entry := src + arrow + rw
				if !seen[entry] {
					seen[entry] = true
					refs = append(refs, entry)
				}
			}
			if len(refs) > 0 {
				more := ""
				if len(xrs) > len(refs) {
					more = " ..."
				}
				parts = append(parts, "DATA XREF: "+strings.Join(refs, ", ")+more)
			}
		} else if slot != nil && slot.IsImport && slot.TargetName != "" {
			if slot.SlotKind == "got_plt" && pltStart > 0 && rawPtr >= pltStart && rawPtr < pltEnd {
				arrow := "↑"
				if rawPtr > va {
					arrow = "↓"
				}
				parts = append(parts, fmt.Sprintf("DATA XREF: _%s%sr", slot.TargetName, arrow))
			} else if slot.Library != "" {
				parts = append(parts, fmt.Sprintf("IMPORT: %s!%s", slot.Library, slot.TargetName))
			}
		}
		if cmt := comments[va]; cmt != "" {
			parts = append(parts, cmt)
		}
		if patchedVAs[va] {
			parts = append(parts, "[PATCHED]")
		}
		if len(parts) == 0 {
			return ""
		}
		return " ; " + strings.Join(parts, " | ")
	}

	dataLabelAt := func(va uint64, defaultPrefix string) string {
		if rn, ok := renames[va]; ok && rn != "" {
			return rn
		}
		if sym, ok := symByVA[va]; ok {
			if strings.TrimSpace(sym.RenamedTo) != "" {
				return strings.TrimSpace(sym.RenamedTo)
			}
			if strings.TrimSpace(sym.Name) != "" {
				return strings.TrimSpace(sym.Name)
			}
		}
		if defaultPrefix != "" {
			return fmt.Sprintf("%s_%X", defaultPrefix, va)
		}
		return ""
	}

	canSpan := func(va, sz, hi uint64, allowHeadOverride bool) bool {
		if va+sz > hi {
			return false
		}
		for k := uint64(0); k < sz; k++ {
			if undefBytes[va+k] {
				return false
			}
			if k > 0 {
				if _, hasOv := dataOverrides[va+k]; hasOv {
					return false
				}
				if _, hasSym := symByVA[va+k]; hasSym {
					return false
				}
				if _, hasRn := renames[va+k]; hasRn {
					return false
				}
			} else if !allowHeadOverride {
				if _, hasOv := dataOverrides[va]; hasOv {
					return false
				}
			}
		}
		return true
	}

	emitDataRange := func(lo, hi uint64, singleByteMode bool) {
		va := lo
		inPtrTable := isPointerTableSection(secName)
		for va < hi {
			pfx := fmtIDAAddr(secName, va)

			b0, ok := readByteAt(va)
			if !ok {
				if sym, hasSym := symByVA[va]; hasSym {
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s ; Symbol: %s", pfx, sym.Name))
				}
				out = append(out, fmt.Sprintf("%s\t\tdb\t? ; uninitialized (.bss)", pfx))
				va += 16
				continue
			}

			// 1) Single-byte mode (after `U` Undefine): emit exact `db XXh` 1 byte per line just like IDA!
			if singleByteMode || undefBytes[va] {
				if sym, hasSym := symByVA[va]; hasSym {
					name := sym.Name
					if rn, okRn := renames[va]; okRn {
						name = rn
					}
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s ; Symbol: %s", pfx, name))
				} else if rn, hasRn := renames[va]; hasRn {
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s ; Label: %s", pfx, rn))
				}
				cmt := comments[va]
				if patchedVAs[va] {
					if cmt == "" {
						cmt = "[PATCHED]"
					} else {
						cmt += " [PATCHED]"
					}
				}
				opText := fmtIDAHexMag(uint64(b0))
				if b0 >= 0x20 && b0 <= 0x7e && cmt == "" {
					cmt = fmt.Sprintf("'%c'", b0)
				}
				if cmt != "" {
					opText += " ; " + cmt
				}
				out = append(out, fmt.Sprintf("%s\t%02X\tdb\t%s", pfx, b0, opText))
				va++
				continue
			}

			// 2) Explicit user data-type override (`D` db/dw/dd/dq, `O` offset, `A` string)
			if ov, hasOv := dataOverrides[va]; hasOv {
				switch ov.kind {
				case "data":
					sz := ov.size
					if sz != 1 && sz != 2 && sz != 4 && sz != 8 {
						sz = 1
					}
					if buf, hexes, okR := readBytesAt(va, sz); okR && va+sz <= hi {
						val := decodeUint(buf)
						dir := dataDirectiveForSize(sz)
						lbl := dataLabelAt(va, "")
						suffix := formatXrefSuffix(va, nil, val)
						if sz == 1 && b0 >= 0x20 && b0 <= 0x7e && suffix == "" {
							suffix = fmt.Sprintf(" ; '%c'", b0)
						}
						if lbl != "" {
							out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\t%s%s", pfx, strings.Join(hexes, " "), lbl, dir, fmtIDAHexMag(val), suffix))
						} else {
							out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s%s", pfx, strings.Join(hexes, " "), dir, fmtIDAHexMag(val), suffix))
						}
						va += sz
						continue
					}
				case "offset":
					sz := ov.size
					if sz != 2 && sz != 4 && sz != 8 {
						sz = ptrSize
					}
					if buf, hexes, okR := readBytesAt(va, sz); okR && va+sz <= hi {
						rawPtr := decodeUint(buf)
						dir := dataDirectiveForSize(sz)
						lbl := dataLabelAt(va, "off")
						var targetExpr, extraNote string
						var slotPtr *PointerSlot
						if slot, hasSlot := pointerSlots[va]; hasSlot {
							slotPtr = &slot
							if slot.TargetName != "" {
								targetExpr = slot.TargetName
							} else if slot.TargetVA != nil {
								targetExpr, extraNote = resolveOffsetTarget(*slot.TargetVA)
							}
						}
						if targetExpr == "" {
							targetExpr, extraNote = resolveOffsetTarget(rawPtr)
						}
						suffix := formatXrefSuffix(va, slotPtr, rawPtr)
						if extraNote != "" {
							if suffix == "" {
								suffix = " ; " + extraNote
							} else {
								suffix += " | " + extraNote
							}
						}
						out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\toffset %s%s", pfx, strings.Join(hexes, " "), lbl, dir, targetExpr, suffix))
						va += sz
						continue
					}
				case "string":
					maxLen := uint64(256)
					if ov.size > 0 && ov.size < maxLen {
						maxLen = ov.size
					}
					var strBuf []byte
					var rawHex []string
					cur := va
					for cur < hi && uint64(len(strBuf)) < maxLen {
						b, ok2 := readByteAt(cur)
						if !ok2 || !isPrintableASCII(b) {
							break
						}
						strBuf = append(strBuf, b)
						rawHex = append(rawHex, fmt.Sprintf("%02X", b))
						cur++
					}
					hasNull := false
					if cur < hi {
						if bn, ok3 := readByteAt(cur); ok3 && bn == 0 {
							rawHex = append(rawHex, "00")
							hasNull = true
							cur++
						}
					}
					if len(strBuf) >= 1 {
						escaped := strings.ReplaceAll(string(strBuf), "'", "\\'")
						opStr := "'" + escaped + "'"
						if hasNull {
							opStr += ", 0"
						}
						lbl := dataLabelAt(va, "asc")
						suffix := formatXrefSuffix(va, nil, 0)
						out = append(out, fmt.Sprintf("%s\t%s\t%s\tdb\t%s%s", pfx, strings.Join(rawHex, " "), lbl, opStr, suffix))
						va = cur
						continue
					}
				}
			}

			// 3) Automatically resolved ELF relocation (.got.plt/.got/.rela.*) or PE IAT (.idata) pointer slot!
			if slot, hasSlot := pointerSlots[va]; hasSlot && canSpan(va, slot.PtrSize, hi, false) {
				if buf, hexes, okR := readBytesAt(va, slot.PtrSize); okR {
					rawPtr := decodeUint(buf)
					dir := dataDirectiveForSize(slot.PtrSize)
					lbl := dataLabelAt(va, "off")
					targetExpr := slot.TargetName
					extraNote := ""
					if targetExpr == "" && slot.TargetVA != nil {
						targetExpr, extraNote = resolveOffsetTarget(*slot.TargetVA)
					}
					if targetExpr == "" {
						targetExpr, extraNote = resolveOffsetTarget(rawPtr)
					}
					suffix := formatXrefSuffix(va, &slot, rawPtr)
					if extraNote != "" {
						if suffix == "" {
							suffix = " ; " + extraNote
						} else {
							suffix += " | " + extraNote
						}
					}
					out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\toffset %s%s", pfx, strings.Join(hexes, " "), lbl, dir, targetExpr, suffix))
					va += slot.PtrSize
					continue
				}
			}

			// 4) Aligned pointer entries inside known pointer tables (.got.plt header, .got, .idata, .init_array, .fini_array)
			if inPtrTable && (va-curSeg.StartVA)%ptrSize == 0 && canSpan(va, ptrSize, hi, false) {
				if buf, hexes, okR := readBytesAt(va, ptrSize); okR {
					rawPtr := decodeUint(buf)
					dir := dataDirectiveForSize(ptrSize)
					suffix := formatXrefSuffix(va, nil, rawPtr)
					if rawPtr > 0 && segmentContaining(rawPtr) != nil {
						lbl := dataLabelAt(va, "off")
						targetExpr, extraNote := resolveOffsetTarget(rawPtr)
						if extraNote != "" {
							if suffix == "" {
								suffix = " ; " + extraNote
							} else {
								suffix += " | " + extraNote
							}
						}
						out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\toffset %s%s", pfx, strings.Join(hexes, " "), lbl, dir, targetExpr, suffix))
					} else {
						lbl := dataLabelAt(va, "")
						if lbl != "" {
							out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s\t%s%s", pfx, strings.Join(hexes, " "), lbl, dir, fmtIDAHexMag(rawPtr), suffix))
						} else {
							out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s%s", pfx, strings.Join(hexes, " "), dir, fmtIDAHexMag(rawPtr), suffix))
						}
					}
					va += ptrSize
					continue
				}
			}

			// Emit standalone symbol/label headers before non-slot data items
			if sym, hasSym := symByVA[va]; hasSym {
				name := sym.Name
				if rn, okRn := renames[va]; okRn {
					name = rn
				}
				out = append(out, pfx)
				out = append(out, fmt.Sprintf("%s ; Symbol: %s", pfx, name))
			} else if rn, hasRn := renames[va]; hasRn {
				out = append(out, pfx)
				out = append(out, fmt.Sprintf("%s ; Label: %s", pfx, rn))
			}

			// 5) Detect printable ASCII string literals in data sections (like IDA `.rodata` `db 'text', 0`)
			if !curSeg.Executable && !inPtrTable && isPrintableASCII(b0) {
				var strBuf []byte
				var rawHex []string
				cur := va
				for cur < hi && len(strBuf) < 48 {
					if cur > va {
						if undefBytes[cur] {
							break
						}
						if _, hasOv := dataOverrides[cur]; hasOv {
							break
						}
						if _, hasSlot := pointerSlots[cur]; hasSlot {
							break
						}
					}
					b, ok2 := readByteAt(cur)
					if !ok2 || !isPrintableASCII(b) {
						break
					}
					strBuf = append(strBuf, b)
					rawHex = append(rawHex, fmt.Sprintf("%02X", b))
					cur++
				}
				hasNull := false
				if cur < hi && !undefBytes[cur] {
					if bn, ok3 := readByteAt(cur); ok3 && bn == 0 {
						rawHex = append(rawHex, "00")
						hasNull = true
						cur++
					}
				}
				if len(strBuf) >= 4 {
					escaped := strings.ReplaceAll(string(strBuf), "'", "\\'")
					opStr := "'" + escaped + "'"
					if hasNull {
						opStr += ", 0"
					}
					if suffix := formatXrefSuffix(va, nil, 0); suffix != "" {
						opStr += suffix
					}
					out = append(out, fmt.Sprintf("%s\t%s\tdb\t%s", pfx, strings.Join(rawHex, " "), opStr))
					va = cur
					continue
				}
			}

			// 6) Default: emit up to 8-byte data row (`db XXh, XXh, ...`), stopping cleanly at any boundary
			var chunkHex []string
			var dbVals []string
			var asciiPreview []byte
			step := uint64(0)
			for step < 8 && va+step < hi && !undefBytes[va+step] {
				if step > 0 {
					if _, hasOv := dataOverrides[va+step]; hasOv {
						break
					}
					if _, hasSlot := pointerSlots[va+step]; hasSlot {
						break
					}
					if _, hasSym := symByVA[va+step]; hasSym {
						break
					}
					if _, hasRn := renames[va+step]; hasRn {
						break
					}
					// Do not swallow the start of a >=4-char printable ASCII string in data sections
					if !curSeg.Executable && !inPtrTable && va+step+3 < hi {
						allPrint := true
						for k := uint64(0); k < 4; k++ {
							bk, okk := readByteAt(va + step + k)
							if !okk || !isPrintableASCII(bk) {
								allPrint = false
								break
							}
						}
						if allPrint {
							break
						}
					}
				}
				b, ok2 := readByteAt(va + step)
				if !ok2 {
					break
				}
				chunkHex = append(chunkHex, fmt.Sprintf("%02X", b))
				dbVals = append(dbVals, fmtIDAHexMag(uint64(b)))
				if isPrintableASCII(b) {
					asciiPreview = append(asciiPreview, b)
				} else {
					asciiPreview = append(asciiPreview, '.')
				}
				step++
			}
			if step == 0 {
				step = 1
			}
			opStr := strings.Join(dbVals, ", ")
			if suffix := formatXrefSuffix(va, nil, 0); suffix != "" {
				opStr += suffix
			} else if len(asciiPreview) > 0 {
				opStr += " ; " + string(asciiPreview)
			}
			out = append(out, fmt.Sprintf("%s\t%s\tdb\t%s", pfx, strings.Join(chunkHex, " "), opStr))
			va += step
		}
	}

	if !curSeg.Executable && !hasForcedCode {
		emitDataRange(startVA, endVA, false)
	} else {
		asmRaw, dErr := DisassembleLinearRange(ctx, disasmTargetPath, startVA, endVA-startVA)
		if dErr != nil || strings.TrimSpace(asmRaw) == "" {
			emitDataRange(startVA, endVA, false)
		} else {
			var insns []idaParsedInsn
			for _, ln := range strings.Split(strings.ReplaceAll(asmRaw, "\r\n", "\n"), "\n") {
				t := strings.TrimSpace(ln)
				if t == "" || reObjdumpFuncHdr.MatchString(t) || strings.HasPrefix(t, ";") {
					continue
				}
				if pi, ok := parseRawInsnLine(t); ok {
					insns = append(insns, pi)
				}
			}

			vaSet := make(map[uint64]bool, len(insns))
			for _, in := range insns {
				vaSet[in.va] = true
			}
			localLabels := make(map[uint64]string)
			for idx := range insns {
				in := &insns[idx]
				if m := reObjdumpBranch.FindStringSubmatch(strings.TrimSpace(in.operands)); m != nil {
					if _, targetVA, pErr := ParseAddressString(m[1]); pErr == nil && vaSet[targetVA] {
						lbl := fmt.Sprintf("loc_%X", targetVA)
						in.operands = lbl
						localLabels[targetVA] = lbl
					}
				}
			}

			cursor := startVA
			for i, in := range insns {
				if in.va < startVA || in.va >= endVA {
					continue
				}
				if in.va < cursor {
					continue
				}
				if in.va > cursor {
					emitDataRange(cursor, in.va, false)
					cursor = in.va
				}
				insnLen := uint64(len(in.bytes))
				if insnLen == 0 {
					insnLen = 1
				}

				// If any byte of this instruction was explicitly Undefined (`U`) or converted to Data/Offset/String (`D`/`O`/`A`)
				isUndef := false
				hasDataOv := false
				var ovEnd uint64
				for b := uint64(0); b < insnLen; b++ {
					bva := in.va + b
					if undefBytes[bva] {
						isUndef = true
					}
					if ov, ok := dataOverrides[bva]; ok {
						hasDataOv = true
						sz := ov.size
						if sz == 0 {
							sz = 1
						}
						if bva+sz > ovEnd {
							ovEnd = bva + sz
						}
					} else if dataCovered[bva] {
						hasDataOv = true
					}
				}
				if hasDataOv {
					spanEnd := in.va + insnLen
					if ovEnd > spanEnd {
						spanEnd = ovEnd
					}
					if spanEnd > endVA {
						spanEnd = endVA
					}
					emitDataRange(in.va, spanEnd, false)
					cursor = spanEnd
					continue
				}
				if isUndef {
					emitDataRange(in.va, in.va+insnLen, true)
					cursor = in.va + insnLen
					continue
				}

				pfx := fmtIDAAddr(secName, in.va)
				if sym, hasSym := symByVA[in.va]; hasSym {
					fnName := sym.Name
					if rn, ok := renames[in.va]; ok {
						fnName = rn
					}
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s ; =============== S U B R O U T I N E =======================================", pfx))
					if sym.Signature != "" {
						out = append(out, fmt.Sprintf("%s ; %s", pfx, sym.Signature))
					}
					out = append(out, fmt.Sprintf("%s %-17s proc near", pfx, fnName))
				} else if lbl, hasLbl := localLabels[in.va]; hasLbl {
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s %s:", pfx, lbl))
				} else if rn, hasRn := renames[in.va]; hasRn {
					out = append(out, pfx)
					out = append(out, fmt.Sprintf("%s %s:", pfx, rn))
				}

				opsText := in.operands
				cmt := comments[in.va]
				isPatchedInsn := false
				for b := uint64(0); b < insnLen; b++ {
					if patchedVAs[in.va+b] {
						isPatchedInsn = true
						break
					}
				}
				if isPatchedInsn {
					if cmt == "" {
						cmt = "[PATCHED]"
					} else {
						cmt += " [PATCHED]"
					}
				}
				if cmt != "" {
					if opsText != "" {
						opsText += " ; " + cmt
					} else {
						opsText = "; " + cmt
					}
				}

				out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s", pfx, strings.Join(in.bytes, " "), in.mnemonic, opsText))
				cursor = in.va + insnLen

				primaryOp := strings.ToLower(in.mnemonic)
				if sp := strings.LastIndexByte(primaryOp, ' '); sp >= 0 {
					primaryOp = primaryOp[sp+1:]
				}
				if idaUnconditionalBreaks[primaryOp] && i < len(insns)-1 {
					out = append(out, fmt.Sprintf("%s ; ---------------------------------------------------------------------------", pfx))
				}
			}
			if cursor > endVA {
				endVA = cursor
				if endVA < curSeg.EndVA {
					n := endVA
					nextVA = &n
				} else if segIdx >= 0 && segIdx+1 < len(segments) {
					n := segments[segIdx+1].StartVA
					nextVA = &n
				} else {
					nextVA = nil
				}
			} else if cursor < endVA {
				emitDataRange(cursor, endVA, false)
			}
		}
	}

	return &LinearViewResponse{
		ArtifactID:    art.ID,
		Section:       secName,
		StartVA:       startVA,
		EndVA:         endVA,
		FocusVA:       focusVA,
		PrevVA:        prevVA,
		NextVA:        nextVA,
		HasIDB:        hasIDB,
		ActivePatches: activePatches,
		BytesRead:     blobBytesRead,
		Segments:      segments,
		Listing:       strings.Join(out, "\n"),
	}, nil
}

func normalizeDataSize(byteLen int, directive string) uint64 {
	switch strings.ToLower(strings.TrimSpace(directive)) {
	case "db", "byte":
		return 1
	case "dw", "word":
		return 2
	case "dd", "dword":
		return 4
	case "dq", "qword":
		return 8
	}
	switch byteLen {
	case 1, 2, 4, 8:
		return uint64(byteLen)
	default:
		return 1
	}
}

func dataDirectiveForSize(sz uint64) string {
	switch sz {
	case 2:
		return "dw"
	case 4:
		return "dd"
	case 8:
		return "dq"
	default:
		return "db"
	}
}

func isPrintableASCII(b byte) bool {
	return b >= 0x20 && b <= 0x7e
}
