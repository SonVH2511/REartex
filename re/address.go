// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/domain/virtualFileMapping.ts, src/domain/native/peAddressSpace.ts,
// src/domain/pe/peSectionRvaIndex.ts.

package re

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// MappingErrorReason categorizes why an address translation was refused.
type MappingErrorReason string

const (
	MappingInvalidSize MappingErrorReason = "invalid-size"
	MappingUnmapped    MappingErrorReason = "unmapped"
	MappingAmbiguous   MappingErrorReason = "ambiguous"
	MappingUnsupported MappingErrorReason = "unsupported-coordinate"
)

// MappingError reports why a VA/RVA/file-offset translation cannot be resolved
// unambiguously, including whether an unmapped virtual range overlaps BSS zero-fill.
type MappingError struct {
	Reason           MappingErrorReason `json:"reason"`
	Message          string             `json:"message"`
	OverlapsZeroFill bool               `json:"overlaps_zero_fill,omitempty"`
}

func (e *MappingError) Error() string {
	if e.OverlapsZeroFill {
		return fmt.Sprintf("%s: %s (overlaps zero-initialized BSS mapping)", e.Reason, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Reason, e.Message)
}

// FileMapping represents one file-backed virtual memory span.
type FileMapping struct {
	Name       string `json:"name,omitempty"`
	VA         uint64 `json:"va"`
	FileOffset uint64 `json:"file_offset"`
	Size       uint64 `json:"size"`
}

// ZeroFillMapping represents declared zero-initialized memory (e.g., BSS where
// VirtualSize > RawSize or p_memsz > p_filesz) with no backing file bytes.
type ZeroFillMapping struct {
	Name string `json:"name,omitempty"`
	VA   uint64 `json:"va"`
	Size uint64 `json:"size"`
}

// AddressMap translates between VA, RVA, and FileOffset for a parsed binary image.
type AddressMap struct {
	HasImageBase bool              `json:"has_image_base"`
	ImageBase    uint64            `json:"image_base,omitempty"`
	Relocatable  bool              `json:"relocatable,omitempty"` // true for ELF ET_REL (.o / .ko) where VAs are section-relative
	FileSize     uint64            `json:"file_size"`
	Mappings     []FileMapping     `json:"mappings"`
	ZeroFills    []ZeroFillMapping `json:"zero_fills,omitempty"`
}

// TranslatedCoords gives all resolvable coordinate forms for a single location.
type TranslatedCoords struct {
	VA               *uint64 `json:"va,omitempty"`
	RVA              *uint64 `json:"rva,omitempty"`
	FileOffset       *uint64 `json:"file_offset,omitempty"`
	Section          string  `json:"section,omitempty"`
	OverlapsZeroFill bool    `json:"overlaps_zero_fill,omitempty"`
	RelocatableNote  string  `json:"relocatable_note,omitempty"`
}

func spansOverlap(aStart, aSize, bStart, bSize uint64) bool {
	if aSize == 0 || bSize == 0 {
		return false
	}
	aEnd := aStart + aSize
	bEnd := bStart + bSize
	if aEnd < aStart || bEnd < bStart { // uint64 overflow guard
		return false
	}
	return aStart < bEnd && bStart < aEnd
}

// ResolveMappedFileOffset resolves a contiguous virtual span [va, va+size) to
// a single contiguous file offset, refusing unmapped gaps, BSS zero-fill
// overlaps, and ambiguous overlapping file mappings.
func ResolveMappedFileOffset(mappings []FileMapping, zeroFills []ZeroFillMapping, va uint64, size uint64) (uint64, error) {
	end := va + size
	if end < va {
		return 0, &MappingError{Reason: MappingInvalidSize, Message: "virtual address span overflows uint64"}
	}
	overlapsBSS := func() bool {
		checkSize := size
		if checkSize == 0 {
			checkSize = 1
		}
		for _, z := range zeroFills {
			if spansOverlap(va, checkSize, z.VA, z.Size) {
				return true
			}
		}
		return false
	}

	type span struct{ start, end uint64 }
	var (
		haveOrigin    bool
		origin        uint64
		whollyCovered = size == 0
		covered       []span
	)

	for _, m := range mappings {
		if m.Size == 0 {
			continue
		}
		mEnd := m.VA + m.Size
		if mEnd < m.VA {
			continue
		}
		if size == 0 {
			if va < m.VA || va >= mEnd {
				continue
			}
		} else {
			start := max(va, m.VA)
			ovEnd := min(end, mEnd)
			if start >= ovEnd {
				continue
			}
			if start == va && ovEnd == end {
				whollyCovered = true
			} else if !whollyCovered {
				covered = append(covered, span{start: start, end: ovEnd})
			}
		}

		// Candidate file offset if the entire request began in or continued linearly into m.
		var candidate uint64
		if va >= m.VA {
			candidate = m.FileOffset + (va - m.VA)
		} else {
			delta := m.VA - va
			if m.FileOffset < delta {
				return 0, &MappingError{Reason: MappingAmbiguous, Message: "virtual span precedes file offset zero"}
			}
			candidate = m.FileOffset - delta
		}
		if haveOrigin && origin != candidate {
			return 0, &MappingError{Reason: MappingAmbiguous, Message: "virtual span maps to ambiguous or non-contiguous file offsets"}
		}
		haveOrigin = true
		origin = candidate
	}

	if !haveOrigin {
		return 0, &MappingError{
			Reason:           MappingUnmapped,
			Message:          fmt.Sprintf("virtual address 0x%x is not backed by file bytes", va),
			OverlapsZeroFill: overlapsBSS(),
		}
	}

	if !whollyCovered {
		sort.Slice(covered, func(i, j int) bool { return covered[i].start < covered[j].start })
		cursor := va
		for _, s := range covered {
			if s.start > cursor {
				return 0, &MappingError{
					Reason:           MappingUnmapped,
					Message:          fmt.Sprintf("virtual span 0x%x..0x%x has an unmapped gap at 0x%x", va, end, cursor),
					OverlapsZeroFill: overlapsBSS(),
				}
			}
			if s.end > cursor {
				cursor = s.end
			}
		}
		if cursor < end {
			return 0, &MappingError{
				Reason:           MappingUnmapped,
				Message:          fmt.Sprintf("virtual span 0x%x..0x%x extends past mapped bytes at 0x%x", va, end, cursor),
				OverlapsZeroFill: overlapsBSS(),
			}
		}
	}

	if overlapsBSS() {
		return 0, &MappingError{
			Reason:           MappingAmbiguous,
			Message:          fmt.Sprintf("virtual span at 0x%x overlaps both file bytes and zero-fill BSS", va),
			OverlapsZeroFill: true,
		}
	}
	return origin, nil
}

// ResolveFileOffsetToVA maps a raw file offset to its loaded VA, refusing
// ambiguous multi-segment overlaps.
func (am *AddressMap) ResolveFileOffsetToVA(fileOffset uint64) (va uint64, section string, err error) {
	if fileOffset >= am.FileSize && am.FileSize > 0 {
		return 0, "", &MappingError{
			Reason:  MappingUnmapped,
			Message: fmt.Sprintf("file offset 0x%x exceeds file size 0x%x", fileOffset, am.FileSize),
		}
	}
	var (
		found bool
		outVA uint64
		outNm string
	)
	for _, m := range am.Mappings {
		if m.Size == 0 {
			continue
		}
		if fileOffset >= m.FileOffset && fileOffset < m.FileOffset+m.Size {
			cand := m.VA + (fileOffset - m.FileOffset)
			if found && cand != outVA {
				return 0, "", &MappingError{
					Reason:  MappingAmbiguous,
					Message: fmt.Sprintf("file offset 0x%x maps to multiple virtual addresses (0x%x and 0x%x)", fileOffset, outVA, cand),
				}
			}
			found = true
			outVA = cand
			if outNm == "" && m.Name != "" {
				outNm = m.Name
			}
		}
	}
	if !found {
		return 0, "", &MappingError{
			Reason:  MappingUnmapped,
			Message: fmt.Sprintf("file offset 0x%x is outside loaded virtual segments (overlay or header)", fileOffset),
		}
	}
	return outVA, outNm, nil
}

// SectionForVA returns the first named mapping or zero-fill containing va.
func (am *AddressMap) SectionForVA(va uint64) string {
	for _, m := range am.Mappings {
		if m.Name != "" && va >= m.VA && va < m.VA+m.Size {
			return m.Name
		}
	}
	for _, z := range am.ZeroFills {
		if z.Name != "" && va >= z.VA && va < z.VA+z.Size {
			return z.Name
		}
	}
	return ""
}

// Translate converts a single coordinate (VA, RVA, or FileOffset) into all
// valid representations for this image, preserving strict distinction between
// VA, RVA, and FileOffset.
func (am *AddressMap) Translate(kind AddressKind, value uint64, spanSize uint64) (TranslatedCoords, error) {
	var out TranslatedCoords
	if am.Relocatable {
		out.RelocatableNote = "ELF ET_REL relocatable object: virtual coordinates are section-relative, not final linked VAs"
	}

	switch kind {
	case AddrFileOffset:
		if am.FileSize > 0 && (value >= am.FileSize || value+spanSize > am.FileSize) {
			return out, &MappingError{
				Reason:  MappingUnmapped,
				Message: fmt.Sprintf("file offset 0x%x (size %d) exceeds artifact size 0x%x", value, spanSize, am.FileSize),
			}
		}
		fo := value
		out.FileOffset = &fo
		if va, sec, err := am.ResolveFileOffsetToVA(value); err == nil {
			out.VA = &va
			out.Section = sec
			if am.HasImageBase && va >= am.ImageBase {
				rva := va - am.ImageBase
				out.RVA = &rva
			}
		}
		return out, nil

	case AddrRVA:
		if !am.HasImageBase {
			return out, &MappingError{
				Reason:  MappingUnsupported,
				Message: "RVA translation requires an image with a defined ImageBase (e.g. PE or PIE base)",
			}
		}
		rva := value
		va := am.ImageBase + rva
		if va < am.ImageBase {
			return out, &MappingError{Reason: MappingInvalidSize, Message: "ImageBase + RVA overflows uint64"}
		}
		out.RVA = &rva
		out.VA = &va
		out.Section = am.SectionForVA(va)
		fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, spanSize)
		if err != nil {
			var me *MappingError
			if errors.As(err, &me) {
				out.OverlapsZeroFill = me.OverlapsZeroFill
			}
			return out, err
		}
		out.FileOffset = &fo
		return out, nil

	case AddrVA:
		va := value
		out.VA = &va
		out.Section = am.SectionForVA(va)
		if am.HasImageBase && va >= am.ImageBase {
			rva := va - am.ImageBase
			out.RVA = &rva
		}
		fo, err := ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, spanSize)
		if err != nil {
			var me *MappingError
			if errors.As(err, &me) {
				out.OverlapsZeroFill = me.OverlapsZeroFill
			}
			return out, err
		}
		out.FileOffset = &fo
		return out, nil

	default:
		return out, &MappingError{
			Reason:  MappingUnsupported,
			Message: fmt.Sprintf("unknown address_kind %q (expected va, rva, or file_offset)", kind),
		}
	}
}

// ParseAddressString parses hexadecimal ("0x401000", "ram:0x401000") or decimal
// coordinate strings into a uint64 value and optional address-space prefix.
func ParseAddressString(raw string) (space string, addr uint64, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("address is empty")
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		space = s[:idx]
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, perr := strconv.ParseUint(s[2:], 16, 64)
		if perr != nil {
			return "", 0, fmt.Errorf("invalid hex address %q: %w", raw, perr)
		}
		return space, v, nil
	}
	v, perr := strconv.ParseUint(s, 10, 64)
	if perr != nil {
		// Also accept bare hex when it contains hex digits a-f.
		if hv, herr := strconv.ParseUint(s, 16, 64); herr == nil {
			return space, hv, nil
		}
		return "", 0, fmt.Errorf("invalid address %q: %w", raw, perr)
	}
	return space, v, nil
}
