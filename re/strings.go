package re

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

// ExtractedString represents one printable string recovered from raw artifact bytes
// along with its exact FileOffset and optional mapped VA/RVA/Section.
type ExtractedString struct {
	Value      string  `json:"value"`
	Encoding   string  `json:"encoding"` // "ascii" | "utf16le"
	FileOffset uint64  `json:"file_offset"`
	Length     int     `json:"byte_length"`
	VA         *uint64 `json:"va,omitempty"`
	RVA        *uint64 `json:"rva,omitempty"`
	Section    string  `json:"section,omitempty"`
}

// StringSearchOptions bounds static string extraction and filtering.
type StringSearchOptions struct {
	MinLen   int    `json:"min_len"`
	MaxItems int    `json:"max_items"`
	Query    string `json:"query,omitempty"` // case-insensitive substring or regex when IsRegex=true
	IsRegex  bool   `json:"is_regex,omitempty"`
	UTF16LE  bool   `json:"utf16le"`
}

// SearchStrings scans data for printable ASCII and optional UTF-16LE strings,
// resolving VA/RVA/section via am when provided.
func SearchStrings(data []byte, am *AddressMap, opts StringSearchOptions) ([]ExtractedString, bool, error) {
	if opts.MinLen < 3 {
		opts.MinLen = 4
	}
	if opts.MaxItems <= 0 {
		opts.MaxItems = 200
	}
	if opts.MaxItems > 2000 {
		opts.MaxItems = 2000
	}

	var (
		reFilter *regexp.Regexp
		qLower   = strings.ToLower(strings.TrimSpace(opts.Query))
		err      error
	)
	if opts.IsRegex && qLower != "" {
		reFilter, err = regexp.Compile("(?i)" + strings.TrimSpace(opts.Query))
		if err != nil {
			return nil, false, fmt.Errorf("invalid string regex: %w", err)
		}
	}
	const maxPreviewChars = 1024
	const maxRunScanChars = 65536

	// Match against the FULL run first, then bound the preview window around the matched token
	// so long strings (>1024 bytes) never suffer false negatives when a query token appears later.
	matchAndPreview := func(fullVal string) (string, bool) {
		if qLower == "" {
			if len(fullVal) <= maxPreviewChars {
				return fullVal, true
			}
			return fullVal[:maxPreviewChars], true
		}
		matchStart := -1
		if reFilter != nil {
			loc := reFilter.FindStringIndex(fullVal)
			if loc == nil {
				return "", false
			}
			matchStart = loc[0]
		} else {
			idx := strings.Index(strings.ToLower(fullVal), qLower)
			if idx < 0 {
				return "", false
			}
			matchStart = idx
		}
		if len(fullVal) <= maxPreviewChars {
			return fullVal, true
		}
		winStart := 0
		if matchStart > maxPreviewChars/2 {
			winStart = matchStart - maxPreviewChars/4
		}
		winEnd := min(len(fullVal), winStart+maxPreviewChars)
		if winEnd-winStart < maxPreviewChars && winEnd == len(fullVal) {
			winStart = max(0, winEnd-maxPreviewChars)
		}
		return fullVal[winStart:winEnd], true
	}

	var (
		out       []ExtractedString
		truncated bool
	)
	emit := func(fullVal, enc string, off uint64, byteLen int) bool {
		preview, ok := matchAndPreview(fullVal)
		if !ok {
			return true
		}
		if len(out) >= opts.MaxItems {
			truncated = true
			return false
		}
		es := ExtractedString{
			Value:      preview,
			Encoding:   enc,
			FileOffset: off,
			Length:     byteLen,
		}
		if am != nil {
			if tr, err := am.Translate(AddrFileOffset, off, 1); err == nil {
				es.VA = tr.VA
				es.RVA = tr.RVA
				es.Section = tr.Section
			}
		}
		out = append(out, es)
		return true
	}

	// 1. Printable ASCII scan (evaluates full run up to 64 KiB before preview slicing)
	start := -1
	for i := 0; i <= len(data); i++ {
		isPrint := i < len(data) && ((data[i] >= 0x20 && data[i] <= 0x7e) || data[i] == '\t')
		if isPrint {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			ln := i - start
			if ln >= opts.MinLen {
				fullVal := string(data[start:min(i, start+maxRunScanChars)])
				if !emit(fullVal, "ascii", uint64(start), ln) {
					return out, truncated, nil
				}
			}
			start = -1
		}
	}

	// 2. Optional UTF-16LE scan (scans BOTH even & odd byte alignments and flushes cleanly at EOF)
	if opts.UTF16LE && !truncated {
		var u16 []uint16
		preU16Len := len(out)
		for parity := 0; parity <= 1 && !truncated; parity++ {
			uStart := -1
			u16 = u16[:0]
			for i := parity; ; i += 2 {
				okChar := false
				var ch uint16
				if i+1 < len(data) {
					ch = binary.LittleEndian.Uint16(data[i : i+2])
					okChar = (ch >= 0x20 && ch <= 0x7e) || ch == '\t'
				}
				if okChar {
					if uStart < 0 {
						uStart = i
						u16 = u16[:0]
					}
					if len(u16) < maxRunScanChars {
						u16 = append(u16, ch)
					}
					continue
				}
				if uStart >= 0 {
					if len(u16) >= opts.MinLen {
						fullVal := string(utf16.Decode(u16))
						if !emit(fullVal, "utf16le", uint64(uStart), i-uStart) {
							break
						}
					}
					uStart = -1
					u16 = u16[:0]
				}
				if i+1 >= len(data) {
					break
				}
			}
		}
		// Keep UTF-16LE entries sorted deterministically by FileOffset across parities
		if len(out) > preU16Len {
			sort.SliceStable(out[preU16Len:], func(i, j int) bool {
				return out[preU16Len+i].FileOffset < out[preU16Len+j].FileOffset
			})
		}
	}

	return out, truncated, nil
}

// ByteSliceView holds a bounded read-only byte slice from an artifact with its
// resolved coordinates and canonical hex+ASCII dump.
type ByteSliceView struct {
	Coordinates TranslatedCoords `json:"coordinates"`
	Length      int              `json:"length"`
	Hex         string           `json:"hex"`
	HexDump     string           `json:"hexdump"`
}

// ReadBytesAt resolves kind+addr to a raw file offset via am (when non-nil) and
// returns a bounded read-only slice (at most 4096 bytes per call).
func ReadBytesAt(data []byte, am *AddressMap, kind AddressKind, addr uint64, length int) (*ByteSliceView, error) {
	if length <= 0 {
		length = 64
	}
	if length > 4096 {
		length = 4096
	}

	var (
		coords TranslatedCoords
		err    error
	)
	if am != nil {
		coords, err = am.Translate(kind, addr, uint64(length))
		if err != nil {
			// If exact span crosses end-of-file when reading near EOF, clamp to available bytes for file_offset.
			if kind != AddrFileOffset || addr >= uint64(len(data)) {
				return nil, err
			}
			length = min(length, len(data)-int(addr))
			coords, err = am.Translate(kind, addr, uint64(length))
			if err != nil {
				return nil, err
			}
		}
	} else {
		if kind != AddrFileOffset {
			return nil, errors.New("only file_offset is available when the artifact has no virtual address map")
		}
		if addr >= uint64(len(data)) {
			return nil, fmt.Errorf("file offset 0x%x out of range (size 0x%x)", addr, len(data))
		}
		fo := addr
		coords.FileOffset = &fo
	}

	if coords.FileOffset == nil {
		return nil, errors.New("resolved location has no backing file offset")
	}
	fo := *coords.FileOffset
	if fo >= uint64(len(data)) {
		return nil, fmt.Errorf("file offset 0x%x out of bounds", fo)
	}
	end := min(int(fo)+length, len(data))
	slice := data[int(fo):end]

	var baseAddr uint64 = fo
	if coords.VA != nil {
		baseAddr = *coords.VA
	}
	return &ByteSliceView{
		Coordinates: coords,
		Length:      len(slice),
		Hex:         hex.EncodeToString(slice),
		HexDump:     FormatHexDump(slice, baseAddr),
	}, nil
}

// FormatHexDump formats data in classic 16-byte hex + printable ASCII rows.
func FormatHexDump(data []byte, startAddr uint64) string {
	var b strings.Builder
	for off := 0; off < len(data); off += 16 {
		row := data[off:min(off+16, len(data))]
		fmt.Fprintf(&b, "%08x  ", startAddr+uint64(off))
		for i := 0; i < 16; i++ {
			if i == 8 {
				b.WriteByte(' ')
			}
			if i < len(row) {
				fmt.Fprintf(&b, "%02x ", row[i])
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString(" |")
		for _, c := range row {
			if c >= 0x20 && c <= 0x7e {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}
