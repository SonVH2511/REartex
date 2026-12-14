package server

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/re"
	"golang.org/x/arch/x86/x86asm"
)

// Match the existing viewer's byte and row limits. A partial or ambiguous
// decode must fall back to the regular provider, never skip bytes.
func previewListing(raw []byte, am *re.AddressMap, va, size uint64, bits int) string {
	if am == nil || am.Relocatable || size == 0 || size > 16384 || (bits != 32 && bits != 64) {
		return ""
	}
	offset, err := re.ResolveMappedFileOffset(am.Mappings, am.ZeroFills, va, size)
	if err != nil || offset > uint64(len(raw)) || size > uint64(len(raw))-offset {
		return ""
	}
	code := raw[offset : offset+size]
	var out strings.Builder
	for line := 0; len(code) > 0; line++ {
		if line == 450 {
			fmt.Fprintf(&out, "; ... truncated at 450 instructions (range size %d bytes)", size)
			break
		}
		inst, err := x86asm.Decode(code, bits)
		if err != nil || inst.Op == 0 || inst.Len <= 0 || inst.Len > len(code) {
			return ""
		}
		fmt.Fprintf(&out, "%x:\t% x\t%s\n", va, code[:inst.Len], x86asm.IntelSyntax(inst, va, nil))
		code = code[inst.Len:]
		va += uint64(inst.Len)
	}
	return out.String()
}
