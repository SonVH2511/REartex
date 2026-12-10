package re

import (
	"strings"
	"testing"
)

func TestFormatIDADisasmListing(t *testing.T) {
	va := uint64(0x5cba30)
	sym := &Symbol{
		Kind:      "function",
		Name:      "main",
		Section:   ".text",
		VA:        &va,
		Size:      0x400,
		Signature: "__int64 __fastcall(int, char **, char **)",
		Pseudocode: `__int64 __fastcall main(int a1, char **a2, char **a3)
{
  unsigned __int64 v3; // rcx
  char v28; // [rsp+Fh] [rbp-E9h] BYREF
  size_t stacksize; // [rsp+10h] [rbp-E8h] BYREF
  __int64 v33; // [rsp+28h] [rbp-D0h]
  struct sigaction fds; // [rsp+30h] [rbp-C8h] BYREF

  v33 = a1;
  return 0;
}`,
		Disasm: `  5cba30:	55	push rbp
  5cba3a:	48 81 ec c8 00 00 00	sub rsp, 0C8h
  5cba4d:	75 33	jnz short loc_5CBA82
  5cba60:	48 83 f8 ff	cmp rax, 0FFFFFFFFFFFFFFFFh
  5cba77:	75 e7	jnz short loc_5CBA60
  5cba82:	48 89 44 24 28	mov [rsp+0F8h+var_D0], rax
  5cba87:	48 89 44 24 b8	mov dword ptr [rsp+0F8h+var_48], eax
  5cba8f:	c3	retn`,
	}

	out := FormatIDADisasmListing(sym)
	for _, want := range []string{
		"; =============== S U B R O U T I N E =======================================",
		"; Attributes: bp-based frame",
		"; __int64 __fastcall main(int a1, char **a2, char **a3)",
		"main              proc near",
		"var_E9            = byte ptr -0E9h",
		"stacksize         = qword ptr -0E8h",
		"var_D0            = qword ptr -0D0h",
		"fds               = sigaction ptr -0C8h",
		"var_48            = dword ptr -48h",
		"loc_5CBA60:",
		"CODE XREF: main+47↑j",
		"loc_5CBA82:",
		"CODE XREF: main+1D↓j",
		".text:005CBA3A\t48 81 EC C8 00 00 00\tsub\trsp, 0C8h",
		"main              endp",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in formatted IDA listing:\n%s", want, out)
		}
	}
}
