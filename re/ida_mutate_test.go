package re

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIDAMutateHelpersAndLinearView(t *testing.T) {
	raw, norm, err := ParseHexByteString("0x90, 0x90, 74 33")
	if err != nil {
		t.Fatalf("ParseHexByteString: %v", err)
	}
	if norm != "90 90 74 33" || len(raw) != 4 || raw[0] != 0x90 || raw[2] != 0x74 {
		t.Fatalf("unexpected parse result: %q %x", norm, raw)
	}

	blob := []byte{0x7f, 'E', 'L', 'F', 0x55, 0x48, 0x89, 0xe5, 'N', 'e', 'o', 'n', 'O', 'u', 't', 0x00}
	secVA := uint64(0x400000)
	am := &AddressMap{
		FileSize: uint64(len(blob)),
		Mappings: []FileMapping{{
			Name:       ".rodata",
			FileOffset: 0,
			VA:         secVA,
			Size:       uint64(len(blob)),
		}},
	}
	ops := []IDBOp{
		{ID: 1, OpKind: "patch_bytes", VA: 0x400004, PatchedBytes: "90 90"},
		{ID: 2, OpKind: "undefine", VA: 0x400000, ByteLen: 2},
		{ID: 3, OpKind: "rename_lvar", VA: 0x400004, TargetName: "v3", NewValue: "flag_len"},
	}

	patched, n, err := BuildPatchedBinary(blob, am, ops)
	if err != nil || n != 1 {
		t.Fatalf("BuildPatchedBinary: err=%v n=%d", err, n)
	}
	if patched[4] != 0x90 || patched[5] != 0x90 || blob[4] != 0x55 {
		t.Fatalf("patched bytes wrong or original mutated: patched=%x orig=%x", patched[4:6], blob[4:6])
	}

	py := GenerateIDAPythonSyncScript("neon_outrun", ops, nil)
	for _, want := range []string{"ida_bytes.patch_bytes(0x400004", "ida_hexrays.rename_lvar(0x400004", "ida_bytes.del_items(0x400000"} {
		if !strings.Contains(py, want) {
			t.Fatalf("IDAPython script missing %q:\n%s", want, py)
		}
	}

	art := &Artifact{
		ID: 1,
		Metadata: ArtifactMetadata{
			Sections: []SectionInfo{{
				Name:        ".rodata",
				Permissions: "r--",
				VA:          &secVA,
				FileOffset:  0,
				RawSize:     uint64(len(blob)),
				VirtualSize: uint64(len(blob)),
			}},
		},
	}
	lin, err := BuildLinearView(context.Background(), art, am, blob, "", secVA, 16, 0, nil, ops, true)
	if err != nil {
		t.Fatalf("BuildLinearView: %v", err)
	}
	if !strings.Contains(lin.Listing, ".rodata:00400000\t7F\tdb\t7Fh") {
		t.Fatalf("expected single-byte db for undefined range, got:\n%s", lin.Listing)
	}
	if !strings.Contains(lin.Listing, "'NeonOut', 0") {
		t.Fatalf("expected ASCII string detection in .rodata linear view, got:\n%s", lin.Listing)
	}
}

func TestLinearViewDataTypeOpsAndOffsetResolution(t *testing.T) {
	// 16-byte .data section holding an 8-byte pointer to 0x401234 followed by an 8-byte scalar/string
	blob := []byte{
		0x34, 0x12, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x600000 -> little-endian 0x401234
		'F', 'L', 'A', 'G', 0x00, 0x11, 0x22, 0x33,     // 0x600008 -> "FLAG\0" + 3 bytes
	}
	textVA := uint64(0x401000)
	dataVA := uint64(0x600000)
	am := &AddressMap{
		FileSize: uint64(len(blob)),
		Mappings: []FileMapping{{
			Name:       ".data",
			FileOffset: 0,
			VA:         dataVA,
			Size:       uint64(len(blob)),
		}},
	}
	art := &Artifact{
		ID:         7,
		Bits:       64,
		Endianness: "little",
		Metadata: ArtifactMetadata{
			Sections: []SectionInfo{
				{Name: ".text", Permissions: "r-x", VA: &textVA, VirtualSize: 0x1000},
				{Name: ".data", Permissions: "rw-", VA: &dataVA, FileOffset: 0, RawSize: 16, VirtualSize: 16},
			},
		},
	}

	// 1) make_data dd (4 bytes) + make_string at 0x600008
	ops := []IDBOp{
		{ID: 1, OpKind: "make_data", VA: 0x600000, ByteLen: 4, NewValue: "dd"},
		{ID: 2, OpKind: "make_string", VA: 0x600008, NewValue: "ascii"},
	}
	lin, err := BuildLinearViewWithExtras(context.Background(), art, am, blob, "", dataVA, 16, 0, nil, ops, false, LinearViewExtras{
		SymbolNames: map[uint64]string{0x401234: "check_flag"},
	})
	if err != nil {
		t.Fatalf("BuildLinearViewWithExtras(make_data): %v", err)
	}
	if !strings.Contains(lin.Listing, "\tdd\t401234h") {
		t.Fatalf("expected dd 401234h after make_data dd, got:\n%s", lin.Listing)
	}
	if !strings.Contains(lin.Listing, "\tasc_600008\tdb\t'FLAG', 0") {
		t.Fatalf("expected named ASCII string after make_string, got:\n%s", lin.Listing)
	}

	// 2) make_offset at 0x600000 resolves to `off_600000 dq offset check_flag` + incoming DATA XREF!
	callerVA := uint64(0x401050)
	targetVA := uint64(0x600000)
	opsOffset := append(ops, IDBOp{ID: 3, OpKind: "make_offset", VA: 0x600000, ByteLen: 8, NewValue: "offset"})
	linOff, err := BuildLinearViewWithExtras(context.Background(), art, am, blob, "", dataVA, 16, 0, nil, opsOffset, false, LinearViewExtras{
		SymbolNames: map[uint64]string{0x401234: "check_flag"},
		IncomingXrefs: []Xref{{
			FromVA:     &callerVA,
			FromSymbol: "main",
			ToVA:       &targetVA,
			Kind:       "data_read",
		}},
	})
	if err != nil {
		t.Fatalf("BuildLinearViewWithExtras(make_offset): %v", err)
	}
	if !strings.Contains(linOff.Listing, "\toff_600000\tdq\toffset check_flag ; DATA XREF: main↑r") {
		t.Fatalf("expected `off_600000\\tdq\\toffset check_flag ; DATA XREF: main↑r`, got:\n%s", linOff.Listing)
	}

	// 3) Toggle offset off -> scalar dq
	opsScalar := append(opsOffset, IDBOp{ID: 4, OpKind: "make_offset", VA: 0x600000, ByteLen: 8, NewValue: "scalar"})
	linScalar, err := BuildLinearViewWithExtras(context.Background(), art, am, blob, "", dataVA, 16, 0, nil, opsScalar, false, LinearViewExtras{})
	if err != nil {
		t.Fatalf("BuildLinearViewWithExtras(scalar): %v", err)
	}
	if !strings.Contains(linScalar.Listing, "\tdq\t401234h") {
		t.Fatalf("expected scalar dq 401234h after toggling offset off, got:\n%s", linScalar.Listing)
	}

	// 4) IDAPython export includes create_dword / op_plain_offset / create_strlit
	py := GenerateIDAPythonSyncScript("sample", opsOffset, nil)
	for _, want := range []string{"ida_bytes.create_dword(0x600000, 4)", "ida_offset.op_plain_offset(0x600000, 0, 0)", "ida_bytes.create_strlit(0x600008"} {
		if !strings.Contains(py, want) {
			t.Fatalf("IDAPython sync script missing %q:\n%s", want, py)
		}
	}
}

func TestTaskScopedIDBSnapshotIsolation(t *testing.T) {
	root := t.TempDir()
	sha := strings.Repeat("a", 64)
	blobPath := filepath.Join(root, "blobs", sha[:2], sha+".bin")
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte("sample-binary-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseDir, baseI64, taskADir, taskAI64, err := resolveTaskIDBCachePaths(blobPath, 101)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, taskBI64, err := resolveTaskIDBCachePaths(blobPath, 102)
	if err != nil {
		t.Fatal(err)
	}
	if taskAI64 == baseI64 || taskAI64 == taskBI64 {
		t.Fatalf("task overlays collided: base=%s A=%s B=%s", baseI64, taskAI64, taskBI64)
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseI64, []byte("BASE_I64_CLEAN"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate Task A copy-on-write mutation while Task B stays untouched
	if err := os.MkdirAll(taskADir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taskAI64, []byte("TASK_A_MUTATED_I64"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotA, err := CopyIDBSnapshotForTask(blobPath, 101)
	if err != nil || string(gotA) != "TASK_A_MUTATED_I64" {
		t.Fatalf("Task A snapshot: got=%q err=%v", gotA, err)
	}
	gotB, err := CopyIDBSnapshotForTask(blobPath, 102)
	if err != nil || string(gotB) != "BASE_I64_CLEAN" {
		t.Fatalf("Task B snapshot leaked Task A mutations: got=%q err=%v", gotB, err)
	}
}

func TestBuildPatchedBinaryDetailed_StackedAndSkipped(t *testing.T) {
	raw := []byte{0x10, 0x11, 0x12, 0x13}
	am := &AddressMap{
		FileSize: 4,
		Mappings: []FileMapping{{
			Name:       ".text",
			FileOffset: 0,
			VA:         0x401000,
			Size:       4,
		}},
	}
	// Stacked 0x10 -> 0x20 -> 0x30, then revert last op => effective byte MUST be 0x20!
	ops := []IDBOp{
		{ID: 1, OpKind: "patch_bytes", VA: 0x401000, PatchedBytes: "20"},
		{ID: 2, OpKind: "patch_bytes", VA: 0x401000, PatchedBytes: "30", Reverted: true},
	}
	patched, applied, skipped, err := BuildPatchedBinaryDetailed(raw, am, ops)
	if err != nil || applied != 1 || len(skipped) != 0 || patched[0] != 0x20 {
		t.Fatalf("stacked undo failed: applied=%d skipped=%+v byte0=0x%02x err=%v", applied, skipped, patched[0], err)
	}

	// Ledger with 2 active patches where 1 VA is outside file-backed segment -> skipped reports exact op ID & reason
	opsWithUnmapped := []IDBOp{
		{ID: 10, OpKind: "patch_bytes", VA: 0x401001, PatchedBytes: "90"},
		{ID: 11, OpKind: "patch_bytes", VA: 0x500000, PatchedBytes: "CC"},
	}
	patched2, applied2, skipped2, err := BuildPatchedBinaryDetailed(raw, am, opsWithUnmapped)
	if err != nil || applied2 != 1 || len(skipped2) != 1 || skipped2[0].OpID != 11 || patched2[1] != 0x90 {
		t.Fatalf("unmapped patch tracking failed: applied=%d skipped=%+v byte1=0x%02x err=%v", applied2, skipped2, patched2[1], err)
	}
}

func TestSearchStrings_LongASCIIAndOddEOFUTF16LE(t *testing.T) {
	// 1. ASCII token past byte 1024
	longASCII := append(bytes.Repeat([]byte("A"), 1200), []byte("NEEDLE_AFTER_1024")...)
	res, _, err := SearchStrings(longASCII, nil, StringSearchOptions{MinLen: 4, Query: "NEEDLE_AFTER_1024", UTF16LE: false})
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Value, "NEEDLE_AFTER_1024") {
		t.Fatalf("long ASCII after 1024 missed: res=%+v err=%v", res, err)
	}

	// 2. UTF-16LE pairs at offset 0 (even) & offset 1 (odd), both with terminator and at exact EOF
	encodeU16 := func(s string) []byte {
		b := make([]byte, len(s)*2)
		for i := 0; i < len(s); i++ {
			b[2*i] = s[i]
		}
		return b
	}
	cases := []struct {
		name   string
		data   []byte
		wantOf uint64
	}{
		{"even_with_nul", append(encodeU16("FLARE_U16"), 0, 0), 0},
		{"even_at_eof", encodeU16("FLARE_U16"), 0},
		{"odd_with_nul", append(append([]byte{0xFF}, encodeU16("FLARE_U16")...), 0, 0), 1},
		{"odd_at_eof", append([]byte{0xFF}, encodeU16("FLARE_U16")...), 1},
	}
	for _, tc := range cases {
		got, _, err := SearchStrings(tc.data, nil, StringSearchOptions{MinLen: 4, Query: "FLARE_U16", UTF16LE: true})
		if err != nil || len(got) == 0 || got[0].Encoding != "utf16le" || got[0].FileOffset != tc.wantOf {
			t.Fatalf("%s failed: got=%+v err=%v", tc.name, got, err)
		}
	}
}

func TestBlobStoreVerifyOnceAndStreamingLinearView(t *testing.T) {
	bs := NewBlobStore(t.TempDir())
	payload := bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 16384) // 64 KiB
	payload[0x1000] = 0x10
	payload[0x1001] = 0x20
	sha, sz, err := bs.Put(bytes.NewReader(payload))
	if err != nil || sz != int64(len(payload)) {
		t.Fatalf("Put failed: sha=%s sz=%d err=%v", sha, sz, err)
	}
	// 1. Cold range read verifies once (diskRead = full 64 KiB + 16 B)
	got1, _, readCold, err := bs.ReadRange(sha, 0x1000, 16)
	if err != nil || len(got1) != 16 || got1[0] != 0x10 || readCold < sz {
		t.Fatalf("cold ReadRange failed: len=%d b0=0x%02x readCold=%d err=%v", len(got1), got1[0], readCold, err)
	}
	// 2. Warm range read skips full re-hash (diskRead == 16 bytes!)
	got2, _, readWarm, err := bs.ReadRange(sha, 0x1000, 16)
	if err != nil || !bytes.Equal(got1, got2) || readWarm != 16 {
		t.Fatalf("warm ReadRange read too many bytes: readWarm=%d want 16 err=%v", readWarm, err)
	}
	// 3. Streaming BuildLinearViewWithExtras (raw == nil) reads bounded window & applies data patch in memory!
	bp, _, verWarm, err := bs.VerifyOnce(sha)
	if err != nil || verWarm != 0 {
		t.Fatalf("warm VerifyOnce failed: verWarm=%d err=%v", verWarm, err)
	}
	secVA := uint64(0x600000)
	am := &AddressMap{
		FileSize: uint64(len(payload)),
		Mappings: []FileMapping{{Name: ".rdata", FileOffset: 0, VA: secVA, Size: uint64(len(payload))}},
	}
	art := &Artifact{
		ID: 1, SHA256: sha, Bits: 64, Endianness: "little",
		Metadata: ArtifactMetadata{Sections: []SectionInfo{{Name: ".rdata", VA: &secVA, VirtualSize: uint64(len(payload)), Permissions: "r--"}}},
	}
	ops := []IDBOp{{ID: 1, OpKind: "patch_bytes", VA: secVA + 0x1000, PatchedBytes: "99"}}
	lin, err := BuildLinearViewWithExtras(context.Background(), art, am, nil, bp, secVA+0x1000, 0x100, 0, nil, ops, false, LinearViewExtras{})
	if err != nil {
		t.Fatalf("streaming BuildLinearViewWithExtras failed: %v", err)
	}
	if lin.BytesRead <= 0 || lin.BytesRead > 4096 {
		t.Fatalf("expected bounded streaming bytes_read <= 4096, got %d (full blob=%d)", lin.BytesRead, len(payload))
	}
	if !strings.Contains(lin.Listing, "99") || !strings.Contains(lin.Listing, "[PATCHED]") {
		t.Fatalf("streaming linear view missed in-memory patch overlay:\n%s", lin.Listing)
	}
}
