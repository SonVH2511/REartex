package re

import (
	"encoding/binary"
	"testing"
)

func TestClassifySourcePath(t *testing.T) {
	cases := []struct {
		path      string
		wantTier  pathTier
		wantOwner string
	}{
		{".cargo/registry/src/index.crates.io-1949cf8c/wry-0.51.2/src/webkitgtk/mod.rs", tierStrongLib, "wry"},
		{"/rust/deps/gimli-0.32.3/src/read/unit.rs", tierStrongLib, "gimli"},
		{".rustup/toolchains/stable-x86_64/lib/rustlib/src/rust/library/core/src/slice/index.rs", tierWeakStd, "rust::core"},
		{"/rustc/abc12345/library/std/src/io/mod.rs", tierWeakStd, "rust::std"},
		{"../../../../v8/src/compiler/js-call-reducer.cc", tierStrongLib, "v8"},
		{"third_party/openssl/crypto/aes.c", tierStrongLib, "openssl"},
		{"src/main.rs", tierUser, "src/main.rs"},
		{"cmd/solver/main.go", tierUser, "cmd/solver/main.go"},
	}
	for _, tc := range cases {
		got := classifySourcePath(tc.path)
		if got.tier != tc.wantTier || got.owner != tc.wantOwner {
			t.Errorf("classifySourcePath(%q) = (%d, %q), want (%d, %q)", tc.path, got.tier, got.owner, tc.wantTier, tc.wantOwner)
		}
	}
}

func TestAnalyzeBinaryLibraryAttributionDirectAndClustering(t *testing.T) {
	// Synthesize a minimal flat binary image with:
	//   .text        at VA 0x401000 (file off 0x1000, size 0x4000)
	//   .rodata      at VA 0x410000 (file off 0x5000, size 0x1000)
	//   .data.rel.ro at VA 0x420000 (file off 0x6000, size 0x1000)
	raw := make([]byte, 0x8000)

	const (
		textVA   = uint64(0x401000)
		textOff  = uint64(0x1000)
		roVA     = uint64(0x410000)
		roOff    = uint64(0x5000)
		dataVA   = uint64(0x420000)
		dataOff  = uint64(0x6000)
	)

	putRO := func(off uint64, s string) uint64 {
		copy(raw[roOff+off:], []byte(s))
		raw[roOff+off+uint64(len(s))] = 0
		return roVA + off
	}
	putPanicLoc := func(off uint64, strVA uint64, strLen uint64) uint64 {
		binary.LittleEndian.PutUint64(raw[dataOff+off:], strVA)
		binary.LittleEndian.PutUint64(raw[dataOff+off+8:], strLen)
		return dataVA + off
	}
	putLEA := func(codeVA uint64, targetVA uint64) {
		rel := codeVA - textVA
		// 48 8d 3d disp32  (lea rdi, [rip + disp32])
		raw[textOff+rel] = 0x48
		raw[textOff+rel+1] = 0x8d
		raw[textOff+rel+2] = 0x3d
		disp := int32(int64(targetVA) - int64(codeVA+7))
		binary.LittleEndian.PutUint32(raw[textOff+rel+3:], uint32(disp))
	}

	// 1. Place PanicLocation strings in .rodata & structs in .data.rel.ro
	wryPath := ".cargo/registry/src/index.crates.io-1/wry-0.50.0/src/webkitgtk/mod.rs"
	wryStrVA := putRO(0x10, wryPath)
	wryLocVA := putPanicLoc(0x10, wryStrVA, uint64(len(wryPath)))

	stdPath := ".rustup/toolchains/stable/lib/rustlib/src/rust/library/core/src/option.rs"
	stdStrVA := putRO(0x100, stdPath)
	stdLocVA := putPanicLoc(0x40, stdStrVA, uint64(len(stdPath)))

	userPath := "src/crypto.rs"
	userStrVA := putRO(0x200, userPath)
	userLocVA := putPanicLoc(0x80, userStrVA, uint64(len(userPath)))

	// 2. Place C++ RTTI typeinfo + vtable for icu_69
	icuNameVA := putRO(0x300, "N6icu_6912UnicodeStringE")
	// typeinfo object at dataVA+0x100: [0, icuNameVA]
	binary.LittleEndian.PutUint64(raw[dataOff+0x108:], icuNameVA)
	tiVA := dataVA + 0x100
	// vtable at dataVA+0x140: [tiVA, methodVA=0x403000]
	binary.LittleEndian.PutUint64(raw[dataOff+0x140:], tiVA)
	binary.LittleEndian.PutUint64(raw[dataOff+0x148:], 0x403000)

	// 3. Wire LEA instructions inside functions:
	//   0x401000: main (references inlined rust::core -> MUST stay user!)
	putLEA(0x401010, stdLocVA)
	//   0x401100: user helper near main referencing src/crypto.rs -> MUST stay user!
	putLEA(0x401110, userLocVA)
	//   0x402000: wry fn A -> direct wry PanicLocation
	putLEA(0x402010, wryLocVA)
	//   0x402200: sub_402200 (NO panic ref of its own, between two wry fns -> MUST cluster to wry!)
	//   0x402400: wry fn B -> direct wry PanicLocation
	putLEA(0x402410, wryLocVA)
	//   0x403000: C++ icu_69 virtual method (via RTTI vtable!)

	txVA, rVA, dVA := textVA, roVA, dataVA
	meta := ArtifactMetadata{
		Sections: []SectionInfo{
			{Name: ".text", VA: &txVA, FileOffset: textOff, RawSize: 0x4000, VirtualSize: 0x4000, Permissions: "r-x"},
			{Name: ".rodata", VA: &rVA, FileOffset: roOff, RawSize: 0x1000, VirtualSize: 0x1000, Permissions: "r--"},
			{Name: ".data.rel.ro", VA: &dVA, FileOffset: dataOff, RawSize: 0x1000, VirtualSize: 0x1000, Permissions: "rw-"},
		},
	}

	funcs := []FuncSlice{
		{ID: 1, VA: 0x401000, Size: 0x80, Name: "main", Section: ".text"},
		{ID: 2, VA: 0x401100, Size: 0x80, Name: "sub_401100", Section: ".text"},
		{ID: 3, VA: 0x402000, Size: 0x100, Name: "sub_402000", Section: ".text"},
		{ID: 4, VA: 0x402200, Size: 0x100, Name: "sub_402200", Section: ".text"},
		{ID: 5, VA: 0x402400, Size: 0x100, Name: "sub_402400", Section: ".text"},
		{ID: 6, VA: 0x403000, Size: 0x80, Name: "sub_403000", Section: ".text"},
		{ID: 7, VA: 0x403200, Size: 0x40, Name: "sub_403200", Section: ".text", IsLib: true},
		{ID: 8, VA: 0x500000, Size: 0x10, Name: "webkit_download_get_destination", Section: "extern"},
	}

	rep := AnalyzeBinaryLibraryAttribution("test-sha-lib-attr", raw, nil, meta, funcs)

	check := func(id int64, wantOrigin, wantOwner string) {
		t.Helper()
		a, ok := rep.LookupFuncID(id)
		if !ok {
			t.Fatalf("missing attribution for func id=%d", id)
		}
		if a.OriginClass != wantOrigin || (wantOwner != "" && a.Owner != wantOwner) {
			t.Errorf("func id=%d: got (%s, %q, %s), want (%s, %q)", id, a.OriginClass, a.Owner, a.Reason, wantOrigin, wantOwner)
		}
	}

	check(1, "user", "entry::main")
	check(2, "user", "src/crypto.rs")
	check(3, "native_lib", "wry")
	check(4, "native_lib", "wry") // clustered cleanly between wry anchors!
	check(5, "native_lib", "wry")
	check(6, "native_lib", "icu_69") // RTTI vtable!
	check(7, "native_lib", "flirt_lib")
	check(8, "dynamic_api", "extern")

	// Also verify mid-function VA lookup works cleanly!
	if a, ok := rep.LookupVA(0x402244); !ok || a.OriginClass != "native_lib" || a.Owner != "wry" {
		t.Errorf("LookupVA(mid-func 0x402244) = (%+v, %v), want native_lib/wry", a, ok)
	}
	if rep.Summary.NativeLibFunctions != 5 || rep.Summary.UserFunctions != 2 || rep.Summary.DynamicAPIFunctions != 1 {
		t.Errorf("unexpected summary counts: %+v", rep.Summary)
	}
}
