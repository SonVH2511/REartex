package re

import (
	"bytes"
	"errors"
	"testing"
)

func TestInspectPE64Fixture_MetadataAddressAndUnwind(t *testing.T) {
	peBytes := BuildBenignPE64Fixture()
	res, err := InspectBytes(peBytes, "fixture.dll")
	if err != nil {
		t.Fatalf("InspectBytes PE64 failed: %v", err)
	}
	art := res.Artifact
	if art.Format != "pe" || art.Arch != "x86_64" || art.Bits != 64 {
		t.Fatalf("unexpected identity: format=%s arch=%s bits=%d", art.Format, art.Arch, art.Bits)
	}
	if art.Hashes.ImpHash == "" {
		t.Fatalf("expected non-empty PE imphash")
	}
	if art.Metadata.Hardening == nil || art.Metadata.Hardening.PIEOrASLR != "enabled" ||
		art.Metadata.Hardening.NXOrDEP != "enabled" || art.Metadata.Hardening.ControlFlowGuard != "enabled" {
		t.Fatalf("unexpected hardening metadata: %+v", art.Metadata.Hardening)
	}
	if len(art.Metadata.Exports) != 1 || art.Metadata.Exports[0].Name != "fixture_add" {
		t.Fatalf("expected export fixture_add, got %+v", art.Metadata.Exports)
	}

	// Verify strict VA <-> RVA <-> FileOffset translation on .text (RVA 0x1000 -> FO 0x400)
	tr, err := res.AddressMap.Translate(AddrVA, 0x180001000, 4)
	if err != nil {
		t.Fatalf("Translate VA failed: %v", err)
	}
	if tr.RVA == nil || *tr.RVA != 0x1000 || tr.FileOffset == nil || *tr.FileOffset != 0x400 || tr.Section != ".text" {
		t.Fatalf("unexpected translation: %+v", tr)
	}

	// Verify BSS zero-fill tail (RVA 0x1250 is inside VirtualSize 0x300, past RawSize 0x200) is refused as unmapped with OverlapsZeroFill=true!
	_, err = res.AddressMap.Translate(AddrRVA, 0x1250, 4)
	if err == nil {
		t.Fatalf("expected BSS zero-fill RVA translation to refuse unmapped file offset")
	}
	var me *MappingError
	if !errors.As(err, &me) || !me.OverlapsZeroFill {
		t.Fatalf("expected MappingError with OverlapsZeroFill=true, got %v", err)
	}

	// Verify .pdata unwind function recovery discovered sub_180001020
	foundUnwind := false
	for _, s := range res.Symbols {
		if s.Kind == "unwind_function" && s.RVA != nil && *s.RVA == 0x1020 && s.Size == 0x0b {
			foundUnwind = true
			break
		}
	}
	if !foundUnwind {
		t.Fatalf("expected .pdata unwind function at RVA 0x1020, got symbols=%+v", res.Symbols)
	}

	// Verify string extraction resolves RVA & VA inside .rdata
	strs, _, err := SearchStrings(peBytes, &res.AddressMap, StringSearchOptions{Query: "ARTEX-RE-FIXTURE"})
	if err != nil || len(strs) != 1 {
		t.Fatalf("SearchStrings failed: strs=%+v err=%v", strs, err)
	}
	if strs[0].RVA == nil || *strs[0].RVA != 0x2110 || strs[0].VA == nil || *strs[0].VA != 0x180002110 {
		t.Fatalf("unexpected string coordinates: %+v", strs[0])
	}

	// Verify ReadBytesAt by VA matches raw machine code
	view, err := ReadBytesAt(peBytes, &res.AddressMap, AddrVA, 0x180001000, 4)
	if err != nil {
		t.Fatalf("ReadBytesAt failed: %v", err)
	}
	if view.Hex != "8d0411c3" {
		t.Fatalf("expected hex 8d0411c3, got %s", view.Hex)
	}
}

func TestInspectELF64RustAndContainers(t *testing.T) {
	elfBytes := BuildBenignELF64RustFixture()
	res, err := InspectBytes(elfBytes, "service")
	if err != nil {
		t.Fatalf("InspectBytes ELF64 failed: %v", err)
	}
	if res.Artifact.Format != "elf" || res.Artifact.Arch != "x86_64" {
		t.Fatalf("unexpected ELF identity: %+v", res.Artifact)
	}
	if res.Artifact.Hashes.BuildID != "deadbeefcafe0001" {
		t.Fatalf("expected GNU build-id deadbeefcafe0001, got %q", res.Artifact.Hashes.BuildID)
	}
	if res.Artifact.Metadata.RustBuild == nil || len(res.Artifact.Metadata.RustBuild.Crates) != 2 {
		t.Fatalf("expected 2 Rust crates from .dep-v0, got %+v", res.Artifact.Metadata.RustBuild)
	}
	if len(res.Artifact.Metadata.RustBuild.RustcHashes) != 1 {
		t.Fatalf("expected 1 rustc commit hash, got %+v", res.Artifact.Metadata.RustBuild.RustcHashes)
	}

	apkId := IdentifyBytes(BuildBenignAPKFixture(), "app.bin")
	if apkId.Format != "apk" || apkId.Category != "package" {
		t.Fatalf("expected APK classification, got %+v", apkId)
	}

	fwRes, err := InspectBytes(BuildBenignUImageFixture(), "uImage.bin")
	if err != nil || fwRes.Artifact.Format != "uimage" || fwRes.Artifact.Metadata.Firmware == nil {
		t.Fatalf("expected uimage firmware metadata, got %+v err=%v", fwRes, err)
	}
	if fwRes.Artifact.Metadata.Firmware.Fields["image_name"] != "ARTEX-Benign-Firmware-2.4" {
		t.Fatalf("unexpected firmware image_name: %+v", fwRes.Artifact.Metadata.Firmware)
	}
}

func TestEpistemicValidationAndAnalysisImport(t *testing.T) {
	// Verified conclusion must fail when based solely on pseudocode or inferred confidence
	if err := ValidateEpistemicRecord(ConclusionCheckRequest{
		Claim: "Function parses X.509", Status: StateVerified, Confidence: ConfidenceInferred, HasCoordinateAnchor: true,
	}); err == nil {
		t.Fatalf("expected inferred verified conclusion to be rejected")
	}
	if err := ValidateEpistemicRecord(ConclusionCheckRequest{
		Claim: "Function parses X.509", Status: StateVerified, Confidence: ConfidenceDerived,
		HasCoordinateAnchor: true, BasedSolelyOnPseudocode: true,
	}); err == nil {
		t.Fatalf("expected pseudocode-only verified conclusion to be rejected")
	}
	if err := ValidateEpistemicRecord(ConclusionCheckRequest{
		Claim: "Function adds rcx+rdx", Status: StateVerified, Confidence: ConfidenceObserved, HasCoordinateAnchor: true,
	}); err == nil {
		t.Fatalf("expected coordinate-only verified conclusion without supporting_refs to be rejected")
	}
	if err := ValidateEpistemicRecord(ConclusionCheckRequest{
		Claim: "Function adds rcx+rdx", Status: StateVerified, Confidence: ConfidenceObserved,
		HasCoordinateAnchor: true, SupportingRefs: []string{"fact:10"},
	}); err != nil {
		t.Fatalf("expected observed conclusion with supporting_refs to pass: %v", err)
	}

	// Verify static JSON import & JEB EULA warning
	peRes, _ := InspectBytes(BuildBenignPE64Fixture(), "fixture.dll")
	raw := []byte(`{"provider":"ghidra","provider_version":"12.2","functions":[{"name":"parse_packet","address":"0x180001000","size":16,"pseudocode":"int parse_packet(int a, int b) { return a + b; }","disasm":"LEA EAX,[RCX+RDX]\nRET"}],"xrefs":[{"from":"0x180001020","to":"0x180001000","to_symbol":"parse_packet","kind":"call"}]}`)
	bundle, err := ParseAnalysisImport("", raw, &peRes.AddressMap)
	if err != nil {
		t.Fatalf("ParseAnalysisImport failed: %v", err)
	}
	if len(bundle.Symbols) != 1 || bundle.Symbols[0].RVA == nil || *bundle.Symbols[0].RVA != 0x1000 {
		t.Fatalf("expected imported Ghidra function enriched with RVA 0x1000, got %+v", bundle.Symbols)
	}
	if len(bundle.Xrefs) != 1 || bundle.Xrefs[0].Kind != "call" {
		t.Fatalf("expected 1 imported call xref, got %+v", bundle.Xrefs)
	}

	jebBundle, err := ParseAnalysisImport("jeb", []byte(`{"functions":[]}`), nil)
	if err != nil || jebBundle.SharingNotice == "" {
		t.Fatalf("expected commercial EULA sharing notice on JEB import, got %+v err=%v", jebBundle, err)
	}
}

func TestBlobStoreReadOnlyAndVerified(t *testing.T) {
	bs := NewBlobStore(t.TempDir())
	payload := BuildBenignPE64Fixture()
	sha, sz, err := bs.Put(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("BlobStore.Put failed: %v", err)
	}
	if sz != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", sz, len(payload))
	}
	got, err := bs.ReadVerified(sha)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("BlobStore.ReadVerified mismatch: err=%v", err)
	}
}

func TestScanBinaryXrefs_CallRIPRelAndDataPtr(t *testing.T) {
	// Synthetic image: .text @ file 0x0 (VA 0x401000, size 0x100), .rodata @ file 0x100 (VA 0x402000, size 0x100)
	raw := make([]byte, 0x200)
	// At VA 0x401010 (foff 0x10): `48 8d 35 e9 0f 00 00` -> lea rsi, [rip + 0xfe9] -> nextIP=0x401017 + 0xfe9 = 0x402000
	copy(raw[0x10:], []byte{0x48, 0x8d, 0x35, 0xe9, 0x0f, 0x00, 0x00})
	// At VA 0x401020 (foff 0x20): `e8 5b 00 00 00` -> call 0x401080 (nextIP=0x401025 + 0x5b = 0x401080)
	copy(raw[0x20:], []byte{0xe8, 0x5b, 0x00, 0x00, 0x00})
	// At VA 0x402040 (foff 0x140): 64-bit LE pointer to 0x402000 (e.g. Rust fat-slice ptr)
	copy(raw[0x140:], []byte{0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00})

	textVA := uint64(0x401000)
	roVA := uint64(0x402000)
	meta := ArtifactMetadata{
		Sections: []SectionInfo{
			{Name: ".text", VA: &textVA, FileOffset: 0x0, RawSize: 0x100, Permissions: "r-x"},
			{Name: ".rodata", VA: &roVA, FileOffset: 0x100, RawSize: 0x100, Permissions: "r--"},
		},
	}
	am := &AddressMap{
		FileSize: 0x200,
		Mappings: []FileMapping{
			{Name: ".text", VA: textVA, FileOffset: 0x0, Size: 0x100},
			{Name: ".rodata", VA: roVA, FileOffset: 0x100, Size: 0x100},
		},
	}

	strHits := ScanBinaryXrefs(raw, am, meta, 0x402000, 64, "x86_64", 50)
	var sawLEA, sawPtr bool
	for _, x := range strHits {
		if x.FromVA != nil && *x.FromVA == 0x401010 && x.Kind == "data_read" {
			sawLEA = true
		}
		if x.FromVA != nil && *x.FromVA == 0x402040 && x.Kind == "data_read" {
			sawPtr = true
		}
	}
	if !sawLEA || !sawPtr {
		t.Fatalf("expected RIP-relative lea @ 0x401010 and pointer @ 0x402040, got %+v", strHits)
	}

	callHits := ScanBinaryXrefs(raw, am, meta, 0x401080, 64, "x86_64", 50)
	if len(callHits) != 1 || callHits[0].FromVA == nil || *callHits[0].FromVA != 0x401020 || callHits[0].Kind != "call" {
		t.Fatalf("expected direct E8 call @ 0x401020 -> 0x401080, got %+v", callHits)
	}
}
