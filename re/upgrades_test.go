package re

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlobStoreQuarantineVaultAndLegacyCompat(t *testing.T) {
	t.Setenv("ARTEX_BLOB_VAULT", "vault")
	dir := t.TempDir()
	store := NewBlobStore(dir)

	// Build a synthetic payload containing recognizable MZ + PK signatures across multiple AES blocks
	payload := make([]byte, 80*1024+13)
	copy(payload[0:], []byte("MZ\x90\x00\x03\x00\x00\x00PK\x03\x04MALWARE_SIG_MARKER"))
	for i := 32; i < len(payload); i++ {
		payload[i] = byte((i*31 + 7) & 0xff)
	}
	copy(payload[65530:], []byte("CROSS_BLOCK_BOUNDARY_SENTINEL_123456"))

	sha, sz, err := store.Put(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put vault blob: %v", err)
	}
	if sz != int64(len(payload)) {
		t.Fatalf("logical size = %d, want %d", sz, len(payload))
	}
	wantSum := sha256.Sum256(payload)
	if sha != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("sha mismatch: got %s", sha)
	}

	// Verify on-disk bytes start with ARTXQB01 and do NOT expose plaintext signatures
	bp, err := store.BlobPath(sha)
	if err != nil {
		t.Fatalf("BlobPath: %v", err)
	}
	onDisk, err := os.ReadFile(bp)
	if err != nil {
		t.Fatalf("read on-disk blob: %v", err)
	}
	if !bytes.HasPrefix(onDisk, []byte(blobVaultMagic)) {
		t.Fatalf("expected ARTXQB01 vault header, got %q", onDisk[:min(len(onDisk), 16)])
	}
	if bytes.Contains(onDisk, []byte("MALWARE_SIG_MARKER")) {
		t.Fatalf("plaintext signature leaked into on-disk vault blob")
	}
	if int64(len(onDisk)) != sz+int64(blobVaultHeaderSize) {
		t.Fatalf("on-disk size = %d, want %d", len(onDisk), sz+int64(blobVaultHeaderSize))
	}

	// Verify ReadRange across unaligned AES-CTR block boundaries (0, 13, 17, 4099, 65530)
	for _, tc := range []struct {
		off int64
		ln  int
	}{
		{0, 32},
		{13, 19},
		{17, 100},
		{4099, 4096},
		{65530, 48},
		{int64(len(payload) - 10), 64},
	} {
		got, fileSz, _, err := store.ReadRange(sha, tc.off, tc.ln)
		if err != nil {
			t.Fatalf("ReadRange(%d, %d): %v", tc.off, tc.ln, err)
		}
		if fileSz != int64(len(payload)) {
			t.Fatalf("ReadRange fileSz = %d, want %d", fileSz, len(payload))
		}
		end := min(len(payload), int(tc.off)+tc.ln)
		want := payload[tc.off:end]
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadRange(%d, %d) mismatch: got %x want %x", tc.off, tc.ln, got[:min(len(got), 16)], want[:min(len(want), 16)])
		}
	}

	// Verify ReadVerified returns identical plaintext
	full, err := store.ReadVerified(sha)
	if err != nil || !bytes.Equal(full, payload) {
		t.Fatalf("ReadVerified failed: err=%v len=%d", err, len(full))
	}

	// Verify PrepareReadableBlobForTool materializes plaintext and cleans up temp copy
	toolPath, cleanup, err := PrepareReadableBlobForTool(bp, ".apk")
	if err != nil {
		t.Fatalf("PrepareReadableBlobForTool: %v", err)
	}
	if toolPath == bp || !strings.HasSuffix(toolPath, ".apk") {
		t.Fatalf("unexpected materialized path %q", toolPath)
	}
	matBytes, err := os.ReadFile(toolPath)
	if err != nil || !bytes.Equal(matBytes, payload) {
		t.Fatalf("materialized bytes mismatch: err=%v", err)
	}
	cleanup()
	if _, statErr := os.Stat(toolPath); !os.IsNotExist(statErr) {
		t.Fatalf("cleanup did not remove materialized plaintext file %s", toolPath)
	}

	// Verify legacy plaintext blob backward compatibility
	legacy := []byte("PK\x03\x04LEGACY_PLAINTEXT_BLOB_PAYLOAD_FOR_COMPAT_TEST")
	lSum := sha256.Sum256(legacy)
	lHex := hex.EncodeToString(lSum[:])
	lPath, _ := store.BlobPath(lHex)
	if err := os.MkdirAll(filepath.Dir(lPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lPath, legacy, 0o444); err != nil {
		t.Fatal(err)
	}
	gotLegacy, err := store.ReadVerified(lHex)
	if err != nil || !bytes.Equal(gotLegacy, legacy) {
		t.Fatalf("legacy plaintext ReadVerified failed: %v", err)
	}
	gotRange, _, _, err := store.ReadRange(lHex, 4, 16)
	if err != nil || string(gotRange) != string(legacy[4:20]) {
		t.Fatalf("legacy ReadRange failed: %q err=%v", string(gotRange), err)
	}
}

func TestInspectAPKBytesRealSampleAXMLRecovery(t *testing.T) {
	samplePath := os.Getenv("ARTEX_TEST_APK")
	raw, err := os.ReadFile(samplePath)
	if err != nil {
		t.Skipf("real malware sample not present at %s: %v", samplePath, err)
	}
	apk := InspectAPKBytes(raw)
	if apk == nil {
		t.Fatalf("InspectAPKBytes returned nil")
	}
	if apk.Package != "org.rfjfuy.inzijcf.zpz83" {
		t.Fatalf("package = %q, want org.rfjfuy.inzijcf.zpz83", apk.Package)
	}
	if len(apk.Permissions) < 12 {
		t.Fatalf("expected >=12 permissions recovered, got %d (%v)", len(apk.Permissions), apk.Permissions)
	}
	if len(apk.Components) < 6 {
		t.Fatalf("expected >=6 components recovered, got %d", len(apk.Components))
	}
	if len(apk.PoisonedAttributes) < 10 {
		t.Fatalf("expected >=10 poisoned AXML attributes detected, got %d", len(apk.PoisonedAttributes))
	}
	if isTruncatedManifest([]byte(apk.DecodedManifestXML)) {
		t.Fatalf("decoded manifest looks truncated (%d bytes)", len(apk.DecodedManifestXML))
	}
	if !strings.Contains(apk.DecodedManifestXML, "android.permission.BIND_VPN_SERVICE") {
		t.Fatalf("decoded manifest missing BIND_VPN_SERVICE")
	}
	t.Logf("Recovered APK package=%s perms=%d components=%d poisoned_attrs=%d indicators=%v",
		apk.Package, len(apk.Permissions), len(apk.Components), len(apk.PoisonedAttributes), apk.TamperingIndicators)
}

func TestParseJavaFileToSymbolsHighMethodLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("package com.example;\npublic class GiantActivity {\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "    public void handler_%03d(int x) {\n        int y = x + %d;\n        System.out.println(y);\n    }\n", i, i)
	}
	b.WriteString("}\n")
	syms := ParseJavaFileToSymbols("sources/com/example/GiantActivity.java", b.String())
	if len(syms) != 121 {
		t.Fatalf("expected 121 symbols (1 class + 120 methods), got %d", len(syms))
	}
}

func TestClassifyREGoalProofClassPoCCapturesNotPCAP(t *testing.T) {
	prof := Profile{Objective: ObjectiveMalwareDefense}
	pocGoal := "Populate REartex Malware Dossier (JADX renames/annotations, IOCs, C2 commands, Infection Flow Diagram SVG/PNG, PoC evidence captures) and generate + export the Vietnamese Client Malware Report (.docx & bundle.zip)."
	if got := ClassifyREGoalProofClass(pocGoal, prof); got != REGoalProofBehavior {
		t.Fatalf("PoC captures dossier goal misclassified as %q, want %q", got, REGoalProofBehavior)
	}

	pcapGoal := "Recover plaintext C2 traffic from packet capture (pcap) without checker."
	if got := ClassifyREGoalProofClass(pcapGoal, prof); got != REGoalProofCaptureRecover {
		t.Fatalf("real pcap goal classified as %q, want %q", got, REGoalProofCaptureRecover)
	}
}

func TestRenderFlowGraphSVGExpandedIcons(t *testing.T) {
	fg := FlowGraph{
		Title:  "Infection Flow — Android Dropper",
		Layout: "two_row_zigzag",
		Stages: []FlowStage{
			{ID: "s1", Step: 1, Title: "Obfuscated APK", Icon: "apk", Artifacts: []string{"sample.apk"}, Action: "Launch", Details: []string{"AXML poisoned"}},
			{ID: "s2", Step: 2, Title: "Anti-Analysis", Icon: "shield", Artifacts: []string{"Setup4n"}, Action: "Watchdog", Details: []string{"Frida/Xposed"}},
			{ID: "s3", Step: 3, Title: "HOME Trap", Icon: "mobile", Artifacts: []string{"StreamActivity"}, Action: "Coerce", Details: []string{"launcher.html"}},
			{ID: "s4", Step: 4, Title: "VPN Blackhole", Icon: "vpn", Artifacts: []string{"DnsFilterService"}, Action: "Sinkhole", Details: []string{"com.android.vending"}},
			{ID: "s5", Step: 5, Title: "Stage-3 Drop", Icon: "install", Artifacts: []string{"PackageInstaller"}, Action: "Install", Details: []string{"Fake Play UI"}},
			{ID: "s6", Step: 6, Title: "Telemetry", Icon: "telegram", Artifacts: []string{"NotificationHelper"}, Action: "Report", Details: []string{"Telegram Bot API"}},
		},
		Edges: []FlowEdge{
			{From: "s1", To: "s2", Status: "confirmed"},
			{From: "s2", To: "s3", Status: "confirmed"},
			{From: "s3", To: "s4", Status: "confirmed"},
			{From: "s4", To: "s5", Status: "confirmed"},
			{From: "s5", To: "s6", Status: "confirmed"},
		},
		Capabilities: []FlowCapability{
			{Icon: "unpack", Label: "Unpacker"},
			{Icon: "vpn", Label: "VPN Block"},
			{Icon: "dropper", Label: "Dropper"},
			{Icon: "mobile", Label: "HOME Trap"},
			{Icon: "telegram", Label: "Telegram"},
			{Icon: "eye", Label: "A11y Monitor"},
		},
	}
	svg := RenderFlowGraphSVG(fg)
	if !strings.Contains(svg, "<svg ") || !strings.Contains(svg, `viewBox="0 0 1920 1080"`) {
		t.Fatalf("invalid SVG header")
	}
	if strings.Contains(svg, ">BIN</text>") {
		t.Fatalf("expected all 6 custom icons to render without falling back to generic BIN")
	}
	if !strings.Contains(svg, `font-size:11.5px`) {
		t.Fatalf("expected 6-item capabilities strip to use compact 11.5px font sizing")
	}
}

func TestPythonSolver_NoInMemoryLoadAndNetworkPolicyGuard(t *testing.T) {
	// 1. In-memory payload / shellcode / DLL loading MUST be rejected
	blockedMemScripts := []string{
		`import ctypes; buf = ctypes.windll.kernel32.VirtualAlloc(0, 4096, 0x3000, 0x40)`,
		`import ctypes; fn = ctypes.CFUNCTYPE(ctypes.c_int)(0x1234)`,
		`import ctypes; lib = ctypes.CDLL("./stage2.dll")`,
		`import mmap; m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_EXEC)`,
		`import base64; exec(base64.b64decode("cHJpbnQoMSk="))`,
		`import urllib.request; exec(urllib.request.urlopen("http://127.0.0.1/x").read())`,
	}
	for _, sc := range blockedMemScripts {
		if err := checkForbiddenPythonScript(sc, "restricted"); err == nil {
			t.Fatalf("expected in-memory payload load script to be rejected: %s", sc)
		}
	}

	// 2. Outbound network calls MUST be blocked under offline, ALLOWED under restricted
	passiveFetchScript := `
import hashlib, os, urllib.request
req = urllib.request.Request("http://example.invalid/stage2.zip", headers={"User-Agent": "okhttp/4.9.3"})
with urllib.request.urlopen(req, timeout=15) as r:
    raw = r.read(1024)
`
	if err := checkForbiddenPythonScript(passiveFetchScript, "offline"); err == nil || !strings.Contains(err.Error(), "network_policy=offline") {
		t.Fatalf("expected offline policy to block urllib.request.urlopen, got err=%v", err)
	}
	if err := checkForbiddenPythonScript(passiveFetchScript, "restricted"); err != nil {
		t.Fatalf("expected restricted policy to allow clean passive fetcher, got err=%v", err)
	}

	// 3. Static RE scripts inspecting Win32 API names, URLs, IPs, or sqlite MUST NOT false-positive under offline
	safeStaticScript := `
import socket, sqlite3, urllib.parse
blob = b"VirtualAlloc\x00LoadLibraryA\x00CreateRemoteThread\x00"
assert b"VirtualAlloc" in blob
ip = socket.inet_ntoa(bytes([84, 200, 87, 103]))
u = urllib.parse.urlparse("http://84.200.87.103:5001/download")
conn = sqlite3.connect(":memory:")
print(ip, u.port)
`
	if err := checkForbiddenPythonScript(safeStaticScript, "offline"); err != nil {
		t.Fatalf("static RE script false-positived under offline guard: %v", err)
	}

	// 4. Verify ARTEX_NETWORK_POLICY env var is exposed accurately at runtime
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	res, err := RunPythonSolver(t.Context(), PythonSolveRequest{
		NetworkPolicy: "restricted",
		Script:        `import os; print("POLICY=" + os.environ.get("ARTEX_NETWORK_POLICY", ""))`,
	})
	if err != nil || !strings.Contains(res.Stdout, "POLICY=restricted") {
		t.Fatalf("expected ARTEX_NETWORK_POLICY=restricted in solver env, err=%v stdout=%q", err, res.Stdout)
	}
}

func TestManagedOverlayFullDeobfuscationClassFieldAndLvars(t *testing.T) {
	va := uint64(0x0A123456)
	sym := &Symbol{
		ID:     42,
		Name:   "com.stream.StreamActivity.t0",
		VA:     &va,
		Source: "jadx",
		Pseudocode: strings.Join([]string{
			`public final void t0() throws Exception {`,
			`    String url = EndpointConfig.a + "/fetch?uid=CLIENT-001&request_id=" + this.o;`,
			`    v7 v7Var = new v7(file, "V3nd3tt@S3cur3Z1p!".toCharArray());`,
			`    v7Var.d(file2.getAbsolutePath());`,
			`    o0(file4, file5);`,
			`    byte[] bArrTpm0 = Mw8pwncq.dhidxu5(bArr, bArr2);`,
			`}`,
		}, "\n"),
	}
	symID := int64(42)
	ops := []IDBOp{
		{OpKind: "rename_symbol", SymbolID: &symID, VA: va, OldValue: "com.stream.StreamActivity.t0", NewValue: "StreamActivity.c2FetchAndExtractStage3Apk"},
		{OpKind: "rename_symbol", OldValue: "com.apex.make.setup.Mw8pwncq.dhidxu5", NewValue: "HmacAesDecryptor.verifyHmacAndDecryptAesCbc"},
		{OpKind: "rename_symbol", OldValue: "EndpointConfig.a", NewValue: "EndpointConfig.PRIMARY_C2_URL"},
		{OpKind: "rename_symbol", OldValue: "defpackage.v7", NewValue: "Zip4jArchive"},
		{OpKind: "rename_symbol", OldValue: "com.stream.StreamActivity.o0", NewValue: "StreamActivity.copyFile"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "this.o", NewValue: "this.currentRequestId"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "v7Var.d", NewValue: "zipArchive.extractAll"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "v7Var", NewValue: "zipArchive"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "file2", NewValue: "extractDir"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "file4", NewValue: "extractedDataDat"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "file5", NewValue: "stage3ApkTmp"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "bArrTpm0", NewValue: "decryptedStage2"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "bArr", NewValue: "rawCiphertext"},
		{OpKind: "rename_lvar", SymbolID: &symID, VA: va, TargetName: "bArr2", NewValue: "aes256Key"},
	}

	ApplyManagedSourceOverlay(sym, ops)
	if sym.RenamedTo != "StreamActivity.c2FetchAndExtractStage3Apk" {
		t.Fatalf("RenamedTo = %q", sym.RenamedTo)
	}
	for _, want := range []string{
		"public final void c2FetchAndExtractStage3Apk()",
		"EndpointConfig.PRIMARY_C2_URL",
		"this.currentRequestId",
		"Zip4jArchive zipArchive = new Zip4jArchive(",
		"zipArchive.extractAll(extractDir.getAbsolutePath())",
		"copyFile(extractedDataDat, stage3ApkTmp)",
		"byte[] decryptedStage2 = HmacAesDecryptor.verifyHmacAndDecryptAesCbc(rawCiphertext, aes256Key)",
	} {
		if !strings.Contains(sym.Pseudocode, want) {
			t.Fatalf("overlay missing %q in:\n%s", want, sym.Pseudocode)
		}
	}
}

func TestLookupThreatIntelPolicyGuardsAndClassifier(t *testing.T) {
	// 1. CTF mode MUST be refused even under restricted network policy
	if _, err := LookupThreatIntel(t.Context(), TILookupRequest{
		Indicator:     "84.200.87.103:5001",
		Objective:     ObjectiveCTF,
		NetworkPolicy: "restricted",
	}); err == nil || !strings.Contains(err.Error(), "disabled for CTF") {
		t.Fatalf("expected CTF TI lookup to be refused, got err=%v", err)
	}

	// 2. Offline mode MUST be refused for malware tasks
	if _, err := LookupThreatIntel(t.Context(), TILookupRequest{
		Indicator:     "84.200.87.103:5001",
		Objective:     ObjectiveMalwareDefense,
		NetworkPolicy: "offline",
	}); err == nil || !strings.Contains(err.Error(), "network_policy=offline") {
		t.Fatalf("expected offline TI lookup to be refused, got err=%v", err)
	}

	// 3. Defanged refanging & indicator classification
	kind, norm, host := ClassifyTIIndicator("hxxp://84[.]200[.]87[.]103:5001/prepare?uid=CLIENT-001", "auto")
	if kind != "url" || norm != "http://84.200.87.103:5001/prepare?uid=CLIENT-001" || host != "84.200.87.103" {
		t.Fatalf("unexpected url classification: kind=%q norm=%q host=%q", kind, norm, host)
	}
	kind2, norm2, host2 := ClassifyTIIndicator("84[.]200[.]87[.]103:5001", "auto")
	if kind2 != "ip_port" || norm2 != "84.200.87.103:5001" || host2 != "84.200.87.103" {
		t.Fatalf("unexpected ip_port classification: kind=%q norm=%q host=%q", kind2, norm2, host2)
	}
	kind3, _, _ := ClassifyTIIndicator("7bd85aa08d952104c0e5065e9ac8fe75e81402203c7f551d471f37b5e4effb4c", "auto")
	if kind3 != "sha256" {
		t.Fatalf("expected sha256, got %q", kind3)
	}
}
