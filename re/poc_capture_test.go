package re

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePoCLineRange(t *testing.T) {
	s, e, err := ValidatePoCLineRange(89, 1, 89)
	if err != nil || s != 1 || e != 89 {
		t.Fatalf("expected 1..89 valid, got %d..%d err=%v", s, e, err)
	}
	s, e, err = ValidatePoCLineRange(10, 0, 0)
	if err != nil || s != 1 || e != 10 {
		t.Fatalf("expected default clamp 1..10, got %d..%d err=%v", s, e, err)
	}
	if _, _, err := ValidatePoCLineRange(300, 1, MaxPoCCaptureLines+1); err == nil {
		t.Fatalf("expected error when exceeding MaxPoCCaptureLines (%d)", MaxPoCCaptureLines)
	}
	if _, _, err := ValidatePoCLineRange(50, 30, 20); err == nil {
		t.Fatalf("expected error when end_line < start_line")
	}
	if _, _, err := ValidatePoCLineRange(50, 51, 60); err == nil {
		t.Fatalf("expected error when start_line > totalLines")
	}
	if _, _, err := ValidatePoCLineRange(0, 1, 1); err == nil {
		t.Fatalf("expected error for empty symbol")
	}
}

func TestLoopbackBaseURLFromAddr(t *testing.T) {
	cases := map[string]string{
		":8787":            "http://127.0.0.1:8787",
		"0.0.0.0:9000":     "http://127.0.0.1:9000",
		"[::]:8787":        "http://127.0.0.1:8787",
		"[::1]:8787":       "http://[::1]:8787",
		"127.0.0.1:54321":  "http://127.0.0.1:54321",
		"192.0.2.5:8080": "http://127.0.0.1:8080",
	}
	for in, want := range cases {
		if got := LoopbackBaseURLFromAddr(in); got != want {
			t.Errorf("LoopbackBaseURLFromAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildSymbolKindsMapAndEntryPrecedence(t *testing.T) {
	syms := []Symbol{
		{Name: "main", Kind: "function", LibraryOwner: "crt"},
		{Name: "com.apex.Lh39fb.attachBaseContext", RenamedTo: "com.apex.Stage1Loader.attachBaseContext", Kind: "function"},
		{Name: "com.apex.HmacAes.verify", Kind: "function"},
		{Name: "VirtualAlloc", Kind: "import"},
		{Name: "zstd_decompress", Kind: "function", OriginClass: "native_lib"},
	}
	m := BuildSymbolKindsMap(syms)
	if m["main"] != "entry" {
		t.Fatalf("expected main=entry (before crt library_owner), got %q", m["main"])
	}
	if m["stage1loader.attachbasecontext"] != "entry" {
		t.Fatalf("expected qualified attachBaseContext=entry, got %q", m["stage1loader.attachbasecontext"])
	}
	if m["hmacaes.verify"] != "user" {
		t.Fatalf("expected qualified verify=user, got %q", m["hmacaes.verify"])
	}
	if m["virtualalloc"] != "dynamic_api" {
		t.Fatalf("expected virtualalloc=dynamic_api, got %q", m["virtualalloc"])
	}
	if m["zstd_decompress"] != "native_lib" {
		t.Fatalf("expected zstd_decompress=native_lib, got %q", m["zstd_decompress"])
	}

	mi := BuildSymbolKindsMapWithImports(syms, []ImportEntry{
		{Library: "USER32.dll", Name: "MessageBoxA"},
		{Library: "KERNEL32.dll", Name: "__imp_TerminateProcess@8"},
		{Library: "ucrtbase.dll", Name: "memcmp"},
	})
	if mi["messageboxa"] != "dynamic_api" {
		t.Fatalf("expected USER32 MessageBoxA=dynamic_api, got %q", mi["messageboxa"])
	}
	if mi["terminateprocess"] != "dynamic_api" {
		t.Fatalf("expected normalized TerminateProcess=dynamic_api, got %q", mi["terminateprocess"])
	}
	if mi["memcmp"] != "native_lib" {
		t.Fatalf("expected ucrtbase memcmp=native_lib, got %q", mi["memcmp"])
	}
}

func TestRenderPoCToPNGRejectsNonLoopback(t *testing.T) {
	_, _, _, err := RenderPoCToPNG(context.Background(), PoCCapturePayload{
		Code:      "int main() { return 0; }",
		StartLine: 1,
		EndLine:   1,
	}, "https://evil.example:8787", "")
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback rejection error, got %v", err)
	}
}

func TestWritePoCPNGFileReplaceAndConfinement(t *testing.T) {
	dir := t.TempDir()
	fn, err := WritePoCPNGFile(dir, "", "Stage 1 Unpacker!", []byte("png-v1"))
	if err != nil {
		t.Fatalf("WritePoCPNGFile create: %v", err)
	}
	if !strings.HasPrefix(fn, "poc_") || !strings.HasSuffix(fn, ".png") {
		t.Fatalf("unexpected filename %q", fn)
	}
	fn2, err := WritePoCPNGFile(dir, fn, "Ignored", []byte("png-v2"))
	if err != nil || fn2 != fn {
		t.Fatalf("replace failed: fn2=%q err=%v", fn2, err)
	}
	got, err := os.ReadFile(filepath.Join(dir, fn))
	if err != nil || string(got) != "png-v2" {
		t.Fatalf("expected png-v2, got %q err=%v", string(got), err)
	}
	if _, err := WritePoCPNGFile(dir, "../escape.png", "bad", []byte("x")); err == nil {
		t.Fatalf("expected traversal rejection")
	}
}
