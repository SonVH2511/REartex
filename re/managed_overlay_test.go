package re

import (
	"strings"
	"testing"
)

func TestParseCSharpAndManagedOverlay(t *testing.T) {
	csSrc := `using System;
namespace MalwareSample
{
	// Token: 0x0200000A
	internal class Class12
	{
		// Token: 0x06000042
		public static void smethod_3(object obj, int num)
		{
			string text = Class12.smethod_9(num);
			Console.WriteLine(text);
		}

		// Token: 0x06000043
		public static string smethod_9(int k)
		{
			return "decoded";
		}
	}
}
`
	syms := ParseCSharpFileToSymbols("MalwareSample/Class12.cs", csSrc, "dnspy")
	if len(syms) < 3 {
		t.Fatalf("expected class + 2 methods, got %d: %+v", len(syms), syms)
	}
	if syms[0].VA == nil || *syms[0].VA != 0x0200000A {
		t.Fatalf("class token mismatch: %v", syms[0].VA)
	}
	m := syms[1]
	if m.VA == nil || *m.VA != 0x06000042 {
		t.Fatalf("method token mismatch: %v", m.VA)
	}
	m.ID = 77
	sid := int64(77)

	ops := []IDBOp{
		{ID: 1, OpKind: "rename_symbol", VA: 0x06000043, OldValue: "MalwareSample.Class12.smethod_9", NewValue: "DecryptString"},
		{ID: 2, OpKind: "rename_symbol", SymbolID: &sid, VA: 0x06000042, OldValue: "MalwareSample.Class12.smethod_3", NewValue: "SendC2Beacon"},
		{ID: 3, OpKind: "retype_lvar", SymbolID: &sid, VA: 0x06000042, TargetName: "obj", NewValue: "byte[]"},
		{ID: 4, OpKind: "rename_lvar", SymbolID: &sid, VA: 0x06000042, TargetName: "obj", NewValue: "c2Packet"},
		{ID: 5, OpKind: "set_comment", SymbolID: &sid, VA: 0x06000042, TargetName: "L4", NewValue: `decoded: hxxp://198.51.100.4:8080/gate`},
	}
	applied := ApplyManagedSourceOverlay(&m, ops)
	if applied < 4 {
		t.Fatalf("expected >=4 ops applied, got %d", applied)
	}
	if m.Name != "SendC2Beacon" {
		t.Fatalf("expected symbol name SendC2Beacon, got %q", m.Name)
	}
	for _, want := range []string{"byte[] c2Packet", "DecryptString(num)", "SendC2Beacon(", "decoded: hxxp://198.51.100.4:8080/gate", "token 0x06000042"} {
		if !strings.Contains(m.Pseudocode, want) {
			t.Fatalf("overlaid C# missing %q:\n%s", want, m.Pseudocode)
		}
	}

	// Verify JADX .jobf and JSON rename-map exports
	jobf := GenerateJADXJobf(ops)
	if !strings.Contains(jobf, "m MalwareSample.Class12.smethod_3 = SendC2Beacon") {
		t.Fatalf("unexpected .jobf:\n%s", jobf)
	}
	jmap := string(GenerateManagedRenameMapJSON("sample.dll", ops))
	if !strings.Contains(jmap, "SendC2Beacon") || !strings.Contains(jmap, "0x06000042") {
		t.Fatalf("unexpected rename map JSON:\n%s", jmap)
	}
}

func TestParseJavaFileToSymbolsAndXrefs(t *testing.T) {
	javaA := `package com.evil.bot;
public class MainActivity {
    public void onCreate() {
        C2Service.sendBeacon("init");
    }
}
`
	javaB := `package com.evil.bot;
public class C2Service {
    public static void sendBeacon(String tag) {
        System.out.println(tag);
    }
}
`
	syms := append(ParseJavaFileToSymbols("sources/com/evil/bot/MainActivity.java", javaA),
		ParseJavaFileToSymbols("sources/com/evil/bot/C2Service.java", javaB)...)
	if len(syms) < 4 {
		t.Fatalf("expected >=4 Java symbols, got %d", len(syms))
	}
	xrefs := ExtractManagedCallXrefs(syms, "jadx")
	foundCall := false
	for _, x := range xrefs {
		if strings.Contains(x.FromSymbol, "onCreate") && strings.Contains(x.ToSymbol, "sendBeacon") {
			foundCall = true
		}
	}
	if !foundCall {
		t.Fatalf("expected managed call xref onCreate -> sendBeacon, got %+v", xrefs)
	}
}

func TestSanitizeJADXPathsAndOverlayParentRenameAndSignatureSync(t *testing.T) {
	rawJava := "package com.apex.setup;\n/* JADX INFO: loaded from: X:\\fixture\\data\\artifacts\\blobs\\06\\061ee0dd.bin */\npublic class Lh39fb {\n    public void onCreate() {\n        super.onCreate();\n    }\n    public static byte[] ujj77t() {\n        return new byte[]{1, 2, 3};\n    }\n}\n"
	syms := ParseJavaFileToSymbols("sources/com/apex/setup/Lh39fb.java", rawJava)
	if len(syms) < 3 {
		t.Fatalf("expected class + 2 methods, got %d", len(syms))
	}
	if strings.Contains(syms[0].Pseudocode, "fixture\\data") {
		t.Fatalf("expected absolute host path stripped from JADX comment:\n%s", syms[0].Pseudocode)
	}
	// Relative member comment stays intact
	relJava := "/* JADX INFO: loaded from: classes.dex */\npublic class Keep {}\n"
	if !strings.Contains(SanitizeJADXLocalPaths(relJava), "classes.dex") {
		t.Fatal("expected relative classes.dex comment preserved")
	}

	clsVA := *syms[0].VA
	mVA := *syms[2].VA
	ops := []IDBOp{
		{ID: 1, OpKind: "rename_symbol", VA: clsVA, OldValue: "com.apex.setup.Lh39fb", NewValue: "com.apex.setup.Stage1LoaderApplication"},
		{ID: 2, OpKind: "rename_symbol", VA: mVA, OldValue: "com.apex.setup.Lh39fb.ujj77t", NewValue: "com.apex.setup.Stage1LoaderApplication.getAes256Key"},
	}

	// Child method `onCreate` wasn't directly renamed, so parent rename propagates!
	onCreate := syms[1]
	ApplyManagedSourceOverlay(&onCreate, ops)
	if onCreate.Name != "com.apex.setup.Stage1LoaderApplication.onCreate" {
		t.Fatalf("expected parent class rename propagated, got %q", onCreate.Name)
	}

	// Directly renamed method updates its Signature too!
	getKey := syms[2]
	ApplyManagedSourceOverlay(&getKey, ops)
	if !strings.Contains(getKey.Signature, "getAes256Key()") {
		t.Fatalf("expected renamed method signature, got %q", getKey.Signature)
	}
	cls := syms[0]
	ApplyManagedSourceOverlay(&cls, ops)
	if cls.Signature != "class com.apex.setup.Stage1LoaderApplication" {
		t.Fatalf("expected renamed class signature, got %q", cls.Signature)
	}
}

func TestManagedOverlayLineCommentCRLFAndPrefixDedup(t *testing.T) {
	va := uint64(0x0a112233)
	sym := Symbol{
		ID:         42,
		Name:       "com.x.Foo",
		VA:         &va,
		Source:     "jadx",
		Pseudocode: "package com.x;\r\npublic class Foo {\r\n    String s = dec(b, 1);\r\n}\r\n",
	}
	ops := []IDBOp{
		{ID: 1, OpKind: "set_comment", VA: va, TargetName: "L3", NewValue: `// decoded: "r_67c7.dat"`},
	}
	ApplyManagedSourceOverlay(&sym, ops)
	if strings.Contains(sym.Pseudocode, "\r") {
		t.Fatalf("expected CRLF normalized without bare CR, got %q", sym.Pseudocode)
	}
	if !strings.Contains(sym.Pseudocode, `String s = dec(b, 1); // decoded: "r_67c7.dat"`) {
		t.Fatalf("expected clean inline comment without double //, got:\n%s", sym.Pseudocode)
	}
}
