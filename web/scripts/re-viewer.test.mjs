import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const moduleCache = new Map();

function loadTsModule(relPath) {
  const fullPath = path.resolve(webRoot, relPath);
  if (moduleCache.has(fullPath)) return moduleCache.get(fullPath);

  const src = fs.readFileSync(fullPath, "utf8");
  const isTsx = fullPath.endsWith(".tsx");
  const transpiled = ts.transpileModule(src, {
    fileName: fullPath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: isTsx ? ts.JsxEmit.React : ts.JsxEmit.None,
      esModuleInterop: true,
    },
  }).outputText;

  const mod = { exports: {} };
  moduleCache.set(fullPath, mod.exports);

  const stubProxy = new Proxy(
    function Stub() {
      return null;
    },
    {
      get(_t, prop) {
        if (prop === "__esModule") return true;
        if (prop === "default") return stubProxy;
        if (prop === "t") return (s) => s;
        if (prop === "cn") return (...xs) => xs.filter(Boolean).join(" ");
        return stubProxy;
      },
    },
  );

  const customRequire = (spec) => {
    if (spec.startsWith("@/")) {
      const base = spec.slice(2);
      for (const ext of [".ts", ".tsx"]) {
        const cand = path.join(webRoot, "src", base + ext);
        if (fs.existsSync(cand)) {
          if (
            base === "components/re-code-viewer" ||
            base === "components/re-cfg-graph" ||
            base === "lib/re-code-palette" ||
            base === "lib/re-ida-sync" ||
            base === "lib/re-sticky-scroll" ||
            base === "lib/re-symbol-colors"
          ) {
            return loadTsModule(path.join("src", base + ext));
          }
        }
      }
      return stubProxy;
    }
    if (spec.startsWith(".")) {
      const dir = path.dirname(fullPath);
      for (const ext of ["", ".ts", ".tsx"]) {
        const cand = path.resolve(dir, spec + ext);
        if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
          return loadTsModule(path.relative(webRoot, cand));
        }
      }
      return stubProxy;
    }
    return stubProxy;
  };

  vm.runInNewContext(transpiled, {
    exports: mod.exports,
    module: mod,
    require: customRequire,
    console,
    process,
    BigInt,
    Set,
    Map,
    RegExp,
    Math,
    Number,
    String,
    Array,
    Object,
    JSON,
    URL,
    Error,
  });
  moduleCache.set(fullPath, mod.exports);
  return mod.exports;
}

const viewer = loadTsModule("src/components/re-code-viewer.tsx");
const cfg = loadTsModule("src/components/re-cfg-graph.tsx");
const idaSync = loadTsModule("src/lib/re-ida-sync.ts");
const sticky = loadTsModule("src/lib/re-sticky-scroll.ts");
const palette = loadTsModule("src/lib/re-code-palette.ts");

test("1. Adjacent high 64-bit kernel VAs keep distinct normalized keys", () => {
  const asm = [
    ".text:FFFFF80000001000\t90\tnop",
    ".text:FFFFF80000001001\tC3\tretn",
  ].join("\n");

  const rows = viewer.parseAsmDocument(asm).filter((r) => r.type === "insn");
  assert.equal(rows.length, 2);
  assert.equal(rows[0].vaHex.toLowerCase(), "0xfffff80000001000");
  assert.equal(rows[1].vaHex.toLowerCase(), "0xfffff80000001001");
  assert.notEqual(rows[0].vaHex.toLowerCase(), rows[1].vaHex.toLowerCase());
  assert.equal(viewer.parseHexToBigInt("FFFFF80000001000"), 0xfffff80000001000n);
  assert.equal(viewer.parseHexToBigInt("FFFFF80000001001"), 0xfffff80000001001n);
});

test("2. Backward jne and backward loop both produce 2 CFG blocks and 2 edges", () => {
  const jneAsm = [
    ".text:00401000\t48 FF C9\tdec\trcx",
    ".text:00401003\t75 FB\tjne\tshort loc_401000",
    ".text:00401005\tC3\tretn",
  ].join("\n");
  const loopAsm = [
    ".text:00401000\t90\tnop",
    ".text:00401001\tE2 FD\tloop\tshort loc_401000",
    ".text:00401003\tC3\tretn",
  ].join("\n");

  const gJne = cfg.buildBasicBlocks(jneAsm, "fn_jne");
  assert.equal(gJne.blocks.length, 2, `jne blocks=${gJne.blocks.length}`);
  assert.equal(gJne.edges.length, 2, `jne edges=${gJne.edges.length}`);

  const gLoop = cfg.buildBasicBlocks(loopAsm, "fn_loop");
  assert.equal(gLoop.blocks.length, 2, `loop blocks=${gLoop.blocks.length}`);
  assert.equal(gLoop.edges.length, 2, `loop edges=${gLoop.edges.length}`);
});

test("3. F5/Tab sync finds call line with or without blank line after opening brace", () => {
  const asmWithPrologue = [
    ".text:00401000\t55\tpush\trbp",
    ".text:00401001\tE8 FA 0F 00 00\tcall\tsub_402000",
    ".text:00401006\tC3\tretn",
  ].join("\n");
  const pseudoTight = [
    "int __fastcall sub_401000(void)",
    "{",
    "  return sub_402000();",
    "}",
  ].join("\n");
  const pseudoSpaced = [
    "int __fastcall sub_401000(void)",
    "{",
    "",
    "  return sub_402000();",
    "}",
  ].join("\n");

  assert.equal(idaSync.findPseudoLineForAsm(asmWithPrologue, pseudoTight, "0x401001"), 2);
  assert.equal(idaSync.findPseudoLineForAsm(asmWithPrologue, pseudoSpaced, "0x401001"), 3);
  // Real prologue instruction at index 0 still jumps to function prototype line 0
  assert.equal(idaSync.findPseudoLineForAsm(asmWithPrologue, pseudoTight, "0x401000"), 0);
});

test("4. F5/Tab sync when call is the VERY FIRST instruction jumps to call (not prototype)", () => {
  const asmFirstCall = [
    ".text:00401000\tE8 FB 0F 00 00\tcall\tsub_402000",
    ".text:00401005\tC3\tretn",
  ].join("\n");
  const pseudoTight = [
    "int __fastcall thunk_401000(void)",
    "{",
    "  return sub_402000();",
    "}",
  ].join("\n");
  const pseudoSpaced = [
    "int __fastcall thunk_401000(void)",
    "{",
    "",
    "  return sub_402000();",
    "}",
  ].join("\n");

  assert.equal(idaSync.findPseudoLineForAsm(asmFirstCall, pseudoTight, "0x401000"), 2);
  assert.equal(idaSync.findPseudoLineForAsm(asmFirstCall, pseudoSpaced, "0x401000"), 3);
});

test("5. Sticky Scroll pins JADX class + method and ignores control-flow & string braces", () => {
  const java = [
    "package com.apex.setup;",
    "import android.content.Context;",
    "public class Stage1LoaderApplication {",
    "    protected void attachBaseContext(Context context) {",
    '        String tricky = "not { a } scope";',
    "        if (context != null) {",
    "            try {",
    "                super.attachBaseContext(context);",
    "            } catch (Exception e) {",
    "            }",
    "        }",
    "    }",
    "    public void onCreate() {",
    "        super.onCreate();",
    "    }",
    "}",
  ].join("\n");

  const scopes = sticky.extractCodeStickyScopes(java);
  // At line 0 (top), nothing is pinned
  assert.equal(sticky.getActiveStickyScopes(scopes, 0).length, 0);
  // At line 7 (inside if/try inside attachBaseContext), ONLY class + method pin (no if/try!)
  const mid = sticky.getActiveStickyScopes(scopes, 7);
  assert.equal(mid.length, 2);
  assert.match(mid[0].text, /public class Stage1LoaderApplication/);
  assert.match(mid[1].text, /attachBaseContext/);
  // At line 13 (inside onCreate), switches to class + onCreate
  const onCr = sticky.getActiveStickyScopes(scopes, 13);
  assert.equal(onCr.length, 2);
  assert.match(onCr[1].text, /onCreate/);
});

test("6. Sticky Scroll supports Hex-Rays Allman C functions, XML tags, and isolated method hint", () => {
  const cCode = [
    "__int64 __fastcall hooked_lstrcmpA(const char *a1, const char *a2)",
    "{",
    "  int i;",
    "  for (i = 0; i < 40; ++i) {",
    "    buf[i] ^= a2[i & 3];",
    "  }",
    "  return 0;",
    "}",
  ].join("\n");
  const cScopes = sticky.extractCodeStickyScopes(cCode);
  const cPinned = sticky.getActiveStickyScopes(cScopes, 4);
  assert.equal(cPinned.length, 1);
  assert.match(cPinned[0].text, /hooked_lstrcmpA/);

  const xml = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">',
    '  <uses-permission android:name="android.permission.INTERNET" />',
    '  <application android:name=".App">',
    '    <service android:name=".DnsFilterService">',
    "      <intent-filter>",
    '        <action android:name="android.net.VpnService" />',
    "      </intent-filter>",
    "    </service>",
    "  </application>",
    "</manifest>",
  ].join("\n");
  const xScopes = sticky.extractCodeStickyScopes(xml);
  const xPinned = sticky.getActiveStickyScopes(xScopes, 6, 3);
  assert.equal(xPinned.length, 3);
  assert.match(xPinned[0].text, /<manifest/);
  assert.match(xPinned[1].text, /<service/);
  assert.match(xPinned[2].text, /<intent-filter/);

  // Isolated JADX method derives enclosing class header; full class returns null
  assert.equal(
    sticky.deriveEnclosingClassHint("com.apex.setup.Stage1LoaderApplication.onCreate", "public void onCreate() {}"),
    "class com.apex.setup.Stage1LoaderApplication",
  );
  assert.equal(
    sticky.deriveEnclosingClassHint("com.apex.setup.Stage1LoaderApplication", "public class Stage1LoaderApplication {}"),
    null,
  );
});

test("7. Shared RE_CODE_PALETTE stays 1:1 synced with RECodeViewer tokenClassName and XML/@Annotation tokens", () => {
  const lightTokens = palette.RE_CODE_PALETTE.light.tokens;
  const darkTokens = palette.RE_CODE_PALETTE.dark.tokens;
  assert.deepEqual(Object.keys(lightTokens).sort(), Object.keys(darkTokens).sort());

  for (const kind of Object.keys(lightTokens)) {
    const cls = viewer.tokenClassName(kind).toLowerCase();
    assert.ok(
      cls.includes(`text-[${lightTokens[kind].toLowerCase()}]`),
      `light token mismatch for "${kind}": expected text-[${lightTokens[kind]}] in "${cls}"`,
    );
    assert.ok(
      cls.includes(`dark:text-[${darkTokens[kind].toLowerCase()}]`),
      `dark token mismatch for "${kind}": expected dark:text-[${darkTokens[kind]}] in "${cls}"`,
    );
  }

  // XML document detection & tokenization shared by Functions & Annotations and Capture PoC
  assert.equal(palette.isXmlDocument('<?xml version="1.0"?>\n<manifest/>'), true);
  assert.equal(palette.isXmlDocument("public class Foo {}", "Foo.java"), false);
  const xmlToks = viewer.tokenizeCodeLine('  <service android:name=".DnsFilterService">', true);
  assert.ok(xmlToks.some((t) => t.kind === "xml_tag" && t.text === "<service"));
  assert.ok(xmlToks.some((t) => t.kind === "xml_attr" && t.text === "android:name"));
  assert.ok(xmlToks.some((t) => t.kind === "string" && t.text === '".DnsFilterService"'));

  // Java @Override annotation, decoded inline comment & String -> class_ref
  const annToks = viewer.tokenizeCodeLine("    @Override // note", false);
  assert.ok(annToks.some((t) => t.kind === "annotation" && t.text === "@Override"));
  assert.ok(annToks.some((t) => t.kind === "comment" && t.text === "// note"));
  const decToks = viewer.tokenizeCodeLine('    dec(b, 123); // decoded: "r_67c7.dat"', false);
  assert.ok(decToks.some((t) => t.kind === "decoded_comment" && t.text.includes("r_67c7.dat")));
  const javaToks = viewer.tokenizeCodeLine('    public static String foo = "bar";', false);
  assert.ok(javaToks.some((t) => t.kind === "type" && t.text === "public"));
  assert.ok(javaToks.some((t) => t.kind === "class_ref" && t.text === "String"));
  assert.ok(javaToks.some((t) => t.kind === "string" && t.text === '"bar"'));
});

test("8. IDA pink WinAPI / IAT import classification and sentinel hex constants", () => {
  // Iconic IDA pink for OS/WinAPI imports vs IDA blue for regular user functions
  assert.equal(palette.RE_CODE_PALETTE.light.tokens.import_sym, "#d63384");
  assert.equal(palette.RE_CODE_PALETTE.dark.tokens.import_sym, "#f472b6");
  assert.equal(palette.RE_CODE_PALETTE.light.tokens.func, "#0969da");
  assert.equal(palette.RE_CODE_PALETTE.dark.tokens.func, "#58a6ff");

  // Import name normalization & CRT runtime detection
  const keys = palette.normalizeSymbolLookupKeys("USER32.dll!__imp_MessageBoxA@16");
  assert.ok(keys.includes("messageboxa"));
  assert.equal(palette.isCrtRuntimeLibrary("ucrtbase.dll"), true);
  assert.equal(palette.isCrtRuntimeLibrary("VCRUNTIME140.dll"), true);
  assert.equal(palette.isCrtRuntimeLibrary("USER32.dll"), false);
  assert.equal(palette.isCrtRuntimeLibrary("KERNEL32.dll"), false);

  // Common Win32 APIs render as import_sym (even without explicit IAT map), CRT stays lib_func, sub_* stays sub_ref
  const winLine = 'MessageBoxA(0, "x", "y", 0); ShowWindow(w, 1); TerminateProcess(h, 0xFFFFFFFF); memcmp(a, b, 4); sub_140CEC980();';
  const toks = viewer.tokenizeCodeLine(winLine, false);
  assert.equal(toks.find((t) => t.text === "MessageBoxA")?.kind, "import_sym");
  assert.equal(toks.find((t) => t.text === "ShowWindow")?.kind, "import_sym");
  assert.equal(toks.find((t) => t.text === "TerminateProcess")?.kind, "import_sym");
  assert.equal(toks.find((t) => t.text === "memcmp")?.kind, "lib_func");
  assert.equal(toks.find((t) => t.text === "sub_140CEC980")?.kind, "sub_ref");

  // Sentinel constants stay plain `number` (NOT underlined `addr_ref`); real VAs stay `addr_ref`
  assert.equal(toks.find((t) => t.text === "0xFFFFFFFF")?.kind, "number");
  const vaToks = viewer.tokenizeCodeLine("call(0x140001000, 0xffffffff81000000, 0xFFFFFFFFFFFFFFFF);", false);
  assert.equal(vaToks.find((t) => t.text === "0x140001000")?.kind, "addr_ref");
  assert.equal(vaToks.find((t) => t.text === "0xffffffff81000000")?.kind, "addr_ref");
  assert.equal(vaToks.find((t) => t.text === "0xFFFFFFFFFFFFFFFF")?.kind, "number");

  // Custom unknown DLL import supplied via symbolKinds map classifies as import_sym
  const customMap = new Map([["myrarevendorapi", "dynamic_api"]]);
  const customToks = viewer.tokenizeCodeLine("MyRareVendorApi(1);", false, customMap);
  assert.equal(customToks.find((t) => t.text === "MyRareVendorApi")?.kind, "import_sym");
});
