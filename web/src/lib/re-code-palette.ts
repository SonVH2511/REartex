// Single source of truth for REartex code syntax highlighting & PoC frame styling.
// Shared identically by:
//   1. `RECodeViewer` (Functions & Annotations — pseudocode, XML, disassembly, Sticky Scroll)
//   2. `REPoCFrame` & `REPoCCaptureDialog` (manual UI Capture PoC preview & canvas fallback)
//   3. `/poc-render` headless capture route (`POST /api/tasks/{id}/re/pocs/capture` & `re_capture_poc`)
//
// Calibrated on GitHub Light (default for client reports — crisp, print-safe) and
// GitHub Dark while preserving distinct disassembler call origins (entry, user, native/lib, OS API).

export type CodeTokenKind =
  | "plain"
  | "comment"
  | "decoded_comment"
  | "string"
  | "control"
  | "type"
  | "macro"
  | "class_ref"
  | "annotation"
  | "xml_tag"
  | "xml_attr"
  | "entry_func"
  | "func"
  | "lib_func"
  | "import_sym"
  | "sub_ref"
  | "global_sym"
  | "label_ref"
  | "stack_var"
  | "number"
  | "addr_ref"
  | "var"
  | "op"
  | "asm_addr"
  | "asm_bytes"
  | "asm_branch"
  | "asm_move"
  | "asm_alu"
  | "asm_reg";

export type CodePaletteTheme = "light" | "dark";

export interface CodeThemeSurface {
  bg: string;
  gutterBg: string;
  gutterBorder: string;
  gutterFg: string;
  stickyBg: string;
  stickyGutterBg: string;
  stickyGutterFg: string;
  stickyBorder: string;
  stickyShadow: string;
  headerBg: string;
  headerFg: string;
  border: string;
  textFg: string;
  tokens: Record<CodeTokenKind, string>;
}

export const RE_CODE_PALETTE: Record<CodePaletteTheme, CodeThemeSurface> = {
  light: {
    bg: "#ffffff",
    gutterBg: "#f6f8fa",
    gutterBorder: "#e5e7eb",
    gutterFg: "#6e7781",
    stickyBg: "#f8fafc",
    stickyGutterBg: "#f1f5f9",
    stickyGutterFg: "#57606a",
    stickyBorder: "#d0d7de",
    stickyShadow: "0 2px 4px rgba(31, 35, 40, 0.06)",
    headerBg: "#f6f8fa",
    headerFg: "#24292f",
    border: "#d0d7de",
    textFg: "#1f2328",
    tokens: {
      plain: "#1f2328",
      comment: "#57606a",
      decoded_comment: "#0f766e",
      string: "#0a3069",
      control: "#cf222e",
      type: "#cf222e",
      macro: "#0f766e",
      class_ref: "#953800",
      annotation: "#8250df",
      xml_tag: "#116329",
      xml_attr: "#0550ae",
      entry_func: "#047857",
      func: "#0969da",
      lib_func: "#0e7490",
      import_sym: "#d63384",
      sub_ref: "#0969da",
      global_sym: "#953800",
      label_ref: "#953800",
      stack_var: "#0550ae",
      number: "#0550ae",
      addr_ref: "#0550ae",
      var: "#1f2328",
      op: "#57606a",
      asm_addr: "#6e7781",
      asm_bytes: "#57606a",
      asm_branch: "#cf222e",
      asm_move: "#0550ae",
      asm_alu: "#0a3069",
      asm_reg: "#6639ba",
    },
  },
  dark: {
    bg: "#16191e",
    gutterBg: "#13161b",
    gutterBorder: "#2d323b",
    gutterFg: "#6e7681",
    stickyBg: "#1a1e26",
    stickyGutterBg: "#141820",
    stickyGutterFg: "#8b949e",
    stickyBorder: "#30363d",
    stickyShadow: "0 3px 10px -2px rgba(0, 0, 0, 0.45)",
    headerBg: "#161b22",
    headerFg: "#c9d1d9",
    border: "#30363d",
    textFg: "#e6edf3",
    tokens: {
      plain: "#e6edf3",
      comment: "#8b949e",
      decoded_comment: "#4ec9b0",
      string: "#a5d6ff",
      control: "#ff7b72",
      type: "#ff7b72",
      macro: "#56d4dd",
      class_ref: "#ffa657",
      annotation: "#d2a8ff",
      xml_tag: "#7ee787",
      xml_attr: "#79c0ff",
      entry_func: "#34d399",
      func: "#58a6ff",
      lib_func: "#22d3ee",
      import_sym: "#f472b6",
      sub_ref: "#58a6ff",
      global_sym: "#ffa657",
      label_ref: "#ffa657",
      stack_var: "#79c0ff",
      number: "#79c0ff",
      addr_ref: "#79c0ff",
      var: "#e6edf3",
      op: "#9198a1",
      asm_addr: "#7d8590",
      asm_bytes: "#8b949e",
      asm_branch: "#ff7b72",
      asm_move: "#79c0ff",
      asm_alu: "#58a6ff",
      asm_reg: "#d2a8ff",
    },
  },
};

export interface SimpleCodeToken {
  kind: CodeTokenKind;
  text: string;
}

const XML_LINE_TOKEN_RE =
  /(<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<\/?[A-Za-z_][A-Za-z0-9_.:-]*|\s+[A-Za-z_][A-Za-z0-9_.:-]*(?==)|"[^"]*"|'[^']*'|\/?>)/g;

/** Detects XML documents such as decoded AndroidManifest.xml or resource manifests. */
export function isXmlDocument(code: string, symbolName?: string): boolean {
  if (symbolName && /\.xml$/i.test(symbolName.trim())) return true;
  if (!code) return false;
  const lines = code.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < Math.min(lines.length, 6); i++) {
    const t = lines[i].trim();
    if (!t) continue;
    if (t.startsWith("<?xml") || /^<!--/.test(t)) return true;
    return /^<(?:manifest|resources|application|vector|selector|network-security-config|paths|configuration|assembly)\b/i.test(
      t,
    );
  }
  return false;
}

/** Tokenizes a single XML line using the shared RE_CODE_PALETTE token kinds. */
export function tokenizeXmlLine(rawLine: string, tabSpaces = "  "): SimpleCodeToken[] {
  const line = rawLine.replace(/\t/g, tabSpaces);
  if (line.length === 0) return [];
  const out: SimpleCodeToken[] = [];
  let last = 0;
  XML_LINE_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null = XML_LINE_TOKEN_RE.exec(line);
  while (m !== null) {
    if (m.index > last) {
      out.push({ kind: "plain", text: line.slice(last, m.index) });
    }
    const tok = m[0];
    if (tok.startsWith("<!--") || tok.startsWith("<?")) {
      out.push({ kind: "comment", text: tok });
    } else if (tok.startsWith('"') || tok.startsWith("'")) {
      out.push({ kind: "string", text: tok });
    } else if (tok.startsWith("<") || tok === ">" || tok === "/>") {
      out.push({ kind: "xml_tag", text: tok });
    } else {
      const leadWs = tok.match(/^\s+/)?.[0] ?? "";
      if (leadWs) out.push({ kind: "plain", text: leadWs });
      out.push({ kind: "xml_attr", text: tok.slice(leadWs.length) });
    }
    last = m.index + tok.length;
    m = XML_LINE_TOKEN_RE.exec(line);
  }
  if (last < line.length) {
    out.push({ kind: "plain", text: line.slice(last) });
  }
  return out;
}

/** Matches internal managed-overlay comment headers hidden by default in PoC captures. */
export function isOverlayMetaLine(line: string): boolean {
  return (
    /^\s*\/\/\s*\[renamed from\s+/i.test(line) ||
    /^\s*<!--\s*REartex Binary AXML Decoder:/i.test(line)
  );
}

/** Recommended monospace font stack matching REartex viewer & crisp PoC exports. */
export const RE_CODE_FONT_STACK =
  '"Cascadia Mono", "Fira Code", Consolas, "JetBrains Mono", ui-monospace, SFMono-Regular, monospace';

const CRT_LIBRARY_RE =
  /^(?:msvcrt|msvcp\d*|msvcr\d*|ucrtbase|vcruntime\d*|concrt\d*|api-ms-win-crt-|libc\.so|libm\.so|libstdc\+\+|libgcc_s|libpthread)/i;

/** Returns true when an import library is a C/C++ runtime (stdlib) rather than an OS/Win32 API DLL. */
export function isCrtRuntimeLibrary(library?: string): boolean {
  if (!library) return false;
  const base = library.trim().replace(/^.*[/\\]/, "");
  return CRT_LIBRARY_RE.test(base);
}

/**
 * Normalizes a disassembler / IAT / PLT symbol name into lookup keys (strips `dll!`,
 * `cs:`/`ds:`, `__imp_`/`imp_`/`j_`, `@plt`, and stdcall `@<bytes>` suffixes).
 */
export function normalizeSymbolLookupKeys(raw?: string): string[] {
  if (!raw) return [];
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return [];
  const keys = new Set<string>([trimmed]);

  let stripped = trimmed;
  const bangIdx = stripped.lastIndexOf("!");
  if (bangIdx >= 0 && bangIdx + 1 < stripped.length) {
    stripped = stripped.slice(bangIdx + 1);
    keys.add(stripped);
  }
  stripped = stripped.replace(/^(?:cs|ds|es|fs|gs|ss):/, "");
  keys.add(stripped);
  stripped = stripped.replace(/^(?:j_)?(?:__imp_|_imp_|imp_)+/, "");
  keys.add(stripped);
  stripped = stripped.replace(/@plt$/i, "");
  keys.add(stripped);
  const noStdcall = stripped.replace(/@\d+$/, "");
  if (noStdcall.length >= 2) keys.add(noStdcall);
  const noUnderscore = noStdcall.startsWith("_") && noStdcall.length >= 4 ? noStdcall.slice(1) : "";
  if (noUnderscore && !noUnderscore.startsWith("_")) keys.add(noUnderscore);

  const lastDot = stripped.lastIndexOf(".");
  if (lastDot > 0 && lastDot < stripped.length - 1) {
    const shortMethod = stripped.slice(lastDot + 1);
    if (shortMethod.length >= 2) keys.add(shortMethod);
    const prevDot = stripped.lastIndexOf(".", lastDot - 1);
    keys.add(prevDot >= 0 ? stripped.slice(prevDot + 1) : stripped);
  }
  const lastScope = stripped.lastIndexOf("::");
  if (lastScope > 0 && lastScope < stripped.length - 2) {
    const shortFn = stripped.slice(lastScope + 2);
    if (shortFn.length >= 2) keys.add(shortFn);
  }
  return Array.from(keys);
}
