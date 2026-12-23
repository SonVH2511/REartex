"use client";

import * as React from "react";

import {
  type CodeToken,
  parseAsmDocument,
  tokenizeCodeLine,
} from "@/components/re-code-viewer";
import {
  type CodePaletteTheme,
  isOverlayMetaLine,
  isXmlDocument,
  RE_CODE_FONT_STACK,
  RE_CODE_PALETTE,
} from "@/lib/re-code-palette";
import {
  deriveEnclosingClassHint,
  extractAsmStickyScopes,
  extractCodeStickyScopes,
  getActiveStickyScopes,
  type StickyScope,
} from "@/lib/re-sticky-scroll";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";

export type PoCCalloutTone = "amber" | "red" | "green" | "blue";

export interface PoCCallout {
  line: number;
  label: string;
  tone?: PoCCalloutTone;
}

export interface REPoCFrameProps {
  code: string;
  language?: "pseudocode" | "asm" | "snippet";
  snippetLanguage?: string;
  symbolName?: string;
  startLine: number;
  endLine: number;
  theme?: CodePaletteTheme;
  includeStickyScope?: boolean;
  stripOverlayMeta?: boolean;
  widthPx?: number;
  /** Shrinks the frame width tightly around the longest visible line (560..cap) for crisper Word readability. */
  autoWidth?: boolean;
  /** 1-based line numbers inside [startLine, endLine] to highlight softly. */
  highlightLines?: number[];
  /** Optional inline arrow callouts (`← label`) rendered at the end of the target line. */
  callouts?: PoCCallout[];
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind> | Record<string, DisasmCodeKind>;
  /** Set by `/poc-render` once fonts + frame layout have stabilized for Playwright capture. */
  ready?: boolean;
  id?: string;
  /** When true, stretches to container width instead of locking to `widthPx` (for modal preview). */
  fluid?: boolean;
}

interface HighlightStyle {
  rowBg: string;
  gutterBg: string;
  accent: string;
  badgeBg: string;
  badgeBorder: string;
  badgeFg: string;
}

function getHighlightStyle(tone: PoCCalloutTone | undefined, dark: boolean): HighlightStyle {
  switch (tone) {
    case "red":
      return dark
        ? { rowBg: "rgba(248, 81, 73, 0.16)", gutterBg: "rgba(248, 81, 73, 0.24)", accent: "#F85149", badgeBg: "rgba(248, 81, 73, 0.22)", badgeBorder: "rgba(248, 81, 73, 0.55)", badgeFg: "#FFA198" }
        : { rowBg: "#FFEBE9", gutterBg: "#FFD8D3", accent: "#CF222E", badgeBg: "#FFDCE0", badgeBorder: "#F3A1A8", badgeFg: "#A40E26" };
    case "green":
      return dark
        ? { rowBg: "rgba(63, 185, 80, 0.16)", gutterBg: "rgba(63, 185, 80, 0.24)", accent: "#3FB950", badgeBg: "rgba(63, 185, 80, 0.22)", badgeBorder: "rgba(63, 185, 80, 0.55)", badgeFg: "#7EE787" }
        : { rowBg: "#DAFBE1", gutterBg: "#C2F2CC", accent: "#1A7F37", badgeBg: "#C9F5D3", badgeBorder: "#82D896", badgeFg: "#116329" };
    case "blue":
      return dark
        ? { rowBg: "rgba(56, 139, 253, 0.16)", gutterBg: "rgba(56, 139, 253, 0.24)", accent: "#58A6FF", badgeBg: "rgba(56, 139, 253, 0.22)", badgeBorder: "rgba(56, 139, 253, 0.55)", badgeFg: "#A5D6FF" }
        : { rowBg: "#DDF4FF", gutterBg: "#C1E9FF", accent: "#0969DA", badgeBg: "#CBEAFF", badgeBorder: "#80C4F8", badgeFg: "#0550AE" };
    default:
      return dark
        ? { rowBg: "rgba(210, 153, 34, 0.18)", gutterBg: "rgba(210, 153, 34, 0.26)", accent: "#D29922", badgeBg: "rgba(210, 153, 34, 0.24)", badgeBorder: "rgba(210, 153, 34, 0.55)", badgeFg: "#F0C674" }
        : { rowBg: "#FFF8C5", gutterBg: "#FCEFA3", accent: "#D4A72C", badgeBg: "#FFF1A8", badgeBorder: "#E5C158", badgeFg: "#7A5600" };
  }
}

export function computeAutoPoCWidth(
  computed: ComputedPoCSlice,
  calloutByLine: ReadonlyMap<number, PoCCallout>,
  maxCapPx?: number,
): number {
  let maxChars = 0;
  for (const sc of computed.stickyLines) {
    const len = (sc.text || "").replace(/\t/g, "    ").length;
    if (len > maxChars) maxChars = len;
  }
  for (const item of computed.bodyLines) {
    const textLen = item.tokens.reduce((acc, tk) => acc + tk.text.length, 0);
    const callout = calloutByLine.get(item.lineNo);
    const extra = callout ? callout.label.length + 7 : 0;
    if (textLen + extra > maxChars) maxChars = textLen + extra;
  }
  const cap = maxCapPx && maxCapPx > 0 ? Math.max(560, Math.min(1600, Math.round(maxCapPx))) : 1280;
  const est = computed.gutterPx + 38 + Math.ceil(maxChars * computed.fontPx * 0.62);
  return Math.max(560, Math.min(cap, est));
}

export const MAX_POC_CAPTURE_LINES = 90;

export function normalizeSymbolKindsMap(
  input?: ReadonlyMap<string, DisasmCodeKind> | Record<string, DisasmCodeKind>,
): ReadonlyMap<string, DisasmCodeKind> | undefined {
  if (!input) return undefined;
  if (input instanceof Map) return input;
  const entries = Object.entries(input);
  if (entries.length === 0) return undefined;
  const map = new Map<string, DisasmCodeKind>();
  for (const [k, v] of entries) {
    if (v === "entry" || v === "user" || v === "native_lib" || v === "dynamic_api") {
      map.set(k.toLowerCase(), v);
    }
  }
  return map.size > 0 ? map : undefined;
}

export interface ComputedPoCSlice {
  isXml: boolean;
  stickyLines: StickyScope[];
  bodyLines: Array<{ lineNo: number; text: string; tokens: CodeToken[] }>;
  fontPx: number;
  lineHeightPx: number;
  gutterPx: number;
}

// Snippets are untrusted excerpts. Preserve text and spacing; never parse them as HTML.
export function snippetTokens(raw: string, language?: string): CodeToken[] {
  const text = raw.replace(/\t/g, "    ");
  const plain = (t: string): CodeToken => ({ kind: "plain", text: t });
  if (language === "http") {
    const field = /^([\w-]+:|HTTP\/[\d.]+|[A-Z]+(?= ))/.exec(text);
    return field ? [{ kind: "control", text: field[0] }, plain(text.slice(field[0].length))] : [plain(text)];
  }
  if (language === "hexdump") {
    const m = /^(\s*(?:0x)?[0-9a-fA-F]{4,16}:?)(\s+)((?:[0-9a-fA-F]{2}\s+)+)(.*)$/.exec(text);
    if (!m) return [plain(text)];
    const out: CodeToken[] = [
      { kind: "asm_addr", text: m[1] },
      plain(m[2]),
      { kind: "asm_bytes", text: m[3] },
    ];
    if (m[4]) {
      const ascii = /^(\s*)(\|.*\|)$/.exec(m[4]);
      if (ascii) {
        if (ascii[1]) out.push(plain(ascii[1]));
        out.push({ kind: "string", text: ascii[2] });
      } else {
        out.push(plain(m[4]));
      }
    }
    return out;
  }
  if (language === "asm") {
    const tokens: CodeToken[] = [];
    const asmRe =
      /(?:;|\/\/).*$|^\s*(?:\.[a-zA-Z0-9_]+:)?(?:0x)?[0-9a-fA-F]{4,16}:|"(?:\\.|[^"\\])*"|'[^']*'|\b(?:call|jmp|je|jne|jz|jnz|jg|jge|jl|jle|ja|jae|jb|jbe|jo|jno|js|jns|jp|jnp|jcxz|jecxz|jrcxz|loop|loope|loopne|ret|retn|iret|iretd|iretq|syscall|sysenter|int|int3|ud2|br|bl|blr|cbz|cbnz|tbz|tbnz|b(?:\.[a-z]+)?)\b|\b(?:mov|movzx|movsx|movsxd|movabs|lea|push|pop|xchg|cmov[a-z]+|set[a-z]+|ldr|str|stp|ldp|adr|adrp)\b|\b(?:add|sub|adc|sbb|mul|imul|div|idiv|inc|dec|neg|not|and|or|xor|shl|shr|sal|sar|rol|ror|rcl|rcr|cmp|test|bt|bts|btr|btc|nop|cdq|cqo|cbw|cwde|cdqe)\b|\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|10|11|12|13|14|15)[dwb]?|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|[abcd][hlx]|[sd]il?|[bs]pl?|[xyz]mm\d+|cr\d+|dr\d+|[cdefgs]s|x\d{1,2}|w\d{1,2}|sp|lr|pc)\b|\b(?:0x[0-9a-fA-F]+|[0-9a-fA-F]+h|\d+)\b|\b(?:loc|sub|off|byte|word|dword|qword|unk|dat)_[0-9a-fA-F]+\b/gi;
    let offset = 0;
    for (const match of text.matchAll(asmRe)) {
      const start = match.index;
      if (start > offset) tokens.push(plain(text.slice(offset, start)));
      const part = match[0];
      offset = start + part.length;
      let kind: CodeToken["kind"] = "plain";
      if (part.startsWith(";") || part.startsWith("//")) kind = "comment";
      else if (start === 0 && /:$/.test(part.trim())) kind = "asm_addr";
      else if (part[0] === '"' || part[0] === "'") kind = "string";
      else if (/^(?:loc|sub|off|byte|word|dword|qword|unk|dat)_/i.test(part)) kind = "label_ref";
      else if (/^(?:0x[0-9a-f]+|[0-9a-f]+h|\d+)$/i.test(part)) kind = "number";
      else if (/^(?:call|jmp|j[a-z]+|loop[a-z]*|ret[a-z]*|iret[a-z]*|syscall|sysenter|int3?|ud2|br|bl|blr|cbn?z|tbn?z|b(?:\.[a-z]+)?)$/i.test(part)) kind = "asm_branch";
      else if (/^(?:mov[a-z]*|lea|push|pop|xchg|cmov[a-z]+|set[a-z]+|ldr|str|stp|ldp|adrp?)$/i.test(part)) kind = "asm_move";
      else if (/^(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|1[0-5])[dwb]?|e(?:ax|bx|cx|dx|si|di|bp|sp|ip)|[abcd][hlx]|[sd]il?|[bs]pl?|[xyz]mm\d+|cr\d+|dr\d+|[cdefgs]s|x\d{1,2}|w\d{1,2}|sp|lr|pc)$/i.test(part)) kind = "asm_reg";
      else kind = "asm_alu";
      tokens.push({ kind, text: part });
    }
    if (offset < text.length) tokens.push(plain(text.slice(offset)));
    return tokens;
  }
  if (language === "llvm") {
    const tokens: CodeToken[] = [];
    const llvmRe =
      /;.*$|"(?:\\.|[^"\\])*"|@[\w.$"-]+|%[\w.$"-]+|\b(?:define|declare|ret|br|switch|unreachable|resume|invoke|call|tail|musttail|icmp|fcmp|phi|select|alloca|load|store|getelementptr|inbounds|bitcast|inttoptr|ptrtoint|trunc|zext|sext|add|sub|mul|udiv|sdiv|urem|srem|shl|lshr|ashr|and|or|xor|nsw|nuw|exact|align|to|label|null|undef|poison|true|false|eq|ne|ugt|uge|ult|ule|sgt|sge|slt|sle)\b|\b(?:void|ptr|i1|i8|i16|i32|i64|i128|half|float|double|x86_fp80)\b|-?\b(?:0x[0-9a-fA-F]+|\d+)\b/g;
    let offset = 0;
    for (const match of text.matchAll(llvmRe)) {
      const start = match.index;
      if (start > offset) tokens.push(plain(text.slice(offset, start)));
      const part = match[0];
      offset = start + part.length;
      let kind: CodeToken["kind"] = "control";
      if (part[0] === ";") kind = "comment";
      else if (part[0] === '"') kind = "string";
      else if (part[0] === "@") kind = "global_sym";
      else if (part[0] === "%") kind = "var";
      else if (/^-?(?:0x[0-9a-fA-F]+|\d+)$/.test(part)) kind = "number";
      else if (/^(?:void|ptr|i1|i8|i16|i32|i64|i128|half|float|double|x86_fp80)$/.test(part)) kind = "type";
      else if (/^(?:add|sub|mul|udiv|sdiv|urem|srem|shl|lshr|ashr|and|or|xor|trunc|zext|sext|bitcast|inttoptr|ptrtoint|load|store|alloca|getelementptr|phi|select)$/.test(part)) kind = "asm_alu";
      tokens.push({ kind, text: part });
    }
    if (offset < text.length) tokens.push(plain(text.slice(offset)));
    return tokens;
  }
  const json = language === "json";
  if (!json && language !== "shell" && language !== "powershell") return [plain(text)];
  const pattern = json
    ? /"(?:\\.|[^"\\])*"|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b|\b(?:true|false|null)\b/g
    : /"(?:\\.|[^"\\])*"|'[^']*'|(?:^|(?<=\s))#.*|\$[\w:]+|(?:^|(?<=\s))--?[\w-]+|\b\d+\b/g;
  const tokens: CodeToken[] = [];
  let offset = 0;
  for (const match of text.matchAll(pattern)) {
    const start = match.index;
    if (start > offset) tokens.push(plain(text.slice(offset, start)));
    const part = match[0];
    offset = start + part.length;
    let kind: CodeToken["kind"] = "control";
    if (part[0] === "#") kind = "comment";
    else if (part[0] === "$") kind = "var";
    else if (/^-?\d/.test(part)) kind = "number";
    else if (part[0] === '"' || part[0] === "'") {
      kind = json && /^\s*:/.test(text.slice(offset)) ? "func" : "string";
    }
    tokens.push({ kind, text: part });
  }
  if (offset < text.length) tokens.push(plain(text.slice(offset)));
  return tokens;
}

export function computePoCSlice(opts: {
  code: string;
  language: "pseudocode" | "asm" | "snippet";
  snippetLanguage?: string;
  symbolName?: string;
  startLine: number;
  endLine: number;
  includeStickyScope: boolean;
  stripOverlayMeta: boolean;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
}): ComputedPoCSlice {
  const normalized = (opts.code || "").replace(/\r\n/g, "\n");
  const rawLines = normalized.length > 0 ? normalized.split("\n") : [];
  const total = rawLines.length;
  const s = total > 0 ? Math.max(1, Math.min(Math.floor(opts.startLine || 1), total)) : 1;
  const e =
    total > 0
      ? Math.max(s, Math.min(Math.floor(opts.endLine || s + 35), s + MAX_POC_CAPTURE_LINES - 1, total))
      : 0;

  const isXml = opts.language === "pseudocode" && isXmlDocument(normalized, opts.symbolName);

  const bodyLines: Array<{ lineNo: number; text: string; tokens: CodeToken[] }> = [];
  if (opts.language === "asm" && total > 0) {
    const asmRows = parseAsmDocument(normalized, opts.symbolKinds);
    const slice = rawLines.slice(s - 1, e);
    for (let i = 0; i < slice.length; i++) {
      const lnNo = s + i;
      const text = slice[i] ?? "";
      const row = asmRows[lnNo - 1];
      let tokens: CodeToken[];
      if (row && row.type === "insn") {
        tokens = [];
        if (row.addr) tokens.push({ kind: "asm_addr", text: `${row.addr}  ` });
        if (row.dataLabel) tokens.push({ kind: "global_sym", text: `${row.dataLabel}  ` });
        if (row.mnemonic) {
          tokens.push({ kind: row.opKind, text: `${row.mnemonic.padEnd(7, " ")} ` });
        }
        tokens.push(...row.operands);
      } else if (row && row.type === "proc_dir") {
        tokens = [
          { kind: "asm_addr", text: `${row.addr}  ` },
          { kind: "func", text: `${row.symName} ` },
          { kind: "control", text: row.directive },
        ];
      } else if (row && row.type === "label") {
        tokens = [
          { kind: "asm_addr", text: `${row.addr}  ` },
          { kind: "label_ref", text: `${row.labelName}:` },
          ...(row.xrefComment ? [{ kind: "comment" as const, text: ` ${row.xrefComment}` }] : []),
        ];
      } else if (row && row.type === "stub_def") {
        tokens = [
          { kind: "asm_addr", text: `${row.addr}  ` },
          { kind: "stack_var", text: `${row.varName} = ` },
          ...row.rhsTokens,
        ];
      } else if (row && row.type === "addr_comment") {
        tokens = [
          { kind: "asm_addr", text: `${row.addr}  ` },
          { kind: "comment", text: row.comment },
        ];
      } else if (row && "tokens" in row && Array.isArray(row.tokens)) {
        tokens = row.tokens;
      } else {
        tokens = [{ kind: "plain", text: text.replace(/\t/g, "    ") }];
      }
      bodyLines.push({ lineNo: lnNo, text, tokens });
    }
  } else {
    for (let ln = s; ln <= e; ln++) {
      const txt = rawLines[ln - 1] ?? "";
      if (opts.language !== "snippet" && opts.stripOverlayMeta && isOverlayMetaLine(txt)) {
        continue;
      }
      bodyLines.push({
        lineNo: ln,
        text: txt,
        tokens: opts.language === "snippet"
          ? snippetTokens(txt, opts.snippetLanguage)
          : tokenizeCodeLine(txt, isXml, opts.symbolKinds, "    "),
      });
    }
  }

  let stickyLines: StickyScope[] = [];
  if (opts.language !== "snippet" && opts.includeStickyScope && bodyLines.length > 0) {
    const topIdx = bodyLines[0].lineNo - 1;
    if (opts.language === "pseudocode") {
      const allScopes = extractCodeStickyScopes(normalized);
      const classHint = deriveEnclosingClassHint(opts.symbolName, normalized);
      const base = getActiveStickyScopes(allScopes, topIdx, classHint ? 2 : 3);
      if (classHint && (base.length > 0 || topIdx > 0)) {
        stickyLines = [
          {
            lineIdx: -1,
            endLineIdx: Math.max(0, total - 1),
            text: `${classHint} {`,
            kind: "class",
            depth: 0,
          },
          ...base,
        ];
      } else {
        stickyLines = base;
      }
    } else {
      const asmRows = parseAsmDocument(normalized, opts.symbolKinds);
      const allScopes = extractAsmStickyScopes(asmRows);
      stickyLines = getActiveStickyScopes(allScopes, topIdx, 2);
    }
  }

  const count = bodyLines.length + stickyLines.length;
  const fontPx = count >= 110 ? 11.0 : count >= 80 ? 11.5 : count >= 56 ? 12.0 : 12.5;
  const lineHeightPx = count >= 110 ? 15.5 : count >= 80 ? 16.5 : count >= 56 ? 17.5 : 18.5;
  const maxDigits = Math.max(2, String(Math.max(e, 1)).length);
  const gutterPx = Math.max(48, maxDigits * 8 + 24);

  return { isXml, stickyLines, bodyLines, fontPx, lineHeightPx, gutterPx };
}

function renderTokens(tokens: CodeToken[], tokenColors: Record<CodeToken["kind"], string>) {
  if (tokens.length === 0) return "\u00a0";
  return tokens.map((tk, i) => (
    <span
      key={i}
      style={{
        color: tokenColors[tk.kind] ?? tokenColors.plain,
        fontStyle: tk.kind === "comment" || tk.kind === "decoded_comment" ? "italic" : undefined,
        fontWeight: tk.kind === "decoded_comment" ? 500 : undefined,
      }}
    >
      {tk.text}
    </span>
  ));
}

/**
 * Pure, pixel-deterministic code evidence frame shared identically by:
 *   - `REPoCCaptureDialog` (live modal preview in Functions & Annotations)
 *   - `/poc-render` (headless Playwright capture invoked by `POST /api/tasks/{id}/re/pocs/capture`
 *     and internal agent tool `re_capture_poc`)
 *
 * Uses inline surface/token hex values directly from `RE_CODE_PALETTE[theme]` so light/dark
 * renders are completely independent of the viewer host's active Tailwind theme.
 */
export function REPoCFrame({
  code,
  language = "pseudocode",
  snippetLanguage,
  symbolName,
  startLine,
  endLine,
  theme = "light",
  includeStickyScope = true,
  stripOverlayMeta = true,
  widthPx = 1160,
  autoWidth = false,
  highlightLines,
  callouts,
  symbolKinds,
  ready = true,
  id = "poc-shot",
  fluid = false,
}: REPoCFrameProps) {
  const isDark = theme === "dark";
  const palette = RE_CODE_PALETTE[isDark ? "dark" : "light"];
  const kindMap = React.useMemo(() => normalizeSymbolKindsMap(symbolKinds), [symbolKinds]);
  const highlightSet = React.useMemo(() => {
    const set = new Set<number>();
    if (Array.isArray(highlightLines)) {
      for (const ln of highlightLines) {
        const n = Math.floor(Number(ln));
        if (n > 0) set.add(n);
      }
    }
    return set;
  }, [highlightLines]);
  const calloutByLine = React.useMemo(() => {
    const map = new Map<number, PoCCallout>();
    if (Array.isArray(callouts)) {
      for (const c of callouts) {
        const n = Math.floor(Number(c?.line));
        const label = String(c?.label ?? "").trim();
        if (n > 0 && label && !map.has(n)) {
          map.set(n, { line: n, label, tone: c.tone });
        }
      }
    }
    return map;
  }, [callouts]);
  const computed = React.useMemo(
    () =>
      computePoCSlice({
        code,
        language,
        snippetLanguage,
        symbolName,
        startLine,
        endLine,
        includeStickyScope,
        stripOverlayMeta,
        symbolKinds: kindMap,
      }),
    [code, language, snippetLanguage, symbolName, startLine, endLine, includeStickyScope, stripOverlayMeta, kindMap],
  );

  const clampedWidth = autoWidth
    ? computeAutoPoCWidth(computed, calloutByLine, widthPx)
    : Math.max(720, Math.min(1600, Math.round(widthPx || 1160)));

  return (
    <div
      id={id}
      data-poc-ready={ready ? "1" : "0"}
      data-poc-kind={language}
      style={{
        width: fluid ? "100%" : `${clampedWidth}px`,
        background: palette.bg,
        color: palette.textFg,
        border: `1px solid ${palette.border}`,
        overflow: "hidden",
        boxSizing: "border-box",
        fontFamily: RE_CODE_FONT_STACK,
        WebkitFontSmoothing: "antialiased",
        textRendering: "geometricPrecision",
      }}
    >
      {computed.stickyLines.length > 0 && (
        <div
          style={{
            background: palette.stickyBg,
            borderBottom: `1px solid ${palette.stickyBorder}`,
            boxShadow: palette.stickyShadow,
            padding: "2px 0",
            position: "relative",
            zIndex: 2,
          }}
        >
          <table style={{ width: "100%", borderCollapse: "collapse", tableLayout: "fixed" }}>
            <tbody>
              {computed.stickyLines.map((sc, idx) => {
                const isSynthetic = sc.lineIdx < 0;
                const scIsXml = sc.kind === "xml" || computed.isXml;
                const scTokens =
                  language === "pseudocode"
                    ? tokenizeCodeLine(sc.text, scIsXml, kindMap, "    ")
                    : [{ kind: "asm_move" as const, text: sc.text.replace(/\t/g, "    ") }];
                return (
                  <tr key={`${sc.kind}-${sc.lineIdx}-${idx}`}>
                    <td
                      style={{
                        width: `${computed.gutterPx}px`,
                        padding: "0 11px 0 6px",
                        textAlign: "right",
                        verticalAlign: "top",
                        fontSize: `${computed.fontPx}px`,
                        lineHeight: `${computed.lineHeightPx}px`,
                        color: palette.stickyGutterFg,
                        background: palette.stickyGutterBg,
                        borderRight: `1px solid ${palette.gutterBorder}`,
                        fontVariantNumeric: "tabular-nums",
                        userSelect: "none",
                      }}
                    >
                      {isSynthetic ? "·" : sc.lineIdx + 1}
                    </td>
                    <td
                      style={{
                        padding: "0 16px 0 14px",
                        verticalAlign: "top",
                        fontSize: `${computed.fontPx}px`,
                        lineHeight: `${computed.lineHeightPx}px`,
                        background: palette.stickyBg,
                        color: palette.textFg,
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                        fontStyle: isSynthetic ? "italic" : undefined,
                        opacity: isSynthetic ? 0.8 : 1,
                      }}
                    >
                      {renderTokens(scTokens, palette.tokens)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div style={{ padding: "6px 0 8px 0", background: palette.bg }}>
        <table style={{ width: "100%", borderCollapse: "collapse", tableLayout: "fixed" }}>
          <tbody>
            {computed.bodyLines.map((item) => {
              const callout = calloutByLine.get(item.lineNo);
              const isHighlighted = highlightSet.has(item.lineNo) || Boolean(callout);
              const hl = isHighlighted ? getHighlightStyle(callout?.tone, isDark) : null;
              return (
                <tr key={item.lineNo} data-highlighted={isHighlighted ? "1" : undefined}>
                  <td
                    style={{
                      width: `${computed.gutterPx}px`,
                      padding: "0 11px 0 6px",
                      textAlign: "right",
                      verticalAlign: "top",
                      fontSize: `${computed.fontPx}px`,
                      lineHeight: `${computed.lineHeightPx}px`,
                      color: hl ? hl.badgeFg : palette.gutterFg,
                      background: hl ? hl.gutterBg : palette.gutterBg,
                      boxShadow: hl ? `inset 3px 0 0 ${hl.accent}` : undefined,
                      borderRight: `1px solid ${palette.gutterBorder}`,
                      fontVariantNumeric: "tabular-nums",
                      userSelect: "none",
                      fontWeight: hl ? 600 : undefined,
                    }}
                  >
                    {item.lineNo}
                  </td>
                  <td
                    style={{
                      padding: "0 16px 0 14px",
                      verticalAlign: "top",
                      fontSize: `${computed.fontPx}px`,
                      lineHeight: `${computed.lineHeightPx}px`,
                      background: hl ? hl.rowBg : undefined,
                      color: palette.textFg,
                      whiteSpace: "pre-wrap",
                      overflowWrap: "anywhere",
                      wordBreak: "break-word",
                    }}
                  >
                    {renderTokens(item.tokens, palette.tokens)}
                    {callout && hl && (
                      <span
                        data-poc-callout="1"
                        style={{
                          display: "inline-block",
                          marginLeft: "12px",
                          padding: "0 7px",
                          borderRadius: "4px",
                          border: `1px solid ${hl.badgeBorder}`,
                          background: hl.badgeBg,
                          color: hl.badgeFg,
                          fontFamily: '"Segoe UI", system-ui, -apple-system, sans-serif',
                          fontSize: "11px",
                          fontWeight: 600,
                          lineHeight: `${Math.max(15, computed.lineHeightPx - 3)}px`,
                          verticalAlign: "baseline",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {"← "}{callout.label}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
