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

export interface REPoCFrameProps {
  code: string;
  language?: "pseudocode" | "asm";
  symbolName?: string;
  startLine: number;
  endLine: number;
  theme?: CodePaletteTheme;
  includeStickyScope?: boolean;
  stripOverlayMeta?: boolean;
  showHeader?: boolean;
  header?: string;
  widthPx?: number;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind> | Record<string, DisasmCodeKind>;
  /** Set by `/poc-render` once fonts + frame layout have stabilized for Playwright capture. */
  ready?: boolean;
  id?: string;
  /** When true, stretches to container width instead of locking to `widthPx` (for modal preview). */
  fluid?: boolean;
}

export const MAX_POC_CAPTURE_LINES = 150;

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

export function computePoCSlice(opts: {
  code: string;
  language: "pseudocode" | "asm";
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
      if (opts.stripOverlayMeta && isOverlayMetaLine(txt)) {
        continue;
      }
      bodyLines.push({
        lineNo: ln,
        text: txt,
        tokens: tokenizeCodeLine(txt, isXml, opts.symbolKinds, "    "),
      });
    }
  }

  let stickyLines: StickyScope[] = [];
  if (opts.includeStickyScope && bodyLines.length > 0) {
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
  symbolName,
  startLine,
  endLine,
  theme = "light",
  includeStickyScope = true,
  stripOverlayMeta = true,
  showHeader = false,
  header,
  widthPx = 1160,
  symbolKinds,
  ready = true,
  id = "poc-shot",
  fluid = false,
}: REPoCFrameProps) {
  const palette = RE_CODE_PALETTE[theme === "dark" ? "dark" : "light"];
  const kindMap = React.useMemo(() => normalizeSymbolKindsMap(symbolKinds), [symbolKinds]);
  const computed = React.useMemo(
    () =>
      computePoCSlice({
        code,
        language,
        symbolName,
        startLine,
        endLine,
        includeStickyScope,
        stripOverlayMeta,
        symbolKinds: kindMap,
      }),
    [code, language, symbolName, startLine, endLine, includeStickyScope, stripOverlayMeta, kindMap],
  );

  const cleanHeader = showHeader ? (header || symbolName || "").trim() : "";
  const clampedWidth = Math.max(720, Math.min(1600, Math.round(widthPx || 1160)));

  return (
    <div
      id={id}
      data-poc-ready={ready ? "1" : "0"}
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
      {cleanHeader && (
        <div
          style={{
            background: palette.headerBg,
            color: palette.headerFg,
            borderBottom: `1px solid ${palette.border}`,
            padding: "5px 12px",
            fontFamily: '"Segoe UI", system-ui, -apple-system, sans-serif',
            fontSize: "11.5px",
            fontWeight: 500,
            lineHeight: "18px",
            whiteSpace: "nowrap",
            overflow: "hidden",
            textOverflow: "ellipsis",
          }}
        >
          {cleanHeader}
        </div>
      )}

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
            {computed.bodyLines.map((item) => (
              <tr key={item.lineNo}>
                <td
                  style={{
                    width: `${computed.gutterPx}px`,
                    padding: "0 11px 0 6px",
                    textAlign: "right",
                    verticalAlign: "top",
                    fontSize: `${computed.fontPx}px`,
                    lineHeight: `${computed.lineHeightPx}px`,
                    color: palette.gutterFg,
                    background: palette.gutterBg,
                    borderRight: `1px solid ${palette.gutterBorder}`,
                    fontVariantNumeric: "tabular-nums",
                    userSelect: "none",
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
                    color: palette.textFg,
                    whiteSpace: "pre-wrap",
                    overflowWrap: "anywhere",
                    wordBreak: "break-word",
                  }}
                >
                  {renderTokens(item.tokens, palette.tokens)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
