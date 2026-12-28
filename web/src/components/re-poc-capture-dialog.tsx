"use client";

import * as React from "react";
import { CameraIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { RECFGPocFrame } from "@/components/re-cfg-poc-frame";
import { type CodeToken, tokenizeCodeLine } from "@/components/re-code-viewer";
import {
  computePoCSlice,
  MAX_POC_CAPTURE_LINES,
  normalizeSymbolKindsMap,
  REPoCFrame,
} from "@/components/re-poc-frame";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { buildBasicBlocks } from "@/lib/re-cfg-layout";
import { type CodePaletteTheme, RE_CODE_FONT_STACK, RE_CODE_PALETTE } from "@/lib/re-code-palette";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";
import type { REPoCMedia } from "@/lib/types";

export type PoCCaptureLanguage = "pseudocode" | "asm" | "cfg" | "cfg_overview";

const BEHAVIOR_GROUPS = [
  { value: "loader", label: "Loader & Stage Execution" },
  { value: "persistence", label: "Persistence & Startup" },
  { value: "anti_analysis", label: "Anti-Analysis & Obfuscation" },
  { value: "c2", label: "C2 & Command Dispatch" },
  { value: "surveillance", label: "User Surveillance (Keylog/Screen/Clip)" },
  { value: "data_recovery", label: "Data Recovery / Credential Theft" },
  { value: "remote_exec", label: "Remote Execution / Injection" },
  { value: "plugin", label: "SDK & Plugin Loading" },
  { value: "lifecycle", label: "Lifecycle / Update / Cleanup" },
  { value: "other", label: "Other Verified Behavior" },
];

function wrapTokensForCanvas(
  ctx: CanvasRenderingContext2D,
  tokens: CodeToken[],
  maxWidth: number,
): CodeToken[][] {
  if (tokens.length === 0) return [[]];
  const rows: CodeToken[][] = [[]];
  let curW = 0;

  for (const tk of tokens) {
    let remaining = tk.text;
    while (remaining.length > 0) {
      const fullW = ctx.measureText(remaining).width;
      if (curW + fullW <= maxWidth || (curW === 0 && remaining.length === 1)) {
        rows[rows.length - 1].push({ kind: tk.kind, text: remaining });
        curW += fullW;
        break;
      }
      let lo = 0;
      let hi = remaining.length;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (curW + ctx.measureText(remaining.slice(0, mid)).width <= maxWidth) lo = mid;
        else hi = mid - 1;
      }
      if (lo === 0) {
        rows.push([]);
        curW = 0;
      } else {
        rows[rows.length - 1].push({ kind: tk.kind, text: remaining.slice(0, lo) });
        remaining = remaining.slice(lo);
        rows.push([]);
        curW = 0;
      }
    }
  }
  return rows;
}

function renderPoCSliceFallbackDataURL(opts: {
  code: string;
  language: "pseudocode" | "asm";
  symbolName?: string;
  startLine: number;
  endLine: number;
  theme: CodePaletteTheme;
  includeStickyScope: boolean;
  stripOverlayMeta: boolean;
  header?: string;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
}): string {
  const dpr = 2;
  const width = 1160;
  const palette = RE_CODE_PALETTE[opts.theme];
  const slice = computePoCSlice({
    code: opts.code,
    language: opts.language,
    symbolName: opts.symbolName,
    startLine: opts.startLine,
    endLine: opts.endLine,
    includeStickyScope: opts.includeStickyScope,
    stripOverlayMeta: opts.stripOverlayMeta,
    symbolKinds: opts.symbolKinds,
  });

  const padLeft = 14;
  const padRight = 16;
  const codeMaxW = width - slice.gutterPx - padLeft - padRight;
  const headerH = opts.header ? 28 : 0;

  const probe = document.createElement("canvas").getContext("2d");
  if (!probe) return "";
  probe.font = `400 ${slice.fontPx}px ${RE_CODE_FONT_STACK}`;

  const wrappedSticky = slice.stickyLines.map((sc) => {
    const scIsXml = sc.kind === "xml" || slice.isXml;
    const toks =
      opts.language === "pseudocode"
        ? tokenizeCodeLine(sc.text, scIsXml, opts.symbolKinds, "    ")
        : [{ kind: "asm_move" as const, text: sc.text.replace(/\t/g, "    ") }];
    return { sc, visualRows: wrapTokensForCanvas(probe, toks, codeMaxW) };
  });
  const stickyVisualCount = wrappedSticky.reduce((acc, s) => acc + s.visualRows.length, 0);
  const stickyH = stickyVisualCount > 0 ? stickyVisualCount * slice.lineHeightPx + 5 : 0;

  const wrappedBody = slice.bodyLines.map((item) => ({
    lineNo: item.lineNo,
    visualRows: wrapTokensForCanvas(probe, item.tokens, codeMaxW),
  }));
  const bodyVisualCount = wrappedBody.reduce((acc, b) => acc + b.visualRows.length, 0);
  const height = Math.ceil(headerH + stickyH + 6 + bodyVisualCount * slice.lineHeightPx + 8);

  const canvas = document.createElement("canvas");
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext("2d");
  if (!ctx) return "";
  ctx.scale(dpr, dpr);

  ctx.fillStyle = palette.bg;
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = palette.gutterBg;
  ctx.fillRect(0, headerH + stickyH, slice.gutterPx, height - headerH - stickyH);
  ctx.strokeStyle = palette.gutterBorder;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(slice.gutterPx + 0.5, headerH);
  ctx.lineTo(slice.gutterPx + 0.5, height);
  ctx.stroke();

  if (opts.header) {
    ctx.fillStyle = palette.headerBg;
    ctx.fillRect(0, 0, width, headerH);
    ctx.strokeStyle = palette.border;
    ctx.beginPath();
    ctx.moveTo(0, headerH - 0.5);
    ctx.lineTo(width, headerH - 0.5);
    ctx.stroke();
    ctx.fillStyle = palette.headerFg;
    ctx.font = '500 11.5px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(opts.header, 12, 18);
  }

  const drawRowTokens = (toks: CodeToken[], startX: number, baselineY: number, italicAll = false) => {
    let x = startX;
    for (const tk of toks) {
      const isDecoded = tk.kind === "decoded_comment";
      const italic = italicAll || tk.kind === "comment" || isDecoded;
      ctx.font = `${italic ? "italic " : ""}${isDecoded ? "500" : "400"} ${slice.fontPx}px ${RE_CODE_FONT_STACK}`;
      ctx.fillStyle = palette.tokens[tk.kind] ?? palette.textFg;
      ctx.fillText(tk.text, x, baselineY);
      x += ctx.measureText(tk.text).width;
    }
  };

  if (stickyH > 0) {
    ctx.fillStyle = palette.stickyBg;
    ctx.fillRect(0, headerH, width, stickyH);
    ctx.fillStyle = palette.stickyGutterBg;
    ctx.fillRect(0, headerH, slice.gutterPx, stickyH);
    ctx.strokeStyle = palette.gutterBorder;
    ctx.beginPath();
    ctx.moveTo(slice.gutterPx + 0.5, headerH);
    ctx.lineTo(slice.gutterPx + 0.5, headerH + stickyH);
    ctx.stroke();

    let rowY = headerH + 2;
    for (const entry of wrappedSticky) {
      const isSynth = entry.sc.lineIdx < 0;
      entry.visualRows.forEach((vRow, vIdx) => {
        const baselineY = rowY + slice.lineHeightPx * 0.76;
        if (vIdx === 0) {
          ctx.font = `400 ${slice.fontPx}px ${RE_CODE_FONT_STACK}`;
          ctx.fillStyle = palette.stickyGutterFg;
          ctx.textAlign = "right";
          ctx.fillText(isSynth ? "·" : String(entry.sc.lineIdx + 1), slice.gutterPx - 11, baselineY);
          ctx.textAlign = "left";
        }
        ctx.save();
        if (isSynth) ctx.globalAlpha = 0.8;
        drawRowTokens(vRow, slice.gutterPx + padLeft, baselineY, isSynth);
        ctx.restore();
        rowY += slice.lineHeightPx;
      });
    }
    ctx.strokeStyle = palette.stickyBorder;
    ctx.beginPath();
    ctx.moveTo(0, headerH + stickyH - 0.5);
    ctx.lineTo(width, headerH + stickyH - 0.5);
    ctx.stroke();
  }

  let bodyY = headerH + stickyH + 6;
  for (const item of wrappedBody) {
    item.visualRows.forEach((vRow, vIdx) => {
      const baselineY = bodyY + slice.lineHeightPx * 0.76;
      if (vIdx === 0) {
        ctx.font = `400 ${slice.fontPx}px ${RE_CODE_FONT_STACK}`;
        ctx.fillStyle = palette.gutterFg;
        ctx.textAlign = "right";
        ctx.fillText(String(item.lineNo), slice.gutterPx - 11, baselineY);
        ctx.textAlign = "left";
      }
      drawRowTokens(vRow, slice.gutterPx + padLeft, baselineY);
      bodyY += slice.lineHeightPx;
    });
  }

  ctx.strokeStyle = palette.border;
  ctx.lineWidth = 1;
  ctx.strokeRect(0.5, 0.5, width - 1, height - 1);
  return canvas.toDataURL("image/png");
}

async function renderCfgSvgFallbackDataURL(containerId: string, theme: CodePaletteTheme): Promise<string> {
  const host = document.getElementById(containerId);
  const svg = host?.querySelector("svg");
  if (!svg) return "";
  const cloned = svg.cloneNode(true) as SVGSVGElement;
  const vb = svg.viewBox.baseVal;
  const rect = svg.getBoundingClientRect();
  const w = Math.max(320, Math.round(vb?.width || rect.width || 1120));
  const h = Math.max(180, Math.round(vb?.height || rect.height || 640));
  cloned.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  cloned.setAttribute("width", String(w));
  cloned.setAttribute("height", String(h));

  const xml = new XMLSerializer().serializeToString(cloned);
  const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Failed to rasterize CFG SVG preview"));
      el.src = url;
    });
    const dpr = 2;
    const canvas = document.createElement("canvas");
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    if (!ctx) return "";
    ctx.scale(dpr, dpr);
    ctx.fillStyle = RE_CODE_PALETTE[theme].bg;
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(img, 0, 0, w, h);
    return canvas.toDataURL("image/png");
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function REPoCCaptureDialog({
  open,
  onOpenChange,
  taskId,
  artifactId,
  artifactName,
  symbolId,
  symbolName,
  vaHex,
  sourceTool,
  initialLanguage = "pseudocode",
  pseudocodeText = "",
  disasmText = "",
  linearText = "",
  symbolKinds,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  artifactId?: number;
  artifactName?: string;
  symbolId?: number;
  symbolName?: string;
  vaHex?: string;
  sourceTool?: string;
  initialLanguage?: PoCCaptureLanguage;
  pseudocodeText?: string;
  disasmText?: string;
  linearText?: string;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
  onSaved?: (poc: REPoCMedia) => void;
}) {
  const hasPseudo = Boolean(pseudocodeText.trim());
  const asmSource = disasmText.trim() ? disasmText : linearText;
  const hasAsm = Boolean(asmSource.trim());
  const cfgParsed = React.useMemo(
    () => (disasmText.trim() ? buildBasicBlocks(disasmText, symbolName || "function") : { blocks: [], edges: [] }),
    [disasmText, symbolName],
  );
  const hasCfg = cfgParsed.blocks.length > 0;

  const resolveInitialLang = React.useCallback((): PoCCaptureLanguage => {
    if (initialLanguage === "cfg" && hasCfg) return "cfg";
    if (initialLanguage === "cfg_overview" && hasCfg) return "cfg_overview";
    if (initialLanguage === "asm" && hasAsm) return "asm";
    if (initialLanguage === "pseudocode" && hasPseudo) return "pseudocode";
    if (hasPseudo) return "pseudocode";
    if (hasCfg) return "cfg";
    if (hasAsm) return "asm";
    return "pseudocode";
  }, [hasAsm, hasCfg, hasPseudo, initialLanguage]);

  const [captureLang, setCaptureLang] = React.useState<PoCCaptureLanguage>(() => resolveInitialLang());
  const isCfgMode = captureLang === "cfg" || captureLang === "cfg_overview";
  const activeCodeText = captureLang === "pseudocode" ? pseudocodeText : isCfgMode ? disasmText : asmSource;

  const allLines = React.useMemo(
    () => (activeCodeText ? activeCodeText.replace(/\r\n/g, "\n").split("\n") : []),
    [activeCodeText],
  );
  const [startLine, setStartLine] = React.useState(1);
  const [endLine, setEndLine] = React.useState(40);
  const [title, setTitle] = React.useState("");
  const [behaviorGroup, setBehaviorGroup] = React.useState("c2");
  const [description, setDescription] = React.useState("");
  const [evidenceRef, setEvidenceRef] = React.useState("");
  const [deobfuscated, setDeobfuscated] = React.useState(false);
  const [lightTheme, setLightTheme] = React.useState(true);
  const [includeStickyScope, setIncludeStickyScope] = React.useState(true);
  const [stripOverlayMeta, setStripOverlayMeta] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const theme: CodePaletteTheme = lightTheme ? "light" : "dark";
  const kindMap = React.useMemo(() => normalizeSymbolKindsMap(symbolKinds), [symbolKinds]);

  React.useEffect(() => {
    if (!open) return;
    const nextLang = resolveInitialLang();
    setCaptureLang(nextLang);
    const nextCode =
      nextLang === "pseudocode" ? pseudocodeText : nextLang === "asm" ? asmSource : disasmText;
    const lineCount = nextCode ? nextCode.replace(/\r\n/g, "\n").split("\n").length : 0;
    setStartLine(1);
    setEndLine(Math.min(Math.max(lineCount, 1), 45));
    setTitle(symbolName ? `${symbolName}` : artifactName || "Code PoC");
    setDescription("");
  }, [open, resolveInitialLang, pseudocodeText, asmSource, disasmText, symbolName, artifactName]);

  const handleCaptureLangChange = React.useCallback(
    (nextLang: PoCCaptureLanguage) => {
      setCaptureLang(nextLang);
      if (nextLang !== "cfg" && nextLang !== "cfg_overview") {
        const nextCode = nextLang === "pseudocode" ? pseudocodeText : asmSource;
        const lineCount = nextCode ? nextCode.replace(/\r\n/g, "\n").split("\n").length : 0;
        setStartLine(1);
        setEndLine(Math.min(Math.max(lineCount, 1), 45));
      }
    },
    [asmSource, pseudocodeText],
  );

  const clampedStart = allLines.length > 0 ? Math.max(1, Math.min(startLine, allLines.length)) : 1;
  const clampedEnd =
    allLines.length > 0
      ? Math.max(clampedStart, Math.min(endLine, clampedStart + MAX_POC_CAPTURE_LINES - 1, allLines.length))
      : 0;

  const hasContent = isCfgMode ? hasCfg : allLines.length > 0 && clampedEnd >= clampedStart;
  const selectedLineCount = !isCfgMode && hasContent ? clampedEnd - clampedStart + 1 : 0;
  const estLineHeightPx = selectedLineCount >= 80 ? 16.5 : selectedLineCount >= 56 ? 17.5 : 18.5;
  const estFrameHeightPx =
    (includeStickyScope && clampedStart > 1 ? 26 : 0) + 14 + selectedLineCount * estLineHeightPx;
  const estWordHeightIn = Math.round(((6.4 * estFrameHeightPx) / 1160) * 10) / 10;
  const isTallForWord = !isCfgMode && estWordHeightIn > 5.4;

  async function savePoC() {
    if (!hasContent) {
      toast.error(isCfgMode ? t("No disassembly basic blocks to capture") : t("No visible code lines to capture"));
      return;
    }
    setSaving(true);
    try {
      const cleanTitle = title.trim() || symbolName || "Code PoC";
      let saved: REPoCMedia | null = null;
      const canUseSymbolCapture = Boolean(
        artifactId && (symbolId || vaHex) && (isCfgMode || captureLang === "pseudocode" || disasmText.trim()),
      );

      if (canUseSymbolCapture && artifactId) {
        try {
          saved = await api.reCapturePoC(taskId, {
            artifact_id: artifactId,
            symbol_id: symbolId,
            va: vaHex,
            language: captureLang,
            start_line: isCfgMode ? undefined : clampedStart,
            end_line: isCfgMode ? undefined : clampedEnd,
            theme,
            include_sticky_scope: isCfgMode ? false : includeStickyScope,
            strip_overlay_meta: isCfgMode ? true : stripOverlayMeta,
            title: cleanTitle,
            behavior_group: behaviorGroup,
            source_tool: sourceTool || "reartex_viewer",
            description: description.trim(),
            deobfuscated,
            evidence_ref: evidenceRef.trim() || undefined,
          });
        } catch (srvErr) {
          const msg = (srvErr as Error)?.message || "";
          if (!/503|playwright|chromium|renderer|python|render_poc_png/i.test(msg)) {
            throw srvErr;
          }
        }
      }

      if (!saved) {
        const dataUrl = isCfgMode
          ? await renderCfgSvgFallbackDataURL("poc-dialog-preview", theme)
          : renderPoCSliceFallbackDataURL({
              code: activeCodeText,
              language: captureLang === "asm" ? "asm" : "pseudocode",
              symbolName,
              startLine: clampedStart,
              endLine: clampedEnd,
              theme,
              includeStickyScope,
              stripOverlayMeta,
              symbolKinds: kindMap,
            });
        if (!dataUrl) {
          throw new Error(t("Failed to render PoC image"));
        }
        saved = await api.reCapturePoCBase64(taskId, {
          artifact_id: artifactId,
          symbol_id: symbolId,
          va: vaHex,
          title: cleanTitle,
          behavior_group: behaviorGroup,
          source_tool: sourceTool || "reartex_viewer",
          description: description.trim(),
          deobfuscated,
          evidence_ref: evidenceRef.trim() || undefined,
          image_base64: dataUrl,
        });
      }

      toast.success(t("PoC saved to Malware Dossier ({name})", { name: saved.filename }));
      onSaved?.(saved);
      onOpenChange(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-5xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <CameraIcon className="size-4" /> {t("Capture PoC Evidence Screenshot")}
          </DialogTitle>
          <DialogDescription>
            {isCfgMode
              ? t("Render a 2x-DPI Control-Flow Graph (detailed basic blocks or structural overview) directly into the Report Dossier.")
              : t("Crop the exact contiguous lines proving the claim (up to 90 lines) rendered with the exact same palette as Functions & Annotations.")}
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
            <div className="grid gap-1 sm:col-span-4">
              <Label className="text-xs">{t("PoC Title")}</Label>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} className="h-8 text-xs" />
            </div>
            <div className="grid gap-1 sm:col-span-3">
              <Label className="text-xs">{t("Capture Format")}</Label>
              <Select value={captureLang} onValueChange={(v) => handleCaptureLangChange(v as PoCCaptureLanguage)}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="pseudocode" disabled={!hasPseudo}>
                    {t("Pseudocode")}
                  </SelectItem>
                  <SelectItem value="asm" disabled={!hasAsm}>
                    {t("Disassembly (ASM)")}
                  </SelectItem>
                  <SelectItem value="cfg" disabled={!hasCfg}>
                    {t("CFG Graph (Detailed)")}
                  </SelectItem>
                  <SelectItem value="cfg_overview" disabled={!hasCfg}>
                    {t("CFG Overview (Structure)")}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1 sm:col-span-3">
              <Label className="text-xs">{t("Behavior Group")}</Label>
              <Select value={behaviorGroup} onValueChange={setBehaviorGroup}>
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {BEHAVIOR_GROUPS.map((g) => (
                    <SelectItem key={g.value} value={g.value}>
                      {g.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {!isCfgMode && (
              <div className="grid grid-cols-2 gap-1.5 sm:col-span-2">
                <div className="grid gap-1">
                  <Label className="text-xs">{t("From Line")}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={Math.max(allLines.length, 1)}
                    value={startLine}
                    onChange={(e) => setStartLine(Math.max(1, Number(e.target.value) || 1))}
                    className="h-8 text-xs"
                  />
                </div>
                <div className="grid gap-1">
                  <Label className="text-xs">{t("To Line")}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={Math.max(allLines.length, 1)}
                    value={endLine}
                    onChange={(e) => setEndLine(Math.max(startLine, Number(e.target.value) || startLine))}
                    className="h-8 text-xs"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="grid gap-1 sm:col-span-2">
              <Label className="text-xs">{t("Lead-in Description (placed right before image in report)")}</Label>
              <Textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={t("e.g. Control-flow graph of the dispatch loop or decrypted C2 handler.")}
                className="text-xs"
              />
            </div>
            <div className="flex flex-col justify-between gap-2">
              <div className="grid gap-1">
                <Label className="text-xs">{t("Evidence Ref (optional)")}</Label>
                <Input
                  value={evidenceRef}
                  onChange={(e) => setEvidenceRef(e.target.value)}
                  placeholder="activity:123 / fact:45"
                  className="h-8 font-mono text-xs"
                />
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
                {!isCfgMode && (
                  <label className="flex cursor-pointer items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={includeStickyScope}
                      onChange={(e) => setIncludeStickyScope(e.target.checked)}
                    />
                    <span>{t("Sticky signature")}</span>
                  </label>
                )}
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={lightTheme}
                    onChange={(e) => setLightTheme(e.target.checked)}
                  />
                  <span>{t("Light theme")}</span>
                </label>
                {!isCfgMode && (
                  <label className="flex cursor-pointer items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={stripOverlayMeta}
                      onChange={(e) => setStripOverlayMeta(e.target.checked)}
                    />
                    <span>{t("Hide meta comments")}</span>
                  </label>
                )}
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={deobfuscated}
                    onChange={(e) => setDeobfuscated(e.target.checked)}
                  />
                  <span>{t("Deobfuscated")}</span>
                </label>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            {isCfgMode ? (
              <span>
                {cfgParsed.blocks.length} {t("blocks")} · {cfgParsed.edges.length} {t("edges")} ·{" "}
                {captureLang === "cfg_overview" ? t("Structural overview silhouette") : t("Detailed basic blocks")}
              </span>
            ) : (
              <span>
                {selectedLineCount} {t("lines selected")} · ~{estWordHeightIn.toFixed(1)}&quot; {t("tall in Word")}
              </span>
            )}
            {isTallForWord && (
              <span className="font-medium text-amber-600 dark:text-amber-400">
                {t("Tall aspect ratio — trim unrelated methods or split into 2 focused PoCs for cleaner Word pagination")}
              </span>
            )}
          </div>

          <div className="max-h-[44vh] overflow-auto rounded-md border bg-muted/20 p-2">
            {hasContent ? (
              isCfgMode ? (
                <div className="min-w-fit">
                  <RECFGPocFrame
                    id="poc-dialog-preview"
                    code={disasmText}
                    mode={captureLang}
                    symbolName={symbolName}
                    theme={theme}
                    widthPx={1120}
                    symbolKinds={kindMap}
                    ready
                  />
                </div>
              ) : (
                <REPoCFrame
                  id="poc-dialog-preview"
                  code={activeCodeText}
                  language={captureLang === "asm" ? "asm" : "pseudocode"}
                  symbolName={symbolName}
                  startLine={clampedStart}
                  endLine={clampedEnd}
                  theme={theme}
                  includeStickyScope={includeStickyScope}
                  stripOverlayMeta={stripOverlayMeta}
                  symbolKinds={kindMap}
                  fluid
                />
              )
            ) : (
              <div className="py-10 text-center text-xs text-muted-foreground">
                {isCfgMode ? t("No disassembly available to render CFG") : t("No code available to capture")}
              </div>
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            {t("Cancel")}
          </Button>
          <Button size="sm" disabled={saving || !hasContent} onClick={() => void savePoC()}>
            {saving ? <Loader2Icon className="animate-spin" /> : <CameraIcon />} {t("Save PoC to Report Dossier")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
