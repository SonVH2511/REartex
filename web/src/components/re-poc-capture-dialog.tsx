"use client";

import * as React from "react";
import { CameraIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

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
import { type CodePaletteTheme, RE_CODE_FONT_STACK, RE_CODE_PALETTE } from "@/lib/re-code-palette";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";
import type { REPoCMedia } from "@/lib/types";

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

/**
 * Wraps tokenized text across multiple visual rows so fallback canvas captures
 * never clip or silently truncate long strings/XML attributes.
 */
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
      if (curW + fullW <= maxWidth || curW === 0 && remaining.length === 1) {
        rows[rows.length - 1].push({ kind: tk.kind, text: remaining });
        curW += fullW;
        break;
      }
      // Binary search longest prefix that fits on the current row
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

/**
 * Offline client-side fallback canvas renderer using the exact same `computePoCSlice`,
 * `tokenizeCodeLine`, and `RE_CODE_PALETTE` as `RECodeViewer` and `/poc-render`.
 * Used only when capturing non-symbol linear views or if server headless browser is unavailable.
 */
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
  language = "pseudocode",
  codeText,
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
  language?: "pseudocode" | "asm";
  codeText: string;
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind>;
  onSaved?: (poc: REPoCMedia) => void;
}) {
  const allLines = React.useMemo(() => (codeText ? codeText.replace(/\r\n/g, "\n").split("\n") : []), [codeText]);
  const [startLine, setStartLine] = React.useState(1);
  const [endLine, setEndLine] = React.useState(40);
  const [title, setTitle] = React.useState("");
  const [behaviorGroup, setBehaviorGroup] = React.useState("c2");
  const [description, setDescription] = React.useState("");
  const [evidenceRef, setEvidenceRef] = React.useState("");
  const [deobfuscated, setDeobfuscated] = React.useState(false);
  const [lightTheme, setLightTheme] = React.useState(true);
  const [showHeader, setShowHeader] = React.useState(false);
  const [includeStickyScope, setIncludeStickyScope] = React.useState(true);
  const [stripOverlayMeta, setStripOverlayMeta] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const theme: CodePaletteTheme = lightTheme ? "light" : "dark";
  const kindMap = React.useMemo(() => normalizeSymbolKindsMap(symbolKinds), [symbolKinds]);

  React.useEffect(() => {
    if (!open) return;
    setStartLine(1);
    setEndLine(Math.min(Math.max(allLines.length, 1), 45));
    setTitle(symbolName ? `${symbolName}` : artifactName || "Code PoC");
    setDescription("");
  }, [open, allLines.length, symbolName, artifactName]);

  const clampedStart = allLines.length > 0 ? Math.max(1, Math.min(startLine, allLines.length)) : 1;
  const clampedEnd =
    allLines.length > 0
      ? Math.max(clampedStart, Math.min(endLine, clampedStart + MAX_POC_CAPTURE_LINES - 1, allLines.length))
      : 0;

  const headerLabel = React.useMemo(() => {
    if (!showHeader) return undefined;
    const clean = [symbolName, !symbolName ? artifactName : undefined].filter(Boolean).join(" · ");
    return clean || undefined;
  }, [showHeader, symbolName, artifactName]);

  const hasLines = allLines.length > 0 && clampedEnd >= clampedStart;
  const selectedLineCount = hasLines ? clampedEnd - clampedStart + 1 : 0;
  // Estimate rendered Word height at full 6.4" printable width (matches REPoCFrame lineHeight @ 1160px).
  const estLineHeightPx = selectedLineCount >= 80 ? 16.5 : selectedLineCount >= 56 ? 17.5 : 18.5;
  const estFrameHeightPx = (showHeader ? 28 : 0) + (includeStickyScope && clampedStart > 1 ? 26 : 0) + 14 + selectedLineCount * estLineHeightPx;
  const estWordHeightIn = Math.round(((6.4 * estFrameHeightPx) / 1160) * 10) / 10;
  const isTallForWord = estWordHeightIn > 5.4;

  async function savePoC() {
    if (!hasLines) {
      toast.error(t("No visible code lines to capture"));
      return;
    }
    setSaving(true);
    try {
      const cleanTitle = title.trim() || symbolName || "Code PoC";
      let saved: REPoCMedia | null = null;

      // Primary unified path: identical server-side `/poc-render` capture used by agent `re_capture_poc`.
      if (artifactId && (symbolId || vaHex)) {
        try {
          saved = await api.reCapturePoC(taskId, {
            artifact_id: artifactId,
            symbol_id: symbolId,
            va: vaHex,
            language,
            start_line: clampedStart,
            end_line: clampedEnd,
            theme,
            include_sticky_scope: includeStickyScope,
            strip_overlay_meta: stripOverlayMeta,
            show_header: showHeader,
            header: headerLabel,
            title: cleanTitle,
            behavior_group: behaviorGroup,
            source_tool: sourceTool || "reartex_viewer",
            description: description.trim(),
            deobfuscated,
            evidence_ref: evidenceRef.trim() || undefined,
          });
        } catch (srvErr) {
          const msg = (srvErr as Error)?.message || "";
          // Fall back to identical-palette client canvas only if headless browser is unavailable.
          if (!/503|playwright|chromium|renderer|python|render_poc_png/i.test(msg)) {
            throw srvErr;
          }
        }
      }

      if (!saved) {
        const dataUrl = renderPoCSliceFallbackDataURL({
          code: codeText,
          language,
          symbolName,
          startLine: clampedStart,
          endLine: clampedEnd,
          theme,
          includeStickyScope,
          stripOverlayMeta,
          header: headerLabel,
          symbolKinds: kindMap,
        });
        if (!dataUrl) {
          throw new Error(t("No visible code lines to capture"));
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
            {t("Crop the exact contiguous lines proving the claim (up to 90 lines) rendered with the exact same palette as Functions & Annotations.")}
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <div className="sm:col-span-2 grid gap-1">
              <Label className="text-xs">{t("PoC Title")}</Label>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} className="h-8 text-xs" />
            </div>
            <div className="grid gap-1">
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
            <div className="grid grid-cols-2 gap-1.5">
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
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2 grid gap-1">
              <Label className="text-xs">{t("Lead-in Description (placed right before image in report)")}</Label>
              <Textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={t("e.g. Khi nhận lệnh DataRecoveryRequest, handler đọc dữ liệu plugin và exfil qua kênh C2.")}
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
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeStickyScope}
                    onChange={(e) => setIncludeStickyScope(e.target.checked)}
                  />
                  <span>{t("Sticky signature")}</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={lightTheme}
                    onChange={(e) => setLightTheme(e.target.checked)}
                  />
                  <span>{t("Light theme")}</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={showHeader}
                    onChange={(e) => setShowHeader(e.target.checked)}
                  />
                  <span>{t("Tab header")}</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={stripOverlayMeta}
                    onChange={(e) => setStripOverlayMeta(e.target.checked)}
                  />
                  <span>{t("Hide meta comments")}</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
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
              <span>
                {selectedLineCount} {t("lines selected")} · ~{estWordHeightIn.toFixed(1)}&quot; {t("tall in Word")}
              </span>
              {isTallForWord && (
                <span className="font-medium text-amber-600 dark:text-amber-400">
                  {t("Tall aspect ratio — trim unrelated methods or split into 2 focused PoCs for cleaner Word pagination")}
                </span>
              )}
            </div>

            <div className="max-h-[44vh] overflow-auto rounded-md border bg-muted/20 p-2">
            {hasLines ? (
              <REPoCFrame
                id="poc-dialog-preview"
                code={codeText}
                language={language}
                symbolName={symbolName}
                startLine={clampedStart}
                endLine={clampedEnd}
                theme={theme}
                includeStickyScope={includeStickyScope}
                stripOverlayMeta={stripOverlayMeta}
                showHeader={showHeader}
                header={headerLabel}
                symbolKinds={kindMap}
                fluid
              />
            ) : (
              <div className="py-10 text-center text-xs text-muted-foreground">
                {t("No code available to capture")}
              </div>
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            {t("Cancel")}
          </Button>
          <Button size="sm" disabled={saving || !hasLines} onClick={() => void savePoC()}>
            {saving ? <Loader2Icon className="animate-spin" /> : <CameraIcon />} {t("Save PoC to Report Dossier")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
