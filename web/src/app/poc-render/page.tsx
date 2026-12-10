"use client";

import * as React from "react";

import { REPoCFrame, type REPoCFrameProps } from "@/components/re-poc-frame";
import type { CodePaletteTheme } from "@/lib/re-code-palette";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";

interface PoCRenderPayload {
  code: string;
  language?: "pseudocode" | "asm";
  symbol_name?: string;
  start_line?: number;
  end_line?: number;
  theme?: CodePaletteTheme;
  include_sticky_scope?: boolean;
  strip_overlay_meta?: boolean;
  show_header?: boolean;
  header?: string;
  width_px?: number;
  symbol_kinds?: Record<string, DisasmCodeKind>;
}

declare global {
  interface Window {
    __renderPoC?: (payload: PoCRenderPayload) => Promise<{ ok: boolean; width: number; height: number }>;
    __pocRenderBooted?: boolean;
  }
}

/**
 * Bare static surface (`/poc-render`) consumed by `scripts/render_poc_png.py`
 * (`POST /api/tasks/{id}/re/pocs/capture` & agent tool `re_capture_poc`).
 * Renders the exact same `<REPoCFrame>` component & `RE_CODE_PALETTE` as the UI
 * Capture PoC dialog and `RECodeViewer` (Functions & Annotations).
 */
export default function PoCRenderPage() {
  const [frame, setFrame] = React.useState<REPoCFrameProps | null>(null);
  const [ready, setReady] = React.useState(false);
  const resolveRef = React.useRef<((val: { ok: boolean; width: number; height: number }) => void) | null>(null);

  React.useEffect(() => {
    document.documentElement.style.background = "transparent";
    document.body.style.margin = "0";
    document.body.style.padding = "0";
    document.body.style.minHeight = "0";
    document.body.style.background = "transparent";

    window.__renderPoC = (payload: PoCRenderPayload) => {
      return new Promise((resolve) => {
        resolveRef.current = resolve;
        setReady(false);
        setFrame({
          code: String(payload?.code ?? ""),
          language: payload?.language === "asm" ? "asm" : "pseudocode",
          symbolName: payload?.symbol_name || undefined,
          startLine: Math.max(1, Number(payload?.start_line) || 1),
          endLine: Math.max(1, Number(payload?.end_line) || 40),
          theme: payload?.theme === "dark" ? "dark" : "light",
          includeStickyScope: payload?.include_sticky_scope !== false,
          stripOverlayMeta: payload?.strip_overlay_meta !== false,
          showHeader: payload?.show_header === true,
          header: payload?.header || undefined,
          widthPx: Number(payload?.width_px) || 1160,
          symbolKinds: payload?.symbol_kinds,
        });
      });
    };
    window.__pocRenderBooted = true;
    return () => {
      delete window.__renderPoC;
      delete window.__pocRenderBooted;
    };
  }, []);

  React.useEffect(() => {
    if (!frame) return;
    let cancelled = false;
    const waitFonts =
      typeof document !== "undefined" && "fonts" in document ? document.fonts.ready : Promise.resolve();
    void waitFonts.then(() => {
      if (cancelled) return;
      requestAnimationFrame(() => {
        if (cancelled) return;
        requestAnimationFrame(() => {
          if (cancelled) return;
          setReady(true);
          const el = document.getElementById("poc-shot");
          const rect = el?.getBoundingClientRect();
          resolveRef.current?.({
            ok: Boolean(el),
            width: Math.round(rect?.width ?? 0),
            height: Math.round(rect?.height ?? 0),
          });
          resolveRef.current = null;
        });
      });
    });
    return () => {
      cancelled = true;
    };
  }, [frame]);

  if (!frame) {
    return <div id="poc-boot" data-booted="1" style={{ width: 1, height: 1 }} />;
  }
  return <REPoCFrame {...frame} id="poc-shot" ready={ready} />;
}
