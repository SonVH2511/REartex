"use client";

import * as React from "react";

import { RECFGPocFrame } from "@/components/re-cfg-poc-frame";
import { type PoCCallout, REPoCFrame, type REPoCFrameProps } from "@/components/re-poc-frame";
import type { CodePaletteTheme } from "@/lib/re-code-palette";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";

interface ReportMap {
  countries: Record<string, string>;
  dots?: Record<string, [number, number]>;
  primary: string[];
  secondary: string[] | null;
  primary_label: string;
  secondary_label: string;
}

function ReportWorldMap({ map, title, ready }: { map: ReportMap; title: string; ready: boolean }) {
  const groups = [
    { codes: new Set(map.primary), label: map.primary_label, fill: "#135d82" },
    { codes: new Set(map.secondary ?? []), label: map.secondary_label, fill: "#db8128" },
  ];
  return (
    <div id="poc-shot" data-poc-kind="world-map" data-poc-ready={ready ? "1" : "0"}
      style={{ width: 1200, background: "white", color: "#142c40", fontFamily: "Segoe UI, sans-serif" }}>
      <div style={{ padding: "22px 32px 0", fontWeight: 650, fontSize: 26, overflowWrap: "anywhere" }}>{title}</div>
      <div style={{ display: "flex", flexWrap: "wrap", padding: "10px 32px 0", gap: "8px 32px", fontSize: 18 }}>
        {groups.filter(g => g.codes.size > 0).map(g => (
          <div key={g.fill} style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ width: 18, height: 13, borderRadius: 2, background: g.fill }} />
            {g.label} ({g.codes.size})
          </div>
        ))}
      </div>
      <svg role="img" aria-label={title} viewBox="0 0 1200 600" width="1200" height="600" style={{ display: "block" }}>
        {Object.entries(map.countries).map(([code, path]) => (
          <path key={code} d={path} fill={groups.find(g => g.codes.has(code))?.fill ?? "#d9e2e9"}
            stroke="#ffffff" strokeWidth="0.75" strokeLinejoin="round" fillRule="evenodd" />
        ))}
        {Object.entries(map.dots ?? {}).map(([code, [cx, cy]]) => {
          const group = groups.find(g => g.codes.has(code));
          return group ? (
            <circle key={code} data-country={code} cx={cx} cy={cy} r={4.3} fill={group.fill}
              stroke="#fff" strokeWidth={1.25}>
              <title>{code} · {group.label}</title>
            </circle>
          ) : null;
        })}
      </svg>
      <div style={{ textAlign: "right", padding: "0 32px 16px", fontSize: 14, color: "#516679" }}>
        Natural Earth · 1:110m
      </div>
    </div>
  );
}

interface PoCRenderPayload {
  world_map?: ReportMap;
  snippet_language?: string;
  code: string;
  language?: "pseudocode" | "asm" | "snippet" | "world-map" | "cfg" | "cfg_overview";
  symbol_name?: string;
  start_line?: number;
  end_line?: number;
  theme?: CodePaletteTheme;
  include_sticky_scope?: boolean;
  strip_overlay_meta?: boolean;
  width_px?: number;
  auto_width?: boolean;
  highlight_lines?: number[];
  callouts?: PoCCallout[];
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
  const [frame, setFrame] = React.useState<
    (REPoCFrameProps & { worldMap?: ReportMap; cfgMode?: "cfg" | "cfg_overview" }) | null
  >(null);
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
        const rawLang = payload?.language;
        const cfgMode = rawLang === "cfg" || rawLang === "cfg_overview" ? rawLang : undefined;
        setFrame({
          code: String(payload?.code ?? ""),
          worldMap: rawLang === "world-map" ? payload.world_map : undefined,
          cfgMode,
          language: rawLang === "snippet" ? "snippet" : rawLang === "asm" ? "asm" : "pseudocode",
          snippetLanguage: payload?.snippet_language,
          symbolName: payload?.symbol_name || undefined,
          startLine: Math.max(1, Number(payload?.start_line) || 1),
          endLine: Math.max(1, Number(payload?.end_line) || 40),
          theme: payload?.theme === "dark" ? "dark" : "light",
          includeStickyScope: payload?.include_sticky_scope !== false,
          stripOverlayMeta: payload?.strip_overlay_meta !== false,
          widthPx: Number(payload?.width_px) || (payload?.auto_width ? 0 : 1160),
          autoWidth: payload?.auto_width === true,
          highlightLines: Array.isArray(payload?.highlight_lines) ? payload.highlight_lines : undefined,
          callouts: Array.isArray(payload?.callouts) ? payload.callouts : undefined,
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
  if (frame.worldMap) return <ReportWorldMap map={frame.worldMap} title={frame.code} ready={ready} />;
  if (frame.cfgMode) {
    return (
      <RECFGPocFrame
        id="poc-shot"
        code={frame.code}
        mode={frame.cfgMode}
        symbolName={frame.symbolName}
        theme={frame.theme}
        widthPx={frame.autoWidth ? 0 : frame.widthPx}
        highlightLines={frame.highlightLines}
        callouts={frame.callouts}
        symbolKinds={frame.symbolKinds}
        ready={ready}
      />
    );
  }
  return <REPoCFrame {...frame} id="poc-shot" ready={ready} />;
}
