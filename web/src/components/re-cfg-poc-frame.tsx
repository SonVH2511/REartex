"use client";

import * as React from "react";

import type { PoCCallout, PoCCalloutTone } from "@/components/re-poc-frame";
import {
  type BasicBlock,
  buildBasicBlocks,
  buildRoundedOrthogonalPath,
  type CFGBlockRole,
  computeIDACFGLayout,
  computeRoutedEdgePoints,
} from "@/lib/re-cfg-layout";
import { type CodePaletteTheme, RE_CODE_FONT_STACK, RE_CODE_PALETTE } from "@/lib/re-code-palette";
import type { DisasmCodeKind } from "@/lib/re-symbol-colors";

export interface RECFGPocFrameProps {
  id?: string;
  code: string;
  mode: "cfg" | "cfg_overview";
  symbolName?: string;
  theme?: CodePaletteTheme;
  widthPx?: number;
  highlightLines?: number[];
  callouts?: PoCCallout[];
  symbolKinds?: ReadonlyMap<string, DisasmCodeKind> | Record<string, DisasmCodeKind>;
  ready?: boolean;
}

const ROLE_STYLES: Record<
  CodePaletteTheme,
  Record<CFGBlockRole, { fill: string; headerFill: string; stroke: string; text: string; badge: string }>
> = {
  light: {
    entry: { fill: "#f0fdf4", headerFill: "#dcfce7", stroke: "#15803d", text: "#14532d", badge: "ENTRY" },
    hub: { fill: "#fffbeb", headerFill: "#fef3c7", stroke: "#d97706", text: "#92400e", badge: "HUB" },
    branch: { fill: "#eff6ff", headerFill: "#dbeafe", stroke: "#2563eb", text: "#1e3a8a", badge: "BRANCH" },
    exit: { fill: "#fff1f2", headerFill: "#ffe4e6", stroke: "#e11d48", text: "#881337", badge: "EXIT" },
    normal: { fill: "#ffffff", headerFill: "#f1f5f9", stroke: "#94a3b8", text: "#334155", badge: "" },
  },
  dark: {
    entry: { fill: "#052e16", headerFill: "#14532d", stroke: "#22c55e", text: "#bbf7d0", badge: "ENTRY" },
    hub: { fill: "#451a03", headerFill: "#78350f", stroke: "#f59e0b", text: "#fde68a", badge: "HUB" },
    branch: { fill: "#172554", headerFill: "#1e3a8a", stroke: "#60a5fa", text: "#bfdbfe", badge: "BRANCH" },
    exit: { fill: "#4c0519", headerFill: "#881337", stroke: "#fb7185", text: "#fecdd3", badge: "EXIT" },
    normal: { fill: "#0f172a", headerFill: "#1e293b", stroke: "#475569", text: "#e2e8f0", badge: "" },
  },
};

const CALLOUT_COLORS: Record<PoCCalloutTone, { bg: string; border: string; text: string }> = {
  amber: { bg: "#fef3c7", border: "#d97706", text: "#92400e" },
  red: { bg: "#fee2e2", border: "#dc2626", text: "#991b1b" },
  green: { bg: "#dcfce7", border: "#16a34a", text: "#166534" },
  blue: { bg: "#dbeafe", border: "#2563eb", text: "#1e40af" },
};

const MAX_DETAILED_BLOCKS = 18;
const MAX_INSNS_PER_DETAILED_BLOCK = 16;

function truncateLabel(raw: string, maxChars: number): string {
  if (raw.length <= maxChars) return raw;
  return `${raw.slice(0, Math.max(4, maxChars - 1))}…`;
}

function getVisibleBlockInsns(blk: BasicBlock): {
  items: Array<{ kind: "insn"; insn: BasicBlock["insns"][number] } | { kind: "ellipsis"; hiddenCount: number }>;
} {
  if (blk.insns.length <= MAX_INSNS_PER_DETAILED_BLOCK) {
    return { items: blk.insns.map((insn) => ({ kind: "insn", insn })) };
  }
  const head = Math.ceil(MAX_INSNS_PER_DETAILED_BLOCK / 2);
  const tail = Math.floor(MAX_INSNS_PER_DETAILED_BLOCK / 2);
  const hiddenCount = blk.insns.length - head - tail;
  return {
    items: [
      ...blk.insns.slice(0, head).map((insn) => ({ kind: "insn" as const, insn })),
      { kind: "ellipsis" as const, hiddenCount },
      ...blk.insns.slice(-tail).map((insn) => ({ kind: "insn" as const, insn })),
    ],
  };
}

/**
 * Pure static SVG Control-Flow Graph PoC renderer consumed by `/poc-render`
 * (`language: "cfg"` for detailed ASM basic blocks, `language: "cfg_overview"`
 * for compact structural obfuscation silhouettes: CFF, VM dispatchers, before/after deobf).
 */
export function RECFGPocFrame({
  id = "poc-shot",
  code,
  mode,
  symbolName,
  theme = "light",
  widthPx = 1280,
  highlightLines,
  callouts,
  ready = true,
}: RECFGPocFrameProps) {
  const pal = RE_CODE_PALETTE[theme];
  const isDark = theme === "dark";
  const rolesPalette = ROLE_STYLES[theme];

  const { blocks, edges, lineToBlockId } = React.useMemo(
    () => buildBasicBlocks(code, symbolName || "function"),
    [code, symbolName],
  );

  // Auto-switch oversized graphs (>32 blocks) to structural overview so Word captures remain crisp & legible
  const autoSwitchedToOverview = mode === "cfg" && blocks.length > MAX_DETAILED_BLOCKS;
  const effectiveMode: "detailed" | "overview" = mode === "cfg_overview" || autoSwitchedToOverview ? "overview" : "detailed";

  const layout = React.useMemo(
    () =>
      computeIDACFGLayout(blocks, edges, {
        mode: effectiveMode,
        showBytes: false,
        fontSize: 12,
        maxInsnsPerBlock: effectiveMode === "detailed" ? MAX_INSNS_PER_DETAILED_BLOCK : undefined,
      }),
    [blocks, edges, effectiveMode],
  );

  // Map 1-based highlight lines & callouts to their owning Basic Block IDs
  const highlightedBlockIds = React.useMemo(() => {
    const s = new Set<string>();
    for (const ln of highlightLines ?? []) {
      const bid = lineToBlockId.get(ln);
      if (bid) s.add(bid);
    }
    return s;
  }, [highlightLines, lineToBlockId]);

  const calloutByBlockId = React.useMemo(() => {
    const m = new Map<string, PoCCallout>();
    for (const c of callouts ?? []) {
      const bid = lineToBlockId.get(c.line);
      if (bid && !m.has(bid)) m.set(bid, c);
    }
    return m;
  }, [callouts, lineToBlockId]);

  const vb = layout.bounds;
  const aspect = vb.height / Math.max(1, vb.width);
  const requestedW = widthPx && widthPx > 0 ? widthPx : 0;
  // Hug taller graphs horizontally so blocks stay large and crisp in Word instead of wasting side margins
  const maxSvgH = effectiveMode === "overview" ? 1040 : 1120;
  const targetW = requestedW || Math.min(1360, Math.max(760, Math.round(Math.min(vb.width + 48, maxSvgH / Math.max(0.28, aspect) + 48))));
  const cardWidth = Math.max(740, Math.min(1560, targetW));
  const innerWidth = cardWidth - 32;
  const svgHeight = Math.round(Math.max(260, Math.min(maxSvgH, innerWidth * aspect)));

  const edgeColors = isDark
    ? { true: "#22c55e", false: "#f87171", uncond: "#60a5fa" }
    : { true: "#15803d", false: "#dc2626", uncond: "#2563eb" };

  const headerBg = isDark ? "#0f172a" : "#f8fafc";
  const cardBg = isDark ? "#020617" : "#ffffff";
  const borderCol = isDark ? "#334155" : "#cbd5e1";
  const mutedText = isDark ? "#94a3b8" : "#475569";
  const titleText = isDark ? "#f1f5f9" : "#0f172a";

  const m = layout.metrics;

  return (
    <div
      id={id}
      data-poc-kind={mode}
      data-poc-ready={ready ? "1" : "0"}
      style={{
        width: cardWidth,
        background: cardBg,
        color: titleText,
        border: `1px solid ${borderCol}`,
        borderRadius: 8,
        overflow: "hidden",
        fontFamily: "Segoe UI, system-ui, -apple-system, sans-serif",
        boxSizing: "border-box",
      }}
    >
      {/* Header strip: symbol name + mode + complexity metrics */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 16,
          padding: "12px 18px",
          background: headerBg,
          borderBottom: `1px solid ${borderCol}`,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
          <span
            style={{
              fontFamily: RE_CODE_FONT_STACK,
              fontWeight: 700,
              fontSize: 15,
              color: titleText,
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
          >
            {symbolName || "Control-Flow Graph"}
          </span>
          <span
            style={{
              fontSize: 11,
              fontWeight: 600,
              padding: "2px 8px",
              borderRadius: 999,
              background: effectiveMode === "overview" ? (isDark ? "#78350f" : "#fef3c7") : isDark ? "#1e3a8a" : "#dbeafe",
              color: effectiveMode === "overview" ? (isDark ? "#fde68a" : "#92400e") : isDark ? "#bfdbfe" : "#1e40af",
              border: `1px solid ${effectiveMode === "overview" ? "#d97706" : "#2563eb"}`,
              whiteSpace: "nowrap",
            }}
          >
            {effectiveMode === "overview"
              ? autoSwitchedToOverview
                ? `CFG Overview (auto: ${m.blockCount} blocks)`
                : "CFG Overview"
              : "CFG Graph"}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 12, fontSize: 12, color: mutedText, whiteSpace: "nowrap" }}>
          <span>
            <strong style={{ color: titleText }}>{m.blockCount}</strong> blocks
          </span>
          <span>
            <strong style={{ color: titleText }}>{m.edgeCount}</strong> edges
          </span>
          <span>
            CC = <strong style={{ color: m.cyclomaticComplexity >= 15 ? "#d97706" : titleText }}>{m.cyclomaticComplexity}</strong>
          </span>
          {m.hubBlockIds.size > 0 && (
            <span>
              <strong style={{ color: "#d97706" }}>{m.hubBlockIds.size}</strong> hub{m.hubBlockIds.size > 1 ? "s" : ""}
            </span>
          )}
          {m.loopBackEdges > 0 && (
            <span>
              <strong style={{ color: titleText }}>{m.loopBackEdges}</strong> loop{m.loopBackEdges > 1 ? "s" : ""}
            </span>
          )}
          {m.indirectBranchCount > 0 && (
            <span>
              <strong style={{ color: "#e11d48" }}>{m.indirectBranchCount}</strong> indirect jmp
            </span>
          )}
        </div>
      </div>

      {/* Main CFG SVG Canvas */}
      <div style={{ padding: "12px 16px 8px", background: cardBg }}>
        {blocks.length === 0 ? (
          <div style={{ padding: 40, textAlign: "center", color: mutedText, fontSize: 13 }}>
            No basic blocks parsed from disassembly.
          </div>
        ) : (
          <svg
            role="img"
            aria-label={`Control-Flow Graph for ${symbolName || "function"}`}
            viewBox={`${vb.minX} ${vb.minY} ${vb.width} ${vb.height}`}
            width={innerWidth}
            height={svgHeight}
            preserveAspectRatio="xMidYMid meet"
            style={{ display: "block", margin: "0 auto" }}
          >
            <defs>
              {(["true", "false", "uncond"] as const).map((k) => (
                <marker
                  key={k}
                  id={`cfg-arrow-${k}`}
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth={effectiveMode === "overview" ? "5.5" : "7"}
                  markerHeight={effectiveMode === "overview" ? "5.5" : "7"}
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.2 L 9 5 L 0 8.8 z" fill={edgeColors[k]} />
                </marker>
              ))}
            </defs>

            {/* Layer 1: Orthogonal edges */}
            <g>
              {layout.routed.map((rm) => {
                const srcPos = layout.pos.get(rm.edge.src);
                const dstPos = layout.pos.get(rm.edge.dst);
                const srcBox = layout.boxes.get(rm.edge.src);
                const dstBox = layout.boxes.get(rm.edge.dst);
                if (!srcPos || !dstPos || !srcBox || !dstBox) return null;

                const srcPort = (layout.outPorts.get(rm.edge.src) ?? []).find((p) => p.id === rm.sourceHandle);
                const dstPort = (layout.inPorts.get(rm.edge.dst) ?? []).find((p) => p.id === rm.targetHandle);
                const sx = srcPos.x + (srcBox.w * (srcPort?.pct ?? 50)) / 100;
                const sy = srcPos.y + srcBox.h;
                const tx = dstPos.x + (dstBox.w * (dstPort?.pct ?? 50)) / 100;
                const ty = dstPos.y;

                const pts = computeRoutedEdgePoints(sx, sy, tx, ty, rm);
                const d = buildRoundedOrthogonalPath(pts, effectiveMode === "overview" ? 3.5 : 5);
                const stroke = edgeColors[rm.edge.kind];
                const strokeW = effectiveMode === "overview" ? (blocks.length > 120 ? 1.2 : 1.6) : 1.8;

                return (
                  <path
                    key={rm.edge.id}
                    d={d}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={strokeW}
                    strokeDasharray={rm.isBack ? "5 3" : undefined}
                    strokeOpacity={effectiveMode === "overview" && blocks.length > 100 ? 0.72 : 0.88}
                    markerEnd={`url(#cfg-arrow-${rm.edge.kind})`}
                  />
                );
              })}
            </g>

            {/* Layer 2: Basic Blocks */}
            <g>
              {blocks.map((blk) => {
                const p = layout.pos.get(blk.id);
                const box = layout.boxes.get(blk.id);
                if (!p || !box) return null;

                const role = m.blockRoles.get(blk.id) ?? "normal";
                const rs = rolesPalette[role];
                const isHl = highlightedBlockIds.has(blk.id);
                const callout = calloutByBlockId.get(blk.id);
                const strokeCol = isHl ? "#d97706" : rs.stroke;
                const strokeW = isHl ? 2.6 : role === "entry" || role === "hub" ? 1.8 : 1.2;

                if (effectiveMode === "overview") {
                  const compact = blocks.length > 140;
                  const medium = blocks.length > 48;
                  const titleFs = compact ? 8.5 : medium ? 10 : 11;
                  const shortAddr = blk.startVaHex.replace(/^0x/i, "").toUpperCase();
                  const labelText =
                    role === "entry"
                      ? truncateLabel(blk.label, compact ? 10 : 16)
                      : compact
                        ? shortAddr.slice(-6)
                        : truncateLabel(blk.label, medium ? 13 : 17);

                  return (
                    <g key={blk.id} transform={`translate(${p.x}, ${p.y})`}>
                      <rect
                        width={box.w}
                        height={box.h}
                        rx={compact ? 4 : 6}
                        fill={rs.fill}
                        stroke={strokeCol}
                        strokeWidth={strokeW}
                      />
                      <rect
                        width={compact ? 4 : 5}
                        height={box.h}
                        rx={2}
                        fill={rs.stroke}
                      />
                      <text
                        x={compact ? 8 : 11}
                        y={compact ? 15 : medium ? 14 : 17}
                        fontFamily={RE_CODE_FONT_STACK}
                        fontSize={titleFs}
                        fontWeight={role === "entry" || role === "hub" ? 700 : 600}
                        fill={rs.text}
                      >
                        {labelText}
                      </text>
                      {!compact && (
                        <text
                          x={11}
                          y={medium ? 26 : 33}
                          fontFamily="Segoe UI, sans-serif"
                          fontSize={medium ? 8.5 : 9.5}
                          fill={mutedText}
                        >
                          {blk.insns.length} insn{blk.insns.length > 1 ? "s" : ""}
                          {rs.badge ? ` · ${rs.badge}` : ""}
                        </text>
                      )}
                      {callout && (
                        <g transform={`translate(${box.w + 6}, 2)`}>
                          <rect
                            width={Math.min(180, callout.label.length * 6.5 + 16)}
                            height={20}
                            rx={4}
                            fill={CALLOUT_COLORS[callout.tone ?? "amber"].bg}
                            stroke={CALLOUT_COLORS[callout.tone ?? "amber"].border}
                            strokeWidth={1}
                          />
                          <text
                            x={7}
                            y={13.5}
                            fontSize={10}
                            fontWeight={600}
                            fill={CALLOUT_COLORS[callout.tone ?? "amber"].text}
                          >
                            {truncateLabel(callout.label, 26)}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                }

                // Detailed ASM Basic Block card
                const vis = getVisibleBlockInsns(blk);
                const codeFs = 11;
                const lineH = 19;
                const headerH = 26;

                return (
                  <g key={blk.id} transform={`translate(${p.x}, ${p.y})`}>
                    <rect
                      width={box.w}
                      height={box.h}
                      rx={6}
                      fill={isHl ? (isDark ? "#422006" : "#fffbeb") : pal.bg}
                      stroke={strokeCol}
                      strokeWidth={strokeW}
                    />
                    {/* Block header */}
                    <path
                      d={`M 0 6 Q 0 0 6 0 L ${box.w - 6} 0 Q ${box.w} 0 ${box.w} 6 L ${box.w} ${headerH} L 0 ${headerH} Z`}
                      fill={isHl ? (isDark ? "#78350f" : "#fef3c7") : rs.headerFill}
                    />
                    <line x1={0} y1={headerH} x2={box.w} y2={headerH} stroke={strokeCol} strokeWidth={0.8} strokeOpacity={0.5} />
                    <text
                      x={10}
                      y={17}
                      fontFamily={RE_CODE_FONT_STACK}
                      fontSize={11}
                      fontWeight={700}
                      fill={rs.text}
                    >
                      {truncateLabel(blk.label, 34)}
                    </text>
                    {rs.badge && (
                      <text
                        x={box.w - 10}
                        y={16.5}
                        textAnchor="end"
                        fontSize={9.5}
                        fontWeight={700}
                        fill={rs.stroke}
                      >
                        {rs.badge}
                      </text>
                    )}

                    {/* Block ASM instructions */}
                    {vis.items.map((item, rowIdx) => {
                      const y = headerH + 17 + rowIdx * lineH;
                      if (item.kind === "ellipsis") {
                        return (
                          <text
                            key={`el-${rowIdx}`}
                            x={12}
                            y={y}
                            fontFamily={RE_CODE_FONT_STACK}
                            fontSize={10.5}
                            fontStyle="italic"
                            fill={mutedText}
                          >
                            … (+{item.hiddenCount} instructions)
                          </text>
                        );
                      }
                      const insn = item.insn;
                      const mnemColor = pal.tokens[insn.opKind] ?? pal.tokens.plain;
                      const shortVa = insn.vaHex.replace(/^0x/i, "").slice(-8);
                      const opsText = truncateLabel(insn.rawOperands, 42);
                      return (
                        <g key={`${insn.vaHex}-${rowIdx}`}>
                          <text x={10} y={y} fontFamily={RE_CODE_FONT_STACK} fontSize={codeFs} fill={pal.gutterFg}>
                            {shortVa}
                          </text>
                          <text
                            x={76}
                            y={y}
                            fontFamily={RE_CODE_FONT_STACK}
                            fontSize={codeFs}
                            fontWeight={600}
                            fill={mnemColor}
                          >
                            {insn.mnemonic}
                          </text>
                          <text x={144} y={y} fontFamily={RE_CODE_FONT_STACK} fontSize={codeFs} fill={pal.tokens.plain}>
                            {opsText}
                          </text>
                        </g>
                      );
                    })}

                    {/* Optional callout badge */}
                    {callout && (
                      <g transform={`translate(${box.w + 8}, 4)`}>
                        <rect
                          width={Math.min(220, callout.label.length * 6.8 + 18)}
                          height={22}
                          rx={4}
                          fill={CALLOUT_COLORS[callout.tone ?? "amber"].bg}
                          stroke={CALLOUT_COLORS[callout.tone ?? "amber"].border}
                          strokeWidth={1}
                        />
                        <text
                          x={8}
                          y={14.5}
                          fontSize={10.5}
                          fontWeight={600}
                          fill={CALLOUT_COLORS[callout.tone ?? "amber"].text}
                        >
                          {truncateLabel(callout.label, 30)}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>

      {/* Compact Legend Footer */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          padding: "8px 18px 10px",
          background: headerBg,
          borderTop: `1px solid ${borderCol}`,
          fontSize: 11,
          color: mutedText,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          {(
            [
              ["entry", "Entry"],
              ["hub", "Hub / Dispatcher"],
              ["branch", "Branch"],
              ["exit", "Exit"],
            ] as const
          ).map(([roleKey, lbl]) => (
            <span key={roleKey} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <span
                style={{
                  width: 10,
                  height: 10,
                  borderRadius: 2,
                  background: rolesPalette[roleKey].headerFill,
                  border: `1.5px solid ${rolesPalette[roleKey].stroke}`,
                  display: "inline-block",
                }}
              />
              {lbl}
            </span>
          ))}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
            <span style={{ width: 14, height: 2, background: edgeColors.true, display: "inline-block" }} />
            True
          </span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
            <span style={{ width: 14, height: 2, background: edgeColors.false, display: "inline-block" }} />
            False
          </span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
            <span style={{ width: 14, height: 2, background: edgeColors.uncond, display: "inline-block" }} />
            Uncond
          </span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
            <span
              style={{
                width: 14,
                height: 0,
                borderTop: `2px dashed ${edgeColors.uncond}`,
                display: "inline-block",
              }}
            />
            Loop back-edge
          </span>
        </div>
      </div>
    </div>
  );
}
