"use client";
"use no memo";

import * as React from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  type EdgeProps,
  type Edge as RFEdge,
  Handle,
  type Node as RFNode,
  type NodeProps,
  Position,
} from "@xyflow/react";
import {
  ArrowRightIcon,
  Binary,
  CheckCircle2Icon,
  Code2Icon,
  DatabaseIcon,
  FlagIcon,
  GitBranchIcon,
  GitForkIcon,
  GlobeIcon,
  KeyRoundIcon,
  type LucideIcon,
  PackageOpenIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { t } from "@/i18n";
import type {
  REArtifact,
  REFlowEdge,
  REFlowEvidenceRefInfo,
  REFlowGraph,
  REFlowProvenanceSummary,
  REFlowStage,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Visual Metadata for Interactive Execution / Logic / Infection Flow
// Calm neutral cards + unmistakable semantics for Entry, Gate, Hook, Data, Real, Decoy
// ---------------------------------------------------------------------------
export type NormalizedFlowStageKind =
  | "entry"
  | "stage"
  | "decision"
  | "hook"
  | "transform"
  | "data"
  | "real"
  | "decoy"
  | "sink";

export type NormalizedFlowEdgeKind =
  | "flow"
  | "branch_real"
  | "decoy"
  | "hook"
  | "data_mutate"
  | "unpack"
  | "ipc";

interface FlowStageVisual {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  iconText: string;
  badge: string;
  cardBorder: string;
  hex: string;
}

export const FLOW_STAGE_META: Record<NormalizedFlowStageKind, FlowStageVisual> = {
  entry: {
    label: "ENTRY",
    icon: FlagIcon,
    iconBg: "bg-emerald-500/15 border border-emerald-500/30",
    iconText: "text-emerald-600 dark:text-emerald-400",
    badge: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
    cardBorder: "border-border/85",
    hex: "#10b981",
  },
  stage: {
    label: "STAGE",
    icon: Binary,
    iconBg: "bg-blue-500/15 border border-blue-500/30",
    iconText: "text-blue-600 dark:text-sky-400",
    badge: "border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-sky-300",
    cardBorder: "border-border/85",
    hex: "#3b82f6",
  },
  transform: {
    label: "TRANSFORM",
    icon: KeyRoundIcon,
    iconBg: "bg-indigo-500/15 border border-indigo-500/30",
    iconText: "text-indigo-600 dark:text-indigo-400",
    badge: "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
    cardBorder: "border-border/85",
    hex: "#6366f1",
  },
  decision: {
    label: "CHECK",
    icon: GitBranchIcon,
    iconBg: "bg-amber-500/15 border border-amber-500/30",
    iconText: "text-amber-600 dark:text-amber-400",
    badge: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300",
    cardBorder: "border-amber-500/30",
    hex: "#f59e0b",
  },
  hook: {
    label: "HOOK",
    icon: ZapIcon,
    iconBg: "bg-cyan-500/15 border border-cyan-500/30",
    iconText: "text-cyan-600 dark:text-cyan-400",
    badge: "border-cyan-500/30 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300",
    cardBorder: "border-cyan-500/30",
    hex: "#06b6d4",
  },
  data: {
    label: "DATA",
    icon: DatabaseIcon,
    iconBg: "bg-violet-500/15 border border-violet-500/30",
    iconText: "text-violet-600 dark:text-violet-400",
    badge: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
    cardBorder: "border-border/85",
    hex: "#8b5cf6",
  },
  real: {
    label: "REAL",
    icon: CheckCircle2Icon,
    iconBg: "bg-emerald-500/20 border border-emerald-500/40",
    iconText: "text-emerald-600 dark:text-emerald-400",
    badge: "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    cardBorder: "border-emerald-500/50",
    hex: "#10b981",
  },
  decoy: {
    label: "DECOY",
    icon: TriangleAlertIcon,
    iconBg: "bg-orange-500/15 border border-orange-500/35",
    iconText: "text-orange-600 dark:text-orange-400",
    badge: "border-orange-500/35 bg-orange-500/12 text-orange-700 dark:text-orange-300",
    cardBorder: "border-dashed border-orange-500/45 bg-card/85",
    hex: "#f97316",
  },
  sink: {
    label: "SINK / C2",
    icon: GlobeIcon,
    iconBg: "bg-rose-500/15 border border-rose-500/30",
    iconText: "text-rose-600 dark:text-rose-400",
    badge: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    cardBorder: "border-border/85",
    hex: "#f43f5e",
  },
};

interface FlowEdgeVisual {
  label: string;
  stroke: string;
  markerId: string;
  dash?: string;
  pillCls: string;
}

export const FLOW_EDGE_META: Record<NormalizedFlowEdgeKind, FlowEdgeVisual> = {
  flow: {
    label: t("executes"),
    stroke: "#64748b",
    markerId: "url(#flow-arrow-slate)",
    pillCls: "border-border/80 bg-card/95 text-foreground/85",
  },
  branch_real: {
    label: t("real branch"),
    stroke: "#10b981",
    markerId: "url(#flow-arrow-emerald)",
    pillCls: "border-emerald-500/35 bg-card/95 text-emerald-700 dark:text-emerald-300",
  },
  decoy: {
    label: t("decoy branch"),
    stroke: "#f97316",
    markerId: "url(#flow-arrow-orange)",
    dash: "5 3",
    pillCls: "border-orange-500/35 bg-card/95 text-orange-700 dark:text-orange-300",
  },
  hook: {
    label: t("hook / hijack"),
    stroke: "#06b6d4",
    markerId: "url(#flow-arrow-cyan)",
    dash: "5 3",
    pillCls: "border-cyan-500/35 bg-card/95 text-cyan-700 dark:text-cyan-300",
  },
  data_mutate: {
    label: t("data / key"),
    stroke: "#a855f7",
    markerId: "url(#flow-arrow-violet)",
    dash: "3 3",
    pillCls: "border-violet-500/35 bg-card/95 text-violet-700 dark:text-violet-300",
  },
  unpack: {
    label: t("unpacks"),
    stroke: "#6366f1",
    markerId: "url(#flow-arrow-indigo)",
    pillCls: "border-indigo-500/35 bg-card/95 text-indigo-700 dark:text-indigo-300",
  },
  ipc: {
    label: t("IPC / pipe"),
    stroke: "#38bdf8",
    markerId: "url(#flow-arrow-sky)",
    dash: "6 3",
    pillCls: "border-sky-500/35 bg-card/95 text-sky-700 dark:text-sky-300",
  },
};

export const FLOW_ARROW_MARKERS = [
  { id: "flow-arrow-slate", color: "#64748b" },
  { id: "flow-arrow-emerald", color: "#10b981" },
  { id: "flow-arrow-orange", color: "#f97316" },
  { id: "flow-arrow-cyan", color: "#06b6d4" },
  { id: "flow-arrow-violet", color: "#a855f7" },
  { id: "flow-arrow-indigo", color: "#6366f1" },
  { id: "flow-arrow-sky", color: "#38bdf8" },
] as const;

export function resolveFlowStageKind(s: REFlowStage): NormalizedFlowStageKind {
  const k = (s.kind || "").trim().toLowerCase();
  if (
    k === "entry" ||
    k === "stage" ||
    k === "decision" ||
    k === "hook" ||
    k === "transform" ||
    k === "data" ||
    k === "real" ||
    k === "decoy" ||
    k === "sink"
  ) {
    return k;
  }
  const titleL = (s.title || "").toLowerCase();
  const iconL = (s.icon || "").toLowerCase();
  if (titleL.includes("decoy") || titleL.includes("fake")) return "decoy";
  if (titleL.includes("real flag") || titleL.includes("verified flag")) return "real";
  if (iconL === "c2" || iconL === "download") return "sink";
  if (iconL === "decode") return "transform";
  if (iconL === "hollow" || titleL.includes("hook") || titleL.includes("hijack")) return "hook";
  if (titleL.includes("anti-") || titleL.includes("check") || titleL.includes("gate") || titleL.includes("guard")) {
    return "decision";
  }
  if (s.step === 1) return "entry";
  return "stage";
}

export function resolveFlowEdgeKind(e: REFlowEdge): NormalizedFlowEdgeKind {
  const k = (e.kind || "").trim().toLowerCase();
  if (
    k === "flow" ||
    k === "branch_real" ||
    k === "decoy" ||
    k === "hook" ||
    k === "data_mutate" ||
    k === "unpack" ||
    k === "ipc"
  ) {
    return k;
  }
  const lbl = (e.label || "").toLowerCase();
  if (lbl.includes("decoy") || lbl.includes("fake") || lbl.includes("debugged")) return "decoy";
  if (lbl.includes("hook") || lbl.includes("hijack") || lbl.includes("iat") || lbl.includes("trap")) return "hook";
  if (lbl.includes("mutate") || lbl.includes("key") || lbl.includes("writes")) return "data_mutate";
  if (lbl.includes("unpack") || lbl.includes("extract") || lbl.includes("drop")) return "unpack";
  if (lbl.includes("ipc") || lbl.includes("pipe") || lbl.includes("channel")) return "ipc";
  return "flow";
}

function pickStageIcon(s: REFlowStage, kind: NormalizedFlowStageKind): LucideIcon {
  const iconL = (s.icon || "").toLowerCase();
  if (kind === "decoy") return TriangleAlertIcon;
  if (kind === "real") return CheckCircle2Icon;
  if (kind === "decision") return ShieldAlertIcon;
  if (kind === "hook") return ZapIcon;
  if (iconL === "decode") return KeyRoundIcon;
  if (iconL === "hollow" || iconL === "apk") return PackageOpenIcon;
  if (iconL === "c2" || iconL === "download") return GlobeIcon;
  return FLOW_STAGE_META[kind].icon;
}

export function resolveFlowStageArtifactId(
  stage: REFlowStage,
  artifacts: REArtifact[],
  fallbackArtifactId?: number,
): number | undefined {
  if (stage.artifact_id && stage.artifact_id > 0) return stage.artifact_id;
  if (stage.artifacts && stage.artifacts.length > 0) {
    for (const rawName of stage.artifacts) {
      const nl = rawName.trim().toLowerCase();
      const hit = artifacts.find((a) => (a.filename || "").trim().toLowerCase() === nl);
      if (hit) return hit.id;
    }
  }
  if (fallbackArtifactId && fallbackArtifactId > 0) return fallbackArtifactId;
  const prim = artifacts.find((a) => a.role === "primary") ?? artifacts[0];
  return prim?.id;
}

// ---------------------------------------------------------------------------
// Hover Focus Context (60fps zero-rebuild highlight of active flow paths!)
// ---------------------------------------------------------------------------
export interface FlowHoverContextValue {
  hoveredId: string | null;
  connectedSet: Set<string>;
  setHoveredId: (id: string | null) => void;
}

export const FlowHoverContext = React.createContext<FlowHoverContextValue>({
  hoveredId: null,
  connectedSet: new Set(),
  setHoveredId: () => {},
});

// ---------------------------------------------------------------------------
// Execution Flow DAG Layouts:
//   1. "grid" (Default): Compact 2D Phase-Swimlane / Wrapped Left-to-Right Grid
//      so multi-stage linear & branching flows (e.g. 8–15 steps) fit cleanly on
//      one widescreen viewport instead of a narrow 1-column vertical stick.
//   2. "vertical": Classic Sugiyama Top-to-Bottom Layered DAG.
// ---------------------------------------------------------------------------
export type FlowLayoutMode = "grid" | "vertical";

export interface FlowLayoutOptions {
  mode?: FlowLayoutMode;
  compact?: boolean;
}

export interface FlowPortSpec {
  id: string;
  pct: number;
  position?: Position;
}

export interface FlowPhaseLane {
  id: string;
  label: string;
  count: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

export type FlowEdgeRouteKind = "vertical" | "horizontal" | "same_row_bus" | "corridor";

export interface RoutedFlowEdge {
  id: string;
  edge: REFlowEdge;
  kind: NormalizedFlowEdgeKind;
  routeKind: FlowEdgeRouteKind;
  sourceHandle: string;
  targetHandle: string;
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
  corridorFrac: number;
}

function buildRoundedPath(pts: Array<{ x: number; y: number }>, radius = 7): string {
  const clean: Array<{ x: number; y: number }> = [];
  for (const p of pts) {
    const prev = clean[clean.length - 1];
    if (prev && Math.abs(prev.x - p.x) < 0.5 && Math.abs(prev.y - p.y) < 0.5) continue;
    clean.push(p);
  }
  if (clean.length < 2) return "";
  if (clean.length === 2) return `M ${clean[0].x} ${clean[0].y} L ${clean[1].x} ${clean[1].y}`;

  let d = `M ${clean[0].x} ${clean[0].y}`;
  for (let i = 1; i < clean.length - 1; i++) {
    const prev = clean[i - 1];
    const curr = clean[i];
    const next = clean[i + 1];
    const v1x = curr.x - prev.x;
    const v1y = curr.y - prev.y;
    const len1 = Math.hypot(v1x, v1y);
    const v2x = next.x - curr.x;
    const v2y = next.y - curr.y;
    const len2 = Math.hypot(v2x, v2y);
    if (len1 < 0.5 || len2 < 0.5) {
      d += ` L ${curr.x} ${curr.y}`;
      continue;
    }
    const r = Math.min(radius, len1 / 2, len2 / 2);
    const p1x = curr.x - (v1x / len1) * r;
    const p1y = curr.y - (v1y / len1) * r;
    const p2x = curr.x + (v2x / len2) * r;
    const p2y = curr.y + (v2y / len2) * r;
    d += ` L ${p1x.toFixed(1)} ${p1y.toFixed(1)} Q ${curr.x.toFixed(1)} ${curr.y.toFixed(1)} ${p2x.toFixed(1)} ${p2y.toFixed(1)}`;
  }
  const last = clean[clean.length - 1];
  d += ` L ${last.x.toFixed(1)} ${last.y.toFixed(1)}`;
  return d;
}

function estimateFlowCardHeight(s: REFlowStage, compact: boolean): number {
  const hasPhase = !compact && Boolean(s.phase);
  const hasMetaLine = Boolean(s.action || s.technique);
  const maxDetails = compact ? 1 : 3;
  const details = (s.details ?? []).slice(0, maxDetails);
  let detH = 0;
  for (const d of details) {
    const charsPerLine = compact ? 34 : 38;
    const lines = Math.min(2, Math.max(1, Math.ceil(d.length / charsPerLine)));
    detH += lines * (compact ? 14.5 : 15.5) + 4;
  }
  const hasCoord = Boolean(s.va || s.symbol_name || (s.artifacts && s.artifacts.length > 0));
  return (
    (compact ? 42 : 48) +
    (hasPhase ? 16 : 0) +
    (hasMetaLine ? (compact ? 18 : 22) : 0) +
    (details.length > 0 ? detH + (compact ? 10 : 14) : 0) +
    (hasCoord ? (compact ? 25 : 28) : 0) +
    8
  );
}

function layoutExecutionFlowGrid(
  fg: REFlowGraph,
  compact: boolean,
): {
  pos: Map<string, { x: number; y: number }>;
  inPorts: Map<string, FlowPortSpec[]>;
  outPorts: Map<string, FlowPortSpec[]>;
  routed: RoutedFlowEdge[];
  phaseLanes: FlowPhaseLane[];
} {
  const pos = new Map<string, { x: number; y: number }>();
  const inPorts = new Map<string, FlowPortSpec[]>();
  const outPorts = new Map<string, FlowPortSpec[]>();
  const routed: RoutedFlowEdge[] = [];
  const phaseLanes: FlowPhaseLane[] = [];

  const stages = fg.stages ?? [];
  if (stages.length === 0) return { pos, inPorts, outPorts, routed, phaseLanes };

  const CARD_W = compact ? 264 : 296;
  const COL_GAP = compact ? 132 : 144;
  const CORRIDOR_PITCH = 22;

  const stageIds = stages.map((s) => s.id);
  const stageSet = new Set(stageIds);
  const stageById = new Map(stages.map((s) => [s.id, s]));
  const boxes = new Map<string, { w: number; h: number }>();
  for (const s of stages) boxes.set(s.id, { w: CARD_W, h: estimateFlowCardHeight(s, compact) });

  const indexedEdges = (fg.edges ?? [])
    .filter((e) => stageSet.has(e.from) && stageSet.has(e.to) && e.from !== e.to)
    .map((e, i) => ({ id: `fe:${i}:${e.from}->${e.to}`, edge: e }));

  const outMap = new Map<string, typeof indexedEdges>();
  const inMap = new Map<string, typeof indexedEdges>();
  for (const ie of indexedEdges) {
    const o = outMap.get(ie.edge.from) ?? [];
    o.push(ie);
    outMap.set(ie.edge.from, o);
    const inn = inMap.get(ie.edge.to) ?? [];
    inn.push(ie);
    inMap.set(ie.edge.to, inn);
  }

  // 1. Back-edge detection (DFS)
  const color = new Map<string, 0 | 1 | 2>();
  for (const id of stageIds) color.set(id, 0);
  const backIds = new Set<string>();
  const roots = stageIds.filter((id) => (inMap.get(id)?.length ?? 0) === 0);
  const dfsStart = [...roots, ...stageIds.filter((id) => !roots.includes(id))];
  const dfs = (u: string) => {
    color.set(u, 1);
    for (const ie of outMap.get(u) ?? []) {
      const c = color.get(ie.edge.to) ?? 0;
      if (c === 1) backIds.add(ie.id);
      else if (c === 0) dfs(ie.edge.to);
    }
    color.set(u, 2);
  };
  for (const id of dfsStart) {
    if (color.get(id) === 0) dfs(id);
  }

  // 2. Topological ordering biased by explicit stage.step
  const fwdInDeg = new Map<string, number>();
  const fwdOuts = new Map<string, string[]>();
  const fwdIns = new Map<string, string[]>();
  for (const id of stageIds) {
    fwdInDeg.set(id, 0);
    fwdOuts.set(id, []);
    fwdIns.set(id, []);
  }
  for (const ie of indexedEdges) {
    if (backIds.has(ie.id)) continue;
    fwdOuts.get(ie.edge.from)!.push(ie.edge.to);
    fwdIns.get(ie.edge.to)!.push(ie.edge.from);
    fwdInDeg.set(ie.edge.to, (fwdInDeg.get(ie.edge.to) ?? 0) + 1);
  }

  const origIdx = new Map(stageIds.map((id, idx) => [id, idx]));
  const stepKey = (id: string) => {
    const st = stageById.get(id)?.step ?? 0;
    return st > 0 ? st : 10000 + (origIdx.get(id) ?? 0);
  };

  const ready = stageIds.filter((id) => (fwdInDeg.get(id) ?? 0) === 0).sort((a, b) => stepKey(a) - stepKey(b));
  const topoOrder: string[] = [];
  const inDegWork = new Map(fwdInDeg);
  while (ready.length > 0) {
    ready.sort((a, b) => stepKey(a) - stepKey(b));
    const u = ready.shift()!;
    topoOrder.push(u);
    for (const v of fwdOuts.get(u) ?? []) {
      const nd = (inDegWork.get(v) ?? 1) - 1;
      inDegWork.set(v, nd);
      if (nd === 0) ready.push(v);
    }
  }
  for (const id of stageIds) {
    if (!topoOrder.includes(id)) topoOrder.push(id);
  }

  // 3. Separate side-branch terminal leaves (e.g. decoy / rejection sink branching off a continuing gate)
  //    so they sit cleanly below their parent decision gate(s) instead of breaking the main horizontal spine.
  const branchOffLeaves: string[] = [];
  const branchOffSet = new Set<string>();
  for (const id of topoOrder) {
    const st = stageById.get(id);
    if (!st) continue;
    const kind = resolveFlowStageKind(st);
    const outs = fwdOuts.get(id) ?? [];
    const ins = fwdIns.get(id) ?? [];
    if (outs.length === 0 && ins.length > 0 && (kind === "decoy" || kind === "sink")) {
      const parentContinues = ins.some((p) => (fwdOuts.get(p) ?? []).some((sib) => sib !== id));
      if (parentContinues) {
        branchOffLeaves.push(id);
        branchOffSet.add(id);
      }
    }
  }
  const mainSpine = topoOrder.filter((id) => !branchOffSet.has(id));

  // 4. Pack main spine into balanced 2D horizontal rows (phase-aware when distinct phases exist!)
  interface VisualRow {
    ids: string[];
    phaseLabel: string;
    isSubBranch?: boolean;
  }

  const MAX_COLS = mainSpine.length <= 6 ? 3 : 4;
  const nonEmptyPhases = mainSpine.map((id) => (stageById.get(id)?.phase || "").trim()).filter(Boolean);
  const distinctPhases = new Set(nonEmptyPhases);
  const usePhaseBands = distinctPhases.size >= 2 && nonEmptyPhases.length >= Math.ceil(mainSpine.length * 0.5);

  const visualRows: VisualRow[] = [];

  if (usePhaseBands) {
    // Group consecutive mainSpine stages by phase label
    const rawBands: Array<{ phaseLabel: string; ids: string[] }> = [];
    for (const id of mainSpine) {
      const pLabel = (stageById.get(id)?.phase || "").trim() || "Flow";
      const last = rawBands[rawBands.length - 1];
      if (last && last.phaseLabel.toLowerCase() === pLabel.toLowerCase()) {
        last.ids.push(id);
      } else {
        rawBands.push({ phaseLabel: pLabel, ids: [id] });
      }
    }

    // Merge a trailing singleton band (e.g. 1-card final Flag Output) onto the previous band when it fits
    // and connects directly, so the main pipeline ends crisply on the right instead of dangling alone.
    for (let i = rawBands.length - 1; i >= 1; i--) {
      const cur = rawBands[i];
      const prev = rawBands[i - 1];
      if (cur.ids.length === 1 && prev.ids.length < MAX_COLS) {
        const targetId = cur.ids[0];
        const linkedFromPrev = prev.ids.some((pid) => (fwdOuts.get(pid) ?? []).includes(targetId));
        if (linkedFromPrev) {
          prev.ids.push(targetId);
          rawBands.splice(i, 1);
        }
      }
    }

    for (const band of rawBands) {
      if (band.ids.length <= MAX_COLS) {
        visualRows.push({ phaseLabel: band.phaseLabel, ids: band.ids });
      } else {
        const numChunks = Math.ceil(band.ids.length / MAX_COLS);
        const chunkW = Math.ceil(band.ids.length / numChunks);
        for (let off = 0; off < band.ids.length; off += chunkW) {
          visualRows.push({
            phaseLabel: band.phaseLabel,
            ids: band.ids.slice(off, off + chunkW),
          });
        }
      }
    }
  } else {
    const n = mainSpine.length;
    const cols = n <= 4 ? Math.max(1, n) : n <= 6 ? 3 : Math.ceil(n / Math.ceil(n / 4));
    for (let off = 0; off < n; off += cols) {
      visualRows.push({ phaseLabel: "", ids: mainSpine.slice(off, off + cols) });
    }
  }

  // Record main row index for each main-spine node
  const mainRowOf = new Map<string, number>();
  visualRows.forEach((vr, rIdx) => vr.ids.forEach((id) => mainRowOf.set(id, rIdx)));

  // Insert sub-branch rows immediately after the max parent row of each branch-off leaf
  const leavesByParentRow = new Map<number, string[]>();
  for (const lid of branchOffLeaves) {
    const parentRows = (fwdIns.get(lid) ?? []).map((p) => mainRowOf.get(p) ?? 0);
    const pr = parentRows.length > 0 ? Math.max(...parentRows) : Math.max(0, visualRows.length - 1);
    const arr = leavesByParentRow.get(pr) ?? [];
    arr.push(lid);
    leavesByParentRow.set(pr, arr);
  }

  const finalRows: VisualRow[] = [];
  for (let r = 0; r < visualRows.length; r++) {
    finalRows.push(visualRows[r]);
    const subLeaves = leavesByParentRow.get(r);
    if (subLeaves && subLeaves.length > 0) {
      finalRows.push({
        phaseLabel: visualRows[r].phaseLabel,
        ids: subLeaves,
        isSubBranch: true,
      });
    }
  }

  // Map every stage to its final (row, col)
  const rowOf = new Map<string, number>();
  const colOf = new Map<string, number>();
  finalRows.forEach((vr, rIdx) => {
    vr.ids.forEach((id, cIdx) => {
      rowOf.set(id, rIdx);
      colOf.set(id, cIdx);
    });
  });

  // 5. Preliminary horizontal X assignment (left-aligned swimlanes for main rows; parent-centered for sub-branch rows)
  const rawX = new Map<string, number>();
  for (let r = 0; r < finalRows.length; r++) {
    const vr = finalRows[r];
    if (!vr.isSubBranch) {
      vr.ids.forEach((id, c) => {
        rawX.set(id, c * (CARD_W + COL_GAP));
      });
    } else {
      // Position each branch-off leaf centered under its parents' average X, then resolve any horizontal collision
      const desired = vr.ids.map((id) => {
        const ps = fwdIns.get(id) ?? [];
        const avgCenter =
          ps.length > 0
            ? ps.reduce((acc, p) => acc + (rawX.get(p) ?? 0) + CARD_W / 2, 0) / ps.length
            : CARD_W / 2;
        return { id, x: Math.round(avgCenter - CARD_W / 2) };
      });
      desired.sort((a, b) => a.x - b.x);
      for (let i = 1; i < desired.length; i++) {
        const minAllowed = desired[i - 1].x + CARD_W + COL_GAP * 0.6;
        if (desired[i].x < minAllowed) {
          desired[i].x = Math.round(minAllowed);
        }
      }
      // Keep non-negative inside the main canvas rail
      for (const item of desired) {
        rawX.set(item.id, Math.max(0, item.x));
      }
      // Refresh col order for sub-branch row after sorting by X
      vr.ids = desired.map((d) => d.id);
      vr.ids.forEach((id, c) => colOf.set(id, c));
    }
  }

  // 6. Classify every edge geometry & count inter-row bus lanes so vertical gaps fit all lanes + labels cleanly
  const edgeKindGeom = new Map<string, FlowEdgeRouteKind>();
  const gapLaneCounts = new Map<number, number>();
  const gapHasLabel = new Map<number, boolean>();
  const touchGap = (g: number, labeled: boolean) => {
    gapLaneCounts.set(g, (gapLaneCounts.get(g) ?? 0) + 1);
    if (labeled) gapHasLabel.set(g, true);
  };

  for (const ie of indexedEdges) {
    const rs = rowOf.get(ie.edge.from) ?? 0;
    const rd = rowOf.get(ie.edge.to) ?? 0;
    const cs = colOf.get(ie.edge.from) ?? 0;
    const cd = colOf.get(ie.edge.to) ?? 0;
    const hasLbl = Boolean((ie.edge.label || "").trim());

    if (rs === rd && cd === cs + 1 && !finalRows[rs]?.isSubBranch) {
      edgeKindGeom.set(ie.id, "horizontal");
    } else if (rs === rd) {
      edgeKindGeom.set(ie.id, "same_row_bus");
      touchGap(rs, hasLbl);
    } else if (rd === rs + 1) {
      edgeKindGeom.set(ie.id, "vertical");
      touchGap(rs, hasLbl);
    } else {
      edgeKindGeom.set(ie.id, "corridor");
      touchGap(rs, false);
      touchGap(rd - 1, false);
    }
  }

  const pitchForGap = (g: number) => (gapHasLabel.get(g) ? 26 : 15);

  // 7. Assign final (x, y) coordinates with dynamic vertical spacing
  const rankTopY: number[] = [];
  const rankBottomY: number[] = [];
  let minX = Infinity;
  let maxX = -Infinity;

  const topLanes = gapLaneCounts.get(-1) ?? 0;
  let curY = topLanes > 0 ? 32 + topLanes * 16 : 0;

  for (let r = 0; r < finalRows.length; r++) {
    const vr = finalRows[r];
    let maxH = compact ? 86 : 96;
    rankTopY[r] = curY;
    for (const id of vr.ids) {
      const box = boxes.get(id) ?? { w: CARD_W, h: 110 };
      const x = rawX.get(id) ?? 0;
      pos.set(id, { x: Math.round(x), y: Math.round(curY) });
      if (x < minX) minX = x;
      if (x + box.w > maxX) maxX = x + box.w;
      if (box.h > maxH) maxH = box.h;
    }
    rankBottomY[r] = curY + maxH;

    const lanes = gapLaneCounts.get(r) ?? 0;
    const pitch = pitchForGap(r);
    const nextIsSub = Boolean(finalRows[r + 1]?.isSubBranch);
    const baseGap = nextIsSub ? 56 : 64;
    const gapH = lanes === 0 ? 48 : Math.max(baseGap, 38 + lanes * pitch);
    curY += maxH + gapH;
  }

  if (!Number.isFinite(minX)) {
    minX = 0;
    maxX = CARD_W;
  }

  // 8. Build sleek Left-Rail Phase Swimlane headers (ZERO arrow crossings!)
  const RAIL_W = 164;
  const RAIL_GAP = 28;
  if (usePhaseBands) {
    let r = 0;
    while (r < finalRows.length) {
      const lbl = finalRows[r].phaseLabel;
      if (!lbl) {
        r++;
        continue;
      }
      let endR = r;
      let count = finalRows[r].ids.length;
      while (endR + 1 < finalRows.length && finalRows[endR + 1].phaseLabel.toLowerCase() === lbl.toLowerCase()) {
        endR++;
        count += finalRows[endR].ids.length;
      }
      phaseLanes.push({
        id: `phase-lane-${r}`,
        label: lbl,
        count,
        x: Math.round(minX - RAIL_W - RAIL_GAP),
        y: Math.round(rankTopY[r]),
        width: RAIL_W,
        height: Math.max(76, Math.round(rankBottomY[endR] - rankTopY[r])),
      });
      r = endR + 1;
    }
  }

  const corridorMinX = phaseLanes.length > 0 ? minX - RAIL_W - RAIL_GAP : minX;
  const centerXOf = (id: string) => (pos.get(id)?.x ?? 0) + CARD_W / 2;

  // 9. Build multi-sided ports per node (Right/Left for horizontal flow, Bottom/Top for cross-row & skip edges)
  const srcHandleMap = new Map<string, string>();
  const dstHandleMap = new Map<string, string>();

  for (const id of stageIds) {
    const outSpecs: FlowPortSpec[] = [];
    const inSpecs: FlowPortSpec[] = [];

    const allOuts = outMap.get(id) ?? [];
    const hOuts = allOuts.filter((ie) => edgeKindGeom.get(ie.id) === "horizontal");
    const bOuts = allOuts
      .filter((ie) => edgeKindGeom.get(ie.id) !== "horizontal")
      .sort((a, b) => centerXOf(a.edge.to) - centerXOf(b.edge.to));

    hOuts.forEach((ie, i) => {
      const pct = hOuts.length === 1 ? 50 : 32 + (36 * i) / (hOuts.length - 1);
      const hid = `fout-r-${i}`;
      srcHandleMap.set(ie.id, hid);
      outSpecs.push({ id: hid, pct, position: Position.Right });
    });
    bOuts.forEach((ie, i) => {
      const pct = bOuts.length === 1 ? 50 : 24 + (52 * i) / (bOuts.length - 1);
      const hid = `fout-b-${i}`;
      srcHandleMap.set(ie.id, hid);
      outSpecs.push({ id: hid, pct, position: Position.Bottom });
    });

    const allIns = inMap.get(id) ?? [];
    const hIns = allIns.filter((ie) => edgeKindGeom.get(ie.id) === "horizontal");
    const bIns = allIns
      .filter((ie) => edgeKindGeom.get(ie.id) === "same_row_bus")
      .sort((a, b) => centerXOf(a.edge.from) - centerXOf(b.edge.from));
    const tIns = allIns
      .filter((ie) => edgeKindGeom.get(ie.id) !== "horizontal" && edgeKindGeom.get(ie.id) !== "same_row_bus")
      .sort((a, b) => centerXOf(a.edge.from) - centerXOf(b.edge.from));

    hIns.forEach((ie, i) => {
      const pct = hIns.length === 1 ? 50 : 32 + (36 * i) / (hIns.length - 1);
      const hid = `fin-l-${i}`;
      dstHandleMap.set(ie.id, hid);
      inSpecs.push({ id: hid, pct, position: Position.Left });
    });
    tIns.forEach((ie, i) => {
      const pct = tIns.length === 1 ? 50 : 24 + (52 * i) / (tIns.length - 1);
      const hid = `fin-t-${i}`;
      dstHandleMap.set(ie.id, hid);
      inSpecs.push({ id: hid, pct, position: Position.Top });
    });
    bIns.forEach((ie, i) => {
      const pct = bIns.length === 1 ? 50 : 26 + (48 * i) / (bIns.length - 1);
      const hid = `fin-b-${i}`;
      dstHandleMap.set(ie.id, hid);
      inSpecs.push({ id: hid, pct, position: Position.Bottom });
    });

    outPorts.set(id, outSpecs);
    inPorts.set(id, inSpecs);
  }

  // 10. Allocate bus lanes & outside corridors
  const nextSlot = new Map<number, number>();
  const allocGapY = (g: number) => {
    const slot = nextSlot.get(g) ?? 0;
    nextSlot.set(g, slot + 1);
    const pitch = pitchForGap(g);
    if (g < 0) return Math.round(rankTopY[0] - 24 - slot * 16);
    return Math.round(rankBottomY[g] + 24 + slot * pitch);
  };

  let leftSlot = 0;
  let rightSlot = 0;
  const midX = (minX + maxX) / 2;

  const sortedEdges = [...indexedEdges].sort((a, b) => {
    const spanA = Math.abs((rowOf.get(a.edge.to) ?? 0) - (rowOf.get(a.edge.from) ?? 0));
    const spanB = Math.abs((rowOf.get(b.edge.to) ?? 0) - (rowOf.get(b.edge.from) ?? 0));
    if (spanA !== spanB) return spanA - spanB;
    return centerXOf(a.edge.from) - centerXOf(b.edge.from);
  });

  for (const ie of sortedEdges) {
    const rs = rowOf.get(ie.edge.from) ?? 0;
    const rd = rowOf.get(ie.edge.to) ?? 0;
    const routeKind = edgeKindGeom.get(ie.id) ?? "vertical";
    const kind = resolveFlowEdgeKind(ie.edge);
    const isBack = backIds.has(ie.id) || rd < rs;

    if (routeKind === "horizontal") {
      routed.push({
        id: ie.id,
        edge: ie.edge,
        kind,
        routeKind: "horizontal",
        sourceHandle: srcHandleMap.get(ie.id) ?? "fout-r-0",
        targetHandle: dstHandleMap.get(ie.id) ?? "fin-l-0",
        isBack: false,
        isMultiRank: false,
        exitBusY: 0,
        entryBusY: 0,
        corridorFrac: 0.5,
      });
    } else if (routeKind === "same_row_bus" || routeKind === "vertical") {
      const busY = allocGapY(rs);
      routed.push({
        id: ie.id,
        edge: ie.edge,
        kind,
        routeKind,
        sourceHandle: srcHandleMap.get(ie.id) ?? "fout-b-0",
        targetHandle: dstHandleMap.get(ie.id) ?? (routeKind === "same_row_bus" ? "fin-b-0" : "fin-t-0"),
        isBack,
        isMultiRank: false,
        exitBusY: busY,
        entryBusY: busY,
        corridorFrac: 0.5,
      });
    } else {
      const exitBusY = allocGapY(rs);
      const entryBusY = allocGapY(rd - 1);
      const avgX = (centerXOf(ie.edge.from) + centerXOf(ie.edge.to)) / 2;
      let corridorX: number;
      let slotIdx: number;
      if (avgX <= midX) {
        slotIdx = leftSlot++;
        corridorX = Math.round(corridorMinX - 56 - slotIdx * CORRIDOR_PITCH);
      } else {
        slotIdx = rightSlot++;
        corridorX = Math.round(maxX + 56 + slotIdx * CORRIDOR_PITCH);
      }
      const fracTable = [0.48, 0.3, 0.66, 0.39, 0.58];
      routed.push({
        id: ie.id,
        edge: ie.edge,
        kind,
        routeKind: "corridor",
        sourceHandle: srcHandleMap.get(ie.id) ?? "fout-b-0",
        targetHandle: dstHandleMap.get(ie.id) ?? "fin-t-0",
        isBack,
        isMultiRank: !isBack,
        exitBusY,
        entryBusY,
        corridorX,
        corridorFrac: fracTable[slotIdx % fracTable.length],
      });
    }
  }

  return { pos, inPorts, outPorts, routed, phaseLanes };
}

export function layoutExecutionFlowDAG(
  fg: REFlowGraph,
  opts?: FlowLayoutOptions,
): {
  pos: Map<string, { x: number; y: number }>;
  inPorts: Map<string, FlowPortSpec[]>;
  outPorts: Map<string, FlowPortSpec[]>;
  routed: RoutedFlowEdge[];
  phaseLanes: FlowPhaseLane[];
} {
  const mode: FlowLayoutMode = opts?.mode ?? "grid";
  const compact = opts?.compact ?? (fg.stages?.length ?? 0) >= 6;
  if (mode === "grid") {
    return layoutExecutionFlowGrid(fg, compact);
  }

  const pos = new Map<string, { x: number; y: number }>();
  const inPorts = new Map<string, FlowPortSpec[]>();
  const outPorts = new Map<string, FlowPortSpec[]>();
  const routed: RoutedFlowEdge[] = [];
  const phaseLanes: FlowPhaseLane[] = [];

  const stages = fg.stages ?? [];
  if (stages.length === 0) return { pos, inPorts, outPorts, routed, phaseLanes };

  const CARD_W = compact ? 264 : 296;
  const COL_GAP = 72;
  const CORRIDOR_PITCH = 22;

  const stageIds = stages.map((s) => s.id);
  const stageSet = new Set(stageIds);
  const stageById = new Map(stages.map((s) => [s.id, s]));
  const boxes = new Map<string, { w: number; h: number }>();
  for (const s of stages) boxes.set(s.id, { w: CARD_W, h: estimateFlowCardHeight(s, compact) });

  const indexedEdges = (fg.edges ?? [])
    .filter((e) => stageSet.has(e.from) && stageSet.has(e.to) && e.from !== e.to)
    .map((e, i) => ({ id: `fe:${i}:${e.from}->${e.to}`, edge: e }));

  const outMap = new Map<string, typeof indexedEdges>();
  const inMap = new Map<string, typeof indexedEdges>();
  for (const ie of indexedEdges) {
    const o = outMap.get(ie.edge.from) ?? [];
    o.push(ie);
    outMap.set(ie.edge.from, o);
    const inn = inMap.get(ie.edge.to) ?? [];
    inn.push(ie);
    inMap.set(ie.edge.to, inn);
  }

  // 1. DFS back-edge detection (respecting step ordering as primary root bias)
  const color = new Map<string, 0 | 1 | 2>();
  for (const id of stageIds) color.set(id, 0);
  const backIds = new Set<string>();
  const roots = stageIds.filter((id) => (inMap.get(id)?.length ?? 0) === 0);
  const dfsStart = [...roots, ...stageIds.filter((id) => !roots.includes(id))];
  const dfs = (u: string) => {
    color.set(u, 1);
    for (const ie of outMap.get(u) ?? []) {
      const c = color.get(ie.edge.to) ?? 0;
      if (c === 1) backIds.add(ie.id);
      else if (c === 0) dfs(ie.edge.to);
    }
    color.set(u, 2);
  };
  for (const id of dfsStart) {
    if (color.get(id) === 0) dfs(id);
  }

  // 2. Rank assignment: honor explicit `stage.row` if majority supply positive row hints;
  //    otherwise compute crisp longest-path DAG ranks (guaranteeing strictly downward flow!).
  const rank = new Map<string, number>();
  const fwdInDeg = new Map<string, number>();
  const fwdOuts = new Map<string, string[]>();
  for (const id of stageIds) {
    rank.set(id, 0);
    fwdInDeg.set(id, 0);
    fwdOuts.set(id, []);
  }
  for (const ie of indexedEdges) {
    if (backIds.has(ie.id)) continue;
    fwdOuts.get(ie.edge.from)!.push(ie.edge.to);
    fwdInDeg.set(ie.edge.to, (fwdInDeg.get(ie.edge.to) ?? 0) + 1);
  }
  const q: string[] = stageIds.filter((id) => (fwdInDeg.get(id) ?? 0) === 0);
  let qi = 0;
  while (qi < q.length) {
    const u = q[qi++];
    const ru = rank.get(u) ?? 0;
    for (const v of fwdOuts.get(u) ?? []) {
      if (ru + 1 > (rank.get(v) ?? 0)) rank.set(v, ru + 1);
      const nd = (fwdInDeg.get(v) ?? 1) - 1;
      fwdInDeg.set(v, nd);
      if (nd === 0) q.push(v);
    }
  }

  // If the author provided explicit `row` hints (e.g. row: 1, 2, 3, 4) across stages, lift rank where compatible
  const withExplicitRow = stages.filter((s) => (s.row ?? 0) > 0);
  if (withExplicitRow.length === stages.length && stages.length >= 2) {
    const minRow = Math.min(...withExplicitRow.map((s) => s.row!));
    for (const s of stages) {
      rank.set(s.id, s.row! - minRow);
    }
  }

  let maxRank = 0;
  for (const r of rank.values()) {
    if (r > maxRank) maxRank = r;
  }

  const rows: string[][] = Array.from({ length: maxRank + 1 }, () => []);
  for (const id of stageIds) {
    rows[rank.get(id) ?? 0].push(id);
  }

  // 3. 3-pass Sugiyama barycenter crossing minimization (breaking ties by stage.step order!)
  const colIdx = new Map<string, number>();
  const refreshCols = () => rows.forEach((row) => row.forEach((id, i) => colIdx.set(id, i)));
  refreshCols();

  const stepOf = (id: string) => {
    const st = stageById.get(id)?.step ?? 0;
    return st > 0 ? st : 999;
  };

  for (let pass = 0; pass < 3; pass++) {
    for (let r = 1; r <= maxRank; r++) {
      rows[r].sort((a, b) => {
        const pa = (inMap.get(a) ?? []).filter((ie) => !backIds.has(ie.id));
        const pb = (inMap.get(b) ?? []).filter((ie) => !backIds.has(ie.id));
        const avg = (list: typeof indexedEdges, fb: number) =>
          list.length === 0 ? fb : list.reduce((s, ie) => s + (colIdx.get(ie.edge.from) ?? 0), 0) / list.length;
        const diff = avg(pa, colIdx.get(a) ?? 0) - avg(pb, colIdx.get(b) ?? 0);
        if (Math.abs(diff) > 0.05) return diff;
        return stepOf(a) - stepOf(b);
      });
      refreshCols();
    }
    for (let r = maxRank - 1; r >= 0; r--) {
      rows[r].sort((a, b) => {
        const ca = (outMap.get(a) ?? []).filter((ie) => !backIds.has(ie.id));
        const cb = (outMap.get(b) ?? []).filter((ie) => !backIds.has(ie.id));
        const avg = (list: typeof indexedEdges, fb: number) =>
          list.length === 0 ? fb : list.reduce((s, ie) => s + (colIdx.get(ie.edge.to) ?? 0), 0) / list.length;
        const diff = avg(ca, colIdx.get(a) ?? 0) - avg(cb, colIdx.get(b) ?? 0);
        if (Math.abs(diff) > 0.05) return diff;
        return stepOf(a) - stepOf(b);
      });
      refreshCols();
    }
  }

  // 4. Count bus lanes per inter-row gap (generous pitch when edges carry inline text labels!)
  const gapLaneCounts = new Map<number, number>();
  const gapHasLabel = new Map<number, boolean>();
  const touchGap = (g: number, labeled: boolean) => {
    gapLaneCounts.set(g, (gapLaneCounts.get(g) ?? 0) + 1);
    if (labeled) gapHasLabel.set(g, true);
  };
  for (const ie of indexedEdges) {
    const rs = rank.get(ie.edge.from) ?? 0;
    const rd = rank.get(ie.edge.to) ?? 0;
    const isBack = backIds.has(ie.id) || rd <= rs;
    const isMulti = !isBack && rd > rs + 1;
    const hasLbl = Boolean((ie.edge.label || "").trim());
    if (!isBack && !isMulti) {
      touchGap(rs, hasLbl);
    } else {
      touchGap(rs, false);
      touchGap(rd - 1, false);
    }
  }

  const pitchForGap = (g: number) => (gapHasLabel.get(g) ? 26 : 14);

  // 5. Assign centered (x, y) coordinates with label-safe dynamic inter-row gaps
  const rankTopY: number[] = [];
  const rankBottomY: number[] = [];
  let minX = Infinity;
  let maxX = -Infinity;

  const topLanes = gapLaneCounts.get(-1) ?? 0;
  let curY = topLanes > 0 ? 32 + topLanes * 16 : 0;

  for (let r = 0; r <= maxRank; r++) {
    const rowIds = rows[r];
    if (rowIds.length === 0) {
      rankTopY[r] = curY;
      rankBottomY[r] = curY;
      continue;
    }
    const totalW = rowIds.length * CARD_W + Math.max(0, rowIds.length - 1) * COL_GAP;
    let curX = -totalW / 2;
    let maxH = 90;
    rankTopY[r] = curY;
    for (const id of rowIds) {
      const box = boxes.get(id) ?? { w: CARD_W, h: 120 };
      pos.set(id, { x: Math.round(curX), y: Math.round(curY) });
      if (curX < minX) minX = curX;
      if (curX + box.w > maxX) maxX = curX + box.w;
      if (box.h > maxH) maxH = box.h;
      curX += box.w + COL_GAP;
    }
    rankBottomY[r] = curY + maxH;

    const lanes = gapLaneCounts.get(r) ?? 0;
    const pitch = pitchForGap(r);
    const gapH = lanes === 0 ? 52 : Math.max(66, 38 + lanes * pitch);
    curY += maxH + gapH;
  }

  if (!Number.isFinite(minX)) {
    minX = -CARD_W / 2;
    maxX = CARD_W / 2;
  }

  const centerXOf = (id: string) => (pos.get(id)?.x ?? 0) + CARD_W / 2;

  // 6. Spread multi-port Top (in) & Bottom (out) handles evenly sorted by neighbor X
  const srcHandleMap = new Map<string, string>();
  const dstHandleMap = new Map<string, string>();

  for (const id of stageIds) {
    const outs = [...(outMap.get(id) ?? [])];
    outs.sort((a, b) => centerXOf(a.edge.to) - centerXOf(b.edge.to));
    outPorts.set(
      id,
      outs.map((ie, i) => {
        const pct = outs.length === 1 ? 50 : 22 + (56 * i) / (outs.length - 1);
        const hid = `fout-${i}`;
        srcHandleMap.set(ie.id, hid);
        return { id: hid, pct, position: Position.Bottom };
      }),
    );

    const ins = [...(inMap.get(id) ?? [])];
    ins.sort((a, b) => centerXOf(a.edge.from) - centerXOf(b.edge.from));
    inPorts.set(
      id,
      ins.map((ie, i) => {
        const pct = ins.length === 1 ? 50 : 22 + (56 * i) / (ins.length - 1);
        const hid = `fin-${i}`;
        dstHandleMap.set(ie.id, hid);
        return { id: hid, pct, position: Position.Top };
      }),
    );
  }

  // 7. Allocate non-overlapping horizontal bus lanes & staggered left/right side corridors
  const nextSlot = new Map<number, number>();
  const allocGapY = (g: number) => {
    const slot = nextSlot.get(g) ?? 0;
    nextSlot.set(g, slot + 1);
    const pitch = pitchForGap(g);
    if (g < 0) return Math.round(rankTopY[0] - 24 - slot * 16);
    return Math.round(rankBottomY[g] + 24 + slot * pitch);
  };

  let leftSlot = 0;
  let rightSlot = 0;
  const midX = (minX + maxX) / 2;

  const sortedEdges = [...indexedEdges].sort((a, b) => {
    const spanA = Math.abs((rank.get(a.edge.to) ?? 0) - (rank.get(a.edge.from) ?? 0));
    const spanB = Math.abs((rank.get(b.edge.to) ?? 0) - (rank.get(b.edge.from) ?? 0));
    if (spanA !== spanB) return spanA - spanB;
    return centerXOf(a.edge.from) - centerXOf(b.edge.from);
  });

  for (const ie of sortedEdges) {
    const rs = rank.get(ie.edge.from) ?? 0;
    const rd = rank.get(ie.edge.to) ?? 0;
    const isBack = backIds.has(ie.id) || rd <= rs;
    const isMultiRank = !isBack && rd > rs + 1;
    const kind = resolveFlowEdgeKind(ie.edge);

    if (!isBack && !isMultiRank) {
      const busY = allocGapY(rs);
      routed.push({
        id: ie.id,
        edge: ie.edge,
        kind,
        routeKind: "vertical",
        sourceHandle: srcHandleMap.get(ie.id) ?? "fout-0",
        targetHandle: dstHandleMap.get(ie.id) ?? "fin-0",
        isBack: false,
        isMultiRank: false,
        exitBusY: busY,
        entryBusY: busY,
        corridorFrac: 0.5,
      });
    } else {
      const exitBusY = allocGapY(rs);
      const entryBusY = allocGapY(rd - 1);
      const avgX = (centerXOf(ie.edge.from) + centerXOf(ie.edge.to)) / 2;
      let corridorX: number;
      let slotIdx: number;
      if (avgX <= midX) {
        slotIdx = leftSlot++;
        corridorX = Math.round(minX - 64 - slotIdx * CORRIDOR_PITCH);
      } else {
        slotIdx = rightSlot++;
        corridorX = Math.round(maxX + 64 + slotIdx * CORRIDOR_PITCH);
      }
      const fracTable = [0.48, 0.3, 0.66, 0.39, 0.58];
      routed.push({
        id: ie.id,
        edge: ie.edge,
        kind,
        routeKind: "corridor",
        sourceHandle: srcHandleMap.get(ie.id) ?? "fout-0",
        targetHandle: dstHandleMap.get(ie.id) ?? "fin-0",
        isBack,
        isMultiRank,
        exitBusY,
        entryBusY,
        corridorX,
        corridorFrac: fracTable[slotIdx % fracTable.length],
      });
    }
  }

  return { pos, inPorts, outPorts, routed, phaseLanes };
}

// ---------------------------------------------------------------------------
// Custom Node: `FlowPhaseLaneNode` (Left-Rail Swimlane Bracket for 2D Grid)
// ---------------------------------------------------------------------------
export interface FlowPhaseLaneNodeData extends Record<string, unknown> {
  label: string;
  count: number;
  width: number;
  height: number;
}

export type FlowPhaseLaneRFNode = RFNode<FlowPhaseLaneNodeData, "flowPhase">;

export function FlowPhaseLaneNode({ data }: NodeProps<FlowPhaseLaneRFNode>) {
  return (
    <div
      style={{ width: `${data.width}px`, height: `${data.height}px` }}
      className="pointer-events-none flex flex-col justify-center rounded-xl border border-border/65 bg-muted/30 px-3 py-2.5 text-left"
    >
      <div className="flex items-center justify-between gap-1.5">
        <span className="text-[9.5px] font-semibold tracking-wider text-muted-foreground uppercase">
          {t("Phase")}
        </span>
        <span className="rounded bg-background/80 px-1.5 py-0 font-mono text-[9.5px] font-semibold text-muted-foreground">
          {data.count}
        </span>
      </div>
      <div className="mt-1 line-clamp-3 text-[11.5px] leading-[15px] font-semibold text-foreground/85">
        {data.label}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Custom Edge: `FlowTransitionEdge` (Crisp 2D Orthogonal + Condition Pill)
// ---------------------------------------------------------------------------
export interface FlowTransitionEdgeData extends Record<string, unknown> {
  from: string;
  to: string;
  label: string;
  kind: NormalizedFlowEdgeKind;
  routeKind?: FlowEdgeRouteKind;
  inferred: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
  corridorFrac: number;
}

export type FlowTransitionRFEdge = RFEdge<FlowTransitionEdgeData, "flowTrans">;

export function FlowTransitionEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}: EdgeProps<FlowTransitionRFEdge>) {
  const { hoveredId } = React.useContext(FlowHoverContext);
  const from = data?.from ?? "";
  const to = data?.to ?? "";
  const label = (data?.label ?? "").trim();
  const kind: NormalizedFlowEdgeKind = data?.kind ?? "flow";
  const routeKind: FlowEdgeRouteKind = data?.routeKind ?? (data?.corridorX !== undefined ? "corridor" : "vertical");
  const inferred = Boolean(data?.inferred);
  const exitBusY = data?.exitBusY ?? (sourceY + targetY) / 2;
  const entryBusY = data?.entryBusY ?? exitBusY;
  const corridorX = data?.corridorX;
  const corridorFrac = data?.corridorFrac ?? 0.5;

  const meta = FLOW_EDGE_META[kind];

  let pts: Array<{ x: number; y: number }>;
  let labelX: number;
  let labelY: number;

  if (routeKind === "horizontal") {
    const midX = (sourceX + targetX) / 2;
    if (Math.abs(sourceY - targetY) < 3) {
      pts = [
        { x: sourceX, y: sourceY },
        { x: targetX, y: targetY },
      ];
    } else {
      pts = [
        { x: sourceX, y: sourceY },
        { x: midX, y: sourceY },
        { x: midX, y: targetY },
        { x: targetX, y: targetY },
      ];
    }
    labelX = midX;
    labelY = (sourceY + targetY) / 2 - 14;
  } else if (routeKind === "same_row_bus") {
    const busY = Math.max(sourceY + 18, targetY + 18, exitBusY);
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: busY },
      { x: targetX, y: busY },
      { x: targetX, y: targetY },
    ];
    labelX = (sourceX + targetX) / 2;
    labelY = busY;
  } else if (corridorX !== undefined) {
    const safeExitY = Math.max(sourceY + 14, exitBusY);
    const safeEntryY = Math.min(targetY - 14, entryBusY);
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: safeExitY },
      { x: corridorX, y: safeExitY },
      { x: corridorX, y: safeEntryY },
      { x: targetX, y: safeEntryY },
      { x: targetX, y: targetY },
    ];
    labelX = corridorX;
    labelY = safeExitY + (safeEntryY - safeExitY) * corridorFrac;
  } else {
    const busY = Math.max(sourceY + 14, Math.min(targetY - 14, exitBusY));
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: busY },
      { x: targetX, y: busY },
      { x: targetX, y: targetY },
    ];
    labelX = Math.abs(sourceX - targetX) < 12 ? sourceX : (sourceX + targetX) / 2;
    labelY = busY;
  }

  const path = buildRoundedPath(pts, 7);
  const isActive = hoveredId !== null && (hoveredId === from || hoveredId === to);
  const isDimmed = hoveredId !== null && !isActive;

  const dash = inferred ? "4 4" : meta.dash;
  const strokeWidth = isActive ? 2.4 : kind === "flow" ? 1.6 : 1.85;
  const opacity = isDimmed ? 0.14 : isActive ? 1 : kind === "flow" ? 0.72 : 0.88;

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={meta.markerId}
        interactionWidth={14}
        style={{
          stroke: meta.stroke,
          strokeWidth,
          strokeDasharray: dash,
          opacity,
          transition: "opacity 140ms ease, stroke-width 140ms ease",
        }}
      />
      {label && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: "none",
              zIndex: isActive ? 20 : 1,
              opacity: isDimmed ? 0.15 : 1,
              transition: "opacity 140ms ease",
            }}
            className={cn(
              routeKind === "horizontal" ? "max-w-[122px]" : "max-w-[210px]",
              "truncate rounded-md border px-2 py-0.5 font-mono text-[9.5px] leading-[13px] font-medium shadow-2xs",
              meta.pillCls,
              isActive && "ring-1 ring-foreground/20",
            )}
            title={label}
          >
            {label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// Custom Node: `FlowStageNode` (Numbered Step + Phase + Details + Jump-to-Code)
// ---------------------------------------------------------------------------
export interface FlowStageNodeData extends Record<string, unknown> {
  stage: REFlowStage;
  compact?: boolean;
  inPorts: FlowPortSpec[];
  outPorts: FlowPortSpec[];
  resolvedArtifactId?: number;
  provenance?: REFlowProvenanceSummary | null;
  onSelect: (stage: REFlowStage) => void;
  onJumpCode?: (stage: REFlowStage, artifactId: number) => void;
  onJumpCallChain?: (stage: REFlowStage, artifactId?: number) => void;
}

export type FlowStageRFNode = RFNode<FlowStageNodeData, "flowStage">;

export function FlowStageNode({ data }: NodeProps<FlowStageRFNode>) {
  const { stage, compact = false, inPorts, outPorts, resolvedArtifactId, provenance, onSelect, onJumpCode, onJumpCallChain } = data;
  const { hoveredId, connectedSet, setHoveredId } = React.useContext(FlowHoverContext);

  const kind = resolveFlowStageKind(stage);
  const meta = FLOW_STAGE_META[kind];
  const Icon = pickStageIcon(stage, kind);
  const statusL = (stage.status || "").toLowerCase();
  const isInferred = statusL === "inferred";
  const isConfirmed = statusL === "confirmed";
  const stageRefs = stage.evidence_refs ?? [];
  const validRefCount = stageRefs.filter((r) => provenance?.resolved_refs?.[r]?.valid).length;
  const isUnbackedConfirmed =
    isConfirmed && Boolean(provenance) && (provenance?.unbacked_stage_ids?.includes(stage.id) ?? validRefCount === 0);
  const allDetails = stage.details ?? [];
  const details = allDetails.slice(0, compact ? 1 : 3);
  const hiddenDetails = Math.max(0, allDetails.length - details.length);
  const canJumpCode = Boolean(onJumpCode && resolvedArtifactId && (stage.va || stage.symbol_name));
  const hasFooter = Boolean(
    stage.va || stage.symbol_name || (stage.artifacts && stage.artifacts.length > 0) || validRefCount > 0 || isUnbackedConfirmed,
  );

  const isHovered = hoveredId === stage.id;
  const isNeighbor = hoveredId !== null && connectedSet.has(stage.id);
  const isDimmed = hoveredId !== null && !isHovered && !isNeighbor;

  const portStyle = (p: FlowPortSpec, fallbackPos: Position): React.CSSProperties => {
    const pos = p.position ?? fallbackPos;
    return pos === Position.Left || pos === Position.Right ? { top: `${p.pct}%` } : { left: `${p.pct}%` };
  };

  return (
    <div
      onMouseEnter={() => setHoveredId(stage.id)}
      onMouseLeave={() => setHoveredId(null)}
      onClick={() => onSelect(stage)}
      onDoubleClick={() => {
        if (canJumpCode && resolvedArtifactId) {
          onJumpCode?.(stage, resolvedArtifactId);
        } else {
          onSelect(stage);
        }
      }}
      className={cn(
        compact ? "w-[264px]" : "w-[296px]",
        "group relative cursor-pointer rounded-xl border bg-card transition-all duration-150",
        meta.cardBorder,
        isInferred && "border-dashed",
        isHovered
          ? "border-foreground/50 shadow-md"
          : isNeighbor
            ? "border-foreground/35 shadow-sm"
            : "shadow-xs hover:border-foreground/35",
        isDimmed && "opacity-35",
      )}
      title={
        canJumpCode
          ? `${stage.title} — Click to inspect · Double-click to open code`
          : `${stage.title} — Click to inspect`
      }
    >
      {inPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="target"
          position={p.position ?? Position.Top}
          style={portStyle(p, Position.Top)}
          className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
        />
      ))}

      {/* Header */}
      <div
        className={cn(
          compact ? "px-2.5 py-1.5" : "px-3 py-2",
          "flex items-start gap-2 rounded-t-[11px] bg-muted/25",
          (details.length > 0 || hasFooter) && "border-b border-border/55",
          details.length === 0 && !hasFooter && "rounded-b-[11px]",
        )}
      >
        <span className={cn("relative mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md", meta.iconBg)}>
          <Icon className={cn("size-3.5", meta.iconText)} />
          {stage.step !== undefined && stage.step > 0 && (
            <span className="absolute -top-1.5 -left-1.5 flex size-4 items-center justify-center rounded-full border border-border bg-background font-mono text-[9px] font-bold text-foreground shadow-2xs">
              {stage.step}
            </span>
          )}
        </span>
        <div className="min-w-0 flex-1">
          {!compact && stage.phase && (
            <div className="mb-0.5 truncate text-[9.5px] font-semibold tracking-wider text-muted-foreground uppercase opacity-80">
              {stage.phase}
            </div>
          )}
          <div className="flex items-center justify-between gap-1.5">
            <span className={cn("truncate font-semibold text-foreground", compact ? "text-[12px]" : "text-[12.5px]")} title={stage.title}>
              {stage.title}
            </span>
            <span className={cn("shrink-0 rounded border px-1.5 py-0 text-[8.5px] leading-[15px] font-semibold tracking-wide", meta.badge)}>
              {meta.label}
            </span>
          </div>
          {(stage.action || stage.technique) && (
            <div className="mt-0.5 flex items-center gap-1.5 truncate text-[10px] text-muted-foreground">
              {stage.action && <span className="truncate font-medium text-foreground/75">{stage.action}</span>}
              {stage.action && stage.technique && <span className="opacity-60">·</span>}
              {stage.technique && <span className="truncate font-mono text-[9.5px]">{stage.technique}</span>}
            </div>
          )}
        </div>
      </div>

      {/* Concise Technical Details */}
      {details.length > 0 && (
        <ul className={cn("space-y-1 text-muted-foreground", compact ? "px-2.5 py-1.5 text-[10.5px] leading-[14.5px]" : "px-3 py-2 text-[11px] leading-[15.5px]")}>
          {details.map((d, idx) => (
            <li key={`${stage.id}-d-${idx}`} className="flex items-start gap-1.5">
              <span className="mt-[5.5px] size-1 shrink-0 rounded-full bg-muted-foreground/55" />
              <span className="line-clamp-2 min-w-0 flex-1 break-words">{d}</span>
            </li>
          ))}
        </ul>
      )}

      {/* Clickable Code Coordinate / Artifact Footer */}
      {hasFooter && (
        <div className={cn("flex items-center justify-between gap-1.5 rounded-b-[11px] border-t border-border/45 bg-muted/15 text-[10px] text-muted-foreground", compact ? "h-[24px] px-2.5" : "h-[27px] px-3")}>
          <div className="flex min-w-0 items-center gap-1.5 truncate font-mono">
            {stage.symbol_name ? (
              <span className={cn("truncate font-medium", meta.iconText)} title={stage.symbol_name}>
                {stage.symbol_name}
              </span>
            ) : stage.artifacts && stage.artifacts.length > 0 ? (
              <span className="truncate opacity-85">{stage.artifacts[0]}</span>
            ) : null}
            {stage.va && <span className="shrink-0 opacity-75">{stage.va}</span>}
            {hiddenDetails > 0 && (
              <span className="shrink-0 rounded bg-muted px-1 text-[8.5px] text-muted-foreground" title={t("Click to view {count} more detail(s)", { count: hiddenDetails })}>
                +{hiddenDetails}
              </span>
            )}
            {isInferred && (
              <span className="shrink-0 rounded border border-border/70 px-1 text-[8.5px] uppercase">
                {t("inferred")}
              </span>
            )}
            {validRefCount > 0 && (
              <span
                className="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1 text-[8.5px] font-medium text-emerald-700 dark:text-emerald-400"
                title={t("{count} verified evidence reference(s)", { count: validRefCount })}
              >
                {validRefCount} ref{validRefCount > 1 ? "s" : ""}
              </span>
            )}
            {isUnbackedConfirmed && (
              <span
                className="shrink-0 rounded border border-amber-500/35 bg-amber-500/10 px-1 text-[8.5px] text-amber-700 dark:text-amber-300"
                title={
                  provenance?.is_legacy
                    ? t("Legacy confirmed stage without linked evidence_refs")
                    : t("Confirmed stage missing verified task evidence_refs")
                }
              >
                {provenance?.is_legacy ? t("legacy") : t("no ref")}
              </span>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-0.5">
            {onJumpCallChain && stage.va && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onJumpCallChain(stage, resolvedArtifactId);
                }}
                title={t("Inspect Call Chain")}
                className="rounded p-0.5 text-muted-foreground opacity-70 transition-opacity hover:bg-background hover:text-primary group-hover:opacity-100"
              >
                <GitForkIcon className="size-3" />
              </button>
            )}
            {canJumpCode && resolvedArtifactId && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onJumpCode?.(stage, resolvedArtifactId);
                }}
                title={t("Open in Functions & Annotations")}
                className="rounded p-0.5 text-muted-foreground opacity-75 transition-opacity hover:bg-background hover:text-primary group-hover:opacity-100"
              >
                <Code2Icon className="size-3" />
              </button>
            )}
          </div>
        </div>
      )}

      {outPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="source"
          position={p.position ?? Position.Bottom}
          style={portStyle(p, Position.Bottom)}
          className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
        />
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Stage Inspector Sheet Content (Click any flow step to explore & jump to code)
// ---------------------------------------------------------------------------
export function FlowStageInspectorContent({
  stage,
  flowGraph,
  provenance,
  artifacts,
  fallbackArtifactId,
  onSelectStage,
  onJumpCode,
  onJumpCallChain,
  onOpenFindings,
  onOpenExploration,
  onClose,
}: {
  stage: REFlowStage;
  flowGraph: REFlowGraph;
  provenance?: REFlowProvenanceSummary | null;
  artifacts: REArtifact[];
  fallbackArtifactId?: number;
  onSelectStage: (s: REFlowStage) => void;
  onJumpCode?: (stage: REFlowStage, artifactId: number) => void;
  onJumpCallChain?: (stage: REFlowStage, artifactId?: number) => void;
  onOpenFindings?: () => void;
  onOpenExploration?: () => void;
  onClose: () => void;
}) {
  const kind = resolveFlowStageKind(stage);
  const meta = FLOW_STAGE_META[kind];
  const Icon = pickStageIcon(stage, kind);
  const byId = React.useMemo(() => new Map((flowGraph.stages ?? []).map((s) => [s.id, s])), [flowGraph.stages]);
  const incoming = React.useMemo(
    () => (flowGraph.edges ?? []).filter((e) => e.to === stage.id && byId.has(e.from)),
    [flowGraph.edges, stage.id, byId],
  );
  const outgoing = React.useMemo(
    () => (flowGraph.edges ?? []).filter((e) => e.from === stage.id && byId.has(e.to)),
    [flowGraph.edges, stage.id, byId],
  );
  const aid = resolveFlowStageArtifactId(stage, artifacts, fallbackArtifactId);
  const canJumpCode = Boolean(onJumpCode && aid && (stage.va || stage.symbol_name));
  const artObj = aid ? artifacts.find((a) => a.id === aid) : undefined;

  return (
    <>
      <SheetHeader className="border-b p-4">
        <div className="flex items-start gap-2.5 pr-8">
          <span className={cn("mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg", meta.iconBg)}>
            <Icon className={cn("size-4", meta.iconText)} />
          </span>
          <div className="min-w-0 flex-1">
            {stage.phase && (
              <div className="text-[10px] font-semibold tracking-wider text-muted-foreground uppercase">
                {stage.step ? `Step ${stage.step} · ` : ""}
                {stage.phase}
              </div>
            )}
            <SheetTitle className="mt-0.5 text-sm leading-tight">{stage.title}</SheetTitle>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <span className={cn("rounded border px-1.5 py-0 text-[10px] font-semibold", meta.badge)}>
                {meta.label}
              </span>
              {stage.status && (
                <Badge variant="outline" className="text-[10px]">
                  {stage.status}
                </Badge>
              )}
              {stage.technique && (
                <span className="font-mono text-[11px] text-muted-foreground">{stage.technique}</span>
              )}
            </div>
          </div>
        </div>
        {(canJumpCode || (onJumpCallChain && stage.va)) && (
          <div className="flex flex-wrap items-center gap-1.5 pt-2">
            {canJumpCode && aid && (
              <Button
                size="sm"
                variant="default"
                className="h-7 text-xs"
                onClick={() => {
                  onJumpCode?.(stage, aid);
                  onClose();
                }}
              >
                <Code2Icon className="size-3.5" />
                {t("Open in Functions & Annotations")}
              </Button>
            )}
            {onJumpCallChain && stage.va && (
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                onClick={() => {
                  onJumpCallChain(stage, aid);
                  onClose();
                }}
              >
                <GitForkIcon className="size-3.5" />
                {t("Focus Call Chain")}
              </Button>
            )}
          </div>
        )}
      </SheetHeader>

      <ScrollArea className="min-h-0 flex-1">
        <div className="flex flex-col gap-4 p-4 text-xs">
          {(stage.symbol_name || stage.va || artObj || (stage.artifacts && stage.artifacts.length > 0)) && (
            <section className="space-y-1.5">
              <h4 className="font-medium text-muted-foreground">{t("Binary Coordinates")}</h4>
              {stage.symbol_name && (
                <div className="flex items-start gap-2">
                  <span className="w-20 shrink-0 text-muted-foreground">{t("Symbol")}</span>
                  <code className={cn("font-mono font-semibold break-all", meta.iconText)}>{stage.symbol_name}</code>
                </div>
              )}
              {stage.va && (
                <div className="flex items-start gap-2">
                  <span className="w-20 shrink-0 text-muted-foreground">VA</span>
                  <code className="font-mono text-foreground">{stage.va}</code>
                </div>
              )}
              {artObj && (
                <div className="flex items-start gap-2">
                  <span className="w-20 shrink-0 text-muted-foreground">{t("Artifact")}</span>
                  <span className="font-mono text-foreground">
                    #{artObj.id} {artObj.filename} ({artObj.format.toUpperCase()})
                  </span>
                </div>
              )}
              {stage.artifacts && stage.artifacts.length > 0 && (
                <div className="flex items-start gap-2">
                  <span className="w-20 shrink-0 text-muted-foreground">{t("Files")}</span>
                  <div className="flex flex-wrap gap-1">
                    {stage.artifacts.map((fn) => (
                      <Badge key={fn} variant="outline" className="font-mono text-[10.5px]">
                        {fn}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </section>
          )}

          {(stage.action || (stage.details && stage.details.length > 0)) && (
            <section className="space-y-1.5 border-t pt-3">
              <h4 className="font-medium text-muted-foreground">{t("Verified Behavior & Mechanics")}</h4>
              {stage.action && <p className="font-medium text-foreground">{stage.action}</p>}
              {stage.details && stage.details.length > 0 && (
                <ul className="space-y-1.5 text-muted-foreground">
                  {stage.details.map((d, i) => (
                    <li key={`${stage.id}-full-${i}`} className="flex items-start gap-2 leading-relaxed">
                      <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-muted-foreground/50" />
                      <span className="break-words text-foreground/90">{d}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}

          {(() => {
            const refs = stage.evidence_refs ?? [];
            const isConf = (stage.status || "").toLowerCase() === "confirmed";
            if (refs.length === 0 && !isConf) return null;
            const handleOpenRef = (info: REFlowEvidenceRefInfo | undefined, raw: string) => {
              const kindStr = (info?.kind || raw.split(":")[0] || "").toLowerCase();
              if (kindStr === "finding" && onOpenFindings) {
                onOpenFindings();
                onClose();
                return;
              }
              if ((kindStr === "annotation" || kindStr === "poc" || kindStr === "analysis") && info?.artifact_id && onJumpCode) {
                onJumpCode({ ...stage, artifact_id: info.artifact_id, va: info.va || stage.va }, info.artifact_id);
                onClose();
                return;
              }
              if ((kindStr === "fact" || kindStr === "activity") && onOpenExploration) {
                onOpenExploration();
                onClose();
              }
            };
            return (
              <section className="space-y-1.5 border-t pt-3">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="font-medium text-muted-foreground">{t("Evidence & Provenance")}</h4>
                  {refs.length === 0 && isConf && (
                    <Badge variant="outline" className="border-amber-500/40 text-[10px] text-amber-700 dark:text-amber-300">
                      {provenance?.is_legacy ? t("Legacy · unreferenced") : t("Unreferenced")}
                    </Badge>
                  )}
                </div>
                {refs.length === 0 ? (
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {provenance?.is_legacy
                      ? t("This stage comes from a legacy saved flow graph before task-scoped evidence_refs were recorded.")
                      : t("No verified evidence_refs attached yet. Link finding:<id>, annotation:<id>, fact:<id>, or activity:<id> via re_set_flow_graph.")}
                  </p>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    {refs.map((raw) => {
                      const info = provenance?.resolved_refs?.[raw];
                      const valid = info ? info.valid : false;
                      const clickable =
                        valid &&
                        ((info?.kind === "finding" && Boolean(onOpenFindings)) ||
                          ((info?.kind === "fact" || info?.kind === "activity") && Boolean(onOpenExploration)) ||
                          ((info?.kind === "annotation" || info?.kind === "poc" || info?.kind === "analysis") &&
                            Boolean(info?.artifact_id && onJumpCode)));
                      return (
                        <button
                          key={raw}
                          type="button"
                          disabled={!clickable}
                          onClick={() => handleOpenRef(info, raw)}
                          className={cn(
                            "flex flex-col gap-0.5 rounded-md border px-2.5 py-1.5 text-left text-[11px] transition-colors",
                            valid
                              ? "border-emerald-500/30 bg-emerald-500/5 hover:bg-emerald-500/10 disabled:hover:bg-emerald-500/5"
                              : "border-amber-500/35 bg-amber-500/5 opacity-85",
                            clickable ? "cursor-pointer" : "cursor-default",
                          )}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <code className="font-mono text-[10.5px] font-semibold text-foreground">{raw}</code>
                            <span
                              className={cn(
                                "rounded px-1 py-0 text-[9px] font-semibold uppercase",
                                valid
                                  ? "text-emerald-700 dark:text-emerald-400"
                                  : "text-amber-700 dark:text-amber-300",
                              )}
                            >
                              {valid ? t("verified") : t("invalid")}
                            </span>
                          </div>
                          {(info?.label || info?.reason) && (
                            <span className="truncate text-[10.5px] text-muted-foreground">
                              {valid ? info?.label : info?.reason}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>
            );
          })()}

          {(incoming.length > 0 || outgoing.length > 0) && (
            <section className="space-y-3 border-t pt-3">
              {incoming.length > 0 && (
                <div>
                  <h4 className="mb-1.5 font-medium text-muted-foreground">
                    {t("Incoming transitions ({count})", { count: incoming.length })}
                  </h4>
                  <div className="flex flex-col gap-1.5">
                    {incoming.map((e, i) => {
                      const peer = byId.get(e.from)!;
                      const pk = resolveFlowStageKind(peer);
                      const pm = FLOW_STAGE_META[pk];
                      const ek = resolveFlowEdgeKind(e);
                      const em = FLOW_EDGE_META[ek];
                      return (
                        <button
                          key={`in-${i}-${e.from}`}
                          type="button"
                          onClick={() => onSelectStage(peer)}
                          className="flex flex-col gap-1 rounded-md border p-2 text-left transition-colors hover:bg-accent"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-medium text-foreground">
                              {peer.step ? `#${peer.step} ` : ""}
                              {peer.title}
                            </span>
                            <span className={cn("shrink-0 rounded border px-1 py-0 text-[9px] font-semibold", pm.badge)}>
                              {pm.label}
                            </span>
                          </div>
                          {e.label && (
                            <span className={cn("inline-flex w-fit rounded border px-1.5 py-0 font-mono text-[10px]", em.pillCls)}>
                              {e.label}
                            </span>
                          )}
                          {e.evidence_refs && e.evidence_refs.length > 0 && (
                            <span className="font-mono text-[9.5px] text-emerald-700 dark:text-emerald-400">
                              {e.evidence_refs.join(" · ")}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {outgoing.length > 0 && (
                <div>
                  <h4 className="mb-1.5 font-medium text-muted-foreground">
                    {t("Outgoing transitions ({count})", { count: outgoing.length })}
                  </h4>
                  <div className="flex flex-col gap-1.5">
                    {outgoing.map((e, i) => {
                      const peer = byId.get(e.to)!;
                      const pk = resolveFlowStageKind(peer);
                      const pm = FLOW_STAGE_META[pk];
                      const ek = resolveFlowEdgeKind(e);
                      const em = FLOW_EDGE_META[ek];
                      return (
                        <button
                          key={`out-${i}-${e.to}`}
                          type="button"
                          onClick={() => onSelectStage(peer)}
                          className="flex flex-col gap-1 rounded-md border p-2 text-left transition-colors hover:bg-accent"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex min-w-0 items-center gap-1.5 truncate font-medium text-foreground">
                              <ArrowRightIcon className="size-3 shrink-0 text-muted-foreground" />
                              <span className="truncate">
                                {peer.step ? `#${peer.step} ` : ""}
                                {peer.title}
                              </span>
                            </span>
                            <span className={cn("shrink-0 rounded border px-1 py-0 text-[9px] font-semibold", pm.badge)}>
                              {pm.label}
                            </span>
                          </div>
                          {e.label && (
                            <span className={cn("inline-flex w-fit rounded border px-1.5 py-0 font-mono text-[10px]", em.pillCls)}>
                              {e.label}
                            </span>
                          )}
                          {e.evidence_refs && e.evidence_refs.length > 0 && (
                            <span className="font-mono text-[9.5px] text-emerald-700 dark:text-emerald-400">
                              {e.evidence_refs.join(" · ")}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      </ScrollArea>
    </>
  );
}

// ---------------------------------------------------------------------------
// Compact Legend Strip for Execution Flow Mode
// ---------------------------------------------------------------------------
export function FlowLegendBar() {
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-lg border border-border/80 bg-card/90 px-3 py-1.5 text-[10.5px] shadow-xs backdrop-blur-sm">
      <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
        <span className="inline-block w-3.5 border-t-2 border-emerald-500" />
        {t("Real path")}
      </span>
      <span className="inline-flex items-center gap-1.5 text-orange-700 dark:text-orange-400">
        <span className="inline-block w-3.5 border-t-2 border-dashed border-orange-500" />
        {t("Decoy / Fake")}
      </span>
      <span className="inline-flex items-center gap-1.5 text-cyan-700 dark:text-cyan-400">
        <span className="inline-block w-3.5 border-t-2 border-dashed border-cyan-500" />
        {t("Hook / Hijack")}
      </span>
      <span className="inline-flex items-center gap-1.5 text-violet-700 dark:text-violet-400">
        <span className="inline-block w-3.5 border-t-2 border-dotted border-violet-500" />
        {t("Data / Key")}
      </span>
      <span className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400">
        <span className="inline-block w-3.5 border-t-2 border-dashed border-sky-400" />
        {t("IPC / Pipe")}
      </span>
      <span className="border-l border-border/70 pl-2.5 text-muted-foreground">
        {t("Double-click node → Code")}
      </span>
    </div>
  );
}
