"use client";
"use no memo";

import * as React from "react";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  type Edge as RFEdge,
  type EdgeProps,
  Handle,
  MarkerType,
  MiniMap,
  type Node as RFNode,
  type NodeProps,
  Panel,
  PanOnScrollMode,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  EyeIcon,
  EyeOffIcon,
  MessageSquareIcon,
  PencilIcon,
  TypeIcon,
  WrenchIcon,
} from "lucide-react";

import {
  BYTES_PER_LINE,
  type CaretSegment,
  type CodeToken,
  colToSegmentPos,
  getClickedCharOffset,
  normVaHex,
  parseAsmDocument,
  parseHexToBigInt,
  type RECodeActionPayload,
  type REIDAActionKind,
  renderTextWithCaret,
  segmentPosToCol,
  stepSegmentCaret,
  tokenClassName,
  type TokenKind,
} from "@/components/re-code-viewer";
import { Button } from "@/components/ui/button";
import { useTrackpadPinchZoom } from "@/lib/use-trackpad-graph-zoom";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Authentic IDA Pro Function Control-Flow Graph (Graph View, Spacebar toggle)
// - Built on @xyflow/react matching ARTEX's ExplorationGraph visual DNA
// - True Basic Block splitting + Multi-Port Top/Bottom Handles (zero merged arrows)
// - Dedicated Orthogonal Bus Channels & Side Loop Corridors (zero overlapping edges, zero block cuts)
// - IDA Green (True) / Red (False) / Blue (Uncond) edges + hover-to-trace highlighting
// ---------------------------------------------------------------------------

interface CFGInsn {
  va: number;
  vaHex: string;
  addr: string;
  bytesChunks: string[];
  fullBytes: string;
  mnemonic: string;
  opKind: TokenKind;
  operands: CodeToken[];
  rawOperands: string;
}

interface BasicBlock {
  id: string;
  label: string;
  startVa: number;
  startVaHex: string;
  insns: CFGInsn[];
}

interface CFGEdgeSpec {
  id: string;
  src: string;
  dst: string;
  kind: "true" | "false" | "uncond";
}

interface PortSpec {
  id: string;
  pct: number; // 0..100 across block top or bottom edge
  kind?: "true" | "false" | "uncond";
}

interface RoutedEdgeMeta {
  edge: CFGEdgeSpec;
  sourceHandle: string;
  targetHandle: string;
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
}

const COND_JUMPS = new Set([
  "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
  "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno",
  "jp", "jnp", "jpe", "jpo", "jc", "jnc",
  "jna", "jnae", "jnb", "jnbe", "jnge", "jng", "jnl", "jnle",
  "jcxz", "jecxz", "jrcxz",
  "loop", "loope", "loopz", "loopne", "loopnz",
  "cbz", "cbnz", "tbz", "tbnz",
  "b.eq", "b.ne", "b.gt", "b.lt", "b.ge", "b.le", "b.hi", "b.ls",
  "b.hs", "b.lo", "b.mi", "b.pl", "b.vs", "b.vc", "b.cs", "b.cc",
]);

const UNCOND_JUMPS = new Set(["jmp", "jmpq", "ljmp", "b", "br"]);
const TERMINATORS = new Set(["ret", "retq", "retn", "ud2", "hlt", "brk"]);

function primaryOpOf(mnemonic: string): string {
  const parts = mnemonic.trim().toLowerCase().split(/\s+/);
  return parts[parts.length - 1] || "";
}

function extractJumpTargetVaHex(rawOperands: string): string | null {
  const locM = rawOperands.match(/\b(?:loc_|locret_)([0-9a-fA-F]{4,16})\b/i);
  if (locM) return normVaHex(locM[1]);
  const hexM = rawOperands.match(/\b0x([0-9a-fA-F]{4,16})\b/i);
  if (hexM) return normVaHex(hexM[1]);
  const sufM = rawOperands.match(/\b0?([0-9a-fA-F]{4,16})h\b/i);
  if (sufM) return normVaHex(sufM[1]);
  return null;
}

export function buildBasicBlocks(code: string, funcName: string): { blocks: BasicBlock[]; edges: CFGEdgeSpec[] } {
  const rows = parseAsmDocument(code);
  const insns: CFGInsn[] = [];
  const labelByVa = new Map<string, string>();

  for (const r of rows) {
    if (r.type === "label") {
      labelByVa.set(r.vaHex.toLowerCase(), r.labelName);
    } else if (r.type === "insn") {
      const byteList = r.fullBytes ? r.fullBytes.split(/\s+/).filter(Boolean) : [];
      const chunks: string[] = [];
      for (let i = 0; i < byteList.length; i += BYTES_PER_LINE) {
        chunks.push(byteList.slice(i, i + BYTES_PER_LINE).join(" "));
      }
      insns.push({
        va: r.va,
        vaHex: r.vaHex.toLowerCase(),
        addr: r.addr,
        bytesChunks: chunks,
        fullBytes: r.fullBytes,
        mnemonic: r.mnemonic,
        opKind: r.opKind,
        operands: r.operands,
        rawOperands: r.rawOperands,
      });
    }
  }

  if (insns.length === 0) return { blocks: [], edges: [] };

  const idxByVa = new Map<string, number>();
  insns.forEach((inItem, idx) => idxByVa.set(inItem.vaHex, idx));

  const leaders = new Set<number>([0]);
  for (let i = 0; i < insns.length; i++) {
    const inItem = insns[i];
    if (labelByVa.has(inItem.vaHex)) leaders.add(i);
    const op = primaryOpOf(inItem.mnemonic);
    if (COND_JUMPS.has(op) || UNCOND_JUMPS.has(op) || TERMINATORS.has(op)) {
      const targetHex = extractJumpTargetVaHex(inItem.rawOperands);
      if (targetHex !== null && idxByVa.has(targetHex)) {
        leaders.add(idxByVa.get(targetHex)!);
      }
      if (i + 1 < insns.length) leaders.add(i + 1);
    }
  }

  const sortedLeaders = Array.from(leaders).sort((a, b) => a - b);
  const blocks: BasicBlock[] = [];
  const blockByStartVa = new Map<string, BasicBlock>();

  for (let bi = 0; bi < sortedLeaders.length; bi++) {
    const startIdx = sortedLeaders[bi];
    const endIdx = bi + 1 < sortedLeaders.length ? sortedLeaders[bi + 1] : insns.length;
    const slice = insns.slice(startIdx, endIdx);
    if (slice.length === 0) continue;
    const startVa = slice[0].va;
    const startVaHex = slice[0].vaHex;
    const bareHex = startVaHex.replace(/^0x/i, "");
    const lbl =
      bi === 0
        ? funcName || `sub_${bareHex.toUpperCase()}`
        : labelByVa.get(startVaHex) || `loc_${bareHex.toUpperCase()}`;
    const blk: BasicBlock = {
      id: `bb_${bareHex}`,
      label: lbl,
      startVa,
      startVaHex,
      insns: slice,
    };
    blocks.push(blk);
    blockByStartVa.set(startVaHex, blk);
  }

  const edges: CFGEdgeSpec[] = [];
  let eid = 0;
  for (let bi = 0; bi < blocks.length; bi++) {
    const blk = blocks[bi];
    const last = blk.insns[blk.insns.length - 1];
    const op = primaryOpOf(last.mnemonic);
    const nextBlk = bi + 1 < blocks.length ? blocks[bi + 1] : null;

    if (TERMINATORS.has(op)) continue;
    if (UNCOND_JUMPS.has(op)) {
      const tva = extractJumpTargetVaHex(last.rawOperands);
      const dst = tva !== null ? blockByStartVa.get(tva) : undefined;
      if (dst) edges.push({ id: `e${eid++}`, src: blk.id, dst: dst.id, kind: "uncond" });
      continue;
    }
    if (COND_JUMPS.has(op)) {
      const tva = extractJumpTargetVaHex(last.rawOperands);
      const dstTrue = tva !== null ? blockByStartVa.get(tva) : undefined;
      if (nextBlk) edges.push({ id: `e${eid++}`, src: blk.id, dst: nextBlk.id, kind: "false" });
      if (dstTrue) edges.push({ id: `e${eid++}`, src: blk.id, dst: dstTrue.id, kind: "true" });
      continue;
    }
    if (nextBlk) {
      edges.push({ id: `e${eid++}`, src: blk.id, dst: nextBlk.id, kind: "uncond" });
    }
  }

  return { blocks, edges };
}

function estimateBlockBox(blk: BasicBlock, showBytes: boolean, fontSize: number): { w: number; h: number } {
  const codeFs = Math.max(11, fontSize - 1);
  const charW = codeFs * 0.625;
  const lineH = Math.round(codeFs * 1.62 + 2);

  let totalRows = 0;
  let maxChars = blk.label.length + 18;
  for (const inItem of blk.insns) {
    totalRows += showBytes ? Math.max(1, inItem.bytesChunks.length) : 1;
    const prefixCols = 10 + (showBytes ? 19 : 0) + Math.max(10, inItem.mnemonic.length + 2);
    const lineChars = prefixCols + inItem.rawOperands.length;
    if (lineChars > maxChars) maxChars = lineChars;
  }

  const w = Math.round(Math.max(290, Math.min(showBytes ? 660 : 500, maxChars * charW + 34)));
  const h = 42 + totalRows * lineH + 14;
  return { w, h };
}

// ---------------------------------------------------------------------------
// IDA Pro Orthogonal Multi-Port Channel Layout & Non-Overlapping Edge Router
// ---------------------------------------------------------------------------
function computeIDACFGLayout(
  blocks: BasicBlock[],
  edges: CFGEdgeSpec[],
  showBytes: boolean,
  fontSize: number,
): {
  pos: Map<string, { x: number; y: number }>;
  boxes: Map<string, { w: number; h: number }>;
  inPorts: Map<string, PortSpec[]>;
  outPorts: Map<string, PortSpec[]>;
  routed: RoutedEdgeMeta[];
} {
  const order = blocks.map((b) => b.id);
  const boxes = new Map<string, { w: number; h: number }>();
  for (const b of blocks) boxes.set(b.id, estimateBlockBox(b, showBytes, fontSize));

  const outMap = new Map<string, CFGEdgeSpec[]>();
  const inMap = new Map<string, CFGEdgeSpec[]>();
  for (const e of edges) {
    const oa = outMap.get(e.src);
    if (oa) oa.push(e);
    else outMap.set(e.src, [e]);
    const ia = inMap.get(e.dst);
    if (ia) ia.push(e);
    else inMap.set(e.dst, [e]);
  }

  // 1. Cycle-safe DFS to classify back-edges
  const seen = new Map<string, 0 | 1 | 2>();
  const backEdgeIds = new Set<string>();
  for (const root of order) {
    if ((seen.get(root) ?? 0) !== 0) continue;
    const stk: { u: string; i: number }[] = [{ u: root, i: 0 }];
    seen.set(root, 1);
    while (stk.length) {
      const top = stk[stk.length - 1];
      const nbrs = outMap.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2);
        stk.pop();
        continue;
      }
      const edge = nbrs[top.i++];
      const st = seen.get(edge.dst) ?? 0;
      if (st === 1) backEdgeIds.add(edge.id);
      else if (st === 0) {
        seen.set(edge.dst, 1);
        stk.push({ u: edge.dst, i: 0 });
      }
    }
  }

  // 2. Topological longest-path rank assignment
  const dagSucc = new Map<string, string[]>();
  const dagPred = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of edges) {
    if (backEdgeIds.has(e.id)) continue;
    const s = dagSucc.get(e.src);
    if (s) s.push(e.dst);
    else dagSucc.set(e.src, [e.dst]);
    const p = dagPred.get(e.dst);
    if (p) p.push(e.src);
    else dagPred.set(e.dst, [e.src]);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }

  const rank = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of dagSucc.get(u) ?? []) {
      rank.set(v, Math.max(rank.get(v) ?? 0, (rank.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  const maxRank = Math.max(0, ...rank.values());
  const rows: string[][] = Array.from({ length: maxRank + 1 }, () => []);
  for (const id of order) rows[rank.get(id) ?? 0].push(id);

  // 3. 2-Pass Barycenter ordering inside each rank to minimize crossings
  const colIdx = new Map<string, number>();
  const updateColIdx = () => {
    rows.forEach((row) => row.forEach((id, idx) => colIdx.set(id, idx)));
  };
  updateColIdx();

  for (let pass = 0; pass < 2; pass++) {
    for (let r = 1; r <= maxRank; r++) {
      rows[r].sort((a, b) => {
        const pa = (inMap.get(a) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const pb = (inMap.get(b) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const score = (list: CFGEdgeSpec[]) => {
          if (list.length === 0) return 9999;
          let sum = 0;
          for (const e of list) {
            const bias = e.kind === "false" ? -0.2 : e.kind === "true" ? 0.2 : 0;
            sum += (colIdx.get(e.src) ?? 0) + bias;
          }
          return sum / list.length;
        };
        return score(pa) - score(pb);
      });
      updateColIdx();
    }
    for (let r = maxRank - 1; r >= 0; r--) {
      rows[r].sort((a, b) => {
        const ca = (outMap.get(a) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const cb = (outMap.get(b) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const score = (list: CFGEdgeSpec[]) => {
          if (list.length === 0) return colIdx.get(a) ?? 0;
          return list.reduce((acc, e) => acc + (colIdx.get(e.dst) ?? 0), 0) / list.length;
        };
        return score(ca) - score(cb);
      });
      updateColIdx();
    }
  }

  // 4. Pre-count horizontal channels needed in each gap (gap -1 is above rank 0; gap r is below rank r)
  const LANE_PITCH = 12;
  const CORRIDOR_PITCH = 14;
  const COL_GAP = 74;

  const gapEdgeCount = new Map<number, number>();
  const incGap = (g: number) => gapEdgeCount.set(g, (gapEdgeCount.get(g) ?? 0) + 1);
  for (const e of edges) {
    const rs = rank.get(e.src) ?? 0;
    const rd = rank.get(e.dst) ?? 0;
    const isBack = backEdgeIds.has(e.id) || rd <= rs;
    const isMulti = !isBack && rd > rs + 1;
    if (!isBack && !isMulti) {
      incGap(rs);
    } else {
      incGap(rs); // exit horizontal bus below src
      incGap(rd - 1); // entry horizontal bus above dst
    }
  }

  // 5. Assign exact (x, y) coordinates to every Basic Block with dynamic per-gap heights!
  const pos = new Map<string, { x: number; y: number }>();
  const rankTopY: number[] = [];
  const rankBottomY: number[] = [];
  let minX = Infinity;
  let maxX = -Infinity;

  const topGapLanes = gapEdgeCount.get(-1) ?? 0;
  let curY = topGapLanes > 0 ? 24 + topGapLanes * LANE_PITCH : 0;

  for (let r = 0; r <= maxRank; r++) {
    const rowIds = rows[r];
    const totalW =
      rowIds.reduce((sum, id) => sum + (boxes.get(id)?.w ?? 340), 0) + Math.max(0, rowIds.length - 1) * COL_GAP;
    let curX = -totalW / 2;
    let maxH = 90;

    rankTopY[r] = curY;
    for (const id of rowIds) {
      const box = boxes.get(id) ?? { w: 340, h: 100 };
      pos.set(id, { x: Math.round(curX), y: Math.round(curY) });
      if (curX < minX) minX = curX;
      if (curX + box.w > maxX) maxX = curX + box.w;
      if (box.h > maxH) maxH = box.h;
      curX += box.w + COL_GAP;
    }
    rankBottomY[r] = curY + maxH;

    const lanes = gapEdgeCount.get(r) ?? 0;
    const gapH = Math.max(46, 28 + lanes * LANE_PITCH);
    curY += maxH + gapH;
  }

  if (!Number.isFinite(minX)) {
    minX = 0;
    maxX = 400;
  }

  const centerXOf = (id: string) => {
    const p = pos.get(id) ?? { x: 0, y: 0 };
    const b = boxes.get(id) ?? { w: 340, h: 100 };
    return p.x + b.w / 2;
  };

  // 6. Spread Multi-Port Source (Bottom) & Target (Top) Handles evenly across each block!
  const outPorts = new Map<string, PortSpec[]>();
  const inPorts = new Map<string, PortSpec[]>();
  const edgeSourceHandle = new Map<string, string>();
  const edgeTargetHandle = new Map<string, string>();

  for (const b of blocks) {
    const outs = [...(outMap.get(b.id) ?? [])];
    outs.sort((a, bEdge) => {
      // Keep False on left port, True on right port when conditional (matches IDA Pro convention!)
      if (a.kind !== bEdge.kind) {
        if (a.kind === "false") return -1;
        if (bEdge.kind === "false") return 1;
      }
      return centerXOf(a.dst) - centerXOf(bEdge.dst);
    });
    const outList: PortSpec[] = outs.map((e, i) => {
      const pct = outs.length === 1 ? 50 : 28 + (44 * i) / (outs.length - 1);
      const hid = `out-${i}`;
      edgeSourceHandle.set(e.id, hid);
      return { id: hid, pct, kind: e.kind };
    });
    outPorts.set(b.id, outList);

    const ins = [...(inMap.get(b.id) ?? [])];
    ins.sort((a, bEdge) => centerXOf(a.src) - centerXOf(bEdge.src));
    const inList: PortSpec[] = ins.map((e, i) => {
      const pct = ins.length === 1 ? 50 : 14 + (72 * i) / (ins.length - 1);
      const hid = `in-${i}`;
      edgeTargetHandle.set(e.id, hid);
      return { id: hid, pct, kind: e.kind };
    });
    inPorts.set(b.id, inList);
  }

  // 7. Assign unique horizontal bus lanes & dedicated non-overlapping vertical corridors!
  const nextGapLane = new Map<number, number>();
  const allocGapY = (gapIdx: number): number => {
    const slot = nextGapLane.get(gapIdx) ?? 0;
    nextGapLane.set(gapIdx, slot + 1);
    if (gapIdx < 0) {
      return Math.round(rankTopY[0] - 18 - slot * LANE_PITCH);
    }
    return Math.round(rankBottomY[gapIdx] + 15 + slot * LANE_PITCH);
  };

  let leftCorridorSlot = 0;
  let rightCorridorSlot = 0;
  const graphMidX = (minX + maxX) / 2;

  // Sort edges deterministically so shorter inner loops sit closer to the graph than outer loops
  const sortedEdges = [...edges].sort((a, b) => {
    const spanA = Math.abs((rank.get(a.dst) ?? 0) - (rank.get(a.src) ?? 0));
    const spanB = Math.abs((rank.get(b.dst) ?? 0) - (rank.get(b.src) ?? 0));
    if (spanA !== spanB) return spanA - spanB;
    return centerXOf(a.src) - centerXOf(b.src);
  });

  const routed: RoutedEdgeMeta[] = [];

  for (const e of sortedEdges) {
    const rs = rank.get(e.src) ?? 0;
    const rd = rank.get(e.dst) ?? 0;
    const isBack = backEdgeIds.has(e.id) || rd <= rs;
    const isMultiRank = !isBack && rd > rs + 1;

    if (!isBack && !isMultiRank) {
      const busY = allocGapY(rs);
      routed.push({
        edge: e,
        sourceHandle: edgeSourceHandle.get(e.id) ?? "out-0",
        targetHandle: edgeTargetHandle.get(e.id) ?? "in-0",
        isBack: false,
        isMultiRank: false,
        exitBusY: busY,
        entryBusY: busY,
      });
    } else {
      const exitBusY = allocGapY(rs);
      const entryBusY = allocGapY(rd - 1);
      const avgX = (centerXOf(e.src) + centerXOf(e.dst)) / 2;
      let corridorX: number;
      if (avgX <= graphMidX) {
        corridorX = Math.round(minX - 36 - leftCorridorSlot * CORRIDOR_PITCH);
        leftCorridorSlot++;
      } else {
        corridorX = Math.round(maxX + 36 + rightCorridorSlot * CORRIDOR_PITCH);
        rightCorridorSlot++;
      }
      routed.push({
        edge: e,
        sourceHandle: edgeSourceHandle.get(e.id) ?? "out-0",
        targetHandle: edgeTargetHandle.get(e.id) ?? "in-0",
        isBack,
        isMultiRank,
        exitBusY,
        entryBusY,
        corridorX,
      });
    }
  }

  return { pos, boxes, inPorts, outPorts, routed };
}

// ---------------------------------------------------------------------------
// Custom Rounded Orthogonal SVG Edge (`IDAOrthogonalEdge`)
// ---------------------------------------------------------------------------
function buildRoundedOrthogonalPath(pts: Array<{ x: number; y: number }>, radius = 5): string {
  // Collapse consecutive duplicate or collinear points cleanly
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

type IDAEdgeData = {
  kind: "true" | "false" | "uncond";
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
  highlighted?: boolean;
  dimmed?: boolean;
};

type IDARFEdge = RFEdge<IDAEdgeData, "idaOrtho">;

function IDAOrthogonalEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
  markerEnd,
  style,
}: EdgeProps<IDARFEdge>) {
  const exitBusY = data?.exitBusY ?? (sourceY + targetY) / 2;
  const entryBusY = data?.entryBusY ?? exitBusY;
  const corridorX = data?.corridorX;

  let pts: Array<{ x: number; y: number }>;
  if (corridorX !== undefined) {
    // 6-point side-corridor route (back-edge loop or multi-rank skip) — NEVER cuts through blocks!
    const safeExitY = Math.max(sourceY + 10, exitBusY);
    const safeEntryY = Math.min(targetY - 12, entryBusY);
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: safeExitY },
      { x: corridorX, y: safeExitY },
      { x: corridorX, y: safeEntryY },
      { x: targetX, y: safeEntryY },
      { x: targetX, y: targetY },
    ];
  } else {
    // 4-point adjacent-rank orthogonal route on its own unique horizontal bus lane!
    const busY = Math.max(sourceY + 8, Math.min(targetY - 10, exitBusY));
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: busY },
      { x: targetX, y: busY },
      { x: targetX, y: targetY },
    ];
  }

  const path = buildRoundedOrthogonalPath(pts, 5);
  const strokeWidth = data?.highlighted ? 3.2 : 1.9;
  const opacity = data?.dimmed ? 0.2 : data?.highlighted ? 1 : 0.92;

  return (
    <BaseEdge
      id={id}
      path={path}
      markerEnd={markerEnd}
      interactionWidth={14}
      style={{
        ...style,
        strokeWidth,
        opacity,
        transition: "opacity 120ms ease, stroke-width 120ms ease",
      }}
    />
  );
}

const cfgEdgeTypes = { idaOrtho: IDAOrthogonalEdge };

function getCFGInsnSegments(inItem: CFGInsn): CaretSegment[] {
  const segs: CaretSegment[] = [
    {
      segKey: "mnemonic",
      text: inItem.mnemonic,
      separateCell: true,
      kind: inItem.opKind,
    },
  ];
  inItem.operands.forEach((tk, i) => {
    segs.push({
      segKey: `tok:${i}`,
      tokenIdx: i,
      text: tk.text,
      ident: tk.ident,
      localLabel: tk.localLabel,
      navTarget: tk.navTarget,
      kind: tk.kind,
      tokenText: tk.text.trim() ? tk.text : undefined,
    });
  });
  return segs;
}

// ---------------------------------------------------------------------------
// Shared CFG Selection Context (avoids rebuilding rfNodes when clicking tokens!)
// ---------------------------------------------------------------------------
interface CFGSelectedCursor {
  blockId: string;
  va: number;
  vaHex: string;
  rawBytes: string;
  mnemonic: string;
  segKey?: string;
  charOffset?: number;
  tokenIdx?: number;
  tokenText?: string;
  tokenKind?: TokenKind;
  localLabel?: string;
  navTarget?: { va?: string; name?: string };
}

interface CFGSelectionCtxValue {
  cursor: CFGSelectedCursor | null;
  selectedIdent: string | null;
  isActivePane: boolean;
  onSelectCursor: (next: CFGSelectedCursor, ident: string | null) => void;
  onJumpLocalLabel: (labelId: string, fromVa?: string) => void;
  onNavigate: (target: { va?: string; name?: string; openNewTab?: boolean }) => void;
}

const CFGSelectionContext = React.createContext<CFGSelectionCtxValue>({
  cursor: null,
  selectedIdent: null,
  isActivePane: false,
  onSelectCursor: () => {},
  onJumpLocalLabel: () => {},
  onNavigate: () => {},
});

// ---------------------------------------------------------------------------
// Basic Block Node Component (Multi-Port Top & Bottom Handles + Fira Code SemiBold)
// ---------------------------------------------------------------------------
type CFGNodeData = {
  block: BasicBlock;
  boxWidth: number;
  inPorts: PortSpec[];
  outPorts: PortSpec[];
  showBytes: boolean;
  fontSize: number;
};
type CFGRFNode = RFNode<CFGNodeData, "cfgBlock">;

function portDotColor(kind?: "true" | "false" | "uncond"): string {
  if (kind === "true") return "!border-green-600 !bg-green-500";
  if (kind === "false") return "!border-red-600 !bg-red-500";
  return "!border-blue-600 !bg-blue-500";
}

function CFGBlockNode({ data, selected }: NodeProps<CFGRFNode>) {
  const { block, boxWidth, inPorts, outPorts, showBytes, fontSize } = data;
  const { cursor, selectedIdent, isActivePane, onSelectCursor, onJumpLocalLabel, onNavigate } =
    React.useContext(CFGSelectionContext);
  const isEntry = block.insns[0]?.va === block.startVa && !block.label.startsWith("loc_");
  const isFocusedBlock = cursor?.blockId === block.id;

  return (
    <div
      style={{ width: `${boxWidth}px` }}
      className={cn(
        "relative rounded-xl border-2 transition-colors",
        isFocusedBlock || selected
          ? "border-blue-500 shadow-md"
          : isEntry
            ? "border-indigo-500/70"
            : "border-transparent",
      )}
    >
      {/* Dedicated evenly-spaced Top Entry Ports (one per incoming edge!) */}
      {inPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="target"
          position={Position.Top}
          style={{ left: `${p.pct}%` }}
          className="!size-1.5 !border !border-neutral-400 !bg-white dark:!border-neutral-500 dark:!bg-neutral-800"
        />
      ))}

      <div className="overflow-hidden rounded-[10px] border border-black/[0.08] bg-[#ffffff] shadow-sm dark:border-white/10 dark:bg-[#1b1e24]">
        {/* Block Header (dragging header moves block; clicking selects block entry VA!) */}
        <div
          onClick={() => {
            const first = block.insns[0];
            if (!first) return;
            onSelectCursor(
              {
                blockId: block.id,
                va: first.va,
                vaHex: first.vaHex,
                rawBytes: first.fullBytes,
                mnemonic: first.mnemonic,
                tokenText: block.label,
                tokenKind: isEntry ? "func" : "label_ref",
              },
              block.label.toLowerCase(),
            );
          }}
          className={cn(
            "flex items-center justify-between gap-3 border-b px-3 py-1.5 font-mono text-[11px]",
            isFocusedBlock
              ? "bg-blue-50/90 text-blue-900 dark:bg-blue-950/60 dark:text-blue-200"
              : isEntry
                ? "bg-indigo-50/90 text-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-200"
                : "bg-muted/50 text-foreground",
          )}
        >
          <span className="truncate font-semibold">{block.label}:</span>
          <span className="shrink-0 text-[10px] text-muted-foreground">
            0x{block.startVa.toString(16)} · {block.insns.length} insns
          </span>
        </div>

        {/* Basic Block Instructions (Fira Code SemiBold, I-Beam cursor, single-click caret, double-click follow) */}
        <div
          style={{ fontSize: `${Math.max(11, fontSize - 1)}px`, lineHeight: 1.62 }}
          className="font-fira-ida nodrag cursor-text overflow-x-auto px-2.5 py-2 select-text"
        >
          <table className="w-full border-collapse">
            <tbody>
              {block.insns.map((inItem) => {
                const isCursorRow = cursor?.blockId === block.id && cursor?.vaHex === inItem.vaHex;
                const activeSegKey = isActivePane && isCursorRow ? cursor?.segKey : undefined;
                const activeOff = cursor?.charOffset ?? 0;
                const caretOnMnemonic = activeSegKey === "mnemonic" || (isActivePane && isCursorRow && !activeSegKey);
                return (
                  <React.Fragment key={inItem.vaHex}>
                    <tr
                      className={cn(
                        "cursor-text hover:bg-[#f0f4f9] dark:hover:bg-[#232730]",
                        isCursorRow && "bg-[#e8f0fe]/80 dark:bg-[#2a3344]/85",
                      )}
                      onClick={(e) => {
                        const sel = window.getSelection();
                        if (sel && sel.toString().length > 0) return;
                        e.stopPropagation();
                        onSelectCursor(
                          {
                            blockId: block.id,
                            va: inItem.va,
                            vaHex: inItem.vaHex,
                            rawBytes: inItem.fullBytes,
                            mnemonic: inItem.mnemonic,
                            segKey: "mnemonic",
                            charOffset: 0,
                          },
                          null,
                        );
                      }}
                    >
                      <td className="pr-2.5 whitespace-nowrap align-top">
                        <span className={tokenClassName("asm_addr")}>
                          {inItem.va.toString(16).toUpperCase().padStart(8, "0")}
                        </span>
                      </td>
                      {showBytes && (
                        <td className="w-[18ch] pr-2.5 whitespace-pre align-top">
                          <span className={tokenClassName("asm_bytes")}>{inItem.bytesChunks[0] ?? ""}</span>
                        </td>
                      )}
                      <td className={cn("w-[10ch] pr-2.5 whitespace-nowrap align-top", tokenClassName(inItem.opKind))}>
                        <span
                          onClick={(e) => {
                            const sel = window.getSelection();
                            if (sel && sel.toString().length > 0) return;
                            e.stopPropagation();
                            onSelectCursor(
                              {
                                blockId: block.id,
                                va: inItem.va,
                                vaHex: inItem.vaHex,
                                rawBytes: inItem.fullBytes,
                                mnemonic: inItem.mnemonic,
                                segKey: "mnemonic",
                                charOffset: getClickedCharOffset(e, inItem.mnemonic),
                              },
                              null,
                            );
                          }}
                        >
                          {renderTextWithCaret(inItem.mnemonic, caretOnMnemonic, activeOff)}
                        </span>
                      </td>
                      <td className="whitespace-pre align-top">
                        {inItem.operands.map((tk, ti) => {
                          const isHighlighted = Boolean(selectedIdent && tk.ident && tk.ident === selectedIdent);
                          const segKey = `tok:${ti}`;
                          const isCaretHere =
                            isActivePane &&
                            isCursorRow &&
                            (cursor?.segKey === segKey || (cursor?.segKey === undefined && cursor?.tokenIdx === ti));
                          return (
                            <span
                              key={ti}
                              onClick={(e) => {
                                const sel = window.getSelection();
                                if (sel && sel.toString().length > 0) return;
                                e.stopPropagation();
                                // Authentic IDA Pro: single-click places blinking caret at exact clicked char & highlights token; NEVER jumps!
                                onSelectCursor(
                                  {
                                    blockId: block.id,
                                    va: inItem.va,
                                    vaHex: inItem.vaHex,
                                    rawBytes: inItem.fullBytes,
                                    mnemonic: inItem.mnemonic,
                                    segKey,
                                    charOffset: getClickedCharOffset(e, tk.text),
                                    tokenIdx: ti,
                                    tokenText: tk.text.trim() ? tk.text : undefined,
                                    tokenKind: tk.kind,
                                    localLabel: tk.localLabel,
                                    navTarget: tk.navTarget,
                                  },
                                  tk.localLabel || tk.ident || null,
                                );
                              }}
                              onDoubleClick={(e) => {
                                if (tk.localLabel) {
                                  e.stopPropagation();
                                  window.getSelection()?.removeAllRanges();
                                  onJumpLocalLabel(tk.localLabel, inItem.vaHex);
                                  return;
                                }
                                if (tk.navTarget) {
                                  e.stopPropagation();
                                  window.getSelection()?.removeAllRanges();
                                  onNavigate({ ...tk.navTarget, openNewTab: false });
                                }
                              }}
                              title={
                                tk.localLabel
                                  ? `${tk.text} — Double-click or Enter to jump to block`
                                  : tk.navTarget
                                    ? `${tk.text} — Double-click or Enter to open · N Rename · X Xrefs`
                                    : tk.ident
                                      ? `${tk.text} — N Rename · Y Type`
                                      : undefined
                              }
                              className={cn(
                                "cursor-text",
                                tokenClassName(tk.kind),
                                isHighlighted &&
                                  "rounded-[2px] bg-[#fff176]/85 text-[#1f2328] ring-1 ring-[#eab308]/80 dark:bg-[#eab308]/30 dark:text-[#fef9c3] dark:ring-[#facc15]/60",
                              )}
                            >
                              {renderTextWithCaret(tk.text, isCaretHere, activeOff)}
                            </span>
                          );
                        })}
                      </td>
                    </tr>
                    {showBytes &&
                      inItem.bytesChunks.slice(1).map((chunk, ci) => (
                        <tr key={`${inItem.va}-c-${ci}`}>
                          <td className="pr-2.5 whitespace-nowrap align-top">
                            <span className={tokenClassName("asm_addr")}>
                              {(inItem.va + (ci + 1) * BYTES_PER_LINE).toString(16).toUpperCase().padStart(8, "0")}
                            </span>
                          </td>
                          <td className="w-[18ch] pr-2.5 whitespace-pre align-top">
                            <span className={tokenClassName("asm_bytes")}>{chunk}</span>
                          </td>
                          <td />
                          <td />
                        </tr>
                      ))}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dedicated Bottom Exit Ports (False left, True right — zero merged outgoing legs!) */}
      {outPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="source"
          position={Position.Bottom}
          style={{ left: `${p.pct}%` }}
          className={cn("!size-2 !border", portDotColor(p.kind))}
        />
      ))}
    </div>
  );
}

const cfgNodeTypes = { cfgBlock: CFGBlockNode };

export interface RECFGGraphProps {
  code: string;
  funcName: string;
  fontSize?: number;
  activeVa?: string;
  isActivePane?: boolean;
  focusToken?: number;
  onPaneFocus?: () => void;
  onCursorChange?: (info: { va?: string; tokenText?: string; tokenKind?: TokenKind }) => void;
  onLocalJump?: (fromVa: string | undefined, toVa: string | undefined) => void;
  onNavigate?: (target: { va?: string; name?: string; openNewTab?: boolean }) => void;
  onAction?: (payload: RECodeActionPayload) => void;
  onToggleText?: (currentVa?: string) => void;
  onTabSwitch?: (info: { va?: string }) => void;
  onGoBack?: () => void;
  onOpenJumpModal?: () => void;
  onShowXrefs?: (target: { va?: string; name?: string }) => void;
}

function findInsnByVa(blocks: BasicBlock[], vaStr?: string): { block: BasicBlock; insn: CFGInsn } | null {
  const targetBig = parseHexToBigInt(vaStr);
  if (targetBig === null) return null;
  const targetHex = `0x${targetBig.toString(16)}`;
  for (const b of blocks) {
    for (const insn of b.insns) {
      if (insn.vaHex === targetHex) return { block: b, insn };
    }
  }
  // Fallback: find the block whose address span contains target (e.g. mid-instruction or label VA)
  for (const b of blocks) {
    const first = b.insns[0];
    const last = b.insns[b.insns.length - 1];
    const firstBig = first ? parseHexToBigInt(first.vaHex) : null;
    const lastBig = last ? parseHexToBigInt(last.vaHex) : null;
    if (first && firstBig !== null && lastBig !== null && targetBig >= firstBig && targetBig <= lastBig + BigInt(16)) {
      return { block: b, insn: first };
    }
  }
  return null;
}

function RECFGGraphInner({
  code,
  funcName,
  fontSize = 13,
  activeVa,
  isActivePane = false,
  focusToken = 0,
  onPaneFocus,
  onCursorChange,
  onLocalJump,
  onNavigate,
  onAction,
  onToggleText,
  onTabSwitch,
  onGoBack,
  onOpenJumpModal,
  onShowXrefs,
}: RECFGGraphProps) {
  const rf = useReactFlow();
  const rfRef = React.useRef(rf);
  rfRef.current = rf;

  const wrapperRef = React.useRef<HTMLDivElement>(null);

  const onPaneFocusRef = React.useRef(onPaneFocus);
  onPaneFocusRef.current = onPaneFocus;
  const onCursorChangeRef = React.useRef(onCursorChange);
  onCursorChangeRef.current = onCursorChange;
  const onLocalJumpRef = React.useRef(onLocalJump);
  onLocalJumpRef.current = onLocalJump;
  const onNavigateRef = React.useRef(onNavigate);
  onNavigateRef.current = onNavigate;
  const onActionRef = React.useRef(onAction);
  onActionRef.current = onAction;
  const onToggleTextRef = React.useRef(onToggleText);
  onToggleTextRef.current = onToggleText;
  const onTabSwitchRef = React.useRef(onTabSwitch);
  onTabSwitchRef.current = onTabSwitch;
  const onGoBackRef = React.useRef(onGoBack);
  onGoBackRef.current = onGoBack;
  const onOpenJumpModalRef = React.useRef(onOpenJumpModal);
  onOpenJumpModalRef.current = onOpenJumpModal;
  const onShowXrefsRef = React.useRef(onShowXrefs);
  onShowXrefsRef.current = onShowXrefs;

  const [showBytes, setShowBytes] = React.useState(false);
  const [hoveredEdgeId, setHoveredEdgeId] = React.useState<string | null>(null);
  const [cursor, setCursor] = React.useState<CFGSelectedCursor | null>(null);
  const [selectedIdent, setSelectedIdent] = React.useState<string | null>(null);
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<CFGRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<IDARFEdge>([]);
  const lastFittedSigRef = React.useRef<string>("");
  const lastBytesRef = React.useRef<boolean>(false);
  const lastFocusTokenRef = React.useRef<number>(0);

  const { blocks, edges } = React.useMemo(() => buildBasicBlocks(code, funcName), [code, funcName]);
  const graphSig = `${funcName}|${blocks.length}|${blocks[0]?.startVa ?? 0}|${blocks[blocks.length - 1]?.startVa ?? 0}`;

  useTrackpadPinchZoom(wrapperRef, rfRef, { minZoom: 0.08, maxZoom: 2.5, ready: blocks.length > 0 });

  const cfgLayout = React.useMemo(
    () => computeIDACFGLayout(blocks, edges, showBytes, fontSize),
    [blocks, edges, showBytes, fontSize],
  );
  const cfgLayoutRef = React.useRef(cfgLayout);
  cfgLayoutRef.current = cfgLayout;
  const blocksRef = React.useRef(blocks);
  blocksRef.current = blocks;
  const preferredColRef = React.useRef<number>(0);

  const centerOnBlock = React.useCallback((blockId: string, duration = 180) => {
    const p = cfgLayoutRef.current.pos.get(blockId);
    const b = cfgLayoutRef.current.boxes.get(blockId);
    if (!p || !b) return;
    try {
      void rfRef.current.setCenter(p.x + b.w / 2, p.y + b.h / 2, { zoom: 0.92, duration });
    } catch {
      /* ignore */
    }
  }, []);

  const handleSelectCursor = React.useCallback(
    (next: CFGSelectedCursor, ident: string | null, preservePreferredCol = false) => {
      wrapperRef.current?.focus({ preventScroll: true });
      onPaneFocusRef.current?.();
      if (!preservePreferredCol) {
        const blk = blocksRef.current.find((b) => b.id === next.blockId);
        const insn = blk?.insns.find((i) => i.vaHex === next.vaHex);
        if (insn) {
          preferredColRef.current = segmentPosToCol(
            getCFGInsnSegments(insn),
            next.segKey ?? "mnemonic",
            next.charOffset ?? 0,
          );
        }
      }
      setCursor(next);
      setSelectedIdent(ident);
      onCursorChangeRef.current?.({
        va: next.vaHex,
        tokenText: next.tokenText,
        tokenKind: next.tokenKind,
      });
    },
    [],
  );

  const handleJumpLocalLabel = React.useCallback(
    (labelId: string, fromVa?: string) => {
      const m = labelId.match(/^(?:loc_|locret_)([0-9a-fA-F]+)$/i);
      const targetHex = m ? normVaHex(m[1]) : null;
      const targetBlock = blocksRef.current.find(
        (b) => b.label.toLowerCase() === labelId.toLowerCase() || (targetHex !== null && b.startVaHex === targetHex),
      );
      if (!targetBlock || !targetBlock.insns[0]) return;
      const first = targetBlock.insns[0];
      onLocalJumpRef.current?.(fromVa, first.vaHex);
      handleSelectCursor(
        {
          blockId: targetBlock.id,
          va: first.va,
          vaHex: first.vaHex,
          rawBytes: first.fullBytes,
          mnemonic: first.mnemonic,
          tokenText: targetBlock.label,
          tokenKind: "label_ref",
        },
        targetBlock.label.toLowerCase(),
      );
      centerOnBlock(targetBlock.id, 200);
    },
    [centerOnBlock, handleSelectCursor],
  );

  const stableNavigate = React.useCallback(
    (target: { va?: string; name?: string; openNewTab?: boolean }) => onNavigateRef.current?.(target),
    [],
  );

  // Build nodes (ONLY when blocks / layout / bytes / fontSize change — never on token clicks or polling!)
  React.useEffect(() => {
    const { pos, boxes, inPorts, outPorts } = cfgLayout;
    const bytesChanged = lastBytesRef.current !== showBytes;
    lastBytesRef.current = showBytes;
    setRfNodes((prev) => {
      const keepPrev = lastFittedSigRef.current === graphSig && !bytesChanged;
      const prevPos = keepPrev ? new Map(prev.map((p) => [p.id, p.position])) : new Map();
      return blocks.map((blk) => ({
        id: blk.id,
        type: "cfgBlock" as const,
        position: prevPos.get(blk.id) ?? pos.get(blk.id) ?? { x: 0, y: 0 },
        data: {
          block: blk,
          boxWidth: boxes.get(blk.id)?.w ?? 340,
          inPorts: inPorts.get(blk.id) ?? [],
          outPorts: outPorts.get(blk.id) ?? [],
          showBytes,
          fontSize,
        },
        sourcePosition: Position.Bottom,
        targetPosition: Position.Top,
      }));
    });

    if (blocks.length > 0 && lastFittedSigRef.current !== graphSig) {
      lastFittedSigRef.current = graphSig;
      const matched = findInsnByVa(blocks, activeVa);
      const initialTarget = matched ?? (blocks[0]?.insns[0] ? { block: blocks[0], insn: blocks[0].insns[0] } : null);
      if (initialTarget) {
        setCursor({
          blockId: initialTarget.block.id,
          va: initialTarget.insn.va,
          vaHex: initialTarget.insn.vaHex,
          rawBytes: initialTarget.insn.fullBytes,
          mnemonic: initialTarget.insn.mnemonic,
        });
      }
      const raf = window.requestAnimationFrame(() => {
        try {
          // If entering CFG from a specific non-entry block (Space / Tab / Back), zoom straight into that block!
          if (matched && (matched.block.id !== blocks[0]?.id || blocks.length > 5)) {
            centerOnBlock(matched.block.id, 180);
          } else if (blocks.length > 6 && blocks[0]) {
            centerOnBlock(blocks[0].id, 180);
          } else {
            void rfRef.current.fitView({ padding: 0.14, duration: 180, maxZoom: 1.05 });
          }
        } catch {
          /* ignore */
        }
      });
      return () => window.cancelAnimationFrame(raf);
    }
  }, [blocks, cfgLayout, graphSig, showBytes, fontSize, setRfNodes, centerOnBlock]); // eslint-disable-line react-hooks/exhaustive-deps

  // Imperatively focus & center on target block when Tab / F5 / Esc Back jumps into CFG!
  React.useEffect(() => {
    if (focusToken > 0 && focusToken !== lastFocusTokenRef.current) {
      lastFocusTokenRef.current = focusToken;
      wrapperRef.current?.focus({ preventScroll: true });
      const matched = findInsnByVa(blocksRef.current, activeVa);
      if (matched) {
        setCursor({
          blockId: matched.block.id,
          va: matched.insn.va,
          vaHex: matched.insn.vaHex,
          rawBytes: matched.insn.fullBytes,
          mnemonic: matched.insn.mnemonic,
        });
        const raf = window.requestAnimationFrame(() => {
          centerOnBlock(matched.block.id, 180);
        });
        return () => window.cancelAnimationFrame(raf);
      }
    }
  }, [focusToken, activeVa, centerOnBlock]);

  // Update edges (lightweight pass so hovering an edge highlights its exact route cleanly without touching node positions/zoom)
  React.useEffect(() => {
    setRfEdges(
      cfgLayout.routed.map((rm) => {
        const color =
          rm.edge.kind === "true" ? "#16a34a" : rm.edge.kind === "false" ? "#dc2626" : "#2563eb";
        const isHighlighted = hoveredEdgeId === rm.edge.id;
        const isDimmed = hoveredEdgeId !== null && hoveredEdgeId !== rm.edge.id;
        return {
          id: rm.edge.id,
          source: rm.edge.src,
          target: rm.edge.dst,
          sourceHandle: rm.sourceHandle,
          targetHandle: rm.targetHandle,
          type: "idaOrtho" as const,
          zIndex: isHighlighted ? 20 : rm.isBack ? 5 : 1,
          data: {
            kind: rm.edge.kind,
            isBack: rm.isBack,
            isMultiRank: rm.isMultiRank,
            exitBusY: rm.exitBusY,
            entryBusY: rm.entryBusY,
            corridorX: rm.corridorX,
            highlighted: isHighlighted,
            dimmed: isDimmed,
          },
          style: {
            stroke: color,
            strokeDasharray: rm.isBack ? "6 3" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 15, height: 15 },
        } satisfies IDARFEdge;
      }),
    );
  }, [cfgLayout, hoveredEdgeId, setRfEdges]);

  const triggerCFGAction = React.useCallback(
    (action: REIDAActionKind) => {
      if (!onActionRef.current) return;
      const useTargetVa = action === "rename" || action === "retype";
      const va = (useTargetVa ? cursor?.navTarget?.va : undefined) || cursor?.vaHex || activeVa;
      onActionRef.current({
        action,
        language: "asm",
        va,
        rawBytes: cursor?.rawBytes,
        mnemonic: cursor?.mnemonic,
        tokenText: cursor?.tokenText,
        tokenKind: cursor?.tokenKind,
        isLocalVar: false,
      });
    },
    [activeVa, cursor],
  );

  const flatCFGInsns = React.useMemo(() => {
    const list: Array<{ block: BasicBlock; insn: CFGInsn }> = [];
    for (const b of blocks) {
      for (const insn of b.insns) list.push({ block: b, insn });
    }
    return list;
  }, [blocks]);

  const applyCFGSegment = React.useCallback(
    (block: BasicBlock, insn: CFGInsn, seg: CaretSegment | null, charOffset: number, recordPreferredCol: boolean) => {
      handleSelectCursor(
        {
          blockId: block.id,
          va: insn.va,
          vaHex: insn.vaHex,
          rawBytes: insn.fullBytes,
          mnemonic: insn.mnemonic,
          segKey: seg?.segKey ?? "mnemonic",
          charOffset: seg ? charOffset : 0,
          tokenIdx: seg?.tokenIdx,
          tokenText: seg?.tokenText,
          tokenKind: seg?.kind,
          localLabel: seg?.localLabel,
          navTarget: seg?.navTarget,
        },
        seg?.localLabel || seg?.ident || null,
        !recordPreferredCol,
      );
    },
    [handleSelectCursor],
  );

  const stepCFGInstruction = React.useCallback(
    (delta: number) => {
      if (flatCFGInsns.length === 0) return;
      const curIdx = cursor ? flatCFGInsns.findIndex((it) => it.insn.vaHex === cursor.vaHex) : -1;
      const nextIdx = Math.max(0, Math.min(flatCFGInsns.length - 1, (curIdx < 0 ? 0 : curIdx) + delta));
      const next = flatCFGInsns[nextIdx];
      const changedBlock = cursor?.blockId !== next.block.id;
      const segs = getCFGInsnSegments(next.insn);
      const pos = colToSegmentPos(segs, preferredColRef.current);
      applyCFGSegment(next.block, next.insn, pos?.seg ?? null, pos?.charOffset ?? 0, false);
      if (changedBlock) centerOnBlock(next.block.id, 140);
    },
    [applyCFGSegment, centerOnBlock, cursor, flatCFGInsns],
  );

  const moveCFGCaretHorizontal = React.useCallback(
    (delta: -1 | 1, byWord: boolean) => {
      if (flatCFGInsns.length === 0) return;
      const curIdx = cursor ? flatCFGInsns.findIndex((it) => it.insn.vaHex === cursor.vaHex) : 0;
      const safeIdx = curIdx < 0 ? 0 : curIdx;
      const cur = flatCFGInsns[safeIdx];
      const segs = getCFGInsnSegments(cur.insn);
      const res = stepSegmentCaret(segs, cursor?.segKey ?? "mnemonic", cursor?.charOffset ?? 0, delta, byWord);

      if (res === "next_row") {
        if (safeIdx >= flatCFGInsns.length - 1) return;
        const next = flatCFGInsns[safeIdx + 1];
        const nextSegs = getCFGInsnSegments(next.insn).filter((s) => s.text.length > 0);
        applyCFGSegment(next.block, next.insn, nextSegs[0] ?? null, 0, true);
        if (next.block.id !== cur.block.id) centerOnBlock(next.block.id, 140);
        return;
      }
      if (res === "prev_row") {
        if (safeIdx <= 0) return;
        const prev = flatCFGInsns[safeIdx - 1];
        const prevSegs = getCFGInsnSegments(prev.insn).filter((s) => s.text.length > 0);
        const last = prevSegs[prevSegs.length - 1] ?? null;
        applyCFGSegment(prev.block, prev.insn, last, last ? last.text.length : 0, true);
        if (prev.block.id !== cur.block.id) centerOnBlock(prev.block.id, 140);
        return;
      }
      applyCFGSegment(cur.block, cur.insn, res.seg, res.charOffset, true);
    },
    [applyCFGSegment, centerOnBlock, cursor, flatCFGInsns],
  );

  const moveCFGCaretBoundary = React.useCallback(
    (edge: "start" | "end") => {
      if (flatCFGInsns.length === 0) return;
      const curIdx = cursor ? flatCFGInsns.findIndex((it) => it.insn.vaHex === cursor.vaHex) : 0;
      const cur = flatCFGInsns[curIdx < 0 ? 0 : curIdx];
      const segs = getCFGInsnSegments(cur.insn).filter((s) => s.text.length > 0);
      if (segs.length === 0) return;
      if (edge === "end") {
        const last = segs[segs.length - 1];
        applyCFGSegment(cur.block, cur.insn, last, last.text.length, true);
      } else {
        applyCFGSegment(cur.block, cur.insn, segs[0], 0, true);
      }
    },
    [applyCFGSegment, cursor, flatCFGInsns],
  );

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement | null;
    if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) {
      return;
    }

    if ((e.key === "Tab" && !e.ctrlKey && !e.altKey) || e.key === "F5") {
      if (onTabSwitchRef.current) {
        e.preventDefault();
        onTabSwitchRef.current({ va: cursor?.vaHex || activeVa });
        return;
      }
    }

    if (e.key === "Escape") {
      e.preventDefault();
      onGoBackRef.current?.();
      return;
    }

    if (e.key === "ArrowLeft" && !e.altKey) {
      e.preventDefault();
      moveCFGCaretHorizontal(-1, e.ctrlKey || e.metaKey);
      return;
    }
    if (e.key === "ArrowRight" && !e.altKey) {
      e.preventDefault();
      moveCFGCaretHorizontal(1, e.ctrlKey || e.metaKey);
      return;
    }
    if (e.key === "Home" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      moveCFGCaretBoundary("start");
      return;
    }
    if (e.key === "End" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      moveCFGCaretBoundary("end");
      return;
    }
    if (e.key === "ArrowDown" && !e.altKey) {
      e.preventDefault();
      stepCFGInstruction(1);
      return;
    }
    if (e.key === "ArrowUp" && !e.altKey) {
      e.preventDefault();
      stepCFGInstruction(-1);
      return;
    }

    if (e.key === "Enter" && !e.ctrlKey && !e.metaKey) {
      if (cursor?.localLabel) {
        e.preventDefault();
        handleJumpLocalLabel(cursor.localLabel, cursor.vaHex);
        return;
      }
      if (cursor?.navTarget) {
        e.preventDefault();
        onNavigateRef.current?.({ ...cursor.navTarget, openNewTab: false });
        return;
      }
    }

    if (e.ctrlKey || e.metaKey || e.altKey) return;

    const k = e.key.toLowerCase();
    if (k === " " && onToggleTextRef.current) {
      e.preventDefault();
      onToggleTextRef.current(cursor?.vaHex || activeVa);
      return;
    }
    if (k === "g" && onOpenJumpModalRef.current) {
      e.preventDefault();
      onOpenJumpModalRef.current();
      return;
    }
    if (k === "x" && onShowXrefsRef.current) {
      e.preventDefault();
      onShowXrefsRef.current({
        va: cursor?.navTarget?.va || cursor?.vaHex || activeVa,
        name: cursor?.tokenText,
      });
      return;
    }
    if (k === "n") {
      e.preventDefault();
      triggerCFGAction("rename");
    } else if (k === "y") {
      e.preventDefault();
      triggerCFGAction("retype");
    } else if (k === ";") {
      e.preventDefault();
      triggerCFGAction("comment");
    } else if (k === "e") {
      e.preventDefault();
      triggerCFGAction("patch");
    } else if (k === "u") {
      e.preventDefault();
      triggerCFGAction("undefine");
    } else if (k === "c") {
      e.preventDefault();
      triggerCFGAction("make_code");
    } else if (k === "p") {
      e.preventDefault();
      triggerCFGAction("make_func");
    }
  };

  const ctxValue = React.useMemo<CFGSelectionCtxValue>(
    () => ({
      cursor,
      selectedIdent,
      isActivePane,
      onSelectCursor: handleSelectCursor,
      onJumpLocalLabel: handleJumpLocalLabel,
      onNavigate: stableNavigate,
    }),
    [cursor, selectedIdent, isActivePane, handleSelectCursor, handleJumpLocalLabel, stableNavigate],
  );

  if (blocks.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center text-xs text-muted-foreground">
        No instructions available to render CFG graph.
      </div>
    );
  }

  return (
    <div
      ref={wrapperRef}
      tabIndex={0}
      onFocus={() => onPaneFocusRef.current?.()}
      onMouseDown={() => onPaneFocusRef.current?.()}
      onKeyDown={handleKeyDown}
      className={cn(
        "flex h-full min-h-0 w-full flex-1 flex-col border-t-2 outline-none transition-colors",
        isActivePane ? "border-t-blue-500" : "border-t-transparent",
      )}
    >
      <CFGSelectionContext.Provider value={ctxValue}>
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onEdgeMouseEnter={(_, edge) => setHoveredEdgeId(edge.id)}
          onEdgeMouseLeave={() => setHoveredEdgeId(null)}
          onEdgeClick={(_, edge) => setHoveredEdgeId((cur) => (cur === edge.id ? null : edge.id))}
          onPaneClick={() => {
            setHoveredEdgeId(null);
            wrapperRef.current?.focus({ preventScroll: true });
            onPaneFocusRef.current?.();
          }}
          nodeTypes={cfgNodeTypes}
          edgeTypes={cfgEdgeTypes}
          proOptions={{ hideAttribution: true }}
          onlyRenderVisibleElements
          panOnScroll
          panOnScrollMode={PanOnScrollMode.Free}
          panOnScrollSpeed={1.15}
          zoomOnPinch
          zoomOnScroll={false}
          zoomOnDoubleClick={false}
          minZoom={0.08}
          maxZoom={2.5}
          className="!bg-[#f0f2f7] dark:!bg-neutral-950"
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={16}
            size={1}
            className="text-neutral-400/50 dark:text-neutral-700/60"
          />
          <Controls
            showInteractive={false}
            className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
          />
          <MiniMap
            pannable
            zoomable
            className="!rounded-lg !border !bg-card !shadow-sm"
            maskColor="rgb(148 163 184 / 0.18)"
            nodeColor="#6366f1"
          />

          {/* Top-Left Cursor & Quick IDA Action Strip inside Graph View */}
          <Panel position="top-left">
            <div className="flex flex-wrap items-center gap-1 rounded-lg border bg-card/95 px-2 py-1 text-[11px] shadow-sm backdrop-blur">
              <span
                className={cn(
                  "size-1.5 shrink-0 rounded-full",
                  isActivePane ? "bg-blue-500" : "bg-muted-foreground/30",
                )}
              />
              <span className="max-w-44 truncate font-mono text-muted-foreground">
                {cursor?.tokenText ? (
                  <>
                    <strong className="text-foreground">{cursor.tokenText}</strong> @ {cursor.vaHex}
                  </>
                ) : (
                  <strong className="text-foreground">{cursor?.vaHex || activeVa || funcName}</strong>
                )}
              </span>
              {onAction && (
                <>
                  <span className="text-muted-foreground/40">|</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-5 px-1.5 text-[10px]"
                    onClick={() => triggerCFGAction("rename")}
                    title="Rename (N)"
                  >
                    <PencilIcon className="size-2.5" />N
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-5 px-1.5 text-[10px]"
                    onClick={() => triggerCFGAction("retype")}
                    title="Type (Y)"
                  >
                    <TypeIcon className="size-2.5" />Y
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-5 px-1.5 text-[10px]"
                    onClick={() => triggerCFGAction("comment")}
                    title="Comment (;)"
                  >
                    <MessageSquareIcon className="size-2.5" />;
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-5 px-1.5 text-[10px]"
                    onClick={() => triggerCFGAction("patch")}
                    title="Patch bytes (E)"
                  >
                    <WrenchIcon className="size-2.5" />E
                  </Button>
                </>
              )}
            </div>
          </Panel>

          <Panel position="top-right">
            <div className="flex items-center gap-2 rounded-lg border bg-card/95 px-2.5 py-1.5 text-[11px] shadow-sm backdrop-blur">
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <span className="h-0.5 w-3 rounded-full bg-green-600" /> True
              </span>
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <span className="h-0.5 w-3 rounded-full bg-red-600" /> False
              </span>
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <span className="h-0.5 w-3 rounded-full bg-blue-600" /> Jump
              </span>
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <span className="h-0.5 w-3 border-t-2 border-dashed border-green-600" /> Loop
              </span>
              <span className="text-muted-foreground/50">|</span>
              <Button
                type="button"
                variant={showBytes ? "secondary" : "ghost"}
                size="xs"
                className="h-6 px-1.5 text-[11px]"
                onClick={() => setShowBytes((v) => !v)}
              >
                {showBytes ? <EyeIcon className="size-3" /> : <EyeOffIcon className="size-3" />}
                Bytes
              </Button>
            </div>
          </Panel>
        </ReactFlow>
      </CFGSelectionContext.Provider>
    </div>
  );
}

export function RECFGGraph(props: RECFGGraphProps) {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      <ReactFlowProvider>
        <RECFGGraphInner {...props} fontSize={props.fontSize ?? 13} />
      </ReactFlowProvider>
    </div>
  );
}
