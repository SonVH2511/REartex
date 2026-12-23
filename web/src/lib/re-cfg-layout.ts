import {
  BYTES_PER_LINE,
  type CodeToken,
  normVaHex,
  parseAsmDocument,
  type TokenKind,
} from "@/components/re-code-viewer";

// ---------------------------------------------------------------------------
// Shared IDA-Style Control-Flow Graph Parser, Complexity Analyzer &
// Orthogonal Multi-Port Channel Layout Engine.
// Used by both interactive RECFGGraph (Functions & annotations) and static
// 2x-DPI CFG PoC rendering (/poc-render -> language: "cfg" | "cfg_overview").
// ---------------------------------------------------------------------------

export interface CFGInsn {
  va: number;
  vaHex: string;
  addr: string;
  bytesChunks: string[];
  fullBytes: string;
  mnemonic: string;
  opKind: TokenKind;
  operands: CodeToken[];
  rawOperands: string;
  sourceLine: number; // 1-based line number in input ASM text
}

export interface BasicBlock {
  id: string;
  label: string;
  startVa: number;
  startVaHex: string;
  insns: CFGInsn[];
}

export interface CFGEdgeSpec {
  id: string;
  src: string;
  dst: string;
  kind: "true" | "false" | "uncond";
}

export interface PortSpec {
  id: string;
  pct: number; // 0..100 across block top or bottom edge
  kind?: "true" | "false" | "uncond";
}

export interface RoutedEdgeMeta {
  edge: CFGEdgeSpec;
  sourceHandle: string;
  targetHandle: string;
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
}

export type CFGBlockRole = "entry" | "hub" | "branch" | "exit" | "normal";

export interface CFGMetrics {
  blockCount: number;
  edgeCount: number;
  loopBackEdges: number;
  cyclomaticComplexity: number;
  maxOutDegree: number;
  maxInDegree: number;
  indirectBranchCount: number;
  hubBlockIds: Set<string>;
  blockRoles: Map<string, CFGBlockRole>;
}

export interface CFGLayoutOptions {
  mode?: "detailed" | "overview";
  showBytes?: boolean;
  fontSize?: number;
  maxInsnsPerBlock?: number;
  maxColsPerRank?: number;
}

export interface CFGLayoutResult {
  pos: Map<string, { x: number; y: number }>;
  boxes: Map<string, { w: number; h: number }>;
  inPorts: Map<string, PortSpec[]>;
  outPorts: Map<string, PortSpec[]>;
  routed: RoutedEdgeMeta[];
  backEdgeIds: Set<string>;
  metrics: CFGMetrics;
  bounds: { minX: number; minY: number; maxX: number; maxY: number; width: number; height: number };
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
const TERMINATORS = new Set(["ret", "retq", "retn", "ud2", "hlt", "brk", "int3"]);

function primaryOpOf(mnemonic: string): string {
  const parts = mnemonic.trim().toLowerCase().split(/\s+/);
  return parts[parts.length - 1] || "";
}

function isIndirectBranch(op: string, rawOperands: string): boolean {
  if (!UNCOND_JUMPS.has(op)) return false;
  const cleaned = rawOperands.replace(/;.*$/, "").trim();
  if (!cleaned) return false;
  if (extractJumpTargetVaHex(cleaned) !== null) return false;
  // Indirect jump to register or memory slot (e.g. `jmp eax`, `jmp [rax+rcx*8]`, `jmp ds:off_...`)
  return /\[|\b(?:[er]?[abcd]x|[er]?[sd]i|[er]?[bs]p|r(?:[89]|1[0-5])[dwb]?|x[0-9]|x[12][0-9]|x30)\b/i.test(cleaned);
}

export function extractJumpTargetVaHex(rawOperands: string): string | null {
  const locM = rawOperands.match(/\b(?:loc_|locret_)([0-9a-fA-F]{4,16})\b/i);
  if (locM) return normVaHex(locM[1]);
  const hexM = rawOperands.match(/\b0x([0-9a-fA-F]{4,16})\b/i);
  if (hexM) return normVaHex(hexM[1]);
  const sufM = rawOperands.match(/\b0?([0-9a-fA-F]{4,16})h\b/i);
  if (sufM) return normVaHex(sufM[1]);
  return null;
}

export function buildBasicBlocks(
  code: string,
  funcName: string,
): { blocks: BasicBlock[]; edges: CFGEdgeSpec[]; lineToBlockId: Map<number, string> } {
  const rows = parseAsmDocument(code);
  const insns: CFGInsn[] = [];
  const labelByVa = new Map<string, string>();
  const lineToVa = new Map<number, string>();

  for (let rowIdx = 0; rowIdx < rows.length; rowIdx++) {
    const r = rows[rowIdx];
    const srcLine = rowIdx + 1;
    if (r.type === "label") {
      labelByVa.set(r.vaHex.toLowerCase(), r.labelName);
      lineToVa.set(srcLine, r.vaHex.toLowerCase());
    } else if (r.type === "insn") {
      const byteList = r.fullBytes ? r.fullBytes.split(/\s+/).filter(Boolean) : [];
      const chunks: string[] = [];
      for (let i = 0; i < byteList.length; i += BYTES_PER_LINE) {
        chunks.push(byteList.slice(i, i + BYTES_PER_LINE).join(" "));
      }
      const vaLow = r.vaHex.toLowerCase();
      lineToVa.set(srcLine, vaLow);
      insns.push({
        va: r.va,
        vaHex: vaLow,
        addr: r.addr,
        bytesChunks: chunks,
        fullBytes: r.fullBytes,
        mnemonic: r.mnemonic,
        opKind: r.opKind,
        operands: r.operands,
        rawOperands: r.rawOperands,
        sourceLine: srcLine,
      });
    }
  }

  if (insns.length === 0) return { blocks: [], edges: [], lineToBlockId: new Map() };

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
  const vaToBlockId = new Map<string, string>();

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
    for (const item of slice) {
      vaToBlockId.set(item.vaHex, blk.id);
    }
  }

  const lineToBlockId = new Map<number, string>();
  for (const [ln, vaLow] of lineToVa.entries()) {
    const bid = vaToBlockId.get(vaLow);
    if (bid) lineToBlockId.set(ln, bid);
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

  return { blocks, edges, lineToBlockId };
}

function estimateBlockBox(
  blk: BasicBlock,
  mode: "detailed" | "overview",
  totalBlocks: number,
  showBytes: boolean,
  fontSize: number,
  maxInsnsPerBlock?: number,
): { w: number; h: number } {
  if (mode === "overview") {
    if (totalBlocks > 140) return { w: 78, h: 24 };
    if (totalBlocks > 48) return { w: 108, h: 32 };
    return { w: 138, h: 42 };
  }

  const codeFs = Math.max(11, fontSize - 1);
  const charW = codeFs * 0.625;
  const lineH = Math.round(codeFs * 1.62 + 2);

  const visibleInsns =
    maxInsnsPerBlock && blk.insns.length > maxInsnsPerBlock
      ? maxInsnsPerBlock + 1 // head + ellipsis + tail
      : blk.insns.length;

  let totalRows = 0;
  let maxChars = blk.label.length + 14;
  const inspected =
    maxInsnsPerBlock && blk.insns.length > maxInsnsPerBlock
      ? [...blk.insns.slice(0, Math.ceil(maxInsnsPerBlock / 2)), ...blk.insns.slice(-Math.floor(maxInsnsPerBlock / 2))]
      : blk.insns;
  for (const inItem of inspected) {
    totalRows += showBytes ? Math.max(1, inItem.bytesChunks.length) : 1;
    const prefixCols = 10 + (showBytes ? 19 : 0) + Math.max(10, inItem.mnemonic.length + 2);
    const lineChars = prefixCols + Math.min(64, inItem.rawOperands.length);
    if (lineChars > maxChars) maxChars = lineChars;
  }
  if (maxInsnsPerBlock && blk.insns.length > maxInsnsPerBlock) {
    totalRows = visibleInsns;
  }

  const w = Math.round(Math.max(270, Math.min(showBytes ? 640 : 480, maxChars * charW + 32)));
  const h = 38 + totalRows * lineH + 14;
  return { w, h };
}

export function computeIDACFGLayout(
  blocks: BasicBlock[],
  edges: CFGEdgeSpec[],
  options: CFGLayoutOptions = {},
): CFGLayoutResult {
  const mode = options.mode ?? "detailed";
  const showBytes = options.showBytes ?? false;
  const fontSize = options.fontSize ?? 13;
  const maxInsnsPerBlock = options.maxInsnsPerBlock;

  const order = blocks.map((b) => b.id);
  const blockById = new Map<string, BasicBlock>(blocks.map((b) => [b.id, b]));
  const boxes = new Map<string, { w: number; h: number }>();
  for (const b of blocks) {
    boxes.set(b.id, estimateBlockBox(b, mode, blocks.length, showBytes, fontSize, maxInsnsPerBlock));
  }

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

  // Classify structural roles & complexity metrics
  let maxOutDegree = 0;
  let maxInDegree = 0;
  let indirectBranchCount = 0;
  const hubBlockIds = new Set<string>();
  const blockRoles = new Map<string, CFGBlockRole>();

  blocks.forEach((b, idx) => {
    const outs = outMap.get(b.id) ?? [];
    const ins = inMap.get(b.id) ?? [];
    if (outs.length > maxOutDegree) maxOutDegree = outs.length;
    if (ins.length > maxInDegree) maxInDegree = ins.length;
    const last = b.insns[b.insns.length - 1];
    const lastOp = last ? primaryOpOf(last.mnemonic) : "";
    const indirect = last ? isIndirectBranch(lastOp, last.rawOperands) : false;
    if (indirect) indirectBranchCount++;

    const isExit = outs.length === 0 || TERMINATORS.has(lastOp);
    const hasBackIn = ins.some((e) => backEdgeIds.has(e.id));
    const isHub = !isExit && (outs.length >= 3 || ins.length >= 3 || indirect || (hasBackIn && outs.length >= 2 && ins.length >= 2));
    if (isHub) hubBlockIds.add(b.id);

    if (idx === 0) {
      blockRoles.set(b.id, "entry");
    } else if (isExit) {
      blockRoles.set(b.id, "exit");
    } else if (isHub) {
      blockRoles.set(b.id, "hub");
    } else if (outs.length >= 2 || COND_JUMPS.has(lastOp)) {
      blockRoles.set(b.id, "branch");
    } else {
      blockRoles.set(b.id, "normal");
    }
  });

  const metrics: CFGMetrics = {
    blockCount: blocks.length,
    edgeCount: edges.length,
    loopBackEdges: backEdgeIds.size,
    cyclomaticComplexity: Math.max(1, edges.length - blocks.length + 2),
    maxOutDegree,
    maxInDegree,
    indirectBranchCount,
    hubBlockIds,
    blockRoles,
  };

  // 2. Topological longest-path rank assignment
  const dagSucc = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of edges) {
    if (backEdgeIds.has(e.id)) continue;
    const s = dagSucc.get(e.src);
    if (s) s.push(e.dst);
    else dagSucc.set(e.src, [e.dst]);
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

  const rawMaxRank = Math.max(0, ...rank.values());
  const rawRows: string[][] = Array.from({ length: rawMaxRank + 1 }, () => []);
  for (const id of order) rawRows[rank.get(id) ?? 0].push(id);

  // 3. 2-Pass Barycenter ordering inside each rank to minimize crossings
  const colIdx = new Map<string, number>();
  const updateColIdx = (grid: string[][]) => {
    grid.forEach((row) => row.forEach((id, idx) => colIdx.set(id, idx)));
  };
  updateColIdx(rawRows);

  for (let pass = 0; pass < 2; pass++) {
    for (let r = 1; r <= rawMaxRank; r++) {
      rawRows[r].sort((a, b) => {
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
      updateColIdx(rawRows);
    }
    for (let r = rawMaxRank - 1; r >= 0; r--) {
      rawRows[r].sort((a, b) => {
        const ca = (outMap.get(a) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const cb = (outMap.get(b) ?? []).filter((e) => !backEdgeIds.has(e.id));
        const score = (list: CFGEdgeSpec[]) => {
          if (list.length === 0) return colIdx.get(a) ?? 0;
          return list.reduce((acc, e) => acc + (colIdx.get(e.dst) ?? 0), 0) / list.length;
        };
        return score(ca) - score(cb);
      });
      updateColIdx(rawRows);
    }
  }

  // Wrap ultra-wide ranks into stacked sub-bands (keeps CFF/switch graphs readable in print/Word!)
  const maxCols =
    options.maxColsPerRank && options.maxColsPerRank > 0
      ? options.maxColsPerRank
      : mode === "overview"
        ? blocks.length > 140
          ? 12
          : 9
        : 0;
  const rows: string[][] = [];
  const effRank = new Map<string, number>();
  for (const row of rawRows) {
    if (row.length === 0) continue;
    if (maxCols > 0 && row.length > maxCols) {
      for (let i = 0; i < row.length; i += maxCols) {
        const sub = row.slice(i, i + maxCols);
        const rIdx = rows.length;
        rows.push(sub);
        for (const id of sub) effRank.set(id, rIdx);
      }
    } else {
      const rIdx = rows.length;
      rows.push(row);
      for (const id of row) effRank.set(id, rIdx);
    }
  }
  const maxRank = Math.max(0, rows.length - 1);

  // 4. Pre-count horizontal channels needed in each gap
  const LANE_PITCH = mode === "overview" ? (blocks.length > 100 ? 5 : 7) : 12;
  const CORRIDOR_PITCH = mode === "overview" ? (blocks.length > 100 ? 6 : 8) : 14;
  const COL_GAP = mode === "overview" ? (blocks.length > 100 ? 22 : 34) : 72;

  const gapEdgeCount = new Map<number, number>();
  const incGap = (g: number) => gapEdgeCount.set(g, (gapEdgeCount.get(g) ?? 0) + 1);
  for (const e of edges) {
    const rs = effRank.get(e.src) ?? 0;
    const rd = effRank.get(e.dst) ?? 0;
    const isBack = backEdgeIds.has(e.id) || rd <= rs;
    const isMulti = !isBack && rd > rs + 1;
    if (!isBack && !isMulti) {
      incGap(rs);
    } else {
      incGap(rs);
      incGap(rd - 1);
    }
  }

  // 5. Assign exact (x, y) coordinates to every Basic Block
  const pos = new Map<string, { x: number; y: number }>();
  const rankTopY: number[] = [];
  const rankBottomY: number[] = [];
  let minX = Infinity;
  let maxX = -Infinity;

  const topGapLanes = Math.min(gapEdgeCount.get(-1) ?? 0, mode === "overview" ? 12 : 40);
  let curY = topGapLanes > 0 ? 20 + topGapLanes * LANE_PITCH : 0;

  for (let r = 0; r <= maxRank; r++) {
    const rowIds = rows[r] ?? [];
    const totalW =
      rowIds.reduce((sum, id) => sum + (boxes.get(id)?.w ?? 120), 0) + Math.max(0, rowIds.length - 1) * COL_GAP;
    let curX = -totalW / 2;
    let maxH = mode === "overview" ? 24 : 90;

    rankTopY[r] = curY;
    for (const id of rowIds) {
      const box = boxes.get(id) ?? { w: 120, h: 32 };
      pos.set(id, { x: Math.round(curX), y: Math.round(curY) });
      if (curX < minX) minX = curX;
      if (curX + box.w > maxX) maxX = curX + box.w;
      if (box.h > maxH) maxH = box.h;
      curX += box.w + COL_GAP;
    }
    rankBottomY[r] = curY + maxH;

    const lanes = Math.min(gapEdgeCount.get(r) ?? 0, mode === "overview" ? 14 : 48);
    const minGap = mode === "overview" ? 24 : 46;
    const gapH = Math.max(minGap, (mode === "overview" ? 14 : 28) + lanes * LANE_PITCH);
    curY += maxH + gapH;
  }

  if (!Number.isFinite(minX)) {
    minX = 0;
    maxX = 400;
  }

  const centerXOf = (id: string) => {
    const p = pos.get(id) ?? { x: 0, y: 0 };
    const b = boxes.get(id) ?? { w: 120, h: 32 };
    return p.x + b.w / 2;
  };

  // 6. Multi-port handles across each block top & bottom
  const outPorts = new Map<string, PortSpec[]>();
  const inPorts = new Map<string, PortSpec[]>();
  const edgeSourceHandle = new Map<string, string>();
  const edgeTargetHandle = new Map<string, string>();

  for (const b of blocks) {
    const outs = [...(outMap.get(b.id) ?? [])];
    outs.sort((a, bEdge) => {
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

  // 7. Orthogonal bus lanes & side corridors
  const nextGapLane = new Map<number, number>();
  const maxLaneSlot = mode === "overview" ? 13 : 47;
  const allocGapY = (gapIdx: number): number => {
    const rawSlot = nextGapLane.get(gapIdx) ?? 0;
    nextGapLane.set(gapIdx, rawSlot + 1);
    const slot = rawSlot % (maxLaneSlot + 1);
    if (gapIdx < 0) {
      return Math.round((rankTopY[0] ?? 0) - 14 - slot * LANE_PITCH);
    }
    return Math.round((rankBottomY[gapIdx] ?? 0) + (mode === "overview" ? 8 : 15) + slot * LANE_PITCH);
  };

  let leftCorridorSlot = 0;
  let rightCorridorSlot = 0;
  const maxCorridorSlots = mode === "overview" ? 16 : 64;
  const graphMidX = (minX + maxX) / 2;

  const sortedEdges = [...edges].sort((a, b) => {
    const spanA = Math.abs((effRank.get(a.dst) ?? 0) - (effRank.get(a.src) ?? 0));
    const spanB = Math.abs((effRank.get(b.dst) ?? 0) - (effRank.get(b.src) ?? 0));
    if (spanA !== spanB) return spanA - spanB;
    return centerXOf(a.src) - centerXOf(b.src);
  });

  const routed: RoutedEdgeMeta[] = [];
  let minEdgeX = minX;
  let maxEdgeX = maxX;
  let minEdgeY = 0;
  let maxEdgeY = rankBottomY[maxRank] ?? 100;

  for (const e of sortedEdges) {
    const rs = effRank.get(e.src) ?? 0;
    const rd = effRank.get(e.dst) ?? 0;
    const isBack = backEdgeIds.has(e.id) || rd <= rs;
    const isMultiRank = !isBack && rd > rs + 1;

    if (!isBack && !isMultiRank) {
      const busY = allocGapY(rs);
      if (busY > maxEdgeY) maxEdgeY = busY;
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
      if (exitBusY > maxEdgeY) maxEdgeY = exitBusY;
      if (entryBusY < minEdgeY) minEdgeY = entryBusY;
      const avgX = (centerXOf(e.src) + centerXOf(e.dst)) / 2;
      let corridorX: number;
      const basePad = mode === "overview" ? 22 : 36;
      if (avgX <= graphMidX) {
        corridorX = Math.round(minX - basePad - (leftCorridorSlot % maxCorridorSlots) * CORRIDOR_PITCH);
        leftCorridorSlot++;
        if (corridorX < minEdgeX) minEdgeX = corridorX;
      } else {
        corridorX = Math.round(maxX + basePad + (rightCorridorSlot % maxCorridorSlots) * CORRIDOR_PITCH);
        rightCorridorSlot++;
        if (corridorX > maxEdgeX) maxEdgeX = corridorX;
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

  // Silence unused map lint while keeping blockById available for future extensions
  void blockById;

  const pad = mode === "overview" ? 24 : 32;
  const bMinX = Math.floor(minEdgeX - pad);
  const bMinY = Math.floor(minEdgeY - pad);
  const bMaxX = Math.ceil(maxEdgeX + pad);
  const bMaxY = Math.ceil(maxEdgeY + pad);

  return {
    pos,
    boxes,
    inPorts,
    outPorts,
    routed,
    backEdgeIds,
    metrics,
    bounds: {
      minX: bMinX,
      minY: bMinY,
      maxX: bMaxX,
      maxY: bMaxY,
      width: Math.max(200, bMaxX - bMinX),
      height: Math.max(120, bMaxY - bMinY),
    },
  };
}

export function computeRoutedEdgePoints(
  sourceX: number,
  sourceY: number,
  targetX: number,
  targetY: number,
  meta: Pick<RoutedEdgeMeta, "exitBusY" | "entryBusY" | "corridorX">,
): Array<{ x: number; y: number }> {
  const exitBusY = meta.exitBusY ?? (sourceY + targetY) / 2;
  const entryBusY = meta.entryBusY ?? exitBusY;
  const corridorX = meta.corridorX;

  if (corridorX !== undefined) {
    const safeExitY = Math.max(sourceY + 8, exitBusY);
    const safeEntryY = Math.min(targetY - 10, entryBusY);
    return [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: safeExitY },
      { x: corridorX, y: safeExitY },
      { x: corridorX, y: safeEntryY },
      { x: targetX, y: safeEntryY },
      { x: targetX, y: targetY },
    ];
  }

  const clampedBusY = Math.max(sourceY + 8, Math.min(targetY - 10, exitBusY));
  if (Math.abs(sourceX - targetX) < 1.5) {
    return [
      { x: sourceX, y: sourceY },
      { x: targetX, y: targetY },
    ];
  }
  return [
    { x: sourceX, y: sourceY },
    { x: sourceX, y: clampedBusY },
    { x: targetX, y: clampedBusY },
    { x: targetX, y: targetY },
  ];
}

export function buildRoundedOrthogonalPath(pts: Array<{ x: number; y: number }>, radius = 5): string {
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
