"use client";
"use no memo";

import * as React from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  type Edge as RFEdge,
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
  ArrowLeftIcon,
  ArrowRightIcon,
  BrainIcon,
  Bug,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  Code2Icon,
  Compass,
  CrosshairIcon,
  Flag,
  FlaskConical,
  Layers,
  Lightbulb,
  Loader2Icon,
  type LucideIcon,
  Target,
  TerminalIcon,
  WrenchIcon,
  XCircleIcon,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/status-badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { toneClasses, toneDot, type Tone } from "@/lib/status";
import { useTrackpadPinchZoom } from "@/lib/use-trackpad-graph-zoom";
import type { Activity, Edge, ExploreKind, TaskNode } from "@/lib/types";

export const relLabel: Record<string, string> = {
  spawns: t("spawns"),
  derived_from: t("intent chain"),
  yields: t("yields"),
  proves: t("proves"),
};

export const relColor: Record<string, string> = {
  spawns: "#10b981",
  derived_from: "#6366f1",
  yields: "#f59e0b",
  proves: "#ef4444",
};

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  chip: string;
  hex: string;
};

const typeMeta: Record<ExploreKind, TypeMeta> = {
  task: { label: t("Root task"), icon: Flag, iconBg: "bg-slate-500", chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300", hex: "#64748b" },
  begin: { label: t("Start"), icon: Flag, iconBg: "bg-slate-500", chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300", hex: "#64748b" },
  goal: { label: t("Goal"), icon: Target, iconBg: "bg-emerald-500", chip: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400", hex: "#10b981" },
  hint: { label: t("Hint"), icon: Lightbulb, iconBg: "bg-violet-500", chip: "bg-violet-500/15 text-violet-600 dark:text-violet-400", hex: "#8b5cf6" },
  intent: { label: t("Intent"), icon: Compass, iconBg: "bg-blue-500", chip: "bg-blue-500/15 text-blue-600 dark:text-blue-400", hex: "#3b82f6" },
  fact: { label: t("Fact"), icon: FlaskConical, iconBg: "bg-amber-500", chip: "bg-amber-500/15 text-amber-600 dark:text-amber-400", hex: "#f59e0b" },
  finding: { label: t("Vulnerability"), icon: Bug, iconBg: "bg-rose-500", chip: "bg-rose-500/15 text-rose-600 dark:text-rose-400", hex: "#f43f5e" },
  digest: { label: t("Digest"), icon: Layers, iconBg: "bg-teal-500", chip: "bg-teal-500/15 text-teal-600 dark:text-teal-400", hex: "#14b8a6" },
};

function parsePayloadObject(raw?: string): Record<string, unknown> | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    /* non-JSON payload */
  }
  return null;
}

function prettyNodeJSON(node: TaskNode): string {
  const parsed = parsePayloadObject(node.payload);
  return JSON.stringify(
    {
      ...node,
      payload: parsed ?? node.payload,
    },
    null,
    2,
  );
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

function asPositiveInt(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v) && v > 0) return Math.floor(v);
  if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number.parseInt(v.trim(), 10);
    return n > 0 ? n : null;
  }
  return null;
}

function kindLabel(kind: ExploreKind, domain?: string): string {
  if (kind === "finding" && domain === "re") return t("Finding");
  return (typeMeta[kind] ?? typeMeta.intent).label;
}

type BinaryRef = {
  key: string;
  label: string;
  va?: string;
  name?: string;
};

function extractBinaryRefs(payload?: string): BinaryRef[] {
  if (!payload) return [];
  const byKey = new Map<string, BinaryRef>();
  const addRef = (vaRaw?: string | number | null, nameRaw?: string | null) => {
    let va: string | undefined;
    if (typeof vaRaw === "number" && Number.isFinite(vaRaw) && vaRaw >= 0x1000) {
      va = `0x${vaRaw.toString(16)}`;
    } else if (typeof vaRaw === "string" && vaRaw.trim()) {
      const m = vaRaw.trim().match(/^(?:0x)?([0-9a-fA-F]{4,16})$/);
      if (m) {
        const n = Number.parseInt(m[1], 16);
        if (Number.isFinite(n) && n >= 0x1000) va = `0x${m[1].toLowerCase()}`;
      }
    }
    const name = nameRaw?.trim() || undefined;
    if (!va && !name) return;
    const key = va ?? `sym:${name!.toLowerCase()}`;
    const existing = byKey.get(key);
    if (existing) {
      if (!existing.name && name) {
        existing.name = name;
        existing.label = va ? `${name} (${va})` : name;
      }
      return;
    }
    const label = name && va ? `${name} (${va})` : (name ?? va!);
    byKey.set(key, { key, label, va, name });
  };

  try {
    const parsed = JSON.parse(payload) as Record<string, unknown>;
    const bindings = parsed?.artifact_bindings;
    if (Array.isArray(bindings)) {
      for (const b of bindings) {
        if (b && typeof b === "object") {
          const rec = b as Record<string, unknown>;
          addRef(
            typeof rec.va === "number" || typeof rec.va === "string" ? rec.va : undefined,
            typeof rec.symbol_name === "string" ? rec.symbol_name : undefined,
          );
        }
      }
    }
  } catch {
    /* non-JSON payload */
  }

  for (const m of payload.matchAll(/\b((?:sub|fcn)_([0-9a-fA-F]{4,16}))\b/g)) {
    addRef(`0x${m[2]}`, m[1]);
  }
  for (const m of payload.matchAll(/\b0x([0-9a-fA-F]{4,16})\b/g)) {
    addRef(`0x${m[1]}`);
  }

  return Array.from(byKey.values()).slice(0, 12);
}

// The task root is an origin fact (kind='fact', state='origin'); render it as "Start".
function viewKind(n: TaskNode): ExploreKind {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

function prioTone(p: number): Tone {
  return p >= 8 ? "red" : p >= 5 ? "amber" : "slate";
}

const summaryFields: Record<ExploreKind, string[]> = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  goal: ["text"],
  hint: [],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  digest: ["body"],
};

function nodeSummary(n: TaskNode): string {
  const raw = n.payload ?? "";
  const fields = summaryFields[viewKind(n)] ?? [];
  if (fields.length && raw.trim()) {
    try {
      const obj: unknown = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        for (const f of fields) {
          const v = (obj as Record<string, unknown>)[f];
          if (typeof v === "string" && v.trim()) return v;
        }
      }
    } catch {
      /* not JSON: show as-is */
    }
  }
  return raw;
}

// digestMemberIds reads the fact/intent ids a digest folds from its payload
// (member_ids.{facts,intents}); ids are numbers in JSON, node ids are strings.
function digestMemberIds(n: TaskNode): string[] {
  if (n.type !== "digest" || !n.payload) return [];
  try {
    const p = JSON.parse(n.payload) as {
      member_ids?: { facts?: Array<string | number>; intents?: Array<string | number> };
    };
    return [...(p.member_ids?.facts ?? []), ...(p.member_ids?.intents ?? [])].map(String);
  } catch {
    return [];
  }
}

// collapseDigestGraph contracts each active digest's covered members into the
// digest super-node: the members are dropped from the rendered set and every
// edge touching a member is rewired onto its digest (member→member internal
// edges collapse to a self-loop and are dropped; the resulting edges are
// deduped by src+rel+dst). covers edges are structural and never drawn.
// Superseded digests (no covers edges) are dropped entirely. A graph with no
// active digest passes through unchanged. The full node list is kept by the
// caller so the detail drawer can still resolve a folded member by id.
function collapseDigestGraph(nodes: TaskNode[], edges: Edge[]): { viewNodes: TaskNode[]; viewEdges: Edge[] } {
  const activeDigests = new Set(
    nodes.filter((n) => n.type === "digest" && n.state === "active").map((n) => n.id),
  );
  const memberToDigest = new Map<string, string>();
  for (const e of edges) {
    if (e.rel === "covers" && activeDigests.has(e.src)) memberToDigest.set(e.dst, e.src);
  }
  const viewNodes = nodes.filter((n) =>
    n.type === "digest" ? n.state === "active" : !memberToDigest.has(n.id),
  );
  const remap = (id: string) => memberToDigest.get(id) ?? id;
  const seen = new Set<string>();
  const rewired: Edge[] = [];
  // src+dst of every rewired yields edge, so the inverse derived_from can be dropped.
  const produced = new Set<string>();
  for (const e of edges) {
    if (e.rel === "covers") continue;
    const src = remap(e.src);
    const dst = remap(e.dst);
    if (src === dst) continue;
    const key = `${src} ${e.rel} ${dst}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (e.rel === "yields") produced.add(`${src} ${dst}`);
    rewired.push(src === e.src && dst === e.dst ? e : { ...e, src, dst });
  }
  // yields(A→B) and derived_from(B→A) are inverse relations: a finding is
  // yielded by one intent but derived_from other intents, so the raw graph has
  // no 2-cycle. Folding those distinct intents into one digest collapses both
  // onto the digest↔member pair, leaving a redundant reverse edge the layered
  // layout draws as an overlapping back-edge. Drop each derived_from whose
  // reverse yields exists, keeping the production direction (→member).
  const viewEdges = rewired.filter(
    (e) => !(e.rel === "derived_from" && produced.has(`${e.dst} ${e.src}`)),
  );
  return { viewNodes, viewEdges };
}

const COL_W = 360;
const ROW_H = 140;

type ExploreNodeData = {
  node: TaskNode;
  domain?: string;
  outFacts?: number;
  outFindings?: number;
};
type ExploreRFNode = RFNode<ExploreNodeData, "explore">;

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

// computeLayout auto-layers nodes by longest path along edges (cycle-safe DFS
// break + barycenter ordering), so origin → … → finding reads left-to-right.
function computeLayout(
  nodes: TaskNode[],
  edges: Edge[],
): Map<string, { x: number; y: number }> {
  const order = nodes.map((n) => n.id);
  const idset = new Set(order);
  const valid = edges.filter((e) => idset.has(e.src) && idset.has(e.dst));
  const key = (s: string, d: string) => `${s}->${d}`;

  const out = new Map<string, string[]>();
  for (const e of valid) pushMap(out, e.src, e.dst);

  const seen = new Map<string, 0 | 1 | 2>();
  const back = new Set<string>();
  for (const root of order) {
    if ((seen.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = seen.get(v) ?? 0;
      if (s === 1) back.add(key(top.u, v));
      else if (s === 0) {
        seen.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }

  const dagSucc = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of valid) {
    if (back.has(key(e.src, e.dst))) continue;
    pushMap(dagSucc, e.src, e.dst);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }
  const layer = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of dagSucc.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, (layer.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  const colIndexOf = new Map<string, number>();
  columns.forEach((ids, c) => ids.forEach((id) => colIndexOf.set(id, c)));
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const cs = colIndexOf.get(e.src);
    const cd = colIndexOf.get(e.dst);
    if (cs === undefined || cd === undefined || Math.abs(cs - cd) !== 1) continue;
    pushMap(neighbors, e.src, e.dst);
    pushMap(neighbors, e.dst, e.src);
  }
  const sweep = (dir: 1 | -1) => {
    const start = dir === 1 ? 1 : columns.length - 2;
    const end = dir === 1 ? columns.length : -1;
    for (let c = start; c !== end; c += dir) {
      const ref = c - dir;
      const refIndex = new Map(columns[ref].map((id, i) => [id, i]));
      const scored = columns[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? [])
          .map((nid) => refIndex.get(nid))
          .filter((v): v is number => v !== undefined);
        const bary = ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
    }
  };
  for (let iter = 0; iter < 4; iter++) {
    sweep(1);
    sweep(-1);
  }

  const maxCount = Math.max(1, ...columns.map((c) => c.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((ids, c) => {
    const startY = midline - ((ids.length - 1) * ROW_H) / 2;
    ids.forEach((id, i) => pos.set(id, { x: c * COL_W, y: startY + i * ROW_H }));
  });
  return pos;
}

// Dify-style node card.
function ExploreNode({ data, selected }: NodeProps<ExploreRFNode>) {
  const n = data.node;
  const kind = viewKind(n);
  const meta = typeMeta[kind] ?? typeMeta.intent;
  const label = kindLabel(kind, data.domain);
  const Icon = meta.icon;
  const showState = n.type === "goal" || n.type === "intent";
  const showPriority = (n.type === "goal" || n.type === "intent") && n.priority > 0;
  const isLive = !n.inherited && n.type === "intent" && n.state === "running";
  const parsed = parsePayloadObject(n.payload);
  const provenance = asNonEmptyString(parsed?.provenance);
  const severity = asNonEmptyString(parsed?.severity);
  const outFacts = data.outFacts ?? 0;
  const outFindings = data.outFindings ?? 0;

  return (
    <div
      className={cn(
        "w-[252px] cursor-pointer rounded-2xl border-2 transition-colors",
        selected ? "border-blue-500" : isLive ? "border-blue-400/70" : "border-transparent",
      )}
    >
      <div className="group relative rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
        <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
          <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[13px] font-semibold text-neutral-700 dark:text-neutral-100">
            {label}
          </span>
          {isLive && (
            <span className="relative flex size-2 shrink-0">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-blue-400 opacity-70" />
              <span className="relative inline-flex size-2 rounded-full bg-blue-500" />
            </span>
          )}
          {kind === "finding" && severity && (
            <span
              className={cn(
                "shrink-0 rounded-md border px-1.5 py-0 text-[10px] font-semibold uppercase",
                severity.toLowerCase() === "critical" || severity.toLowerCase() === "high"
                  ? toneClasses.red
                  : severity.toLowerCase() === "medium"
                    ? toneClasses.amber
                    : toneClasses.slate,
              )}
            >
              {severity}
            </span>
          )}
          {showPriority && (
            <span className={cn("shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold tabular-nums", toneClasses[prioTone(n.priority)])}>
              P{n.priority}
            </span>
          )}
        </div>
        <div className="line-clamp-3 px-3 pb-2 text-[13px] leading-snug text-neutral-500 dark:text-neutral-400">
          {nodeSummary(n) || label}
        </div>
        <div className="flex items-center justify-between gap-1.5 px-3 pb-2.5">
          <div className="flex min-w-0 items-center gap-1.5">
            {n.inherited && n.source_task_id ? (
              <Badge variant="outline" className="max-w-32 truncate" title={t("Inherited from task #{id}, read-only", { id: n.source_task_id })}>
                {t("Source #{id}", { id: n.source_task_id })}
              </Badge>
            ) : showState ? (
              <StatusBadge domain={n.type === "goal" ? "goal" : "intent"} value={n.state} dot className="px-1.5 py-0 text-[10px]" />
            ) : kind === "fact" && provenance === "verified_activity" ? (
              <span className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0 text-[10px] font-medium", toneClasses.green)}>
                <span className={cn("size-1.5 rounded-full", toneDot.green)} />
                {t("Verified")}
              </span>
            ) : (
              <span className="text-[10px] text-neutral-400 dark:text-neutral-500">{label}</span>
            )}
            {kind === "intent" && (outFacts > 0 || outFindings > 0) && (
              <span className="truncate rounded bg-neutral-100 px-1.5 py-0 text-[10px] font-medium text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300">
                {[
                  outFacts > 0 ? `${outFacts} ${outFacts === 1 ? "fact" : "facts"}` : null,
                  outFindings > 0 ? `${outFindings} ${outFindings === 1 ? "finding" : "findings"}` : null,
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            )}
          </div>
          <span className="shrink-0 font-mono text-[10px] text-neutral-400 dark:text-neutral-500">#{n.id}</span>
        </div>
        <Handle
          type="source"
          position={Position.Right}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
      </div>
    </div>
  );
}

const nodeTypes = { explore: ExploreNode };

function activityMeta(a: Activity): {
  label: string;
  icon: LucideIcon;
  badgeClass: string;
} {
  if (a.is_error) {
    return { label: a.tool ? `${a.tool} error` : t("Error"), icon: XCircleIcon, badgeClass: toneClasses.red };
  }
  switch (a.kind) {
    case "thinking":
      return { label: t("Thinking"), icon: BrainIcon, badgeClass: toneClasses.violet };
    case "tool_use":
      return { label: a.tool || t("Tool call"), icon: WrenchIcon, badgeClass: toneClasses.blue };
    case "tool_result":
      return { label: a.tool ? `${a.tool} output` : t("Tool output"), icon: TerminalIcon, badgeClass: toneClasses.green };
    case "result":
      return { label: t("Result"), icon: CheckCircle2Icon, badgeClass: toneClasses.green };
    case "text":
      return { label: t("Note"), icon: Lightbulb, badgeClass: toneClasses.amber };
    default:
      return { label: a.kind, icon: Compass, badgeClass: toneClasses.slate };
  }
}

function NodeDetailSheet({
  node,
  taskId,
  domain,
  nodesById,
  edges,
  onSelect,
  onOpenChange,
  onJumpToTopology,
  onJumpToCode,
}: {
  node: TaskNode | null;
  taskId?: string;
  domain?: string;
  nodesById: Map<string, TaskNode>;
  edges: Edge[];
  onSelect: (n: TaskNode) => void;
  onOpenChange: (open: boolean) => void;
  onJumpToTopology?: (va: string) => void;
  onJumpToCode?: (target: { va?: string; name?: string }) => void;
}) {
  const [copied, setCopied] = React.useState(false);
  const [rawOpen, setRawOpen] = React.useState(false);
  const [activities, setActivities] = React.useState<Activity[]>([]);
  const [actsLoading, setActsLoading] = React.useState(false);
  const [expandedAct, setExpandedAct] = React.useState<Record<number, boolean>>({});
  const [actDetails, setActDetails] = React.useState<Record<number, string>>({});
  const [actDetailLoading, setActDetailLoading] = React.useState<Record<number, boolean>>({});

  const [provDetail, setProvDetail] = React.useState<string | null>(null);
  const [provLoading, setProvLoading] = React.useState(false);
  const [provExpanded, setProvExpanded] = React.useState(false);

  const kind = node ? viewKind(node) : null;
  const meta = kind ? (typeMeta[kind] ?? typeMeta.intent) : null;
  const label = kind ? kindLabel(kind, domain) : "";
  const Icon = meta?.icon;

  const parsed = React.useMemo(() => parsePayloadObject(node?.payload), [node?.payload]);
  const raw = React.useMemo(() => (node ? prettyNodeJSON(node) : ""), [node]);
  const memberIds = node ? digestMemberIds(node) : [];
  const members = memberIds.map((id) => nodesById.get(id)).filter((m): m is TaskNode => !!m);
  const binaryRefs = React.useMemo(
    () => (onJumpToTopology || onJumpToCode ? extractBinaryRefs(node?.payload) : []),
    [node?.payload, onJumpToTopology, onJumpToCode],
  );

  // Upstream & downstream graph neighbors so user can trace WHY this node exists and WHAT it produced
  const upstream = React.useMemo(() => {
    if (!node) return [];
    const seen = new Set<string>();
    const out: Array<{ rel: string; peer: TaskNode }> = [];
    for (const e of edges) {
      if (e.dst !== node.id) continue;
      const peer = nodesById.get(e.src);
      if (!peer) continue;
      const k = `${e.rel}:${peer.id}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ rel: e.rel, peer });
    }
    return out;
  }, [node, edges, nodesById]);

  const downstream = React.useMemo(() => {
    if (!node) return [];
    const seen = new Set<string>();
    const out: Array<{ rel: string; peer: TaskNode }> = [];
    for (const e of edges) {
      if (e.src !== node.id) continue;
      const peer = nodesById.get(e.dst);
      if (!peer) continue;
      const k = `${e.rel}:${peer.id}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ rel: e.rel, peer });
    }
    return out;
  }, [node, edges, nodesById]);

  const provenanceActId = asPositiveInt(parsed?.provenance_activity_id);

  // Reset per-node expandable UI state & load Intent execution trace / Fact provenance detail
  React.useEffect(() => {
    setRawOpen(false);
    setExpandedAct({});
    setActDetails({});
    setActDetailLoading({});
    setProvDetail(null);
    setProvExpanded(false);

    if (!node || !taskId) {
      setActivities([]);
      setActsLoading(false);
      return;
    }

    let cancelled = false;
    if (node.type === "intent") {
      setActsLoading(true);
      api
        .activity(taskId, { intent: node.id, limit: 120 })
        .then((res) => {
          if (cancelled) return;
          const filtered = (res.items ?? []).filter(
            (a) => a.kind !== "usage" && a.kind !== "round",
          );
          setActivities(filtered);
        })
        .catch(() => {
          if (!cancelled) setActivities([]);
        })
        .finally(() => {
          if (!cancelled) setActsLoading(false);
        });
    } else {
      setActivities([]);
      setActsLoading(false);
    }

    if (provenanceActId) {
      setProvLoading(true);
      api
        .activityDetail(provenanceActId, taskId)
        .then((r) => {
          if (!cancelled) setProvDetail(r.detail ?? "");
        })
        .catch(() => {
          if (!cancelled) setProvDetail(null);
        })
        .finally(() => {
          if (!cancelled) setProvLoading(false);
        });
    } else {
      setProvLoading(false);
    }

    return () => {
      cancelled = true;
    };
  }, [node, taskId, provenanceActId]);

  const toggleActivityDetail = (seq: number) => {
    const nextOpen = !expandedAct[seq];
    setExpandedAct((prev) => ({ ...prev, [seq]: nextOpen }));
    if (nextOpen && taskId && actDetails[seq] === undefined && !actDetailLoading[seq]) {
      setActDetailLoading((prev) => ({ ...prev, [seq]: true }));
      api
        .activityDetail(seq, taskId)
        .then((r) => {
          setActDetails((prev) => ({ ...prev, [seq]: r.detail ?? "" }));
        })
        .catch(() => {
          setActDetails((prev) => ({ ...prev, [seq]: "" }));
        })
        .finally(() => {
          setActDetailLoading((prev) => ({ ...prev, [seq]: false }));
        });
    }
  };

  const copy = () => {
    void navigator.clipboard?.writeText(raw).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  // Extract structured human-readable fields from payload
  const titleText =
    kind === "finding"
      ? asNonEmptyString(parsed?.name) ?? asNonEmptyString(parsed?.title)
      : null;
  const mainText =
    asNonEmptyString(parsed?.summary) ??
    asNonEmptyString(parsed?.text) ??
    asNonEmptyString(parsed?.description) ??
    asNonEmptyString(parsed?.body) ??
    (node && !parsed ? asNonEmptyString(node.payload) : null);
  const rationaleText = asNonEmptyString(parsed?.rationale) ?? asNonEmptyString(parsed?.why) ?? asNonEmptyString(parsed?.reason);
  const confidence = asNonEmptyString(parsed?.confidence);
  const provenance = asNonEmptyString(parsed?.provenance);
  const sourceKind = asNonEmptyString(parsed?.source);
  const severity = asNonEmptyString(parsed?.severity);
  const vulnClass = asNonEmptyString(parsed?.vulnclass);

  let evidenceText: string | null = null;
  let evidenceMeta: Array<{ k: string; v: string }> = [];
  if (parsed?.evidence !== undefined && parsed?.evidence !== null) {
    if (typeof parsed.evidence === "string") {
      evidenceText = parsed.evidence.trim() || null;
    } else if (typeof parsed.evidence === "object" && !Array.isArray(parsed.evidence)) {
      const ev = parsed.evidence as Record<string, unknown>;
      evidenceText =
        asNonEmptyString(ev.poc) ??
        asNonEmptyString(ev.summary) ??
        asNonEmptyString(ev.detail) ??
        null;
      evidenceMeta = Object.entries(ev)
        .filter(([k, v]) => k !== "poc" && k !== "summary" && k !== "detail" && v !== null && v !== undefined && String(v).trim() !== "")
        .map(([k, v]) => ({
          k,
          v: typeof v === "string" ? v : JSON.stringify(v),
        }));
    }
  }

  const summaryHeading =
    kind === "intent"
      ? t("Objective")
      : kind === "fact"
        ? t("Conclusion")
        : kind === "finding"
          ? t("Finding summary")
          : kind === "goal"
            ? t("Target goal")
            : kind === "digest"
              ? t("Digest conclusions")
              : t("Description");

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-start gap-2.5 pr-8">
                <span className={cn("mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SheetTitle className="leading-tight">{label}</SheetTitle>
                    <span className="text-muted-foreground font-mono text-xs">#{node.id}</span>
                    {node.type === "goal" || node.type === "intent" ? (
                      <StatusBadge domain={node.type === "goal" ? "goal" : "intent"} value={node.state} dot className="px-1.5 py-0 text-[10px]" />
                    ) : node.state ? (
                      <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                        {node.state}
                      </Badge>
                    ) : null}
                    {severity && (
                      <span
                        className={cn(
                          "rounded-md border px-1.5 py-0 text-[10px] font-semibold uppercase",
                          severity.toLowerCase() === "critical" || severity.toLowerCase() === "high"
                            ? toneClasses.red
                            : severity.toLowerCase() === "medium"
                              ? toneClasses.amber
                              : toneClasses.slate,
                        )}
                      >
                        {severity}
                      </span>
                    )}
                    {node.priority > 0 && (node.type === "goal" || node.type === "intent") && (
                      <span className={cn("rounded-md px-1.5 py-0 text-[10px] font-semibold tabular-nums", toneClasses[prioTone(node.priority)])}>
                        P{node.priority}
                      </span>
                    )}
                  </div>
                  <div className="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
                    <span className="font-mono">{node.origin}</span>
                    <span>·</span>
                    <span>{new Date(node.ts).toLocaleString(intlLocale)}</span>
                    {vulnClass && (
                      <>
                        <span>·</span>
                        <span className="font-mono">{vulnClass}</span>
                      </>
                    )}
                  </div>
                </div>
                {node.inherited && node.source_task_id && (
                  <Badge variant="outline" className="ml-auto shrink-0">
                    {t("Source task #{id} · read-only", { id: node.source_task_id })}
                  </Badge>
                )}
              </div>
            </SheetHeader>

            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                {/* 1. Primary Human-Readable Content */}
                {(titleText || mainText || rationaleText) && (
                  <section className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-muted-foreground text-xs font-medium">{summaryHeading}</h4>
                      <div className="flex flex-wrap items-center gap-1">
                        {provenance && (
                          <span
                            className={cn(
                              "inline-flex items-center gap-1 rounded-md border px-1.5 py-0 text-[10px] font-medium",
                              provenance === "verified_activity" ? toneClasses.green : toneClasses.amber,
                            )}
                          >
                            <span
                              className={cn(
                                "size-1.5 rounded-full",
                                provenance === "verified_activity" ? toneDot.green : toneDot.amber,
                              )}
                            />
                            {provenance === "verified_activity" ? t("Verified by tool output") : provenance}
                          </span>
                        )}
                        {confidence && (
                          <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                            {confidence}
                          </Badge>
                        )}
                        {sourceKind && (
                          <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[10px]">
                            {sourceKind}
                          </Badge>
                        )}
                      </div>
                    </div>
                    {titleText && (
                      <p className="text-foreground text-sm font-semibold leading-snug break-words">{titleText}</p>
                    )}
                    {mainText && (
                      <div className="rounded-lg border bg-muted/30 p-3 text-sm leading-relaxed text-foreground break-words whitespace-pre-wrap">
                        {mainText}
                      </div>
                    )}
                    {rationaleText && (
                      <div className="rounded-md border border-dashed px-3 py-2 text-xs leading-relaxed text-muted-foreground break-words">
                        <span className="font-medium text-foreground">{t("Why")}: </span>
                        {rationaleText}
                      </div>
                    )}
                  </section>
                )}

                {/* 2. Evidence / Proof + Source Activity Output (Fact & Finding) */}
                {(evidenceText || evidenceMeta.length > 0 || provenanceActId) && (
                  <section className="flex flex-col gap-2 border-t pt-3">
                    <h4 className="text-muted-foreground text-xs font-medium">{t("Evidence & proof")}</h4>
                    {evidenceText && (
                      <div className="rounded-lg border bg-card p-3 text-xs leading-relaxed text-foreground break-words whitespace-pre-wrap">
                        {evidenceText}
                      </div>
                    )}
                    {evidenceMeta.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {evidenceMeta.map((m) => (
                          <span key={m.k} className="rounded-md bg-muted/60 px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                            {m.k}: <strong className="font-medium text-foreground">{m.v}</strong>
                          </span>
                        ))}
                      </div>
                    )}
                    {provenanceActId && (
                      <div className="rounded-lg border bg-muted/25">
                        <button
                          type="button"
                          onClick={() => setProvExpanded((v) => !v)}
                          className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs font-medium text-foreground hover:bg-accent/50"
                        >
                          <span className="inline-flex items-center gap-1.5">
                            <TerminalIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                            {t("Source tool output (Activity #{id})", { id: provenanceActId })}
                          </span>
                          {provLoading ? (
                            <Loader2Icon className="size-3.5 animate-spin text-muted-foreground" />
                          ) : provExpanded ? (
                            <ChevronDownIcon className="size-3.5 text-muted-foreground" />
                          ) : (
                            <ChevronRightIcon className="size-3.5 text-muted-foreground" />
                          )}
                        </button>
                        {(provExpanded || (provDetail && provDetail.length <= 420)) && provDetail && (
                          <pre className="max-h-56 overflow-auto border-t bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed text-foreground break-all whitespace-pre-wrap">
                            {provDetail}
                          </pre>
                        )}
                      </div>
                    )}
                  </section>
                )}

                {/* 3. Agent Execution Trace (for Intent nodes — shows exact Thinking -> Tool -> Output steps!) */}
                {node.type === "intent" && taskId && (
                  <section className="flex flex-col gap-2 border-t pt-3">
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="text-muted-foreground text-xs font-medium">
                        {t("Agent execution trace ({count})", { count: activities.length })}
                      </h4>
                      {actsLoading && <Loader2Icon className="size-3.5 animate-spin text-muted-foreground" />}
                    </div>
                    {!actsLoading && activities.length === 0 ? (
                      <p className="text-muted-foreground text-xs">
                        {t("No recorded execution steps for this intent yet.")}
                      </p>
                    ) : (
                      <div className="flex flex-col gap-1.5">
                        {activities.map((act) => {
                          const am = activityMeta(act);
                          const AIcon = am.icon;
                          const open = Boolean(expandedAct[act.seq]);
                          const det = actDetails[act.seq];
                          const detLoading = Boolean(actDetailLoading[act.seq]);
                          return (
                            <div key={act.seq} className="overflow-hidden rounded-lg border bg-card">
                              <button
                                type="button"
                                onClick={() => toggleActivityDetail(act.seq)}
                                className="flex w-full items-start gap-2 px-2.5 py-2 text-left transition-colors hover:bg-accent/50"
                              >
                                <span className={cn("mt-0.5 inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0 text-[10px] font-medium", am.badgeClass)}>
                                  <AIcon className="size-2.5" />
                                  {am.label}
                                </span>
                                <span className="min-w-0 flex-1 text-xs leading-snug text-foreground break-words">
                                  {act.summary || t("(no summary)")}
                                </span>
                                <span className="text-muted-foreground mt-0.5 shrink-0 font-mono text-[10px]">
                                  #{act.seq}
                                </span>
                                {open ? (
                                  <ChevronDownIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                                ) : (
                                  <ChevronRightIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                                )}
                              </button>
                              {open && (
                                <div className="border-t bg-muted/35 p-2.5">
                                  {detLoading ? (
                                    <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                                      <Loader2Icon className="size-3 animate-spin" />
                                      {t("Loading output…")}
                                    </div>
                                  ) : det ? (
                                    <pre className="max-h-64 overflow-auto font-mono text-[11px] leading-relaxed text-foreground break-all whitespace-pre-wrap">
                                      {det}
                                    </pre>
                                  ) : (
                                    <span className="text-[11px] text-muted-foreground">
                                      {t("No additional detail recorded for this step.")}
                                    </span>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                )}

                {/* 4. Causal Flow: Upstream inputs -> This node -> Downstream outputs */}
                {(upstream.length > 0 || downstream.length > 0) && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    {upstream.length > 0 && (
                      <div>
                        <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                          {t("Triggered / derived from ({count})", { count: upstream.length })}
                        </h4>
                        <div className="flex flex-col gap-1.5">
                          {upstream.map(({ rel, peer }) => {
                            const pk = viewKind(peer);
                            const pm = typeMeta[pk] ?? typeMeta.intent;
                            const PIcon = pm.icon;
                            return (
                              <button
                                key={`up-${rel}-${peer.id}`}
                                type="button"
                                onClick={() => onSelect(peer)}
                                className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                              >
                                <ArrowLeftIcon className="mt-1 size-3 shrink-0 text-muted-foreground" />
                                <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded", pm.iconBg)}>
                                  <PIcon className="size-3 text-white" />
                                </span>
                                <span className="min-w-0 flex-1">
                                  <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                    {nodeSummary(peer) || kindLabel(pk, domain)}
                                  </span>
                                  <span className="text-muted-foreground mt-0.5 flex items-center gap-1.5 font-mono text-[10px]">
                                    <span>{kindLabel(pk, domain)} #{peer.id}</span>
                                    <span>·</span>
                                    <span>{relLabel[rel] ?? rel}</span>
                                  </span>
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                    {downstream.length > 0 && (
                      <div>
                        <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                          {t("Outputs & next steps ({count})", { count: downstream.length })}
                        </h4>
                        <div className="flex flex-col gap-1.5">
                          {downstream.map(({ rel, peer }) => {
                            const pk = viewKind(peer);
                            const pm = typeMeta[pk] ?? typeMeta.intent;
                            const PIcon = pm.icon;
                            return (
                              <button
                                key={`dn-${rel}-${peer.id}`}
                                type="button"
                                onClick={() => onSelect(peer)}
                                className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                              >
                                <ArrowRightIcon className="mt-1 size-3 shrink-0 text-muted-foreground" />
                                <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded", pm.iconBg)}>
                                  <PIcon className="size-3 text-white" />
                                </span>
                                <span className="min-w-0 flex-1">
                                  <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                    {nodeSummary(peer) || kindLabel(pk, domain)}
                                  </span>
                                  <span className="text-muted-foreground mt-0.5 flex items-center gap-1.5 font-mono text-[10px]">
                                    <span>{kindLabel(pk, domain)} #{peer.id}</span>
                                    <span>·</span>
                                    <span>{relLabel[rel] ?? rel}</span>
                                  </span>
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </section>
                )}

                {/* 5. Binary References (deep links to Binary Topology / IDE) */}
                {binaryRefs.length > 0 && (
                  <section className="border-t pt-3">
                    <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                      {t("Binary references ({count})", { count: binaryRefs.length })}
                    </h4>
                    <div className="flex flex-col gap-1.5">
                      {binaryRefs.map((ref) => (
                        <div
                          key={ref.key}
                          className="flex items-center justify-between gap-2 rounded-md border bg-muted/30 px-2.5 py-1.5 text-xs"
                        >
                          <code className="min-w-0 flex-1 truncate font-mono text-foreground">{ref.label}</code>
                          <div className="flex shrink-0 items-center gap-1">
                            {onJumpToTopology && ref.va && (
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-6 px-1.5 text-[11px]"
                                title={t("Focus 2-hop neighborhood in Binary topology")}
                                onClick={() => {
                                  onOpenChange(false);
                                  onJumpToTopology(ref.va!);
                                }}
                              >
                                <CrosshairIcon className="size-3" />
                                {t("Topology")}
                              </Button>
                            )}
                            {onJumpToCode && (
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-6 px-1.5 text-[11px]"
                                title={t("Open in Functions & annotations IDE")}
                                onClick={() => {
                                  onOpenChange(false);
                                  onJumpToCode({ va: ref.va, name: ref.name });
                                }}
                              >
                                <Code2Icon className="size-3" />
                                {t("IDE")}
                              </Button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </section>
                )}

                {/* 6. Digest Members */}
                {node.type === "digest" && (
                  <section className="border-t pt-3">
                    <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                      {t("Compressed nodes ({count})", { count: memberIds.length })}
                    </h4>
                    <div className="flex flex-col gap-1.5">
                      {members.map((m) => {
                        const mMeta = typeMeta[viewKind(m)] ?? typeMeta.intent;
                        const MIcon = mMeta.icon;
                        return (
                          <button
                            key={m.id}
                            type="button"
                            onClick={() => onSelect(m)}
                            className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                          >
                            <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded", mMeta.iconBg)}>
                              <MIcon className="size-3 text-white" />
                            </span>
                            <span className="min-w-0 flex-1">
                              <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                {nodeSummary(m) || mMeta.label}
                              </span>
                              <span className="text-muted-foreground block font-mono text-[10px]">
                                {mMeta.label} · #{m.id}
                              </span>
                            </span>
                          </button>
                        );
                      })}
                      {members.length < memberIds.length && (
                        <span className="text-muted-foreground text-[10px]">
                          {t("{count} more member nodes not loaded with the current graph", {
                            count: memberIds.length - members.length,
                          })}
                        </span>
                      )}
                    </div>
                  </section>
                )}

                {/* 7. Prettified Raw JSON (parsed payload — zero double-escaped strings, collapsed by default) */}
                <section className="border-t pt-3">
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => setRawOpen((v) => !v)}
                      className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1 text-xs font-medium transition-colors"
                    >
                      {rawOpen ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                      {t("Raw JSON")}
                    </button>
                    <button type="button" onClick={copy} className="text-muted-foreground hover:text-foreground text-xs transition-colors">
                      {copied ? t("Copied") : t("Copy")}
                    </button>
                  </div>
                  {rawOpen && (
                    <pre className="bg-muted/50 text-foreground mt-2 max-w-full overflow-auto rounded-md border p-3 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap">
                      {raw}
                    </pre>
                  )}
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ExplorationGraphInner renders the given nodes/edges as a React Flow canvas.
// Positions are auto-laid-out and preserved across prop updates (so a polling
// caller's graph doesn't jump); click a node to open its detail drawer.
function ExplorationGraphInner({
  nodes,
  edges,
  taskId,
  domain,
  emptyHint = t("No exploration data"),
  onJumpToTopology,
  onJumpToCode,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  taskId?: string;
  domain?: string;
  emptyHint?: string;
  onJumpToTopology?: (va: string) => void;
  onJumpToCode?: (target: { va?: string; name?: string }) => void;
}) {
  const rf = useReactFlow();
  const rfRef = React.useRef(rf);
  rfRef.current = rf;
  const wrapRef = React.useRef<HTMLDivElement>(null);
  useTrackpadPinchZoom(wrapRef, rfRef, { minZoom: 0.1, maxZoom: 2.5 });

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<ExploreRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [selected, setSelected] = React.useState<TaskNode | null>(null);
  // Full node index (incl. folded members) so the digest drawer can resolve
  // covered members even though they are not rendered on the canvas.
  const nodesById = React.useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  // Collapsed view: folded members removed, their edges rewired onto the digest.
  const { viewNodes, viewEdges } = React.useMemo(() => collapseDigestGraph(nodes, edges), [nodes, edges]);
  const isEmpty = viewNodes.length === 0;

  React.useEffect(() => {
    setSelected((cur) => (cur ? (nodesById.get(cur.id) ?? cur) : cur));
    const liveTargets = new Set(
      viewNodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").map((n) => n.id),
    );
    const layout = computeLayout(viewNodes, viewEdges);
    const outFactCounts = new Map<string, number>();
    const outFindingCounts = new Map<string, number>();
    for (const e of edges) {
      const dst = nodesById.get(e.dst);
      if (!dst) continue;
      if (dst.type === "fact" && dst.state !== "origin") {
        outFactCounts.set(e.src, (outFactCounts.get(e.src) ?? 0) + 1);
      } else if (dst.type === "finding") {
        outFindingCounts.set(e.src, (outFindingCounts.get(e.src) ?? 0) + 1);
      }
    }
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return viewNodes.map((n) => ({
        id: n.id,
        type: "explore" as const,
        position: prevPos.get(n.id) ?? layout.get(n.id) ?? { x: 0, y: 0 },
        data: {
          node: n,
          domain,
          outFacts: outFactCounts.get(n.id) ?? 0,
          outFindings: outFindingCounts.get(n.id) ?? 0,
        },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
      }));
    });
    setRfEdges(
      viewEdges.map((e, i) => {
        const color = relColor[e.rel] ?? "#94a3b8";
        const animated = liveTargets.has(e.dst);
        return {
          id: `e${i}-${e.src}-${e.dst}`,
          source: e.src,
          target: e.dst,
          label: relLabel[e.rel] ?? e.rel,
          type: "default",
          animated,
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color },
          style: { stroke: color, strokeWidth: 2, strokeOpacity: animated ? 0.9 : 0.55 },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        } satisfies RFEdge;
      }),
    );
  }, [viewNodes, viewEdges, edges, nodesById, domain, setRfNodes, setRfEdges]);

  return (
    <div ref={wrapRef} className="h-full w-full">
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => setSelected(node.data.node)}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        onlyRenderVisibleElements
        panOnScroll
        panOnScrollMode={PanOnScrollMode.Free}
        panOnScrollSpeed={1.15}
        zoomOnPinch
        zoomOnScroll={false}
        zoomOnDoubleClick={false}
        minZoom={0.1}
        maxZoom={2.5}
        className="!bg-[#f0f2f7] dark:!bg-neutral-950"
      >
        <Background variant={BackgroundVariant.Dots} gap={16} size={1} className="text-neutral-400/50 dark:text-neutral-700/60" />
        <Controls showInteractive={false} className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground" />
        <MiniMap
          pannable
          zoomable
          className="!bg-card !rounded-lg !border !shadow-sm"
          maskColor="rgb(148 163 184 / 0.18)"
          nodeColor={(node) => {
            const data = node.data as ExploreNodeData | undefined;
            const k = data?.node ? viewKind(data.node) : "intent";
            return typeMeta[k]?.hex ?? "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={4}
        />
        <Panel position="top-left">
          <div className="bg-card/95 flex flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
            {isEmpty && <span className="text-muted-foreground">{emptyHint}</span>}
            <div className="flex flex-wrap gap-x-3 gap-y-1.5">
              {(["begin", "goal", "intent", "fact", "finding", "hint", "digest"] as ExploreKind[]).map((k) => {
                const m = typeMeta[k];
                const Icon = m.icon;
                return (
                  <span key={k} className="text-foreground inline-flex items-center gap-1.5">
                    <span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}>
                      <Icon className="size-2.5 text-white" />
                    </span>
                    {kindLabel(k, domain)}
                  </span>
                );
              })}
            </div>
            <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
              {Object.entries(relLabel).map(([k, v]) => (
                <span key={k} className="inline-flex items-center gap-1.5">
                  <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: relColor[k] }} />
                  {v}
                </span>
              ))}
            </div>
          </div>
        </Panel>
      </ReactFlow>
      <NodeDetailSheet
        node={selected}
        taskId={taskId}
        domain={domain}
        nodesById={nodesById}
        edges={edges}
        onSelect={setSelected}
        onOpenChange={(o) => !o && setSelected(null)}
        onJumpToTopology={onJumpToTopology}
        onJumpToCode={onJumpToCode}
      />
    </div>
  );
}

// ExplorationGraph is the shared exploration graph / attack-path graph canvas — used by the task graph
// tab (full graph, polled) and the finding lineage view (origin→finding subgraph).
export function ExplorationGraph({
  nodes,
  edges,
  taskId,
  domain,
  className,
  emptyHint,
  onJumpToTopology,
  onJumpToCode,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  taskId?: string;
  domain?: string;
  className?: string;
  emptyHint?: string;
  onJumpToTopology?: (va: string) => void;
  onJumpToCode?: (target: { va?: string; name?: string }) => void;
}) {
  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <ExplorationGraphInner
          nodes={nodes}
          edges={edges}
          taskId={taskId}
          domain={domain}
          emptyHint={emptyHint}
          onJumpToTopology={onJumpToTopology}
          onJumpToCode={onJumpToCode}
        />
      </ReactFlowProvider>
    </div>
  );
}
