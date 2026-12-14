"use client";
"use no memo";

import * as React from "react";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  type EdgeProps,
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
  Binary,
  BoxesIcon,
  Bug,
  CheckIcon,
  ChevronRightIcon,
  Code2Icon,
  Compass,
  Eye,
  EyeOff,
  FilterIcon,
  GitForkIcon,
  LayoutGridIcon,
  Layers,
  MessageSquarePlusIcon,
  PlugZap,
  Quote,
  RefreshCwIcon,
  Rows3Icon,
  SearchIcon,
  SparklesIcon,
  WorkflowIcon,
  XIcon,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { NAV_PRIORITY_SUBTAB, useAppNavHandler } from "@/lib/app-nav-history";
import { setVisibleInterval } from "@/lib/polling";
import {
  classifyDisasmSymbol,
  DISASM_COLOR_META,
  DISASM_LEGEND_ORDER,
  type DisasmSymbolKind,
} from "@/lib/re-symbol-colors";
import { toneClasses } from "@/lib/status";
import { useTrackpadPinchZoom } from "@/lib/use-trackpad-graph-zoom";
import type {
  REArtifact,
  REBinaryTopology,
  REFlowGraph,
  REFlowProvenanceSummary,
  REFlowStage,
  RETopologyEdge,
  RETopologyNode,
  RETopologyRefItem,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  FLOW_ARROW_MARKERS,
  FLOW_STAGE_META,
  FlowHoverContext,
  type FlowHoverContextValue,
  type FlowLayoutMode,
  FlowLegendBar,
  FlowPhaseLaneNode,
  type FlowPhaseLaneRFNode,
  FlowStageInspectorContent,
  FlowStageNode,
  type FlowStageNodeData,
  type FlowStageRFNode,
  FlowTransitionEdge,
  type FlowTransitionEdgeData,
  layoutExecutionFlowDAG,
  resolveFlowStageArtifactId,
  resolveFlowStageKind,
} from "./re-execution-flow";

// ---------------------------------------------------------------------------
// Types & Authentic Disassembler Metadata (IDA Pro / Binja / Ghidra 4-Type)
// ---------------------------------------------------------------------------
type TopoViewMode = "flow" | "architecture" | "callchain";
type VisualKind = DisasmSymbolKind;

const VISUAL_META = DISASM_COLOR_META;

const EDGE_LABEL: Record<string, string> = {
  unpacks: t("unpacks"),
  calls: t("calls"),
  callback: t("hook / cb"),
  calls_api: t("imports"),
  resolves_api: t("resolves"),
  refs_string: t("refs"),
  refs_data: t("data"),
};

const PRIMARY_ENTRY_NAME_RE =
  /^(?:_?start|_?entry|main|wmain|WinMain|wWinMain|DllMain|DriverEntry|JNI_OnLoad|Main|main_main)$/i;
const RAW_AUTO_SUB_RE = /^(?:j_)?(?:sub_|fcn_|func_|loc_|\$f\d+)[0-9a-fA-F]*$/i;

function fmtHex(v?: number): string {
  if (v === undefined || v === null) return "";
  return `0x${v.toString(16)}`;
}

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return "";
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function isRawSubName(label?: string): boolean {
  const s = (label || "").trim();
  if (!s) return true;
  return RAW_AUTO_SUB_RE.test(s);
}

/**
 * Strips generic auto-generated placeholder summaries (e.g. "Application Logic @ VA 0x401000 (32 B)")
 * so cards only spend vertical space displaying REAL reverse-engineering findings & analyst notes.
 */
function cleanDisplaySummary(raw?: string): string {
  const s = (raw || "").trim();
  if (!s) return "";
  if (/@\s*VA\s*0x[0-9a-fA-F]+/i.test(s) && s.length < 96) return "";
  if (/^Dynamic external API \/ PLT import\b/i.test(s)) return "";
  if (/—\s*provenance:\s*/i.test(s)) return "";
  return s;
}

function isCoreAnalyzedNode(n: RETopologyNode): boolean {
  if (n.kind !== "function" && n.kind !== "entry") return false;
  if (n.annotated || (n.finding_count ?? 0) > 0) return true;
  // Verified renamed symbol (excluding unannotated raw `sub_*` accidentally tagged by a broad intent note)
  if (n.analysis_state === "verified" && !isRawSubName(n.label)) return true;
  // Explicit human/AI semantic role on a renamed user function
  if (
    n.origin_class === "user" &&
    !isRawSubName(n.label) &&
    Boolean(n.role) &&
    n.role !== "Application Logic" &&
    n.role !== "Runtime / OS API" &&
    n.role !== "Entry / Bootstrap"
  ) {
    return true;
  }
  return false;
}

function resolveVisualKind(n: RETopologyNode, shortName?: string): VisualKind {
  return classifyDisasmSymbol({
    kind: n.kind,
    origin_class: n.origin_class,
    library_owner: n.library_owner,
    name: n.label,
    shortName,
    role: n.role,
    resolved_apis: n.resolved_apis,
  });
}

function resolveClusterVisualKind(c: ModuleCluster): VisualKind {
  if (
    c.id.endsWith(":sub:entry") ||
    c.id === "sub:entry" ||
    c.allNodes.some((n) => n.kind === "entry") ||
    c.methods.some((m) => resolveVisualKind(m.node, m.shortName) === "entry")
  ) {
    return "entry";
  }
  if (c.allNodes.every((n) => n.origin_class === "dynamic_api" || n.kind === "api")) {
    return "dynamic_api";
  }
  if (c.allNodes.every((n) => n.origin_class === "native_lib")) {
    return "native_lib";
  }
  if (c.classNode) {
    return resolveVisualKind(c.classNode, c.title);
  }
  let libCount = 0;
  let apiCount = 0;
  let strCount = 0;
  for (const m of c.methods) {
    const k = resolveVisualKind(m.node, m.shortName);
    if (k === "native_lib") libCount++;
    else if (k === "dynamic_api") apiCount++;
    else if (k === "string") strCount++;
  }
  const n = Math.max(1, c.methods.length);
  if (strCount === n) return "string";
  if (apiCount > n / 2) return "dynamic_api";
  if (libCount > n / 2) return "native_lib";
  return "user";
}

// ---------------------------------------------------------------------------
// Smart Symbol Name Parser & Module / Subsystem Grouping
// ---------------------------------------------------------------------------
interface ParsedSymbol {
  shortName: string;
  moduleKey: string;
  moduleTitle: string;
  namespace: string;
  isClassRoot: boolean;
  isManagedClass: boolean;
}

function parseSymbolIdentity(
  n: RETopologyNode,
  knownClassPrefixes: Set<string>,
  scopePrefix: string,
  focusAnalyzedActive: boolean,
): ParsedSymbol {
  const raw = (n.label || "").trim();

  // 1. C++ / Rust scoped names (`ns::Class::method`)
  if (raw.includes("::")) {
    const parts = raw.split("::").filter(Boolean);
    if (parts.length >= 2) {
      const shortName = parts[parts.length - 1];
      const mod = parts[parts.length - 2];
      const ns = parts.slice(0, -2).join("::");
      return {
        shortName,
        moduleKey: `${scopePrefix}scope:${parts.slice(0, -1).join("::")}`,
        moduleTitle: mod,
        namespace: ns || n.library_owner || "C++ / Rust",
        isClassRoot: false,
        isManagedClass: true,
      };
    }
  }

  // 2. Managed Java / Kotlin / .NET / Go dotted names
  if (
    raw.includes(".") &&
    !raw.endsWith(".apk") &&
    !raw.endsWith(".dex") &&
    !raw.endsWith(".dll") &&
    !raw.endsWith(".exe") &&
    !raw.endsWith(".so")
  ) {
    const parts = raw.split(".").filter(Boolean);
    const last = parts[parts.length - 1];

    if (last === "xml" || raw.toLowerCase().endsWith("androidmanifest.xml")) {
      return {
        shortName: raw,
        moduleKey: `${scopePrefix}mod:manifest_resources`,
        moduleTitle: "Manifest & Resources",
        namespace: "APK Container",
        isClassRoot: false,
        isManagedClass: true,
      };
    }

    if (knownClassPrefixes.has(raw.toLowerCase())) {
      const ns = parts.slice(0, -1).join(".");
      return {
        shortName: last,
        moduleKey: `${scopePrefix}cls:${raw.toLowerCase()}`,
        moduleTitle: last,
        namespace: ns,
        isClassRoot: true,
        isManagedClass: true,
      };
    }

    if (parts.length >= 2) {
      const prev = parts[parts.length - 2];
      const isLastClassLike =
        /^[A-Z][A-Za-z0-9_$]*$/.test(last) && !/^[A-Z][A-Za-z0-9_$]*$/.test(prev);

      if (isLastClassLike) {
        const ns = parts.slice(0, -1).join(".");
        return {
          shortName: last,
          moduleKey: `${scopePrefix}cls:${raw.toLowerCase()}`,
          moduleTitle: last,
          namespace: ns,
          isClassRoot: true,
          isManagedClass: true,
        };
      }

      const fullCls = parts.slice(0, -1).join(".");
      const ns = parts.slice(0, -2).join(".");
      return {
        shortName: last,
        moduleKey: `${scopePrefix}cls:${fullCls.toLowerCase()}`,
        moduleTitle: prev,
        namespace: ns || (parts[0] === "defpackage" ? "defpackage" : ""),
        isClassRoot: false,
        isManagedClass: true,
      };
    }
  }

  // 3. Native / WASM binary symbols (ELF / PE / Mach-O / WASM)
  if (n.kind === "entry") {
    if (focusAnalyzedActive && n.annotated) {
      return {
        shortName: raw || fmtHex(n.va),
        moduleKey: `${scopePrefix}fn:${n.key}`,
        moduleTitle: raw || fmtHex(n.va),
        namespace: n.section || "Native Entry",
        isClassRoot: false,
        isManagedClass: false,
      };
    }
    return {
      shortName: raw || fmtHex(n.va),
      moduleKey: `${scopePrefix}sub:entry`,
      moduleTitle: "Entry & Initialization",
      namespace: n.section || "Native Entry",
      isClassRoot: false,
      isManagedClass: false,
    };
  }
  if (n.origin_class === "native_lib" && n.library_owner) {
    return {
      shortName: raw || fmtHex(n.va),
      moduleKey: `${scopePrefix}lib:${n.library_owner.toLowerCase()}`,
      moduleTitle: n.library_owner,
      namespace: "Linked Library",
      isClassRoot: false,
      isManagedClass: false,
    };
  }

  const role = (n.role || "").trim();
  if (role && role !== "Application Logic" && role !== "Runtime / OS API") {
    const cleanRole = role.length > 36 ? `${role.slice(0, 34)}…` : role;
    return {
      shortName: raw || fmtHex(n.va),
      moduleKey: `${scopePrefix}role:${cleanRole.toLowerCase()}`,
      moduleTitle: cleanRole,
      namespace: n.section || "Binary Subsystem",
      isClassRoot: false,
      isManagedClass: false,
    };
  }

  // CRITICAL: Never swallow a verified/annotated function (like `taylor_sin_term`) into a generic `.text` dumpster!
  if (focusAnalyzedActive || isCoreAnalyzedNode(n)) {
    return {
      shortName: raw || fmtHex(n.va),
      moduleKey: `${scopePrefix}fn:${n.key}`,
      moduleTitle: raw || fmtHex(n.va),
      namespace: n.section || ".text",
      isClassRoot: false,
      isManagedClass: false,
    };
  }

  return {
    shortName: raw || fmtHex(n.va),
    moduleKey: `${scopePrefix}sec:${(n.section || "core").toLowerCase()}`,
    moduleTitle: n.section ? `Unanalyzed (${n.section})` : "Unanalyzed Functions",
    namespace: "Helper Functions",
    isClassRoot: false,
    isManagedClass: false,
  };
}

function functionPriorityScore(n: RETopologyNode): number {
  let s = 0;
  if (n.kind === "entry") s += 1000;
  if ((n.finding_count ?? 0) > 0) s += 800 + (n.finding_count ?? 0) * 50;
  if (n.annotated) s += 350;
  if (n.analysis_state === "verified") s += 200;
  if (n.analysis_state === "active") s += 150;
  if (!isRawSubName(n.label)) s += 120;
  if (n.resolved_apis && n.resolved_apis.length > 0) s += 100;
  if (n.role && n.role !== "Application Logic" && n.role !== "Runtime / OS API") s += 80;
  s += Math.min(80, ((n.in_degree ?? 0) + (n.out_degree ?? 0)) * 12);
  s += Math.min(40, Math.floor((n.size ?? 0) / 128));
  return s;
}

// ---------------------------------------------------------------------------
// Module / Key Function Cluster Structure & Sugiyama Orthogonal DAG Layout
// ---------------------------------------------------------------------------
interface ModuleCluster {
  id: string;
  title: string;
  namespace: string;
  artifactId?: number;
  artifactName?: string;
  visualKind: VisualKind;
  isManagedClass: boolean;
  classNode?: RETopologyNode;
  methods: { node: RETopologyNode; shortName: string }[];
  allNodes: RETopologyNode[];
  verifiedCount: number;
  findingCount: number;
  internalCalls: number;
  hiddenHelperCount: number;
  apis: string[];
  resolvedApis: string[];
  strings: string[];
  topRole: string;
  summary: string;
  score: number;
}

type BundledEdgeKind = "calls" | "callback" | "unpacks" | "surface";

interface BundledEdge {
  id: string;
  src: string;
  dst: string;
  count: number;
  analyzed: boolean;
  kind: BundledEdgeKind;
}

interface TopoPortSpec {
  id: string;
  pct: number;
}

interface RoutedTopoEdge {
  edge: BundledEdge;
  sourceHandle: string;
  targetHandle: string;
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
}

function isSingleKeyFunctionCard(c: ModuleCluster): boolean {
  return c.methods.length === 1 && !c.isManagedClass;
}

function buildModuleClusters(
  nodes: RETopologyNode[],
  edges: RETopologyEdge[],
  opts: {
    query: string;
    includeUnanalyzed: boolean;
    includeNativeLibs: boolean;
    showExternalSurface: boolean;
    artifactNameById: Map<number, string>;
  },
): {
  clusters: ModuleCluster[];
  bundledEdges: BundledEdge[];
  surfaceApiNode?: { id: string; items: RETopologyNode[] };
  surfaceStrNode?: { id: string; items: RETopologyNode[] };
  nodeToCluster: Map<string, string>;
  parsedMap: Map<string, ParsedSymbol>;
  totalFnNodes: number;
  analyzedFnCount: number;
  hiddenHelperNodes: number;
  focusAnalyzedActive: boolean;
  isMultiArtifact: boolean;
} {
  const allFnNodes = nodes.filter((n) => n.kind === "function" || n.kind === "entry");
  const totalFnNodes = allFnNodes.length;

  // Determine how many real analyzed/annotated functions exist across this graph
  const coreAnalyzedSet = new Set<string>();
  for (const n of allFnNodes) {
    if (isCoreAnalyzedNode(n)) coreAnalyzedSet.add(n.key);
  }
  const analyzedFnCount = coreAnalyzedSet.size;

  // Focus key flow is opt-in and needs enough analyzed functions to be useful.
  const focusAnalyzedActive = !opts.includeUnanalyzed && analyzedFnCount >= 3;

  // Build quick adjacency to recognize entrypoints connected directly to analyzed functions
  const connectedToCore = new Set<string>();
  for (const e of edges) {
    if (e.kind === "calls_api" || e.kind === "refs_string" || e.kind === "entry") continue;
    if (coreAnalyzedSet.has(e.src)) connectedToCore.add(e.dst);
    if (coreAnalyzedSet.has(e.dst)) connectedToCore.add(e.src);
  }

  // Count unannotated entry exports (guards against .NET apphost / DLLs with 30 boilerplate exports like ThreatInvaders!)
  const unannotatedEntries = allFnNodes.filter((n) => n.kind === "entry" && !coreAnalyzedSet.has(n.key));
  const manyBoilerplateEntries = unannotatedEntries.length > 4;

  const keptFnSet = new Set<string>();
  const fnNodes = allFnNodes.filter((n) => {
    if (focusAnalyzedActive) {
      if (coreAnalyzedSet.has(n.key)) {
        keptFnSet.add(n.key);
        return true;
      }
      if (n.kind === "entry") {
        // Keep primary entrypoints (main, _start, WinMain, DllMain) or entries linked directly to analyzed logic
        if (PRIMARY_ENTRY_NAME_RE.test(n.label.trim()) || connectedToCore.has(n.key) || !manyBoilerplateEntries) {
          keptFnSet.add(n.key);
          return true;
        }
        return false;
      }
      return false;
    }

    // The default map includes helpers. Linked libraries have their own layer.
    if (!opts.includeNativeLibs && n.origin_class === "native_lib" && n.kind !== "entry") return false;
    keptFnSet.add(n.key);
    return true;
  });

  const hiddenHelperNodes = Math.max(0, totalFnNodes - fnNodes.length);

  // Detect whether multiple distinct binary artifacts have functions in this view (unified All Stages mode)
  const artifactIdsPresent = new Set<number>();
  for (const n of fnNodes) {
    if (n.artifact_id) artifactIdsPresent.add(n.artifact_id);
  }
  const isMultiArtifact = artifactIdsPresent.size > 1;

  // Count hidden unanalyzed callees per kept node so each card shows "+N callees" honestly
  const hiddenCalleesByNode = new Map<string, Set<string>>();
  const allFnKeySet = new Set(allFnNodes.map((n) => n.key));
  for (const e of edges) {
    if (e.kind === "calls_api" || e.kind === "refs_string" || e.kind === "entry") continue;
    if (keptFnSet.has(e.src) && allFnKeySet.has(e.dst) && !keptFnSet.has(e.dst)) {
      let s = hiddenCalleesByNode.get(e.src);
      if (!s) {
        s = new Set();
        hiddenCalleesByNode.set(e.src, s);
      }
      s.add(e.dst);
    }
  }

  // Pass 1: discover which dotted names act as class prefixes for member methods
  const prefixCounts = new Map<string, number>();
  for (const n of fnNodes) {
    const raw = (n.label || "").trim();
    const lastDot = raw.lastIndexOf(".");
    if (lastDot > 0) {
      const pfx = raw.slice(0, lastDot).toLowerCase();
      prefixCounts.set(pfx, (prefixCounts.get(pfx) ?? 0) + 1);
    }
  }
  const knownClassPrefixes = new Set<string>();
  for (const [pfx, cnt] of prefixCounts) {
    if (cnt >= 1) knownClassPrefixes.add(pfx);
  }

  // Pass 2: parse every function symbol & filter by search query
  const q = opts.query.trim().toLowerCase();
  const parsedMap = new Map<string, ParsedSymbol>();
  for (const n of allFnNodes) {
    const scopePrefix = isMultiArtifact && n.artifact_id ? `a${n.artifact_id}:` : "";
    parsedMap.set(n.key, parseSymbolIdentity(n, knownClassPrefixes, scopePrefix, focusAnalyzedActive));
  }

  // When searching, search across ALL fnNodes so users can still locate hidden helpers immediately!
  const candidateFns = q
    ? allFnNodes.filter((n) => {
        const p = parsedMap.get(n.key);
        return (
          n.label.toLowerCase().includes(q) ||
          (p?.shortName.toLowerCase().includes(q) ?? false) ||
          (p?.moduleTitle.toLowerCase().includes(q) ?? false) ||
          (n.role?.toLowerCase().includes(q) ?? false) ||
          (n.summary?.toLowerCase().includes(q) ?? false) ||
          (n.va !== undefined && fmtHex(n.va).toLowerCase().includes(q)) ||
          (n.apis?.some((a) => a.toLowerCase().includes(q)) ?? false) ||
          (n.resolved_apis?.some((a) => a.toLowerCase().includes(q)) ?? false) ||
          (n.strings?.some((s) => s.toLowerCase().includes(q)) ?? false)
        );
      })
    : fnNodes;

  // Pass 3: group into ModuleCluster buckets (with per-cluster VA deduplication!)
  const clusterMap = new Map<string, ModuleCluster>();
  const nodeToCluster = new Map<string, string>();
  const clusterMethodByDedup = new Map<string, Map<string, { node: RETopologyNode; shortName: string }>>();
  const clusterHiddenCallees = new Map<string, Set<string>>();

  for (const n of candidateFns) {
    const p = parsedMap.get(n.key)!;
    let c = clusterMap.get(p.moduleKey);
    if (!c) {
      c = {
        id: p.moduleKey,
        title: p.moduleTitle,
        namespace: p.namespace,
        artifactId: n.artifact_id,
        artifactName: n.artifact_id ? opts.artifactNameById.get(n.artifact_id) : undefined,
        visualKind: resolveVisualKind(n, p.shortName),
        isManagedClass: p.isManagedClass,
        methods: [],
        allNodes: [],
        verifiedCount: 0,
        findingCount: 0,
        internalCalls: 0,
        hiddenHelperCount: 0,
        apis: [],
        resolvedApis: [],
        strings: [],
        topRole: "",
        summary: "",
        score: 0,
      };
      clusterMap.set(p.moduleKey, c);
      clusterMethodByDedup.set(p.moduleKey, new Map());
      clusterHiddenCallees.set(p.moduleKey, new Set());
    }
    nodeToCluster.set(n.key, c.id);
    c.allNodes.push(n);
    if (n.analysis_state === "verified") c.verifiedCount++;
    c.findingCount += n.finding_count ?? 0;
    c.score += functionPriorityScore(n);

    const hc = hiddenCalleesByNode.get(n.key);
    if (hc) {
      const targetSet = clusterHiddenCallees.get(p.moduleKey)!;
      for (const d of hc) targetSet.add(d);
    }

    if (p.isClassRoot && !c.classNode) {
      c.classNode = n;
      if (n.role && n.role !== "Application Logic") c.topRole = n.role;
      const cs = cleanDisplaySummary(n.summary);
      if (cs) c.summary = cs;
    } else {
      const dedupMap = clusterMethodByDedup.get(p.moduleKey)!;
      const dedupKey = n.va !== undefined ? `va:${n.va}` : `lbl:${p.shortName.toLowerCase()}`;
      const existing = dedupMap.get(dedupKey);
      if (!existing || functionPriorityScore(n) > functionPriorityScore(existing.node)) {
        dedupMap.set(dedupKey, { node: n, shortName: p.shortName });
      }
      if (!c.topRole && n.role && n.role !== "Application Logic" && n.role !== "Runtime / OS API") {
        c.topRole = n.role;
      }
    }

    for (const r of n.resolved_apis ?? []) {
      if (!c.resolvedApis.includes(r)) c.resolvedApis.push(r);
    }
    for (const a of n.apis ?? []) {
      if (!c.apis.includes(a)) c.apis.push(a);
    }
    for (const s of n.strings ?? []) {
      if (!c.strings.includes(s)) c.strings.push(s);
    }
  }

  for (const c of clusterMap.values()) {
    const dedupList = Array.from(clusterMethodByDedup.get(c.id)?.values() ?? []);
    dedupList.sort((a, b) => functionPriorityScore(b.node) - functionPriorityScore(a.node));
    c.methods = dedupList;
    if (c.methods.length === 0 && c.classNode) {
      c.methods.push({ node: c.classNode, shortName: c.title });
    }
    c.visualKind = resolveClusterVisualKind(c);
    c.hiddenHelperCount = clusterHiddenCallees.get(c.id)?.size ?? 0;

    // Pick best meaningful analyst summary for the card
    if (!c.summary) {
      for (const m of c.methods) {
        const s = cleanDisplaySummary(m.node.summary);
        if (s) {
          c.summary = s;
          break;
        }
      }
    }
  }

  // Pass 4: bundle inter-module call / callback / unpacks edges
  const edgeAgg = new Map<string, BundledEdge>();
  const apiRefsByCluster = new Map<string, number>();
  const strRefsByCluster = new Map<string, number>();

  const apiNodes = nodes.filter((n) => n.kind === "api");
  const strNodes = nodes.filter((n) => n.kind === "string");
  const apiKeySet = new Set(apiNodes.map((n) => n.key));
  const strKeySet = new Set(strNodes.map((n) => n.key));

  for (const e of edges) {
    const srcC = nodeToCluster.get(e.src);
    const dstC = nodeToCluster.get(e.dst);
    if (srcC && dstC) {
      if (srcC === dstC) {
        const cl = clusterMap.get(srcC);
        if (cl) cl.internalCalls++;
        continue;
      }
      const ek = `${srcC}->${dstC}`;
      const edgeKind: BundledEdgeKind =
        e.kind === "unpacks" ? "unpacks" : e.kind === "callback" ? "callback" : "calls";
      const prev = edgeAgg.get(ek);
      if (prev) {
        prev.count++;
        if (e.analyzed_flow) prev.analyzed = true;
        // Prefer specific direct call label only if mixed; preserve unpacks/callback signal
        if (prev.kind === "calls" && edgeKind === "unpacks") prev.kind = "unpacks";
      } else {
        edgeAgg.set(ek, {
          id: `be:${ek}`,
          src: srcC,
          dst: dstC,
          count: 1,
          analyzed: Boolean(e.analyzed_flow),
          kind: edgeKind,
        });
      }
    } else if (opts.showExternalSurface && srcC && apiKeySet.has(e.dst)) {
      apiRefsByCluster.set(srcC, (apiRefsByCluster.get(srcC) ?? 0) + 1);
    } else if (opts.showExternalSurface && srcC && strKeySet.has(e.dst)) {
      strRefsByCluster.set(srcC, (strRefsByCluster.get(srcC) ?? 0) + 1);
    }
  }

  const clusters = Array.from(clusterMap.values()).sort((a, b) => {
    if (a.visualKind === "entry" && b.visualKind !== "entry") return -1;
    if (b.visualKind === "entry" && a.visualKind !== "entry") return 1;
    if (b.findingCount !== a.findingCount) return b.findingCount - a.findingCount;
    if (b.verifiedCount !== a.verifiedCount) return b.verifiedCount - a.verifiedCount;
    if (b.methods.length !== a.methods.length) return b.methods.length - a.methods.length;
    return b.score - a.score;
  });

  const bundledEdges = Array.from(edgeAgg.values());
  let surfaceApiNode: { id: string; items: RETopologyNode[] } | undefined;
  let surfaceStrNode: { id: string; items: RETopologyNode[] } | undefined;

  if (opts.showExternalSurface && apiNodes.length > 0 && apiRefsByCluster.size > 0) {
    surfaceApiNode = { id: "surface:apis", items: apiNodes };
    for (const [cid, cnt] of apiRefsByCluster) {
      bundledEdges.push({
        id: `be:${cid}->surface:apis`,
        src: cid,
        dst: "surface:apis",
        count: cnt,
        analyzed: false,
        kind: "surface",
      });
    }
  }
  if (opts.showExternalSurface && strNodes.length > 0 && strRefsByCluster.size > 0) {
    surfaceStrNode = { id: "surface:strings", items: strNodes };
    for (const [cid, cnt] of strRefsByCluster) {
      bundledEdges.push({
        id: `be:${cid}->surface:strings`,
        src: cid,
        dst: "surface:strings",
        count: cnt,
        analyzed: false,
        kind: "surface",
      });
    }
  }

  return {
    clusters,
    bundledEdges,
    surfaceApiNode,
    surfaceStrNode,
    nodeToCluster,
    parsedMap,
    totalFnNodes,
    analyzedFnCount,
    hiddenHelperNodes,
    focusAnalyzedActive,
    isMultiArtifact,
  };
}

/**
 * Authentic IDA Pro / Sugiyama Top-to-Bottom Layered DAG + Non-Overlapping Orthogonal Bus-Lane Router:
 *  - Separates Key Function Cards and Multi-Method Module Cards with accurate height estimation
 *  - Longest-path ranking guarantees every forward call flows strictly downward (ZERO same-row U-turns!)
 *  - 3-pass Sugiyama barycenter crossing minimization
 *  - Multi-port evenly distributed Top/Bottom handles sorted by neighbor X
 *  - Unique horizontal bus lanes + outside side corridors for skip/back edges (ZERO lines cut through cards!)
 *  - Centered masonry grid below for Indirect / Callback & Component Handlers
 */
function layoutArchitectureDAG(
  clusters: ModuleCluster[],
  edges: BundledEdge[],
  surfaceApiNode?: { id: string; items: RETopologyNode[] },
  surfaceStrNode?: { id: string; items: RETopologyNode[] },
): {
  pos: Map<string, { x: number; y: number }>;
  inPorts: Map<string, TopoPortSpec[]>;
  outPorts: Map<string, TopoPortSpec[]>;
  routed: RoutedTopoEdge[];
  standaloneHeaderY?: number;
  standaloneGridW: number;
} {
  const pos = new Map<string, { x: number; y: number }>();
  const inPorts = new Map<string, TopoPortSpec[]>();
  const outPorts = new Map<string, TopoPortSpec[]>();
  const routed: RoutedTopoEdge[] = [];

  const MODULE_W = 318;
  const COL_GAP = 56;
  const LANE_PITCH = 12;
  const CORRIDOR_PITCH = 14;

  const estClusterHeight = (c: ModuleCluster) => {
    const hasCaps = c.resolvedApis.length > 0 || c.apis.length > 0 || c.strings.length > 0;
    if (isSingleKeyFunctionCard(c)) {
      const fn = c.methods[0].node;
      const sum = cleanDisplaySummary(fn.summary) || c.summary;
      const sumLines = sum ? Math.min(3, Math.max(1, Math.ceil(sum.length / 42))) : 0;
      const sumH = sumLines > 0 ? 18 + sumLines * 16 : 0;
      const hasFooter = c.hiddenHelperCount > 0;
      return 60 + sumH + (hasCaps ? 29 : 0) + (hasFooter ? 27 : 0) + 6;
    }
    const rows = Math.min(c.methods.length, 5);
    const hasSumLine = Boolean(c.summary);
    const hasFooter = c.methods.length > 5 || c.internalCalls > 0 || c.hiddenHelperCount > 0;
    return 58 + (hasSumLine ? 25 : 0) + (hasCaps ? 29 : 0) + rows * 29 + (hasFooter ? 27 : 0) + 6;
  };

  const boxes = new Map<string, { w: number; h: number }>();
  for (const c of clusters) {
    boxes.set(c.id, { w: MODULE_W, h: estClusterHeight(c) });
  }
  if (surfaceApiNode) boxes.set(surfaceApiNode.id, { w: 280, h: 210 });
  if (surfaceStrNode) boxes.set(surfaceStrNode.id, { w: 280, h: 210 });

  const connectedIds = new Set<string>();
  const outMap = new Map<string, BundledEdge[]>();
  const inMap = new Map<string, BundledEdge[]>();

  for (const e of edges) {
    if (!boxes.has(e.src) || !boxes.has(e.dst)) continue;
    connectedIds.add(e.src);
    connectedIds.add(e.dst);
    const outs = outMap.get(e.src) ?? [];
    outs.push(e);
    outMap.set(e.src, outs);
    const ins = inMap.get(e.dst) ?? [];
    ins.push(e);
    inMap.set(e.dst, ins);
  }

  const connectedOrder: string[] = [];
  for (const c of clusters) {
    if (connectedIds.has(c.id)) connectedOrder.push(c.id);
  }
  if (surfaceApiNode && connectedIds.has(surfaceApiNode.id)) connectedOrder.push(surfaceApiNode.id);
  if (surfaceStrNode && connectedIds.has(surfaceStrNode.id)) connectedOrder.push(surfaceStrNode.id);

  const standalone = clusters.filter((c) => !connectedIds.has(c.id));

  let maxConnectedY = 0;

  if (connectedOrder.length > 0) {
    // 1. DFS back-edge detection starting from zero-indegree / entry roots
    const color = new Map<string, 0 | 1 | 2>();
    for (const id of connectedOrder) color.set(id, 0);
    const backEdgeIds = new Set<string>();

    const roots = connectedOrder.filter((id) => (inMap.get(id)?.length ?? 0) === 0);
    const dfsOrder = [...roots, ...connectedOrder.filter((id) => !roots.includes(id))];

    const dfs = (u: string) => {
      color.set(u, 1);
      for (const e of outMap.get(u) ?? []) {
        const st = color.get(e.dst) ?? 0;
        if (st === 1) {
          backEdgeIds.add(e.id);
        } else if (st === 0) {
          dfs(e.dst);
        }
      }
      color.set(u, 2);
    };
    for (const id of dfsOrder) {
      if (color.get(id) === 0) dfs(id);
    }

    // 2. Longest-path DAG rank assignment (strictly downward forward edges!)
    const rank = new Map<string, number>();
    const fwdInDeg = new Map<string, number>();
    const fwdOuts = new Map<string, string[]>();
    for (const id of connectedOrder) {
      rank.set(id, 0);
      fwdInDeg.set(id, 0);
      fwdOuts.set(id, []);
    }
    for (const e of edges) {
      if (!connectedIds.has(e.src) || !connectedIds.has(e.dst) || backEdgeIds.has(e.id)) continue;
      fwdOuts.get(e.src)!.push(e.dst);
      fwdInDeg.set(e.dst, (fwdInDeg.get(e.dst) ?? 0) + 1);
    }

    const q: string[] = [];
    for (const id of connectedOrder) {
      if ((fwdInDeg.get(id) ?? 0) === 0) q.push(id);
    }
    let qi = 0;
    while (qi < q.length) {
      const u = q[qi++];
      const ru = rank.get(u) ?? 0;
      for (const v of fwdOuts.get(u) ?? []) {
        if (ru + 1 > (rank.get(v) ?? 0)) {
          rank.set(v, ru + 1);
        }
        const nextDeg = (fwdInDeg.get(v) ?? 1) - 1;
        fwdInDeg.set(v, nextDeg);
        if (nextDeg === 0) q.push(v);
      }
    }

    let maxRank = 0;
    for (const r of rank.values()) {
      if (r > maxRank) maxRank = r;
    }

    const rows: string[][] = Array.from({ length: maxRank + 1 }, () => []);
    for (const id of connectedOrder) {
      rows[rank.get(id) ?? 0].push(id);
    }

    // 3. 3-pass Sugiyama barycenter crossing minimization
    const colIdx = new Map<string, number>();
    const refreshColIdx = () => {
      rows.forEach((row) => row.forEach((id, i) => colIdx.set(id, i)));
    };
    refreshColIdx();

    for (let pass = 0; pass < 3; pass++) {
      for (let r = 1; r <= maxRank; r++) {
        rows[r].sort((a, b) => {
          const pa = (inMap.get(a) ?? []).filter((e) => !backEdgeIds.has(e.id));
          const pb = (inMap.get(b) ?? []).filter((e) => !backEdgeIds.has(e.id));
          const avg = (list: BundledEdge[], fallback: number) =>
            list.length === 0
              ? fallback
              : list.reduce((s, e) => s + (colIdx.get(e.src) ?? 0), 0) / list.length;
          return avg(pa, colIdx.get(a) ?? 0) - avg(pb, colIdx.get(b) ?? 0);
        });
        refreshColIdx();
      }
      for (let r = maxRank - 1; r >= 0; r--) {
        rows[r].sort((a, b) => {
          const ca = (outMap.get(a) ?? []).filter((e) => !backEdgeIds.has(e.id));
          const cb = (outMap.get(b) ?? []).filter((e) => !backEdgeIds.has(e.id));
          const avg = (list: BundledEdge[], fallback: number) =>
            list.length === 0
              ? fallback
              : list.reduce((s, e) => s + (colIdx.get(e.dst) ?? 0), 0) / list.length;
          return avg(ca, colIdx.get(a) ?? 0) - avg(cb, colIdx.get(b) ?? 0);
        });
        refreshColIdx();
      }
    }

    // 4. Count horizontal bus lanes needed in each inter-row gap
    const validEdges = edges.filter((e) => connectedIds.has(e.src) && connectedIds.has(e.dst));
    const gapEdgeCount = new Map<number, number>();
    const incGap = (g: number) => gapEdgeCount.set(g, (gapEdgeCount.get(g) ?? 0) + 1);

    for (const e of validEdges) {
      const rs = rank.get(e.src) ?? 0;
      const rd = rank.get(e.dst) ?? 0;
      const isBack = backEdgeIds.has(e.id) || rd <= rs;
      const isMulti = !isBack && rd > rs + 1;
      if (!isBack && !isMulti) {
        incGap(rs);
      } else {
        incGap(rs);
        incGap(rd - 1);
      }
    }

    // 5. Assign exact centered (x, y) coordinates with dynamic bus-lane gaps
    const rankTopY: number[] = [];
    const rankBottomY: number[] = [];
    let minX = Infinity;
    let maxX = -Infinity;

    const topLanes = gapEdgeCount.get(-1) ?? 0;
    let curY = topLanes > 0 ? 28 + topLanes * LANE_PITCH : 0;

    for (let r = 0; r <= maxRank; r++) {
      const rowIds = rows[r];
      if (rowIds.length === 0) {
        rankTopY[r] = curY;
        rankBottomY[r] = curY;
        continue;
      }
      const totalW =
        rowIds.reduce((sum, id) => sum + (boxes.get(id)?.w ?? MODULE_W), 0) +
        Math.max(0, rowIds.length - 1) * COL_GAP;
      let curX = -totalW / 2;
      let maxH = 90;

      rankTopY[r] = curY;
      for (const id of rowIds) {
        const box = boxes.get(id) ?? { w: MODULE_W, h: 120 };
        pos.set(id, { x: Math.round(curX), y: Math.round(curY) });
        if (curX < minX) minX = curX;
        if (curX + box.w > maxX) maxX = curX + box.w;
        if (box.h > maxH) maxH = box.h;
        curX += box.w + COL_GAP;
      }
      rankBottomY[r] = curY + maxH;

      const lanes = gapEdgeCount.get(r) ?? 0;
      const gapH = Math.max(54, 34 + lanes * LANE_PITCH);
      curY += maxH + gapH;
    }

    maxConnectedY = curY;
    if (!Number.isFinite(minX)) {
      minX = -MODULE_W / 2;
      maxX = MODULE_W / 2;
    }

    const centerXOf = (id: string) => {
      const p = pos.get(id) ?? { x: 0, y: 0 };
      const b = boxes.get(id) ?? { w: MODULE_W, h: 120 };
      return p.x + b.w / 2;
    };

    // 6. Spread Multi-Port Top (in) & Bottom (out) Handles evenly sorted by neighbor X
    const edgeSourceHandle = new Map<string, string>();
    const edgeTargetHandle = new Map<string, string>();

    for (const id of connectedOrder) {
      const outs = [...(outMap.get(id) ?? [])].filter((e) => connectedIds.has(e.dst));
      outs.sort((a, b) => centerXOf(a.dst) - centerXOf(b.dst));
      const outSpecs: TopoPortSpec[] = outs.map((e, i) => {
        const pct = outs.length === 1 ? 50 : 20 + (60 * i) / (outs.length - 1);
        const hid = `out-${i}`;
        edgeSourceHandle.set(e.id, hid);
        return { id: hid, pct };
      });
      outPorts.set(id, outSpecs);

      const ins = [...(inMap.get(id) ?? [])].filter((e) => connectedIds.has(e.src));
      ins.sort((a, b) => centerXOf(a.src) - centerXOf(b.src));
      const inSpecs: TopoPortSpec[] = ins.map((e, i) => {
        const pct = ins.length === 1 ? 50 : 20 + (60 * i) / (ins.length - 1);
        const hid = `in-${i}`;
        edgeTargetHandle.set(e.id, hid);
        return { id: hid, pct };
      });
      inPorts.set(id, inSpecs);
    }

    // 7. Allocate non-overlapping horizontal bus lanes & dedicated Left/Right vertical corridors
    const nextGapLane = new Map<number, number>();
    const allocGapY = (gapIdx: number): number => {
      const slot = nextGapLane.get(gapIdx) ?? 0;
      nextGapLane.set(gapIdx, slot + 1);
      if (gapIdx < 0) {
        return Math.round(rankTopY[0] - 20 - slot * LANE_PITCH);
      }
      return Math.round(rankBottomY[gapIdx] + 18 + slot * LANE_PITCH);
    };

    let leftCorridorSlot = 0;
    let rightCorridorSlot = 0;
    const graphMidX = (minX + maxX) / 2;

    const sortedEdges = [...validEdges].sort((a, b) => {
      const spanA = Math.abs((rank.get(a.dst) ?? 0) - (rank.get(a.src) ?? 0));
      const spanB = Math.abs((rank.get(b.dst) ?? 0) - (rank.get(b.src) ?? 0));
      if (spanA !== spanB) return spanA - spanB;
      return centerXOf(a.src) - centerXOf(b.src);
    });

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
          corridorX = Math.round(minX - 38 - leftCorridorSlot * CORRIDOR_PITCH);
          leftCorridorSlot++;
        } else {
          corridorX = Math.round(maxX + 38 + rightCorridorSlot * CORRIDOR_PITCH);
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
  }

  // 8. Place Indirect / Callback & Standalone cards in a clean centered masonry grid below
  let standaloneHeaderY: number | undefined;
  let standaloneGridW = MODULE_W;
  if (standalone.length > 0) {
    const gridCols = Math.min(standalone.length, Math.max(1, Math.min(4, Math.ceil(Math.sqrt(standalone.length * 1.3)))));
    standaloneGridW = gridCols * MODULE_W + (gridCols - 1) * COL_GAP;
    const baseX = -standaloneGridW / 2;
    const startY = connectedOrder.length > 0 ? maxConnectedY + 58 : 0;
    if (connectedOrder.length > 0) standaloneHeaderY = maxConnectedY + 18;
    const colY = new Array<number>(gridCols).fill(startY);

    for (const c of standalone) {
      let bestCol = 0;
      for (let i = 1; i < gridCols; i++) {
        if (colY[i] < colY[bestCol]) bestCol = i;
      }
      const x = Math.round(baseX + bestCol * (MODULE_W + COL_GAP));
      pos.set(c.id, { x, y: Math.round(colY[bestCol]) });
      colY[bestCol] += (boxes.get(c.id)?.h ?? 130) + 26;
    }
  }

  return { pos, inPorts, outPorts, routed, standaloneHeaderY, standaloneGridW };
}

// ---------------------------------------------------------------------------
// Rounded Orthogonal Bus-Lane SVG Edge (`TopoOrthogonalEdge`) + Hover Context
// ---------------------------------------------------------------------------
interface TopoHoverContextValue {
  hoveredId: string | null;
  connectedSet: Set<string>;
  showInlineCallbackLabels: boolean;
  setHoveredId: (id: string | null) => void;
}

const TopoHoverContext = React.createContext<TopoHoverContextValue>({
  hoveredId: null,
  connectedSet: new Set(),
  showInlineCallbackLabels: false,
  setHoveredId: () => {},
});

function buildRoundedOrthogonalPath(pts: Array<{ x: number; y: number }>, radius = 6): string {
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

interface TopoOrthoEdgeData extends Record<string, unknown> {
  src: string;
  dst: string;
  count: number;
  kind: BundledEdgeKind;
  isBack: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
}

type TopoOrthoRFEdge = RFEdge<TopoOrthoEdgeData, "topoOrtho">;

function TopoOrthogonalEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}: EdgeProps<TopoOrthoRFEdge>) {
  const { hoveredId, showInlineCallbackLabels } = React.useContext(TopoHoverContext);
  const src = data?.src ?? "";
  const dst = data?.dst ?? "";
  const count = data?.count ?? 1;
  const kind = data?.kind ?? "calls";
  const isSurface = kind === "surface";
  const isCallback = kind === "callback";
  const isUnpacks = kind === "unpacks";
  const isBack = Boolean(data?.isBack);
  const exitBusY = data?.exitBusY ?? (sourceY + targetY) / 2;
  const entryBusY = data?.entryBusY ?? exitBusY;
  const corridorX = data?.corridorX;

  let pts: Array<{ x: number; y: number }>;
  let labelX: number;
  let labelY: number;

  if (corridorX !== undefined) {
    const safeExitY = Math.max(sourceY + 12, exitBusY);
    const safeEntryY = Math.min(targetY - 12, entryBusY);
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: safeExitY },
      { x: corridorX, y: safeExitY },
      { x: corridorX, y: safeEntryY },
      { x: targetX, y: safeEntryY },
      { x: targetX, y: targetY },
    ];
    labelX = corridorX;
    labelY = (safeExitY + safeEntryY) / 2;
  } else {
    const busY = Math.max(sourceY + 10, Math.min(targetY - 12, exitBusY));
    pts = [
      { x: sourceX, y: sourceY },
      { x: sourceX, y: busY },
      { x: targetX, y: busY },
      { x: targetX, y: targetY },
    ];
    labelX = (sourceX + targetX) / 2;
    labelY = busY;
  }

  const path = buildRoundedOrthogonalPath(pts, 6);

  const isOutgoing = hoveredId !== null && hoveredId === src;
  const isIncoming = hoveredId !== null && hoveredId === dst;
  const isActive = isOutgoing || isIncoming;
  const isDimmed = hoveredId !== null && !isActive;

  let stroke = "#64748b";
  let markerId = "url(#topo-arrow-slate)";
  if (isOutgoing) {
    stroke = isSurface ? "#d946ef" : isUnpacks ? "#f59e0b" : isCallback ? "#06b6d4" : "#10b981";
    markerId = isSurface
      ? "url(#topo-arrow-fuchsia)"
      : isUnpacks
        ? "url(#topo-arrow-amber)"
        : isCallback
          ? "url(#topo-arrow-cyan)"
          : "url(#topo-arrow-emerald)";
  } else if (isIncoming) {
    stroke = "#38bdf8";
    markerId = "url(#topo-arrow-sky)";
  } else if (isUnpacks || isBack) {
    stroke = "#d97706";
    markerId = "url(#topo-arrow-amber)";
  } else if (isCallback) {
    stroke = "#0891b2";
    markerId = "url(#topo-arrow-cyan)";
  } else if (isSurface) {
    stroke = "#a855f7";
    markerId = "url(#topo-arrow-fuchsia)";
  }

  const isDashed = isCallback || isUnpacks || isBack || isSurface;
  const strokeWidth = isActive ? 2.2 : 1.45;
  const opacity = isDimmed ? 0.08 : isActive ? 1 : isCallback ? 0.62 : isBack || isSurface ? 0.42 : 0.5;

  const badgeText = isActive
    ? isUnpacks
      ? count > 1
        ? `unpacks · ${count}×`
        : "unpacks"
      : isCallback
        ? count > 1
          ? `hook · ${count}×`
          : "hook"
        : count > 1
          ? `${count}×`
          : ""
    : showInlineCallbackLabels && (isCallback || isUnpacks) && !isDimmed
      ? isUnpacks
        ? "unpacks"
        : "hook"
      : "";

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={markerId}
        interactionWidth={12}
        style={{
          stroke,
          strokeWidth,
          strokeDasharray: isCallback ? "5 3" : isDashed ? "4 3" : undefined,
          opacity,
          transition: "opacity 140ms ease, stroke-width 140ms ease, stroke 140ms ease",
        }}
      />
      {badgeText && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: "none",
            }}
            className={cn(
              "rounded border px-1.5 py-0 font-mono text-[9px] leading-[15px] font-medium shadow-2xs",
              isCallback
                ? "border-cyan-500/35 bg-card/95 text-cyan-700 dark:text-cyan-300"
                : isUnpacks
                  ? "border-amber-500/35 bg-card/95 text-amber-700 dark:text-amber-300"
                  : "border-border/80 bg-card/95 text-foreground",
            )}
          >
            {badgeText}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const topoEdgeTypes = {
  topoOrtho: TopoOrthogonalEdge,
  flowTrans: FlowTransitionEdge,
};

// ---------------------------------------------------------------------------
// Custom ReactFlow Nodes: Key Function Card (1 fn + summary) & Module Card (N fns)
// ---------------------------------------------------------------------------
interface ModuleCardData extends Record<string, unknown> {
  cluster: ModuleCluster;
  showCoverage: boolean;
  isMultiArtifact: boolean;
  inPorts: TopoPortSpec[];
  outPorts: TopoPortSpec[];
  onSelectMethod: (node: RETopologyNode) => void;
  onFocusMethod: (node: RETopologyNode) => void;
  onOpenCode?: (node: RETopologyNode) => void;
  onInspectCluster: (cluster: ModuleCluster) => void;
}

type ModuleClusterRFNode = RFNode<ModuleCardData, "moduleCluster">;

function ModuleClusterCard({ data }: NodeProps<ModuleClusterRFNode>) {
  const {
    cluster,
    showCoverage,
    isMultiArtifact,
    inPorts,
    outPorts,
    onSelectMethod,
    onFocusMethod,
    onOpenCode,
    onInspectCluster,
  } = data;
  const { hoveredId, connectedSet, setHoveredId } = React.useContext(TopoHoverContext);

  const isHovered = hoveredId === cluster.id;
  const isNeighbor = hoveredId !== null && connectedSet.has(cluster.id);
  const isDimmed = hoveredId !== null && !isHovered && !isNeighbor;

  const capPills: { key: string; text: string; tone: "resolved" | "api" | "string" }[] = [];
  for (const r of cluster.resolvedApis.slice(0, 2)) {
    capPills.push({ key: `r:${r}`, text: r, tone: "resolved" });
  }
  for (const a of cluster.apis.slice(0, Math.max(0, 3 - capPills.length))) {
    capPills.push({ key: `a:${a}`, text: `${a}()`, tone: "api" });
  }
  if (capPills.length < 3 && cluster.strings.length > 0) {
    const s = cluster.strings[0];
    capPills.push({ key: `s:${s}`, text: s.length > 22 ? `${s.slice(0, 20)}…` : s, tone: "string" });
  }

  // Variant A: Crisp Single Key Function Card (shows real function name + 2–3 line analyst summary!)
  if (isSingleKeyFunctionCard(cluster)) {
    const { node: fn, shortName } = cluster.methods[0];
    const fnMeta = VISUAL_META[resolveVisualKind(fn, shortName)];
    const Icon = fnMeta.icon;
    const isVer = Boolean(fn.annotated || fn.analysis_state === "verified");
    const sum = cleanDisplaySummary(fn.summary) || cluster.summary;
    const roleTag =
      fn.role && fn.role !== "Application Logic" && fn.role !== "Runtime / OS API" ? fn.role : "";

    return (
      <div
        onMouseEnter={() => setHoveredId(cluster.id)}
        onMouseLeave={() => setHoveredId(null)}
        onClick={() => onSelectMethod(fn)}
        onDoubleClick={() => onFocusMethod(fn)}
        className={cn(
          "group relative w-[318px] cursor-pointer rounded-xl border bg-card transition-all duration-150",
          isHovered
            ? "border-foreground/45 shadow-md"
            : isNeighbor
              ? "border-foreground/30 shadow-sm"
              : "border-border/80 shadow-xs hover:border-foreground/30",
          isDimmed && "opacity-40",
        )}
        title={`${fn.label} [${fnMeta.label}] — Click to inspect · Double-click for Call Chain`}
      >
        {inPorts.map((p) => (
          <Handle
            key={p.id}
            id={p.id}
            type="target"
            position={Position.Top}
            style={{ left: `${p.pct}%` }}
            className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
          />
        ))}

        {/* Header: Real Function Name (Disassembler Colored) + VA + Quick Actions */}
        <div
          className={cn(
            "flex items-start gap-2.5 rounded-t-[11px] bg-muted/25 px-3 py-2",
            (sum || capPills.length > 0 || cluster.hiddenHelperCount > 0) && "border-b border-border/55",
            !sum && capPills.length === 0 && cluster.hiddenHelperCount === 0 && "rounded-b-[11px]",
          )}
        >
          <span className={cn("mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md", fnMeta.iconBg)}>
            <Icon className={cn("size-3.5", fnMeta.iconText)} />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-1.5">
              <span className={cn("truncate font-mono text-[12.5px] font-semibold", fnMeta.text)} title={shortName}>
                {shortName}
              </span>
              <div className="hidden shrink-0 items-center gap-0.5 group-hover:flex">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onFocusMethod(fn);
                  }}
                  title={t("Inspect Call Chain")}
                  className="rounded p-0.5 text-muted-foreground hover:bg-background hover:text-primary"
                >
                  <GitForkIcon className="size-3.5" />
                </button>
                {onOpenCode && fn.artifact_id && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenCode(fn);
                    }}
                    title={t("Open in Functions & Annotations")}
                    className="rounded p-0.5 text-muted-foreground hover:bg-background hover:text-primary"
                  >
                    <Code2Icon className="size-3.5" />
                  </button>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1 group-hover:hidden">
                {showCoverage && (fn.finding_count ?? 0) > 0 && (
                  <span className={cn("inline-flex items-center gap-0.5 rounded px-1 py-0 text-[9.5px] font-semibold", toneClasses.red)}>
                    <Bug className="size-2.5" />
                    {fn.finding_count}
                  </span>
                )}
                {showCoverage && isVer && (
                  <CheckIcon className="size-3 text-emerald-500/80" aria-label={t("Verified")} />
                )}
                {fn.va !== undefined && (
                  <span className="font-mono text-[10px] text-muted-foreground">{fmtHex(fn.va)}</span>
                )}
              </div>
            </div>
            <div className="mt-1 flex items-center gap-1.5 overflow-hidden text-[10px] text-muted-foreground">
              <span className={cn("shrink-0 rounded border px-1.5 py-0 text-[9px] leading-[15px] font-medium", fnMeta.chip)}>
                {fnMeta.shortLabel}
              </span>
              {roleTag && (
                <span className="truncate rounded bg-muted px-1.5 py-0 text-[9.5px] leading-[15px] text-muted-foreground">
                  {roleTag}
                </span>
              )}
              {isMultiArtifact && cluster.artifactName && (
                <span className="ml-auto shrink-0 truncate font-mono text-[9.5px] opacity-75">
                  {cluster.artifactName}
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Analyst Summary Body (Explains WHAT the function actually does!) */}
        {sum && (
          <div className="px-3 py-2 text-[11px] leading-[15.5px] text-muted-foreground">
            <p className="line-clamp-3 break-words">{sum}</p>
          </div>
        )}

        {/* Single-Line Compact Capability Pills */}
        {capPills.length > 0 && (
          <div className="flex h-[29px] items-center gap-1 overflow-hidden border-t border-border/40 bg-muted/15 px-3">
            {capPills.map((p) => (
              <span
                key={p.key}
                className={cn(
                  "inline-flex max-w-[116px] shrink-0 items-center gap-0.5 truncate rounded border px-1.5 py-0 font-mono text-[9.5px] leading-[16px]",
                  p.tone === "resolved" && "border-dashed border-fuchsia-400/60 bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300",
                  p.tone === "api" && "border-fuchsia-500/25 bg-fuchsia-500/8 text-fuchsia-700 dark:text-fuchsia-300/90",
                  p.tone === "string" && "border-amber-500/25 bg-amber-500/8 text-amber-800 dark:text-amber-300",
                )}
                title={p.text}
              >
                {p.tone === "resolved" && <Zap className="size-2.5 shrink-0" />}
                <span className="truncate">{p.text}</span>
              </span>
            ))}
          </div>
        )}

        {/* Footer: Hidden unanalyzed helper callee badge */}
        {cluster.hiddenHelperCount > 0 && (
          <div className="flex h-[26px] items-center justify-between rounded-b-[11px] border-t border-border/45 bg-muted/15 px-3 text-[10px] text-muted-foreground">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onFocusMethod(fn);
              }}
              className="font-mono hover:text-foreground hover:underline"
              title={t("Open 3-column Call Chain to inspect all unanalyzed callees")}
            >
              +{cluster.hiddenHelperCount} {t("helper callees")}
            </button>
            <span className="opacity-70">{t("Double-click → Call Chain")}</span>
          </div>
        )}

        {outPorts.map((p) => (
          <Handle
            key={p.id}
            id={p.id}
            type="source"
            position={Position.Bottom}
            style={{ left: `${p.pct}%` }}
            className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
          />
        ))}
      </div>
    );
  }

  // Variant B: Clean Multi-Function Module / Class / Subsystem Card (e.g. HmacAesDecryptor, bigint, pe-helper-vtable)
  const meta = VISUAL_META[cluster.visualKind];
  const Icon = meta.icon;
  const topMethods = cluster.methods.slice(0, 5);
  const hiddenCount = Math.max(0, cluster.methods.length - topMethods.length);
  const hasFooter = hiddenCount > 0 || cluster.internalCalls > 0 || cluster.hiddenHelperCount > 0;

  return (
    <div
      onMouseEnter={() => setHoveredId(cluster.id)}
      onMouseLeave={() => setHoveredId(null)}
      className={cn(
        "group relative w-[318px] rounded-xl border bg-card transition-all duration-150",
        isHovered
          ? "border-foreground/45 shadow-md"
          : isNeighbor
            ? "border-foreground/30 shadow-sm"
            : "border-border/80 shadow-xs hover:border-foreground/30",
        isDimmed && "opacity-40",
      )}
    >
      {inPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="target"
          position={Position.Top}
          style={{ left: `${p.pct}%` }}
          className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
        />
      ))}

      {/* Clean Neutral Module Header */}
      <div
        role="button"
        tabIndex={0}
        onClick={() => onInspectCluster(cluster)}
        onKeyDown={(e) => e.key === "Enter" && onInspectCluster(cluster)}
        className="flex cursor-pointer items-start gap-2.5 rounded-t-[11px] border-b border-border/60 bg-muted/25 px-3 py-2 transition-colors hover:bg-muted/45"
      >
        <span className={cn("mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md", meta.iconBg)}>
          <Icon className={cn("size-3.5", meta.iconText)} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-1.5">
            <span className="truncate font-mono text-[12.5px] font-semibold text-foreground" title={cluster.title}>
              {cluster.title}
            </span>
            <div className="flex shrink-0 items-center gap-1">
              {showCoverage && cluster.findingCount > 0 && (
                <span
                  className={cn("inline-flex items-center gap-0.5 rounded px-1 py-0 text-[9.5px] font-semibold", toneClasses.red)}
                  title={t("{count} linked finding(s)", { count: cluster.findingCount })}
                >
                  <Bug className="size-2.5" />
                  {cluster.findingCount}
                </span>
              )}
              <span className={cn("rounded border px-1.5 py-0 text-[9px] leading-[15px] font-medium", meta.chip)}>
                {meta.shortLabel}
              </span>
              <span className="rounded bg-muted px-1 py-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                {cluster.methods.length}
              </span>
            </div>
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 truncate text-[10.5px] text-muted-foreground">
            {cluster.namespace && <span className="truncate font-mono opacity-80">{cluster.namespace}</span>}
            {isMultiArtifact && cluster.artifactName && (
              <>
                {cluster.namespace && <span>·</span>}
                <span className="shrink-0 font-mono opacity-80">{cluster.artifactName}</span>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Concise 1-Line Subsystem Summary */}
      {cluster.summary && (
        <div
          className="h-[25px] truncate border-b border-border/40 bg-muted/10 px-3 text-[10.5px] leading-[24px] text-muted-foreground"
          title={cluster.summary}
        >
          {cluster.summary}
        </div>
      )}

      {/* Single-Line Compact Capability Pills */}
      {capPills.length > 0 && (
        <div className="flex h-[29px] items-center gap-1 overflow-hidden border-b border-border/40 bg-muted/15 px-3">
          {capPills.map((p) => (
            <span
              key={p.key}
              className={cn(
                "inline-flex max-w-[116px] shrink-0 items-center gap-0.5 truncate rounded border px-1.5 py-0 font-mono text-[9.5px] leading-[16px]",
                p.tone === "resolved" && "border-dashed border-fuchsia-400/60 bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300",
                p.tone === "api" && "border-fuchsia-500/25 bg-fuchsia-500/8 text-fuchsia-700 dark:text-fuchsia-300/90",
                p.tone === "string" && "border-amber-500/25 bg-amber-500/8 text-amber-800 dark:text-amber-300",
              )}
              title={p.text}
            >
              {p.tone === "resolved" && <Zap className="size-2.5 shrink-0" />}
              <span className="truncate">{p.text}</span>
            </span>
          ))}
        </div>
      )}

      {/* Methods List — Crisp Disassembler Origin Colors */}
      <div className={cn("divide-y divide-border/35 py-0.5", !hasFooter && "rounded-b-[11px]")}>
        {topMethods.map(({ node, shortName }) => {
          const isVer = Boolean(node.annotated || node.analysis_state === "verified");
          const fnMeta = VISUAL_META[resolveVisualKind(node, shortName)];
          const mSum = cleanDisplaySummary(node.summary);
          return (
            <div
              key={node.key}
              onClick={(e) => {
                e.stopPropagation();
                onSelectMethod(node);
              }}
              onDoubleClick={(e) => {
                e.stopPropagation();
                onFocusMethod(node);
              }}
              className="group/row flex h-[28px] cursor-pointer items-center gap-1.5 px-3 text-[11.5px] transition-colors hover:bg-accent/70"
              title={`${node.label} [${fnMeta.label}]${node.va !== undefined ? ` (${fmtHex(node.va)})` : ""}${mSum ? `\n${mSum}` : ""}`}
            >
              <span className={cn("size-1.5 shrink-0 rounded-full", fnMeta.dot)} />
              <span className={cn("min-w-0 flex-1 truncate font-mono font-medium", fnMeta.text)}>{shortName}</span>
              <div className="hidden shrink-0 items-center gap-0.5 group-hover/row:flex">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onFocusMethod(node);
                  }}
                  title={t("Inspect Call Chain")}
                  className="rounded p-0.5 text-muted-foreground hover:bg-background hover:text-primary"
                >
                  <GitForkIcon className="size-3" />
                </button>
                {onOpenCode && node.artifact_id && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenCode(node);
                    }}
                    title={t("Open in Functions & Annotations")}
                    className="rounded p-0.5 text-muted-foreground hover:bg-background hover:text-primary"
                  >
                    <Code2Icon className="size-3" />
                  </button>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1 group-hover/row:hidden">
                {showCoverage && isVer && (
                  <CheckIcon className="size-3 text-emerald-500/75" aria-label={t("Verified")} />
                )}
                {node.va !== undefined && (
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {fmtHex(node.va)}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Compact Footer */}
      {hasFooter && (
        <div className="flex h-[26px] items-center justify-between gap-2 rounded-b-[11px] border-t border-border/50 bg-muted/15 px-3 text-[10px] text-muted-foreground">
          {hiddenCount > 0 ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onInspectCluster(cluster);
              }}
              className="truncate font-medium text-primary hover:underline"
            >
              +{hiddenCount} {t("more methods…")}
            </button>
          ) : cluster.hiddenHelperCount > 0 ? (
            <span className="truncate font-mono">
              +{cluster.hiddenHelperCount} {t("helpers")}
            </span>
          ) : (
            <span className="truncate">
              {cluster.verifiedCount}/{cluster.allNodes.length} {t("verified")}
            </span>
          )}
          <div className="flex shrink-0 items-center gap-2 font-mono opacity-80">
            {hiddenCount > 0 && cluster.hiddenHelperCount > 0 && <span>+{cluster.hiddenHelperCount}h</span>}
            {cluster.internalCalls > 0 && <span>{cluster.internalCalls} {t("int")}</span>}
          </div>
        </div>
      )}

      {outPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="source"
          position={Position.Bottom}
          style={{ left: `${p.pct}%` }}
          className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
        />
      ))}
    </div>
  );
}

interface SurfaceCardData extends Record<string, unknown> {
  kind: "api" | "string";
  items: RETopologyNode[];
  inPorts: TopoPortSpec[];
  onSelectNode: (node: RETopologyNode) => void;
}
type SurfaceSummaryRFNode = RFNode<SurfaceCardData, "surfaceSummary">;

function SurfaceSummaryCard({ data }: NodeProps<SurfaceSummaryRFNode>) {
  const isApi = data.kind === "api";
  const meta = isApi ? VISUAL_META.dynamic_api : VISUAL_META.string;
  const Icon = isApi ? PlugZap : Quote;
  return (
    <div className="w-[280px] rounded-xl border border-border/80 bg-card shadow-xs">
      {data.inPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="target"
          position={Position.Top}
          style={{ left: `${p.pct}%` }}
          className="!size-1.5 !border !border-muted-foreground/50 !bg-card"
        />
      ))}
      <div className="flex items-center gap-2 rounded-t-[11px] border-b border-border/60 bg-muted/25 px-3 py-2">
        <span className={cn("flex size-6 items-center justify-center rounded-md", meta.iconBg)}>
          <Icon className={cn("size-3.5", meta.iconText)} />
        </span>
        <span className="text-xs font-semibold text-foreground">
          {isApi ? t("External / OS APIs") : t("Key Strings")}
        </span>
        <span className="ml-auto rounded bg-muted px-1.5 py-0 font-mono text-[10px] text-muted-foreground">
          {data.items.length}
        </span>
      </div>
      <div className="flex max-h-[168px] flex-wrap gap-1 overflow-auto p-2.5">
        {data.items.slice(0, 18).map((n) => (
          <button
            key={n.key}
            type="button"
            onClick={() => data.onSelectNode(n)}
            className={cn(
              "max-w-[248px] truncate rounded border px-1.5 py-0.5 font-mono text-[10.5px] transition-colors hover:brightness-95",
              meta.chip,
            )}
            title={n.label}
          >
            {isApi ? `${n.label}()` : `"${n.label}"`}
          </button>
        ))}
      </div>
    </div>
  );
}

interface EgoNodeData extends Record<string, unknown> {
  node: RETopologyNode;
  parsed: ParsedSymbol;
  rolePosition: "caller" | "center" | "callee" | "signal";
  onInspect: (node: RETopologyNode) => void;
  onRecenter: (node: RETopologyNode) => void;
  onOpenCode?: (node: RETopologyNode) => void;
}
type EgoCardRFNode = RFNode<EgoNodeData, "egoCard">;

function EgoFunctionCard({ data }: NodeProps<EgoCardRFNode>) {
  const { node, parsed, rolePosition, onInspect, onRecenter, onOpenCode } = data;
  const meta = VISUAL_META[resolveVisualKind(node, parsed.shortName)];
  const Icon = meta.icon;
  const isCenter = rolePosition === "center";
  const isFunc = node.kind === "function" || node.kind === "entry";
  const sum = cleanDisplaySummary(node.summary);

  return (
    <div
      onClick={() => onInspect(node)}
      onDoubleClick={() => isFunc && !isCenter && onRecenter(node)}
      className={cn(
        "group relative cursor-pointer rounded-xl border bg-card transition-all",
        isCenter
          ? "w-[330px] border-2 border-primary/80 shadow-md ring-2 ring-primary/10"
          : "w-[280px] border-border/80 shadow-xs hover:border-foreground/35 hover:shadow-sm",
      )}
      title={
        isFunc && !isCenter
          ? `${node.label} [${meta.label}] — Click to inspect · Double-click to center Call Chain here`
          : `${node.label} [${meta.label}]`
      }
    >
      {rolePosition !== "caller" && (
        <Handle type="target" position={Position.Left} className="!size-2 !border !border-muted-foreground/60 !bg-card" />
      )}
      <div className="flex items-start gap-2.5 p-3">
        <span className={cn("mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md", meta.iconBg)}>
          <Icon className={cn("size-3.5", meta.iconText)} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-1.5">
            <span className={cn("truncate font-mono font-semibold", meta.text, isCenter ? "text-[13px]" : "text-xs")}>
              {isFunc ? parsed.shortName : node.label}
            </span>
            {node.va !== undefined && (
              <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{fmtHex(node.va)}</span>
            )}
          </div>
          <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
            {isFunc ? (
              <>
                <span className="font-mono">{parsed.isManagedClass ? parsed.moduleTitle : meta.shortLabel}</span>
                {node.role && node.role !== "Application Logic" ? ` · ${node.role}` : ""}
              </>
            ) : (
              meta.label
            )}
          </div>
          {sum && (
            <p className={cn("mt-1 text-[10.5px] leading-relaxed text-muted-foreground", isCenter ? "line-clamp-3" : "line-clamp-1")}>
              {sum}
            </p>
          )}
          {isCenter && onOpenCode && node.artifact_id && (
            <div className="mt-2.5 flex items-center gap-1.5">
              <Button
                size="sm"
                variant="default"
                className="h-7 text-xs"
                onClick={(e) => {
                  e.stopPropagation();
                  onOpenCode(node);
                }}
              >
                <Code2Icon className="size-3.5" />
                {t("Open in Functions & Annotations")}
              </Button>
            </div>
          )}
        </div>
      </div>
      {rolePosition !== "callee" && rolePosition !== "signal" && (
        <Handle type="source" position={Position.Right} className="!size-2 !border !border-muted-foreground/60 !bg-card" />
      )}
    </div>
  );
}

interface ColumnHeaderData extends Record<string, unknown> {
  label: string;
  count: number;
  width?: number;
}
type ColumnHeaderRFNode = RFNode<ColumnHeaderData, "colHeader">;

function ColumnHeaderNode({ data }: NodeProps<ColumnHeaderRFNode>) {
  return (
    <div
      style={{ width: `${data.width ?? 280}px` }}
      className="pointer-events-none flex items-center justify-between border-b border-border/60 pb-1.5 text-[11px] font-semibold tracking-wide text-muted-foreground uppercase"
    >
      <span>{data.label}</span>
      <span className="rounded bg-muted px-1.5 py-0 font-mono text-[10px]">{data.count}</span>
    </div>
  );
}

type AnyTopoRFNode =
  | ModuleClusterRFNode
  | SurfaceSummaryRFNode
  | EgoCardRFNode
  | ColumnHeaderRFNode
  | FlowPhaseLaneRFNode
  | FlowStageRFNode;

const nodeTypes = {
  moduleCluster: ModuleClusterCard,
  surfaceSummary: SurfaceSummaryCard,
  egoCard: EgoFunctionCard,
  colHeader: ColumnHeaderNode,
  flowPhase: FlowPhaseLaneNode,
  flowStage: FlowStageNode,
};

// ---------------------------------------------------------------------------
// Node & Module Inspector Drawer
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="w-20 shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 break-words text-foreground">{children}</span>
    </div>
  );
}

function TopologyInspectorSheet({
  selectedNode,
  selectedCluster,
  parsedMap,
  taskId,
  allNodes,
  allEdges,
  onClose,
  onSelectNode,
  onFocusNode,
  onOpenInCode,
  onOpenExploration,
  onOpenFindings,
  onAnnotated,
}: {
  selectedNode: RETopologyNode | null;
  selectedCluster: ModuleCluster | null;
  parsedMap: Map<string, ParsedSymbol>;
  taskId: string;
  allNodes: RETopologyNode[];
  allEdges: RETopologyEdge[];
  onClose: () => void;
  onSelectNode: (node: RETopologyNode) => void;
  onFocusNode: (node: RETopologyNode) => void;
  onOpenInCode?: (artifactId: number, target: { symbolId?: number; va?: string; name?: string }) => void;
  onOpenExploration?: () => void;
  onOpenFindings?: () => void;
  onAnnotated: () => void;
}) {
  const [subTab, setSubTab] = React.useState("overview");
  const [clusterQuery, setClusterQuery] = React.useState("");
  const [renamedTo, setRenamedTo] = React.useState("");
  const [roleLabel, setRoleLabel] = React.useState("");
  const [annStatus, setAnnStatus] = React.useState("observation");
  const [evidenceRef, setEvidenceRef] = React.useState("");
  const [comment, setComment] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    setSubTab("overview");
    setClusterQuery("");
    setRenamedTo(selectedNode && (selectedNode.kind === "function" || selectedNode.kind === "entry") ? selectedNode.label : "");
    setRoleLabel(selectedNode?.role ?? "");
    setComment("");
  }, [selectedNode, selectedCluster]);

  const byKey = React.useMemo(() => new Map(allNodes.map((n) => [n.key, n])), [allNodes]);
  const incoming = React.useMemo(
    () =>
      selectedNode
        ? allEdges.filter((e) => e.dst === selectedNode.key && byKey.has(e.src)).map((e) => ({ edge: e, peer: byKey.get(e.src)! }))
        : [],
    [selectedNode, allEdges, byKey],
  );
  const outgoing = React.useMemo(
    () =>
      selectedNode
        ? allEdges.filter((e) => e.src === selectedNode.key && byKey.has(e.dst)).map((e) => ({ edge: e, peer: byKey.get(e.dst)! }))
        : [],
    [selectedNode, allEdges, byKey],
  );

  const saveNote = async () => {
    if (!selectedNode || !selectedNode.artifact_id || !comment.trim()) return;
    setSaving(true);
    try {
      await api.reCreateAnnotation(taskId, {
        artifact_id: selectedNode.artifact_id,
        symbol_id: selectedNode.symbol_id || undefined,
        va: selectedNode.va !== undefined ? fmtHex(selectedNode.va) : undefined,
        renamed_to: renamedTo.trim() && renamedTo.trim() !== selectedNode.label ? renamedTo.trim() : undefined,
        label: roleLabel.trim() || undefined,
        comment: comment.trim(),
        status: annStatus,
        evidence_ref: evidenceRef.trim() || undefined,
      });
      toast.success(t("Annotation saved"));
      setComment("");
      setEvidenceRef("");
      onAnnotated();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const open = selectedNode !== null || selectedCluster !== null;

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        {/* Mode A: Module / Class Cluster Drawer */}
        {selectedCluster && !selectedNode && (() => {
          const cm = VISUAL_META[selectedCluster.visualKind];
          const CIcon = cm.icon;
          return (
            <>
              <SheetHeader className="border-b p-4">
                <div className="flex items-center gap-2.5 pr-8">
                  <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg", cm.iconBg)}>
                    <CIcon className={cn("size-4", cm.iconText)} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <SheetTitle className="truncate font-mono text-sm">{selectedCluster.title}</SheetTitle>
                    <p className="truncate text-xs text-muted-foreground">
                      {selectedCluster.namespace || cm.label}
                      {selectedCluster.artifactName ? ` · ${selectedCluster.artifactName}` : ""} ·{" "}
                      {selectedCluster.methods.length} {t("methods")} ({selectedCluster.verifiedCount} {t("verified")})
                    </p>
                  </div>
                </div>
                {selectedCluster.summary && (
                  <p className="pt-1 text-xs leading-relaxed text-muted-foreground">{selectedCluster.summary}</p>
                )}
                {selectedCluster.classNode && onOpenInCode && selectedCluster.classNode.artifact_id && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <Button
                      size="sm"
                      variant="default"
                      className="h-7 text-xs"
                      onClick={() => {
                        const cnNode = selectedCluster.classNode!;
                        onOpenInCode(cnNode.artifact_id!, {
                          symbolId: cnNode.symbol_id,
                          va: cnNode.va !== undefined ? fmtHex(cnNode.va) : undefined,
                          name: cnNode.label,
                        });
                        onClose();
                      }}
                    >
                      <Code2Icon className="size-3.5" />
                      {t("Open Class in Functions & Annotations")}
                    </Button>
                  </div>
                )}
              </SheetHeader>

              <div className="border-b px-4 py-2.5">
                <div className="relative">
                  <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={clusterQuery}
                    onChange={(e) => setClusterQuery(e.target.value)}
                    placeholder={t("Filter methods in {name}", { name: selectedCluster.title })}
                    className="h-8 pl-8 text-xs"
                  />
                </div>
              </div>

              <ScrollArea className="min-h-0 flex-1">
                <div className="flex flex-col gap-1.5 p-4">
                  {selectedCluster.methods
                    .filter(
                      (m) =>
                        !clusterQuery.trim() ||
                        m.shortName.toLowerCase().includes(clusterQuery.trim().toLowerCase()) ||
                        (m.node.summary?.toLowerCase().includes(clusterQuery.trim().toLowerCase()) ?? false) ||
                        (m.node.role?.toLowerCase().includes(clusterQuery.trim().toLowerCase()) ?? false),
                    )
                    .map(({ node: fn, shortName }) => {
                      const fm = VISUAL_META[resolveVisualKind(fn, shortName)];
                      const fnSum = cleanDisplaySummary(fn.summary);
                      return (
                        <div
                          key={fn.key}
                          className="flex items-start gap-2 rounded-lg border px-2.5 py-2 text-xs transition-colors hover:bg-accent/60"
                        >
                          <button
                            type="button"
                            onClick={() => onSelectNode(fn)}
                            className="flex min-w-0 flex-1 flex-col text-left"
                          >
                            <div className="flex items-center gap-1.5">
                              <span className={cn("size-1.5 shrink-0 rounded-full", fm.dot)} />
                              <span className={cn("truncate font-mono font-medium", fm.text)}>{shortName}</span>
                              <span className={cn("ml-auto shrink-0 rounded border px-1 py-0 text-[9.5px] font-medium", fm.chip)}>
                                {fm.shortLabel}
                              </span>
                            </div>
                            <span className="truncate text-[11px] text-muted-foreground">
                              {fn.va !== undefined ? fmtHex(fn.va) : ""}
                              {fn.role && fn.role !== "Application Logic" ? ` · ${fn.role}` : ""}
                            </span>
                            {fnSum && (
                              <span className="mt-0.5 line-clamp-2 text-[11px] leading-snug text-muted-foreground/90">
                                {fnSum}
                              </span>
                            )}
                          </button>
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            title={t("Inspect Call Chain")}
                            onClick={() => {
                              onFocusNode(fn);
                              onClose();
                            }}
                          >
                            <GitForkIcon className="size-3.5" />
                          </Button>
                          {onOpenInCode && fn.artifact_id && (
                            <Button
                              size="icon-xs"
                              variant="ghost"
                              title={t("Open in Functions & Annotations")}
                              onClick={() => {
                                onOpenInCode(fn.artifact_id!, {
                                  symbolId: fn.symbol_id,
                                  va: fn.va !== undefined ? fmtHex(fn.va) : undefined,
                                  name: fn.label,
                                });
                                onClose();
                              }}
                            >
                              <Code2Icon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      );
                    })}
                </div>
              </ScrollArea>
            </>
          );
        })()}

        {/* Mode B: Individual Function / API / String Node Drawer */}
        {selectedNode && (() => {
          const parsed = parsedMap.get(selectedNode.key);
          const meta = VISUAL_META[resolveVisualKind(selectedNode, parsed?.shortName)];
          const Icon = meta.icon;
          const isFunc = selectedNode.kind === "function" || selectedNode.kind === "entry";
          const canOpenInFunctions = Boolean(onOpenInCode && selectedNode.artifact_id && (isFunc || selectedNode.symbol_id));
          const canAnnotate = Boolean(selectedNode.artifact_id && (selectedNode.symbol_id || selectedNode.va !== undefined));

          return (
            <>
              <SheetHeader className="border-b p-4">
                <div className="flex items-center gap-2.5 pr-8">
                  <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg", meta.iconBg)}>
                    <Icon className={cn("size-4", meta.iconText)} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <SheetTitle className={cn("truncate font-mono text-sm leading-tight", meta.text)} title={selectedNode.label}>
                      {isFunc && parsed ? parsed.shortName : selectedNode.label}
                    </SheetTitle>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      {isFunc && parsed && parsed.isManagedClass && (
                        <>
                          <span className="font-mono text-foreground/80">{parsed.moduleTitle}</span>
                          <span>·</span>
                        </>
                      )}
                      <span>{meta.label}</span>
                      {selectedNode.role && selectedNode.role !== "Application Logic" && (
                        <>
                          <span>·</span>
                          <span>{selectedNode.role}</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>
                {(canOpenInFunctions || isFunc) && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {canOpenInFunctions && (
                      <Button
                        size="sm"
                        variant="default"
                        className="h-7 text-xs"
                        onClick={() => {
                          onOpenInCode!(selectedNode.artifact_id!, {
                            symbolId: selectedNode.symbol_id,
                            va: selectedNode.va !== undefined ? fmtHex(selectedNode.va) : undefined,
                            name: selectedNode.label,
                          });
                          onClose();
                        }}
                      >
                        <Code2Icon className="size-3.5" />
                        {t("Open in Functions & Annotations")}
                      </Button>
                    )}
                    {isFunc && (
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        onClick={() => {
                          onFocusNode(selectedNode);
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

              <Tabs value={subTab} onValueChange={setSubTab} className="flex min-h-0 flex-1 flex-col">
                <div className="border-b px-4 pt-2">
                  <TabsList variant="line" className="w-full justify-start">
                    <TabsTrigger value="overview">{t("Properties & vectors")}</TabsTrigger>
                    {canAnnotate && (
                      <TabsTrigger value="annotate">
                        <MessageSquarePlusIcon className="size-3.5" />
                        {t("Note / Rename")}
                      </TabsTrigger>
                    )}
                  </TabsList>
                </div>

                <TabsContent value="overview" className="mt-0 min-h-0 min-w-0 flex-1">
                  <ScrollArea className="h-full">
                    <div className="flex flex-col gap-4 p-4">
                      <section>
                        <h4 className="mb-1 text-xs font-medium text-muted-foreground">{t("Properties")}</h4>
                        <DetailRow label={t("Full name")}>
                          <code className="font-mono text-xs break-all">{selectedNode.label}</code>
                        </DetailRow>
                        <DetailRow label={t("Role")}>{selectedNode.role}</DetailRow>
                        <DetailRow label="VA">
                          {selectedNode.va !== undefined ? <code className="font-mono text-xs">{fmtHex(selectedNode.va)}</code> : undefined}
                        </DetailRow>
                        <DetailRow label={t("Size")}>{selectedNode.size ? fmtBytes(selectedNode.size) : undefined}</DetailRow>
                        <DetailRow label={t("Section")}>{selectedNode.section}</DetailRow>
                        <DetailRow label={t("Summary")}>{selectedNode.summary}</DetailRow>
                      </section>

                      {selectedNode.resolved_apis && selectedNode.resolved_apis.length > 0 && (
                        <section className="border-t pt-3">
                          <h4 className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-fuchsia-700 dark:text-fuchsia-300">
                            <Zap className="size-3.5" />
                            {t("Dynamically resolved APIs ({count})", { count: selectedNode.resolved_apis.length })}
                          </h4>
                          <div className="flex flex-wrap gap-1.5">
                            {selectedNode.resolved_apis.map((apiName) => (
                              <Badge
                                key={apiName}
                                variant="outline"
                                className="border-dashed border-fuchsia-400/70 bg-fuchsia-500/10 font-mono text-xs text-fuchsia-700 dark:text-fuchsia-300"
                              >
                                {apiName}
                              </Badge>
                            ))}
                          </div>
                        </section>
                      )}

                      {selectedNode.apis && selectedNode.apis.length > 0 && (
                        <section className="border-t pt-3">
                          <h4 className="mb-1.5 text-xs font-medium text-muted-foreground">
                            {t("Direct IAT / imported APIs ({count})", { count: selectedNode.apis.length })}
                          </h4>
                          <div className="flex flex-wrap gap-1.5">
                            {selectedNode.apis.map((apiName) => (
                              <Badge key={apiName} variant="outline" className="font-mono text-xs">
                                {apiName}()
                              </Badge>
                            ))}
                          </div>
                        </section>
                      )}

                      {selectedNode.strings && selectedNode.strings.length > 0 && (
                        <section className="border-t pt-3">
                          <h4 className="mb-1.5 text-xs font-medium text-muted-foreground">
                            {t("Referenced strings ({count})", { count: selectedNode.strings.length })}
                          </h4>
                          <div className="flex flex-col gap-1">
                            {selectedNode.strings.map((s) => (
                              <code key={s} className="rounded-md border bg-muted/40 px-2 py-1 font-mono text-xs break-all">
                                &quot;{s}&quot;
                              </code>
                            ))}
                          </div>
                        </section>
                      )}

                      {(incoming.length > 0 || outgoing.length > 0) && (
                        <section className="flex flex-col gap-3 border-t pt-3">
                          {incoming.length > 0 && (
                            <div>
                              <h4 className="mb-1.5 text-xs font-medium text-muted-foreground">
                                {t("Upstream callers ({count})", { count: incoming.length })}
                              </h4>
                              <div className="flex flex-col gap-1.5">
                                {incoming.map(({ edge, peer }) => {
                                  const pp = parsedMap.get(peer.key);
                                  const pm = VISUAL_META[resolveVisualKind(peer, pp?.shortName)];
                                  const PIcon = pm.icon;
                                  return (
                                    <button
                                      key={`${edge.src}-${edge.kind}`}
                                      type="button"
                                      onClick={() => onSelectNode(peer)}
                                      className="flex items-center gap-2 rounded-md border p-2 text-left text-xs transition-colors hover:bg-accent"
                                    >
                                      <span className={cn("flex size-5 shrink-0 items-center justify-center rounded", pm.iconBg)}>
                                        <PIcon className={cn("size-3", pm.iconText)} />
                                      </span>
                                      <span className={cn("min-w-0 flex-1 truncate font-mono font-medium", pm.text)}>
                                        {pp?.isManagedClass ? `${pp.moduleTitle}.${pp.shortName}` : peer.label}
                                      </span>
                                      <Badge variant="outline" className="text-[10px]">
                                        {EDGE_LABEL[edge.kind] ?? edge.kind}
                                      </Badge>
                                    </button>
                                  );
                                })}
                              </div>
                            </div>
                          )}

                          {outgoing.length > 0 && (
                            <div>
                              <h4 className="mb-1.5 text-xs font-medium text-muted-foreground">
                                {t("Downstream callees & targets ({count})", { count: outgoing.length })}
                              </h4>
                              <div className="flex flex-col gap-1.5">
                                {outgoing.map(({ edge, peer }) => {
                                  const pp = parsedMap.get(peer.key);
                                  const pm = VISUAL_META[resolveVisualKind(peer, pp?.shortName)];
                                  const PIcon = pm.icon;
                                  return (
                                    <button
                                      key={`${edge.dst}-${edge.kind}`}
                                      type="button"
                                      onClick={() => onSelectNode(peer)}
                                      className="flex items-center gap-2 rounded-md border p-2 text-left text-xs transition-colors hover:bg-accent"
                                    >
                                      <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
                                      <span className={cn("flex size-5 shrink-0 items-center justify-center rounded", pm.iconBg)}>
                                        <PIcon className={cn("size-3", pm.iconText)} />
                                      </span>
                                      <span className={cn("min-w-0 flex-1 truncate font-mono font-medium", pm.text)}>
                                        {pp?.isManagedClass ? `${pp.moduleTitle}.${pp.shortName}` : peer.label}
                                      </span>
                                      <Badge variant="outline" className="text-[10px]">
                                        {EDGE_LABEL[edge.kind] ?? edge.kind}
                                      </Badge>
                                    </button>
                                  );
                                })}
                              </div>
                            </div>
                          )}
                        </section>
                      )}

                      {selectedNode.refs && selectedNode.refs.length > 0 && (
                        <section className="border-t pt-3">
                          <div className="mb-1.5 flex items-center justify-between gap-2">
                            <h4 className="text-xs font-medium text-muted-foreground">
                              {t("Linked findings & exploration ({count})", { count: selectedNode.refs.length })}
                            </h4>
                            <div className="flex items-center gap-1">
                              {onOpenFindings && selectedNode.refs.some((r) => r.kind === "finding") && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-1.5 text-[11px] text-rose-600"
                                  onClick={() => {
                                    onClose();
                                    onOpenFindings();
                                  }}
                                >
                                  <Bug className="size-3" />
                                  {t("Findings")}
                                </Button>
                              )}
                              {onOpenExploration && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-1.5 text-[11px]"
                                  onClick={() => {
                                    onClose();
                                    onOpenExploration();
                                  }}
                                >
                                  <Compass className="size-3" />
                                  {t("Exploration graph")}
                                </Button>
                              )}
                            </div>
                          </div>
                          <div className="flex flex-col gap-1.5">
                            {selectedNode.refs.map((r: RETopologyRefItem) => (
                              <div key={`${r.kind}-${r.id}`} className="rounded-md bg-muted/50 px-2.5 py-2 text-xs">
                                <span className="font-mono text-muted-foreground">
                                  {r.kind} #{r.id}
                                </span>
                                <p className="mt-0.5 leading-relaxed break-words">{r.summary}</p>
                              </div>
                            ))}
                          </div>
                        </section>
                      )}
                    </div>
                  </ScrollArea>
                </TabsContent>

                {canAnnotate && (
                  <TabsContent value="annotate" className="mt-0 min-h-0 min-w-0 flex-1">
                    <ScrollArea className="h-full">
                      <div className="flex flex-col gap-3 p-4">
                        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                          <div className="flex flex-col gap-1">
                            <span className="text-xs font-medium">{t("Rename symbol")}</span>
                            <Input
                              value={renamedTo}
                              onChange={(e) => setRenamedTo(e.target.value)}
                              className="h-8 font-mono text-xs"
                            />
                          </div>
                          <div className="flex flex-col gap-1">
                            <span className="text-xs font-medium">{t("Role label")}</span>
                            <Input
                              value={roleLabel}
                              onChange={(e) => setRoleLabel(e.target.value)}
                              className="h-8 text-xs"
                            />
                          </div>
                        </div>
                        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                          <div className="flex flex-col gap-1">
                            <span className="text-xs font-medium">{t("Status")}</span>
                            <Select value={annStatus} onValueChange={setAnnStatus}>
                              <SelectTrigger size="sm" className="h-8">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="hypothesis">{t("hypothesis")}</SelectItem>
                                <SelectItem value="observation">{t("observation")}</SelectItem>
                                <SelectItem value="verified">{t("verified (requires ref)")}</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="flex flex-col gap-1">
                            <span className="text-xs font-medium">{t("Evidence ref")}</span>
                            <Input
                              value={evidenceRef}
                              onChange={(e) => setEvidenceRef(e.target.value)}
                              placeholder="fact:12"
                              className="h-8 font-mono text-xs"
                            />
                          </div>
                        </div>
                        <div className="flex flex-col gap-1">
                          <span className="text-xs font-medium">{t("Analysis note")}</span>
                          <Textarea
                            value={comment}
                            onChange={(e) => setComment(e.target.value)}
                            rows={4}
                            className="text-xs"
                          />
                        </div>
                        <Button size="sm" onClick={saveNote} disabled={saving || !comment.trim()}>
                          {saving ? t("Saving…") : t("Save annotation")}
                        </Button>
                      </div>
                    </ScrollArea>
                  </TabsContent>
                )}
              </Tabs>
            </>
          );
        })()}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
// Main Binary Topology Inner Component
// ---------------------------------------------------------------------------
export interface TopologyFocus {
  artifactId?: number;
  nodeKey?: string;
  va: string;
  nonce: number;
}

interface TopoHistorySnapshot {
  viewMode: TopoViewMode;
  artifactId?: number;
  focusKey: string | null;
  focusVa: string;
}

function BinaryTopologyInner({
  taskId,
  initialFocus,
  onOpenInCode,
  onOpenExploration,
  onOpenFindings,
}: {
  taskId: string;
  initialFocus?: TopologyFocus | null;
  onOpenInCode?: (artifactId: number, target: { symbolId?: number; va?: string; name?: string }) => void;
  onOpenExploration?: () => void;
  onOpenFindings?: () => void;
}) {
  const rf = useReactFlow();
  const { fitView } = rf;
  const rfRef = React.useRef(rf);
  rfRef.current = rf;
  const canvasWrapRef = React.useRef<HTMLDivElement>(null);
  useTrackpadPinchZoom(canvasWrapRef, rfRef, { minZoom: 0.18, maxZoom: 1.75 });

  const [artifacts, setArtifacts] = React.useState<REArtifact[]>([]);
  // An incoming task-tab jump starts at the selected function, without a synthetic map history entry.
  const [artifactId, setArtifactId] = React.useState(initialFocus?.artifactId);
  const [viewMode, setViewMode] = React.useState<TopoViewMode>(initialFocus ? "callchain" : "architecture");
  const [focusKey, setFocusKey] = React.useState<string | null>(initialFocus?.nodeKey ?? null);
  const [focusVa, setFocusVa] = React.useState(initialFocus?.va ?? "");
  const [queryInput, setQueryInput] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [showCoverage, setShowCoverage] = React.useState(true);
  const [includeUnanalyzed, setIncludeUnanalyzed] = React.useState(true);
  const [includeNativeLibs, setIncludeNativeLibs] = React.useState(false);
  const [showExternalSurface, setShowExternalSurface] = React.useState(false);
  const [flowLayoutMode, setFlowLayoutMode] = React.useState<FlowLayoutMode>("grid");
  const [flowCompactOverride, setFlowCompactOverride] = React.useState<boolean | null>(null);

  const [topo, setTopo] = React.useState<REBinaryTopology | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [flowGraph, setFlowGraph] = React.useState<REFlowGraph | null>(null);
  const [flowProvenance, setFlowProvenance] = React.useState<REFlowProvenanceSummary | null>(null);
  const [flowLoaded, setFlowLoaded] = React.useState(false);
  const [selectedNode, setSelectedNode] = React.useState<RETopologyNode | null>(null);
  const [selectedClusterId, setSelectedClusterId] = React.useState<string | null>(null);
  const [hoveredClusterId, setHoveredClusterId] = React.useState<string | null>(null);
  const [selectedFlowStage, setSelectedFlowStage] = React.useState<REFlowStage | null>(null);
  const [hoveredFlowStageId, setHoveredFlowStageId] = React.useState<string | null>(null);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<AnyTopoRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);

  const sigRef = React.useRef("");
  const flowSigRef = React.useRef("");
  const fetchSeqRef = React.useRef(0);
  const artifactsSeqRef = React.useRef(0);
  const flowSeqRef = React.useRef(0);
  const lastInitialNonceRef = React.useRef(initialFocus?.nonce ?? 0);
  const lastFittedKeyRef = React.useRef("");
  const userPickedModeRef = React.useRef(Boolean(initialFocus));
  const prevTaskIdRef = React.useRef(taskId);
  const hasFlowRef = React.useRef(false);
  hasFlowRef.current = Boolean(flowGraph && flowGraph.stages.length > 0);

  // Tier 1 Navigation History inside Binary Topology
  const curSnapRef = React.useRef<TopoHistorySnapshot>({
    viewMode: "architecture",
    artifactId: undefined,
    focusKey: null,
    focusVa: "",
  });
  curSnapRef.current = { viewMode, artifactId, focusKey, focusVa };
  const topoBackRef = React.useRef<TopoHistorySnapshot[]>([]);
  const topoForwardRef = React.useRef<TopoHistorySnapshot[]>([]);

  const pushTopoSnap = React.useCallback((next: TopoHistorySnapshot) => {
    const cur = curSnapRef.current;
    if (
      cur.viewMode === next.viewMode &&
      cur.artifactId === next.artifactId &&
      cur.focusKey === next.focusKey &&
      cur.focusVa === next.focusVa
    ) {
      return;
    }
    topoBackRef.current = [...topoBackRef.current.slice(-29), { ...cur }];
    topoForwardRef.current = [];
  }, []);

  const applySnap = React.useCallback((snap: TopoHistorySnapshot) => {
    setViewMode(snap.viewMode);
    setArtifactId(snap.artifactId);
    setFocusKey(snap.focusKey);
    setFocusVa(snap.focusVa);
    setSelectedNode(null);
    setSelectedClusterId(null);
    setSelectedFlowStage(null);
    setHoveredFlowStageId(null);
  }, []);

  useAppNavHandler(NAV_PRIORITY_SUBTAB, (dir) => {
    if (dir === "back") {
      if (topoBackRef.current.length > 0) {
        const prev = topoBackRef.current[topoBackRef.current.length - 1];
        topoBackRef.current = topoBackRef.current.slice(0, -1);
        topoForwardRef.current = [...topoForwardRef.current.slice(-29), { ...curSnapRef.current }];
        applySnap(prev);
        return true;
      }
      if (curSnapRef.current.viewMode === "callchain" && !initialFocus) {
        topoForwardRef.current = [...topoForwardRef.current.slice(-29), { ...curSnapRef.current }];
        const fallbackMode: TopoViewMode = hasFlowRef.current ? "flow" : "architecture";
        applySnap({ viewMode: fallbackMode, artifactId: curSnapRef.current.artifactId, focusKey: null, focusVa: "" });
        return true;
      }
      return false;
    }
    if (topoForwardRef.current.length === 0) return false;
    const next = topoForwardRef.current[topoForwardRef.current.length - 1];
    topoForwardRef.current = topoForwardRef.current.slice(0, -1);
    topoBackRef.current = [...topoBackRef.current.slice(-29), { ...curSnapRef.current }];
    applySnap(next);
    return true;
  });

  React.useEffect(() => {
    const tmr = window.setTimeout(() => setQuery(queryInput), 180);
    return () => window.clearTimeout(tmr);
  }, [queryInput]);

  React.useEffect(() => {
    if (!initialFocus || initialFocus.nonce === lastInitialNonceRef.current) return;
    lastInitialNonceRef.current = initialFocus.nonce;
    userPickedModeRef.current = true;
    const nextAid = initialFocus.artifactId ?? artifactId;
    pushTopoSnap({ viewMode: "callchain", artifactId: nextAid, focusKey: initialFocus.nodeKey ?? null, focusVa: initialFocus.va });
    if (initialFocus.artifactId) setArtifactId(initialFocus.artifactId);
    setFocusVa(initialFocus.va);
    setFocusKey(initialFocus.nodeKey ?? null);
    setViewMode("callchain");
    setSelectedNode(null);
    setSelectedClusterId(null);
    setSelectedFlowStage(null);
  }, [initialFocus, artifactId, pushTopoSnap]);

  const refreshArtifacts = React.useCallback(() => {
    const seq = ++artifactsSeqRef.current;
    return api
      .reTaskArtifacts(taskId)
      .then((list) => {
        if (seq !== artifactsSeqRef.current) return;
        setArtifacts(list);
      })
      .catch(() => {
        if (seq !== artifactsSeqRef.current) return;
        setArtifacts([]);
      });
  }, [taskId]);

  React.useEffect(() => {
    if (prevTaskIdRef.current !== taskId) {
      prevTaskIdRef.current = taskId;
      userPickedModeRef.current = false;
      flowSigRef.current = "";
      artifactsSeqRef.current++;
      flowSeqRef.current++;
      setArtifacts([]);
      setFlowGraph(null);
      setFlowProvenance(null);
      setFlowLoaded(false);
      setSelectedFlowStage(null);
      setHoveredFlowStageId(null);
      setSelectedNode(null);
      setSelectedClusterId(null);
      setViewMode("architecture");
      setArtifactId(undefined);
      setIncludeUnanalyzed(true);
    }
  }, [taskId]);

  const artifactNameById = React.useMemo(() => {
    const map = new Map<number, string>();
    for (const a of artifacts) {
      map.set(a.id, a.filename || `artifact-${a.id}`);
    }
    return map;
  }, [artifacts]);

  const fetchFlow = React.useCallback(
    (silent = false) => {
      const seq = ++flowSeqRef.current;
      return api
        .reGetFlowGraph(taskId, false)
        .then((res) => {
          if (seq !== flowSeqRef.current) return;
          const fg = res?.flow_graph ?? null;
          const prov = res?.provenance ?? null;
          const stages = fg?.stages ?? [];
          const edges = fg?.edges ?? [];
          const valid = fg && stages.length > 0 ? { ...fg, stages, edges } : null;
          const nextSig = valid
            ? JSON.stringify([
                valid.title,
                valid.updated_at ?? "",
                stages.length,
                edges.length,
                valid.summary_bar ?? "",
                prov?.backed_confirmed_stages ?? 0,
                prov?.backed_confirmed_edges ?? 0,
              ])
            : "null";
          if (!silent || nextSig !== flowSigRef.current) {
            flowSigRef.current = nextSig;
            setFlowGraph(valid);
            setFlowProvenance(valid ? prov : null);
          }
          setFlowLoaded(true);
          if (valid && !userPickedModeRef.current && !initialFocus?.va) {
            setViewMode((cur) => (cur === "callchain" ? cur : "flow"));
          }
        })
        .catch(() => {
          if (seq !== flowSeqRef.current) return;
          setFlowLoaded(true);
        });
    },
    [taskId, initialFocus?.va],
  );

  const fetchTopo = React.useCallback(
    (silent = false) => {
      const reqSeq = ++fetchSeqRef.current;
      if (!silent) setLoading(true);
      return api
        .reTaskTopology(taskId, { artifactId, focusVa: focusVa || undefined })
        .then((res) => {
          if (reqSeq !== fetchSeqRef.current) return;
          const nextSig = JSON.stringify([
            res.artifact_id,
            res.focus_va,
            res.nodes.length,
            res.edges.length,
            res.nodes.slice(0, 20).map((n) => [n.key, n.label, n.annotated]),
          ]);
          if (silent && nextSig === sigRef.current) return;
          sigRef.current = nextSig;
          setTopo(res);
        })
        .catch(() => {
          /* preserve last good state */
        })
        .finally(() => {
          if (!silent && reqSeq === fetchSeqRef.current) setLoading(false);
        });
    },
    [taskId, artifactId, focusVa],
  );

  // Flow and the artifact list are task-wide. Selecting a map node only
  // changes the topology query, not these two resources.
  const fetchHeader = React.useCallback(
    (silent = false) => Promise.all([refreshArtifacts(), fetchFlow(silent)]),
    [refreshArtifacts, fetchFlow],
  );
  React.useEffect(() => {
    void fetchHeader();
    return setVisibleInterval(() => fetchHeader(true), 12000);
  }, [fetchHeader]);

  // Wait for the default view decision before building a potentially large
  // call map. An explicit jump to a function can start immediately.
  const needsMap = viewMode === "callchain" || (viewMode === "architecture" && flowLoaded);
  React.useEffect(() => {
    if (!needsMap) return;
    sigRef.current = "";
    void fetchTopo();
    return setVisibleInterval(() => fetchTopo(true), 12000);
  }, [fetchTopo, needsMap]);

  const [refreshing, setRefreshing] = React.useState(false);
  const refreshView = async () => {
    setRefreshing(true);
    try {
      await Promise.all([fetchHeader(), needsMap ? fetchTopo() : undefined]);
    } finally {
      setRefreshing(false);
    }
  };

  const arch = React.useMemo(() => {
    if (!topo) {
      return {
        clusters: [] as ModuleCluster[],
        bundledEdges: [] as BundledEdge[],
        surfaceApiNode: undefined,
        surfaceStrNode: undefined,
        nodeToCluster: new Map<string, string>(),
        parsedMap: new Map<string, ParsedSymbol>(),
        totalFnNodes: 0,
        analyzedFnCount: 0,
        hiddenHelperNodes: 0,
        focusAnalyzedActive: false,
        isMultiArtifact: false,
      };
    }
    return buildModuleClusters(topo.nodes, topo.edges, {
      query,
      includeUnanalyzed,
      includeNativeLibs,
      showExternalSurface,
      artifactNameById,
    });
  }, [topo, query, includeUnanalyzed, includeNativeLibs, showExternalSurface, artifactNameById]);

  const hoverCtxValue = React.useMemo<TopoHoverContextValue>(() => {
    const activeId = hoveredClusterId ?? selectedClusterId;
    const connectedSet = new Set<string>();
    if (activeId) {
      connectedSet.add(activeId);
      for (const e of arch.bundledEdges) {
        if (e.src === activeId) connectedSet.add(e.dst);
        if (e.dst === activeId) connectedSet.add(e.src);
      }
    }
    return {
      hoveredId: activeId,
      connectedSet,
      showInlineCallbackLabels: arch.bundledEdges.length <= 28,
      setHoveredId: setHoveredClusterId,
    };
  }, [hoveredClusterId, selectedClusterId, arch.bundledEdges]);

  const focusedNode = React.useMemo(() => {
    if (!topo) return null;
    const fns = topo.nodes.filter((n) => n.kind === "function" || n.kind === "entry");
    if (fns.length === 0) return null;
    if (focusKey) {
      const exact = fns.find((n) => n.key === focusKey);
      if (exact) return exact;
    }
    if (focusVa) {
      const fv = focusVa.toLowerCase();
      const byVa = fns.find((n) => n.va !== undefined && fmtHex(n.va).toLowerCase() === fv);
      if (byVa) return byVa;
      const byName = fns.find((n) => n.label.toLowerCase().includes(fv));
      if (byName) return byName;
    }
    if (topo.focus_va !== undefined) {
      const bySrv = fns.find((n) => n.va === topo.focus_va);
      if (bySrv) return bySrv;
    }
    return [...fns].sort((a, b) => functionPriorityScore(b) - functionPriorityScore(a))[0];
  }, [topo, focusKey, focusVa]);

  const handleOpenCodeForNode = React.useCallback(
    (node: RETopologyNode) => {
      if (!onOpenInCode || !node.artifact_id) return;
      onOpenInCode(node.artifact_id, {
        symbolId: node.symbol_id,
        va: node.va !== undefined ? fmtHex(node.va) : undefined,
        name: node.label,
      });
    },
    [onOpenInCode],
  );

  const hasFlow = Boolean(flowGraph && flowGraph.stages.length > 0);

  const filteredFlowGraph = React.useMemo<REFlowGraph | null>(() => {
    if (!flowGraph || flowGraph.stages.length === 0) return null;
    const q = query.trim().toLowerCase();
    if (!q) return flowGraph;
    const kept = flowGraph.stages.filter((s) => {
      const hay = [
        s.title,
        s.phase,
        s.action,
        s.technique,
        s.symbol_name,
        s.va,
        ...(s.details ?? []),
        ...(s.artifacts ?? []),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    const keptSet = new Set(kept.map((s) => s.id));
    return {
      ...flowGraph,
      stages: kept,
      edges: (flowGraph.edges ?? []).filter((e) => keptSet.has(e.from) && keptSet.has(e.to)),
    };
  }, [flowGraph, query]);

  const flowHoverCtxValue = React.useMemo<FlowHoverContextValue>(() => {
    const activeId = hoveredFlowStageId ?? selectedFlowStage?.id ?? null;
    const connectedSet = new Set<string>();
    if (activeId && filteredFlowGraph) {
      connectedSet.add(activeId);
      for (const e of filteredFlowGraph.edges ?? []) {
        if (e.from === activeId) connectedSet.add(e.to);
        if (e.to === activeId) connectedSet.add(e.from);
      }
    }
    return {
      hoveredId: activeId,
      connectedSet,
      setHoveredId: setHoveredFlowStageId,
    };
  }, [hoveredFlowStageId, selectedFlowStage, filteredFlowGraph]);

  const handleFlowJumpCode = React.useCallback(
    (stage: REFlowStage, targetAid: number) => {
      if (!onOpenInCode || !targetAid) return;
      onOpenInCode(targetAid, {
        va: stage.va || undefined,
        name: stage.symbol_name || undefined,
      });
    },
    [onOpenInCode],
  );

  const handleFlowJumpCallChain = React.useCallback(
    (stage: REFlowStage, targetAid?: number) => {
      if (!stage.va) return;
      userPickedModeRef.current = true;
      const nextAid = targetAid ?? artifactId;
      pushTopoSnap({ viewMode: "callchain", artifactId: nextAid, focusKey: null, focusVa: stage.va });
      if (targetAid) setArtifactId(targetAid);
      setFocusKey(null);
      setFocusVa(stage.va);
      setViewMode("callchain");
      setSelectedFlowStage(null);
      setSelectedNode(null);
      setSelectedClusterId(null);
    },
    [artifactId, pushTopoSnap],
  );

  const handleFocusMethod = React.useCallback(
    (node: RETopologyNode) => {
      userPickedModeRef.current = true;
      const nextVa = node.va !== undefined ? fmtHex(node.va) : "";
      const nextAid = node.artifact_id ?? artifactId;
      pushTopoSnap({ viewMode: "callchain", artifactId: nextAid, focusKey: node.key, focusVa: nextVa });
      setViewMode("callchain");
      setFocusKey(node.key);
      if (nextVa) setFocusVa(nextVa);
      setSelectedNode(null);
      setSelectedClusterId(null);
      setSelectedFlowStage(null);
    },
    [artifactId, pushTopoSnap],
  );

  const effectiveFlowCompact = flowCompactOverride ?? ((filteredFlowGraph?.stages?.length ?? 0) >= 6);
  const layoutKey = `${viewMode}|${flowLayoutMode}|${effectiveFlowCompact}|${artifactId ?? topo?.artifact_id ?? 0}|${focusedNode?.key ?? ""}|${query}|${includeUnanalyzed}|${includeNativeLibs}|${showExternalSurface}|${flowGraph?.updated_at ?? ""}|${filteredFlowGraph?.stages?.length ?? 0}`;

  React.useEffect(() => {
    if (viewMode === "flow") {
      if (!filteredFlowGraph || filteredFlowGraph.stages.length === 0) {
        setRfNodes([]);
        setRfEdges([]);
        return;
      }
      const dag = layoutExecutionFlowDAG(filteredFlowGraph, {
        mode: flowLayoutMode,
        compact: effectiveFlowCompact,
      });
      const phaseNodes: AnyTopoRFNode[] = dag.phaseLanes.map((pl) => ({
        id: pl.id,
        type: "flowPhase",
        position: { x: pl.x, y: pl.y },
        selectable: false,
        draggable: false,
        data: {
          label: pl.label,
          count: pl.count,
          width: pl.width,
          height: pl.height,
        },
      }));
      const stageNodes: AnyTopoRFNode[] = filteredFlowGraph.stages.map((st) => ({
        id: st.id,
        type: "flowStage",
        position: dag.pos.get(st.id) ?? { x: 0, y: 0 },
        data: {
          stage: st,
          compact: effectiveFlowCompact,
          inPorts: dag.inPorts.get(st.id) ?? [],
          outPorts: dag.outPorts.get(st.id) ?? [],
          resolvedArtifactId: resolveFlowStageArtifactId(st, artifacts, artifactId ?? topo?.artifact_id),
          provenance: flowProvenance,
          onSelect: (s) => {
            setSelectedNode(null);
            setSelectedClusterId(null);
            setSelectedFlowStage(s);
          },
          onJumpCode: onOpenInCode ? handleFlowJumpCode : undefined,
          onJumpCallChain: handleFlowJumpCallChain,
        } satisfies FlowStageNodeData,
      }));
      const nextNodes: AnyTopoRFNode[] = [...phaseNodes, ...stageNodes];
      const nextEdges: RFEdge[] = dag.routed.map((re) => ({
        id: re.id,
        source: re.edge.from,
        target: re.edge.to,
        sourceHandle: re.sourceHandle,
        targetHandle: re.targetHandle,
        type: "flowTrans",
        data: {
          from: re.edge.from,
          to: re.edge.to,
          label: re.edge.label ?? "",
          kind: re.kind,
          routeKind: re.routeKind,
          inferred: (re.edge.status || "").toLowerCase() === "inferred",
          exitBusY: re.exitBusY,
          entryBusY: re.entryBusY,
          corridorX: re.corridorX,
          corridorFrac: re.corridorFrac,
        } satisfies FlowTransitionEdgeData,
      }));
      setRfNodes(nextNodes);
      setRfEdges(nextEdges);
    } else if (!topo) {
      setRfNodes([]);
      setRfEdges([]);
      return;
    } else if (viewMode === "architecture") {
      const dag = layoutArchitectureDAG(arch.clusters, arch.bundledEdges, arch.surfaceApiNode, arch.surfaceStrNode);
      const nextNodes: AnyTopoRFNode[] = arch.clusters.map((c) => ({
        id: c.id,
        type: "moduleCluster",
        position: dag.pos.get(c.id) ?? { x: 0, y: 0 },
        data: {
          cluster: c,
          showCoverage,
          isMultiArtifact: arch.isMultiArtifact,
          inPorts: dag.inPorts.get(c.id) ?? [],
          outPorts: dag.outPorts.get(c.id) ?? [],
          onSelectMethod: (n) => {
            setSelectedClusterId(null);
            setSelectedNode(n);
          },
          onFocusMethod: handleFocusMethod,
          onOpenCode: onOpenInCode ? handleOpenCodeForNode : undefined,
          onInspectCluster: (cl) => {
            setSelectedNode(null);
            setSelectedClusterId(cl.id);
          },
        },
      }));

      if (dag.standaloneHeaderY !== undefined) {
        const standaloneCount = arch.clusters.filter(
          (c) => (dag.inPorts.get(c.id)?.length ?? 0) === 0 && (dag.outPorts.get(c.id)?.length ?? 0) === 0,
        ).length;
        if (standaloneCount > 0) {
          const hdrW = Math.max(318, Math.min(720, dag.standaloneGridW));
          nextNodes.push({
            id: "hdr:standalone",
            type: "colHeader",
            position: { x: Math.round(-hdrW / 2), y: dag.standaloneHeaderY },
            selectable: false,
            draggable: false,
            data: {
              label: arch.focusAnalyzedActive
                ? t("Indirect / Callback & Component Handlers")
                : t("Standalone / Utility Modules"),
              count: standaloneCount,
              width: hdrW,
            },
          });
        }
      }

      if (arch.surfaceApiNode) {
        nextNodes.push({
          id: arch.surfaceApiNode.id,
          type: "surfaceSummary",
          position: dag.pos.get(arch.surfaceApiNode.id) ?? { x: 0, y: 0 },
          data: {
            kind: "api",
            items: arch.surfaceApiNode.items,
            inPorts: dag.inPorts.get(arch.surfaceApiNode.id) ?? [],
            onSelectNode: (n) => {
              setSelectedClusterId(null);
              setSelectedNode(n);
            },
          },
        });
      }
      if (arch.surfaceStrNode) {
        nextNodes.push({
          id: arch.surfaceStrNode.id,
          type: "surfaceSummary",
          position: dag.pos.get(arch.surfaceStrNode.id) ?? { x: 0, y: 0 },
          data: {
            kind: "string",
            items: arch.surfaceStrNode.items,
            inPorts: dag.inPorts.get(arch.surfaceStrNode.id) ?? [],
            onSelectNode: (n) => {
              setSelectedClusterId(null);
              setSelectedNode(n);
            },
          },
        });
      }

      const nextEdges: RFEdge[] = dag.routed.map((re) => ({
        id: re.edge.id,
        source: re.edge.src,
        target: re.edge.dst,
        sourceHandle: re.sourceHandle,
        targetHandle: re.targetHandle,
        type: "topoOrtho",
        data: {
          src: re.edge.src,
          dst: re.edge.dst,
          count: re.edge.count,
          kind: re.edge.kind,
          isBack: re.isBack,
          exitBusY: re.exitBusY,
          entryBusY: re.entryBusY,
          corridorX: re.corridorX,
        } satisfies TopoOrthoEdgeData,
      }));

      setRfNodes(nextNodes);
      setRfEdges(nextEdges);
    } else if (focusedNode) {
      // Mode 2: Full 3-Column Call Chain Ego Graph (includes ALL direct callers/callees/APIs/strings!)
      const byKey = new Map(topo.nodes.map((n) => [n.key, n]));
      const callers: { node: RETopologyNode; kind: string }[] = [];
      const callees: { node: RETopologyNode; kind: string }[] = [];
      const signals: { node: RETopologyNode; kind: string }[] = [];
      const seenCallers = new Set<string>();
      const seenCallees = new Set<string>();
      const seenSignals = new Set<string>();

      for (const e of topo.edges) {
        if (e.dst === focusedNode.key && e.src !== focusedNode.key && !seenCallers.has(e.src)) {
          const peer = byKey.get(e.src);
          if (peer && (peer.kind === "function" || peer.kind === "entry")) {
            seenCallers.add(e.src);
            callers.push({ node: peer, kind: e.kind });
          }
        }
        if (e.src === focusedNode.key && e.dst !== focusedNode.key) {
          const peer = byKey.get(e.dst);
          if (!peer) continue;
          if ((peer.kind === "function" || peer.kind === "entry") && !seenCallees.has(e.dst)) {
            seenCallees.add(e.dst);
            callees.push({ node: peer, kind: e.kind });
          } else if ((peer.kind === "api" || peer.kind === "string") && !seenSignals.has(e.dst)) {
            seenSignals.add(e.dst);
            signals.push({ node: peer, kind: e.kind });
          }
        }
      }

      // Prioritize annotated/key callers & callees at the top of each column
      callers.sort((a, b) => functionPriorityScore(b.node) - functionPriorityScore(a.node));
      callees.sort((a, b) => functionPriorityScore(b.node) - functionPriorityScore(a.node));

      const fallbackParsed = (n: RETopologyNode): ParsedSymbol =>
        arch.parsedMap.get(n.key) ?? {
          shortName: n.label,
          moduleKey: n.key,
          moduleTitle: VISUAL_META[resolveVisualKind(n)].shortLabel,
          namespace: "",
          isClassRoot: false,
          isManagedClass: false,
        };

      const cappedCallers = callers.slice(0, 14);
      const rightItems = [...callees.slice(0, 12), ...signals.slice(0, 8)];

      const ROW_STEP = 96;
      const maxRows = Math.max(1, cappedCallers.length, rightItems.length);
      const centerY = 44 + Math.floor(((maxRows - 1) * ROW_STEP) / 2);

      const nextNodes: AnyTopoRFNode[] = [
        { id: "hdr:callers", type: "colHeader", position: { x: 0, y: 0 }, selectable: false, draggable: false, data: { label: t("Upstream Callers"), count: callers.length } },
        { id: "hdr:center", type: "colHeader", position: { x: 380, y: 0 }, selectable: false, draggable: false, data: { label: t("Focused Function"), count: 1, width: 330 } },
        { id: "hdr:callees", type: "colHeader", position: { x: 806, y: 0 }, selectable: false, draggable: false, data: { label: t("Callees, APIs & Strings"), count: callees.length + signals.length } },
        {
          id: focusedNode.key,
          type: "egoCard",
          position: { x: 380, y: centerY },
          data: {
            node: focusedNode,
            parsed: fallbackParsed(focusedNode),
            rolePosition: "center",
            onInspect: (n) => setSelectedNode(n),
            onRecenter: handleFocusMethod,
            onOpenCode: onOpenInCode ? handleOpenCodeForNode : undefined,
          },
        },
      ];

      const nextEdges: RFEdge[] = [];

      cappedCallers.forEach(({ node: cn, kind }, idx) => {
        const isCb = kind === "callback";
        nextNodes.push({
          id: cn.key,
          type: "egoCard",
          position: { x: 0, y: 44 + idx * ROW_STEP },
          data: {
            node: cn,
            parsed: fallbackParsed(cn),
            rolePosition: "caller",
            onInspect: (n) => setSelectedNode(n),
            onRecenter: handleFocusMethod,
          },
        });
        nextEdges.push({
          id: `ego:${cn.key}->${focusedNode.key}`,
          source: cn.key,
          target: focusedNode.key,
          type: "smoothstep",
          label: isCb ? "hook" : undefined,
          labelStyle: { fontSize: 9, fill: "#06b6d4", fontWeight: 600 },
          labelBgStyle: { fill: "var(--card)", fillOpacity: 0.9 },
          style: {
            stroke: isCb ? "#06b6d4" : "#38bdf8",
            strokeWidth: 1.5,
            strokeDasharray: isCb ? "5 3" : undefined,
            opacity: 0.8,
          },
          markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color: isCb ? "#06b6d4" : "#38bdf8" },
        });
      });

      rightItems.forEach(({ node: rn, kind }, idx) => {
        const isSig = rn.kind === "api" || rn.kind === "string";
        const isCb = kind === "callback";
        const color =
          rn.kind === "api" ? "#d946ef" : rn.kind === "string" ? "#d97706" : isCb ? "#06b6d4" : "#10b981";
        nextNodes.push({
          id: rn.key,
          type: "egoCard",
          position: { x: 806, y: 44 + idx * ROW_STEP },
          data: {
            node: rn,
            parsed: fallbackParsed(rn),
            rolePosition: isSig ? "signal" : "callee",
            onInspect: (n) => setSelectedNode(n),
            onRecenter: handleFocusMethod,
          },
        });
        nextEdges.push({
          id: `ego:${focusedNode.key}->${rn.key}`,
          source: focusedNode.key,
          target: rn.key,
          type: "smoothstep",
          label: isCb ? "hook" : undefined,
          labelStyle: { fontSize: 9, fill: "#06b6d4", fontWeight: 600 },
          labelBgStyle: { fill: "var(--card)", fillOpacity: 0.9 },
          style: {
            stroke: color,
            strokeWidth: 1.5,
            strokeDasharray: isSig || isCb ? "5 3" : undefined,
            opacity: 0.8,
          },
          markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color },
        });
      });

      setRfNodes(nextNodes);
      setRfEdges(nextEdges);
    } else {
      setRfNodes([]);
      setRfEdges([]);
    }

    if (lastFittedKeyRef.current !== layoutKey) {
      lastFittedKeyRef.current = layoutKey;
      window.setTimeout(() => {
        void fitView({ padding: 0.1, duration: 220, maxZoom: 1.05 });
      }, 45);
    }
  }, [
    topo,
    viewMode,
    flowLayoutMode,
    effectiveFlowCompact,
    arch,
    filteredFlowGraph,
    flowProvenance,
    artifacts,
    artifactId,
    focusedNode,
    showCoverage,
    layoutKey,
    fitView,
    handleFlowJumpCode,
    handleFlowJumpCallChain,
    handleFocusMethod,
    handleOpenCodeForNode,
    onOpenInCode,
    setRfNodes,
    setRfEdges,
  ]);

  const activeCluster = React.useMemo(
    () => (selectedClusterId ? arch.clusters.find((c) => c.id === selectedClusterId) ?? null : null),
    [selectedClusterId, arch.clusters],
  );

  const executableStages = React.useMemo(
    () => artifacts.filter((a) => ["pe", "elf", "mach-o", "macho", "wasm", "apk", "dex"].includes((a.format || "").toLowerCase())),
    [artifacts],
  );
  const showAllStagesPill = artifacts.length >= 2;
  const isAllStagesActive = artifactId === undefined && (topo?.artifact_id === 0 || topo?.artifact_id === undefined || showAllStagesPill);
  const isEmptyFlow = viewMode === "flow" && flowLoaded && !hasFlow;
  const isEmptyFlowSearch = viewMode === "flow" && hasFlow && (filteredFlowGraph?.stages.length ?? 0) === 0;
  const isEmptyBinaryGraph = viewMode !== "flow" && !loading && topo !== null && arch.totalFnNodes === 0;
  const isEmptySearch =
    (!loading && topo !== null && arch.totalFnNodes > 0 && arch.clusters.length === 0 && viewMode === "architecture") ||
    isEmptyFlowSearch;

  return (
    <Card className="flex h-full min-h-0 flex-1 flex-col gap-0 overflow-hidden rounded-none border-0 py-0 shadow-none">
      {/* Top Toolbar */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1.5">
        <div className="inline-flex h-8 items-center rounded-md border bg-muted/40 p-0.5">
          <button
            type="button"
            onClick={() => {
              userPickedModeRef.current = true;
              if (viewMode === "flow") return;
              pushTopoSnap({ viewMode: "flow", artifactId, focusKey: null, focusVa: "" });
              setViewMode("flow");
              setSelectedNode(null);
              setSelectedClusterId(null);
              setSelectedFlowStage(null);
            }}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded px-2.5 text-xs font-medium transition-colors",
              viewMode === "flow" ? "bg-background text-foreground shadow-2xs" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <WorkflowIcon className="size-3.5" />
            {t("Execution Flow")}
            {hasFlow && (
              <span className="rounded bg-muted px-1 py-0 font-mono text-[9.5px] leading-[14px] text-muted-foreground">
                {flowGraph!.stages.length}
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => {
              userPickedModeRef.current = true;
              if (viewMode === "architecture") return;
              pushTopoSnap({ viewMode: "architecture", artifactId, focusKey: null, focusVa: "" });
              setViewMode("architecture");
              setFocusKey(null);
              setFocusVa("");
              setSelectedFlowStage(null);
            }}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded px-2.5 text-xs font-medium transition-colors",
              viewMode === "architecture" ? "bg-background text-foreground shadow-2xs" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <BoxesIcon className="size-3.5" />
            {t("Call Map")}
          </button>
        </div>

        <div className="relative min-w-52 flex-1 max-w-xs">
          <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && queryInput.trim()) {
                const raw = queryInput.trim();
                const rl = raw.toLowerCase();
                if (viewMode === "flow" && flowGraph) {
                  const stageHit = flowGraph.stages.find(
                    (s) =>
                      (s.va && s.va.toLowerCase() === rl) ||
                      (s.symbol_name && s.symbol_name.toLowerCase().includes(rl)) ||
                      s.title.toLowerCase().includes(rl),
                  );
                  if (stageHit) {
                    setSelectedFlowStage(stageHit);
                    return;
                  }
                }
                const match = topo?.nodes.find(
                  (n) =>
                    (n.kind === "function" || n.kind === "entry") &&
                    (n.label.toLowerCase().includes(rl) ||
                      (n.va !== undefined && fmtHex(n.va).toLowerCase() === rl)),
                );
                if (match) {
                  handleFocusMethod(match);
                  setQueryInput("");
                } else if (/^0x[0-9a-fA-F]+$/.test(raw)) {
                  userPickedModeRef.current = true;
                  pushTopoSnap({ viewMode: "callchain", artifactId, focusKey: null, focusVa: raw });
                  setFocusVa(raw);
                  setFocusKey(null);
                  setViewMode("callchain");
                  setSelectedFlowStage(null);
                  setQueryInput("");
                }
              }
            }}
            placeholder={
              viewMode === "flow"
                ? t("Filter step, phase, symbol, or 0xVA")
                : t("Filter function, summary, API, or 0xVA")
            }
            className="h-8 pl-8 pr-7 text-xs"
          />
          {queryInput && (
            <button
              type="button"
              onClick={() => setQueryInput("")}
              className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
            >
              <XIcon className="size-3.5" />
            </button>
          )}
        </div>

        {viewMode === "flow" && (
          <div className="flex items-center gap-1.5">
            <div className="flex items-center rounded-md border bg-muted/40 p-0.5">
              <button
                type="button"
                onClick={() => setFlowLayoutMode("grid")}
                className={cn(
                  "inline-flex h-7 items-center gap-1 rounded px-2 text-xs font-medium transition-colors",
                  flowLayoutMode === "grid"
                    ? "bg-background text-foreground shadow-2xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
                title={t("2D Phase Grid layout (fits multi-stage flows cleanly on one screen)")}
              >
                <LayoutGridIcon className="size-3.5" />
                {t("Grid")}
              </button>
              <button
                type="button"
                onClick={() => setFlowLayoutMode("vertical")}
                className={cn(
                  "inline-flex h-7 items-center gap-1 rounded px-2 text-xs font-medium transition-colors",
                  flowLayoutMode === "vertical"
                    ? "bg-background text-foreground shadow-2xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
                title={t("Classic top-to-bottom DAG layout")}
              >
                <Rows3Icon className="size-3.5" />
                {t("Vertical")}
              </button>
            </div>
            <Button
              variant={effectiveFlowCompact ? "secondary" : "outline"}
              size="sm"
              className="h-8 px-2.5 text-xs"
              onClick={() => setFlowCompactOverride(!effectiveFlowCompact)}
              title={effectiveFlowCompact ? t("Switch to detailed cards (3 bullets)") : t("Switch to compact cards (overview)")}
            >
              {effectiveFlowCompact ? t("Compact") : t("Detailed")}
            </Button>
          </div>
        )}

        {viewMode !== "flow" && (
        <Popover>
          <PopoverTrigger asChild>
            <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs">
              <Layers className="size-3.5" />
              {t("Layers")}
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-72 p-3 text-xs">
            <div className="mb-2 font-semibold text-foreground">{t("Topology Display Layers")}</div>
            <div className="flex flex-col gap-2">
              <button
                type="button"
                onClick={() => setIncludeUnanalyzed((v) => !v)}
                disabled={arch.analyzedFnCount < 3}
                className="flex items-center justify-between rounded-md border px-2.5 py-1.5 hover:bg-accent disabled:opacity-60"
              >
                <span className="flex items-center gap-1.5">
                  <FilterIcon className="size-3.5 text-sky-500" />
                  <span>
                    {t("Unanalyzed helpers")}
                    {arch.focusAnalyzedActive && arch.hiddenHelperNodes > 0 && (
                      <span className="ml-1 font-mono text-[10px] text-muted-foreground">
                        (+{arch.hiddenHelperNodes})
                      </span>
                    )}
                  </span>
                </span>
                <Badge
                  variant={includeUnanalyzed || arch.analyzedFnCount < 3 ? "default" : "outline"}
                  className="text-[10px]"
                >
                  {arch.analyzedFnCount < 3 ? "AUTO" : includeUnanalyzed ? "ON" : "OFF"}
                </Badge>
              </button>
              <button
                type="button"
                onClick={() => setShowCoverage((v) => !v)}
                className="flex items-center justify-between rounded-md border px-2.5 py-1.5 hover:bg-accent"
              >
                <span className="flex items-center gap-1.5">
                  {showCoverage ? <Eye className="size-3.5 text-emerald-500" /> : <EyeOff className="size-3.5" />}
                  {t("Verification & findings")}
                </span>
                <Badge variant={showCoverage ? "default" : "outline"} className="text-[10px]">
                  {showCoverage ? "ON" : "OFF"}
                </Badge>
              </button>
              <button
                type="button"
                onClick={() => setShowExternalSurface((v) => !v)}
                className="flex items-center justify-between rounded-md border px-2.5 py-1.5 hover:bg-accent"
              >
                <span className="flex items-center gap-1.5">
                  <PlugZap className="size-3.5 text-fuchsia-500" />
                  {t("External APIs & strings")}
                </span>
                <Badge variant={showExternalSurface ? "default" : "outline"} className="text-[10px]">
                  {showExternalSurface ? "ON" : "OFF"}
                </Badge>
              </button>
              <button
                type="button"
                onClick={() => setIncludeNativeLibs((v) => !v)}
                disabled={arch.focusAnalyzedActive}
                className="flex items-center justify-between rounded-md border px-2.5 py-1.5 hover:bg-accent disabled:opacity-50"
                title={arch.focusAnalyzedActive ? t("Turn on Unanalyzed helpers to browse linked libraries") : undefined}
              >
                <span className="flex items-center gap-1.5">
                  <Layers className="size-3.5 text-cyan-500" />
                  {t("Linked libraries")}
                </span>
                <Badge variant={includeNativeLibs ? "default" : "outline"} className="text-[10px]">
                  {includeNativeLibs ? "ON" : "OFF"}
                </Badge>
              </button>
            </div>

            <div className="mt-3 border-t pt-2.5">
              <div className="mb-1.5 text-[11px] font-semibold text-muted-foreground">
                {t("Disassembler Symbol Colors")}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {DISASM_LEGEND_ORDER.map((k) => {
                  const m = VISUAL_META[k];
                  return (
                    <div key={k} className="flex items-center gap-1.5 text-[11px]">
                      <span className={cn("size-2 shrink-0 rounded-full", m.dot)} />
                      <span className={cn("truncate font-medium", m.text)}>{m.shortLabel}</span>
                    </div>
                  );
                })}
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-3 border-t border-border/50 pt-2 text-[10.5px] text-muted-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block w-4 border-t-2 border-slate-500" />
                  {t("calls")}
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block w-4 border-t-2 border-dashed border-cyan-500" />
                  {t("hook / callback")}
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block w-4 border-t-2 border-dashed border-amber-500" />
                  {t("back / unpack")}
                </span>
              </div>
            </div>
          </PopoverContent>
        </Popover>
        )}

        <div className="ml-auto flex items-center gap-2">
          {viewMode === "flow" && filteredFlowGraph && (
            <div className="hidden items-center gap-1.5 text-xs text-muted-foreground tabular-nums lg:flex">
              <span>
                <strong className="text-foreground">{filteredFlowGraph.stages.length}</strong> {t("steps")}
              </span>
              <span>·</span>
              <span>
                <strong className="text-foreground">{filteredFlowGraph.edges.length}</strong> {t("transitions")}
              </span>
            </div>
          )}
          {topo && viewMode === "architecture" && arch.totalFnNodes > 0 && (
            <div className="hidden items-center gap-2 text-xs text-muted-foreground tabular-nums lg:flex">
              <span>
                <strong className="text-foreground">{arch.clusters.length}</strong>{" "}
                {arch.focusAnalyzedActive ? t("key cards") : t("modules")}
              </span>
              {arch.hiddenHelperNodes > 0 && arch.focusAnalyzedActive && (
                <button
                  type="button"
                  onClick={() => setIncludeUnanalyzed(true)}
                  className="inline-flex items-center gap-1 rounded-md border border-border/70 bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground transition-colors hover:border-border hover:text-foreground"
                  title={t("Click to reveal unanalyzed sub_* helper functions")}
                >
                  <SparklesIcon className="size-3 text-emerald-500" />
                  {t("{count} noise hidden", { count: arch.hiddenHelperNodes })}
                </button>
              )}
              {includeUnanalyzed && arch.analyzedFnCount >= 3 && (
                <button
                  type="button"
                  onClick={() => setIncludeUnanalyzed(false)}
                  className="inline-flex items-center gap-1 rounded-md border border-primary/30 bg-primary/10 px-2 py-0.5 text-[11px] font-medium text-primary hover:bg-primary/15"
                >
                  {t("Focus key flow")}
                </button>
              )}
            </div>
          )}
          {topo && viewMode === "callchain" && (
            <span className="hidden text-xs text-muted-foreground lg:inline">
              <strong className="text-foreground">{t("3-column Call Chain")}</strong> · {t("Double-click neighbor to step")}
            </span>
          )}
          <Button variant="outline" size="icon-sm" onClick={refreshView} disabled={refreshing} title={t("Refresh")}>
            <RefreshCwIcon className={cn((refreshing || !flowLoaded || (needsMap && loading)) && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Sub-bar: Execution Flow Summary OR Call Chain Breadcrumb OR Multi-Stage Binary Pipeline */}
      {viewMode === "flow" && flowGraph ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-muted/20 px-4 py-1.5 text-xs">
          <span className="font-semibold text-foreground">{flowGraph.title}</span>
          {flowProvenance && flowProvenance.total_confirmed_stages > 0 && (
            <Badge
              variant="outline"
              className={cn(
                "h-5 px-1.5 font-mono text-[10px] font-medium",
                flowProvenance.backed_confirmed_stages === flowProvenance.total_confirmed_stages &&
                  flowProvenance.backed_confirmed_edges === flowProvenance.total_confirmed_edges
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                  : "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
              )}
              title={
                flowProvenance.is_legacy
                  ? t("Legacy flow saved without task evidence_refs")
                  : t("Confirmed stages/edges backed by verified task evidence_refs")
              }
            >
              {flowProvenance.is_legacy
                ? t("Legacy · 0/{total} backed", { total: flowProvenance.total_confirmed_stages })
                : t("{backed}/{total} stages backed", {
                    backed: flowProvenance.backed_confirmed_stages,
                    total: flowProvenance.total_confirmed_stages,
                  })}
            </Badge>
          )}
          {flowGraph.summary_bar && (
            <>
              <span className="text-muted-foreground/60">·</span>
              <span className="min-w-0 truncate text-[11px] text-muted-foreground" title={flowGraph.summary_bar}>
                {flowGraph.summary_bar}
              </span>
            </>
          )}
          {flowGraph.capabilities && flowGraph.capabilities.length > 0 && (
            <div className="ml-auto hidden items-center gap-1 xl:flex">
              {flowGraph.capabilities.slice(0, 4).map((cap, idx) => (
                <Badge key={`${cap.label}-${idx}`} variant="outline" className="h-5 px-1.5 text-[10px] font-normal">
                  {cap.label}
                </Badge>
              ))}
            </div>
          )}
        </div>
      ) : viewMode === "callchain" && focusedNode ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-muted/25 px-4 py-1.5 text-xs">
          <Button
            size="sm"
            variant="ghost"
            className="h-6 gap-1 px-2 text-xs"
            onClick={() => {
              userPickedModeRef.current = true;
              const backMode: TopoViewMode = hasFlow ? "flow" : "architecture";
              pushTopoSnap({ viewMode: backMode, artifactId, focusKey: null, focusVa: "" });
              setViewMode(backMode);
              setFocusKey(null);
              setFocusVa("");
            }}
          >
            <ArrowLeftIcon className="size-3" />
            {hasFlow ? t("Execution Flow") : t("Call Map")}
          </Button>
          <ChevronRightIcon className="size-3.5 text-muted-foreground" />
          <span className="truncate font-mono font-medium text-foreground">
            {arch.parsedMap.get(focusedNode.key)?.isManagedClass
              ? `${arch.parsedMap.get(focusedNode.key)?.moduleTitle}.${arch.parsedMap.get(focusedNode.key)?.shortName}`
              : focusedNode.label}
          </span>
          {focusedNode.va !== undefined && (
            <span className="font-mono text-[11px] text-muted-foreground">{fmtHex(focusedNode.va)}</span>
          )}
          <span className="ml-auto hidden text-[11px] text-muted-foreground sm:inline">
            {t("Mouse Back / Alt+Left to step back")}
          </span>
        </div>
      ) : artifacts.length > 0 ? (
        <div className="flex shrink-0 items-center gap-1.5 overflow-x-auto border-b bg-muted/20 px-4 py-1.5 text-xs">
          <span className="shrink-0 text-[11px] font-medium text-muted-foreground">{t("Stages")}:</span>
          {showAllStagesPill && (
            <>
              <button
                type="button"
                onClick={() => {
                  userPickedModeRef.current = true;
                  if (artifactId === undefined) return;
                  pushTopoSnap({ viewMode: "architecture", artifactId: undefined, focusKey: null, focusVa: "" });
                  setArtifactId(undefined);
                  setFocusKey(null);
                  setFocusVa("");
                  setSelectedNode(null);
                  setSelectedClusterId(null);
                }}
                className={cn(
                  "inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] transition-colors",
                  isAllStagesActive
                    ? "border-primary/40 bg-primary/10 font-semibold text-primary"
                    : "border-transparent bg-background/60 text-muted-foreground hover:border-border hover:text-foreground",
                )}
              >
                <BoxesIcon className="size-3" />
                {t("All Stages")}
              </button>
              <span className="h-3.5 w-px shrink-0 bg-border/80" />
            </>
          )}
          {artifacts.map((art, idx) => {
            const isAct = artifactId !== undefined ? art.id === artifactId : !showAllStagesPill && art.id === topo?.artifact_id;
            return (
              <React.Fragment key={art.id}>
                {idx > 0 && <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground/60" />}
                <button
                  type="button"
                  onClick={() => {
                    userPickedModeRef.current = true;
                    if (isAct && artifactId === art.id) return;
                    pushTopoSnap({ viewMode: "architecture", artifactId: art.id, focusKey: null, focusVa: "" });
                    setArtifactId(art.id);
                    setFocusKey(null);
                    setFocusVa("");
                    setSelectedNode(null);
                    setSelectedClusterId(null);
                  }}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors",
                    isAct
                      ? "border-primary/40 bg-primary/10 font-semibold text-primary"
                      : "border-transparent bg-background/60 text-muted-foreground hover:border-border hover:text-foreground",
                  )}
                >
                  <Binary className="size-3" />
                  <span>{art.filename || `artifact-${art.id}`}</span>
                  <span className="text-[9.5px] uppercase opacity-70">{art.format}</span>
                </button>
              </React.Fragment>
            );
          })}
        </div>
      ) : null}

      {/* Main ReactFlow Canvas OR Helpful Empty State */}
      <CardContent className="relative flex min-h-0 flex-1 flex-col p-0">
        {isEmptyFlow ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 bg-muted/15 p-8 text-center">
            <div className="flex size-11 items-center justify-center rounded-xl border bg-card text-muted-foreground shadow-xs">
              <WorkflowIcon className="size-5" />
            </div>
            <div className="max-w-md space-y-1">
              <h3 className="text-sm font-semibold text-foreground">
                {t("No Execution Flow recorded yet")}
              </h3>
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t(
                  "Execution Flow maps temporal order, pre-main initializers, runtime hooks, global key mutations, IPC, and Real vs Decoy branches. Analysts publish it via re_set_flow_graph (or PUT /api/tasks/{id}/re/flow).",
                )}
              </p>
            </div>
            <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
              <Button
                size="sm"
                variant="default"
                className="h-8 text-xs"
                onClick={() => {
                  userPickedModeRef.current = true;
                  pushTopoSnap({ viewMode: "architecture", artifactId, focusKey: null, focusVa: "" });
                  setViewMode("architecture");
                }}
              >
                <BoxesIcon className="size-3.5" />
                {t("Switch to Call Map")}
              </Button>
              {onOpenFindings && (
                <Button size="sm" variant="outline" className="h-8 text-xs" onClick={onOpenFindings}>
                  <Bug className="size-3.5" />
                  {t("View Findings")}
                </Button>
              )}
            </div>
          </div>
        ) : isEmptyBinaryGraph ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 bg-muted/15 p-8 text-center">
            <div className="flex size-11 items-center justify-center rounded-xl border bg-card text-muted-foreground shadow-xs">
              <Binary className="size-5" />
            </div>
            <div className="max-w-md space-y-1">
              <h3 className="text-sm font-semibold text-foreground">
                {t("No binary call graph for this artifact")}
              </h3>
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t(
                  "HTML, script, PCAP, or archive containers do not contain indexed executable function symbols. Select an extracted executable stage above or review extracted logic in the Exploration Graph / Findings tabs.",
                )}
              </p>
            </div>
            <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
              {artifactId !== undefined && executableStages.some((a) => a.id !== artifactId) && (
                <Button
                  size="sm"
                  variant="default"
                  className="h-8 text-xs"
                  onClick={() => {
                    const target = executableStages.find((a) => a.id !== artifactId);
                    if (!target) return;
                    pushTopoSnap({ viewMode: "architecture", artifactId: target.id, focusKey: null, focusVa: "" });
                    setArtifactId(target.id);
                  }}
                >
                  <Binary className="size-3.5" />
                  {t("Switch to {name}", { name: executableStages.find((a) => a.id !== artifactId)?.filename || "stage" })}
                </Button>
              )}
              {onOpenExploration && (
                <Button size="sm" variant="outline" className="h-8 text-xs" onClick={onOpenExploration}>
                  <Compass className="size-3.5" />
                  {t("Open Exploration Graph")}
                </Button>
              )}
              {onOpenFindings && (
                <Button size="sm" variant="outline" className="h-8 text-xs" onClick={onOpenFindings}>
                  <Bug className="size-3.5" />
                  {t("View Findings")}
                </Button>
              )}
            </div>
          </div>
        ) : (
          <div ref={canvasWrapRef} className="relative min-h-0 w-full flex-1 overflow-hidden">
            {isEmptySearch && (
              <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center">
                <div className="pointer-events-auto rounded-xl border bg-card/95 px-5 py-3 text-center text-xs shadow-sm backdrop-blur-sm">
                  <p className="font-medium text-foreground">
                    {viewMode === "flow"
                      ? t("No flow steps match \"{q}\"", { q: query })
                      : t("No functions match \"{q}\"", { q: query })}
                  </p>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="mt-1.5 h-7 text-xs"
                    onClick={() => setQueryInput("")}
                  >
                    {t("Clear filter")}
                  </Button>
                </div>
              </div>
            )}
            <FlowHoverContext.Provider value={flowHoverCtxValue}>
              <TopoHoverContext.Provider value={hoverCtxValue}>
                <ReactFlow
                  nodes={rfNodes}
                  edges={rfEdges}
                  onNodesChange={onNodesChange}
                  onEdgesChange={onEdgesChange}
                  onPaneClick={() => {
                    setSelectedNode(null);
                    setSelectedClusterId(null);
                    setHoveredClusterId(null);
                    setSelectedFlowStage(null);
                    setHoveredFlowStageId(null);
                  }}
                nodeTypes={nodeTypes}
                edgeTypes={topoEdgeTypes}
                proOptions={{ hideAttribution: true }}
                onlyRenderVisibleElements
                panOnScroll
                panOnScrollMode={PanOnScrollMode.Free}
                panOnScrollSpeed={1.15}
                zoomOnPinch
                zoomOnScroll={false}
                zoomOnDoubleClick={false}
                minZoom={0.18}
                maxZoom={1.75}
                className="bg-muted/20"
              >
                <svg width="0" height="0" className="absolute">
                  <defs>
                    {(
                      [
                        { id: "topo-arrow-slate", color: "#64748b" },
                        { id: "topo-arrow-emerald", color: "#10b981" },
                        { id: "topo-arrow-cyan", color: "#06b6d4" },
                        { id: "topo-arrow-sky", color: "#38bdf8" },
                        { id: "topo-arrow-amber", color: "#d97706" },
                        { id: "topo-arrow-fuchsia", color: "#d946ef" },
                        ...FLOW_ARROW_MARKERS,
                      ] as const
                    ).map((m) => (
                      <marker
                        key={m.id}
                        id={m.id}
                        viewBox="0 0 9 9"
                        refX="8"
                        refY="4.5"
                        markerUnits="userSpaceOnUse"
                        markerWidth="9"
                        markerHeight="9"
                        orient="auto-start-reverse"
                      >
                        <path d="M 1 1 L 8.5 4.5 L 1 8 z" fill={m.color} />
                      </marker>
                    ))}
                  </defs>
                </svg>

                <Background variant={BackgroundVariant.Dots} gap={20} size={1} className="opacity-45" />
                <Controls
                  showInteractive={false}
                  className="!rounded-lg !border !border-border !bg-card !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button]:!text-foreground [&>button:hover]:!bg-accent [&_svg]:!fill-current"
                />
                <Panel position="bottom-center" className="hidden md:block">
                  {viewMode === "flow" ? (
                    <FlowLegendBar />
                  ) : (
                    <div className="flex items-center gap-3.5 rounded-lg border border-border/80 bg-card/90 px-3 py-1.5 text-[11px] shadow-xs backdrop-blur-sm">
                      {DISASM_LEGEND_ORDER.map((k) => {
                        const m = VISUAL_META[k];
                        return (
                          <span key={k} className="inline-flex items-center gap-1.5">
                            <span className={cn("size-2 rounded-full", m.dot)} />
                            <span className={cn("font-medium", m.text)}>{m.shortLabel}</span>
                          </span>
                        );
                      })}
                      {viewMode === "architecture" && (
                        <>
                          <span className="inline-flex items-center gap-1.5 border-l border-border/70 pl-3 text-[10.5px] text-muted-foreground">
                            <span className="inline-block w-3.5 border-t-2 border-dashed border-cyan-500" />
                            {t("hook / cb")}
                          </span>
                          <span className="text-[10.5px] text-muted-foreground">
                            · {t("Hover to trace")}
                          </span>
                        </>
                      )}
                    </div>
                  )}
                </Panel>
                <MiniMap
                  pannable
                  zoomable
                  maskColor="var(--xy-minimap-mask-background-color)"
                  nodeColor={(n) => {
                    if (n.type === "colHeader" || n.type === "flowPhase") return "transparent";
                    if (n.type === "surfaceSummary") return "#a855f7";
                    if (n.type === "flowStage") {
                      const fd = n.data as FlowStageNodeData;
                      return FLOW_STAGE_META[resolveFlowStageKind(fd.stage)]?.hex ?? "#3b82f6";
                    }
                    if (n.type === "egoCard") {
                      const ed = n.data as EgoNodeData;
                      return VISUAL_META[resolveVisualKind(ed.node, ed.parsed.shortName)]?.hex ?? "#3b82f6";
                    }
                    const md = n.data as ModuleCardData;
                    return VISUAL_META[md.cluster.visualKind]?.hex ?? "#3b82f6";
                  }}
                  className="!rounded-lg !border !border-border !bg-card/95 !shadow-sm"
                />
                </ReactFlow>
              </TopoHoverContext.Provider>
            </FlowHoverContext.Provider>
          </div>
        )}
      </CardContent>

      <TopologyInspectorSheet
        selectedNode={selectedNode}
        selectedCluster={activeCluster}
        parsedMap={arch.parsedMap}
        taskId={taskId}
        allNodes={topo?.nodes ?? []}
        allEdges={topo?.edges ?? []}
        onClose={() => {
          setSelectedNode(null);
          setSelectedClusterId(null);
        }}
        onSelectNode={(n) => {
          setSelectedClusterId(null);
          setSelectedNode(n);
        }}
        onFocusNode={handleFocusMethod}
        onOpenInCode={onOpenInCode}
        onOpenExploration={onOpenExploration}
        onOpenFindings={onOpenFindings}
        onAnnotated={() => fetchTopo(false)}
      />
      <Sheet open={selectedFlowStage !== null && flowGraph !== null} onOpenChange={(o) => !o && setSelectedFlowStage(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
          {selectedFlowStage && flowGraph && (
            <FlowStageInspectorContent
              stage={selectedFlowStage}
              flowGraph={flowGraph}
              provenance={flowProvenance}
              artifacts={artifacts}
              fallbackArtifactId={artifactId ?? topo?.artifact_id}
              onSelectStage={(s) => setSelectedFlowStage(s)}
              onJumpCode={onOpenInCode ? handleFlowJumpCode : undefined}
              onJumpCallChain={handleFlowJumpCallChain}
              onOpenFindings={onOpenFindings}
              onOpenExploration={onOpenExploration}
              onClose={() => setSelectedFlowStage(null)}
            />
          )}
        </SheetContent>
      </Sheet>
    </Card>
  );
}

export function RETopologyTab({
  taskId,
  initialFocus,
  onOpenInCode,
  onOpenExploration,
  onOpenFindings,
}: {
  taskId: string;
  initialFocus?: TopologyFocus | null;
  onOpenInCode?: (artifactId: number, target: { symbolId?: number; va?: string; name?: string }) => void;
  onOpenExploration?: () => void;
  onOpenFindings?: () => void;
}) {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      <ReactFlowProvider>
        <BinaryTopologyInner
          taskId={taskId}
          initialFocus={initialFocus}
          onOpenInCode={onOpenInCode}
          onOpenExploration={onOpenExploration}
          onOpenFindings={onOpenFindings}
        />
      </ReactFlowProvider>
    </div>
  );
}
