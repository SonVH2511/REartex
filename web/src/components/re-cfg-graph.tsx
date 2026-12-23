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
import { EyeIcon, EyeOffIcon, LayersIcon, Maximize2Icon } from "lucide-react";

import {
  type CodeToken,
  normVaHex,
  tokenClassName,
} from "@/components/re-code-viewer";
import { Button } from "@/components/ui/button";
import {
  type BasicBlock,
  buildBasicBlocks,
  buildRoundedOrthogonalPath,
  type CFGBlockRole,
  computeIDACFGLayout,
  computeRoutedEdgePoints,
  type PortSpec,
} from "@/lib/re-cfg-layout";
import { useTrackpadPinchZoom } from "@/lib/use-trackpad-graph-zoom";
import { cn } from "@/lib/utils";

export { buildBasicBlocks };

// ---------------------------------------------------------------------------
// Read-Only Interactive Control-Flow Graph (Functions & annotations -> CFG)
// Shares the exact basic-block parser & orthogonal channel layout with the
// static 2x-DPI CFG PoC renderer (`re-cfg-layout.ts`).
// ---------------------------------------------------------------------------

// Hovered block ID passed via Context so hovering never mutates React Flow's
// node/edge arrays (which would drop React Flow v12 `measured` bounds and cause
// rapid re-measure flicker loops).
const HoveredNodeContext = React.createContext<string | null>(null);

type IDAEdgeData = {
  kind: "true" | "false" | "uncond";
  isBack: boolean;
  isMultiRank: boolean;
  exitBusY: number;
  entryBusY: number;
  corridorX?: number;
};

type IDARFEdge = RFEdge<IDAEdgeData, "idaOrtho">;

function IDAOrthogonalEdge({
  id,
  source,
  target,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
  markerEnd,
  style,
}: EdgeProps<IDARFEdge>) {
  const hoveredNodeId = React.useContext(HoveredNodeContext);
  const incident = hoveredNodeId !== null && (source === hoveredNodeId || target === hoveredNodeId);
  const dimmed = hoveredNodeId !== null && !incident;
  const pts = computeRoutedEdgePoints(sourceX, sourceY, targetX, targetY, {
    exitBusY: data?.exitBusY ?? (sourceY + targetY) / 2,
    entryBusY: data?.entryBusY ?? (sourceY + targetY) / 2,
    corridorX: data?.corridorX,
  });
  const path = buildRoundedOrthogonalPath(pts, 5);
  const resolvedStyle: React.CSSProperties = {
    ...style,
    strokeWidth: incident ? 2.4 : 1.6,
    opacity: dimmed ? 0.22 : 0.9,
  };
  return <BaseEdge id={id} path={path} markerEnd={markerEnd} style={resolvedStyle} />;
}

type CFGBlockNodeData = {
  block: BasicBlock;
  role: CFGBlockRole;
  overview: boolean;
  showBytes: boolean;
  fontSize: number;
  inPorts: PortSpec[];
  outPorts: PortSpec[];
  width: number;
  highlighted?: boolean;
  onNavigate?: (target: { va?: string; name?: string }) => void;
};

type IDARFNode = RFNode<CFGBlockNodeData, "cfgBlock">;

const ROLE_BORDER: Record<CFGBlockRole, string> = {
  entry: "border-emerald-500/80 dark:border-emerald-400/70",
  hub: "border-amber-500/80 dark:border-amber-400/75",
  branch: "border-blue-500/65 dark:border-blue-400/60",
  exit: "border-rose-500/70 dark:border-rose-400/65",
  normal: "border-border",
};

const ROLE_HEADER: Record<CFGBlockRole, string> = {
  entry: "bg-emerald-500/12 text-emerald-800 dark:text-emerald-200",
  hub: "bg-amber-500/15 text-amber-900 dark:text-amber-200",
  branch: "bg-blue-500/10 text-blue-900 dark:text-blue-200",
  exit: "bg-rose-500/12 text-rose-900 dark:text-rose-200",
  normal: "bg-muted/70 text-foreground/85",
};

const ROLE_BADGE: Record<CFGBlockRole, string> = {
  entry: "ENTRY",
  hub: "HUB",
  branch: "",
  exit: "EXIT",
  normal: "",
};

function clickableTargetForToken(tk: CodeToken): { va?: string; name?: string } | null {
  if (tk.kind === "addr_ref") {
    const va = normVaHex(tk.text);
    return va ? { va } : null;
  }
  if (tk.kind === "sub_ref" || tk.kind === "func" || tk.kind === "import_sym" || tk.kind === "lib_func") {
    return { name: tk.text };
  }
  return null;
}

const CFGBlockNode = React.memo(function CFGBlockNode({ data }: NodeProps<IDARFNode>) {
  const { block, role, overview, showBytes, fontSize, inPorts, outPorts, width, highlighted, onNavigate } = data;
  const hoveredNodeId = React.useContext(HoveredNodeContext);
  const isHighlighted = Boolean(highlighted || hoveredNodeId === block.id);
  const codeFs = Math.max(11, fontSize - 1);

  return (
    <div
      style={{ width }}
      className={cn(
        "relative rounded-md border bg-background shadow-xs transition-shadow select-text",
        ROLE_BORDER[role],
        isHighlighted && "ring-2 ring-amber-500/75 shadow-md",
      )}
    >
      {inPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="target"
          position={Position.Top}
          style={{ left: `${p.pct}%`, opacity: 0, width: 6, height: 6, pointerEvents: "none" }}
        />
      ))}

      {overview ? (
        <div className={cn("flex items-center justify-between gap-2 rounded-[5px] px-2.5 py-1.5", ROLE_HEADER[role])}>
          <span className="truncate font-mono text-[11px] font-semibold">{block.label}</span>
          <span className="shrink-0 text-[10px] opacity-80">
            {block.insns.length}i{ROLE_BADGE[role] ? ` · ${ROLE_BADGE[role]}` : ""}
          </span>
        </div>
      ) : (
        <>
          <div
            className={cn(
              "flex items-center justify-between gap-2 rounded-t-[5px] border-b border-border/70 px-2.5 py-1 font-mono text-[11px] font-semibold",
              ROLE_HEADER[role],
            )}
          >
            <span className="truncate">{block.label}</span>
            <span className="shrink-0 text-[10px] font-normal opacity-75">
              {ROLE_BADGE[role] ? `${ROLE_BADGE[role]} · ` : ""}
              {block.insns.length}
            </span>
          </div>
          <div className="px-2 py-1.5 font-mono leading-[1.55]" style={{ fontSize: codeFs }}>
            {block.insns.map((insn, idx) => {
              const shortVa = insn.vaHex.replace(/^0x/i, "").slice(-8);
              return (
                <div key={`${insn.vaHex}-${idx}`} className="flex items-baseline gap-2 whitespace-pre">
                  <span className="shrink-0 select-none text-[10.5px] text-muted-foreground/75">{shortVa}</span>
                  {showBytes && (
                    <span className="w-[108px] shrink-0 truncate text-[10px] text-muted-foreground/70">
                      {insn.bytesChunks[0] ?? ""}
                    </span>
                  )}
                  <span className={cn("w-[64px] shrink-0 font-semibold", tokenClassName(insn.opKind))}>
                    {insn.mnemonic}
                  </span>
                  <span className="min-w-0 truncate">
                    {insn.operands.map((tk, ti) => {
                      const nav = clickableTargetForToken(tk);
                      if (nav && onNavigate) {
                        return (
                          <button
                            key={ti}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onNavigate(nav);
                            }}
                            className={cn(
                              "cursor-pointer hover:underline",
                              tokenClassName(tk.kind),
                            )}
                          >
                            {tk.text}
                          </button>
                        );
                      }
                      return (
                        <span key={ti} className={tokenClassName(tk.kind)}>
                          {tk.text}
                        </span>
                      );
                    })}
                  </span>
                </div>
              );
            })}
          </div>
        </>
      )}

      {outPorts.map((p) => (
        <Handle
          key={p.id}
          id={p.id}
          type="source"
          position={Position.Bottom}
          style={{ left: `${p.pct}%`, opacity: 0, width: 6, height: 6, pointerEvents: "none" }}
        />
      ))}
    </div>
  );
});

const NODE_TYPES = { cfgBlock: CFGBlockNode };
const EDGE_TYPES = { idaOrtho: IDAOrthogonalEdge };

export interface RECFGGraphProps {
  code: string;
  funcName: string;
  fontSize?: number;
  focusVa?: string;
  onNavigate?: (target: { va?: string; name?: string }) => void;
}

function RECFGGraphInner({ code, funcName, fontSize = 13, focusVa, onNavigate }: RECFGGraphProps) {
  const rf = useReactFlow();
  const { fitView } = rf;
  const rfRef = React.useRef(rf);
  rfRef.current = rf;
  const onNavigateRef = React.useRef(onNavigate);
  onNavigateRef.current = onNavigate;
  const stableNavigate = React.useCallback((target: { va?: string; name?: string }) => {
    onNavigateRef.current?.(target);
  }, []);
  const hasNavigate = Boolean(onNavigate);
  const wrapperRef = React.useRef<HTMLDivElement>(null);
  useTrackpadPinchZoom(wrapperRef, rfRef);

  const { blocks, edges } = React.useMemo(() => buildBasicBlocks(code, funcName), [code, funcName]);
  const [showBytes, setShowBytes] = React.useState(false);
  const [overviewMode, setOverviewMode] = React.useState<boolean>(() => blocks.length > 40);
  const [hoveredNodeId, setHoveredNodeId] = React.useState<string | null>(null);

  // Auto-default huge obfuscated graphs (>45 blocks) to overview mode on function switch
  React.useEffect(() => {
    setOverviewMode(blocks.length > 45);
    setHoveredNodeId(null);
  }, [funcName, blocks.length]);

  const layout = React.useMemo(
    () =>
      computeIDACFGLayout(blocks, edges, {
        mode: overviewMode ? "overview" : "detailed",
        showBytes,
        fontSize,
      }),
    [blocks, edges, overviewMode, showBytes, fontSize],
  );

  const focusBlockId = React.useMemo(() => {
    if (!focusVa) return null;
    const norm = normVaHex(focusVa)?.toLowerCase();
    if (!norm) return null;
    for (const blk of blocks) {
      if (blk.insns.some((i) => i.vaHex === norm)) return blk.id;
    }
    return null;
  }, [blocks, focusVa]);

  const builtNodes = React.useMemo<IDARFNode[]>(() => {
    return blocks.map((blk) => {
      const pos = layout.pos.get(blk.id) ?? { x: 0, y: 0 };
      const box = layout.boxes.get(blk.id) ?? { w: 280, h: 80 };
      return {
        id: blk.id,
        type: "cfgBlock",
        position: pos,
        draggable: false,
        selectable: true,
        data: {
          block: blk,
          role: layout.metrics.blockRoles.get(blk.id) ?? "normal",
          overview: overviewMode,
          showBytes,
          fontSize,
          inPorts: layout.inPorts.get(blk.id) ?? [],
          outPorts: layout.outPorts.get(blk.id) ?? [],
          width: box.w,
          highlighted: blk.id === focusBlockId,
          onNavigate: hasNavigate ? stableNavigate : undefined,
        },
      };
    });
  }, [blocks, layout, overviewMode, showBytes, fontSize, focusBlockId, hasNavigate, stableNavigate]);

  const builtEdges = React.useMemo<IDARFEdge[]>(() => {
    const colorOf = (k: "true" | "false" | "uncond") =>
      k === "true" ? "#16a34a" : k === "false" ? "#dc2626" : "#2563eb";
    return layout.routed.map((rm) => {
      const stroke = colorOf(rm.edge.kind);
      return {
        id: rm.edge.id,
        source: rm.edge.src,
        target: rm.edge.dst,
        sourceHandle: rm.sourceHandle,
        targetHandle: rm.targetHandle,
        type: "idaOrtho",
        markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 14, height: 14 },
        style: {
          stroke,
          strokeWidth: 1.6,
          strokeDasharray: rm.isBack ? "5 3" : undefined,
          opacity: 0.9,
        },
        data: {
          kind: rm.edge.kind,
          isBack: rm.isBack,
          isMultiRank: rm.isMultiRank,
          exitBusY: rm.exitBusY,
          entryBusY: rm.entryBusY,
          corridorX: rm.corridorX,
        },
      };
    });
  }, [layout.routed]);

  const [nodes, setNodes, onNodesChange] = useNodesState<IDARFNode>(builtNodes);
  const [edgesState, setEdges, onEdgesChange] = useEdgesState<IDARFEdge>(builtEdges);

  React.useEffect(() => {
    setNodes(builtNodes);
  }, [builtNodes, setNodes]);

  React.useEffect(() => {
    setEdges(builtEdges);
  }, [builtEdges, setEdges]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void fitView({ padding: 0.14, maxZoom: 1.05, duration: 180 });
    }, 30);
    return () => window.clearTimeout(id);
  }, [funcName, overviewMode, fitView]);

  if (blocks.length === 0) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
        No disassembly basic blocks available for Control-Flow Graph.
      </div>
    );
  }

  const m = layout.metrics;

  return (
    <HoveredNodeContext.Provider value={hoveredNodeId}>
      <div ref={wrapperRef} className="relative h-full w-full bg-background">
        <ReactFlow
          nodes={nodes}
          edges={edgesState}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          nodeTypes={NODE_TYPES}
          edgeTypes={EDGE_TYPES}
          onNodeMouseEnter={(_e, n) => setHoveredNodeId(n.id)}
          onNodeMouseLeave={() => setHoveredNodeId(null)}
          panOnScroll
          panOnScrollMode={PanOnScrollMode.Free}
          minZoom={0.08}
          maxZoom={2.2}
          fitView
          proOptions={{ hideAttribution: true }}
        >
        <Background variant={BackgroundVariant.Dots} gap={18} size={1} className="opacity-45" />
        <Controls showInteractive={false} />
        <MiniMap
          pannable
          zoomable
          nodeColor={(n) => {
            const role = (n.data as CFGBlockNodeData | undefined)?.role ?? "normal";
            if (role === "entry") return "#16a34a";
            if (role === "hub") return "#d97706";
            if (role === "exit") return "#e11d48";
            if (role === "branch") return "#2563eb";
            return "#64748b";
          }}
        />
        <Panel position="top-left" className="flex flex-wrap items-center gap-2 rounded-md border bg-background/95 px-2.5 py-1.5 text-[11px] shadow-xs backdrop-blur-xs">
          <span className="font-medium text-foreground">{m.blockCount} blocks</span>
          <span className="text-muted-foreground">· {m.edgeCount} edges</span>
          <span className="text-muted-foreground">
            · CC = <strong className={m.cyclomaticComplexity >= 15 ? "text-amber-600 dark:text-amber-400" : "text-foreground"}>{m.cyclomaticComplexity}</strong>
          </span>
          {m.hubBlockIds.size > 0 && (
            <span className="text-amber-600 dark:text-amber-400">· {m.hubBlockIds.size} hub(s)</span>
          )}
          {m.loopBackEdges > 0 && <span className="text-muted-foreground">· {m.loopBackEdges} loop(s)</span>}
          <div className="mx-1 h-3.5 w-px bg-border" />
          <Button
            type="button"
            variant={overviewMode ? "secondary" : "ghost"}
            size="sm"
            className="h-6 gap-1 px-2 text-[11px]"
            onClick={() => setOverviewMode((v) => !v)}
          >
            <LayersIcon className="h-3 w-3" />
            {overviewMode ? "Overview" : "Detailed"}
          </Button>
          {!overviewMode && (
            <Button
              type="button"
              variant={showBytes ? "secondary" : "ghost"}
              size="sm"
              className="h-6 gap-1 px-2 text-[11px]"
              onClick={() => setShowBytes((v) => !v)}
            >
              {showBytes ? <EyeIcon className="h-3 w-3" /> : <EyeOffIcon className="h-3 w-3" />}
              Bytes
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-6 gap-1 px-2 text-[11px]"
            onClick={() => void fitView({ padding: 0.14, maxZoom: 1.05, duration: 180 })}
          >
            <Maximize2Icon className="h-3 w-3" />
            Fit
          </Button>
          </Panel>
        </ReactFlow>
      </div>
    </HoveredNodeContext.Provider>
  );
}

export function RECFGGraph(props: RECFGGraphProps) {
  return (
    <ReactFlowProvider>
      <RECFGGraphInner {...props} />
    </ReactFlowProvider>
  );
}
