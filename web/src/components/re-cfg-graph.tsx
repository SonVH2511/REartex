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
import { EyeIcon, EyeOffIcon, LayersIcon, Loader2Icon, Maximize2Icon, RotateCcwIcon } from "lucide-react";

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
// Interactive Control-Flow Graph (Functions & annotations -> ASM | Linear | CFG)
// Shares basic-block parsing & orthogonal multi-port routing with static 2x-DPI
// CFG PoCs (`re-cfg-layout.ts` / `RECFGPocFrame`).
// ---------------------------------------------------------------------------

// Hover and selection live in React Context so hovering or clicking an instruction
// never rebuilds React Flow's node/edge arrays (avoiding v12 re-measure flicker loops).
const HoveredNodeContext = React.createContext<string | null>(null);

interface CFGSelectionState {
  blockId: string | null;
  vaHex: string | null;
  ident: string | null;
  onSelect: (blockId: string, vaHex: string, ident: string | null, tokenText?: string) => void;
  onJumpLocalLabel: (labelId: string, fromVa?: string) => void;
}

const CFGSelectionContext = React.createContext<CFGSelectionState>({
  blockId: null,
  vaHex: null,
  ident: null,
  onSelect: () => undefined,
  onJumpLocalLabel: () => undefined,
});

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
  const { blockId: selectedBlockId } = React.useContext(CFGSelectionContext);
  const activeId = hoveredNodeId ?? selectedBlockId;
  const incident = activeId !== null && (source === activeId || target === activeId);
  const dimmed = hoveredNodeId !== null && !incident;
  const pts = computeRoutedEdgePoints(sourceX, sourceY, targetX, targetY, {
    exitBusY: data?.exitBusY ?? (sourceY + targetY) / 2,
    entryBusY: data?.entryBusY ?? (sourceY + targetY) / 2,
    corridorX: data?.corridorX,
  });
  const path = buildRoundedOrthogonalPath(pts, 5);
  const resolvedStyle: React.CSSProperties = {
    ...style,
    strokeWidth: incident ? 2.5 : 1.7,
    opacity: dimmed ? 0.22 : 0.92,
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
  if (tk.navTarget) return tk.navTarget;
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
  const sel = React.useContext(CFGSelectionContext);
  const isSelectedBlock = sel.blockId === block.id;
  const isHighlighted = Boolean(highlighted || hoveredNodeId === block.id || isSelectedBlock);
  const codeFs = Math.max(11, fontSize - 1);

  return (
    <div
      style={{ width }}
      className={cn(
        "relative rounded-md border bg-background shadow-xs transition-shadow select-text",
        ROLE_BORDER[role],
        isHighlighted && "ring-2 ring-blue-500/75 shadow-md",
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
        <div
          onClick={() => sel.onSelect(block.id, block.startVaHex, block.label.toLowerCase(), block.label)}
          className={cn(
            "cfg-drag-handle flex cursor-grab items-center justify-between gap-2 rounded-[5px] px-2.5 py-1.5 active:cursor-grabbing",
            ROLE_HEADER[role],
          )}
        >
          <span className="truncate font-mono text-[11px] font-semibold">{block.label}</span>
          <span className="shrink-0 text-[10px] opacity-80">
            {block.insns.length}i{ROLE_BADGE[role] ? ` · ${ROLE_BADGE[role]}` : ""}
          </span>
        </div>
      ) : (
        <>
          <div
            onClick={() => sel.onSelect(block.id, block.startVaHex, block.label.toLowerCase(), block.label)}
            className={cn(
              "cfg-drag-handle flex cursor-grab items-center justify-between gap-2 rounded-t-[5px] border-b border-border/70 px-2.5 py-1 font-mono text-[11px] font-semibold active:cursor-grabbing",
              ROLE_HEADER[role],
            )}
          >
            <span className="truncate">{block.label}</span>
            <span className="shrink-0 text-[10px] font-normal opacity-75">
              {ROLE_BADGE[role] ? `${ROLE_BADGE[role]} · ` : ""}
              {block.insns.length}
            </span>
          </div>
          <div className="nodrag nopan px-2 py-1.5 font-mono leading-[1.55]" style={{ fontSize: codeFs }}>
            {block.insns.map((insn, idx) => {
              const shortVa = insn.vaHex.replace(/^0x/i, "").slice(-8);
              const isRowSel = sel.vaHex === insn.vaHex;
              return (
                <div
                  key={`${insn.vaHex}-${idx}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    sel.onSelect(block.id, insn.vaHex, null, insn.mnemonic);
                  }}
                  className={cn(
                    "flex items-baseline gap-2 rounded-[2px] px-0.5 whitespace-pre hover:bg-muted/45",
                    isRowSel && "bg-blue-500/15",
                  )}
                >
                  <span className="shrink-0 text-[10.5px] text-muted-foreground/75">{shortVa}</span>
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
                      const identHit = Boolean(sel.ident && tk.ident && tk.ident === sel.ident);
                      if (tk.localLabel) {
                        return (
                          <button
                            key={ti}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              sel.onJumpLocalLabel(tk.localLabel!, insn.vaHex);
                            }}
                            className={cn(
                              "cursor-pointer hover:underline",
                              tokenClassName(tk.kind),
                              identHit && "rounded-[2px] bg-amber-300/60 dark:bg-amber-500/35",
                            )}
                          >
                            {tk.text}
                          </button>
                        );
                      }
                      const nav = clickableTargetForToken(tk);
                      if (nav && onNavigate) {
                        return (
                          <button
                            key={ti}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              sel.onSelect(block.id, insn.vaHex, tk.ident ?? null, tk.text);
                              onNavigate(nav);
                            }}
                            className={cn(
                              "cursor-pointer hover:underline",
                              tokenClassName(tk.kind),
                              identHit && "rounded-[2px] bg-amber-300/60 dark:bg-amber-500/35",
                            )}
                          >
                            {tk.text}
                          </button>
                        );
                      }
                      return (
                        <span
                          key={ti}
                          onClick={(e) => {
                            if (!tk.ident) return;
                            e.stopPropagation();
                            sel.onSelect(block.id, insn.vaHex, tk.ident, tk.text);
                          }}
                          className={cn(
                            tokenClassName(tk.kind),
                            tk.ident && "cursor-pointer",
                            identHit && "rounded-[2px] bg-amber-300/60 dark:bg-amber-500/35",
                          )}
                        >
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
  loading?: boolean;
  focusVa?: string;
  activeVa?: string;
  isActivePane?: boolean;
  focusToken?: number;
  onPaneFocus?: () => void;
  onCursorChange?: (info: { va?: string; tokenText?: string }) => void;
  onLocalJump?: (fromVa?: string, toVa?: string) => void;
  onNavigate?: (target: { va?: string; name?: string }) => void;
  onToggleText?: (currentVa?: string) => void;
  onTabSwitch?: (info: { va?: string }) => void;
  onGoBack?: () => void;
  onOpenJumpModal?: () => void;
  onShowXrefs?: (target: { va?: string; name?: string }) => void;
}

function RECFGGraphInner({
  code,
  funcName,
  fontSize = 13,
  loading = false,
  focusVa,
  activeVa,
  focusToken,
  onPaneFocus,
  onCursorChange,
  onLocalJump,
  onNavigate,
  onToggleText,
  onTabSwitch,
  onGoBack,
  onOpenJumpModal,
  onShowXrefs,
}: RECFGGraphProps) {
  const rf = useReactFlow();
  const { fitView, setCenter } = rf;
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
  const graphSig = `${funcName}|${blocks.length}|${blocks[0]?.startVaHex ?? ""}|${blocks[blocks.length - 1]?.startVaHex ?? ""}`;

  const [showBytes, setShowBytes] = React.useState(false);
  const [overviewMode, setOverviewMode] = React.useState<boolean>(() => blocks.length > 45);
  const [hoveredNodeId, setHoveredNodeId] = React.useState<string | null>(null);
  const [selectedBlockId, setSelectedBlockId] = React.useState<string | null>(null);
  const [selectedVaHex, setSelectedVaHex] = React.useState<string | null>(null);
  const [selectedIdent, setSelectedIdent] = React.useState<string | null>(null);
  const [layoutNonce, setLayoutNonce] = React.useState(0);

  // Auto-default huge obfuscated graphs (>45 blocks) to overview mode on function switch
  React.useEffect(() => {
    setOverviewMode(blocks.length > 45);
    setHoveredNodeId(null);
  }, [graphSig, blocks.length]);

  React.useEffect(() => {
    if (!focusToken) return;
    wrapperRef.current?.focus({ preventScroll: true });
  }, [focusToken]);

  const layout = React.useMemo(
    () =>
      computeIDACFGLayout(blocks, edges, {
        mode: overviewMode ? "overview" : "detailed",
        showBytes,
        fontSize,
      }),
    [blocks, edges, overviewMode, showBytes, fontSize],
  );

  const targetVaRaw = focusVa || activeVa;
  const focusBlockId = React.useMemo(() => {
    if (!targetVaRaw) return null;
    const norm = normVaHex(targetVaRaw.split("#")[0])?.toLowerCase();
    if (!norm) return null;
    for (const blk of blocks) {
      if (blk.insns.some((i) => i.vaHex === norm)) return blk.id;
    }
    return null;
  }, [blocks, targetVaRaw]);

  const centerOnBlock = React.useCallback(
    (bid: string, duration = 220) => {
      const p = layout.pos.get(bid);
      const b = layout.boxes.get(bid);
      if (!p || !b) return;
      void setCenter(p.x + b.w / 2, p.y + Math.min(b.h / 2, 160), { zoom: overviewMode ? 0.9 : 1.0, duration });
    },
    [layout, overviewMode, setCenter],
  );

  const handleSelect = React.useCallback(
    (bid: string, vaHex: string, ident: string | null, tokenText?: string) => {
      setSelectedBlockId(bid);
      setSelectedVaHex(vaHex);
      setSelectedIdent(ident);
      onPaneFocus?.();
      onCursorChange?.({ va: vaHex, tokenText });
    },
    [onCursorChange, onPaneFocus],
  );

  const handleJumpLocalLabel = React.useCallback(
    (labelId: string, fromVa?: string) => {
      const low = labelId.toLowerCase();
      let targetBlk = blocks.find((b) => b.label.toLowerCase() === low);
      if (!targetBlk) {
        const m = low.match(/(?:loc_|locret_)([0-9a-f]{4,16})/i);
        const norm = m ? normVaHex(m[1])?.toLowerCase() : null;
        if (norm) {
          targetBlk = blocks.find((b) => b.startVaHex === norm || b.insns.some((i) => i.vaHex === norm));
        }
      }
      if (targetBlk) {
        setSelectedBlockId(targetBlk.id);
        setSelectedVaHex(targetBlk.startVaHex);
        setSelectedIdent(targetBlk.label.toLowerCase());
        onLocalJump?.(fromVa, targetBlk.startVaHex);
        centerOnBlock(targetBlk.id, 200);
      }
    },
    [blocks, centerOnBlock, onLocalJump],
  );

  const selectionCtxValue = React.useMemo<CFGSelectionState>(
    () => ({
      blockId: selectedBlockId ?? focusBlockId,
      vaHex: selectedVaHex,
      ident: selectedIdent,
      onSelect: handleSelect,
      onJumpLocalLabel: handleJumpLocalLabel,
    }),
    [focusBlockId, handleJumpLocalLabel, handleSelect, selectedBlockId, selectedIdent, selectedVaHex],
  );

  const builtNodes = React.useMemo<IDARFNode[]>(() => {
    void layoutNonce;
    return blocks.map((blk) => {
      const pos = layout.pos.get(blk.id) ?? { x: 0, y: 0 };
      const box = layout.boxes.get(blk.id) ?? { w: 280, h: 80 };
      return {
        id: blk.id,
        type: "cfgBlock",
        position: pos,
        draggable: true,
        dragHandle: ".cfg-drag-handle",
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
  }, [blocks, layout, overviewMode, showBytes, fontSize, focusBlockId, hasNavigate, stableNavigate, layoutNonce]);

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
          strokeWidth: 1.7,
          strokeDasharray: rm.isBack ? "5 3" : undefined,
          opacity: 0.92,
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
    if (blocks.length === 0) return;
    const id = window.setTimeout(() => {
      if (focusBlockId && (focusBlockId !== blocks[0]?.id || blocks.length > 8) && !overviewMode) {
        centerOnBlock(focusBlockId, 180);
      } else {
        void fitView({ padding: 0.14, maxZoom: 1.05, duration: 180 });
      }
    }, 40);
    return () => window.clearTimeout(id);
  }, [graphSig, overviewMode, focusBlockId, focusVa, blocks, centerOnBlock, fitView]);

  const handleKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const k = e.key;
      const curVa = selectedVaHex || (targetVaRaw ? targetVaRaw.split("#")[0] : undefined) || blocks[0]?.startVaHex;
      if (k === " " && onToggleText) {
        e.preventDefault();
        onToggleText(curVa);
        return;
      }
      if ((k === "Tab" || k === "F5") && onTabSwitch) {
        e.preventDefault();
        onTabSwitch({ va: curVa });
        return;
      }
      if ((k === "g" || k === "G") && onOpenJumpModal) {
        e.preventDefault();
        onOpenJumpModal();
        return;
      }
      if ((k === "x" || k === "X") && onShowXrefs) {
        e.preventDefault();
        onShowXrefs({ va: curVa, name: funcName });
        return;
      }
      if (k === "Escape" && onGoBack) {
        e.preventDefault();
        onGoBack();
      }
    },
    [blocks, funcName, onGoBack, onOpenJumpModal, onShowXrefs, onTabSwitch, onToggleText, selectedVaHex, targetVaRaw],
  );

  if (blocks.length === 0) {
    return (
      <div className="flex h-full min-h-0 flex-1 items-center justify-center gap-2 p-6 text-xs text-muted-foreground">
        {loading ? (
          <>
            <Loader2Icon className="h-3.5 w-3.5 animate-spin" />
            <span>Loading disassembly for Control-Flow Graph…</span>
          </>
        ) : (
          <span>No disassembly basic blocks available for Control-Flow Graph.</span>
        )}
      </div>
    );
  }

  const m = layout.metrics;

  return (
    <HoveredNodeContext.Provider value={hoveredNodeId}>
      <CFGSelectionContext.Provider value={selectionCtxValue}>
        <div
          ref={wrapperRef}
          tabIndex={0}
          onFocus={() => onPaneFocus?.()}
          onMouseDown={() => onPaneFocus?.()}
          onKeyDown={handleKeyDown}
          className="relative h-full min-h-0 w-full flex-1 bg-background outline-none"
        >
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
            maxZoom={2.4}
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

            <Panel
              position="top-left"
              className="flex flex-wrap items-center gap-2 rounded-md border bg-background/95 px-2.5 py-1.5 text-[11px] shadow-xs backdrop-blur-xs"
            >
              <span className="font-medium text-foreground">{m.blockCount} blocks</span>
              <span className="text-muted-foreground">· {m.edgeCount} edges</span>
              <span className="text-muted-foreground">
                · CC ={" "}
                <strong className={m.cyclomaticComplexity >= 15 ? "text-amber-600 dark:text-amber-400" : "text-foreground"}>
                  {m.cyclomaticComplexity}
                </strong>
              </span>
              {m.hubBlockIds.size > 0 && (
                <span className="text-amber-600 dark:text-amber-400">· {m.hubBlockIds.size} hub(s)</span>
              )}
              {m.loopBackEdges > 0 && <span className="text-muted-foreground">· {m.loopBackEdges} loop(s)</span>}
              <div className="mx-0.5 h-3.5 w-px bg-border" />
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
                title="Fit graph in view"
              >
                <Maximize2Icon className="h-3 w-3" />
                Fit
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 gap-1 px-1.5 text-[11px]"
                onClick={() => {
                  setLayoutNonce((n) => n + 1);
                  window.setTimeout(() => void fitView({ padding: 0.14, maxZoom: 1.05, duration: 180 }), 30);
                }}
                title="Reset block positions"
              >
                <RotateCcwIcon className="h-3 w-3" />
              </Button>
            </Panel>

            <Panel
              position="top-right"
              className="flex items-center gap-2.5 rounded-md border bg-background/95 px-2.5 py-1.5 text-[11px] shadow-xs backdrop-blur-xs"
            >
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
                <span className="h-0.5 w-3 border-t-2 border-dashed border-blue-600" /> Loop
              </span>
            </Panel>
          </ReactFlow>
        </div>
      </CFGSelectionContext.Provider>
    </HoveredNodeContext.Provider>
  );
}

export function RECFGGraph(props: RECFGGraphProps) {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      <ReactFlowProvider>
        <RECFGGraphInner {...props} />
      </ReactFlowProvider>
    </div>
  );
}
