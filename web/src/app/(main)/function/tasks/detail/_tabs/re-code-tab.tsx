"use client";

import * as React from "react";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowUpDownIcon,
  BinaryIcon,
  CameraIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  Code2Icon,
  Columns2Icon,
  DownloadIcon,
  FileCode2Icon,
  GitForkIcon,
  HardDriveDownloadIcon,
  KeyboardIcon,
  LayersIcon,
  Loader2Icon,
  MessageSquarePlusIcon,
  MinusIcon,
  MoreHorizontalIcon,
  NavigationIcon,
  NetworkIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SearchIcon,
  Trash2Icon,
  WorkflowIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { RECFGGraph } from "@/components/re-cfg-graph";
import { type RECodeActionPayload, RECodeViewer } from "@/components/re-code-viewer";
import { REPoCCaptureDialog } from "@/components/re-poc-capture-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { NAV_PRIORITY_SUBTAB, useAppNavHandler } from "@/lib/app-nav-history";
import { isCrtRuntimeLibrary, normalizeSymbolLookupKeys } from "@/lib/re-code-palette";
import { findAsmVaForPseudoLine, findPseudoLineForAsm } from "@/lib/re-ida-sync";
import {
  classifyDisasmSymbol,
  DISASM_COLOR_META,
  type DisasmCodeKind,
  toCodeDisasmKind,
} from "@/lib/re-symbol-colors";
import { type Tone, toneClasses } from "@/lib/status";
import type {
  REAnnotation,
  REArtifact,
  REIDBOp,
  REIDBOpInput,
  REIDBOpKind,
  RELinearSegment,
  RELinearViewResponse,
  RESymbol,
  RESymbolCatalogCounts,
  RETopologyOriginClass,
  REXref,
} from "@/lib/types";
import { onTaskWrite } from "@/lib/task-reads";
import { cn } from "@/lib/utils";

type SymbolCategory = "all" | "analyzed" | "user" | "native_lib" | "dynamic_api" | "decompiled";
type SymbolSort = "priority" | "va" | "size" | "name";
type CodePaneLayout = "split" | "pseudocode" | "asm";
type ViewerSymbol = RESymbol & { retryDecompile?: boolean };

type AsmViewMode = "function" | "linear" | "graph";
type BottomDockTab = "xrefs" | "notes" | "edits" | null;

const FONT_SIZE_KEY = "artex.re.codeFontSize";
const MAX_OPEN_TABS = 12;
const MAX_LINEAR_CHUNKS = 8;

function segmentBandColor(seg: RELinearSegment): string {
  const n = seg.name.toLowerCase();
  if (n.includes("plt") || n.includes("got") || n.includes("rela") || n.includes("dyn")) {
    return "bg-violet-500/80 hover:bg-violet-500";
  }
  if (seg.executable) {
    return "bg-blue-500/85 hover:bg-blue-500";
  }
  if (n.includes("rodata") || n.includes("eh_frame") || n.includes("note") || n.includes("interp")) {
    return "bg-amber-500/80 hover:bg-amber-500";
  }
  return "bg-emerald-500/75 hover:bg-emerald-500";
}

function IDANavigationBand({
  segments,
  loadedStart,
  loadedEnd,
  patchVAs,
  onJumpVa,
}: {
  segments: RELinearSegment[];
  loadedStart: number;
  loadedEnd: number;
  patchVAs: number[];
  onJumpVa: (vaHex: string) => void;
}) {
  const [hoverInfo, setHoverInfo] = React.useState<{ sec: string; va: number } | null>(null);

  const layout = React.useMemo(() => {
    if (segments.length === 0) return [];
    const weights = segments.map((s) => Math.max(12, Math.sqrt(Math.max(1, s.size))));
    const totalW = weights.reduce((a, b) => a + b, 0);
    let accPct = 0;
    return segments.map((seg, i) => {
      const widthPct = (weights[i] / totalW) * 100;
      const leftPct = accPct;
      accPct += widthPct;
      return { seg, leftPct, widthPct };
    });
  }, [segments]);

  if (layout.length === 0) return null;

  const vaToPct = (va: number): number | null => {
    for (const item of layout) {
      if (va >= item.seg.start_va && va <= item.seg.end_va) {
        const frac = item.seg.size > 0 ? Math.min(1, Math.max(0, (va - item.seg.start_va) / item.seg.size)) : 0;
        return item.leftPct + frac * item.widthPct;
      }
    }
    return null;
  };

  const vpStartPct = vaToPct(loadedStart) ?? 0;
  const vpEndPct = vaToPct(loadedEnd) ?? vpStartPct;
  const vpWidthPct = Math.max(0.8, vpEndPct - vpStartPct);

  const minVA = segments[0].start_va;
  const maxVA = segments[segments.length - 1].end_va;

  return (
    <div className="flex shrink-0 flex-col gap-1 border-b bg-muted/15 px-2.5 py-1.5">
      <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
        <span>
          {fmtHex(minVA)} ({segments[0].name})
        </span>
        <span className="truncate text-foreground">
          {hoverInfo ? (
            <>
              Jump → <strong>{hoverInfo.sec}</strong> {fmtHex(hoverInfo.va)}
            </>
          ) : (
            <>
              Viewing <strong>{fmtHex(loadedStart)}</strong> .. <strong>{fmtHex(loadedEnd)}</strong> ({fmtBytes(Math.max(0, loadedEnd - loadedStart))} loaded)
            </>
          )}
        </span>
        <span>
          {fmtHex(maxVA)} ({segments[segments.length - 1].name})
        </span>
      </div>

      {/* Interactive Full-Binary IDA Navigation Band */}
      <div
        className="relative flex h-3.5 w-full cursor-pointer overflow-hidden rounded border border-border/80 bg-muted"
        onMouseLeave={() => setHoverInfo(null)}
      >
        {layout.map(({ seg, widthPct }) => (
          <div
            key={`${seg.name}-${seg.start_va}`}
            style={{ width: `${widthPct}%` }}
            className={cn("h-full border-r border-background/40 transition-colors last:border-r-0", segmentBandColor(seg))}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const frac = rect.width > 0 ? Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width)) : 0;
              const va = Math.floor(seg.start_va + frac * Math.max(0, seg.size - 1));
              setHoverInfo({ sec: seg.name, va });
            }}
            onClick={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const frac = rect.width > 0 ? Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width)) : 0;
              const va = Math.floor(seg.start_va + frac * Math.max(0, seg.size - 1));
              onJumpVa(fmtHex(va));
            }}
          />
        ))}

        {/* Active Patch Tick Markers */}
        {patchVAs.map((pva, idx) => {
          const pct = vaToPct(pva);
          if (pct === null) return null;
          return (
            <div
              key={`${pva}-${idx}`}
              style={{ left: `${pct}%` }}
              className="pointer-events-none absolute top-0 bottom-0 w-0.5 bg-red-600 shadow-xs"
            />
          );
        })}

        {/* Current Viewport Window Cursor */}
        <div
          style={{ left: `${vpStartPct}%`, width: `${vpWidthPct}%` }}
          className="pointer-events-none absolute top-0 bottom-0 border-x border-foreground bg-yellow-300/75 shadow-xs dark:bg-yellow-300/80"
        />
      </div>
    </div>
  );
}

function fmtHex(v?: number): string {
  if (v === undefined || v === null) return "—";
  return `0x${v.toString(16)}`;
}

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return "";
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

const OP_BADGE_META: Record<REIDBOpKind, { label: string; tone: Tone }> = {
  rename_symbol: { label: "Rename", tone: "blue" },
  rename_lvar: { label: "Rename var", tone: "blue" },
  retype_symbol: { label: "Prototype", tone: "violet" },
  retype_lvar: { label: "Var type", tone: "violet" },
  set_comment: { label: "Comment", tone: "slate" },
  patch_bytes: { label: "Patch", tone: "red" },
  undefine: { label: "Undef", tone: "amber" },
  make_code: { label: "MakeCode", tone: "green" },
  make_func: { label: "MakeFunc", tone: "green" },
  make_data: { label: "Data", tone: "blue" },
  make_offset: { label: "Offset", tone: "violet" },
  make_string: { label: "String", tone: "amber" },
};

interface PendingEditModal {
  opKind: REIDBOpKind;
  va: string;
  funcVa?: string;
  targetName: string;
  value: string;
  originalBytes: string;
  byteLen: number;
  note: string;
  canChooseLvar: boolean;
}

interface HistoryEntry {
  symId: number | null;
  va?: string;
  asmMode: AsmViewMode;
  pseudoLine?: number;
  pane: "asm" | "pseudocode";
}

function parseHexNum(va?: string): number | undefined {
  if (!va) return undefined;
  const clean = va.split("#")[0].trim().replace(/^0x/i, "");
  if (!clean) return undefined;
  const n = Number.parseInt(clean, 16);
  return Number.isNaN(n) ? undefined : n;
}

export function RECodeTab({
  taskId,
  initialTarget,
  onOpenInTopology,
}: {
  taskId: string;
  initialTarget?: { artifactId?: number; symbolId?: number; va?: string; name?: string; nonce: number } | null;
  onOpenInTopology?: (artifactId: number, va: string) => void;
}) {
  const [artifacts, setArtifacts] = React.useState<REArtifact[]>([]);
  const [artifactId, setArtifactId] = React.useState<number | null>(initialTarget?.artifactId ?? null);
  const [sidebarOpen, setSidebarOpen] = React.useState(true);
  const [category, setCategory] = React.useState<SymbolCategory>("all");
  const [sortBy, setSortBy] = React.useState<SymbolSort>("priority");
  const [symLimit, setSymLimit] = React.useState(350);
  const [symQuery, setSymQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");

  const [fontSize, setFontSize] = React.useState<number>(() => {
    if (typeof window !== "undefined") {
      const saved = Number(window.localStorage.getItem(FONT_SIZE_KEY));
      if (saved >= 11 && saved <= 18) return saved;
    }
    return 13.5;
  });

  const [symbols, setSymbols] = React.useState<RESymbol[]>([]);
  const [counts, setCounts] = React.useState<RESymbolCatalogCounts>({
    total: 0,
    analyzed: 0,
    user: 0,
    native_lib: 0,
    dynamic_api: 0,
    decompiled: 0,
  });
  const [listLoading, setListLoading] = React.useState(false);

  // Multi-tab Pseudocode Workspace state (`Pseudocode-A / B / C ...`)
  const [openTabs, setOpenTabs] = React.useState<ViewerSymbol[]>([]);
  const openTabsRef = React.useRef(openTabs);
  openTabsRef.current = openTabs;
  const catalogSeq = React.useRef(0);
  const annotationSeq = React.useRef(0);
  const idbSeq = React.useRef(0);
  const [activeTabId, setActiveTabId] = React.useState<number | null>(null);
  const [symLoading, setSymLoading] = React.useState(false);
  const [backStack, setBackStack] = React.useState<HistoryEntry[]>([]);
  const [forwardStack, setForwardStack] = React.useState<HistoryEntry[]>([]);
  const backStackRef = React.useRef<HistoryEntry[]>([]);
  backStackRef.current = backStack;
  const forwardStackRef = React.useRef<HistoryEntry[]>([]);
  forwardStackRef.current = forwardStack;
  const [paneLayout, setPaneLayout] = React.useState<CodePaneLayout>("split");

  // Shared IDA Focus & Cursor Synchronization state (Tab / F5 / Space / Esc)
  const [activePane, setActivePane] = React.useState<"asm" | "pseudocode">("asm");
  const [activeCursorVa, setActiveCursorVa] = React.useState<string | undefined>(undefined);
  const [activeCursorToken, setActiveCursorToken] = React.useState<string | undefined>(undefined);
  const [activePseudoLine, setActivePseudoLine] = React.useState<number>(0);
  const [shortcutsOpen, setShortcutsOpen] = React.useState(false);
  const [asmScrollVa, setAsmScrollVa] = React.useState<string | undefined>(undefined);
  const [pseudoScrollLine, setPseudoScrollLine] = React.useState<string | undefined>(undefined);
  const [asmFocusToken, setAsmFocusToken] = React.useState(0);
  const [pseudoFocusToken, setPseudoFocusToken] = React.useState(0);

  // IDA `G` Jump to Address / Symbol Modal state
  const [jumpModalOpen, setJumpModalOpen] = React.useState(false);
  const [jumpInput, setJumpInput] = React.useState("");

  // IDA View-A mode (`function` | `linear` whole-program infinite scroll | `graph` CFG)
  const [asmMode, setAsmMode] = React.useState<AsmViewMode>("function");
  const lastTextAsmModeRef = React.useRef<"function" | "linear">("function");
  const [linearChunks, setLinearChunks] = React.useState<RELinearViewResponse[]>([]);
  const [linearLoading, setLinearLoading] = React.useState(false);
  const [linearLoadingPrev, setLinearLoadingPrev] = React.useState(false);
  const [linearLoadingNext, setLinearLoadingNext] = React.useState(false);
  const [linearPrependToken, setLinearPrependToken] = React.useState(0);
  const [linearScrollToVa, setLinearScrollToVa] = React.useState<string | undefined>(undefined);
  const linearHead = linearChunks[0] ?? null;
  const linearTail = linearChunks[linearChunks.length - 1] ?? null;
  const linearView = linearHead;
  const linearChunksRef = React.useRef<RELinearViewResponse[]>([]);
  linearChunksRef.current = linearChunks;
  const linearPrevBusyRef = React.useRef(false);
  const linearNextBusyRef = React.useRef(false);

  // Bottom dock (xrefs | notes | IDB edits & patches)
  const [bottomDock, setBottomDock] = React.useState<BottomDockTab>(null);
  const [xrefs, setXrefs] = React.useState<REXref[]>([]);
  const [xrefTarget, setXrefTarget] = React.useState<{ va?: number; vaHex?: string; name?: string } | null>(null);
  const [annotations, setAnnotations] = React.useState<REAnnotation[]>([]);
  const [idbOps, setIdbOps] = React.useState<REIDBOp[]>([]);
  const [hasIDB, setHasIDB] = React.useState(false);

  // Interactive IDA Edit Modal & mutation busy flag
  const [editModal, setEditModal] = React.useState<PendingEditModal | null>(null);
  const [pocDialogOpen, setPocDialogOpen] = React.useState(false);
  const [mutating, setMutating] = React.useState(false);
  const [exporting, setExporting] = React.useState<string | null>(null);

  // Annotation form state
  const [renamedTo, setRenamedTo] = React.useState("");
  const [roleLabel, setRoleLabel] = React.useState("");
  const [annStatus, setAnnStatus] = React.useState("observation");
  const [evidenceRef, setEvidenceRef] = React.useState("");
  const [comment, setComment] = React.useState("");

  const searchInputRef = React.useRef<HTMLInputElement>(null);
  const selectedSym = React.useMemo(
    () => openTabs.find((tb) => tb.id === activeTabId) ?? openTabs[0] ?? null,
    [openTabs, activeTabId],
  );
  // The API coalesces reads across mounts. Only retain negative hints
  // within this editor, never code or cross-session pending promises.
  const emptyUntil = React.useRef(new Map<string, number>());
  React.useEffect(() => {
    const misses = emptyUntil.current;
    misses.clear();
    return onTaskWrite((task, groups) => {
      if (task === encodeURIComponent(taskId) && groups.includes("inventory")) misses.clear();
    });
  }, [taskId]);
  const needsPseudocode = paneLayout !== "asm" || !selectedSym?.disasm;
  React.useEffect(() => {
    if (!needsPseudocode || !selectedSym?.decompile_pending || selectedSym.artifact_id !== artifactId) return;
    const key = `${taskId}/${artifactId}/${selectedSym.id}`;
    const finish = (full: RESymbol) => {
      const next = { ...full, disasm: full.disasm || selectedSym.disasm, decompile_pending: false, retryDecompile: !full.pseudocode };
      // Never steal focus or overwrite a newer edit, reload or reopened tab.
      setOpenTabs((tabs) => tabs.map((tab) => tab === selectedSym ? next : tab));
    };
    if ((emptyUntil.current.get(key) ?? 0) > Date.now() && selectedSym.disasm) {
      finish(selectedSym);
      return;
    }
    // Skip functions passed through while quickly navigating the list.
    const timer = window.setTimeout(() => {
      void api.reGetSymbol(taskId, artifactId, selectedSym.id).then((full) => {
        const misses = emptyUntil.current;
        if (full.pseudocode) misses.delete(key);
        else {
          const now = Date.now();
          for (const [k, until] of misses) if (until <= now) misses.delete(k);
          const oldest = misses.keys().next();
          if (misses.size >= 64 && !oldest.done) misses.delete(oldest.value);
          misses.set(key, now + 60_000);
        }
        finish(full);
      }, () => finish(selectedSym));
    }, selectedSym.disasm ? 150 : 0);
    return () => window.clearTimeout(timer);
  }, [artifactId, needsPseudocode, selectedSym, taskId]);
  const currentArtifact = React.useMemo(
    () => artifacts.find((a) => a.id === artifactId) ?? null,
    [artifacts, artifactId],
  );
  // Build fast lookup map of full binary IAT/PLT imports + exports + loaded symbols → IDA syntax colors
  const symbolKindsMap = React.useMemo<ReadonlyMap<string, DisasmCodeKind>>(() => {
    const map = new Map<string, DisasmCodeKind>();
    const setKind = (key: string, cat: DisasmCodeKind) => {
      if (key.length < 2) return;
      const cur = map.get(key);
      if (!cur || cat === "entry" || (cat === "dynamic_api" && cur !== "entry")) {
        map.set(key, cat);
      }
    };
    const register = (raw: string | undefined, cat: DisasmCodeKind) => {
      for (const k of normalizeSymbolLookupKeys(raw)) {
        setKind(k, cat);
      }
    };

    // 1. Seed full IAT / PLT import table (PE / ELF / Mach-O) so WinAPI & OS APIs always color IDA pink even on large paginated binaries.
    const imports = currentArtifact?.metadata?.imports;
    if (imports && imports.length > 0) {
      for (const imp of imports) {
        if (!imp?.name) continue;
        const cat: DisasmCodeKind = isCrtRuntimeLibrary(imp.library) ? "native_lib" : "dynamic_api";
        register(imp.name, cat);
        if (imp.library) register(`${imp.library}!${imp.name}`, cat);
      }
    }
    const exportsList = currentArtifact?.metadata?.exports;
    if (exportsList && exportsList.length > 0) {
      for (const exp of exportsList) {
        if (exp?.name) register(exp.name, "entry");
      }
    }

    // 2. Layer loaded artifact symbols (preserving task renames & origin classes).
    for (const s of symbols) {
      const disp = s.renamed_to || s.name;
      const cat = toCodeDisasmKind(
        classifyDisasmSymbol({
          kind: s.kind,
          origin_class: s.origin_class,
          library_owner: s.library_owner,
          name: disp,
          role: s.role,
          signature: s.signature,
        }),
      );
      register(s.name, cat);
      register(s.renamed_to, cat);
      register(s.demangled_name, cat);
    }
    return map;
  }, [currentArtifact, symbols]);
  const selectedSymRef = React.useRef<RESymbol | null>(null);
  selectedSymRef.current = selectedSym;
  const asmModeRef = React.useRef<AsmViewMode>(asmMode);
  asmModeRef.current = asmMode;
  const activePaneRef = React.useRef<"asm" | "pseudocode">(activePane);
  activePaneRef.current = activePane;
  const activeCursorVaRef = React.useRef<string | undefined>(activeCursorVa);
  activeCursorVaRef.current = activeCursorVa;
  const activePseudoLineRef = React.useRef<number>(activePseudoLine);
  activePseudoLineRef.current = activePseudoLine;
  const lastJumpNonceRef = React.useRef<number>(0);

  const captureCurrentSnapshot = React.useCallback((override?: Partial<HistoryEntry>): HistoryEntry | null => {
    const curSym = selectedSymRef.current;
    const entry: HistoryEntry = {
      symId: override?.symId !== undefined ? override.symId : (curSym?.id ?? null),
      va:
        override?.va ??
        activeCursorVaRef.current ??
        (curSym?.va !== undefined ? fmtHex(curSym.va) : undefined),
      asmMode: override?.asmMode ?? asmModeRef.current,
      pseudoLine: override?.pseudoLine ?? activePseudoLineRef.current,
      pane: override?.pane ?? activePaneRef.current,
    };
    if (entry.symId === null && !entry.va) return null;
    return entry;
  }, []);

  const pushHistorySnapshot = React.useCallback(
    (override?: Partial<HistoryEntry>) => {
      const entry = captureCurrentSnapshot(override);
      if (!entry) return;
      setForwardStack([]);
      setBackStack((stk) => {
        const top = stk[stk.length - 1];
        if (
          top &&
          top.symId === entry.symId &&
          top.va?.toLowerCase() === entry.va?.toLowerCase() &&
          top.asmMode === entry.asmMode
        ) {
          return stk;
        }
        return [...stk.slice(-39), entry];
      });
    },
    [captureCurrentSnapshot],
  );

  const changeFontSize = (delta: number) => {
    setFontSize((cur) => {
      const next = Math.max(11, Math.min(18, Number((cur + delta).toFixed(1))));
      try {
        window.localStorage.setItem(FONT_SIZE_KEY, String(next));
      } catch {
        /* ignore */
      }
      return next;
    });
  };

  React.useEffect(() => {
    if (symQuery === debouncedQuery) return;
    const tmr = window.setTimeout(() => {
      setDebouncedQuery(symQuery);
      setSymLimit(350);
    }, 180);
    return () => window.clearTimeout(tmr);
  }, [symQuery, debouncedQuery]);

  React.useEffect(() => {
    api.reTaskArtifacts(taskId).then((arts) => {
      setArtifacts(arts);
      if (arts.length > 0) {
        const prim = arts.find((a) => a.role === "primary") ?? arts[0];
        setArtifactId((cur) => cur ?? prim.id);
      }
    });
  }, [taskId]);

  const loadIDBOps = React.useCallback(
    (aid: number) => {
      const seq = ++idbSeq.current;
      api
        .reListIDBOps(taskId, aid, false)
        .then((res) => {
          if (seq !== idbSeq.current) return;
          setIdbOps(res.ops);
          setHasIDB(res.has_idb);
        })
        .catch(() => {
          if (seq === idbSeq.current) setIdbOps([]);
        });
    },
    [taskId],
  );

  const loadLinearAt = React.useCallback(
    async (aid: number, vaStr?: string) => {
      setLinearLoading(true);
      try {
        const res = await api.reLinearView(taskId, aid, { va: vaStr, window: "0x1000", center: Boolean(vaStr) });
        setLinearChunks([res]);
        setHasIDB(res.has_idb);
        setLinearScrollToVa(`${fmtHex(res.focus_va)}#${Date.now()}`);
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setLinearLoading(false);
      }
    },
    [taskId],
  );

  const prependLinearChunk = React.useCallback(async () => {
    if (!artifactId || linearPrevBusyRef.current) return;
    const head = linearChunksRef.current[0];
    if (!head || head.prev_va === undefined) return;
    linearPrevBusyRef.current = true;
    setLinearLoadingPrev(true);
    try {
      const span = head.start_va > head.prev_va && head.start_va - head.prev_va <= 0x2000 ? head.start_va - head.prev_va : 0xc00;
      const res = await api.reLinearView(taskId, artifactId, {
        va: fmtHex(head.prev_va),
        window: `0x${span.toString(16)}`,
      });
      setLinearChunks((prev) => {
        if (prev.some((c) => c.start_va === res.start_va && c.section === res.section)) return prev;
        const next = [res, ...prev];
        return next.length > MAX_LINEAR_CHUNKS ? next.slice(0, MAX_LINEAR_CHUNKS) : next;
      });
      setLinearPrependToken((n) => n + 1);
    } catch {
      /* ignore transient scroll fetch error */
    } finally {
      linearPrevBusyRef.current = false;
      setLinearLoadingPrev(false);
    }
  }, [artifactId, taskId]);

  const appendLinearChunk = React.useCallback(async () => {
    if (!artifactId || linearNextBusyRef.current) return;
    const tail = linearChunksRef.current[linearChunksRef.current.length - 1];
    if (!tail || tail.next_va === undefined) return;
    linearNextBusyRef.current = true;
    setLinearLoadingNext(true);
    try {
      const res = await api.reLinearView(taskId, artifactId, {
        va: fmtHex(tail.next_va),
        window: "0xC00",
      });
      setLinearChunks((prev) => {
        if (prev.some((c) => c.start_va === res.start_va && c.section === res.section)) return prev;
        const next = [...prev, res];
        return next.length > MAX_LINEAR_CHUNKS ? next.slice(next.length - MAX_LINEAR_CHUNKS) : next;
      });
    } catch {
      /* ignore transient scroll fetch error */
    } finally {
      linearNextBusyRef.current = false;
      setLinearLoadingNext(false);
    }
  }, [artifactId, taskId]);

  const jumpLinearOrLoad = React.useCallback(
    (aid: number, vaStr?: string) => {
      const wantNum = parseHexNum(vaStr);
      const chunks = linearChunksRef.current;
      const head = chunks[0];
      const tail = chunks[chunks.length - 1];
      if (
        vaStr &&
        wantNum !== undefined &&
        head &&
        tail &&
        head.artifact_id === aid &&
        wantNum >= head.start_va &&
        wantNum <= tail.end_va
      ) {
        setLinearScrollToVa(`${fmtHex(wantNum)}#${Date.now()}`);
        return;
      }
      void loadLinearAt(aid, vaStr);
    },
    [loadLinearAt],
  );

  const upsertOpenTab = React.useCallback(
    (full: RESymbol, pushHistory = false, restore?: { va?: string; pseudoLine?: number }) => {
      setOpenTabs((prev) => {
        const idx = prev.findIndex((p) => p.id === full.id);
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = full;
          return copy;
        }
        const next = [...prev, full];
        return next.length > MAX_OPEN_TABS ? next.slice(next.length - MAX_OPEN_TABS) : next;
      });
      if (pushHistory && selectedSymRef.current && selectedSymRef.current.id !== full.id) {
        pushHistorySnapshot();
      }
      setActiveTabId(full.id);
      setRenamedTo(full.renamed_to || "");
      setRoleLabel(full.role && full.role !== "Application Logic" ? full.role : "");
      if (restore) {
        const targetVa = restore.va ?? (full.va !== undefined ? fmtHex(full.va) : undefined);
        setActiveCursorVa(targetVa);
        if (targetVa) setAsmScrollVa(`${targetVa}#${Date.now()}`);
        if (restore.pseudoLine !== undefined) {
          setActivePseudoLine(restore.pseudoLine);
          setPseudoScrollLine(`${restore.pseudoLine}#${Date.now()}`);
        }
      } else {
        const entryVa = full.va !== undefined ? fmtHex(full.va) : undefined;
        setActiveCursorVa(entryVa);
        setActivePseudoLine(0);
      }
    },
    [pushHistorySnapshot],
  );

  // Late responses must not open a function or request its xrefs after navigation.
  const selectionSeq = React.useRef(0);
  const xrefSeq = React.useRef(0);
  React.useEffect(() => {
    setSymLoading(false);
    return () => {
      selectionSeq.current++;
      xrefSeq.current++;
      catalogSeq.current++;
    };
  }, [artifactId]);

  const loadXrefsForSymbol = React.useCallback(
    (aid: number, full: RESymbol) => {
      const seq = ++xrefSeq.current;
      setXrefTarget({
        va: full.va,
        vaHex: full.va !== undefined ? fmtHex(full.va) : undefined,
        name: full.renamed_to || full.name,
      });
      if (full.va !== undefined || full.name) {
        api
          .reListXrefs(taskId, aid, {
            va: full.va !== undefined ? fmtHex(full.va) : undefined,
            symbol: full.va === undefined ? full.name : undefined,
          })
          .then((rows) => { if (seq === xrefSeq.current) setXrefs(rows); })
          .catch(() => { if (seq === xrefSeq.current) setXrefs([]); });
      } else {
        setXrefs([]);
      }
    },
    [taskId],
  );

  const handleShowXrefs = React.useCallback(
    (target: { va?: string; name?: string }) => {
      if (!artifactId) return;
      const seq = ++xrefSeq.current;
      const numVa = parseHexNum(target.va);
      setXrefTarget({ va: numVa, vaHex: target.va, name: target.name });
      setBottomDock("xrefs");
      api
        .reListXrefs(taskId, artifactId, {
          va: target.va,
          symbol: !target.va ? target.name : undefined,
        })
        .then((rows) => { if (seq === xrefSeq.current) setXrefs(rows); })
        .catch(() => { if (seq === xrefSeq.current) setXrefs([]); });
    },
    [artifactId, taskId],
  );

  const selectSymbolById = React.useCallback(
    async (
      aid: number,
      sid: number,
      pushHistory = false,
      forceReload = false,
      restore?: { va?: string; pseudoLine?: number; asmMode?: AsmViewMode },
    ) => {
      const seq = ++selectionSeq.current;
      const targetMode = restore?.asmMode ?? asmModeRef.current;
      // Instant 0ms tab switch if already open & not forced reload
      if (!forceReload) {
        const cached = openTabsRef.current.find((tb) => tb.id === sid && tb.artifact_id === aid);
        if (cached) {
          setSymLoading(false);
          if (pushHistory && selectedSymRef.current && selectedSymRef.current.id !== cached.id) {
            pushHistorySnapshot();
          }
          setActiveTabId(cached.id);
          setRenamedTo(cached.renamed_to || "");
          setRoleLabel(cached.role && cached.role !== "Application Logic" ? cached.role : "");
          if (restore) {
            const rVa = restore.va ?? (cached.va !== undefined ? fmtHex(cached.va) : undefined);
            setActiveCursorVa(rVa);
            if (rVa) setAsmScrollVa(`${rVa}#${Date.now()}`);
            if (restore.pseudoLine !== undefined) {
              setActivePseudoLine(restore.pseudoLine);
              setPseudoScrollLine(`${restore.pseudoLine}#${Date.now()}`);
            }
          } else {
            const entryVa = cached.va !== undefined ? fmtHex(cached.va) : undefined;
            setActiveCursorVa(entryVa);
            setActivePseudoLine(0);
          }
          loadXrefsForSymbol(aid, cached);
          if (targetMode === "linear") {
            const lVa = restore?.va ?? (cached.va !== undefined ? fmtHex(cached.va) : undefined);
            if (lVa) jumpLinearOrLoad(aid, lVa);
          }
          return;
        }
      }

      setSymLoading(true);
      try {
        const full = await api.reGetSymbol(taskId, aid, sid, !forceReload);
        if (seq !== selectionSeq.current) return;
        upsertOpenTab(full, pushHistory, restore);
        loadXrefsForSymbol(aid, full);
        if (targetMode === "linear") {
          const lVa = restore?.va ?? (full.va !== undefined ? fmtHex(full.va) : undefined);
          if (lVa) jumpLinearOrLoad(aid, lVa);
        }
      } catch {
        if (seq === selectionSeq.current) toast.error(t("Could not load symbol details"));
      } finally {
        if (seq === selectionSeq.current) setSymLoading(false);
      }
    },
    [jumpLinearOrLoad, loadXrefsForSymbol, pushHistorySnapshot, taskId, upsertOpenTab],
  );

  const navigateToTarget = React.useCallback(
    async (target: { va?: string; name?: string; openNewTab?: boolean }) => {
      if (!artifactId) return;

      // Intra-function VA check: if target VA lies inside currently open function (and isn't its own start),
      // jump straight to that instruction/block without leaving the function (just like IDA `G`)!
      const curSym = selectedSymRef.current;
      const targetNum = parseHexNum(target.va);
      if (
        targetNum !== undefined &&
        !target.name &&
        curSym &&
        curSym.va !== undefined &&
        curSym.size &&
        targetNum >= curSym.va &&
        targetNum < curSym.va + curSym.size &&
        asmModeRef.current !== "linear"
      ) {
        pushHistorySnapshot();
        const hex = fmtHex(targetNum);
        setActiveCursorVa(hex);
        setAsmScrollVa(`${hex}#${Date.now()}`);
        setActivePane("asm");
        setAsmFocusToken((n) => n + 1);
        return;
      }

      if (asmModeRef.current === "linear" && target.va && !target.name && !target.openNewTab) {
        pushHistorySnapshot();
        setActiveCursorVa(target.va);
        jumpLinearOrLoad(artifactId, target.va);
        return;
      }

      const qName = target.name?.trim().toLowerCase();
      const qVa = target.va?.trim().toLowerCase();
      const curDispName = (curSym?.renamed_to || curSym?.name || "").toLowerCase();
      const curLastDot = curDispName.lastIndexOf(".");
      const curParentPrefix = curLastDot > 0 ? curDispName.slice(0, curLastDot) : "";

      let existing = symbols.find(
        (s) =>
          (qName && (s.name.toLowerCase() === qName || s.renamed_to?.toLowerCase() === qName)) ||
          (qVa && s.va !== undefined && fmtHex(s.va).toLowerCase() === qVa),
      );
      // Managed Java/C# resolution: match short renamed/original method or class names
      // (preferring methods inside the currently open class first).
      if (!existing && qName) {
        const suffix = `.${qName}`;
        if (curParentPrefix) {
          const sameClassFull = `${curParentPrefix}${suffix}`;
          existing = symbols.find(
            (s) => s.renamed_to?.toLowerCase() === sameClassFull || s.name.toLowerCase() === sameClassFull,
          );
        }
        if (!existing) {
          existing = symbols.find((s) => s.renamed_to?.toLowerCase().endsWith(suffix));
        }
        if (!existing) {
          existing = symbols.find((s) => s.name.toLowerCase().endsWith(suffix));
        }
      }
      if (existing) {
        void selectSymbolById(artifactId, existing.id, true);
        return;
      }

      const seq = ++selectionSeq.current;
      setSymLoading(true);
      try {
        const resolved = await api.reResolveSymbol(taskId, artifactId, { va: target.va, name: target.name }, true);
        if (seq !== selectionSeq.current) return;
        upsertOpenTab(resolved, true);
        loadXrefsForSymbol(artifactId, resolved);
      } catch {
        if (seq !== selectionSeq.current) return;
        // Fallback: if address isn't a function start, jump straight to Full Program Linear View!
        if (target.va) {
          pushHistorySnapshot();
          setAsmMode("linear");
          lastTextAsmModeRef.current = "linear";
          setActiveCursorVa(target.va);
          setActivePane("asm");
          jumpLinearOrLoad(artifactId, target.va);
          setAsmFocusToken((n) => n + 1);
          toast.info(t("Jumped to {va} in Full Program IDA View-A", { va: target.va }));
        } else {
          toast.info(t("Target {ref} is outside indexed function symbols", { ref: target.name || target.va || "" }));
        }
      } finally {
        if (seq === selectionSeq.current) setSymLoading(false);
      }
    },
    [artifactId, jumpLinearOrLoad, loadXrefsForSymbol, pushHistorySnapshot, selectSymbolById, symbols, taskId, upsertOpenTab],
  );

  // Authentic IDA `Space` / Mode Switcher: NEVER resets to top of function — stays at exact cursor VA / Basic Block!
  const switchAsmMode = React.useCallback(
    (nextMode: AsmViewMode, explicitVa?: string) => {
      const va =
        explicitVa ??
        activeCursorVaRef.current ??
        (selectedSymRef.current?.va !== undefined ? fmtHex(selectedSymRef.current.va) : undefined);

      if (asmModeRef.current !== "graph") {
        lastTextAsmModeRef.current = asmModeRef.current;
      }
      if (nextMode !== "graph") {
        lastTextAsmModeRef.current = nextMode;
      }

      setActivePane("asm");
      if (va) {
        setActiveCursorVa(va);
        setAsmScrollVa(`${va}#${Date.now()}`);
      }
      setAsmMode(nextMode);
      if (nextMode === "linear" && artifactId) {
        jumpLinearOrLoad(artifactId, va);
      }
      setAsmFocusToken((n) => n + 1);
    },
    [artifactId, jumpLinearOrLoad],
  );

  // Authentic IDA `Tab` / `F5` Sync: IDA View-A (Text / Linear / CFG Graph) -> Pseudocode-A
  const handleTabFromAsm = React.useCallback(
    (info: { va?: string; rowIdx?: number }) => {
      const sym = selectedSymRef.current;
      const va = info.va || activeCursorVaRef.current || (sym?.va !== undefined ? fmtHex(sym.va) : undefined);
      if (va) setActiveCursorVa(va);

      if (sym?.pseudocode) {
        const syncedLine = findPseudoLineForAsm(sym.disasm || "", sym.pseudocode, va);
        setActivePseudoLine(syncedLine);
        setPseudoScrollLine(`${syncedLine}#${Date.now()}`);
      }
      setActivePane("pseudocode");
      setPaneLayout((cur) => (cur === "asm" ? "pseudocode" : cur));
      setPseudoFocusToken((n) => n + 1);
    },
    [],
  );

  // Authentic IDA `Tab` / `F5` Sync: Pseudocode-A -> IDA View-A (Text / Linear / CFG Graph)
  const handleTabFromPseudo = React.useCallback(
    (info: { va?: string; rowIdx: number }) => {
      const sym = selectedSymRef.current;
      setActivePseudoLine(info.rowIdx);

      const syncedVa = sym?.disasm
        ? findAsmVaForPseudoLine(sym.disasm, sym.pseudocode || "", info.rowIdx)
        : info.va || (sym?.va !== undefined ? fmtHex(sym.va) : undefined);

      if (syncedVa) {
        setActiveCursorVa(syncedVa);
        setAsmScrollVa(`${syncedVa}#${Date.now()}`);
        if (asmModeRef.current === "linear" && artifactId) {
          jumpLinearOrLoad(artifactId, syncedVa);
        }
      }
      setActivePane("asm");
      setPaneLayout((cur) => (cur === "pseudocode" ? "asm" : cur));
      setAsmFocusToken((n) => n + 1);
    },
    [artifactId, jumpLinearOrLoad],
  );

  const handleLocalJump = React.useCallback(
    (fromVa: string | undefined, toVa: string | undefined) => {
      if (fromVa) {
        pushHistorySnapshot({ va: fromVa, pane: "asm" });
      }
      if (toVa) {
        setActiveCursorVa(toVa);
      }
    },
    [pushHistorySnapshot],
  );

  const closeTab = (sid: number, e: React.MouseEvent) => {
    e.stopPropagation();
    setOpenTabs((prev) => {
      const next = prev.filter((tb) => tb.id !== sid);
      if (activeTabId === sid) {
        const idx = prev.findIndex((tb) => tb.id === sid);
        const fallback = next[Math.min(idx, next.length - 1)] ?? null;
        setActiveTabId(fallback?.id ?? null);
      }
      return next;
    });
  };

  const restoreHistoryEntry = React.useCallback(
    (entry: HistoryEntry) => {
      if (!artifactId) return;
      window.setTimeout(() => {
        if (entry.asmMode !== "graph") {
          lastTextAsmModeRef.current = entry.asmMode;
        }
        setAsmMode(entry.asmMode);
        setActivePane(entry.pane);
        if (entry.va) {
          setActiveCursorVa(entry.va);
          setAsmScrollVa(`${entry.va}#${Date.now()}`);
        }
        if (entry.pseudoLine !== undefined) {
          setActivePseudoLine(entry.pseudoLine);
          setPseudoScrollLine(`${entry.pseudoLine}#${Date.now()}`);
        }

        const curSymId = selectedSymRef.current?.id ?? null;
        if (entry.symId !== null && entry.symId !== curSymId) {
          void selectSymbolById(artifactId, entry.symId, false, false, {
            va: entry.va,
            pseudoLine: entry.pseudoLine,
            asmMode: entry.asmMode,
          });
        } else if (entry.asmMode === "linear" && entry.va) {
          jumpLinearOrLoad(artifactId, entry.va);
        }

        if (entry.pane === "pseudocode") {
          setPaneLayout((cur) => (cur === "asm" ? "pseudocode" : cur));
          setPseudoFocusToken((n) => n + 1);
        } else {
          setPaneLayout((cur) => (cur === "pseudocode" ? "asm" : cur));
          setAsmFocusToken((n) => n + 1);
        }
      }, 0);
    },
    [artifactId, jumpLinearOrLoad, selectSymbolById],
  );

  // Authentic IDA `Esc` / Mouse Back (`XButton1`) / `Alt+Left`: restores previous function, VA & line!
  const goBack = React.useCallback(() => {
    if (!artifactId) return;
    setBackStack((stk) => {
      if (stk.length === 0) return stk;
      const entry = stk[stk.length - 1];
      const curSnap = captureCurrentSnapshot();
      if (curSnap) {
        setForwardStack((fwd) => [...fwd.slice(-39), curSnap]);
      }
      restoreHistoryEntry(entry);
      return stk.slice(0, -1);
    });
  }, [artifactId, captureCurrentSnapshot, restoreHistoryEntry]);

  // Authentic IDE Mouse Forward (`XButton2`) / `Alt+Right`: steps forward again!
  const goForward = React.useCallback(() => {
    if (!artifactId) return;
    setForwardStack((stk) => {
      if (stk.length === 0) return stk;
      const entry = stk[stk.length - 1];
      const curSnap = captureCurrentSnapshot();
      if (curSnap) {
        setBackStack((bck) => [...bck.slice(-39), curSnap]);
      }
      restoreHistoryEntry(entry);
      return stk.slice(0, -1);
    });
  }, [artifactId, captureCurrentSnapshot, restoreHistoryEntry]);

  // Tier 1 navigation: consume Back/Forward inside Code IDE while backStack/forwardStack has entries;
  // once exhausted, return false so AppNavBridge cascades cleanly to Tier 2 (Task Detail tab history).
  useAppNavHandler(NAV_PRIORITY_SUBTAB, (dir) => {
    if (dir === "back") {
      if (backStackRef.current.length === 0) return false;
      goBack();
      return true;
    }
    if (forwardStackRef.current.length === 0) return false;
    goForward();
    return true;
  });

  const openJumpModal = React.useCallback(() => {
    setJumpInput(activeCursorVaRef.current || "");
    setJumpModalOpen(true);
  }, []);

  const submitJumpModal = React.useCallback(() => {
    const raw = jumpInput.trim();
    if (!raw) return;
    setJumpModalOpen(false);
    if (/^0x[0-9a-fA-F]+$/i.test(raw)) {
      void navigateToTarget({ va: raw.toLowerCase() });
    } else if (/^[0-9a-fA-F]{4,16}$/.test(raw)) {
      void navigateToTarget({ va: `0x${raw.toLowerCase()}` });
    } else {
      void navigateToTarget({ name: raw, openNewTab: activePaneRef.current === "pseudocode" });
    }
  }, [jumpInput, navigateToTarget]);

  const loadCatalog = React.useCallback(
    (autoSelectFirst = false) => {
      if (!artifactId) return;
      // A catalog response must not replace the function requested by another task tab.
      const jumping = initialTarget && initialTarget.nonce !== lastJumpNonceRef.current;
      const seq = ++catalogSeq.current;
      setListLoading(true);
      api
        .reListSymbolsCatalog(taskId, artifactId, {
          category,
          q: debouncedQuery,
          sort: sortBy,
          limit: symLimit,
        })
        .then((res) => {
          if (seq !== catalogSeq.current) return;
          setSymbols(res.symbols);
          setCounts(res.counts);
          const curSym = selectedSymRef.current;
          if (!jumping && res.symbols.length > 0 && (autoSelectFirst || !curSym || curSym.artifact_id !== artifactId)) {
            void selectSymbolById(artifactId, res.symbols[0].id, false);
          }
        })
        .catch(() => {
          if (seq === catalogSeq.current) setSymbols([]);
        })
        .finally(() => {
          if (seq === catalogSeq.current) setListLoading(false);
        });
    },
    [artifactId, category, debouncedQuery, initialTarget, selectSymbolById, sortBy, symLimit, taskId],
  );

  const loadAnnotations = React.useCallback(() => {
    if (!artifactId) return;
    const seq = ++annotationSeq.current;
    api
      .reListAnnotations(taskId, artifactId)
      .then((rows) => {
        if (seq === annotationSeq.current) setAnnotations(rows);
      })
      .catch(() => {
        if (seq === annotationSeq.current) setAnnotations([]);
      });
  }, [artifactId, taskId]);

  // Filtering and opening a symbol do not change the artifact's notes or edits.
  const loadMetadata = React.useCallback(() => {
    if (!artifactId) return;
    loadAnnotations();
    loadIDBOps(artifactId);
  }, [artifactId, loadAnnotations, loadIDBOps]);
  React.useEffect(loadMetadata, [loadMetadata]);
  React.useEffect(() => {
    loadCatalog();
  }, [loadCatalog]);

  // Initial load for whole-program linear view ONLY when chunks are empty for this artifact
  React.useEffect(() => {
    if (asmMode !== "linear" || !artifactId) return;
    const chunks = linearChunksRef.current;
    if (chunks.length > 0 && chunks[0]?.artifact_id === artifactId) return;
    const targetVa =
      activeCursorVaRef.current ??
      (selectedSymRef.current?.va !== undefined ? fmtHex(selectedSymRef.current.va) : undefined);
    void loadLinearAt(artifactId, targetVa);
  }, [asmMode, artifactId, loadLinearAt]);

  // Cross-tab jumps must wait for the target artifact before resolving an address.
  React.useEffect(() => {
    if (!initialTarget || initialTarget.nonce === lastJumpNonceRef.current) return;
    const targetAid = initialTarget.artifactId ?? artifactId;
    if (!targetAid) return;
    if (targetAid !== artifactId) {
      setArtifactId(targetAid);
      return;
    }
    lastJumpNonceRef.current = initialTarget.nonce;
    if (initialTarget.symbolId && initialTarget.symbolId > 0) {
      void selectSymbolById(targetAid, initialTarget.symbolId, true);
    } else if (initialTarget.va || initialTarget.name) {
      void navigateToTarget({ va: initialTarget.va, name: initialTarget.name, openNewTab: true });
    }
  }, [initialTarget, artifactId, navigateToTarget, selectSymbolById]);

  // Execute real IDA .i64 mutation and refresh open tabs + linear view + ops ledger!
  const applyIDBMutation = React.useCallback(
    async (ops: REIDBOpInput[]) => {
      if (!artifactId) return;
      setMutating(true);
      try {
        const res = await api.reMutateIDB(taskId, artifactId, ops, "analyst");
        if (res.symbols && res.symbols.length > 0) {
          for (const refreshed of res.symbols) {
            upsertOpenTab(refreshed, false);
          }
          // Update matching entries in sidebar catalog without full 37k reload
          setSymbols((prev) =>
            prev.map((s) => {
              const upd = res.symbols?.find((u) => u.id === s.id || (u.va !== undefined && u.va === s.va));
              return upd ? { ...s, name: upd.name, renamed_to: upd.renamed_to, signature: upd.signature, size: upd.size } : s;
            }),
          );
        } else if (selectedSymRef.current && selectedSymRef.current.id > 0) {
          void selectSymbolById(artifactId, selectedSymRef.current.id, false, true);
        }

        if (asmMode === "linear" && linearView) {
          const stayVa = ops[0]?.va || activeCursorVaRef.current || fmtHex(linearView.focus_va);
          void loadLinearAt(artifactId, stayVa).then(() => {
            setAsmFocusToken((n) => n + 1);
          });
        }
        loadIDBOps(artifactId);

        if (res.idb_warning) {
          toast.warning(res.synced_to_idb ? `Saved to .i64 (${res.idb_warning})` : `Recorded in ledger (${res.idb_warning})`);
        } else {
          toast.success(res.synced_to_idb ? t("Applied & saved to IDA .i64") : t("Recorded in IDB ledger"));
        }
        setEditModal(null);
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setMutating(false);
      }
    },
    [artifactId, asmMode, linearView, loadIDBOps, loadLinearAt, selectSymbolById, taskId, upsertOpenTab],
  );

  // Handle interactive IDA actions triggered by hotkeys (N, Y, ;, E, U, C, P) or buttons in RECodeViewer / RECFGGraph
  const handleCodeAction = React.useCallback(
    (payload: RECodeActionPayload) => {
      if (!artifactId) return;
      const isManagedSym =
        selectedSym?.source === "dnspy" || selectedSym?.source === "ilspy" || selectedSym?.source === "jadx";
      const funcVaStr = selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : undefined;
      const targetVa = payload.va || funcVaStr || (isManagedSym ? "0x0" : undefined);
      if (!targetVa) {
        toast.info(t("Select an instruction or address line first"));
        return;
      }

      // Immediate 1-click actions (MakeCode C, MakeFunc P, Data D, Offset O, String A) — zero modal friction just like IDA!
      if (payload.action === "make_code") {
        void applyIDBMutation([{ op_kind: "make_code", va: targetVa, func_va: funcVaStr }]);
        return;
      }
      if (payload.action === "make_func") {
        void applyIDBMutation([{ op_kind: "make_func", va: targetVa }]);
        return;
      }
      if (payload.action === "make_data") {
        const curMn = (payload.mnemonic || "").trim().toLowerCase();
        // IDA `D` data-size cycle: db -> dw -> dd -> dq -> db
        let nextDir = "db";
        let nextSz = 1;
        if (curMn === "db") {
          nextDir = "dw";
          nextSz = 2;
        } else if (curMn === "dw") {
          nextDir = "dd";
          nextSz = 4;
        } else if (curMn === "dd") {
          nextDir = "dq";
          nextSz = 8;
        } else if (curMn === "dq") {
          nextDir = "db";
          nextSz = 1;
        }
        void applyIDBMutation([
          { op_kind: "make_data", va: targetVa, func_va: funcVaStr, new_value: nextDir, size: nextSz },
        ]);
        return;
      }
      if (payload.action === "make_offset") {
        const curArt = artifacts.find((a) => a.id === artifactId);
        const ptrSz = curArt?.bits === 32 ? 4 : 8;
        const alreadyOffset = /^offset\s+/i.test((payload.rawOperands || "").trim());
        void applyIDBMutation([
          {
            op_kind: "make_offset",
            va: targetVa,
            func_va: funcVaStr,
            new_value: alreadyOffset ? "scalar" : "offset",
            size: ptrSz,
          },
        ]);
        return;
      }
      if (payload.action === "make_string") {
        void applyIDBMutation([{ op_kind: "make_string", va: targetVa, func_va: funcVaStr, new_value: "ascii" }]);
        return;
      }

      const rawBytes = payload.rawBytes ?? "";
      const insnByteCount = rawBytes ? rawBytes.split(/\s+/).filter(Boolean).length : 1;

      if (payload.action === "undefine") {
        setEditModal({
          opKind: "undefine",
          va: targetVa,
          funcVa: funcVaStr,
          targetName: payload.mnemonic || "",
          value: "",
          originalBytes: rawBytes,
          byteLen: Math.max(1, insnByteCount),
          note: "",
          canChooseLvar: false,
        });
        return;
      }

      if (payload.action === "patch") {
        setEditModal({
          opKind: "patch_bytes",
          va: targetVa,
          funcVa: funcVaStr,
          targetName: payload.mnemonic || "",
          value: rawBytes,
          originalBytes: rawBytes,
          byteLen: Math.max(1, insnByteCount),
          note: "",
          canChooseLvar: false,
        });
        return;
      }

      if (payload.action === "comment") {
        let managedAnchor = "";
        if (isManagedSym && payload.lineNumber) {
          // `ApplyManagedSourceOverlay` anchors `L<n>` to raw source lines before prepending
          // `// [renamed from ...]` and header `// ...` comments, so subtract synthetic prefix lines.
          const dispLines = (selectedSym?.pseudocode || "").replace(/\r\n/g, "\n").split("\n");
          let prefixCount = 0;
          if (dispLines.length > 0 && /^\s*\/\/\s*\[renamed from\s+/i.test(dispLines[0])) {
            prefixCount = 1;
            while (prefixCount < dispLines.length && /^\s*\/\//.test(dispLines[prefixCount])) {
              prefixCount++;
            }
          }
          const rawLine = Math.max(1, payload.lineNumber - prefixCount);
          managedAnchor = `L${rawLine}`;
        }
        setEditModal({
          opKind: "set_comment",
          va: targetVa,
          funcVa: funcVaStr,
          targetName: managedAnchor || payload.tokenText || "",
          value: "",
          originalBytes: "",
          byteLen: 0,
          note: "",
          canChooseLvar: false,
        });
        return;
      }

      if (payload.action === "rename") {
        const isLvar = Boolean(payload.isLocalVar && payload.tokenText);
        setEditModal({
          opKind: isLvar ? "rename_lvar" : "rename_symbol",
          va: targetVa,
          funcVa: funcVaStr,
          targetName: payload.tokenText || selectedSym?.renamed_to || selectedSym?.name || "",
          value: payload.tokenText || selectedSym?.renamed_to || selectedSym?.name || "",
          originalBytes: "",
          byteLen: 0,
          note: "",
          canChooseLvar: payload.language === "pseudocode" && Boolean(payload.tokenText),
        });
        return;
      }

      if (payload.action === "retype") {
        const isLvar = Boolean(payload.isLocalVar && payload.tokenText);
        setEditModal({
          opKind: isLvar ? "retype_lvar" : "retype_symbol",
          va: targetVa,
          funcVa: funcVaStr,
          targetName: payload.tokenText || selectedSym?.name || "",
          value: isLvar
            ? isManagedSym
              ? "byte[]"
              : "uint64_t"
            : selectedSym?.signature || (isManagedSym ? "public static void Handle(byte[] data)" : "__int64 __fastcall fn(void)"),
          originalBytes: "",
          byteLen: 0,
          note: "",
          canChooseLvar: payload.language === "pseudocode" && Boolean(payload.tokenText),
        });
      }
    },
    [applyIDBMutation, artifactId, artifacts, selectedSym],
  );

  const submitEditModal = async () => {
    if (!editModal) return;
    const op: REIDBOpInput = {
      op_kind: editModal.opKind,
      va: editModal.va,
      func_va: editModal.funcVa,
      symbol_id: selectedSym && selectedSym.id > 0 ? selectedSym.id : undefined,
      target_name: editModal.targetName || undefined,
      note: editModal.note.trim() || undefined,
    };
    if (editModal.opKind === "patch_bytes") {
      op.hex_bytes = editModal.value.trim();
    } else if (editModal.opKind === "undefine") {
      op.size = Math.max(1, editModal.byteLen);
    } else {
      op.new_value = editModal.value.trim();
    }
    await applyIDBMutation([op]);
  };

  const revertOp = async (opId: number) => {
    if (!artifactId) return;
    setMutating(true);
    try {
      const res = await api.reRevertIDBOp(taskId, artifactId, opId);
      if (res.symbols && res.symbols.length > 0) {
        for (const refreshed of res.symbols) upsertOpenTab(refreshed, false);
      } else if (selectedSym && selectedSym.id > 0) {
        void selectSymbolById(artifactId, selectedSym.id, false, true);
      }
      if (asmMode === "linear" && linearView) {
        void loadLinearAt(artifactId, fmtHex(linearView.focus_va));
      }
      loadIDBOps(artifactId);
      if (res.idb_warning) {
        toast.warning(
          t("Reverted in ledger, but .i64 sync warned: {warn}", { warn: res.idb_warning }),
        );
      } else if (!res.synced_to_idb) {
        toast.warning(t("Reverted in ledger (no .i64 file synced yet)"));
      } else {
        toast.success(t("Reverted operation in ledger & .i64"));
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setMutating(false);
    }
  };

  const handleExport = async (kind: "i64" | "patched" | "idapython" | "jobf" | "renamemap") => {
    if (!artifactId) return;
    setExporting(kind);
    try {
      const fname = await api.reExportArtifact(taskId, artifactId, kind);
      toast.success(t("Exported {name}", { name: fname }));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setExporting(null);
    }
  };

  async function saveAnnotation() {
    if (!artifactId || !comment.trim()) {
      toast.error(t("Please enter an analytical note"));
      return;
    }
    try {
      await api.reCreateAnnotation(taskId, {
        artifact_id: artifactId,
        symbol_id: selectedSym && selectedSym.id > 0 ? selectedSym.id : undefined,
        va: selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : undefined,
        rva: selectedSym?.rva !== undefined ? fmtHex(selectedSym.rva) : undefined,
        file_offset: selectedSym?.file_offset !== undefined ? fmtHex(selectedSym.file_offset) : undefined,
        renamed_to: renamedTo.trim() || undefined,
        label: roleLabel.trim() || undefined,
        comment: comment.trim(),
        status: annStatus,
        evidence_ref: evidenceRef.trim() || undefined,
      });
      toast.success(t("Annotation saved"));
      setComment("");
      setEvidenceRef("");
      loadCatalog();
      loadAnnotations();
      if (selectedSym && selectedSym.id > 0) {
        void selectSymbolById(artifactId, selectedSym.id, false, true);
      }
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function removeAnnotation(id: number) {
    try {
      await api.reDeleteAnnotation(taskId, id);
      loadCatalog();
      loadAnnotations();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const sortedAnnotations = React.useMemo(() => {
    if (!selectedSym) return annotations;
    return [...annotations].sort((a, b) => {
      const aMatch =
        a.symbol_id === selectedSym.id || (selectedSym.va !== undefined && a.va === selectedSym.va) ? 0 : 1;
      const bMatch =
        b.symbol_id === selectedSym.id || (selectedSym.va !== undefined && b.va === selectedSym.va) ? 0 : 1;
      return aMatch - bMatch;
    });
  }, [annotations, selectedSym]);

  const currentSymbolNotesCount = React.useMemo(() => {
    if (!selectedSym) return 0;
    return annotations.filter(
      (a) => a.symbol_id === selectedSym.id || (selectedSym.va !== undefined && a.va === selectedSym.va),
    ).length;
  }, [annotations, selectedSym]);

  if (artifacts.length === 0) {
    return (
      <Card>
        <CardContent className="py-12 text-center text-sm text-muted-foreground">
          {t("Upload an artifact in the Artifacts tab to inspect functions, disassembly, pseudocode, and annotations.")}
        </CardContent>
      </Card>
    );
  }

  const effectiveXrefVa = xrefTarget?.va ?? selectedSym?.va;
  const effectiveXrefName = xrefTarget?.name ?? selectedSym?.name;
  const incomingXrefs =
    effectiveXrefVa !== undefined || effectiveXrefName
      ? xrefs.filter(
          (x) =>
            (effectiveXrefVa !== undefined && x.to_va === effectiveXrefVa) ||
            (effectiveXrefName && x.to_symbol && x.to_symbol.toLowerCase() === effectiveXrefName.toLowerCase()),
        )
      : [];
  const outgoingXrefs =
    effectiveXrefVa !== undefined || effectiveXrefName
      ? xrefs.filter(
          (x) =>
            (effectiveXrefVa !== undefined && x.from_va === effectiveXrefVa) ||
            (effectiveXrefName && x.from_symbol && x.from_symbol.toLowerCase() === effectiveXrefName.toLowerCase()),
        )
      : [];

  const activeFuncVaHex = selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : undefined;
  const activePatchCount = idbOps.filter((o) => !o.reverted && o.op_kind === "patch_bytes").length;

  // Reusable IDA View-A Pane: mode strip (`Function | Linear | CFG` + section selector) merged into single 32px pane header!
  const renderAsmModeSlot = () => (
    <>
      <div className="inline-flex h-6 shrink-0 items-center rounded border bg-background p-0.5">
        {(
          [
            { id: "function", label: t("ASM"), icon: Code2Icon, tip: t("Function Disassembly (Space from CFG)") },
            { id: "linear", label: t("Linear"), icon: LayersIcon, tip: t("Full Program IDA View-A (scroll to stream)") },
            { id: "graph", label: t("CFG"), icon: NetworkIcon, tip: t("Control-Flow Graph (Shortcut: Space)") },
          ] as const
        ).map((m) => {
          const Icon = m.icon;
          const active = asmMode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => switchAsmMode(m.id)}
              className={cn(
                "inline-flex h-full items-center gap-1 rounded px-1.5 text-[11px] font-medium transition-colors",
                active ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
              title={m.tip}
            >
              <Icon className="size-3" />
              {m.label}
            </button>
          );
        })}
      </div>

      {asmMode === "linear" && artifactId && linearView && linearView.segments.length > 0 && (
        <Select
          value={linearView.section}
          onValueChange={(secName) => {
            const seg = linearView.segments.find((s) => s.name === secName);
            if (seg) {
              pushHistorySnapshot();
              void loadLinearAt(artifactId, fmtHex(seg.start_va));
            }
          }}
        >
          <SelectTrigger size="sm" className="h-6 w-24 shrink-0 font-mono text-[10.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {linearView.segments.map((seg) => (
              <SelectItem key={`${seg.name}-${seg.start_va}`} value={seg.name}>
                <span className="font-mono text-xs">
                  {seg.name} ({seg.permissions || "—"})
                </span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}

      {mutating && (
        <span className="inline-flex shrink-0 items-center gap-1 text-[10.5px] text-amber-600 dark:text-amber-400">
          <Loader2Icon className="size-3 animate-spin" />
          {t("Syncing…")}
        </span>
      )}
    </>
  );

  const renderAsmPane = () => (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      {/* IDA Pro Full-Binary Navigation Band (click anywhere across entire binary to teleport) */}
      {asmMode === "linear" && artifactId && linearHead && linearTail && linearHead.segments.length > 0 && (
        <IDANavigationBand
          segments={linearHead.segments}
          loadedStart={linearHead.start_va}
          loadedEnd={linearTail.end_va}
          patchVAs={idbOps.filter((o) => !o.reverted && o.op_kind === "patch_bytes").map((o) => o.va)}
          onJumpVa={(vaHex) => {
            pushHistorySnapshot();
            setActiveCursorVa(vaHex);
            void loadLinearAt(artifactId, vaHex);
          }}
        />
      )}

      {asmMode === "graph" ? (
        <>
          <div className="flex h-8 shrink-0 items-center gap-1.5 border-b bg-muted/25 px-2 text-xs">
            <span
              className={cn(
                "size-1.5 shrink-0 rounded-full transition-colors",
                activePane === "asm" ? "bg-blue-500" : "bg-muted-foreground/30",
              )}
            />
            {renderAsmModeSlot()}
            <span className="ml-auto truncate font-mono text-[11px] text-muted-foreground">
              {selectedSym?.renamed_to || selectedSym?.name || "CFG"}
            </span>
          </div>
          <RECFGGraph
            code={selectedSym?.disasm || ""}
            funcName={selectedSym?.renamed_to || selectedSym?.name || "func"}
            fontSize={fontSize}
            activeVa={activeCursorVa || activeFuncVaHex}
            isActivePane={activePane === "asm"}
            focusToken={asmFocusToken}
            onPaneFocus={() => setActivePane("asm")}
            onCursorChange={(info) => {
              if (info.va) setActiveCursorVa(info.va);
              setActiveCursorToken(undefined);
            }}
            onLocalJump={handleLocalJump}
            onNavigate={(target) => void navigateToTarget(target)}
            onAction={handleCodeAction}
            onToggleText={(va) => switchAsmMode(lastTextAsmModeRef.current, va)}
            onTabSwitch={handleTabFromAsm}
            onGoBack={goBack}
            onOpenJumpModal={openJumpModal}
            onShowXrefs={handleShowXrefs}
          />
        </>
      ) : asmMode === "linear" ? (
        linearLoading && linearChunks.length === 0 ? (
          <>
            <div className="flex h-8 shrink-0 items-center gap-1.5 border-b bg-muted/25 px-2 text-xs">
              {renderAsmModeSlot()}
            </div>
            <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              {t("Loading IDA View-A full program…")}
            </div>
          </>
        ) : (
          <RECodeViewer
            language="asm"
            headerSlot={renderAsmModeSlot()}
            badge={
              linearHead && linearTail
                ? `${fmtHex(linearHead.start_va)}..${fmtHex(linearTail.end_va)}`
                : undefined
            }
            code={linearChunks.map((c) => c.listing).join("\n")}
            emptyMessage={t("// Click the Navigation Band or press G to jump anywhere in the binary")}
            fillHeight
            fontSize={fontSize}
            funcVa={linearHead ? fmtHex(linearHead.focus_va) : activeFuncVaHex}
            symbolKinds={symbolKindsMap}
            isActivePane={activePane === "asm"}
            focusToken={asmFocusToken}
            preserveScrollOnChange
            prependToken={linearPrependToken}
            scrollToVa={linearScrollToVa}
            hasPrev={linearHead?.prev_va !== undefined}
            hasNext={linearTail?.next_va !== undefined}
            loadingPrev={linearLoadingPrev}
            loadingNext={linearLoadingNext}
            onReachTop={() => void prependLinearChunk()}
            onReachBottom={() => void appendLinearChunk()}
            onPaneFocus={() => setActivePane("asm")}
            onCursorChange={(info) => {
              if (info.va) setActiveCursorVa(info.va);
              setActiveCursorToken(info.tokenText);
            }}
            onLocalJump={handleLocalJump}
            onNavigate={(target) => void navigateToTarget(target)}
            onAction={handleCodeAction}
            onToggleGraph={(va) => switchAsmMode("graph", va)}
            onTabSwitch={handleTabFromAsm}
            onGoBack={goBack}
            onOpenJumpModal={openJumpModal}
            onShowXrefs={handleShowXrefs}
            onShowShortcuts={() => setShortcutsOpen(true)}
          />
        )
      ) : (
        <RECodeViewer
          language="asm"
          headerSlot={renderAsmModeSlot()}
          badge={selectedSym?.section || "ASM"}
          code={selectedSym?.disasm || ""}
          emptyMessage={t("// No executable disassembly slice for this symbol")}
          fillHeight
          fontSize={fontSize}
          funcVa={activeFuncVaHex}
          symbolKinds={symbolKindsMap}
          isActivePane={activePane === "asm"}
          focusToken={asmFocusToken}
          scrollToVa={asmScrollVa}
          onPaneFocus={() => setActivePane("asm")}
          onCursorChange={(info) => {
            if (info.va) setActiveCursorVa(info.va);
            setActiveCursorToken(info.tokenText);
          }}
          onLocalJump={handleLocalJump}
          onNavigate={(target) => void navigateToTarget(target)}
          onAction={handleCodeAction}
          onToggleGraph={(va) => switchAsmMode("graph", va)}
          onTabSwitch={handleTabFromAsm}
          onGoBack={goBack}
          onOpenJumpModal={openJumpModal}
          onShowXrefs={handleShowXrefs}
          onShowShortcuts={() => setShortcutsOpen(true)}
        />
      )}
    </div>
  );

  // Reusable Multi-Tab Pseudocode Pane: open function tabs live INSIDE the single 32px pane header!
  const renderPseudocodePane = () => {
    const engineBadge =
      selectedSym?.source === "jadx"
        ? "JADX"
        : selectedSym?.source === "dnspy" || selectedSym?.source === "ilspy"
          ? "C#"
          : selectedSym?.source || undefined;
    const tabsSlot =
      openTabs.length > 0 ? (
        <div className="flex h-full items-end gap-0.5 pt-1">
          {openTabs.map((tb, idx) => {
            const isAct = tb.id === selectedSym?.id;
            const title = tb.renamed_to || tb.name;
            const shortTab = title.includes(".") ? title.split(".").slice(-1)[0] : title;
            const tabCat = classifyDisasmSymbol({
              kind: tb.kind,
              origin_class: tb.origin_class,
              library_owner: tb.library_owner,
              name: title,
              role: tb.role,
              signature: tb.signature,
            });
            const tabMeta = DISASM_COLOR_META[tabCat];
            const letter = String.fromCharCode(65 + (idx % 26));
            return (
              <div
                key={tb.id}
                onClick={() => {
                  if (selectedSymRef.current && selectedSymRef.current.id !== tb.id) {
                    pushHistorySnapshot();
                  }
                  setActiveTabId(tb.id);
                  setRenamedTo(tb.renamed_to || "");
                  setRoleLabel(tb.role && tb.role !== "Application Logic" ? tb.role : "");
                  setActiveCursorVa(tb.va !== undefined ? fmtHex(tb.va) : undefined);
                  setActiveCursorToken(undefined);
                  setActivePseudoLine(0);
                  if (artifactId) {
                    loadXrefsForSymbol(artifactId, tb);
                    if (asmMode === "linear" && tb.va !== undefined) {
                      jumpLinearOrLoad(artifactId, fmtHex(tb.va));
                    }
                  }
                }}
                className={cn(
                  "group flex h-full max-w-48 shrink-0 cursor-pointer items-center gap-1.5 rounded-t border border-b-0 px-2 text-xs transition-colors",
                  isAct
                    ? "border-border bg-background font-medium text-foreground"
                    : "border-transparent text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                )}
                title={`${title} [${tabMeta.label}]${tb.va !== undefined ? ` (${fmtHex(tb.va)})` : ""}`}
              >
                <span className={cn("size-1.5 shrink-0 rounded-full", tabMeta.dot)} />
                <span className="shrink-0 font-mono text-[9.5px] text-muted-foreground">{letter}</span>
                <span className={cn("truncate font-mono text-[11px]", isAct && tabMeta.text)}>{shortTab}</span>
                {openTabs.length > 1 && (
                  <button
                    type="button"
                    onClick={(e) => closeTab(tb.id, e)}
                    className="ml-0.5 rounded p-0.5 opacity-55 hover:bg-accent hover:opacity-100"
                    title={t("Close tab")}
                  >
                    <XIcon className="size-2.5" />
                  </button>
                )}
              </div>
            );
          })}
        </div>
      ) : undefined;

    return (
      <div className="flex h-full min-h-0 flex-1 flex-col">
        <RECodeViewer
          language="pseudocode"
          headerSlot={tabsSlot}
          title={selectedSym?.renamed_to || selectedSym?.name || "Pseudocode-A"}
          badge={engineBadge}
          code={selectedSym?.pseudocode || ""}
          emptyMessage={selectedSym?.decompile_pending
            ? t("Loading pseudocode…")
            : t("// No decompiler pseudocode for this symbol")}
          fillHeight
          fontSize={fontSize}
          funcVa={activeFuncVaHex}
          symbolName={selectedSym?.renamed_to || selectedSym?.name}
          symbolKinds={symbolKindsMap}
          isActivePane={activePane === "pseudocode"}
          focusToken={pseudoFocusToken}
          scrollToLine={pseudoScrollLine}
          onPaneFocus={() => setActivePane("pseudocode")}
          onCursorChange={(info) => {
            setActivePseudoLine(info.rowIdx);
            setActiveCursorToken(info.tokenText);
            if (info.va) setActiveCursorVa(info.va);
          }}
          onNavigate={(target) => void navigateToTarget({ ...target, openNewTab: true })}
          onAction={handleCodeAction}
          onTabSwitch={handleTabFromPseudo}
          onGoBack={goBack}
          onOpenJumpModal={openJumpModal}
          onShowXrefs={handleShowXrefs}
          onShowShortcuts={() => setShortcutsOpen(true)}
        />
        {selectedSym?.retryDecompile && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              emptyUntil.current.delete(`${taskId}/${selectedSym.artifact_id}/${selectedSym.id}`);
              setOpenTabs((tabs) => tabs.map((tab) => tab === selectedSym
                ? { ...tab, decompile_pending: true, retryDecompile: false }
                : tab));
            }}
          >
            <RefreshCwIcon /> {t("Retry")}
          </Button>
        )}
      </div>
    );
  };

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      {/* Slim Single-Line Top Toolbar (h-10, never wraps; secondary tools tucked inside ⋯) */}
      <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b bg-card px-2.5">
        <div className="flex min-w-0 items-center gap-1.5">
          <Button
            variant={sidebarOpen ? "secondary" : "ghost"}
            size="sm"
            className="h-7 gap-1.5 px-2 text-xs"
            onClick={() => {
              setSidebarOpen((v) => {
                const next = !v;
                if (next) window.setTimeout(() => searchInputRef.current?.focus(), 60);
                return next;
              });
            }}
            title={sidebarOpen ? t("Collapse function sidebar") : t("Open function sidebar")}
          >
            {sidebarOpen ? <PanelLeftCloseIcon className="size-3.5" /> : <PanelLeftOpenIcon className="size-3.5" />}
            <span className="hidden sm:inline">{t("Functions")}</span>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {counts.total.toLocaleString()}
            </span>
          </Button>

          <div className="inline-flex items-center">
            <Button
              size="icon-xs"
              variant="ghost"
              disabled={backStack.length === 0}
              onClick={goBack}
              title={t("Back (Esc, Alt+Left, or Mouse Back)")}
            >
              <ArrowLeftIcon />
            </Button>
            <Button
              size="icon-xs"
              variant="ghost"
              disabled={forwardStack.length === 0}
              onClick={goForward}
              title={t("Forward (Alt+Right or Mouse Forward)")}
            >
              <ArrowRightIcon />
            </Button>
          </div>

          <Select
            value={artifactId ? String(artifactId) : ""}
            onValueChange={(v) => {
              setSymLimit(350);
              setArtifactId(Number(v));
              setOpenTabs([]);
              setActiveTabId(null);
              setBackStack([]);
              setForwardStack([]);
              setLinearChunks([]);
              setActiveCursorVa(undefined);
              setActiveCursorToken(undefined);
              setActivePseudoLine(0);
            }}
          >
            <SelectTrigger size="sm" className="h-7 w-44 text-xs sm:w-52">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {artifacts.map((a) => (
                <SelectItem key={a.id} value={String(a.id)}>
                  #{a.id} {a.filename} ({a.format.toUpperCase()})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {selectedSym?.va !== undefined && (
            <code className="hidden rounded bg-muted/70 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground lg:inline">
              {fmtHex(selectedSym.va)}
            </code>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {/* Pane Layout Mode */}
          <div className="inline-flex h-7 items-center rounded-md border bg-background p-0.5">
            {(
              [
                { id: "split", label: t("Split"), icon: Columns2Icon },
                { id: "pseudocode", label: t("Pseudo") },
                { id: "asm", label: "ASM" },
              ] as const
            ).map((m) => {
              const Icon = "icon" in m ? m.icon : undefined;
              const active = paneLayout === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => {
                    setPaneLayout(m.id);
                    if (m.id === "pseudocode") {
                      setActivePane("pseudocode");
                      setPseudoFocusToken((n) => n + 1);
                    } else if (m.id === "asm") {
                      setActivePane("asm");
                      setAsmFocusToken((n) => n + 1);
                    }
                  }}
                  title={m.id !== "split" ? t("Shortcut: Tab / F5 to sync & switch views") : t("Side-by-side Split")}
                  className={cn(
                    "inline-flex h-full items-center gap-1 rounded px-2 text-[11.5px] font-medium transition-colors",
                    active ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {Icon && <Icon className="size-3" />}
                  {m.label}
                </button>
              );
            })}
          </div>

          {/* 1-click PoC Evidence Capture */}
          {artifactId && (selectedSym?.pseudocode || selectedSym?.disasm || linearView?.listing) && (
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 px-2 text-xs"
              onClick={() => setPocDialogOpen(true)}
              title={t("Capture clean PoC screenshot for the Malware Report")}
            >
              <CameraIcon className="size-3.5" />
              <span className="hidden md:inline">{t("Capture PoC")}</span>
            </Button>
          )}

          {/* Overflow `⋯` Menu: Jump (G), 2-hop Graph, Font Zoom, Export, Shortcuts (?) */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                size="sm"
                variant="outline"
                className="relative h-7 gap-1 px-2 text-xs"
                disabled={exporting !== null}
                title={t("More tools, Jump (G), Font zoom & Export")}
              >
                {exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : <MoreHorizontalIcon className="size-3.5" />}
                {activePatchCount > 0 && (
                  <span className="rounded bg-rose-500/15 px-1 font-mono text-[10px] text-rose-600 dark:text-rose-400">
                    {activePatchCount}p
                  </span>
                )}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60 text-xs">
              <DropdownMenuItem onClick={openJumpModal}>
                <NavigationIcon className="size-3.5" />
                {t("Jump to address / symbol…")}
                <DropdownMenuShortcut>G</DropdownMenuShortcut>
              </DropdownMenuItem>
              {onOpenInTopology && artifactId && selectedSym?.va !== undefined && (
                <DropdownMenuItem onClick={() => onOpenInTopology(artifactId, fmtHex(selectedSym.va))}>
                  <WorkflowIcon className="size-3.5" />
                  {t("Open 2-hop Call Graph")}
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator />
              <div className="flex items-center justify-between px-2 py-1 text-xs">
                <span className="text-muted-foreground">{t("Font size")}</span>
                <div className="inline-flex items-center gap-0.5 rounded border bg-background px-0.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={(e) => {
                      e.preventDefault();
                      changeFontSize(-1);
                    }}
                    title={t("Decrease font size")}
                  >
                    <MinusIcon />
                  </Button>
                  <span className="w-8 text-center font-mono text-[11px] tabular-nums">
                    {Math.round(fontSize)}px
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={(e) => {
                      e.preventDefault();
                      changeFontSize(1);
                    }}
                    title={t("Increase font size")}
                  >
                    <PlusIcon />
                  </Button>
                </div>
              </div>
              {artifactId && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger className="text-xs">
                      <DownloadIcon className="size-3.5" />
                      {t("Export")}
                      {activePatchCount > 0 && (
                        <span className="ml-auto mr-1 rounded bg-rose-500/15 px-1 font-mono text-[10px] text-rose-600 dark:text-rose-400">
                          {activePatchCount}p
                        </span>
                      )}
                    </DropdownMenuSubTrigger>
                    <DropdownMenuSubContent className="w-60">
                      <DropdownMenuLabel className="text-[11px] text-muted-foreground">
                        {t("IDA Pro / Native Binary")}
                      </DropdownMenuLabel>
                      <DropdownMenuItem disabled={!hasIDB} onClick={() => void handleExport("i64")}>
                        <HardDriveDownloadIcon className="size-4" />
                        <div className="flex flex-col">
                          <span className="text-xs font-medium">{t("IDA Database (.i64)")}</span>
                          <span className="text-[10.5px] text-muted-foreground">
                            {hasIDB ? t("All edits baked in") : t("Run IDA analyzer first")}
                          </span>
                        </div>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleExport("patched")}>
                        <BinaryIcon className="size-4" />
                        <div className="flex flex-col">
                          <span className="text-xs font-medium">{t("Patched Binary")}</span>
                          <span className="text-[10.5px] text-muted-foreground">
                            {activePatchCount > 0
                              ? t("{count} active patch(es)", { count: activePatchCount })
                              : t("Clean copy (0 patches)")}
                          </span>
                        </div>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleExport("idapython")}>
                        <FileCode2Icon className="size-4" />
                        <div className="flex flex-col">
                          <span className="text-xs font-medium">{t("IDAPython Sync (.py)")}</span>
                          <span className="text-[10.5px] text-muted-foreground">Alt+F7 in IDA</span>
                        </div>
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuLabel className="text-[11px] text-muted-foreground">
                        {t("Managed (JADX / dnSpy)")}
                      </DropdownMenuLabel>
                      <DropdownMenuItem onClick={() => void handleExport("jobf")}>
                        <FileCode2Icon className="size-4" />
                        <span className="text-xs font-medium">{t("JADX Rename Map (.jobf)")}</span>
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => void handleExport("renamemap")}>
                        <Code2Icon className="size-4" />
                        <span className="text-xs font-medium">{t("Managed Overlay (.json)")}</span>
                      </DropdownMenuItem>
                    </DropdownMenuSubContent>
                  </DropdownMenuSub>
                </>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => setShortcutsOpen(true)}>
                <KeyboardIcon className="size-3.5" />
                {t("Keyboard shortcuts")}
                <DropdownMenuShortcut>?</DropdownMenuShortcut>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Main Resizable Body */}
      <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
        {sidebarOpen && (
          <>
            <ResizablePanel
              id="re-fn-sidebar"
              defaultSize="23%"
              minSize="15%"
              maxSize="42%"
              className="flex min-h-0 flex-col bg-card"
            >
              <div className="flex shrink-0 flex-col gap-1.5 border-b p-2">
                <div className="flex items-center gap-1">
                  <div className="relative min-w-0 flex-1">
                    <SearchIcon className="absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      ref={searchInputRef}
                      className="h-7 pl-7 pr-6 text-xs"
                      placeholder={t("Filter name or 0xVA…")}
                      value={symQuery}
                      onChange={(e) => setSymQuery(e.target.value)}
                    />
                    {symQuery && (
                      <button
                        type="button"
                        onClick={() => setSymQuery("")}
                        className="absolute top-1/2 right-1.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                      >
                        <XIcon className="size-3" />
                      </button>
                    )}
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon-xs" title={t("Sort symbols")}>
                        <ArrowUpDownIcon />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-48 text-xs">
                      <DropdownMenuLabel className="text-[11px] text-muted-foreground">{t("Sort by")}</DropdownMenuLabel>
                      <DropdownMenuRadioGroup value={sortBy} onValueChange={(v) => { setSortBy(v as SymbolSort); setSymLimit(350); }}>
                        <DropdownMenuRadioItem value="priority">{t("AI & user priority")}</DropdownMenuRadioItem>
                        <DropdownMenuRadioItem value="va">{t("Address (VA)")}</DropdownMenuRadioItem>
                        <DropdownMenuRadioItem value="size">{t("Largest size")}</DropdownMenuRadioItem>
                        <DropdownMenuRadioItem value="name">{t("Name (A–Z)")}</DropdownMenuRadioItem>
                      </DropdownMenuRadioGroup>
                    </DropdownMenuContent>
                  </DropdownMenu>
                  <Button variant="ghost" size="icon-xs" onClick={() => { loadCatalog(); loadMetadata(); }} title={t("Refresh")}>
                    <RefreshCwIcon className={cn(listLoading && "animate-spin")} />
                  </Button>
                </div>

                <div className="flex flex-wrap gap-0.5">
                  {(
                    [
                      { id: "all", label: t("All"), cnt: counts.total, activeCls: toneClasses.neutral },
                      { id: "analyzed", label: t("Verified"), cnt: counts.analyzed, activeCls: toneClasses.green },
                      { id: "user", label: t("User"), cnt: counts.user, activeCls: DISASM_COLOR_META.user.chip },
                      { id: "native_lib", label: t("Lib"), cnt: counts.native_lib, activeCls: DISASM_COLOR_META.native_lib.chip },
                      { id: "dynamic_api", label: "API", cnt: counts.dynamic_api, activeCls: DISASM_COLOR_META.dynamic_api.chip },
                      { id: "decompiled", label: "C", cnt: counts.decompiled, activeCls: toneClasses.blue },
                    ] as const
                  ).map((c) => {
                    const active = category === c.id;
                    return (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => { setCategory(c.id); setSymLimit(350); }}
                        aria-pressed={active}
                        className={cn(
                          "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px] font-medium transition-colors",
                          active ? c.activeCls : "border-transparent text-muted-foreground hover:bg-accent",
                        )}
                      >
                        <span>{c.label}</span>
                        <span className="font-mono text-[9.5px] tabular-nums opacity-70">{c.cnt}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="scrollbar-thin min-h-0 flex-1 overflow-auto p-1">
                <div className="flex flex-col gap-0.5">
                  {symbols.map((s) => {
                    const orig: RETopologyOriginClass =
                      s.origin_class ?? (s.kind === "import" ? "dynamic_api" : "user");
                    const isSelected = selectedSym?.id === s.id;
                    const isOpenInTab = openTabs.some((tb) => tb.id === s.id);
                    const isVerified = s.annotated || s.analysis_state === "verified";
                    const isRenamed = Boolean(s.renamed_to && s.renamed_to !== s.name);
                    const dispTitle = s.renamed_to || s.name;
                    const symCat = classifyDisasmSymbol({
                      kind: s.kind,
                      origin_class: orig,
                      library_owner: s.library_owner,
                      name: dispTitle,
                      role: s.role,
                      signature: s.signature,
                    });
                    const symMeta = DISASM_COLOR_META[symCat];
                    const addrLabel =
                      s.va !== undefined ? fmtHex(s.va) : s.rva !== undefined ? fmtHex(s.rva) : "";
                    const tooltip = [
                      dispTitle,
                      isRenamed ? `original: ${s.name}` : "",
                      `[${s.library_owner ? `${symMeta.label}: ${s.library_owner}` : symMeta.label}]`,
                      addrLabel,
                      s.size ? fmtBytes(s.size) : "",
                      s.role && s.role !== "Application Logic" && s.role !== "Runtime / OS API" ? s.role : "",
                    ]
                      .filter(Boolean)
                      .join(" · ");

                    return (
                      <button
                        key={s.id}
                        type="button"
                        onClick={() => artifactId && void selectSymbolById(artifactId, s.id, true)}
                        title={tooltip}
                        className={cn(
                          "flex items-center justify-between gap-1.5 rounded border px-2 py-1 text-left text-xs transition-colors",
                          isSelected
                            ? "border-primary/40 bg-primary/8"
                            : isOpenInTab
                              ? "border-border/60 bg-muted/30 hover:bg-accent/60"
                              : "border-transparent hover:bg-accent/60",
                        )}
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-1.5">
                          <span className={cn("size-1.5 shrink-0 rounded-full", symMeta.dot)} />
                          <span className={cn("truncate font-mono text-[11.5px]", isSelected && "font-semibold", symMeta.text)}>
                            {dispTitle}
                          </span>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {isVerified && (
                            <span
                              className="size-1.5 rounded-full bg-emerald-500"
                              title={isRenamed ? t("Renamed") : s.annotated ? t("Annotated") : t("Verified")}
                            />
                          )}
                          {s.has_pseudocode && (
                            <span className="font-mono text-[9.5px] text-muted-foreground/80">
                              {s.source === "jadx" ? "J" : s.source === "dnspy" || s.source === "ilspy" ? "C#" : "C"}
                            </span>
                          )}
                          {addrLabel && (
                            <span className="hidden font-mono text-[10px] tabular-nums text-muted-foreground/75 xl:inline">
                              {addrLabel.replace(/^0x0+/, "0x")}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                  {!listLoading && symbols.length === 0 && (
                    <p className="py-8 text-center text-xs text-muted-foreground">{t("No matching symbols.")}</p>
                  )}
                  {!listLoading &&
                    symbols.length >= symLimit &&
                    (() => {
                      const catTotal =
                        category === "all"
                          ? counts.total
                          : category === "analyzed"
                            ? counts.analyzed
                            : category === "user"
                              ? counts.user
                              : category === "native_lib"
                                ? counts.native_lib
                                : category === "dynamic_api"
                                  ? counts.dynamic_api
                                  : counts.decompiled;
                      const hasMore = !debouncedQuery && catTotal > symbols.length;
                      return (
                        <div className="mt-1 flex flex-col items-center gap-1.5 border-t pt-2.5 pb-1 text-center text-[11px] text-muted-foreground">
                          <span className="tabular-nums">
                            {hasMore
                              ? t("Showing {shown} of {total} — filter by name or 0xVA", {
                                  shown: symbols.length.toLocaleString(),
                                  total: catTotal.toLocaleString(),
                                })
                              : t("Showing first {shown} matches", { shown: symbols.length.toLocaleString() })}
                          </span>
                          {symLimit < 1400 && (
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 w-full text-xs"
                              onClick={() => setSymLimit((n) => Math.min(1400, n + 350))}
                            >
                              {t("Load more (+350)")}
                            </Button>
                          )}
                        </div>
                      );
                    })()}
                </div>
              </div>
            </ResizablePanel>
            <ResizableHandle withHandle />
          </>
        )}

        {/* Right Code Workbench + Collapsible Footer Dock */}
        <ResizablePanel id="re-code-workbench" minSize="45%" className="flex min-h-0 flex-col">
          <div className="relative flex min-h-0 flex-1 flex-col">
            {symLoading && !selectedSym ? (
              <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
                <RefreshCwIcon className="size-4 animate-spin" />
                {t("Loading disassembly & Hex-Rays pseudocode…")}
              </div>
            ) : !selectedSym && asmMode !== "linear" ? (
              <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
                {t("Select a function or symbol from the sidebar to inspect code.")}
              </div>
            ) : paneLayout === "split" ? (
              <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
                <ResizablePanel id="re-asm-pane" defaultSize="52%" minSize="22%" className="flex min-h-0 flex-col">
                  {renderAsmPane()}
                </ResizablePanel>
                <ResizableHandle withHandle />
                <ResizablePanel id="re-pseudo-pane" defaultSize="48%" minSize="22%" className="flex min-h-0 flex-col">
                  {renderPseudocodePane()}
                </ResizablePanel>
              </ResizablePanelGroup>
            ) : paneLayout === "pseudocode" ? (
              renderPseudocodePane()
            ) : (
              renderAsmPane()
            )}
          </div>

          {/* Slim Status Bar & Collapsible Footer Dock: Xrefs | Annotations | IDB Edits + live cursor readout */}
          <div className="flex shrink-0 flex-col border-t bg-card">
            <div className="flex h-7 items-center justify-between gap-2 px-2.5 text-[11px] text-muted-foreground">
              <div className="flex items-center gap-1 overflow-x-auto">
                <button
                  type="button"
                  onClick={() => setBottomDock((cur) => (cur === "xrefs" ? null : "xrefs"))}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium transition-colors",
                    bottomDock === "xrefs" ? toneClasses.blue : "border-transparent hover:bg-accent hover:text-foreground",
                  )}
                >
                  <GitForkIcon className="size-3" />
                  {t("Xrefs")} ({xrefs.length})
                </button>
                <button
                  type="button"
                  onClick={() => setBottomDock((cur) => (cur === "notes" ? null : "notes"))}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium transition-colors",
                    bottomDock === "notes" ? toneClasses.green : "border-transparent hover:bg-accent hover:text-foreground",
                  )}
                >
                  <MessageSquarePlusIcon className="size-3" />
                  {t("Notes")} ({annotations.length}
                  {currentSymbolNotesCount > 0 ? ` · ${currentSymbolNotesCount}` : ""})
                </button>
                <button
                  type="button"
                  onClick={() => setBottomDock((cur) => (cur === "edits" ? null : "edits"))}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium transition-colors",
                    bottomDock === "edits" ? toneClasses.violet : "border-transparent hover:bg-accent hover:text-foreground",
                  )}
                >
                  <WrenchIcon className="size-3" />
                  {t("Edits")} ({idbOps.length})
                </button>
              </div>

              <div className="flex min-w-0 items-center gap-2">
                {(activeCursorToken || activeCursorVa || activeFuncVaHex) && (
                  <span className="hidden truncate font-mono text-[10.5px] md:inline">
                    {activeCursorToken && <strong className="text-foreground">{activeCursorToken}</strong>}
                    {activeCursorToken && (activeCursorVa || activeFuncVaHex) ? " @ " : ""}
                    {activeCursorVa || activeFuncVaHex}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setShortcutsOpen(true)}
                  className="hidden items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] hover:bg-accent hover:text-foreground sm:inline-flex"
                  title={t("Right-click code or press ? for IDA shortcuts")}
                >
                  <KeyboardIcon className="size-3" />
                  ?
                </button>
                <button
                  type="button"
                  onClick={() => setBottomDock((cur) => (cur ? null : "edits"))}
                  className="inline-flex shrink-0 items-center gap-0.5 rounded px-1.5 py-0.5 hover:bg-accent hover:text-foreground"
                  title={bottomDock ? t("Collapse dock") : t("Expand dock")}
                >
                  {bottomDock ? <ChevronDownIcon className="size-3.5" /> : <ChevronUpIcon className="size-3.5" />}
                </button>
              </div>
            </div>

            {bottomDock === "xrefs" && (
              <div className="flex h-48 flex-col overflow-hidden border-t bg-muted/20">
                {xrefTarget && (xrefTarget.va !== selectedSym?.va || xrefTarget.name !== (selectedSym?.renamed_to || selectedSym?.name)) && (
                  <div className="flex shrink-0 items-center justify-between border-b bg-background/60 px-4 py-1 text-[11px]">
                    <span className="font-mono text-muted-foreground">
                      Xrefs target:{" "}
                      <strong className="text-foreground">
                        {xrefTarget.name || xrefTarget.vaHex}
                        {xrefTarget.name && xrefTarget.vaHex ? ` (${xrefTarget.vaHex})` : ""}
                      </strong>
                    </span>
                    {selectedSym && artifactId && (
                      <button
                        type="button"
                        onClick={() => loadXrefsForSymbol(artifactId, selectedSym)}
                        className="text-primary hover:underline"
                      >
                        Reset to {selectedSym.renamed_to || selectedSym.name}
                      </button>
                    )}
                  </div>
                )}
                <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-auto px-4 py-3 md:grid-cols-2">
                  <div>
                    <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                      {t("Upstream callers ({count})", { count: incomingXrefs.length })}
                    </div>
                    <div className="flex flex-col gap-1">
                      {incomingXrefs.length === 0 ? (
                        <span className="text-xs text-muted-foreground">—</span>
                      ) : (
                        incomingXrefs.map((x) => (
                          <button
                            key={x.id}
                            type="button"
                            onClick={() =>
                              void navigateToTarget({
                                va: x.from_va !== undefined ? fmtHex(x.from_va) : undefined,
                                name: x.from_symbol || undefined,
                                openNewTab: true,
                              })
                            }
                            className="flex items-center justify-between rounded-md border bg-background px-2.5 py-1 text-left font-mono text-xs transition-colors hover:bg-accent"
                          >
                            <span className="truncate">{x.from_symbol || fmtHex(x.from_va)}</span>
                            <Badge variant="outline" className="ml-2 text-[10px]">
                              {x.kind}
                            </Badge>
                          </button>
                        ))
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                      {t("Downstream targets ({count})", { count: outgoingXrefs.length })}
                    </div>
                    <div className="flex flex-col gap-1">
                      {outgoingXrefs.length === 0 ? (
                        <span className="text-xs text-muted-foreground">—</span>
                      ) : (
                        outgoingXrefs.map((x) => (
                          <button
                            key={x.id}
                            type="button"
                            onClick={() =>
                              void navigateToTarget({
                                va: x.to_va !== undefined ? fmtHex(x.to_va) : undefined,
                                name: x.to_symbol || undefined,
                                openNewTab: true,
                              })
                            }
                            className="flex items-center justify-between rounded-md border bg-background px-2.5 py-1 text-left font-mono text-xs transition-colors hover:bg-accent"
                          >
                            <span className="inline-flex min-w-0 items-center gap-1.5 truncate">
                              <ArrowRightIcon className="size-3 shrink-0 text-muted-foreground" />
                              <span className="truncate">{x.to_symbol || fmtHex(x.to_va)}</span>
                            </span>
                            <Badge variant="outline" className="ml-2 text-[10px]">
                              {x.kind}
                            </Badge>
                          </button>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {bottomDock === "notes" && (
              <div className="grid h-52 grid-cols-1 gap-4 overflow-auto border-t bg-muted/20 px-4 py-3 lg:grid-cols-12">
                <div className="flex flex-col gap-2 lg:col-span-6">
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    <Input
                      className="h-8 bg-background font-mono text-xs"
                      placeholder={t("Rename symbol")}
                      value={renamedTo}
                      onChange={(e) => setRenamedTo(e.target.value)}
                    />
                    <Input
                      className="h-8 bg-background text-xs"
                      placeholder={t("Role tag")}
                      value={roleLabel}
                      onChange={(e) => setRoleLabel(e.target.value)}
                    />
                    <Select value={annStatus} onValueChange={setAnnStatus}>
                      <SelectTrigger size="sm" className="h-8 bg-background">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="verified">{t("Verified")}</SelectItem>
                        <SelectItem value="hypothesis">{t("Hypothesis")}</SelectItem>
                        <SelectItem value="observation">{t("Observation")}</SelectItem>
                      </SelectContent>
                    </Select>
                    <Input
                      className="h-8 bg-background text-xs"
                      placeholder={t("Evidence ref (e.g. fact:42, analysis:3)")}
                      value={evidenceRef}
                      onChange={(e) => setEvidenceRef(e.target.value)}
                    />
                  </div>
                  <div className="flex gap-2">
                    <Textarea
                      className="min-h-14 flex-1 bg-background text-xs"
                      placeholder={t("Analytical note for current symbol…")}
                      value={comment}
                      onChange={(e) => setComment(e.target.value)}
                    />
                    <Button size="sm" className="self-end" onClick={() => void saveAnnotation()}>
                      {t("Save")}
                    </Button>
                  </div>
                </div>

                <div className="flex flex-col gap-1.5 overflow-auto lg:col-span-6">
                  {sortedAnnotations.length === 0 ? (
                    <p className="py-4 text-center text-xs text-muted-foreground">{t("No annotations recorded yet.")}</p>
                  ) : (
                    sortedAnnotations.map((ann) => (
                      <div
                        key={ann.id}
                        className="flex items-start justify-between gap-2 rounded-md border bg-background p-2.5 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={cn(
                                "rounded border px-1.5 py-0 text-[10px] font-medium",
                                ann.status === "verified" ? toneClasses.green : toneClasses.slate,
                              )}
                            >
                              {ann.status}
                            </span>
                            {ann.renamed_to && (
                              <code className="rounded bg-muted px-1.5 py-0.5 font-mono font-semibold">
                                {ann.renamed_to}
                              </code>
                            )}
                            {ann.label && <Badge variant="outline">{ann.label}</Badge>}
                            <span className="font-mono text-muted-foreground">VA {fmtHex(ann.va)}</span>
                          </div>
                          <p className="mt-1 whitespace-pre-wrap">{ann.comment}</p>
                        </div>
                        <Button size="icon-xs" variant="ghost" onClick={() => void removeAnnotation(ann.id)}>
                          <Trash2Icon />
                        </Button>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {bottomDock === "edits" && (
              <div className="flex h-52 flex-col gap-1.5 overflow-auto border-t bg-muted/20 px-4 py-3">
                {idbOps.length === 0 ? (
                  <p className="py-6 text-center text-xs text-muted-foreground">
                    {t(
                      "No .i64 edits or byte patches yet. Select any variable, function, or instruction and press N (Rename), Y (Type), ; (Comment), E (Patch), U (Undef), C (MakeCode), or P (MakeFunc).",
                    )}
                  </p>
                ) : (
                  idbOps.map((op) => {
                    const meta = OP_BADGE_META[op.op_kind] ?? { label: op.op_kind, tone: "slate" as Tone };
                    return (
                      <div
                        key={op.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 text-xs"
                      >
                        <div className="flex min-w-0 flex-wrap items-center gap-2">
                          <span className={cn("rounded border px-1.5 py-0 text-[10px] font-medium", toneClasses[meta.tone])}>
                            {meta.label}
                          </span>
                          <button
                            type="button"
                            onClick={() => void navigateToTarget({ va: fmtHex(op.va) })}
                            className="font-mono text-xs text-primary hover:underline"
                          >
                            {fmtHex(op.va)}
                          </button>
                          {op.op_kind === "patch_bytes" ? (
                            <span className="font-mono text-[11px]">
                              <span className="text-muted-foreground line-through">{op.original_bytes || "?"}</span>{" "}
                              → <strong className="text-rose-600 dark:text-rose-400">{op.patched_bytes}</strong>
                            </span>
                          ) : (
                            <span className="truncate font-mono text-[11px]">
                              {op.target_name ? `${op.target_name}: ` : ""}
                              {op.old_value ? `${op.old_value} → ` : ""}
                              <strong className="text-foreground">
                                {op.new_value || (op.byte_len ? `${op.byte_len} B` : "")}
                              </strong>
                            </span>
                          )}
                          <Badge variant="outline" className="text-[10px]">
                            {op.author}
                          </Badge>
                          {op.synced_to_idb && (
                            <span className={cn("rounded px-1.5 py-0 text-[10px]", toneClasses.green)}>.i64</span>
                          )}
                        </div>
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={mutating}
                          onClick={() => void revertOp(op.id)}
                          title={t("Undo this edit in .i64")}
                        >
                          <RotateCcwIcon className="size-3" />
                          {t("Revert")}
                        </Button>
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>

      {/* Interactive IDA Mutation Dialog (N Rename, Y Retype, ; Comment, E Patch Bytes, U Undefine) */}
      <Dialog open={editModal !== null} onOpenChange={(open) => !open && setEditModal(null)}>
        <DialogContent className="sm:max-w-md">
          {editModal && (
            <>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2 text-base">
                  <span>{OP_BADGE_META[editModal.opKind]?.label ?? editModal.opKind}</span>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{editModal.va}</code>
                </DialogTitle>
                <DialogDescription className="text-xs">
                  {t("Applied directly to the persistent IDA .i64 database and recorded in the undoable ledger.")}
                </DialogDescription>
              </DialogHeader>

              <div className="flex flex-col gap-3 py-1">
                {editModal.canChooseLvar && (editModal.opKind === "rename_lvar" || editModal.opKind === "rename_symbol" || editModal.opKind === "retype_lvar" || editModal.opKind === "retype_symbol") && (
                  <div className="flex items-center gap-1.5 text-xs">
                    <span className="text-muted-foreground">{t("Target scope:")}</span>
                    <button
                      type="button"
                      onClick={() =>
                        setEditModal((m) =>
                          m
                            ? {
                                ...m,
                                opKind:
                                  m.opKind === "rename_symbol" || m.opKind === "rename_lvar"
                                    ? "rename_lvar"
                                    : "retype_lvar",
                              }
                            : m,
                        )
                      }
                      className={cn(
                        "rounded border px-2 py-0.5 text-xs font-medium",
                        editModal.opKind.endsWith("_lvar")
                          ? toneClasses.blue
                          : "border-border text-muted-foreground hover:bg-accent",
                      )}
                    >
                      {t("Hex-Rays Local Var")} ({editModal.targetName})
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setEditModal((m) =>
                          m
                            ? {
                                ...m,
                                opKind:
                                  m.opKind === "rename_symbol" || m.opKind === "rename_lvar"
                                    ? "rename_symbol"
                                    : "retype_symbol",
                              }
                            : m,
                        )
                      }
                      className={cn(
                        "rounded border px-2 py-0.5 text-xs font-medium",
                        editModal.opKind.endsWith("_symbol")
                          ? toneClasses.blue
                          : "border-border text-muted-foreground hover:bg-accent",
                      )}
                    >
                      {t("Function / Symbol")}
                    </button>
                  </div>
                )}

                {(editModal.opKind === "rename_lvar" || editModal.opKind === "retype_lvar") && (
                  <div className="flex flex-col gap-1">
                    <span className="text-xs font-medium">{t("Local variable name")}</span>
                    <Input
                      value={editModal.targetName}
                      onChange={(e) => setEditModal((m) => (m ? { ...m, targetName: e.target.value } : m))}
                      className="h-8 font-mono text-xs"
                      placeholder="v33"
                    />
                  </div>
                )}

                {editModal.opKind === "patch_bytes" && (
                  <div className="flex flex-col gap-2">
                    {editModal.originalBytes && (
                      <div className="flex items-center justify-between rounded-md bg-muted/40 px-2.5 py-1.5 text-xs">
                        <span className="text-muted-foreground">{t("Original bytes:")}</span>
                        <code className="font-mono text-foreground">{editModal.originalBytes}</code>
                      </div>
                    )}
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium">{t("New hex bytes")}</span>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={() =>
                          setEditModal((m) =>
                            m
                              ? {
                                  ...m,
                                  value: Array.from({ length: Math.max(1, m.byteLen) }, () => "90").join(" "),
                                }
                              : m,
                          )
                        }
                      >
                        {t("Fill NOP (90 × {n})", { n: Math.max(1, editModal.byteLen) })}
                      </Button>
                    </div>
                    <Input
                      autoFocus
                      value={editModal.value}
                      onChange={(e) => setEditModal((m) => (m ? { ...m, value: e.target.value } : m))}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitEditModal();
                      }}
                      className="h-8 font-mono text-xs"
                      placeholder="e.g. 90 90 or 74 33"
                    />
                  </div>
                )}

                {editModal.opKind === "undefine" && (
                  <div className="flex flex-col gap-1">
                    <span className="text-xs font-medium">{t("Number of bytes to undefine (db XXh)")}</span>
                    <Input
                      autoFocus
                      type="number"
                      min={1}
                      max={4096}
                      value={editModal.byteLen}
                      onChange={(e) =>
                        setEditModal((m) => (m ? { ...m, byteLen: Math.max(1, Number(e.target.value) || 1) } : m))
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitEditModal();
                      }}
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                )}

                {editModal.opKind !== "patch_bytes" && editModal.opKind !== "undefine" && (
                  <div className="flex flex-col gap-1">
                    <span className="text-xs font-medium">
                      {editModal.opKind === "set_comment"
                        ? t("Repeatable comment")
                        : editModal.opKind === "retype_lvar"
                          ? t("New C data type (e.g. size_t, char *, struct sigaction *)")
                          : editModal.opKind === "retype_symbol"
                            ? t("New C prototype / type declaration")
                            : t("New identifier name")}
                    </span>
                    <Input
                      autoFocus
                      value={editModal.value}
                      onChange={(e) => setEditModal((m) => (m ? { ...m, value: e.target.value } : m))}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitEditModal();
                      }}
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                )}

                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">{t("Note (optional)")}</span>
                  <Input
                    value={editModal.note}
                    onChange={(e) => setEditModal((m) => (m ? { ...m, note: e.target.value } : m))}
                    className="h-8 text-xs"
                    placeholder={t("Why this edit or patch was made…")}
                  />
                </div>
              </div>

              <DialogFooter>
                <Button variant="outline" size="sm" onClick={() => setEditModal(null)} disabled={mutating}>
                  {t("Cancel")}
                </Button>
                <Button size="sm" onClick={() => void submitEditModal()} disabled={mutating}>
                  {mutating && <Loader2Icon className="animate-spin" />}
                  {t("Apply to .i64")}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* IDA Pro Jump to Address / Symbol Dialog (Shortcut: G) */}
      <Dialog open={jumpModalOpen} onOpenChange={setJumpModalOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="text-base">{t("Jump to address or symbol (G)")}</DialogTitle>
            <DialogDescription className="text-xs">
              {t("Enter a virtual address (0x5cbddb or 5cbddb) or a function/symbol name (main, sub_…).")}
            </DialogDescription>
          </DialogHeader>
          <div className="py-1">
            <Input
              autoFocus
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") submitJumpModal();
              }}
              placeholder="0x5cbddb or main"
              className="h-9 font-mono text-xs"
            />
          </div>
          <DialogFooter>
            <Button variant="outline" size="sm" onClick={() => setJumpModalOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button size="sm" onClick={submitJumpModal}>
              {t("Jump")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <REPoCCaptureDialog
        open={pocDialogOpen}
        onOpenChange={setPocDialogOpen}
        taskId={taskId}
        artifactId={artifactId ?? undefined}
        artifactName={artifacts.find((a) => a.id === artifactId)?.filename}
        symbolId={selectedSym && selectedSym.id > 0 ? selectedSym.id : undefined}
        symbolName={selectedSym?.renamed_to || selectedSym?.name}
        vaHex={selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : undefined}
        sourceTool={
          selectedSym?.source === "dnspy" || selectedSym?.source === "ilspy"
            ? "dnspy"
            : selectedSym?.source === "jadx"
              ? "jadx"
              : "reartex_viewer"
        }
        language={selectedSym?.pseudocode ? "pseudocode" : "asm"}
        codeText={selectedSym?.pseudocode || selectedSym?.disasm || linearView?.listing || ""}
        symbolKinds={symbolKindsMap}
      />
      <Dialog open={shortcutsOpen} onOpenChange={setShortcutsOpen}>
        <DialogContent className="max-w-md text-xs">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm">
              <KeyboardIcon className="size-4" />
              {t("IDA Keyboard Shortcuts")}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {t("All actions are also available via Right-Click context menu or each pane's ⋯ menu.")}
            </DialogDescription>
          </DialogHeader>
          <div className="grid grid-cols-1 gap-3 py-1 sm:grid-cols-2">
            {(
              [
                {
                  group: t("Navigation"),
                  items: [
                    ["G", t("Jump to address / symbol")],
                    ["Enter / Dbl-click", t("Follow symbol or VA")],
                    ["Esc / Alt+←", t("Back")],
                    ["Alt+→", t("Forward")],
                    ["Tab / F5", t("Sync ASM ↔ Pseudocode")],
                    ["Space", t("Toggle CFG Graph (ASM)")],
                    ["Ctrl+F", t("Find in active pane")],
                    ["X", t("Cross-references")],
                  ],
                },
                {
                  group: t("Edit & Disassembly"),
                  items: [
                    ["N", t("Rename symbol / var")],
                    ["Y", t("Set type / signature")],
                    [";", t("Add / edit comment")],
                    ["E", t("Patch bytes / NOP")],
                    ["U", t("Undefine → db")],
                    ["D", t("Cycle data (db/dw/dd/dq)")],
                    ["O / A", t("Make offset / ASCII string")],
                    ["C / P", t("Make code / Create func")],
                  ],
                },
              ] as const
            ).map((sec) => (
              <div key={sec.group} className="space-y-1.5">
                <div className="text-[11px] font-semibold text-muted-foreground">{sec.group}</div>
                <div className="space-y-1">
                  {sec.items.map(([k, desc]) => (
                    <div key={k} className="flex items-center justify-between gap-2">
                      <span className="text-foreground/90">{desc}</span>
                      <kbd className="shrink-0 rounded border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                        {k}
                      </kbd>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
