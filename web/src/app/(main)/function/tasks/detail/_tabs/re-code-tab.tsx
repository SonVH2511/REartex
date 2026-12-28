"use client";

import * as React from "react";
import {
  AlertTriangleIcon,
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
  MinusIcon,
  NavigationIcon,
  NetworkIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  Trash2Icon,
  WorkflowIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { RECFGGraph } from "@/components/re-cfg-graph";
import { RECodeViewer } from "@/components/re-code-viewer";
import { type PoCCaptureLanguage, REPoCCaptureDialog } from "@/components/re-poc-capture-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
  DropdownMenuSeparator,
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
import { onTaskWrite } from "@/lib/task-reads";
import type {
  REAnnotation,
  REArtifact,
  REIDBOp,
  REIDBOpKind,
  RELinearSegment,
  RELinearViewResponse,
  RESymbol,
  RESymbolCatalogCounts,
  REXref,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type SymbolCategory = "all" | "analyzed" | "user" | "native_lib" | "dynamic_api" | "decompiled";
type SymbolSort = "priority" | "va" | "size" | "name";
type CodePaneLayout = "split" | "pseudocode" | "asm";
type AsmViewMode = "function" | "linear" | "graph";
type BottomDockTab = "xrefs" | "notes" | "edits" | null;
type ViewerSymbol = RESymbol & { retryDecompile?: boolean };

interface HistoryEntry {
  symId: number | null;
  va?: string;
  pseudoLine?: number;
  pane: "asm" | "pseudocode";
  asmMode: AsmViewMode;
}

const FONT_SIZE_KEY = "artex.re.codeFontSize";
const MAX_OPEN_TABS = 12;
const MAX_LINEAR_CHUNKS = 8;

const OP_BADGE_META: Record<REIDBOpKind, { label: string; tone: Tone }> = {
  rename_symbol: { label: "Rename", tone: "blue" },
  rename_lvar: { label: "Rename Var", tone: "blue" },
  retype_symbol: { label: "Prototype", tone: "violet" },
  retype_lvar: { label: "Var Type", tone: "violet" },
  set_comment: { label: "Comment", tone: "slate" },
  set_func_comment: { label: "Func Comment", tone: "slate" },
  define_type: { label: "Struct / Enum", tone: "amber" },
  set_num_format: { label: "Num / Enum", tone: "amber" },
  patch_bytes: { label: "Patch", tone: "red" },
  nop_range: { label: "NOP Range", tone: "red" },
  undefine: { label: "Undefine", tone: "amber" },
  make_code: { label: "MakeCode", tone: "green" },
  make_func: { label: "MakeFunc", tone: "green" },
  make_data: { label: "Data", tone: "blue" },
  make_offset: { label: "Offset", tone: "blue" },
  make_string: { label: "String", tone: "blue" },
  idapython: { label: "IDAPython", tone: "violet" },
};

const ANNOTATION_TONES: Record<string, Tone> = {
  verified: "green",
  hypothesis: "amber",
  observation: "blue",
};

function fmtHex(v?: number): string {
  if (v === undefined || v === null) return "—";
  return `0x${v.toString(16)}`;
}

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return "0 B";
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function parseHexNum(va?: string): number | undefined {
  if (!va) return undefined;
  const clean = va.split("#")[0].trim().replace(/^0x/i, "");
  if (!clean || !/^[0-9a-fA-F]+$/.test(clean)) return undefined;
  const n = Number.parseInt(clean, 16);
  return Number.isNaN(n) ? undefined : n;
}

function extractStringArrayAttr(attrs: Record<string, unknown> | undefined, key: string): string[] {
  const raw = attrs?.[key];
  if (!Array.isArray(raw)) return [];
  return raw.map((x) => String(x ?? "").trim()).filter(Boolean);
}

function segmentBandColor(seg: RELinearSegment): string {
  const n = seg.name.toLowerCase();
  if (n.includes("plt") || n.includes("got") || n.includes("rela") || n.includes("dyn")) {
    return "bg-violet-500/80 hover:bg-violet-500";
  }
  if (seg.executable) {
    return "bg-blue-500/85 hover:bg-blue-500";
  }
  if (n.includes("rodata") || n.includes("rdata") || n.includes("eh_frame") || n.includes("note") || n.includes("interp")) {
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
              Viewing <strong>{fmtHex(loadedStart)}</strong> .. <strong>{fmtHex(loadedEnd)}</strong> (
              {fmtBytes(Math.max(0, loadedEnd - loadedStart))})
            </>
          )}
        </span>
        <span>
          {fmtHex(maxVA)} ({segments[segments.length - 1].name})
        </span>
      </div>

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

        <div
          style={{ left: `${vpStartPct}%`, width: `${vpWidthPct}%` }}
          className="pointer-events-none absolute top-0 bottom-0 border-x border-yellow-300 bg-yellow-300/35 shadow-xs"
        />
      </div>
    </div>
  );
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

  const [openTabs, setOpenTabs] = React.useState<ViewerSymbol[]>([]);
  const openTabsRef = React.useRef(openTabs);
  openTabsRef.current = openTabs;
  const [activeTabId, setActiveTabId] = React.useState<number | null>(null);
  const [symLoading, setSymLoading] = React.useState(false);

  // Split | Pseudocode | ASM pane layout + IDA View-A mode (ASM | Linear | CFG)
  const [paneLayout, setPaneLayout] = React.useState<CodePaneLayout>("split");
  const [asmMode, setAsmMode] = React.useState<AsmViewMode>("function");
  const asmModeRef = React.useRef<AsmViewMode>(asmMode);
  asmModeRef.current = asmMode;
  const lastTextAsmModeRef = React.useRef<"function" | "linear">("function");

  const [activePane, setActivePane] = React.useState<"asm" | "pseudocode">("pseudocode");
  const activePaneRef = React.useRef(activePane);
  activePaneRef.current = activePane;

  const [activeCursorVa, setActiveCursorVa] = React.useState<string | undefined>(undefined);
  const activeCursorVaRef = React.useRef(activeCursorVa);
  activeCursorVaRef.current = activeCursorVa;
  const [activePseudoLine, setActivePseudoLine] = React.useState(0);
  const activePseudoLineRef = React.useRef(activePseudoLine);
  activePseudoLineRef.current = activePseudoLine;

  const [asmScrollVa, setAsmScrollVa] = React.useState<string | undefined>(undefined);
  const [pseudoScrollLine, setPseudoScrollLine] = React.useState<string | undefined>(undefined);
  const [asmFocusToken, setAsmFocusToken] = React.useState(0);
  const [pseudoFocusToken, setPseudoFocusToken] = React.useState(0);

  // Full-program Linear View state
  const [linearChunks, setLinearChunks] = React.useState<RELinearViewResponse[]>([]);
  const linearChunksRef = React.useRef<RELinearViewResponse[]>([]);
  linearChunksRef.current = linearChunks;
  const [linearLoading, setLinearLoading] = React.useState(false);
  const [linearLoadingPrev, setLinearLoadingPrev] = React.useState(false);
  const [linearLoadingNext, setLinearLoadingNext] = React.useState(false);
  const [linearPrependToken, setLinearPrependToken] = React.useState(0);
  const [linearScrollToVa, setLinearScrollToVa] = React.useState<string | undefined>(undefined);
  const linearPrevBusyRef = React.useRef(false);
  const linearNextBusyRef = React.useRef(false);
  const linearHead = linearChunks[0] ?? null;
  const linearTail = linearChunks[linearChunks.length - 1] ?? null;
  const linearCombinedListing = React.useMemo(
    () => linearChunks.map((c) => c.listing).filter(Boolean).join("\n"),
    [linearChunks],
  );

  // Navigation history (Esc / Alt+Left / Alt+Right)
  const [backStack, setBackStack] = React.useState<HistoryEntry[]>([]);
  const [forwardStack, setForwardStack] = React.useState<HistoryEntry[]>([]);
  const backStackRef = React.useRef(backStack);
  backStackRef.current = backStack;
  const forwardStackRef = React.useRef(forwardStack);
  forwardStackRef.current = forwardStack;

  // Modals (Jump G, Capture PoC, Shortcuts ?)
  const [jumpModalOpen, setJumpModalOpen] = React.useState(false);
  const [jumpInput, setJumpInput] = React.useState("");
  const [pocDialogOpen, setPocDialogOpen] = React.useState(false);
  const [shortcutsOpen, setShortcutsOpen] = React.useState(false);

  // Bottom dock (Xrefs | Annotations | IDB Audit Log) + Annotation CRUD form
  const [bottomDock, setBottomDock] = React.useState<BottomDockTab>(null);
  const [xrefs, setXrefs] = React.useState<REXref[]>([]);
  const [xrefTarget, setXrefTarget] = React.useState<{ va?: number; vaHex?: string; name?: string } | null>(null);
  const [annotations, setAnnotations] = React.useState<REAnnotation[]>([]);
  const [renamedTo, setRenamedTo] = React.useState("");
  const [roleLabel, setRoleLabel] = React.useState("");
  const [annStatus, setAnnStatus] = React.useState("observation");
  const [evidenceRef, setEvidenceRef] = React.useState("");
  const [comment, setComment] = React.useState("");
  const [savingNote, setSavingNote] = React.useState(false);

  const [idbOps, setIdbOps] = React.useState<REIDBOp[]>([]);
  const [hasIDB, setHasIDB] = React.useState(false);
  const [exporting, setExporting] = React.useState<string | null>(null);

  const catalogSeq = React.useRef(0);
  const annotationSeq = React.useRef(0);
  const idbSeq = React.useRef(0);
  const selectionSeq = React.useRef(0);
  const xrefSeq = React.useRef(0);
  const lastJumpNonceRef = React.useRef(0);

  const selectedSym = React.useMemo(
    () => openTabs.find((tb) => tb.id === activeTabId) ?? openTabs[0] ?? null,
    [openTabs, activeTabId],
  );
  const selectedSymRef = React.useRef<ViewerSymbol | null>(null);
  selectedSymRef.current = selectedSym;

  // Lazy IDA .i64 hydration (for missing pseudocode AND/OR missing disasm!)
  const emptyUntil = React.useRef(new Map<string, number>());
  React.useEffect(() => {
    const misses = emptyUntil.current;
    misses.clear();
    return onTaskWrite((task, groups) => {
      if (task === encodeURIComponent(taskId) && groups.includes("inventory")) misses.clear();
    });
  }, [taskId]);

  const needsHydration =
    Boolean(selectedSym?.decompile_pending) &&
    (paneLayout === "split" ||
      paneLayout === "pseudocode" ||
      !selectedSym?.disasm ||
      asmMode === "graph" ||
      asmMode === "function");

  React.useEffect(() => {
    if (!needsHydration || !selectedSym?.decompile_pending || selectedSym.artifact_id !== artifactId) return;
    const key = `${taskId}/${artifactId}/${selectedSym.id}`;
    const finish = (full: RESymbol) => {
      const next: ViewerSymbol = {
        ...full,
        pseudocode: full.pseudocode || selectedSym.pseudocode,
        disasm: full.disasm || selectedSym.disasm,
        decompile_pending: false,
        retryDecompile: !full.pseudocode && !full.disasm,
      };
      setOpenTabs((tabs) => tabs.map((tab) => (tab === selectedSym ? next : tab)));
    };
    if ((emptyUntil.current.get(key) ?? 0) > Date.now() && selectedSym.disasm) {
      finish(selectedSym);
      return;
    }
    const timer = window.setTimeout(() => {
      void api.reGetSymbol(taskId, artifactId, selectedSym.id).then(
        (full) => {
          const misses = emptyUntil.current;
          if (full.pseudocode || full.disasm) misses.delete(key);
          else {
            const now = Date.now();
            for (const [k, until] of misses) if (until <= now) misses.delete(k);
            const oldest = misses.keys().next();
            if (misses.size >= 64 && !oldest.done) misses.delete(oldest.value);
            misses.set(key, now + 60_000);
          }
          finish(full);
        },
        () => finish(selectedSym),
      );
    }, selectedSym.disasm ? 150 : 0);
    return () => window.clearTimeout(timer);
  }, [artifactId, needsHydration, selectedSym, taskId]);

  const currentArtifact = React.useMemo(
    () => artifacts.find((a) => a.id === artifactId) ?? null,
    [artifacts, artifactId],
  );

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
      for (const k of normalizeSymbolLookupKeys(raw)) setKind(k, cat);
    };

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
          .then((rows) => {
            if (seq === xrefSeq.current) setXrefs(rows);
          })
          .catch(() => {
            if (seq === xrefSeq.current) setXrefs([]);
          });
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
        .then((rows) => {
          if (seq === xrefSeq.current) setXrefs(rows);
        })
        .catch(() => {
          if (seq === xrefSeq.current) setXrefs([]);
        });
    },
    [artifactId, taskId],
  );

  // Full-Program Linear View streaming
  const loadLinearAt = React.useCallback(
    async (aid: number, vaStr?: string) => {
      setLinearLoading(true);
      try {
        const res = await api.reLinearView(taskId, aid, {
          va: vaStr,
          window: "0x1000",
          center: Boolean(vaStr),
        });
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
      const span =
        head.start_va > head.prev_va && head.start_va - head.prev_va <= 0x2000
          ? head.start_va - head.prev_va
          : 0xc00;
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

  const captureCurrentSnapshot = React.useCallback((override?: Partial<HistoryEntry>): HistoryEntry | null => {
    const cur = selectedSymRef.current;
    const va = override?.va ?? activeCursorVaRef.current ?? (cur?.va !== undefined ? fmtHex(cur.va) : undefined);
    if (!cur && !va) return null;
    return {
      symId: cur?.id ?? null,
      va,
      pseudoLine: override?.pseudoLine ?? activePseudoLineRef.current,
      pane: override?.pane ?? activePaneRef.current,
      asmMode: override?.asmMode ?? asmModeRef.current,
    };
  }, []);

  const pushHistorySnapshot = React.useCallback(
    (override?: Partial<HistoryEntry>) => {
      const entry = captureCurrentSnapshot(override);
      if (!entry) return;
      setForwardStack([]);
      setBackStack((stk) => {
        const top = stk[stk.length - 1];
        if (top && top.symId === entry.symId && top.va === entry.va && top.asmMode === entry.asmMode) return stk;
        return [...stk.slice(-39), entry];
      });
    },
    [captureCurrentSnapshot],
  );

  const upsertOpenTab = React.useCallback(
    (full: ViewerSymbol, recordHistory = false, restore?: { va?: string; pseudoLine?: number }) => {
      if (recordHistory && selectedSymRef.current && selectedSymRef.current.id !== full.id) {
        pushHistorySnapshot();
      }
      setOpenTabs((prev) => {
        const idx = prev.findIndex((tb) => tb.id === full.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = full;
          return next;
        }
        return [...prev.slice(-(MAX_OPEN_TABS - 1)), full];
      });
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

  const selectSymbolById = React.useCallback(
    async (
      aid: number,
      sid: number,
      recordHistory = false,
      forceReload = false,
      restore?: { va?: string; pseudoLine?: number; asmMode?: AsmViewMode },
    ) => {
      const seq = ++selectionSeq.current;
      const targetMode = restore?.asmMode ?? asmModeRef.current;
      if (!forceReload) {
        const cached = openTabsRef.current.find((tb) => tb.id === sid && tb.artifact_id === aid);
        if (cached) {
          setSymLoading(false);
          if (recordHistory && selectedSymRef.current && selectedSymRef.current.id !== cached.id) {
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
        upsertOpenTab(full, recordHistory, restore);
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

      const curSym = selectedSymRef.current;
      const numVa = parseHexNum(target.va);
      // Intra-function VA jump without switching function
      if (
        numVa !== undefined &&
        !target.name &&
        curSym &&
        curSym.va !== undefined &&
        curSym.size > 0 &&
        numVa >= curSym.va &&
        numVa < curSym.va + curSym.size &&
        asmModeRef.current !== "linear"
      ) {
        pushHistorySnapshot();
        const hex = fmtHex(numVa);
        setActiveCursorVa(hex);
        setAsmScrollVa(`${hex}#${Date.now()}`);
        setActivePane("asm");
        setPaneLayout((cur) => (cur === "pseudocode" ? "split" : cur));
        setAsmFocusToken((n) => n + 1);
        return;
      }

      if (asmModeRef.current === "linear" && target.va && !target.name && !target.openNewTab) {
        pushHistorySnapshot();
        setActiveCursorVa(target.va);
        jumpLinearOrLoad(artifactId, target.va);
        return;
      }

      if (numVa !== undefined) {
        const match = symbols.find(
          (s) => s.va === numVa || (s.va !== undefined && s.size > 0 && numVa >= s.va && numVa < s.va + s.size),
        );
        if (match) {
          void selectSymbolById(artifactId, match.id, true, false, { va: target.va });
          return;
        }
      }
      if (target.name) {
        const low = target.name.trim().toLowerCase();
        const curDispName = (curSym?.renamed_to || curSym?.name || "").toLowerCase();
        const curLastDot = curDispName.lastIndexOf(".");
        const curParentPrefix = curLastDot > 0 ? curDispName.slice(0, curLastDot) : "";
        let local = symbols.find(
          (s) =>
            s.name.toLowerCase() === low ||
            s.renamed_to?.toLowerCase() === low ||
            s.demangled_name?.toLowerCase() === low,
        );
        if (!local && curParentPrefix) {
          const sameClassFull = `${curParentPrefix}.${low}`;
          local = symbols.find(
            (s) => s.renamed_to?.toLowerCase() === sameClassFull || s.name.toLowerCase() === sameClassFull,
          );
        }
        if (!local) {
          const suffix = `.${low}`;
          local = symbols.find(
            (s) => s.renamed_to?.toLowerCase().endsWith(suffix) || s.name.toLowerCase().endsWith(suffix),
          );
        }
        if (local) {
          void selectSymbolById(artifactId, local.id, true);
          return;
        }
      }

      const seq = ++selectionSeq.current;
      setSymLoading(true);
      try {
        const resolved = await api.reResolveSymbol(taskId, artifactId, { va: target.va, name: target.name }, true);
        if (seq !== selectionSeq.current) return;
        upsertOpenTab(resolved, true, target.va ? { va: target.va } : undefined);
        loadXrefsForSymbol(artifactId, resolved);
      } catch {
        if (seq !== selectionSeq.current) return;
        if (target.va) {
          pushHistorySnapshot();
          setAsmMode("linear");
          lastTextAsmModeRef.current = "linear";
          setPaneLayout((cur) => (cur === "pseudocode" ? "split" : cur));
          setActiveCursorVa(target.va);
          setActivePane("asm");
          jumpLinearOrLoad(artifactId, target.va);
          setAsmFocusToken((n) => n + 1);
          toast.info(t("Jumped to {va} in Full Program Linear View", { va: target.va }));
        } else {
          toast.info(t("Symbol not found in indexed catalog"));
        }
      } finally {
        if (seq === selectionSeq.current) setSymLoading(false);
      }
    },
    [artifactId, jumpLinearOrLoad, loadXrefsForSymbol, pushHistorySnapshot, selectSymbolById, symbols, taskId, upsertOpenTab],
  );

  // IDA `Space` / Mode Switcher: preserves cursor VA across ASM | Linear | CFG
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

      setPaneLayout((cur) => (cur === "pseudocode" ? "split" : cur));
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

  // Bidirectional Tab / F5 sync: ASM/Linear/CFG -> Pseudocode
  const handleTabFromAsm = React.useCallback((info: { va?: string; rowIdx?: number }) => {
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
  }, []);

  // Bidirectional Tab / F5 sync: Pseudocode -> ASM/Linear/CFG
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
    (fromVa?: string, toVa?: string) => {
      if (fromVa) pushHistorySnapshot({ va: fromVa, pane: "asm" });
      if (toVa) setActiveCursorVa(toVa);
    },
    [pushHistorySnapshot],
  );

  const restoreHistoryEntry = React.useCallback(
    (entry: HistoryEntry) => {
      if (!artifactId) return;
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
    },
    [artifactId, jumpLinearOrLoad, selectSymbolById],
  );

  const goBack = React.useCallback(() => {
    const stk = backStackRef.current;
    if (!artifactId || stk.length === 0) return false;
    const prev = stk[stk.length - 1];
    const curSnap = captureCurrentSnapshot();
    setBackStack(stk.slice(0, -1));
    if (curSnap) {
      setForwardStack((f) => [...f.slice(-39), curSnap]);
    }
    restoreHistoryEntry(prev);
    return true;
  }, [artifactId, captureCurrentSnapshot, restoreHistoryEntry]);

  const goForward = React.useCallback(() => {
    const stk = forwardStackRef.current;
    if (!artifactId || stk.length === 0) return false;
    const next = stk[stk.length - 1];
    const curSnap = captureCurrentSnapshot();
    setForwardStack(stk.slice(0, -1));
    if (curSnap) {
      setBackStack((b) => [...b.slice(-39), curSnap]);
    }
    restoreHistoryEntry(next);
    return true;
  }, [artifactId, captureCurrentSnapshot, restoreHistoryEntry]);

  useAppNavHandler(
    NAV_PRIORITY_SUBTAB,
    React.useCallback((dir) => (dir === "back" ? goBack() : goForward()), [goBack, goForward]),
  );

  const openJumpModal = React.useCallback(() => {
    setJumpInput(activeCursorVaRef.current || "");
    setJumpModalOpen(true);
  }, []);

  const submitJumpModal = React.useCallback(() => {
    const raw = jumpInput.trim();
    if (!raw) return;
    setJumpModalOpen(false);
    if (/^(?:0x)?[0-9a-fA-F]{4,16}$/i.test(raw)) {
      const hex = raw.toLowerCase().startsWith("0x") ? raw : `0x${raw}`;
      void navigateToTarget({ va: hex });
    } else {
      void navigateToTarget({ name: raw });
    }
  }, [jumpInput, navigateToTarget]);

  const loadCatalog = React.useCallback(
    (autoSelectFirst = false) => {
      if (!artifactId) return;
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

  React.useEffect(() => {
    setSymLoading(false);
    setOpenTabs([]);
    setActiveTabId(null);
    setBackStack([]);
    setForwardStack([]);
    setLinearChunks([]);
    return () => {
      selectionSeq.current++;
      xrefSeq.current++;
      catalogSeq.current++;
    };
  }, [artifactId]);

  React.useEffect(() => {
    if (!artifactId) return;
    loadAnnotations();
    loadIDBOps(artifactId);
  }, [artifactId, loadAnnotations, loadIDBOps]);

  React.useEffect(() => {
    loadCatalog();
  }, [loadCatalog]);

  // Cross-tab jump support (from Exploration Graph / Topology / Findings / Artifacts)
  React.useEffect(() => {
    if (!initialTarget || initialTarget.nonce === lastJumpNonceRef.current) return;
    if (initialTarget.artifactId && initialTarget.artifactId !== artifactId) {
      setArtifactId(initialTarget.artifactId);
      return;
    }
    if (!artifactId) return;
    lastJumpNonceRef.current = initialTarget.nonce;
    if (initialTarget.symbolId && initialTarget.symbolId !== 0) {
      void selectSymbolById(artifactId, initialTarget.symbolId, true, false, { va: initialTarget.va });
    } else if (initialTarget.va || initialTarget.name) {
      void navigateToTarget({ va: initialTarget.va, name: initialTarget.name, openNewTab: true });
    }
  }, [artifactId, initialTarget, navigateToTarget, selectSymbolById]);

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
    setSavingNote(true);
    try {
      await api.reCreateAnnotation(taskId, {
        artifact_id: artifactId,
        symbol_id: selectedSym && selectedSym.id > 0 ? selectedSym.id : undefined,
        va: selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : activeCursorVa,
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
      if (selectedSym && selectedSym.id !== 0) {
        void selectSymbolById(artifactId, selectedSym.id, false, true);
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingNote(false);
    }
  }

  async function removeAnnotation(id: number) {
    try {
      await api.reDeleteAnnotation(taskId, id);
      toast.success(t("Annotation removed"));
      loadCatalog();
      loadAnnotations();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const effectiveXrefVa = xrefTarget?.va ?? selectedSym?.va;
  const effectiveXrefName = xrefTarget?.name ?? selectedSym?.name;

  const incomingXrefs = React.useMemo(() => {
    if (effectiveXrefVa === undefined && !effectiveXrefName) return [];
    return xrefs.filter(
      (x) =>
        (effectiveXrefVa !== undefined && x.to_va === effectiveXrefVa) ||
        (effectiveXrefName && x.to_symbol && x.to_symbol.toLowerCase() === effectiveXrefName.toLowerCase()),
    );
  }, [effectiveXrefName, effectiveXrefVa, xrefs]);

  const outgoingXrefs = React.useMemo(() => {
    if (effectiveXrefVa === undefined && !effectiveXrefName) return [];
    return xrefs.filter(
      (x) =>
        (effectiveXrefVa !== undefined && x.from_va === effectiveXrefVa) ||
        (effectiveXrefName && x.from_symbol && x.from_symbol.toLowerCase() === effectiveXrefName.toLowerCase()),
    );
  }, [effectiveXrefName, effectiveXrefVa, xrefs]);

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

  const kunaWarnings = React.useMemo(
    () => extractStringArrayAttr(selectedSym?.attrs, "kuna_warnings"),
    [selectedSym],
  );

  const pseudoSource = selectedSym?.pseudocode_source || (selectedSym?.pseudocode ? selectedSym.source : "");
  const disasmSource = selectedSym?.disasm_source || (selectedSym?.disasm ? selectedSym.source : "");
  const activeFuncVaHex = selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : undefined;
  const canCapturePoC = Boolean(
    artifactId && (selectedSym?.pseudocode || selectedSym?.disasm || linearCombinedListing),
  );
  const initialPoCLanguage: PoCCaptureLanguage =
    asmMode === "graph"
      ? "cfg"
      : paneLayout === "asm" || activePane === "asm"
        ? "asm"
        : selectedSym?.pseudocode
          ? "pseudocode"
          : "asm";

  const renderAsmModeSlot = () => (
    <div className="flex min-w-0 items-center gap-1.5">
      <div className="inline-flex h-6 shrink-0 items-center rounded border bg-background p-0.5">
        {(
          [
            { id: "function", label: t("ASM"), icon: BinaryIcon, tip: t("Function Disassembly (Space to toggle CFG)") },
            { id: "linear", label: t("Linear"), icon: LayersIcon, tip: t("Full Binary Linear View (stream by VA)") },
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
              title={m.tip}
              className={cn(
                "inline-flex h-full cursor-pointer items-center gap-1 rounded px-1.5 text-[11px] font-medium transition-colors",
                active ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <Icon className="size-3" />
              {m.label}
            </button>
          );
        })}
      </div>

      {asmMode === "linear" && artifactId && linearHead && linearHead.segments.length > 0 && (
        <Select
          value={linearHead.section}
          onValueChange={(secName) => {
            const seg = linearHead.segments.find((s) => s.name === secName);
            if (seg) {
              pushHistorySnapshot();
              void loadLinearAt(artifactId, fmtHex(seg.start_va));
            }
          }}
        >
          <SelectTrigger className="h-6 w-24 shrink-0 font-mono text-[10.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {linearHead.segments.map((seg) => (
              <SelectItem key={`${seg.name}-${seg.start_va}`} value={seg.name}>
                <span className="font-mono text-xs">
                  {seg.name} ({seg.permissions || "—"})
                </span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}

      {asmMode !== "linear" && disasmSource && (
        <span className="hidden shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground xl:inline">
          {disasmSource}
        </span>
      )}
    </div>
  );

  const renderAsmPane = () => (
    <div className="flex h-full min-h-0 flex-1 flex-col">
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
          <div className="flex h-8 shrink-0 items-center gap-1.5 border-b bg-muted/35 px-2.5 text-xs">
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
            loading={Boolean(selectedSym?.decompile_pending)}
            focusVa={asmScrollVa}
            activeVa={activeCursorVa || activeFuncVaHex}
            isActivePane={activePane === "asm"}
            focusToken={asmFocusToken}
            onPaneFocus={() => setActivePane("asm")}
            onCursorChange={(info) => {
              if (info.va) setActiveCursorVa(info.va);
            }}
            onLocalJump={handleLocalJump}
            onNavigate={(tgt) => void navigateToTarget(tgt)}
            onToggleText={(va) => switchAsmMode(lastTextAsmModeRef.current, va)}
            onTabSwitch={handleTabFromAsm}
            onGoBack={() => void goBack()}
            onOpenJumpModal={openJumpModal}
            onShowXrefs={handleShowXrefs}
          />
        </>
      ) : asmMode === "linear" ? (
        linearLoading && linearChunks.length === 0 ? (
          <>
            <div className="flex h-8 shrink-0 items-center gap-1.5 border-b bg-muted/35 px-2.5 text-xs">
              {renderAsmModeSlot()}
            </div>
            <div className="flex flex-1 items-center justify-center gap-2 text-xs text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              {t("Loading Full Binary Linear View…")}
            </div>
          </>
        ) : (
          <RECodeViewer
            code={linearCombinedListing}
            language="asm"
            headerSlot={renderAsmModeSlot()}
            badge={
              linearHead && linearTail
                ? `${fmtHex(linearHead.start_va)}..${fmtHex(linearTail.end_va)}`
                : undefined
            }
            fontSize={fontSize}
            symbolName={selectedSym?.renamed_to || selectedSym?.name}
            funcVa={activeFuncVaHex}
            symbolKinds={symbolKindsMap}
            scrollToVa={linearScrollToVa}
            activeVa={activeCursorVa || activeFuncVaHex}
            isActivePane={activePane === "asm"}
            focusToken={asmFocusToken}
            onPaneFocus={() => setActivePane("asm")}
            onCursorChange={(info) => {
              if (info.va) setActiveCursorVa(info.va);
            }}
            onLocalJump={handleLocalJump}
            onNavigate={(tgt) => void navigateToTarget(tgt)}
            onToggleGraph={(va) => switchAsmMode("graph", va)}
            onTabSwitch={handleTabFromAsm}
            onGoBack={() => void goBack()}
            onOpenJumpModal={openJumpModal}
            onShowXrefs={handleShowXrefs}
            onReachTop={() => void prependLinearChunk()}
            onReachBottom={() => void appendLinearChunk()}
            loadingTop={linearLoadingPrev}
            loadingBottom={linearLoadingNext}
            prependToken={linearPrependToken}
            emptyMessage={t("No linear disassembly available for this artifact.")}
          />
        )
      ) : (
        <RECodeViewer
          code={selectedSym?.disasm || ""}
          language="asm"
          headerSlot={renderAsmModeSlot()}
          fontSize={fontSize}
          symbolName={selectedSym?.renamed_to || selectedSym?.name}
          funcVa={activeFuncVaHex}
          symbolKinds={symbolKindsMap}
          scrollToVa={asmScrollVa}
          activeVa={activeCursorVa || activeFuncVaHex}
          isActivePane={activePane === "asm"}
          focusToken={asmFocusToken}
          onPaneFocus={() => setActivePane("asm")}
          onCursorChange={(info) => {
            if (info.va) setActiveCursorVa(info.va);
          }}
          onLocalJump={handleLocalJump}
          onNavigate={(tgt) => void navigateToTarget(tgt)}
          onToggleGraph={(va) => switchAsmMode("graph", va)}
          onTabSwitch={handleTabFromAsm}
          onGoBack={() => void goBack()}
          onOpenJumpModal={openJumpModal}
          onShowXrefs={handleShowXrefs}
          emptyMessage={
            selectedSym?.decompile_pending
              ? t("Loading disassembly from IDA…")
              : t("No disassembly stored for this symbol.")
          }
        />
      )}
    </div>
  );

  const renderPseudoPane = () => (
    <RECodeViewer
      code={selectedSym?.pseudocode || ""}
      language="pseudocode"
      title={t("Pseudocode")}
      badge={pseudoSource || undefined}
      fontSize={fontSize}
      symbolName={selectedSym?.renamed_to || selectedSym?.name}
      funcVa={activeFuncVaHex}
      symbolKinds={symbolKindsMap}
      scrollToLine={pseudoScrollLine}
      activeLine={activePseudoLine}
      isActivePane={activePane === "pseudocode"}
      focusToken={pseudoFocusToken}
      onPaneFocus={() => setActivePane("pseudocode")}
      onCursorChange={(info) => {
        if (info.rowIdx !== undefined) setActivePseudoLine(info.rowIdx);
      }}
      onNavigate={(tgt) => void navigateToTarget(tgt)}
      onTabSwitch={handleTabFromPseudo}
      onGoBack={() => void goBack()}
      onOpenJumpModal={openJumpModal}
      onShowXrefs={handleShowXrefs}
      emptyMessage={
        selectedSym?.decompile_pending
          ? t("Decompiling with IDA Hex-Rays…")
          : t("No pseudocode stored for this symbol.")
      }
    />
  );

  if (artifacts.length === 0) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-sm text-muted-foreground">
        {t("No binary artifacts attached yet. Upload a target binary in the Artifacts & metadata tab.")}
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      {/* Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/25 px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            onClick={() => setSidebarOpen((v) => !v)}
            title={sidebarOpen ? t("Hide function list") : t("Show function list")}
          >
            {sidebarOpen ? <PanelLeftCloseIcon className="h-4 w-4" /> : <PanelLeftOpenIcon className="h-4 w-4" />}
          </Button>

          <Select
            value={artifactId ? String(artifactId) : ""}
            onValueChange={(v) => setArtifactId(Number(v))}
          >
            <SelectTrigger className="h-7 w-56 text-xs">
              <SelectValue placeholder={t("Select artifact")} />
            </SelectTrigger>
            <SelectContent>
              {artifacts.map((art) => (
                <SelectItem key={art.id} value={String(art.id)} className="text-xs">
                  #{art.id} · {art.filename} ({art.arch || art.format})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <div className="flex items-center gap-0.5">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7"
              disabled={backStack.length === 0}
              onClick={goBack}
              title={t("Back (Esc / Alt+←)")}
            >
              <ArrowLeftIcon className="h-3.5 w-3.5" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7"
              disabled={forwardStack.length === 0}
              onClick={goForward}
              title={t("Forward (Alt+→)")}
            >
              <ArrowRightIcon className="h-3.5 w-3.5" />
            </Button>
          </div>

          {activeCursorVa && (
            <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground lg:inline">
              {activeCursorVa}
            </code>
          )}
        </div>

        {/* Center Pane Layout Switcher */}
        <div className="flex items-center gap-1 rounded-md border bg-background p-0.5">
          {(
            [
              { id: "split", label: t("Split"), icon: Columns2Icon },
              { id: "pseudocode", label: t("Pseudocode"), icon: Code2Icon },
              { id: "asm", label: t("ASM / CFG"), icon: BinaryIcon },
            ] as const
          ).map((m) => (
            <Button
              key={m.id}
              type="button"
              variant={paneLayout === m.id ? "secondary" : "ghost"}
              size="sm"
              className="h-6 gap-1 px-2 text-xs"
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
            >
              <m.icon className="h-3.5 w-3.5" />
              {m.label}
            </Button>
          ))}
        </div>

        {/* Right Utilities: Capture PoC, Jump (G), Topology, Font Zoom, Refresh, Export, Shortcuts */}
        <div className="flex items-center gap-1">
          {canCapturePoC && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1.5 px-2 text-xs"
              onClick={() => setPocDialogOpen(true)}
              title={t("Capture Code, ASM, or CFG PoC screenshot for the Report")}
            >
              <CameraIcon className="h-3.5 w-3.5" />
              <span className="hidden md:inline">{t("Capture PoC")}</span>
            </Button>
          )}

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 gap-1 px-2 text-xs"
            onClick={openJumpModal}
            title={t("Jump to address or symbol (G)")}
          >
            <NavigationIcon className="h-3.5 w-3.5" />
            <span className="hidden xl:inline">{t("Jump")}</span>
          </Button>

          {onOpenInTopology && artifactId && selectedSym?.va !== undefined && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1 px-2 text-xs"
              onClick={() => onOpenInTopology(artifactId, fmtHex(selectedSym.va))}
            >
              <WorkflowIcon className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{t("Topology")}</span>
            </Button>
          )}

          <div className="flex items-center rounded border bg-background">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-6 rounded-none"
              onClick={() => changeFontSize(-1)}
              title={t("Decrease font size")}
            >
              <MinusIcon className="h-3 w-3" />
            </Button>
            <span className="px-1.5 font-mono text-[10px] text-muted-foreground">{fontSize}</span>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-6 rounded-none"
              onClick={() => changeFontSize(1)}
              title={t("Increase font size")}
            >
              <PlusIcon className="h-3 w-3" />
            </Button>
          </div>

          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            title={t("Refresh")}
            onClick={() => {
              if (!artifactId) return;
              loadCatalog();
              loadAnnotations();
              loadIDBOps(artifactId);
              if (selectedSym) void selectSymbolById(artifactId, selectedSym.id, false, true);
              if (asmMode === "linear") void loadLinearAt(artifactId, activeCursorVa);
            }}
          >
            <RefreshCwIcon className={cn("h-3.5 w-3.5", (listLoading || symLoading) && "animate-spin")} />
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            title={t("Keyboard shortcuts")}
            onClick={() => setShortcutsOpen(true)}
          >
            <KeyboardIcon className="h-3.5 w-3.5" />
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1.5 px-2.5 text-xs"
                disabled={!artifactId || exporting !== null}
              >
                {exporting ? <Loader2Icon className="h-3.5 w-3.5 animate-spin" /> : <DownloadIcon className="h-3.5 w-3.5" />}
                {t("Export")}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuLabel className="text-xs">{t("Open in External Tool")}</DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled={!hasIDB} onClick={() => void handleExport("i64")}>
                <HardDriveDownloadIcon className="mr-2 h-3.5 w-3.5" />
                {t("IDA Database (.i64)")}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void handleExport("idapython")}>
                <FileCode2Icon className="mr-2 h-3.5 w-3.5" />
                {t("IDAPython Script (.py)")}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void handleExport("patched")}>
                <BinaryIcon className="mr-2 h-3.5 w-3.5" />
                {t("Patched Binary")}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void handleExport("jobf")}>
                <Code2Icon className="mr-2 h-3.5 w-3.5" />
                {t("JADX Mapping (.jobf)")}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void handleExport("renamemap")}>
                <GitForkIcon className="mr-2 h-3.5 w-3.5" />
                {t("Rename Map (.json)")}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Main Split: Function Catalog Sidebar + Code/Linear/CFG Workspace */}
      <div className="min-h-0 flex-1">
        <ResizablePanelGroup orientation="horizontal" className="h-full min-h-0 min-w-0">
          {sidebarOpen && (
            <>
              <ResizablePanel
                id="re-sym-sidebar"
                defaultSize="24%"
                minSize="220px"
                maxSize="45%"
                className="flex min-h-0 min-w-0 flex-col border-r bg-muted/10"
              >
                <div className="space-y-1.5 border-b p-2">
                  <div className="relative">
                    <SearchIcon className="pointer-events-none absolute top-2 left-2 h-3.5 w-3.5 text-muted-foreground" />
                    <Input
                      value={symQuery}
                      onChange={(e) => setSymQuery(e.target.value)}
                      placeholder={t("Filter functions or VA…")}
                      className="h-7 pl-7 pr-7 text-xs"
                    />
                    {symQuery && (
                      <button
                        type="button"
                        onClick={() => setSymQuery("")}
                        className="absolute top-1.5 right-1.5 rounded p-0.5 text-muted-foreground hover:text-foreground"
                      >
                        <XIcon className="h-3 w-3" />
                      </button>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-1">
                    {(
                      [
                        { id: "all", label: `All (${counts.total})` },
                        { id: "user", label: `User (${counts.user})` },
                        { id: "decompiled", label: `Decomp (${counts.decompiled})` },
                        { id: "analyzed", label: `Noted (${counts.analyzed})` },
                        { id: "dynamic_api", label: `API (${counts.dynamic_api})` },
                        { id: "native_lib", label: `Lib (${counts.native_lib})` },
                      ] as const
                    ).map((cat) => (
                      <button
                        key={cat.id}
                        type="button"
                        onClick={() => setCategory(cat.id)}
                        className={cn(
                          "rounded px-1.5 py-0.5 text-[10px] font-medium transition-colors",
                          category === cat.id
                            ? "bg-primary text-primary-foreground"
                            : "bg-muted/70 text-muted-foreground hover:bg-muted hover:text-foreground",
                        )}
                      >
                        {cat.label}
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                    <span>{symbols.length} shown</span>
                    <button
                      type="button"
                      onClick={() =>
                        setSortBy((s) =>
                          s === "priority" ? "va" : s === "va" ? "size" : s === "size" ? "name" : "priority",
                        )
                      }
                      className="inline-flex items-center gap-1 hover:text-foreground"
                    >
                      <ArrowUpDownIcon className="h-3 w-3" />
                      Sort: {sortBy}
                    </button>
                  </div>
                </div>

                <div className="min-h-0 flex-1 overflow-auto divide-y divide-border/40">
                  {symbols.length === 0 && !listLoading ? (
                    <div className="p-4 text-center text-xs text-muted-foreground">
                      {t("No symbols match the current filter.")}
                    </div>
                  ) : (
                    symbols.map((sym) => {
                      const disp = sym.renamed_to || sym.name;
                      const isSel = selectedSym?.id === sym.id;
                      const kind = classifyDisasmSymbol({
                        kind: sym.kind,
                        origin_class: sym.origin_class,
                        library_owner: sym.library_owner,
                        name: disp,
                        role: sym.role,
                        signature: sym.signature,
                      });
                      const colorMeta = DISASM_COLOR_META[kind];
                      return (
                        <button
                          key={sym.id}
                          type="button"
                          onClick={() => artifactId && void selectSymbolById(artifactId, sym.id, true)}
                          className={cn(
                            "flex w-full cursor-pointer flex-col gap-0.5 px-2.5 py-1.5 text-left transition-colors hover:bg-muted/50",
                            isSel && "bg-primary/10",
                          )}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className={cn("truncate font-mono text-[11.5px] font-medium", colorMeta?.text)}>
                              {disp}
                            </span>
                            <div className="flex shrink-0 items-center gap-1">
                              {sym.renamed_to && (
                                <span className="h-1.5 w-1.5 rounded-full bg-blue-500" title={t("Renamed")} />
                              )}
                              {sym.annotated && (
                                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" title={t("Annotated")} />
                              )}
                              {sym.has_pseudocode && (
                                <span className="rounded bg-muted px-1 font-mono text-[9px] text-muted-foreground">C</span>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground">
                            <span>{fmtHex(sym.va)}</span>
                            <span>{sym.size > 0 ? `${sym.size} B` : sym.section || ""}</span>
                          </div>
                        </button>
                      );
                    })
                  )}
                  {symbols.length >= symLimit && (
                    <div className="p-2 text-center">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="h-7 text-xs"
                        onClick={() => setSymLimit((n) => n + 350)}
                      >
                        {t("Load more symbols")}
                      </Button>
                    </div>
                  )}
                </div>
              </ResizablePanel>
              <ResizableHandle withHandle />
            </>
          )}

          {/* Right Pane: Tabs + Provenance Header + Split(ASM|Linear|CFG / Pseudocode) + Footer Dock */}
          <ResizablePanel
            id="re-sym-workspace"
            minSize="45%"
            className="flex min-h-0 min-w-0 flex-col"
          >
            {/* Open Function Tabs */}
            {openTabs.length > 0 && (
              <div className="flex shrink-0 items-center gap-1 overflow-x-auto border-b bg-muted/20 px-2 py-1">
                {openTabs.map((tb) => {
                  const active = tb.id === selectedSym?.id;
                  return (
                    <div
                      key={tb.id}
                      className={cn(
                        "group flex max-w-[220px] shrink-0 items-center gap-1 rounded border px-2 py-0.5 text-xs transition-colors",
                        active
                          ? "border-border bg-background font-medium text-foreground shadow-2xs"
                          : "border-transparent bg-transparent text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                      )}
                    >
                      <button
                        type="button"
                        className="truncate font-mono text-[11px]"
                        onClick={() => artifactId && void selectSymbolById(artifactId, tb.id, false)}
                      >
                        {tb.renamed_to || tb.name}
                      </button>
                      <button
                        type="button"
                        className="rounded p-0.5 opacity-60 hover:bg-muted hover:opacity-100"
                        onClick={() => {
                          setOpenTabs((prev) => {
                            const next = prev.filter((x) => x.id !== tb.id);
                            if (activeTabId === tb.id) {
                              setActiveTabId(next[next.length - 1]?.id ?? null);
                            }
                            return next;
                          });
                        }}
                        title={t("Close tab")}
                      >
                        <XIcon className="h-3 w-3" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            {/* v1.6 Function Provenance & Metadata Strip */}
            {selectedSym && (
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b bg-muted/15 px-3 py-1.5 text-[11px]">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-foreground">
                    {selectedSym.renamed_to || selectedSym.name}
                  </span>
                  {selectedSym.renamed_to && selectedSym.renamed_to !== selectedSym.name && (
                    <span className="font-mono text-muted-foreground">({selectedSym.name})</span>
                  )}
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {fmtHex(selectedSym.va)}
                  </span>
                  {selectedSym.size > 0 && <span className="text-muted-foreground">{selectedSym.size} B</span>}
                  {selectedSym.section && (
                    <span className="font-mono text-muted-foreground">{selectedSym.section}</span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {pseudoSource && (
                    <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                      Pseudo: {pseudoSource}
                    </Badge>
                  )}
                  {disasmSource && disasmSource !== pseudoSource && (
                    <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                      ASM: {disasmSource}
                    </Badge>
                  )}
                  {!pseudoSource && !disasmSource && selectedSym.source && (
                    <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                      {selectedSym.source}
                    </Badge>
                  )}
                  {selectedSym.decompile_pending && (
                    <Badge variant="secondary" className="h-5 gap-1 px-1.5 text-[10px]">
                      <Loader2Icon className="h-2.5 w-2.5 animate-spin" />
                      Hydrating…
                    </Badge>
                  )}
                </div>
              </div>
            )}

            {/* Kuna / Decompiler Warnings Banner */}
            {kunaWarnings.length > 0 && (
              <div className="flex shrink-0 items-start gap-2 border-b border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-900 dark:text-amber-200">
                <AlertTriangleIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="font-medium">Decompiler advisories ({kunaWarnings.length})</div>
                  {kunaWarnings.slice(0, 4).map((w, i) => (
                    <div key={i} className="truncate font-mono text-[10.5px] opacity-90">
                      • {w}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Main Viewer Surface */}
            <div className="flex min-h-0 flex-1 flex-col">
              {!selectedSym && asmMode !== "linear" ? (
                <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
                  {symLoading ? t("Loading symbol…") : t("Select a function from the sidebar to inspect.")}
                </div>
              ) : paneLayout === "split" ? (
                <ResizablePanelGroup orientation="horizontal" className="h-full min-h-0 min-w-0">
                  <ResizablePanel id="re-split-disasm" defaultSize="48%" minSize="25%" className="flex min-h-0 min-w-0 flex-col">
                    {renderAsmPane()}
                  </ResizablePanel>
                  <ResizableHandle withHandle />
                  <ResizablePanel id="re-split-pseudo" defaultSize="52%" minSize="25%" className="flex min-h-0 min-w-0 flex-col">
                    {renderPseudoPane()}
                  </ResizablePanel>
                </ResizablePanelGroup>
              ) : paneLayout === "pseudocode" ? (
                renderPseudoPane()
              ) : (
                renderAsmPane()
              )}
            </div>

            {/* Footer Dock: Xrefs | Annotations (Create/Delete) | IDB Audit Log */}
            <div className="shrink-0 border-t bg-muted/20">
              <div className="flex h-8 items-center justify-between px-3 text-xs">
                <div className="flex items-center gap-1">
                  {(
                    [
                      { id: "xrefs", label: `${t("Xrefs")} (${xrefs.length})` },
                      {
                        id: "notes",
                        label:
                          currentSymbolNotesCount > 0
                            ? `${t("Annotations")} (${annotations.length} · ${currentSymbolNotesCount})`
                            : `${t("Annotations")} (${annotations.length})`,
                      },
                      { id: "edits", label: `${t("IDB Audit Log")} (${idbOps.length})` },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setBottomDock((cur) => (cur === tab.id ? null : tab.id))}
                      className={cn(
                        "rounded px-2 py-0.5 text-[11px] font-medium transition-colors",
                        bottomDock === tab.id
                          ? "bg-primary/15 text-foreground"
                          : "text-muted-foreground hover:bg-muted hover:text-foreground",
                      )}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => setBottomDock((cur) => (cur ? null : "notes"))}
                  className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                >
                  {bottomDock ? <ChevronDownIcon className="h-3.5 w-3.5" /> : <ChevronUpIcon className="h-3.5 w-3.5" />}
                  {bottomDock ? t("Collapse") : t("Inspect")}
                </button>
              </div>

              {bottomDock && (
                <div className="max-h-60 overflow-auto border-t bg-background p-3 text-xs">
                  {bottomDock === "xrefs" && (
                    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                      <div>
                        <div className="mb-1.5 text-[11px] font-semibold text-muted-foreground">
                          {t("Upstream callers ({count})", { count: incomingXrefs.length })}
                          {xrefTarget?.name && (
                            <span className="ml-1.5 font-mono font-normal">→ {xrefTarget.name}</span>
                          )}
                        </div>
                        {incomingXrefs.length === 0 ? (
                          <div className="text-[11px] text-muted-foreground">{t("No incoming references.")}</div>
                        ) : (
                          <div className="space-y-1">
                            {incomingXrefs.map((x) => (
                              <button
                                key={x.id}
                                type="button"
                                onClick={() =>
                                  void navigateToTarget({
                                    va: x.from_va !== undefined ? fmtHex(x.from_va) : undefined,
                                    name: x.from_symbol,
                                    openNewTab: true,
                                  })
                                }
                                className="flex w-full cursor-pointer items-center justify-between rounded px-2 py-1 font-mono text-[11px] hover:bg-muted/60"
                              >
                                <span className="truncate text-blue-600 dark:text-blue-400">
                                  {x.from_symbol || fmtHex(x.from_va)}
                                </span>
                                <span className="shrink-0 text-[10px] text-muted-foreground">
                                  {fmtHex(x.from_va)} · {x.kind}
                                </span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                      <div>
                        <div className="mb-1.5 text-[11px] font-semibold text-muted-foreground">
                          {t("Downstream targets ({count})", { count: outgoingXrefs.length })}
                        </div>
                        {outgoingXrefs.length === 0 ? (
                          <div className="text-[11px] text-muted-foreground">{t("No outgoing references.")}</div>
                        ) : (
                          <div className="space-y-1">
                            {outgoingXrefs.map((x) => (
                              <button
                                key={x.id}
                                type="button"
                                onClick={() =>
                                  void navigateToTarget({
                                    va: x.to_va !== undefined ? fmtHex(x.to_va) : undefined,
                                    name: x.to_symbol,
                                    openNewTab: true,
                                  })
                                }
                                className="flex w-full cursor-pointer items-center justify-between rounded px-2 py-1 font-mono text-[11px] hover:bg-muted/60"
                              >
                                <span className="truncate text-blue-600 dark:text-blue-400">
                                  {x.to_symbol || fmtHex(x.to_va)}
                                </span>
                                <span className="shrink-0 text-[10px] text-muted-foreground">
                                  {fmtHex(x.to_va)} · {x.kind}
                                </span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {bottomDock === "notes" && (
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                      {/* Create Annotation Form */}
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
                            <SelectTrigger className="h-8 bg-background text-xs">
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
                            placeholder={t("Evidence ref (fact:42)")}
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
                          <Button
                            size="sm"
                            className="self-end"
                            disabled={savingNote || !comment.trim()}
                            onClick={() => void saveAnnotation()}
                          >
                            {savingNote ? <Loader2Icon className="h-3.5 w-3.5 animate-spin" /> : t("Save")}
                          </Button>
                        </div>
                      </div>

                      {/* Recorded Annotations List */}
                      <div className="space-y-2 lg:col-span-6">
                        {sortedAnnotations.length === 0 ? (
                          <div className="py-4 text-center text-[11px] text-muted-foreground">
                            {t("No annotations recorded yet.")}
                          </div>
                        ) : (
                          sortedAnnotations.map((ann) => {
                            const tone = ANNOTATION_TONES[ann.status] ?? "slate";
                            return (
                              <div key={ann.id} className="flex items-start justify-between gap-2 rounded-md border p-2">
                                <div className="min-w-0 flex-1">
                                  <div className="mb-1 flex flex-wrap items-center gap-1.5">
                                    <Badge variant="outline" className={cn("h-4.5 px-1.5 text-[10px]", toneClasses[tone])}>
                                      {ann.status}
                                    </Badge>
                                    {ann.va !== undefined && (
                                      <button
                                        type="button"
                                        onClick={() => void navigateToTarget({ va: fmtHex(ann.va) })}
                                        className="font-mono text-[10.5px] text-blue-600 hover:underline dark:text-blue-400"
                                      >
                                        {fmtHex(ann.va)}
                                      </button>
                                    )}
                                    {ann.renamed_to && (
                                      <span className="font-mono text-[11px] font-semibold">{ann.renamed_to}</span>
                                    )}
                                    {ann.label && (
                                      <span className="rounded bg-muted px-1 text-[10px] text-muted-foreground">
                                        {ann.label}
                                      </span>
                                    )}
                                    {ann.evidence_ref && (
                                      <span className="font-mono text-[10px] text-muted-foreground">{ann.evidence_ref}</span>
                                    )}
                                    <span className="text-[10px] text-muted-foreground">{ann.author}</span>
                                  </div>
                                  <p className="whitespace-pre-wrap text-[11.5px] text-foreground/90">{ann.comment}</p>
                                </div>
                                <Button
                                  type="button"
                                  size="icon"
                                  variant="ghost"
                                  className="h-6 w-6 shrink-0 text-muted-foreground hover:text-destructive"
                                  title={t("Delete annotation")}
                                  onClick={() => void removeAnnotation(ann.id)}
                                >
                                  <Trash2Icon className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  )}

                  {bottomDock === "edits" && (
                    <div className="space-y-1.5">
                      {idbOps.length === 0 ? (
                        <div className="text-[11px] text-muted-foreground">
                          {t("No IDB mutations recorded for this artifact.")}
                        </div>
                      ) : (
                        idbOps.map((op) => {
                          const meta = OP_BADGE_META[op.op_kind] ?? { label: op.op_kind, tone: "slate" as Tone };
                          const valSummary =
                            op.op_kind === "idapython"
                              ? op.note || (op.new_value ? `${op.new_value.slice(0, 96)}…` : "IDAPython script")
                              : op.new_value || op.patched_bytes || op.note || "";
                          return (
                            <div
                              key={op.id}
                              className={cn(
                                "flex flex-wrap items-center justify-between gap-2 rounded border px-2 py-1.5 text-[11px]",
                                op.reverted && "opacity-55 line-through",
                              )}
                            >
                              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                <Badge variant="outline" className={cn("h-4.5 px-1.5 text-[10px]", toneClasses[meta.tone])}>
                                  {meta.label}
                                </Badge>
                                {op.va > 0 && (
                                  <button
                                    type="button"
                                    onClick={() => void navigateToTarget({ va: fmtHex(op.va) })}
                                    className="font-mono text-[10.5px] text-blue-600 hover:underline dark:text-blue-400"
                                  >
                                    {fmtHex(op.va)}
                                  </button>
                                )}
                                {op.target_name && (
                                  <span className="rounded bg-muted px-1 font-mono text-[10px]">{op.target_name}</span>
                                )}
                                {valSummary && (
                                  <span className="max-w-[480px] truncate font-mono text-[10.5px] text-foreground/90">
                                    {valSummary}
                                  </span>
                                )}
                              </div>
                              <div className="flex shrink-0 items-center gap-2 text-[10px] text-muted-foreground">
                                <span>{op.synced_to_idb ? "synced .i64" : "ledger only"}</span>
                                <span>{op.author}</span>
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </ResizablePanel>
        </ResizablePanelGroup>
      </div>

      {/* Jump to Address / Symbol Modal (G) */}
      <Dialog open={jumpModalOpen} onOpenChange={setJumpModalOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="text-base">{t("Jump to address or symbol (G)")}</DialogTitle>
            <DialogDescription className="text-xs">
              {t("Enter a virtual address (0x140001000) or a function/symbol name. Addresses outside indexed functions open in Linear View.")}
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
              placeholder="0x140001000 or main"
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

      {/* Capture PoC Dialog (Pseudocode | ASM | CFG Detailed | CFG Overview) */}
      <REPoCCaptureDialog
        open={pocDialogOpen}
        onOpenChange={setPocDialogOpen}
        taskId={taskId}
        artifactId={artifactId ?? undefined}
        artifactName={currentArtifact?.filename}
        symbolId={selectedSym && selectedSym.id !== 0 ? selectedSym.id : undefined}
        symbolName={selectedSym?.renamed_to || selectedSym?.name}
        vaHex={selectedSym?.va !== undefined ? fmtHex(selectedSym.va) : activeCursorVa}
        sourceTool={
          selectedSym?.source === "dnspy" || selectedSym?.source === "ilspy"
            ? "dnspy"
            : selectedSym?.source === "jadx"
              ? "jadx"
              : "reartex_viewer"
        }
        initialLanguage={initialPoCLanguage}
        pseudocodeText={selectedSym?.pseudocode || ""}
        disasmText={selectedSym?.disasm || ""}
        linearText={linearCombinedListing}
        symbolKinds={symbolKindsMap}
      />

      {/* Keyboard Shortcuts Reference (?) */}
      <Dialog open={shortcutsOpen} onOpenChange={setShortcutsOpen}>
        <DialogContent className="max-w-sm text-xs">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm">
              <KeyboardIcon className="size-4" />
              {t("Navigation & View Shortcuts")}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {t("Click inside the ASM, CFG, or Pseudocode pane to use keyboard navigation.")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5 py-1">
            {(
              [
                ["Space", t("Toggle ASM / Linear ↔ CFG Graph")],
                ["Tab / F5", t("Sync ASM / CFG ↔ Pseudocode")],
                ["G", t("Jump to address or symbol")],
                ["X", t("Inspect cross-references")],
                ["Esc / Alt+←", t("Navigate back")],
                ["Alt+→", t("Navigate forward")],
                ["Ctrl+F", t("Find in active code pane")],
              ] as const
            ).map(([k, desc]) => (
              <div key={k} className="flex items-center justify-between gap-2">
                <span className="text-foreground/90">{desc}</span>
                <kbd className="shrink-0 rounded border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                  {k}
                </kbd>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
