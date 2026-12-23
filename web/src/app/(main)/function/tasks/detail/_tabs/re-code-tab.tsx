"use client";

import * as React from "react";
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowUpDownIcon,
  BinaryIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  Code2Icon,
  Columns2Icon,
  DownloadIcon,
  FileCode2Icon,
  GitForkIcon,
  HardDriveDownloadIcon,
  Loader2Icon,
  MinusIcon,
  NetworkIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  WorkflowIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { RECFGGraph } from "@/components/re-cfg-graph";
import { RECodeViewer } from "@/components/re-code-viewer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { NAV_PRIORITY_SUBTAB, useAppNavHandler } from "@/lib/app-nav-history";
import { isCrtRuntimeLibrary, normalizeSymbolLookupKeys } from "@/lib/re-code-palette";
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
  RESymbol,
  RESymbolCatalogCounts,
  REXref,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type SymbolCategory = "all" | "analyzed" | "user" | "native_lib" | "dynamic_api" | "decompiled";
type SymbolSort = "priority" | "va" | "size" | "name";
type ViewMode = "split" | "pseudocode" | "asm" | "cfg";
type BottomDockTab = "xrefs" | "notes" | "edits" | null;
type ViewerSymbol = RESymbol & { retryDecompile?: boolean };

interface HistoryEntry {
  symId: number;
  va?: string;
}

const FONT_SIZE_KEY = "artex.re.codeFontSize";
const MAX_OPEN_TABS = 12;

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

function parseHexNum(va?: string): number | undefined {
  if (!va) return undefined;
  const clean = va.split("#")[0].trim().replace(/^0x/i, "");
  if (!clean) return undefined;
  const n = Number.parseInt(clean, 16);
  return Number.isNaN(n) ? undefined : n;
}

function extractStringArrayAttr(attrs: Record<string, unknown> | undefined, key: string): string[] {
  const raw = attrs?.[key];
  if (!Array.isArray(raw)) return [];
  return raw.map((x) => String(x ?? "").trim()).filter(Boolean);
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

  const [viewMode, setViewMode] = React.useState<ViewMode>("split");
  const [asmScrollVa, setAsmScrollVa] = React.useState<string | undefined>(undefined);

  const [backStack, setBackStack] = React.useState<HistoryEntry[]>([]);
  const [forwardStack, setForwardStack] = React.useState<HistoryEntry[]>([]);
  const backStackRef = React.useRef(backStack);
  backStackRef.current = backStack;
  const forwardStackRef = React.useRef(forwardStack);
  forwardStackRef.current = forwardStack;

  const [bottomDock, setBottomDock] = React.useState<BottomDockTab>(null);
  const [xrefs, setXrefs] = React.useState<REXref[]>([]);
  const [annotations, setAnnotations] = React.useState<REAnnotation[]>([]);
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

  // Lazy Hex-Rays hydration with negative caching aligned to Wave 4 invalidation
  const emptyUntil = React.useRef(new Map<string, number>());
  React.useEffect(() => {
    const misses = emptyUntil.current;
    misses.clear();
    return onTaskWrite((task, groups) => {
      if (task === encodeURIComponent(taskId) && groups.includes("inventory")) misses.clear();
    });
  }, [taskId]);

  const needsPseudocode = viewMode === "split" || viewMode === "pseudocode" || !selectedSym?.disasm;
  React.useEffect(() => {
    if (!needsPseudocode || !selectedSym?.decompile_pending || selectedSym.artifact_id !== artifactId) return;
    const key = `${taskId}/${artifactId}/${selectedSym.id}`;
    const finish = (full: RESymbol) => {
      const next: ViewerSymbol = {
        ...full,
        disasm: full.disasm || selectedSym.disasm,
        decompile_pending: false,
        retryDecompile: !full.pseudocode,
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
          if (full.pseudocode) misses.delete(key);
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
  }, [artifactId, needsPseudocode, selectedSym, taskId]);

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

  const pushHistory = React.useCallback(() => {
    const cur = selectedSymRef.current;
    if (!cur) return;
    setForwardStack([]);
    setBackStack((stk) => {
      const top = stk[stk.length - 1];
      if (top && top.symId === cur.id) return stk;
      return [...stk.slice(-39), { symId: cur.id, va: cur.va !== undefined ? fmtHex(cur.va) : undefined }];
    });
  }, []);

  const upsertOpenTab = React.useCallback((full: ViewerSymbol, recordHistory = false, scrollVa?: string) => {
    if (recordHistory && selectedSymRef.current && selectedSymRef.current.id !== full.id) {
      pushHistory();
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
    if (scrollVa) setAsmScrollVa(`${scrollVa}#${Date.now()}`);
  }, [pushHistory]);

  const selectSymbolById = React.useCallback(
    async (aid: number, sid: number, recordHistory = false, forceReload = false, scrollVa?: string) => {
      const seq = ++selectionSeq.current;
      if (!forceReload) {
        const cached = openTabsRef.current.find((tb) => tb.id === sid && tb.artifact_id === aid);
        if (cached) {
          setSymLoading(false);
          if (recordHistory && selectedSymRef.current && selectedSymRef.current.id !== cached.id) {
            pushHistory();
          }
          setActiveTabId(cached.id);
          if (scrollVa) setAsmScrollVa(`${scrollVa}#${Date.now()}`);
          loadXrefsForSymbol(aid, cached);
          return;
        }
      }
      setSymLoading(true);
      try {
        const full = await api.reGetSymbol(taskId, aid, sid, !forceReload);
        if (seq !== selectionSeq.current) return;
        upsertOpenTab(full, recordHistory, scrollVa);
        loadXrefsForSymbol(aid, full);
      } catch {
        if (seq === selectionSeq.current) toast.error(t("Could not load symbol details"));
      } finally {
        if (seq === selectionSeq.current) setSymLoading(false);
      }
    },
    [loadXrefsForSymbol, pushHistory, taskId, upsertOpenTab],
  );

  const navigateToTarget = React.useCallback(
    async (target: { va?: string; name?: string }) => {
      if (!artifactId) return;
      const numVa = parseHexNum(target.va);
      if (numVa !== undefined) {
        const match = symbols.find((s) => s.va === numVa || (s.va !== undefined && s.size > 0 && numVa >= s.va && numVa < s.va + s.size));
        if (match) {
          void selectSymbolById(artifactId, match.id, true, false, target.va);
          return;
        }
      }
      if (target.name) {
        const low = target.name.trim().toLowerCase();
        const local = symbols.find(
          (s) =>
            s.name.toLowerCase() === low ||
            s.renamed_to?.toLowerCase() === low ||
            s.demangled_name?.toLowerCase() === low,
        );
        if (local) {
          void selectSymbolById(artifactId, local.id, true);
          return;
        }
      }
      try {
        const found = await api.reListSymbolsCatalog(taskId, artifactId, {
          q: target.va || target.name || "",
          limit: 10,
        });
        const best =
          (numVa !== undefined ? found.symbols.find((s) => s.va === numVa) : undefined) ?? found.symbols[0];
        if (best) {
          void selectSymbolById(artifactId, best.id, true, false, target.va);
          return;
        }
      } catch {
        /* ignore */
      }
      toast.info(t("Symbol not found in indexed catalog"));
    },
    [artifactId, selectSymbolById, symbols, taskId],
  );

  const goBack = React.useCallback(() => {
    const stk = backStackRef.current;
    if (!artifactId || stk.length === 0) return false;
    const prev = stk[stk.length - 1];
    const cur = selectedSymRef.current;
    setBackStack(stk.slice(0, -1));
    if (cur) {
      setForwardStack((f) => [...f.slice(-39), { symId: cur.id, va: cur.va !== undefined ? fmtHex(cur.va) : undefined }]);
    }
    void selectSymbolById(artifactId, prev.symId, false, false, prev.va);
    return true;
  }, [artifactId, selectSymbolById]);

  const goForward = React.useCallback(() => {
    const stk = forwardStackRef.current;
    if (!artifactId || stk.length === 0) return false;
    const next = stk[stk.length - 1];
    const cur = selectedSymRef.current;
    setForwardStack(stk.slice(0, -1));
    if (cur) {
      setBackStack((b) => [...b.slice(-39), { symId: cur.id, va: cur.va !== undefined ? fmtHex(cur.va) : undefined }]);
    }
    void selectSymbolById(artifactId, next.symId, false, false, next.va);
    return true;
  }, [artifactId, selectSymbolById]);

  useAppNavHandler(
    NAV_PRIORITY_SUBTAB,
    React.useCallback(
      (dir) => (dir === "back" ? goBack() : goForward()),
      [goBack, goForward],
    ),
  );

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

  // Cross-tab jump support (from Exploration Graph / Topology / Findings)
  React.useEffect(() => {
    if (!initialTarget || initialTarget.nonce === lastJumpNonceRef.current) return;
    if (initialTarget.artifactId && initialTarget.artifactId !== artifactId) {
      setArtifactId(initialTarget.artifactId);
      return;
    }
    if (!artifactId) return;
    lastJumpNonceRef.current = initialTarget.nonce;
    if (initialTarget.symbolId) {
      void selectSymbolById(artifactId, initialTarget.symbolId, true, false, initialTarget.va);
    } else if (initialTarget.va || initialTarget.name) {
      void navigateToTarget({ va: initialTarget.va, name: initialTarget.name });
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

  const incomingXrefs = React.useMemo(() => {
    if (!selectedSym) return [];
    return xrefs.filter((x) =>
      selectedSym.va !== undefined ? x.to_va === selectedSym.va : x.to_symbol === selectedSym.name,
    );
  }, [selectedSym, xrefs]);

  const outgoingXrefs = React.useMemo(() => {
    if (!selectedSym) return [];
    return xrefs.filter((x) =>
      selectedSym.va !== undefined ? x.from_va === selectedSym.va : x.from_symbol === selectedSym.name,
    );
  }, [selectedSym, xrefs]);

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

  const kunaWarnings = React.useMemo(
    () => extractStringArrayAttr(selectedSym?.attrs, "kuna_warnings"),
    [selectedSym],
  );

  const pseudoSource = selectedSym?.pseudocode_source || (selectedSym?.pseudocode ? selectedSym.source : "");
  const disasmSource = selectedSym?.disasm_source || (selectedSym?.disasm ? selectedSym.source : "");

  if (artifacts.length === 0) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-sm text-muted-foreground">
        {t("No binary artifacts attached yet. Upload a target binary in the Artifacts & metadata tab.")}
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      {/* Top Reviewer Toolbar */}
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
              title={t("Back")}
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
              title={t("Forward")}
            >
              <ArrowRightIcon className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>

        {/* Center View Mode Switcher */}
        <div className="flex items-center gap-1 rounded-md border bg-background p-0.5">
          {(
            [
              { id: "split", label: t("Split"), icon: Columns2Icon },
              { id: "pseudocode", label: t("Pseudocode"), icon: Code2Icon },
              { id: "asm", label: t("ASM"), icon: BinaryIcon },
              { id: "cfg", label: t("CFG"), icon: NetworkIcon },
            ] as const
          ).map((m) => (
            <Button
              key={m.id}
              type="button"
              variant={viewMode === m.id ? "secondary" : "ghost"}
              size="sm"
              className="h-6 gap-1 px-2 text-xs"
              onClick={() => setViewMode(m.id)}
            >
              <m.icon className="h-3.5 w-3.5" />
              {m.label}
            </Button>
          ))}
        </div>

        {/* Right Utilities: Topology, Font Zoom, Refresh, Export */}
        <div className="flex items-center gap-1">
          {onOpenInTopology && artifactId && selectedSym?.va !== undefined && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1 px-2 text-xs"
              onClick={() => onOpenInTopology(artifactId, fmtHex(selectedSym.va))}
            >
              <WorkflowIcon className="h-3.5 w-3.5" />
              {t("Topology")}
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
            }}
          >
            <RefreshCwIcon className={cn("h-3.5 w-3.5", (listLoading || symLoading) && "animate-spin")} />
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="outline" size="sm" className="h-7 gap-1.5 px-2.5 text-xs" disabled={!artifactId || exporting !== null}>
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

      {/* Main Split: Function Catalog Sidebar + Read-Only Code/CFG Workspace */}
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

          {/* Right Pane: Tabs + Provenance Header + Code/CFG + Read-Only Footer Dock */}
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

            {/* v1.6.0 Function Provenance & Metadata Strip */}
            {selectedSym && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/15 px-3 py-1.5 text-[11px]">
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
                  {selectedSym.size > 0 && (
                    <span className="text-muted-foreground">{selectedSym.size} B</span>
                  )}
                  {selectedSym.section && (
                    <span className="font-mono text-muted-foreground">{selectedSym.section}</span>
                  )}
                </div>

                {/* Multi-provider provenance badges */}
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
                      Decompiling…
                    </Badge>
                  )}
                </div>
              </div>
            )}

            {/* Kuna / Decompiler Warnings Banner */}
            {kunaWarnings.length > 0 && (
              <div className="flex items-start gap-2 border-b border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-900 dark:text-amber-200">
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
            <div className="min-h-0 flex-1">
              {!selectedSym ? (
                <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
                  {symLoading ? t("Loading symbol…") : t("Select a function from the sidebar to inspect.")}
                </div>
              ) : viewMode === "cfg" ? (
                <RECFGGraph
                  code={selectedSym.disasm || ""}
                  funcName={selectedSym.renamed_to || selectedSym.name}
                  fontSize={fontSize}
                  focusVa={asmScrollVa}
                  onNavigate={(tgt) => void navigateToTarget(tgt)}
                />
              ) : viewMode === "split" ? (
                <ResizablePanelGroup orientation="horizontal" className="h-full min-h-0 min-w-0">
                  <ResizablePanel id="re-split-pseudo" defaultSize="52%" minSize="25%" className="min-h-0 min-w-0">
                    <RECodeViewer
                      code={selectedSym.pseudocode || ""}
                      language="pseudocode"
                      title={t("Pseudocode")}
                      badge={pseudoSource || undefined}
                      fontSize={fontSize}
                      symbolName={selectedSym.renamed_to || selectedSym.name}
                      symbolKinds={symbolKindsMap}
                      emptyMessage={
                        selectedSym.decompile_pending
                          ? t("Decompiling with IDA Hex-Rays…")
                          : t("No pseudocode stored for this symbol.")
                      }
                      onNavigate={(tgt) => void navigateToTarget(tgt)}
                    />
                  </ResizablePanel>
                  <ResizableHandle withHandle />
                  <ResizablePanel id="re-split-disasm" defaultSize="48%" minSize="25%" className="min-h-0 min-w-0">
                    <RECodeViewer
                      code={selectedSym.disasm || ""}
                      language="asm"
                      title={t("Disassembly")}
                      badge={disasmSource || undefined}
                      fontSize={fontSize}
                      symbolName={selectedSym.renamed_to || selectedSym.name}
                      symbolKinds={symbolKindsMap}
                      scrollToVa={asmScrollVa}
                      emptyMessage={t("No disassembly stored for this symbol.")}
                      onNavigate={(tgt) => void navigateToTarget(tgt)}
                    />
                  </ResizablePanel>
                </ResizablePanelGroup>
              ) : viewMode === "pseudocode" ? (
                <RECodeViewer
                  code={selectedSym.pseudocode || ""}
                  language="pseudocode"
                  title={t("Pseudocode")}
                  badge={pseudoSource || undefined}
                  fontSize={fontSize}
                  symbolName={selectedSym.renamed_to || selectedSym.name}
                  symbolKinds={symbolKindsMap}
                  emptyMessage={
                    selectedSym.decompile_pending
                      ? t("Decompiling with IDA Hex-Rays…")
                      : t("No pseudocode stored for this symbol.")
                  }
                  onNavigate={(tgt) => void navigateToTarget(tgt)}
                />
              ) : (
                <RECodeViewer
                  code={selectedSym.disasm || ""}
                  language="asm"
                  title={t("Disassembly")}
                  badge={disasmSource || undefined}
                  fontSize={fontSize}
                  symbolName={selectedSym.renamed_to || selectedSym.name}
                  symbolKinds={symbolKindsMap}
                  scrollToVa={asmScrollVa}
                  emptyMessage={t("No disassembly stored for this symbol.")}
                  onNavigate={(tgt) => void navigateToTarget(tgt)}
                />
              )}
            </div>

            {/* Read-Only Footer Dock: Xrefs | Annotations | IDB Audit Log */}
            <div className="shrink-0 border-t bg-muted/20">
              <div className="flex h-8 items-center justify-between px-3 text-xs">
                <div className="flex items-center gap-1">
                  {(
                    [
                      { id: "xrefs", label: `${t("Xrefs")} (${xrefs.length})` },
                      { id: "notes", label: `${t("Annotations")} (${annotations.length})` },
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
                  onClick={() => setBottomDock((cur) => (cur ? null : "xrefs"))}
                  className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                >
                  {bottomDock ? <ChevronDownIcon className="h-3.5 w-3.5" /> : <ChevronUpIcon className="h-3.5 w-3.5" />}
                  {bottomDock ? t("Collapse") : t("Inspect")}
                </button>
              </div>

              {bottomDock && (
                <div className="max-h-56 overflow-auto border-t bg-background p-3 text-xs">
                  {bottomDock === "xrefs" && (
                    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                      <div>
                        <div className="mb-1.5 text-[11px] font-semibold text-muted-foreground">
                          {t("Upstream callers ({count})", { count: incomingXrefs.length })}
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
                    <div className="space-y-2">
                      {sortedAnnotations.length === 0 ? (
                        <div className="text-[11px] text-muted-foreground">{t("No annotations recorded yet.")}</div>
                      ) : (
                        sortedAnnotations.map((ann) => {
                          const tone = ANNOTATION_TONES[ann.status] ?? "slate";
                          return (
                            <div key={ann.id} className="rounded-md border p-2">
                              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-1.5">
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
                                    <span className="rounded bg-muted px-1 text-[10px] text-muted-foreground">{ann.label}</span>
                                  )}
                                </div>
                                <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
                                  {ann.evidence_ref && <span className="font-mono">{ann.evidence_ref}</span>}
                                  <span>{ann.author}</span>
                                </div>
                              </div>
                              <p className="whitespace-pre-wrap text-[11.5px] text-foreground/90">{ann.comment}</p>
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}

                  {bottomDock === "edits" && (
                    <div className="space-y-1.5">
                      {idbOps.length === 0 ? (
                        <div className="text-[11px] text-muted-foreground">{t("No IDB mutations recorded for this artifact.")}</div>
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
    </div>
  );
}
