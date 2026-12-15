"use client";

import * as React from "react";
import {
  ArrowRightIcon,
  BinaryIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  Code2Icon,
  CopyIcon,
  FileUpIcon,
  HistoryIcon,
  Loader2Icon,
  PlayIcon,
  SearchIcon,
  UploadIcon,
  WorkflowIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { NAV_PRIORITY_SUBTAB, useAppNavHandler } from "@/lib/app-nav-history";
import { type Tone, toneClasses, toneDot } from "@/lib/status";
import type { REAnalysisRecord, REArtifact, REByteSliceView, REProviderDiagnostic, REStringMatch } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

function fmtHex(v?: number): string {
  if (v === undefined || v === null) return "—";
  return `0x${v.toString(16)}`;
}

function fmtBytes(value?: number | null): string {
  if (!value || !Number.isFinite(value) || value <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const idx = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${idx === 0 ? value : (value / 1024 ** idx).toFixed(2)} ${units[idx]}`;
}

function fmtShortTime(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function TonePill({ tone, label }: { tone: Tone; label: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        toneClasses[tone],
      )}
    >
      <span className={cn("size-1.5 rounded-full", toneDot[tone])} />
      {label}
    </span>
  );
}

function mitigationTone(val?: string): Tone {
  const v = (val ?? "").toLowerCase();
  if (v === "enabled" || v === "full" || v === "detected" || v === "present") return "green";
  if (v === "partial") return "amber";
  if (v === "disabled" || v === "none") return "red";
  return "slate";
}

function permTone(perm?: string): Tone {
  if (!perm) return "neutral";
  if (perm.includes("w") && perm.includes("x")) return "red";
  if (perm.includes("x")) return "blue";
  if (perm.includes("w")) return "amber";
  return "slate";
}

function providerTone(provider: string): Tone {
  const p = provider.toLowerCase();
  if (p === "ida") return "green";
  if (p === "die") return "violet";
  if (p.includes("objdump") || p === "rizin" || p === "ghidra") return "blue";
  return "slate";
}

function PropertyRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start justify-between gap-4 border-b border-border/50 py-2 text-xs last:border-b-0">
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <div className="min-w-0 text-right font-medium text-foreground">{children}</div>
    </div>
  );
}

// Extract deduplicated DIE toolchain/packer detections from the latest `die` analysis record
function extractDieDetections(records: REAnalysisRecord[]): { type: string; label: string }[] {
  const latestDie = records.find((r) => r.provider.toLowerCase() === "die" && r.summary);
  if (!latestDie?.summary) return [];
  const results = latestDie.summary.results as { detects?: Array<{ values?: Array<Record<string, unknown>> }> } | undefined;
  const detects = results?.detects;
  if (!Array.isArray(detects)) return [];
  const out: { type: string; label: string }[] = [];
  const seen = new Set<string>();
  for (const det of detects) {
    for (const v of det.values ?? []) {
      const typ = typeof v.type === "string" ? v.type : "";
      const str = typeof v.string === "string" ? v.string : typeof v.name === "string" ? v.name : "";
      if (!str) continue;
      const key = `${typ}|${str}`.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ type: typ, label: str });
      if (out.length >= 12) return out;
    }
  }
  return out;
}

// Extract concise human-readable highlight + optional target VA from an REAnalysisRecord.summary
function summarizeRecord(rec: REAnalysisRecord): { text: string; jumpVa?: string } {
  const s = rec.summary;
  if (!s) return { text: rec.provider_version || t("Completed") };

  const p = rec.provider.toLowerCase();
  if (p === "ida") {
    const parts: string[] = [];
    if (typeof s.mode === "string") parts.push(s.mode === "whole_binary_i64" ? "whole-binary .i64" : s.mode);
    if (typeof s.symbols_imported === "number" && s.symbols_imported > 0) {
      parts.push(`${s.symbols_imported.toLocaleString()} syms`);
    } else if (typeof s.functions_exported === "number" && s.functions_exported > 0) {
      parts.push(`${s.functions_exported.toLocaleString()} funcs`);
    }
    if (typeof s.xrefs_imported === "number" && s.xrefs_imported > 0) {
      parts.push(`${s.xrefs_imported.toLocaleString()} xrefs`);
    }
    if (typeof s.elapsed_sec === "number") parts.push(`${s.elapsed_sec.toFixed(1)}s`);
    const targetVa =
      typeof s.target_addresses === "string" ? s.target_addresses.split(/[,\s]+/).find((x) => /^0x[0-9a-f]+$/i.test(x)) : undefined;
    if (targetVa) parts.unshift(targetVa);
    return { text: parts.join(" · ") || "IDA static pass", jumpVa: targetVa };
  }

  if (p === "die") {
    const dets = extractDieDetections([rec]);
    if (dets.length > 0) {
      return { text: dets.slice(0, 3).map((d) => d.label).join(" · ") };
    }
    return { text: "Detect It Easy signature scan" };
  }

  if (p.includes("objdump")) {
    const start = typeof s.start_address === "string" ? s.start_address : "";
    const stop = typeof s.stop_address === "string" ? s.stop_address : "";
    const targets = typeof s.target_addresses === "string" ? s.target_addresses : "";
    const slices = typeof s.slices === "number" ? s.slices : 0;
    if (start && stop) {
      return { text: `Slice ${start} .. ${stop}`, jumpVa: start };
    }
    if (targets) {
      const firstVa = targets.split(/[,\s]+/).find((x) => /^0x[0-9a-f]+$/i.test(x));
      const shortList = targets.length > 56 ? `${targets.slice(0, 56)}…` : targets;
      return { text: `${slices > 0 ? `${slices} slices: ` : ""}${shortList}`, jumpVa: firstVa };
    }
    return { text: "Intel disassembly slice" };
  }

  if (typeof s.decompiled_cs_files === "number") {
    return { text: `${s.decompiled_cs_files} decompiled C# files` };
  }
  return { text: rec.provider_version || t("Completed") };
}

function renderColoredHexdump(hexdump: string): React.ReactNode {
  const lines = hexdump.replace(/\r\n/g, "\n").split("\n");
  return lines.map((line, i) => {
    // Standard hexdump line: `00000000  7f 45 4c 46 02 01 01 00  ...  |.ELF....|`
    const m = line.match(/^([0-9a-fA-Fx]+)\s+((?:[0-9a-fA-F]{2}\s+)+)(.*)$/);
    if (!m) {
      return (
        <div key={i} className="whitespace-pre text-[#6e7781] dark:text-[#8b949e]">
          {line || "\u00A0"}
        </div>
      );
    }
    const [, offset, hexPart, asciiPart] = m;
    const hexTokens = hexPart.split(/(\s+)/);
    return (
      <div key={i} className="flex whitespace-pre hover:bg-[#f0f4f9] dark:hover:bg-[#232730]">
        <span className="mr-4 text-[#6e7781] select-none dark:text-[#7d8590]">{offset}</span>
        <span className="mr-2">
          {hexTokens.map((tok, idx) =>
            tok === "00" ? (
              <span key={idx} className="text-[#94a3b8] dark:text-[#4b5563]">
                {tok}
              </span>
            ) : (
              <span key={idx} className="text-[#1f2328] dark:text-[#e6edf3]">
                {tok}
              </span>
            ),
          )}
        </span>
        <span className="text-[#0550ae] dark:text-[#79c0ff]">{asciiPart}</span>
      </div>
    );
  });
}

const ANALYZER_CATALOG = [
  { id: "ida", label: "IDA Pro + Hex-Rays" },
  { id: "die", label: "DIE Scanner" },
  { id: "llvm-objdump", label: "LLVM Objdump" },
  { id: "rizin", label: "Rizin Static" },
  { id: "jadx", label: "JADX (APK/DEX)" },
  { id: "dnspy", label: "dnSpy (.NET)" },
  { id: "upx", label: "UPX Unpacker" },
  { id: "ghidra", label: "Ghidra (ROM/Exotic)" },
] as const;

export function REArtifactsTab({
  taskId,
  onJumpToCode,
  onJumpToTopology,
}: {
  taskId: string;
  onJumpToCode?: (artifactId: number, target: { va?: string; name?: string }) => void;
  onJumpToTopology?: (artifactId: number, va: string) => void;
}) {
  const [artifacts, setArtifacts] = React.useState<REArtifact[]>([]);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [subTab, setSubTab] = React.useState("metadata");
  const artViewRef = React.useRef<{ selectedId: number | null; subTab: string }>({ selectedId: null, subTab: "metadata" });
  artViewRef.current = { selectedId, subTab };
  const artBackRef = React.useRef<{ selectedId: number | null; subTab: string }[]>([]);
  const artForwardRef = React.useRef<{ selectedId: number | null; subTab: string }[]>([]);

  const selectArtView = React.useCallback((nextId: number | null, nextSub: string) => {
    const cur = artViewRef.current;
    if (cur.selectedId !== null && (cur.selectedId !== nextId || cur.subTab !== nextSub)) {
      artBackRef.current = [...artBackRef.current.slice(-29), { ...cur }];
      artForwardRef.current = [];
    }
    if (nextId !== cur.selectedId) setSelectedId(nextId);
    if (nextSub !== cur.subTab) setSubTab(nextSub);
  }, []);

  useAppNavHandler(NAV_PRIORITY_SUBTAB, (dir) => {
    if (dir === "back") {
      if (artBackRef.current.length === 0) return false;
      const prev = artBackRef.current[artBackRef.current.length - 1];
      artBackRef.current = artBackRef.current.slice(0, -1);
      artForwardRef.current = [...artForwardRef.current.slice(-29), { ...artViewRef.current }];
      setSelectedId(prev.selectedId);
      setSubTab(prev.subTab);
      return true;
    }
    if (artForwardRef.current.length === 0) return false;
    const next = artForwardRef.current[artForwardRef.current.length - 1];
    artForwardRef.current = artForwardRef.current.slice(0, -1);
    artBackRef.current = [...artBackRef.current.slice(-29), { ...artViewRef.current }];
    setSelectedId(next.selectedId);
    setSubTab(next.subTab);
    return true;
  });
  const [records, setRecords] = React.useState<REAnalysisRecord[]>([]);
  const [logProviderFilter, setLogProviderFilter] = React.useState<string>("all");
  const [providers, setProviders] = React.useState<REProviderDiagnostic[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [uploading, setUploading] = React.useState(false);
  const [selectedProvider, setSelectedProvider] = React.useState("ida");
  const [runningProvider, setRunningProvider] = React.useState(false);
  const [copiedSha, setCopiedSha] = React.useState(false);
  const [showAllLibs, setShowAllLibs] = React.useState(false);

  // Strings state
  const [strInput, setStrInput] = React.useState("");
  const [strQuery, setStrQuery] = React.useState("");
  const [strRegex, setStrRegex] = React.useState(false);
  const [strings, setStrings] = React.useState<REStringMatch[]>([]);
  const [stringsTruncated, setStringsTruncated] = React.useState(false);
  const [stringsLoading, setStringsLoading] = React.useState(false);

  // Hex / Byte slice state
  const [addrKind, setAddrKind] = React.useState<"va" | "rva" | "file_offset">("file_offset");
  const [addrInput, setAddrInput] = React.useState("0x0");
  const [byteLen, setByteLen] = React.useState(256);
  const [byteView, setByteView] = React.useState<REByteSliceView | null>(null);
  const [copiedHex, setCopiedHex] = React.useState(false);

  const fileRef = React.useRef<HTMLInputElement>(null);
  const importRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    const tmr = setTimeout(() => setStrQuery(strInput), 260);
    return () => clearTimeout(tmr);
  }, [strInput]);

  const filesSeq = React.useRef(0);
  const bytesSeq = React.useRef(0);
  const stringsKey = React.useRef("");
  const load = React.useCallback(() => {
    const seq = ++filesSeq.current;
    setLoading(true);
    api
      .reTaskArtifacts(taskId)
      .then((arts) => {
        if (seq !== filesSeq.current) return;
        setArtifacts(arts);
        const prim = arts.find((a) => a.role === "primary") ?? arts[0];
        setSelectedId((cur) => (arts.some((a) => a.id === cur) ? cur : prim?.id ?? null));
      })
      .catch((error) => {
        if (seq === filesSeq.current) toast.error(error.message);
      })
      .finally(() => {
        if (seq === filesSeq.current) setLoading(false);
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Provider diagnostics should never block selection of the first artifact.
    api.reProviders().then(setProviders).catch((error) => toast.error(error.message));
  }, [load]);

  React.useEffect(() => {
    bytesSeq.current++;
    stringsKey.current = "";
    setRecords([]);
    setByteView(null);
    setStrings([]);
    setStringsTruncated(false);
    if (!selectedId) return;
    setLogProviderFilter("all");
    setShowAllLibs(false);
    let alive = true;
    api.reArtifactDetail(taskId, selectedId).then((res) => {
      if (alive) setRecords(res.analysis_records);
    }).catch(() => {});
    return () => {
      alive = false;
    };
  }, [selectedId, taskId]);

  React.useEffect(() => {
    if (subTab !== "bytes" || !selectedId || byteView) return;
    const seq = ++bytesSeq.current;
    api
      .reReadBytes(taskId, selectedId, "file_offset", "0x0", 256)
      .then((v) => {
        if (seq !== bytesSeq.current) return;
        setByteView(v);
        setAddrKind("file_offset");
        setAddrInput("0x0");
        setByteLen(256);
      })
      .catch(() => {
        if (seq === bytesSeq.current) setByteView(null);
      });
  }, [selectedId, taskId, subTab, byteView]);

  React.useEffect(() => {
    if (subTab !== "strings" || !selectedId) return;
    const key = JSON.stringify([selectedId, strQuery, strRegex]);
    if (key === stringsKey.current) return;
    stringsKey.current = "";
    let alive = true;
    setStringsLoading(true);
    api
      .reSearchStrings(taskId, selectedId, { q: strQuery, regex: strRegex, utf16le: true, limit: 200 })
      .then((res) => {
        if (!alive) return;
        stringsKey.current = key;
        setStrings(res.strings);
        setStringsTruncated(res.truncated);
      })
      .catch(() => {
        if (alive) setStrings([]);
      })
      .finally(() => {
        if (alive) setStringsLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [selectedId, strQuery, strRegex, taskId, subTab]);

  async function onUploadFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    setUploading(true);
    try {
      let lastId: number | null = null;
      for (const file of Array.from(files)) {
        const saved = await api.reUploadArtifact(file, { taskId, role: "primary" });
        lastId = saved.id;
      }
      toast.success(t("Artifact uploaded in read-only static mode"));
      load();
      if (lastId) setSelectedId(lastId);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  async function onImportJSON(files: FileList | null) {
    if (!files || files.length === 0 || !selectedId) return;
    try {
      const raw = await files[0].text();
      const rec = await api.reImportAnalysis(taskId, selectedId, raw);
      toast.success(t("Static analysis imported ({provider})", { provider: rec.provider }));
      const detail = await api.reArtifactDetail(taskId, selectedId);
      setRecords(detail.analysis_records);
    } catch (e) {
      toast.error(t("Import failed: {error}", { error: (e as Error).message }));
    } finally {
      if (importRef.current) importRef.current.value = "";
    }
  }

  async function onRunStaticProvider() {
    if (!selectedId || !selectedProvider) return;
    setRunningProvider(true);
    try {
      const res = await api.reRunStaticProvider(taskId, selectedId, { provider: selectedProvider });
      toast.success(
        t("Static analyzer finished ({provider}): {symbols} symbols", {
          provider: res.analysis_record.provider,
          symbols: res.symbols_imported,
        }),
      );
      const detail = await api.reArtifactDetail(taskId, selectedId);
      setRecords(detail.analysis_records);
    } catch (e) {
      toast.error(t("Static analyzer failed: {error}", { error: (e as Error).message }));
    } finally {
      setRunningProvider(false);
    }
  }

  async function readBytesAt(
    kind: "va" | "rva" | "file_offset",
    address: string,
    switchTab = false,
    lenOverride?: number,
  ) {
    if (!selectedId) return;
    const seq = ++bytesSeq.current;
    const targetLen = lenOverride ?? byteLen;
    try {
      const res = await api.reReadBytes(taskId, selectedId, kind, address || "0x0", targetLen);
      if (seq !== bytesSeq.current) return;
      setAddrKind(kind);
      setAddrInput(address);
      setByteView(res);
      if (switchTab) selectArtView(selectedId, "bytes");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function stepBytes(delta: number) {
    const base = Number.parseInt(addrInput.replace(/^0x/i, ""), 16);
    const cur = Number.isNaN(base) ? 0 : base;
    const next = Math.max(0, cur + delta);
    void readBytesAt(addrKind, `0x${next.toString(16)}`);
  }

  const active = artifacts.find((a) => a.id === selectedId) ?? null;

  // Group analysis passes by provider so 83 passes collapse into a clean 3-row summary card!
  const groupedPasses = React.useMemo(() => {
    const map = new Map<
      string,
      { provider: string; count: number; latest: REAnalysisRecord; highlight: string; jumpVa?: string }
    >();
    for (const rec of records) {
      const key = rec.provider.toLowerCase();
      const cur = map.get(key);
      if (!cur) {
        const s = summarizeRecord(rec);
        map.set(key, {
          provider: rec.provider,
          count: 1,
          latest: rec,
          highlight: s.text,
          jumpVa: s.jumpVa,
        });
      } else {
        cur.count += 1;
        // Prefer the IDA whole_binary record's highlight if a newer small hydrate ran
        if (key === "ida" && cur.latest.summary?.mode !== "whole_binary_i64" && rec.summary?.mode === "whole_binary_i64") {
          const s = summarizeRecord(rec);
          cur.highlight = s.text;
        }
      }
    }
    return Array.from(map.values()).sort((a, b) => {
      const prio = (p: string) => (p === "ida" ? 0 : p === "die" ? 1 : 2);
      const dp = prio(a.provider.toLowerCase()) - prio(b.provider.toLowerCase());
      return dp !== 0 ? dp : b.count - a.count;
    });
  }, [records]);

  const dieDetections = React.useMemo(() => extractDieDetections(records), [records]);

  const filteredLogRecords = React.useMemo(() => {
    if (logProviderFilter === "all") return records;
    return records.filter((r) => r.provider.toLowerCase() === logProviderFilter);
  }, [records, logProviderFilter]);

  const providerHealthMap = React.useMemo(() => {
    const m = new Map<string, string>();
    for (const p of providers) m.set(p.id.toLowerCase(), p.status);
    if (m.has("llvm-binutils")) m.set("llvm-objdump", m.get("llvm-binutils")!);
    if (m.has("ilspy")) m.set("dnspy", m.get("ilspy")!);
    return m;
  }, [providers]);

  const healthyProviders = React.useMemo(
    () => providers.filter((p) => p.status === "healthy"),
    [providers],
  );

  const libs = active?.metadata.libraries ?? [];
  const visibleLibs = showAllLibs ? libs : libs.slice(0, 14);

  return (
    <Card className="overflow-hidden py-0">
      {/* Toolbar (Matches BroadcastTab / AssetsTab) */}
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5">
        {artifacts.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1.5">
            {artifacts.map((art) => {
              const isSelected = art.id === selectedId;
              return (
                <button
                  key={art.id}
                  type="button"
                  onClick={() => selectArtView(art.id, subTab)}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors",
                    isSelected
                      ? toneClasses.blue
                      : "border-transparent bg-muted/50 text-muted-foreground hover:bg-accent hover:text-foreground",
                  )}
                >
                  <BinaryIcon className="size-3.5" />
                  <span className="max-w-44 truncate">{art.filename || `artifact-${art.id}`}</span>
                  <span className="font-mono text-[10px] uppercase opacity-75">{art.format}</span>
                </button>
              );
            })}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">{t("No binary artifacts attached")}</span>
        )}

        <div className="ml-auto flex flex-wrap items-center gap-2">
          <input
            ref={fileRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => void onUploadFiles(e.target.files)}
          />
          <Button size="sm" variant="outline" className="h-8" disabled={uploading} onClick={() => fileRef.current?.click()}>
            {uploading ? <Loader2Icon className="animate-spin" /> : <UploadIcon />}
            {t("Upload artifact")}
          </Button>

          {active && (
            <>
              <input
                ref={importRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => void onImportJSON(e.target.files)}
              />
              <Button size="sm" variant="outline" className="h-8" onClick={() => importRef.current?.click()}>
                <FileUpIcon />
                {t("Import JSON")}
              </Button>

              <Select value={selectedProvider} onValueChange={setSelectedProvider}>
                <SelectTrigger size="sm" className="h-8 w-44">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ANALYZER_CATALOG.map((item) => {
                    const st = providerHealthMap.get(item.id);
                    const ok = st === "healthy";
                    return (
                      <SelectItem key={item.id} value={item.id}>
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className={cn(
                              "size-1.5 rounded-full",
                              st ? (ok ? "bg-emerald-500" : "bg-muted-foreground/40") : "bg-muted-foreground/40",
                            )}
                          />
                          <span>{item.label}</span>
                        </span>
                      </SelectItem>
                    );
                  })}
                </SelectContent>
              </Select>
              <Button size="sm" className="h-8" disabled={runningProvider} onClick={() => void onRunStaticProvider()}>
                {runningProvider ? <Loader2Icon className="animate-spin" /> : <PlayIcon />}
                {t("Run analyzer")}
              </Button>
            </>
          )}
        </div>
      </div>

      {loading && artifacts.length === 0 ? (
        <CardContent className="flex flex-col gap-3 p-4">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </CardContent>
      ) : !active ? (
        <CardContent className="py-12 text-center text-sm text-muted-foreground">
          {t("No artifacts attached yet. Upload a binary, library, package, or firmware image to inspect statically.")}
        </CardContent>
      ) : (
        <Tabs value={subTab} onValueChange={(next) => selectArtView(selectedId, next)} className="flex flex-col gap-0">
          <div className="border-b px-4 pt-2">
            <TabsList variant="line">
              <TabsTrigger value="metadata">{t("Metadata & hardening")}</TabsTrigger>
              <TabsTrigger value="sections">
                {t("Sections")}
                {active.metadata.sections?.length ? (
                  <span className="ml-1.5 font-mono text-xs text-muted-foreground">
                    ({active.metadata.sections.length})
                  </span>
                ) : null}
              </TabsTrigger>
              <TabsTrigger value="strings">
                {t("Strings")}
                {strings.length > 0 && (
                  <span className="ml-1.5 font-mono text-xs text-muted-foreground">
                    ({strings.length}
                    {stringsTruncated ? "+" : ""})
                  </span>
                )}
              </TabsTrigger>
              <TabsTrigger value="bytes">{t("Byte viewer")}</TabsTrigger>
              <TabsTrigger value="history">
                <HistoryIcon className="size-3.5" />
                {t("Analysis log")}
                {records.length > 0 && (
                  <span className="ml-1.5 font-mono text-xs text-muted-foreground">({records.length})</span>
                )}
              </TabsTrigger>
            </TabsList>
          </div>

          {/* 1. Metadata, Hardening, Toolchain & Compact Grouped Analysis Summary */}
          <TabsContent value="metadata" className="mt-0 p-4">
            <div className="grid gap-6 lg:grid-cols-12">
              <div className="flex flex-col gap-4 lg:col-span-7">
                <div>
                  <h4 className="mb-2 text-xs font-medium text-muted-foreground">{t("Binary identity & coordinates")}</h4>
                  <div className="rounded-lg border px-3.5 py-1">
                    <PropertyRow label={t("Filename")}>
                      <span className="font-mono">{active.filename}</span>
                    </PropertyRow>
                    <PropertyRow label={t("Format & architecture")}>
                      <div className="flex items-center justify-end gap-1.5">
                        <Badge variant="secondary" className="uppercase">
                          {active.format}
                        </Badge>
                        {active.arch && (
                          <Badge variant="outline" className="font-mono">
                            {active.arch}
                            {active.bits ? ` (${active.bits}-bit)` : ""}
                          </Badge>
                        )}
                        {active.role && <Badge variant="outline">{active.role}</Badge>}
                      </div>
                    </PropertyRow>
                    <PropertyRow label={t("File size")}>
                      <span className="font-mono tabular-nums">
                        {fmtBytes(active.size)} ({active.size.toLocaleString()} B)
                      </span>
                    </PropertyRow>
                    <PropertyRow label="SHA-256">
                      <button
                        type="button"
                        onClick={() => {
                          void copyText(active.sha256).then((ok) => {
                            if (ok) {
                              setCopiedSha(true);
                              setTimeout(() => setCopiedSha(false), 1500);
                            }
                          });
                        }}
                        className="inline-flex items-center gap-1.5 font-mono text-xs break-all hover:text-primary"
                        title={t("Click to copy SHA-256")}
                      >
                        <span>{active.sha256}</span>
                        {copiedSha ? (
                          <CheckIcon className="size-3.5 shrink-0 text-emerald-500" />
                        ) : (
                          <CopyIcon className="size-3.5 shrink-0 text-muted-foreground" />
                        )}
                      </button>
                    </PropertyRow>
                    {active.hashes.build_id && (
                      <PropertyRow label="Build ID">
                        <span className="font-mono">{active.hashes.build_id}</span>
                      </PropertyRow>
                    )}
                    {active.hashes.imphash && (
                      <PropertyRow label="ImpHash">
                        <span className="font-mono">{active.hashes.imphash}</span>
                      </PropertyRow>
                    )}
                    <PropertyRow label={t("Image base")}>
                      <span className="font-mono">{fmtHex(active.metadata.image_base)}</span>
                    </PropertyRow>
                    <PropertyRow label={t("Entry point")}>
                      <button
                        type="button"
                        onClick={() =>
                          active.metadata.entry_point_offset !== undefined &&
                          void readBytesAt("file_offset", fmtHex(active.metadata.entry_point_offset), true)
                        }
                        className="font-mono hover:text-primary hover:underline"
                      >
                        VA {fmtHex(active.metadata.entry_point_va)} · RVA {fmtHex(active.metadata.entry_point_rva)} · Off{" "}
                        {fmtHex(active.metadata.entry_point_offset)}
                      </button>
                    </PropertyRow>
                    <PropertyRow label={t("Overall entropy")}>
                      <div className="flex items-center justify-end gap-2.5">
                        <Progress value={Math.min(100, Math.round((active.metadata.entropy / 8) * 100))} className="w-24" />
                        <span className="font-mono tabular-nums">{active.metadata.entropy.toFixed(2)} / 8.00</span>
                      </div>
                    </PropertyRow>
                  </div>
                </div>

                {active.metadata.hardening && (
                  <div>
                    <h4 className="mb-2 text-xs font-medium text-muted-foreground">{t("Security mitigations & symbols")}</h4>
                    <div className="flex flex-wrap gap-1.5">
                      <TonePill
                        tone={mitigationTone(active.metadata.hardening.pie_or_aslr)}
                        label={`PIE / ASLR: ${active.metadata.hardening.pie_or_aslr}`}
                      />
                      <TonePill
                        tone={mitigationTone(active.metadata.hardening.nx_or_dep)}
                        label={`NX / DEP: ${active.metadata.hardening.nx_or_dep}`}
                      />
                      {active.metadata.hardening.relro && active.metadata.hardening.relro !== "n/a" && (
                        <TonePill
                          tone={mitigationTone(active.metadata.hardening.relro)}
                          label={`RELRO: ${active.metadata.hardening.relro}`}
                        />
                      )}
                      <TonePill
                        tone={mitigationTone(active.metadata.hardening.stack_canary)}
                        label={`Canary: ${active.metadata.hardening.stack_canary}`}
                      />
                      <TonePill
                        tone={active.metadata.hardening.stripped ? "amber" : "green"}
                        label={active.metadata.hardening.stripped ? t("Stripped") : t("Symbols intact")}
                      />
                      <TonePill
                        tone={mitigationTone(active.metadata.hardening.code_signed)}
                        label={`Signed: ${active.metadata.hardening.code_signed}`}
                      />
                    </div>
                  </div>
                )}

                {(active.metadata.embedded_runtimes?.length || libs.length > 0) ? (
                  <div>
                    <div className="mb-2 flex items-center justify-between">
                      <h4 className="text-xs font-medium text-muted-foreground">
                        {t("Embedded runtimes & linked libraries")}
                        {libs.length > 0 && <span className="ml-1 font-mono">({libs.length})</span>}
                      </h4>
                      {libs.length > 14 && (
                        <button
                          type="button"
                          onClick={() => setShowAllLibs((v) => !v)}
                          className="text-xs text-primary hover:underline"
                        >
                          {showAllLibs ? t("Show less") : t("Show all ({count})", { count: libs.length })}
                        </button>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(active.metadata.embedded_runtimes ?? []).map((rt) => (
                        <TonePill key={rt} tone="violet" label={rt} />
                      ))}
                      {visibleLibs.map((lib) => (
                        <Badge key={lib} variant="outline" className="font-mono text-xs font-normal">
                          {lib}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>

              {/* Right Column: Balanced Grouped Summary (No 83-row vertical overflow!) */}
              <div className="flex flex-col gap-4 lg:col-span-5">
                <div>
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <h4 className="text-xs font-medium text-muted-foreground">
                      {t("Static analysis summary")}
                      {records.length > 0 && (
                        <span className="ml-1 font-mono">({records.length} {t("passes")})</span>
                      )}
                    </h4>
                    {records.length > 0 && (
                      <button
                        type="button"
                        onClick={() => selectArtView(selectedId, "history")}
                        className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                      >
                        {t("View full log")}
                        <ArrowRightIcon className="size-3" />
                      </button>
                    )}
                  </div>

                  {groupedPasses.length > 0 ? (
                    <div className="divide-y rounded-lg border">
                      {groupedPasses.map((g) => (
                        <div key={g.provider} className="flex flex-col gap-1 px-3 py-2.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <TonePill tone={providerTone(g.provider)} label={g.provider} />
                              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                                {g.count} {g.count === 1 ? t("run") : t("runs")}
                              </span>
                            </div>
                            <span className="text-[11px] text-muted-foreground tabular-nums">
                              {fmtShortTime(g.latest.created_at)}
                            </span>
                          </div>
                          <div className="truncate font-mono text-[11px] text-muted-foreground" title={g.highlight}>
                            {g.highlight}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="rounded-lg border px-3.5 py-5 text-center text-xs text-muted-foreground">
                      {t("No static analyzer passes recorded yet. Pick a provider above and click Run analyzer.")}
                    </div>
                  )}
                </div>

                {dieDetections.length > 0 && (
                  <div>
                    <h4 className="mb-2 text-xs font-medium text-muted-foreground">
                      {t("Toolchain & signature detections (DIE)")}
                    </h4>
                    <div className="flex flex-wrap gap-1.5 rounded-lg border p-3">
                      {dieDetections.map((d, idx) => (
                        <Badge key={`${d.label}-${idx}`} variant="secondary" className="font-mono text-[11px] font-normal">
                          {d.type ? <span className="mr-1 text-muted-foreground">{d.type}:</span> : null}
                          {d.label}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                {providers.length > 0 && (
                  <div>
                    <h4 className="mb-2 text-xs font-medium text-muted-foreground">
                      {t("Host static engines")} ({healthyProviders.length}/{providers.length} {t("ready")})
                    </h4>
                    <div className="grid grid-cols-2 gap-1.5 rounded-lg border p-2.5">
                      {providers.map((p) => {
                        const ok = p.status === "healthy";
                        return (
                          <div
                            key={p.id}
                            className="flex items-center justify-between gap-2 rounded-md bg-muted/35 px-2.5 py-1.5 text-xs"
                            title={[p.binary_path, p.remediation, p.license_notice || p.name].filter(Boolean).join("\n")}
                          >
                            <span className="inline-flex min-w-0 items-center gap-1.5">
                              <span
                                className={cn(
                                  "size-1.5 shrink-0 rounded-full",
                                  ok ? "bg-emerald-500" : "bg-muted-foreground/40",
                                )}
                              />
                              <span className={cn("truncate font-mono text-[11px]", !ok && "text-muted-foreground")}>
                                {p.id} {p.version}
                              </span>
                            </span>
                            <span
                              className={cn(
                                "shrink-0 text-[10px]",
                                ok ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground/70",
                              )}
                            >
                              {ok ? t("ready") : t("n/a")}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </TabsContent>

          {/* 2. Sections Table (Native ARTEX Table) */}
          <TabsContent value="sections" className="mt-0">
            {active.metadata.sections && active.metadata.sections.length > 0 ? (
              <div className="max-h-[62vh] overflow-auto">
                <Table>
                  <TableHeader className="sticky top-0 z-10 bg-card">
                    <TableRow>
                      <TableHead className="pl-4">{t("Section")}</TableHead>
                      <TableHead>{t("Permissions")}</TableHead>
                      <TableHead>VA</TableHead>
                      <TableHead>RVA</TableHead>
                      <TableHead>{t("File offset")}</TableHead>
                      <TableHead>{t("Raw / Virtual size")}</TableHead>
                      <TableHead>{t("Entropy")}</TableHead>
                      <TableHead className="pr-4 text-right">{t("Inspect")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {active.metadata.sections.map((s, idx) => (
                      <TableRow key={`${s.name}-${idx}`}>
                        <TableCell className="pl-4 font-mono text-xs font-semibold">{s.name || "(unnamed)"}</TableCell>
                        <TableCell>
                          <span
                            className={cn(
                              "inline-block rounded border px-1.5 py-0.5 font-mono text-[11px]",
                              toneClasses[permTone(s.permissions)],
                            )}
                          >
                            {s.permissions || "—"}
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{fmtHex(s.va)}</TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">{fmtHex(s.rva)}</TableCell>
                        <TableCell className="font-mono text-xs">{fmtHex(s.file_offset)}</TableCell>
                        <TableCell className="font-mono text-xs tabular-nums">
                          {fmtBytes(s.raw_size)} / {fmtBytes(s.virtual_size)}
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={Math.min(100, Math.round((s.entropy / 8) * 100))} className="w-16" />
                            <span className="font-mono text-xs tabular-nums">{s.entropy.toFixed(2)}</span>
                          </div>
                        </TableCell>
                        <TableCell className="pr-4 text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-7 px-2 text-xs"
                            onClick={() => void readBytesAt("file_offset", fmtHex(s.file_offset), true)}
                          >
                            {t("Hex")}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            ) : (
              <p className="py-10 text-center text-sm text-muted-foreground">
                {t("No structured section headers in this artifact.")}
              </p>
            )}
          </TabsContent>

          {/* 3. Strings Inspector (Search + Regex + Copy + Hex/Topology Jump) */}
          <TabsContent value="strings" className="mt-0">
            <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5">
              <div className="relative w-full sm:w-80">
                <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={strInput}
                  onChange={(e) => setStrInput(e.target.value)}
                  placeholder={t("Filter ASCII / UTF-16LE strings…")}
                  className="h-8 pl-8 pr-7"
                />
                {strInput && (
                  <button
                    type="button"
                    onClick={() => setStrInput("")}
                    className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    <XIcon className="size-3.5" />
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={() => setStrRegex((v) => !v)}
                aria-pressed={strRegex}
                className={cn(
                  "rounded-md border px-2 py-1 font-mono text-xs font-medium transition-colors",
                  strRegex ? toneClasses.blue : "border-border text-muted-foreground hover:bg-accent",
                )}
                title={t("Toggle regular expression matching")}
              >
                .* Regex
              </button>
              {stringsLoading && <Loader2Icon className="size-4 animate-spin text-muted-foreground" />}
              {stringsTruncated && (
                <span className="ml-auto text-xs text-muted-foreground">
                  {t("Showing first 200 matches — refine query to narrow")}
                </span>
              )}
            </div>

            <div className="max-h-[58vh] overflow-auto">
              <Table>
                <TableHeader className="sticky top-0 z-10 bg-card">
                  <TableRow>
                    <TableHead className="w-28 pl-4">{t("Offset")}</TableHead>
                    <TableHead className="w-28">VA</TableHead>
                    <TableHead className="w-24">{t("Section")}</TableHead>
                    <TableHead className="w-20">{t("Encoding")}</TableHead>
                    <TableHead>{t("String literal")}</TableHead>
                    <TableHead className="w-24 pr-4 text-right">{t("Actions")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {strings.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-10 text-center text-sm text-muted-foreground">
                        {t("No matching strings.")}
                      </TableCell>
                    </TableRow>
                  ) : (
                    strings.map((s, idx) => (
                      <TableRow key={`${s.file_offset}-${idx}`}>
                        <TableCell className="pl-4 font-mono text-xs">{fmtHex(s.file_offset)}</TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">{fmtHex(s.va)}</TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">{s.section || "—"}</TableCell>
                        <TableCell>
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {s.encoding}
                          </Badge>
                        </TableCell>
                        <TableCell
                          className="max-w-lg cursor-pointer truncate font-mono text-xs hover:text-primary"
                          title={s.value}
                          onClick={() => void readBytesAt("file_offset", fmtHex(s.file_offset), true)}
                        >
                          {s.value}
                        </TableCell>
                        <TableCell className="pr-4 text-right">
                          <div className="inline-flex items-center gap-0.5">
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              onClick={() => {
                                void copyText(s.value).then((ok) => ok && toast.success(t("Copied string")));
                              }}
                              title={t("Copy string")}
                            >
                              <CopyIcon />
                            </Button>
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => void readBytesAt("file_offset", fmtHex(s.file_offset), true)}
                              title={t("Open in Byte viewer")}
                            >
                              Hex
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* 4. Coordinate Byte / Hexdump Viewer (Fira Code SemiBold + Preserved Address on Length Change) */}
          <TabsContent value="bytes" className="mt-0 p-4">
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <Select value={addrKind} onValueChange={(v) => setAddrKind(v as "va" | "rva" | "file_offset")}>
                  <SelectTrigger size="sm" className="h-8 w-36 font-mono">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="file_offset">file_offset</SelectItem>
                    <SelectItem value="va">VA</SelectItem>
                    <SelectItem value="rva">RVA</SelectItem>
                  </SelectContent>
                </Select>

                <Input
                  className="h-8 w-44 font-mono text-xs"
                  value={addrInput}
                  onChange={(e) => setAddrInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void readBytesAt(addrKind, addrInput);
                  }}
                  placeholder="0x0"
                />

                <Button size="sm" variant="outline" className="h-8" onClick={() => void readBytesAt(addrKind, addrInput)}>
                  {t("Read")}
                </Button>

                <div className="inline-flex items-center gap-1">
                  <Button
                    variant="outline"
                    size="icon-sm"
                    onClick={() => stepBytes(-byteLen)}
                    title={t("Previous slice")}
                  >
                    <ChevronLeftIcon />
                  </Button>
                  <Button
                    variant="outline"
                    size="icon-sm"
                    onClick={() => stepBytes(byteLen)}
                    title={t("Next slice")}
                  >
                    <ChevronRightIcon />
                  </Button>
                </div>

                <Select
                  value={String(byteLen)}
                  onValueChange={(v) => {
                    const nextLen = Number(v);
                    setByteLen(nextLen);
                    void readBytesAt(addrKind, addrInput, false, nextLen);
                  }}
                >
                  <SelectTrigger size="sm" className="h-8 w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="128">128 B</SelectItem>
                    <SelectItem value="256">256 B</SelectItem>
                    <SelectItem value="512">512 B</SelectItem>
                  </SelectContent>
                </Select>

                {byteView?.coordinates && (
                  <span className="ml-auto font-mono text-xs text-muted-foreground">
                    VA {fmtHex(byteView.coordinates.va)} · RVA {fmtHex(byteView.coordinates.rva)} · Off{" "}
                    {fmtHex(byteView.coordinates.file_offset)}
                    {byteView.coordinates.section ? ` (${byteView.coordinates.section})` : ""}
                  </span>
                )}
              </div>

              {byteView && (
                <div className="relative overflow-hidden rounded-md border bg-[#ffffff] shadow-xs dark:bg-[#1b1e24]">
                  <div className="absolute top-2 right-2 z-10">
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      onClick={() => {
                        void copyText(byteView.hexdump).then((ok) => {
                          if (ok) {
                            setCopiedHex(true);
                            setTimeout(() => setCopiedHex(false), 1500);
                          }
                        });
                      }}
                      title={t("Copy hexdump")}
                    >
                      {copiedHex ? <CheckIcon className="text-emerald-500" /> : <CopyIcon />}
                    </Button>
                  </div>
                  <div className="font-fira-ida font-fira-hex max-h-[54vh] overflow-auto p-3.5 text-[13px] leading-[1.72]">
                    {renderColoredHexdump(byteView.hexdump)}
                  </div>
                </div>
              )}
            </div>
          </TabsContent>

          {/* 5. Dedicated Filterable Analysis Log Tab (Cleanly Houses 80+ Static Passes!) */}
          <TabsContent value="history" className="mt-0">
            <div className="flex flex-wrap items-center gap-1.5 border-b px-4 py-2.5">
              <button
                type="button"
                onClick={() => setLogProviderFilter("all")}
                aria-pressed={logProviderFilter === "all"}
                className={cn(
                  "rounded-md border px-2 py-0.5 text-xs font-medium transition-colors",
                  logProviderFilter === "all"
                    ? toneClasses.neutral
                    : "border-transparent text-muted-foreground hover:bg-accent",
                )}
              >
                {t("All")} ({records.length})
              </button>
              {groupedPasses.map((g) => {
                const key = g.provider.toLowerCase();
                const isAct = logProviderFilter === key;
                return (
                  <button
                    key={g.provider}
                    type="button"
                    onClick={() => setLogProviderFilter(key)}
                    aria-pressed={isAct}
                    className={cn(
                      "rounded-md border px-2 py-0.5 text-xs font-medium transition-colors",
                      isAct ? toneClasses[providerTone(g.provider)] : "border-transparent text-muted-foreground hover:bg-accent",
                    )}
                  >
                    {g.provider} ({g.count})
                  </button>
                );
              })}
            </div>

            <div className="max-h-[58vh] overflow-auto">
              <Table>
                <TableHeader className="sticky top-0 z-10 bg-card">
                  <TableRow>
                    <TableHead className="w-20 pl-4">#ID</TableHead>
                    <TableHead className="w-36">{t("Provider")}</TableHead>
                    <TableHead>{t("Scope / Highlights")}</TableHead>
                    <TableHead className="w-40">{t("Timestamp")}</TableHead>
                    <TableHead className="w-28 pr-4 text-right">{t("Jump")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredLogRecords.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-10 text-center text-sm text-muted-foreground">
                        {t("No static analysis records.")}
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredLogRecords.map((rec) => {
                      const info = summarizeRecord(rec);
                      return (
                        <TableRow key={rec.id}>
                          <TableCell className="pl-4 font-mono text-xs text-muted-foreground">#{rec.id}</TableCell>
                          <TableCell>
                            <TonePill tone={providerTone(rec.provider)} label={rec.provider} />
                          </TableCell>
                          <TableCell className="max-w-lg truncate font-mono text-xs" title={info.text}>
                            {info.text}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground tabular-nums">
                            {fmtShortTime(rec.created_at)}
                          </TableCell>
                          <TableCell className="pr-4 text-right">
                            {info.jumpVa && selectedId ? (
                              <div className="inline-flex items-center gap-0.5">
                                {onJumpToCode && (
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    onClick={() => onJumpToCode(selectedId, { va: info.jumpVa })}
                                    title={t("Inspect {va} in Functions & annotations", { va: info.jumpVa })}
                                  >
                                    <Code2Icon />
                                  </Button>
                                )}
                                {onJumpToTopology && (
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    onClick={() => onJumpToTopology(selectedId, info.jumpVa!)}
                                    title={t("Isolate {va} in Binary topology", { va: info.jumpVa })}
                                  >
                                    <WorkflowIcon />
                                  </Button>
                                )}
                              </div>
                            ) : (
                              <span className="text-xs text-muted-foreground">—</span>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>
        </Tabs>
      )}
    </Card>
  );
}
