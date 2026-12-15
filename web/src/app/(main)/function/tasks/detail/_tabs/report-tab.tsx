"use client";

import * as React from "react";
import {
  CheckIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  FileArchiveIcon,
  FileTextIcon,
  GitBranchIcon,
  ImagePlusIcon,
  Loader2Icon,
  Maximize2Icon,
  MoreHorizontalIcon,
  PlusIcon,
  SaveIcon,
  ShieldAlertIcon,
  SparklesIcon,
  TerminalIcon,
  Trash2Icon,
  ZoomInIcon,
  ZoomOutIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { REFlowGraph, REMalwareDossier, TaskDomain } from "@/lib/types";
import { copyText } from "@/lib/utils";

const RE_REPORT_TEMPLATES = [
  { value: "program_documentation", label: "Program Documentation" },
  { value: "firmware_overview", label: "Firmware Overview" },
  { value: "protocol_format_spec", label: "Protocol & Format Specification" },
  { value: "binary_audit", label: "Binary Security Audit" },
  { value: "patch_comparison", label: "Patch Comparison" },
  { value: "defensive_malware_report", label: "Defensive Malware & IOC Report" },
  { value: "analysis_notes", label: "Analysis Notes" },
];

const IOC_KINDS = [
  "c2",
  "url",
  "domain",
  "ip",
  "hash",
  "path",
  "registry",
  "scheduled_task",
  "mutex",
  "pipe",
  "service",
  "other",
];

const C2_DIRECTIONS = [
  { value: "c2_to_client", label: "C2 -> Client" },
  { value: "client_to_c2", label: "Client -> C2" },
  { value: "sdk", label: "SDK / Plugin" },
  { value: "stub", label: "Stub" },
  { value: "unimplemented", label: "Unimplemented" },
];

const POC_GROUPS = [
  { value: "loader", label: "Loader & Execution" },
  { value: "persistence", label: "Persistence" },
  { value: "anti_analysis", label: "Anti-Analysis" },
  { value: "c2", label: "C2 & Dispatch" },
  { value: "surveillance", label: "Surveillance" },
  { value: "data_recovery", label: "Data Recovery" },
  { value: "remote_exec", label: "Remote Execution" },
  { value: "plugin", label: "SDK / Plugin" },
  { value: "lifecycle", label: "Lifecycle" },
  { value: "other", label: "Other" },
];

const STARTER_FLOW: REFlowGraph = {
  title: "Infection Flow — Sample Malware",
  layout: "two_row_zigzag",
  summary_bar: "Loader -> Decode -> Persistence -> Payload -> C2 Capabilities",
  stages: [
    {
      id: "s1",
      step: 1,
      title: "Initial Loader",
      icon: "pe",
      artifacts: ["sample.exe"],
      action: "Execute",
      status: "confirmed",
    },
    {
      id: "s2",
      step: 2,
      title: "Payload Decode",
      icon: "decode",
      action: "Decrypt",
      technique: "ChaCha20 / AES-CBC",
      status: "confirmed",
    },
    {
      id: "s3",
      step: 3,
      title: "Persistence",
      icon: "task",
      details: ["Scheduled Task / Registry Run"],
      status: "confirmed",
    },
    {
      id: "s4",
      step: 4,
      title: "C2 Client",
      icon: "c2",
      action: "Connect",
      technique: "TCP / HTTPS",
      status: "confirmed",
    },
  ],
  edges: [
    { from: "s1", to: "s2", status: "confirmed" },
    { from: "s2", to: "s3", status: "confirmed" },
    { from: "s2", to: "s4", status: "confirmed" },
  ],
  capabilities: [
    { icon: "c2", label: "C2 Control" },
    { icon: "keylog", label: "Keylogging" },
    { icon: "screenshot", label: "Screenshots" },
    { icon: "theft", label: "Data Theft" },
  ],
};

export function ReportTab({
  taskId,
  domain = "pentest",
  defaultTemplate,
}: {
  taskId: string;
  domain?: TaskDomain;
  defaultTemplate?: string;
}) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [template, setTemplate] = React.useState<string>(defaultTemplate || "");

  // RE Malware Reporting Workbench state
  const [activeTab, setActiveTab] = React.useState<string>(
    defaultTemplate === "defensive_malware_report" ? "client" : "auto",
  );
  const [dossier, setDossier] = React.useState<REMalwareDossier>({
    iocs: [],
    c2_commands: [],
    flow_graph: null,
    pocs: [],
    client_report: null,
  });
  const [flowSvg, setFlowSvg] = React.useState<string>("");
  const [flowJsonText, setFlowJsonText] = React.useState<string>("");
  const [savingFlow, setSavingFlow] = React.useState(false);

  // Client report composer state
  const [reportLang, setReportLang] = React.useState<"vi" | "en">("vi");
  const [reportTitle, setReportTitle] = React.useState<string>("");
  const [clientMd, setClientMd] = React.useState<string>("");
  const [clientView, setClientView] = React.useState<"split" | "edit" | "preview">("split");
  const [savingReport, setSavingReport] = React.useState(false);
  const [draftingReport, setDraftingReport] = React.useState(false);
  const [exportingDocx, setExportingDocx] = React.useState(false);
  const [exportingZip, setExportingZip] = React.useState(false);
  const [missingMediaAlert, setMissingMediaAlert] = React.useState<{
    kind: "docx" | "zip";
    message: string;
    missing: Array<{ alt: string; target: string; line: number; reason: string }>;
    warnings: string[];
    embeddedCount: number;
  } | null>(null);

  // Authenticated blob URLs for previewing flow & PoC images inside Markdown & Gallery
  const [pocUrls, setPocUrls] = React.useState<Record<string, string>>({});
  const [pocDims, setPocDims] = React.useState<Record<string, { w: number; h: number }>>({});
  const [flowSvgBlobUrl, setFlowSvgBlobUrl] = React.useState<string>("");

  // Full-size Lightbox state for inspecting PoCs and Flow diagram cleanly
  const [lightbox, setLightbox] = React.useState<{ kind: "poc"; index: number } | { kind: "flow" } | null>(null);
  const [lightboxZoom, setLightboxZoom] = React.useState<"fit" | "fit-w" | number>("fit-w");

  // Quick-add form states for IOC, C2 Command, External PoC Upload
  const [iocKind, setIocKind] = React.useState("c2");
  const [iocValue, setIocValue] = React.useState("");
  const [iocStage, setIocStage] = React.useState("");
  const [iocRole, setIocRole] = React.useState("");
  const [iocCondition, setIocCondition] = React.useState("");

  const [cmdName, setCmdName] = React.useState("");
  const [cmdDir, setCmdDir] = React.useState("c2_to_client");
  const [cmdBehavior, setCmdBehavior] = React.useState("");
  const [cmdConditions, setCmdConditions] = React.useState("");

  const [pocTitle, setPocTitle] = React.useState("");
  const [pocGroup, setPocGroup] = React.useState("c2");
  const [pocTool, setPocTool] = React.useState("ida");
  const [pocDesc, setPocDesc] = React.useState("");
  const [pocFile, setPocFile] = React.useState<File | null>(null);
  const [uploadingPoc, setUploadingPoc] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId, domain === "re" && template ? template : undefined)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [domain, taskId, template]);

  const loadDossier = React.useCallback(async () => {
    if (domain !== "re") return;
    try {
      const [d, fgResp] = await Promise.all([
        api.reGetMalwareDossier(taskId),
        api.reGetFlowGraph(taskId).catch(() => ({ flow_graph: null, svg: "" })),
      ]);
      setDossier(d);
      setFlowSvg(fgResp.svg || "");
      if (fgResp.flow_graph) {
        setFlowJsonText(JSON.stringify(fgResp.flow_graph, null, 2));
      } else if (!flowJsonText) {
        setFlowJsonText(JSON.stringify(STARTER_FLOW, null, 2));
      }
      if (d.client_report) {
        setReportLang(d.client_report.language === "en" ? "en" : "vi");
        setReportTitle(d.client_report.title || "");
        setClientMd(d.client_report.markdown || "");
      }
    } catch {
      // Ignore quietly if task has no dossier yet
    }
  }, [domain, taskId]);

  React.useEffect(() => {
    void loadDossier();
  }, [loadDossier]);

  // Create authenticated object URLs for PoC gallery & inline Markdown preview
  React.useEffect(() => {
    if (domain !== "re") return;
    let alive = true;
    const created: string[] = [];
    (async () => {
      const next: Record<string, string> = {};
      for (const p of dossier.pocs) {
        try {
          const url = await api.reFetchAuthedBlobUrl(
            `/api/tasks/${encodeURIComponent(taskId)}/re/pocs/${p.id}/image`,
          );
          if (!alive) {
            URL.revokeObjectURL(url);
            return;
          }
          created.push(url);
          next[p.filename] = url;
        } catch {
          // ignore
        }
      }
      if (alive) setPocUrls(next);
    })();
    return () => {
      alive = false;
      for (const u of created) URL.revokeObjectURL(u);
    };
  }, [domain, taskId, dossier.pocs]);

  React.useEffect(() => {
    if (!flowSvg) {
      setFlowSvgBlobUrl("");
      return;
    }
    const blob = new Blob([flowSvg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    setFlowSvgBlobUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [flowSvg]);

  // Keyboard navigation (Left/Right arrows) inside PoC lightbox
  React.useEffect(() => {
    if (!lightbox || lightbox.kind !== "poc") return;
    const total = dossier.pocs.length;
    if (total <= 1) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        setLightbox((prev) =>
          prev && prev.kind === "poc" ? { kind: "poc", index: (prev.index - 1 + total) % total } : prev,
        );
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        setLightbox((prev) =>
          prev && prev.kind === "poc" ? { kind: "poc", index: (prev.index + 1) % total } : prev,
        );
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lightbox, dossier.pocs.length]);

  const openPoCLightbox = React.useCallback((index: number) => {
    setLightboxZoom("fit-w");
    setLightbox({ kind: "poc", index });
  }, []);

  const openFlowLightbox = React.useCallback(() => {
    setLightboxZoom("fit");
    setLightbox({ kind: "flow" });
  }, []);

  const activeLightboxPoC =
    lightbox?.kind === "poc" && dossier.pocs[lightbox.index] ? dossier.pocs[lightbox.index] : null;
  const activeLightboxPoCDims = activeLightboxPoC
    ? pocDims[activeLightboxPoC.filename] ||
      (activeLightboxPoC.width && activeLightboxPoC.height
        ? { w: activeLightboxPoC.width, h: activeLightboxPoC.height }
        : null)
    : null;
  const activeLightboxUrl =
    lightbox?.kind === "flow"
      ? flowSvgBlobUrl
      : activeLightboxPoC
        ? pocUrls[activeLightboxPoC.filename] || ""
        : "";

  const stepLightboxZoom = React.useCallback((delta: number) => {
    setLightboxZoom((cur) => {
      const base = typeof cur === "number" ? cur : 100;
      return Math.max(50, Math.min(250, base + delta));
    });
  }, []);

  const previewClientMd = React.useMemo(() => {
    if (!clientMd) return "";
    return clientMd.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (full, alt, target) => {
      const clean = String(target).trim();
      const base = clean.split("/").pop() || clean;
      if ((base === "flow.png" || base === "flow.svg") && flowSvgBlobUrl) {
        return `![${alt}](${flowSvgBlobUrl})`;
      }
      if (pocUrls[base]) {
        return `![${alt}](${pocUrls[base]})`;
      }
      return full;
    });
  }, [clientMd, flowSvgBlobUrl, pocUrls]);

  async function copy(text: string) {
    if (!text) return;
    const ok = await copyText(text);
    if (ok) {
      setCopied(true);
      toast.success(t("Markdown copied"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("Copy failed; please select the text and copy it manually"));
    }
  }

  async function handleDraftClientReport() {
    setDraftingReport(true);
    try {
      const rep = await api.reDraftClientReport(taskId, reportLang, true);
      setReportTitle(rep.title || "");
      setClientMd(rep.markdown || "");
      toast.success(t("Draft generated from Malware Dossier"));
      void loadDossier();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDraftingReport(false);
    }
  }

  async function handleSaveClientReport() {
    setSavingReport(true);
    try {
      await api.reSaveClientReport(taskId, {
        language: reportLang,
        title: reportTitle.trim(),
        markdown: clientMd,
        updated_by: "analyst",
      });
      toast.success(t("Client report saved"));
      void loadDossier();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingReport(false);
    }
  }

  async function handleDownloadDocx(mode: "final" | "draft" = "final") {
    setExportingDocx(true);
    try {
      if (clientMd.trim()) {
        await api.reSaveClientReport(taskId, {
          language: reportLang,
          title: reportTitle.trim(),
          markdown: clientMd,
          updated_by: "analyst",
        });
      }
      const modeQS = mode === "draft" ? "&mode=draft" : "";
      const fn = await api.reDownloadFile(
        `/api/tasks/${encodeURIComponent(taskId)}/re/client-report/export/docx?lang=${reportLang}${modeQS}`,
        `task_${taskId}_malware_report.docx`,
      );
      setMissingMediaAlert(null);
      toast.success(
        mode === "draft"
          ? t("Exported draft (with placeholders): {name}", { name: fn })
          : t("Exported {name}", { name: fn }),
      );
    } catch (e) {
      const err = e as Error & {
        status?: number;
        payload?: {
          code?: string;
          error?: string;
          missing_images?: Array<{ alt: string; target: string; line: number; reason: string }>;
          asset_warnings?: string[];
          embedded_count?: number;
        };
      };
      if (err.status === 422 && err.payload?.code === "missing_evidence_media") {
        setMissingMediaAlert({
          kind: "docx",
          message: err.payload.error || err.message,
          missing: err.payload.missing_images ?? [],
          warnings: err.payload.asset_warnings ?? [],
          embeddedCount: err.payload.embedded_count ?? 0,
        });
        toast.error(t("Missing required evidence images — review list before delivering to client."));
      } else {
        toast.error(err.message);
      }
    } finally {
      setExportingDocx(false);
    }
  }

  async function handleDownloadBundle(mode: "final" | "draft" = "final") {
    setExportingZip(true);
    try {
      if (clientMd.trim()) {
        await api.reSaveClientReport(taskId, {
          language: reportLang,
          title: reportTitle.trim(),
          markdown: clientMd,
          updated_by: "analyst",
        });
      }
      const modeQS = mode === "draft" ? "&mode=draft" : "";
      const fn = await api.reDownloadFile(
        `/api/tasks/${encodeURIComponent(taskId)}/re/client-report/export/bundle.zip?lang=${reportLang}${modeQS}`,
        `task_${taskId}_malware_report.zip`,
      );
      setMissingMediaAlert(null);
      toast.success(
        mode === "draft"
          ? t("Exported draft bundle: {name}", { name: fn })
          : t("Exported {name}", { name: fn }),
      );
    } catch (e) {
      const err = e as Error & {
        status?: number;
        payload?: {
          code?: string;
          error?: string;
          missing_images?: Array<{ alt: string; target: string; line: number; reason: string }>;
          asset_warnings?: string[];
          embedded_count?: number;
        };
      };
      if (err.status === 422 && err.payload?.code === "missing_evidence_media") {
        setMissingMediaAlert({
          kind: "zip",
          message: err.payload.error || err.message,
          missing: err.payload.missing_images ?? [],
          warnings: err.payload.asset_warnings ?? [],
          embeddedCount: err.payload.embedded_count ?? 0,
        });
        toast.error(t("Missing required evidence images — review list before exporting bundle."));
      } else {
        toast.error(err.message);
      }
    } finally {
      setExportingZip(false);
    }
  }

  async function handleAddIOC() {
    if (!iocValue.trim()) {
      toast.error(t("Enter an IOC value"));
      return;
    }
    try {
      await api.reUpsertIOC(taskId, {
        kind: iocKind,
        value: iocValue.trim(),
        stage: iocStage.trim() || undefined,
        role: iocRole.trim() || undefined,
        condition: iocCondition.trim() || undefined,
        verified: true,
      });
      setIocValue("");
      setIocRole("");
      setIocCondition("");
      toast.success(t("IOC added (auto-defanged)"));
      void loadDossier();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleAddC2Command() {
    if (!cmdName.trim() || !cmdBehavior.trim()) {
      toast.error(t("Enter command name and behavior"));
      return;
    }
    try {
      await api.reUpsertC2Command(taskId, {
        command_name: cmdName.trim(),
        direction: cmdDir,
        behavior: cmdBehavior.trim(),
        conditions: cmdConditions.trim() || undefined,
      });
      setCmdName("");
      setCmdBehavior("");
      setCmdConditions("");
      toast.success(t("C2 command added"));
      void loadDossier();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleSaveFlow() {
    setSavingFlow(true);
    try {
      const parsed = JSON.parse(flowJsonText) as REFlowGraph;
      const res = await api.reSaveFlowGraph(taskId, parsed);
      setFlowSvg(res.svg);
      toast.success(t("Infection Flow saved & rendered"));
      void loadDossier();
    } catch (e) {
      toast.error(t("Invalid flow JSON: {error}", { error: (e as Error).message }));
    } finally {
      setSavingFlow(false);
    }
  }

  async function handleUploadExternalPoC() {
    if (!pocFile) {
      toast.error(t("Choose a PNG/JPEG screenshot first"));
      return;
    }
    setUploadingPoc(true);
    try {
      const fd = new FormData();
      fd.append("file", pocFile);
      fd.append("title", pocTitle.trim() || pocFile.name);
      fd.append("behavior_group", pocGroup);
      fd.append("source_tool", pocTool);
      fd.append("description", pocDesc.trim());
      await api.reUploadPoCFile(taskId, fd);
      setPocFile(null);
      setPocTitle("");
      setPocDesc("");
      toast.success(t("PoC screenshot uploaded"));
      void loadDossier();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setUploadingPoc(false);
    }
  }

  function insertPoCIntoClientReport(filename: string, title: string, desc?: string) {
    const snippet = `\n\n${desc?.trim() ? `${desc.trim()}\n\n` : ""}![${title || "PoC"}](assets/${filename})\n`;
    setClientMd((prev) => prev + snippet);
    setActiveTab("client");
    toast.success(t("Inserted PoC reference into Client Report"));
  }

  // Pentest domain keeps the original clean Markdown viewer untouched
  if (domain !== "re") {
    return (
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> {t("Penetration test report (Markdown)")}
          </CardTitle>
          {report && (
            <Button size="sm" variant="outline" onClick={() => void copy(report)}>
              {copied ? <CheckIcon /> : <CopyIcon />} {t("Copy")}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
              <FileTextIcon className="size-8 opacity-40" />
              {t("Loading…")}
            </div>
          ) : report ? (
            <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
              <Markdown text={report} />
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
              <FileTextIcon className="size-8 opacity-40" />
              {t("No report yet")}
            </div>
          )}
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="gap-0 py-0">
      <CardContent className="p-4">
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
            <TabsList className="h-8 flex-wrap">
              <TabsTrigger value="client" className="gap-1.5 text-xs">
                <SparklesIcon className="size-3.5" /> {t("Client Report")}
              </TabsTrigger>
              <TabsTrigger value="flow" className="gap-1.5 text-xs">
                <GitBranchIcon className="size-3.5" /> {t("Flow")} ({dossier.flow_graph?.stages?.length ?? 0})
              </TabsTrigger>
              <TabsTrigger value="pocs" className="gap-1.5 text-xs">
                <ImagePlusIcon className="size-3.5" /> {t("PoCs")} ({dossier.pocs.length})
              </TabsTrigger>
              <TabsTrigger value="dossier" className="gap-1.5 text-xs">
                <ShieldAlertIcon className="size-3.5" /> {t("IOC & C2")} ({dossier.iocs.length + dossier.c2_commands.length})
              </TabsTrigger>
              <TabsTrigger value="auto" className="gap-1.5 text-xs">
                <TerminalIcon className="size-3.5" /> {t("Tech Dump")}
              </TabsTrigger>
            </TabsList>

            {activeTab === "client" && (
              <div className="flex flex-wrap items-center gap-1.5">
                <div className="inline-flex h-8 items-center rounded-md border bg-background p-0.5">
                  {(
                    [
                      { id: "split", label: t("Split") },
                      { id: "edit", label: t("Editor") },
                      { id: "preview", label: t("Preview") },
                    ] as const
                  ).map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setClientView(m.id)}
                      className={
                        clientView === m.id
                          ? "h-full rounded bg-muted px-2 text-xs font-medium text-foreground"
                          : "h-full rounded px-2 text-xs font-medium text-muted-foreground hover:text-foreground"
                      }
                    >
                      {m.label}
                    </button>
                  ))}
                </div>

                <Button size="sm" variant="outline" className="h-8 text-xs" disabled={savingReport} onClick={() => void handleSaveClientReport()}>
                  {savingReport ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
                  {t("Save")}
                </Button>

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="sm" className="h-8 gap-1 text-xs" disabled={exportingDocx || exportingZip}>
                      {exportingDocx || exportingZip ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <DownloadIcon className="size-3.5" />
                      )}
                      {t("Export")}
                      <ChevronDownIcon className="size-3.5 opacity-80" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-56 text-xs">
                    <DropdownMenuItem disabled={exportingDocx} onClick={() => void handleDownloadDocx()}>
                      <DownloadIcon className="size-3.5" />
                      {t("Word (.docx · TNR 16pt)")}
                    </DropdownMenuItem>
                    <DropdownMenuItem disabled={exportingZip} onClick={() => void handleDownloadBundle()}>
                      <FileArchiveIcon className="size-3.5" />
                      {t("Markdown bundle (.zip)")}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="icon-sm" variant="outline" className="size-8" title={t("Report options")}>
                      <MoreHorizontalIcon className="size-3.5" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-52 text-xs">
                    <DropdownMenuItem disabled={draftingReport} onClick={() => void handleDraftClientReport()}>
                      {draftingReport ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon className="size-3.5" />}
                      {t("Draft from Dossier")}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => setReportLang(reportLang === "vi" ? "en" : "vi")}>
                      <FileTextIcon className="size-3.5" />
                      {reportLang === "vi" ? t("Language: Tiếng Việt → EN") : t("Language: English → VI")}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            )}
          </div>

          {/* 1. Client Malware Report Composer (Vietnamese / English, Markdown + Word .docx TNR 16pt) */}
          <TabsContent value="client" className="space-y-3">

            {missingMediaAlert && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Client export blocked: {count} evidence image(s) missing", {
                        count: missingMediaAlert.missing.length,
                      })}
                    </div>
                    <p className="text-muted-foreground">
                      {t("Verified images ready: {count}. Upload or render the missing files below before sending to a client, or download a draft with placeholders.", {
                        count: missingMediaAlert.embeddedCount,
                      })}
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={exportingDocx || exportingZip}
                      onClick={() =>
                        void (missingMediaAlert.kind === "docx"
                          ? handleDownloadDocx("draft")
                          : handleDownloadBundle("draft"))
                      }
                    >
                      {t("Export draft (placeholders)")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setMissingMediaAlert(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-foreground">
                  {missingMediaAlert.missing.map((m, idx) => (
                    <li key={`${m.target}-${m.line}-${idx}`} className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="outline" className="border-amber-500/40 px-1 py-0 text-[10px]">
                        L{m.line}
                      </Badge>
                      <span className="font-semibold">{m.target}</span>
                      {m.alt && <span className="text-muted-foreground">({m.alt})</span>}
                      <span className="font-sans text-muted-foreground">— {m.reason}</span>
                    </li>
                  ))}
                </ul>
                {missingMediaAlert.warnings.length > 0 && (
                  <div className="mt-2 border-t border-amber-500/25 pt-1.5 text-[11px] text-muted-foreground">
                    <span className="font-medium text-foreground">{t("Asset staging warnings:")}</span>{" "}
                    {missingMediaAlert.warnings.join(" · ")}
                  </div>
                )}
              </div>
            )}

            <div className="grid gap-1.5">
              <Label className="text-xs">{t("Report Title (Sample name + verified behavior/impact)")}</Label>
              <Input
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                placeholder={t("e.g. LXBASE RAT đánh cắp thông tin đăng nhập và điều khiển máy Windows từ xa")}
                className="h-8 text-xs"
              />
            </div>

            <div className={clientView === "split" ? "grid grid-cols-1 gap-3 lg:grid-cols-2" : "grid grid-cols-1"}>
              {clientView !== "preview" && (
                <Textarea
                  value={clientMd}
                  onChange={(e) => setClientMd(e.target.value)}
                  rows={22}
                  placeholder={t("Click 'Draft from Dossier' to generate the 5-section malware report draft, or paste/edit Markdown directly...")}
                  className="font-mono text-xs leading-relaxed"
                />
              )}
              {clientView !== "edit" && (
                <div className="max-h-[58vh] overflow-auto rounded-md border bg-background p-4">
                  {previewClientMd ? (
                    <Markdown text={previewClientMd} />
                  ) : (
                    <div className="py-12 text-center text-xs text-muted-foreground">
                      {t("No client report draft yet. Populate IOCs / C2 / Flow / PoCs and click 'Draft from Dossier'.")}
                    </div>
                  )}
                </div>
              )}
            </div>
          </TabsContent>

          {/* 2. Deterministic Infection Flow Diagram (malware-report-flow) */}
          <TabsContent value="flow" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-muted-foreground">
                {t("Deterministic 1920x1080 SVG/PNG renderer matching malware-report-flow (white/mint/black/red, English labels).")}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setFlowJsonText(JSON.stringify(STARTER_FLOW, null, 2))}
                >
                  {t("Load Template")}
                </Button>
                <Button size="sm" disabled={savingFlow} onClick={() => void handleSaveFlow()}>
                  {savingFlow ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
                  {t("Save & Render")}
                </Button>
                {flowSvg && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        void api
                          .reDownloadFile(
                            `/api/tasks/${encodeURIComponent(taskId)}/re/flow/render.svg?download=1`,
                            `task_${taskId}_flow.svg`,
                          )
                          .then((fn) => toast.success(t("Downloaded {name}", { name: fn })))
                          .catch((e) => toast.error((e as Error).message))
                      }
                    >
                      <DownloadIcon /> SVG
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        void api
                          .reDownloadFile(
                            `/api/tasks/${encodeURIComponent(taskId)}/re/flow/render.png?download=1`,
                            `task_${taskId}_flow.png`,
                          )
                          .then((fn) => toast.success(t("Downloaded {name}", { name: fn })))
                          .catch((e) => toast.error((e as Error).message))
                      }
                    >
                      <DownloadIcon /> PNG (1920×1080)
                    </Button>
                  </>
                )}
              </div>
            </div>

            {flowSvgBlobUrl && (
              <button
                type="button"
                onClick={openFlowLightbox}
                className="group relative block w-full cursor-zoom-in overflow-auto rounded-md border bg-[#F7F8F8] p-2 text-left transition hover:border-foreground/30 focus:outline-none focus:ring-2 focus:ring-ring"
              >
                <img src={flowSvgBlobUrl} alt="Infection Flow Diagram" className="mx-auto max-h-[54vh] w-auto rounded" />
                <span className="pointer-events-none absolute right-3 bottom-3 inline-flex items-center gap-1 rounded-md border bg-background/90 px-2 py-1 text-[11px] font-medium text-foreground shadow-sm opacity-0 transition group-hover:opacity-100">
                  <Maximize2Icon className="size-3" /> {t("Click to inspect full size")}
                </span>
              </button>
            )}

            <div className="grid gap-1">
              <Label className="text-xs">{t("Verified Flow Fact Graph JSON (stages, edges, capabilities)")}</Label>
              <Textarea
                rows={12}
                value={flowJsonText}
                onChange={(e) => setFlowJsonText(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </TabsContent>

          {/* 3. PoC Evidence Media Gallery + Upload from IDA / dnSpyEx / JADX / Wireshark */}
          <TabsContent value="pocs" className="space-y-4">
            <div className="grid gap-2.5 rounded-md border bg-muted/20 p-3">
              <div className="text-xs font-medium">
                {t("Upload external PoC screenshot (IDA Pro / dnSpyEx / JADX / Wireshark / Procmon) — or use 'Capture PoC' inside Code Viewer")}
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
                <Input
                  value={pocTitle}
                  onChange={(e) => setPocTitle(e.target.value)}
                  placeholder={t("PoC title")}
                  className="h-8 text-xs"
                />
                <Select value={pocGroup} onValueChange={setPocGroup}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {POC_GROUPS.map((g) => (
                      <SelectItem key={g.value} value={g.value}>
                        {g.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={pocTool} onValueChange={setPocTool}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ida">IDA Pro</SelectItem>
                    <SelectItem value="dnspy">dnSpyEx / ILSpy</SelectItem>
                    <SelectItem value="jadx">JADX</SelectItem>
                    <SelectItem value="ghidra">Ghidra</SelectItem>
                    <SelectItem value="wireshark">Wireshark</SelectItem>
                    <SelectItem value="procmon">Procmon / Trace</SelectItem>
                    <SelectItem value="editor">Code Editor</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  type="file"
                  accept="image/png,image/jpeg"
                  onChange={(e) => setPocFile(e.target.files?.[0] ?? null)}
                  className="h-8 text-xs"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={pocDesc}
                  onChange={(e) => setPocDesc(e.target.value)}
                  placeholder={t("Explanatory paragraph placed directly before the screenshot")}
                  className="h-8 flex-1 text-xs"
                />
                <Button size="sm" disabled={uploadingPoc || !pocFile} onClick={() => void handleUploadExternalPoC()}>
                  {uploadingPoc ? <Loader2Icon className="animate-spin" /> : <ImagePlusIcon />}
                  {t("Upload PoC")}
                </Button>
              </div>
            </div>

            {dossier.pocs.length === 0 ? (
              <div className="rounded-md border border-dashed py-10 text-center text-xs text-muted-foreground">
                {t("No PoC screenshots yet. Capture directly from Code Viewer or upload PNG/JPEG above.")}
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {dossier.pocs.map((p, idx) => {
                  const dims =
                    pocDims[p.filename] ||
                    (p.width && p.height ? { w: p.width, h: p.height } : null);
                  const isTall = dims ? dims.h > dims.w * 0.55 : false;
                  const estWordH = dims ? (6.4 * dims.h) / dims.w : 0;
                  const isWordOversized = estWordH > 5.8;
                  return (
                    <div key={p.id} className="flex flex-col gap-2 rounded-md border p-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-xs font-semibold" title={p.title || p.filename}>
                            {p.title || p.filename}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                            <Badge variant="secondary" className="text-[10px]">
                              {p.behavior_group || "other"}
                            </Badge>
                            <span>{p.source_tool}</span>
                            {p.va ? <span className="font-mono">0x{p.va.toString(16)}</span> : null}
                            {p.deobfuscated && <Badge variant="outline" className="text-[10px]">deobfuscated</Badge>}
                            {dims && (
                              <span className="font-mono text-[10px] text-muted-foreground">
                                {dims.w}×{dims.h}
                              </span>
                            )}
                            {isWordOversized && (
                              <Badge
                                variant="outline"
                                className="border-amber-500/40 text-[10px] text-amber-700 dark:text-amber-300"
                                title={t("Tall image (~{h}\" at full width); Word export scales height to fit cleanly.", {
                                  h: estWordH.toFixed(1),
                                })}
                              >
                                {t("Tall (~{h}\")", { h: estWordH.toFixed(1) })}
                              </Badge>
                            )}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          {pocUrls[p.filename] && (
                            <Button
                              size="icon-xs"
                              variant="ghost"
                              title={t("View full size")}
                              onClick={() => openPoCLightbox(idx)}
                            >
                              <EyeIcon className="size-3.5" />
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            onClick={() => insertPoCIntoClientReport(p.filename, p.title, p.description)}
                          >
                            {t("Insert")}
                          </Button>
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            onClick={() =>
                              void api
                                .reDeletePoC(taskId, p.id)
                                .then(() => {
                                  toast.success(t("PoC deleted"));
                                  void loadDossier();
                                })
                                .catch((e) => toast.error((e as Error).message))
                            }
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </div>
                      </div>
                      {p.description && <p className="text-xs text-muted-foreground">{p.description}</p>}
                      {pocUrls[p.filename] && (
                        <button
                          type="button"
                          onClick={() => openPoCLightbox(idx)}
                          className="group relative block w-full cursor-zoom-in overflow-hidden rounded border bg-white text-left transition hover:border-foreground/30 focus:outline-none focus:ring-2 focus:ring-ring"
                        >
                          <img
                            src={pocUrls[p.filename]}
                            alt={p.title}
                            onLoad={(e) => {
                              const el = e.currentTarget;
                              if (el.naturalWidth > 0 && el.naturalHeight > 0) {
                                setPocDims((prev) => {
                                  const cur = prev[p.filename];
                                  if (cur && cur.w === el.naturalWidth && cur.h === el.naturalHeight) return prev;
                                  return { ...prev, [p.filename]: { w: el.naturalWidth, h: el.naturalHeight } };
                                });
                              }
                            }}
                            className={
                              isTall
                                ? "h-56 w-full object-cover object-top"
                                : "max-h-56 w-full object-contain bg-white"
                            }
                          />
                          {isTall && (
                            <div className="pointer-events-none absolute inset-x-0 bottom-0 h-10 bg-gradient-to-t from-black/20 to-transparent" />
                          )}
                          <span className="pointer-events-none absolute right-2 bottom-2 inline-flex items-center gap-1 rounded-md border bg-background/90 px-2 py-0.5 text-[11px] font-medium text-foreground shadow-sm opacity-90 transition group-hover:opacity-100">
                            <Maximize2Icon className="size-3" /> {t("Inspect")}
                          </span>
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </TabsContent>

          {/* 4. Structured IOC & C2 Command Tables */}
          <TabsContent value="dossier" className="space-y-5">
            {/* C2 Commands */}
            <div className="space-y-2">
              <div className="text-xs font-semibold">{t("C2 Command Inventory")}</div>
              <div className="grid grid-cols-1 gap-2 rounded-md border bg-muted/20 p-2.5 sm:grid-cols-12">
                <Input
                  value={cmdName}
                  onChange={(e) => setCmdName(e.target.value)}
                  placeholder={t("Command name")}
                  className="h-8 font-mono text-xs sm:col-span-3"
                />
                <Select value={cmdDir} onValueChange={setCmdDir}>
                  <SelectTrigger className="h-8 text-xs sm:col-span-2">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {C2_DIRECTIONS.map((d) => (
                      <SelectItem key={d.value} value={d.value}>
                        {d.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  value={cmdBehavior}
                  onChange={(e) => setCmdBehavior(e.target.value)}
                  placeholder={t("Verified behavior")}
                  className="h-8 text-xs sm:col-span-4"
                />
                <Input
                  value={cmdConditions}
                  onChange={(e) => setCmdConditions(e.target.value)}
                  placeholder={t("Conditions / missing DLL")}
                  className="h-8 text-xs sm:col-span-2"
                />
                <Button size="sm" className="h-8 sm:col-span-1" onClick={() => void handleAddC2Command()}>
                  <PlusIcon className="size-3.5" />
                </Button>
              </div>
              {dossier.c2_commands.length > 0 && (
                <div className="overflow-x-auto rounded-md border">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-muted/40">
                      <tr>
                        <th className="p-2 font-medium">{t("Command")}</th>
                        <th className="p-2 font-medium">{t("Direction")}</th>
                        <th className="p-2 font-medium">{t("Behavior")}</th>
                        <th className="p-2 font-medium">{t("Conditions")}</th>
                        <th className="w-10 p-2" />
                      </tr>
                    </thead>
                    <tbody>
                      {dossier.c2_commands.map((c) => (
                        <tr key={c.id} className="border-t">
                          <td className="p-2 font-mono font-medium">{c.command_name}</td>
                          <td className="p-2">
                            <Badge variant="outline" className="text-[10px]">
                              {c.direction}
                            </Badge>
                          </td>
                          <td className="p-2">{c.behavior}</td>
                          <td className="p-2 text-muted-foreground">{c.conditions || "-"}</td>
                          <td className="p-2">
                            <Button
                              size="icon-xs"
                              variant="ghost"
                              onClick={() =>
                                void api
                                  .reDeleteC2Command(taskId, c.id)
                                  .then(() => void loadDossier())
                                  .catch((e) => toast.error((e as Error).message))
                              }
                            >
                              <Trash2Icon className="size-3.5 text-destructive" />
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* IOCs */}
            <div className="space-y-2">
              <div className="text-xs font-semibold">{t("Indicators of Compromise (Auto-Defanged)")}</div>
              <div className="grid grid-cols-1 gap-2 rounded-md border bg-muted/20 p-2.5 sm:grid-cols-12">
                <Select value={iocKind} onValueChange={setIocKind}>
                  <SelectTrigger className="h-8 text-xs sm:col-span-2">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {IOC_KINDS.map((k) => (
                      <SelectItem key={k} value={k}>
                        {k}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  value={iocValue}
                  onChange={(e) => setIocValue(e.target.value)}
                  placeholder={t("Raw IOC (URL/IP/domain auto-defanged)")}
                  className="h-8 font-mono text-xs sm:col-span-4"
                />
                <Input
                  value={iocStage}
                  onChange={(e) => setIocStage(e.target.value)}
                  placeholder={t("Stage")}
                  className="h-8 text-xs sm:col-span-2"
                />
                <Input
                  value={iocRole}
                  onChange={(e) => setIocRole(e.target.value)}
                  placeholder={t("Role")}
                  className="h-8 text-xs sm:col-span-1"
                />
                <Input
                  value={iocCondition}
                  onChange={(e) => setIocCondition(e.target.value)}
                  placeholder={t("Condition")}
                  className="h-8 text-xs sm:col-span-2"
                />
                <Button size="sm" className="h-8 sm:col-span-1" onClick={() => void handleAddIOC()}>
                  <PlusIcon className="size-3.5" />
                </Button>
              </div>
              {dossier.iocs.length > 0 && (
                <div className="overflow-x-auto rounded-md border">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-muted/40">
                      <tr>
                        <th className="p-2 font-medium">{t("Kind")}</th>
                        <th className="p-2 font-medium">{t("Defanged Value")}</th>
                        <th className="p-2 font-medium">{t("Stage / Role")}</th>
                        <th className="p-2 font-medium">{t("Condition")}</th>
                        <th className="w-10 p-2" />
                      </tr>
                    </thead>
                    <tbody>
                      {dossier.iocs.map((i) => (
                        <tr key={i.id} className="border-t">
                          <td className="p-2">
                            <Badge variant="secondary" className="text-[10px]">
                              {i.kind}
                            </Badge>
                          </td>
                          <td className="p-2 font-mono">{i.defanged || i.value}</td>
                          <td className="p-2 text-muted-foreground">
                            {[i.stage, i.role].filter(Boolean).join(" · ") || "-"}
                          </td>
                          <td className="p-2 text-muted-foreground">{i.condition || "-"}</td>
                          <td className="p-2">
                            <Button
                              size="icon-xs"
                              variant="ghost"
                              onClick={() =>
                                void api
                                  .reDeleteIOC(taskId, i.id)
                                  .then(() => void loadDossier())
                                  .catch((e) => toast.error((e as Error).message))
                              }
                            >
                              <Trash2Icon className="size-3.5 text-destructive" />
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </TabsContent>

          {/* 5. Auto Technical Dump (existing template-based Markdown dump) */}
          <TabsContent value="auto" className="space-y-3">
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Select value={template || defaultTemplate || "program_documentation"} onValueChange={setTemplate}>
                <SelectTrigger className="h-8 w-56 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RE_REPORT_TEMPLATES.map((item) => (
                    <SelectItem key={item.value} value={item.value}>
                      {item.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {report && (
                <Button size="sm" variant="outline" onClick={() => void copy(report)}>
                  {copied ? <CheckIcon /> : <CopyIcon />} {t("Copy")}
                </Button>
              )}
            </div>
            {loading ? (
              <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
                <FileTextIcon className="size-8 opacity-40" />
                {t("Loading…")}
              </div>
            ) : report ? (
              <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
                <Markdown text={report} />
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
                <FileTextIcon className="size-8 opacity-40" />
                {t("No report yet")}
              </div>
            )}
          </TabsContent>
        </Tabs>

        <Dialog open={lightbox !== null} onOpenChange={(open) => !open && setLightbox(null)}>
          <DialogContent className="flex h-[92vh] max-h-[92vh] w-[94vw] max-w-[94vw] flex-col gap-3 overflow-hidden p-4 sm:max-w-[94vw]">
            <DialogHeader className="shrink-0 pr-8">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <DialogTitle className="truncate text-sm font-semibold">
                    {lightbox?.kind === "flow"
                      ? dossier.flow_graph?.title || t("Execution / Infection Flow")
                      : activeLightboxPoC?.title || activeLightboxPoC?.filename || t("PoC Preview")}
                  </DialogTitle>
                  <DialogDescription className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs">
                    {lightbox?.kind === "flow" ? (
                      <span>{t("1920×1080 SVG vector preview")}</span>
                    ) : activeLightboxPoC ? (
                      <>
                        <Badge variant="secondary" className="text-[10px]">
                          {activeLightboxPoC.behavior_group || "other"}
                        </Badge>
                        <span>{activeLightboxPoC.source_tool}</span>
                        {activeLightboxPoC.va ? (
                          <span className="font-mono">0x{activeLightboxPoC.va.toString(16)}</span>
                        ) : null}
                        {activeLightboxPoCDims && (
                          <span className="font-mono">
                            {activeLightboxPoCDims.w}×{activeLightboxPoCDims.h} px (~
                            {((6.4 * activeLightboxPoCDims.h) / activeLightboxPoCDims.w).toFixed(1)}&quot; Word)
                          </span>
                        )}
                        {dossier.pocs.length > 1 && lightbox?.kind === "poc" && (
                          <span>
                            · {lightbox.index + 1} / {dossier.pocs.length}
                          </span>
                        )}
                      </>
                    ) : null}
                  </DialogDescription>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {lightbox?.kind === "poc" && dossier.pocs.length > 1 && (
                    <div className="inline-flex items-center rounded-md border">
                      <Button
                        size="icon-xs"
                        variant="ghost"
                        className="h-7 w-7 rounded-none"
                        title={t("Previous PoC")}
                        onClick={() =>
                          setLightbox((prev) =>
                            prev && prev.kind === "poc"
                              ? { kind: "poc", index: (prev.index - 1 + dossier.pocs.length) % dossier.pocs.length }
                              : prev,
                          )
                        }
                      >
                        <ChevronLeftIcon className="size-4" />
                      </Button>
                      <Button
                        size="icon-xs"
                        variant="ghost"
                        className="h-7 w-7 rounded-none border-l"
                        title={t("Next PoC")}
                        onClick={() =>
                          setLightbox((prev) =>
                            prev && prev.kind === "poc"
                              ? { kind: "poc", index: (prev.index + 1) % dossier.pocs.length }
                              : prev,
                          )
                        }
                      >
                        <ChevronRightIcon className="size-4" />
                      </Button>
                    </div>
                  )}

                  <div className="inline-flex items-center rounded-md border bg-background p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setLightboxZoom("fit")}
                      className={
                        lightboxZoom === "fit"
                          ? "rounded bg-muted px-2 py-1 font-medium text-foreground"
                          : "rounded px-2 py-1 text-muted-foreground hover:text-foreground"
                      }
                    >
                      {t("Fit")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setLightboxZoom("fit-w")}
                      className={
                        lightboxZoom === "fit-w"
                          ? "rounded bg-muted px-2 py-1 font-medium text-foreground"
                          : "rounded px-2 py-1 text-muted-foreground hover:text-foreground"
                      }
                    >
                      {t("Fit width")}
                    </button>
                    <button
                      type="button"
                      onClick={() => stepLightboxZoom(-25)}
                      className="rounded px-1.5 py-1 text-muted-foreground hover:text-foreground"
                      title={t("Zoom out")}
                    >
                      <ZoomOutIcon className="size-3.5" />
                    </button>
                    <span className="min-w-[3.2rem] text-center font-mono text-[11px]">
                      {typeof lightboxZoom === "number" ? `${lightboxZoom}%` : lightboxZoom === "fit" ? "Fit" : "Width"}
                    </span>
                    <button
                      type="button"
                      onClick={() => stepLightboxZoom(25)}
                      className="rounded px-1.5 py-1 text-muted-foreground hover:text-foreground"
                      title={t("Zoom in")}
                    >
                      <ZoomInIcon className="size-3.5" />
                    </button>
                  </div>

                  {activeLightboxPoC && (
                    <>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 px-2.5 text-xs"
                        onClick={() => {
                          insertPoCIntoClientReport(
                            activeLightboxPoC.filename,
                            activeLightboxPoC.title,
                            activeLightboxPoC.description,
                          );
                          setLightbox(null);
                        }}
                      >
                        {t("Insert")}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 px-2.5 text-xs"
                        onClick={() =>
                          void api
                            .reDownloadFile(
                              `/api/tasks/${encodeURIComponent(taskId)}/re/pocs/${activeLightboxPoC.id}/image`,
                              activeLightboxPoC.filename || `poc_${activeLightboxPoC.id}.png`,
                            )
                            .then((fn) => toast.success(t("Downloaded {name}", { name: fn })))
                            .catch((e) => toast.error((e as Error).message))
                        }
                      >
                        <DownloadIcon className="size-3.5" /> PNG
                      </Button>
                    </>
                  )}
                </div>
              </div>
              {activeLightboxPoC?.description && (
                <p className="text-xs text-muted-foreground">{activeLightboxPoC.description}</p>
              )}
            </DialogHeader>

            <div className="min-h-0 flex-1 overflow-auto rounded-md border bg-[#F7F8F8] p-3">
              {activeLightboxUrl ? (
                <div className="flex min-h-full items-start justify-center">
                  <img
                    src={activeLightboxUrl}
                    alt={activeLightboxPoC?.title || "Preview"}
                    style={
                      typeof lightboxZoom === "number"
                        ? { width: `${lightboxZoom}%`, maxWidth: "none", height: "auto" }
                        : undefined
                    }
                    className={
                      lightboxZoom === "fit"
                        ? "max-h-[calc(92vh-11rem)] max-w-full rounded border bg-white object-contain shadow-sm"
                        : lightboxZoom === "fit-w"
                          ? "w-full max-w-[1280px] rounded border bg-white shadow-sm"
                          : "rounded border bg-white shadow-sm"
                    }
                  />
                </div>
              ) : (
                <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                  {t("Image unavailable")}
                </div>
              )}
            </div>
          </DialogContent>
        </Dialog>
      </CardContent>
    </Card>
  );
}
