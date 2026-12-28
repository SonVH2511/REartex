"use client";

import * as React from "react";
import {
  BookOpenIcon,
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
import { REIntelPanel } from "./re-intel-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { onTaskWrite } from "@/lib/task-reads";
import { useDesktopDirtySource } from "@/lib/desktop-bridge";
import {
  clearSessionReportDraft,
  ensureSessionReportDraftDirtySource,
  getCurrentReportAccount,
  getSessionReportDraft,
  setSessionReportDraft,
} from "@/lib/re-report-draft-store";
import type {
  REClientReport,
  REFlowGraph,
  REFlowTopologyDiagnostics,
  REReportFlowRecord,
  REIOC,
  REMalwareDossier,
  REReportSourceStatus,
  TaskDomain,
} from "@/lib/types";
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
  initialSubTab,
}: {
  taskId: string;
  domain?: TaskDomain;
  defaultTemplate?: string;
  initialSubTab?: { tab: string; nonce: number } | null;
}) {
  const [dump, setDump] = React.useState<{ key: string; text: string; failed?: boolean } | null>(null);
  const [dumpRevision, setDumpRevision] = React.useState(0);
  const [copied, setCopied] = React.useState(false);
  const [template, setTemplate] = React.useState<string>(defaultTemplate || "");

  // RE Malware Reporting Workbench state
  const [activeTab, setActiveTab] = React.useState<string>(
    initialSubTab?.tab || (defaultTemplate === "defensive_malware_report" ? "client" : "auto"),
  );
  React.useEffect(() => {
    if (initialSubTab?.tab) {
      setActiveTab(initialSubTab.tab);
    }
  }, [initialSubTab?.tab, initialSubTab?.nonce]);
  const [dossier, setDossier] = React.useState<REMalwareDossier>({
    iocs: [],
    c2_commands: [],
    sources: [],
    claims: [],
    ti_lookups: [],
    flow_graph: null,
    pocs: [],
    client_report: null,
  });
  const [flowSvg, setFlowSvg] = React.useState<string>("");
  const [flowJsonText, setFlowJsonText] = React.useState<string>("");
  const [flowRead, setFlowRead] = React.useState<"loading" | "ready" | "failed">("loading");
  const [savingFlow, setSavingFlow] = React.useState(false);
  const [seedingFlow, setSeedingFlow] = React.useState(false);
  const [uploadingFlowImage, setUploadingFlowImage] = React.useState(false);
  const [isCustomReportFlow, setIsCustomReportFlow] = React.useState(false);
  const flowImageInputRef = React.useRef<HTMLInputElement | null>(null);
  const [hasReportFlow, setHasReportFlow] = React.useState(false);
  const [hasExecutionFlow, setHasExecutionFlow] = React.useState(false);
  const [reportFlowSourceChanged, setReportFlowSourceChanged] = React.useState(false);
  const [reportFlowTopology, setReportFlowTopology] = React.useState<REFlowTopologyDiagnostics | null>(null);
  const [confirmOverwriteSeed, setConfirmOverwriteSeed] = React.useState(false);

  // Client report composer state — separated cleanly into saved snapshot vs live editor.
  // Live unsaved edits are mirrored in the volatile per-(account, taskId) session store so
  // switching tasks or unmounting/remounting never drops unsaved drafts (U01-R).
  const initialAccount = domain === "re" ? getCurrentReportAccount() : "__anonymous__";
  const initialDraft = domain === "re" ? getSessionReportDraft(initialAccount, taskId) : null;
  const [savedReport, setSavedReport] = React.useState<REClientReport | null>(null);
  const [reportLang, setReportLang] = React.useState<"vi" | "en">(initialDraft?.language ?? "vi");
  // Draft generation language is strictly decoupled from the current document's language (L01):
  // toggling draftLang chooses which language Draft from Dossier generates next without
  // silently relabeling or translating an existing saved report.
  const [draftLang, setDraftLang] = React.useState<"vi" | "en">(initialDraft?.language ?? "vi");
  const [reportTitle, setReportTitle] = React.useState<string>(initialDraft?.title ?? "");
  const [clientMd, setClientMd] = React.useState<string>(initialDraft?.markdown ?? "");
  const [clientView, setClientView] = React.useState<"split" | "edit" | "preview">("split");
  const [savingReport, setSavingReport] = React.useState(false);
  const [draftingReport, setDraftingReport] = React.useState(false);
  const [exportingDocx, setExportingDocx] = React.useState(false);
  const [exportingZip, setExportingZip] = React.useState(false);
  const [emptyExportAlert, setEmptyExportAlert] = React.useState<{
    kind: "docx" | "zip";
    mode: "final" | "draft";
  } | null>(null);
  const [conflictState, setConflictState] = React.useState<{
    action: "save" | "docx" | "zip";
    mode: "final" | "draft";
    message: string;
    currentReport: REClientReport | null;
  } | null>(null);
  const [assetChangedAlert, setAssetChangedAlert] = React.useState<{
    action: "save" | "docx" | "zip";
    mode: "final" | "draft";
    message: string;
    changed: string[];
    removed: string[];
    forceSave?: boolean;
  } | null>(null);
  const [unapprovedMediaAlert, setUnapprovedMediaAlert] = React.useState<{
    kind: "docx" | "zip";
    mode: "final" | "draft";
    message: string;
    unapproved: Array<{
      id: number;
      title: string;
      filename: string;
      image_version?: string;
      alt?: string;
      target?: string;
      line?: number;
      reason: string;
    }>;
  } | null>(null);
  const [citationAlert, setCitationAlert] = React.useState<{
    kind: "docx" | "zip";
    message: string;
    issues: Array<{ kind: string; line?: number; ref?: string; message: string }>;
  } | null>(null);
  const citationAlertRef = React.useRef<HTMLDivElement | null>(null);
  React.useEffect(() => {
    if (citationAlert && typeof citationAlertRef.current?.scrollIntoView === "function") {
      citationAlertRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [citationAlert]);
  const [draftPreview, setDraftPreview] = React.useState<{
    taskId: string;
    language: "vi" | "en";
    title: string;
    markdown: string;
    approvedAssets: Record<string, string>;
    requestedAtRev: number;
    hasExisting: boolean;
    excludedUnapprovedPoCs: Array<{ id: number; title: string; filename: string; behavior_group?: string }>;
    excludedUnverifiedIOCs: Array<{
      id: number;
      kind: string;
      defanged: string;
      role?: string;
      verified: boolean;
      needs_review: boolean;
      review_reason?: string;
    }>;
    sourceStatus: REReportSourceStatus | null;
  } | null>(null);
  const [sourceLoadError, setSourceLoadError] = React.useState<string | null>(null);
  const [missingMediaAlert, setMissingMediaAlert] = React.useState<{
    kind: "docx" | "zip";
    message: string;
    missing: Array<{ alt: string; target: string; line: number; reason: string }>;
    warnings: string[];
    embeddedCount: number;
  } | null>(null);

  // Monotonic refs guarding against out-of-order responses, metadata refreshes, and task switches
  const activeTaskIdRef = React.useRef<string>(taskId);
  const activeAccountRef = React.useRef<string>(initialAccount);
  const savedReportRef = React.useRef<REClientReport | null>(null);
  savedReportRef.current = savedReport;
  // Provenance of the active unsaved draft (locked to the base version the draft branched from
  // so revisiting a task after another tab wrote D never silently fast-forwards the expected hash).
  const draftBaseRef = React.useRef<{
    contentHash: string;
    bundleHash?: string;
    assetHashes?: Record<string, string>;
  } | null>(
    initialDraft
      ? {
          contentHash: initialDraft.baseContentHash || "__none__",
          bundleHash: initialDraft.baseBundleHash,
          assetHashes: initialDraft.reviewedAssetHashes ? { ...initialDraft.reviewedAssetHashes } : undefined,
        }
      : null,
  );
  // Asset digests reviewed during preview or loaded with the base report prior to saving.
  const reviewedAssetHashesRef = React.useRef<Record<string, string>>(
    initialDraft?.reviewedAssetHashes ? { ...initialDraft.reviewedAssetHashes } : {},
  );
  const editorRevRef = React.useRef<number>(initialDraft ? 1 : 0);
  const taskInitRevRef = React.useRef<number>(0);
  const hydratedTaskIdRef = React.useRef<string | null>(initialDraft ? taskId : null);
  const dossierReqSeqRef = React.useRef<number>(0);
  const latestDossierSeqRef = React.useRef<number>(0);
  // Full and Intel-only requests share a clock but commit separate slices.
  const latestIntelSeqRef = React.useRef(0);
  const latestHistorySeqRef = React.useRef(0);
  const saveReqSeqRef = React.useRef<number>(0);
  const latestSaveSeqRef = React.useRef<number>(0);
  const savedMutationSeqRef = React.useRef<number>(0);
  const flowUserEditedRef = React.useRef<boolean>(false);
  const flowWriteSeqRef = React.useRef(0);
  const flowRevisionRef = React.useRef("new");
  const [flowConflict, setFlowConflict] = React.useState<REReportFlowRecord | null>(null);
  const executionHashRef = React.useRef<string | undefined>(undefined);
  const flowSavedSeqRef = React.useRef(0);
  const editorStateRef = React.useRef<{
    taskId: string;
    lang: "vi" | "en";
    title: string;
    md: string;
    rev: number;
  }>({
    taskId,
    lang: initialDraft?.language ?? "vi",
    title: initialDraft?.title ?? "",
    md: initialDraft?.markdown ?? "",
    rev: initialDraft ? 1 : 0,
  });

  const computeIsDirty = React.useCallback(
    (lang: "vi" | "en", title: string, md: string, savedSnap: REClientReport | null): boolean => {
      if (domain !== "re") return false;
      if (savedSnap) {
        const savedLang: "vi" | "en" = savedSnap.language === "en" ? "en" : "vi";
        return (
          title.trim() !== (savedSnap.title || "").trim() ||
          md !== (savedSnap.markdown || "") ||
          lang !== savedLang
        );
      }
      return title.trim().length > 0 || md.trim().length > 0;
    },
    [domain],
  );

  const syncSessionDraft = React.useCallback(
    (targetTaskId: string, lang: "vi" | "en", title: string, md: string, savedSnap: REClientReport | null) => {
      if (domain !== "re") return;
      const acct = getCurrentReportAccount();
      activeAccountRef.current = acct;
      if (!draftBaseRef.current) {
        draftBaseRef.current = savedSnap
          ? {
              contentHash: savedSnap.content_hash || "__none__",
              bundleHash: savedSnap.bundle_hash,
              assetHashes: savedSnap.approved_assets ? { ...savedSnap.approved_assets } : undefined,
            }
          : { contentHash: "__none__" };
      }
      const mergedAssets: Record<string, string> = {
        ...(draftBaseRef.current.assetHashes ?? {}),
        ...reviewedAssetHashesRef.current,
      };
      if (computeIsDirty(lang, title, md, savedSnap)) {
        setSessionReportDraft(acct, targetTaskId, {
          language: lang,
          title,
          markdown: md,
          baseContentHash: draftBaseRef.current.contentHash || "__none__",
          baseBundleHash: draftBaseRef.current.bundleHash,
          reviewedAssetHashes: Object.keys(mergedAssets).length > 0 ? mergedAssets : undefined,
        });
      } else {
        clearSessionReportDraft(acct, targetTaskId);
      }
    },
    [domain, computeIsDirty],
  );

  React.useEffect(() => {
    if (domain === "re") {
      ensureSessionReportDraftDirtySource();
    }
  }, [domain]);

  const isClientReportDirty = React.useMemo(
    () => computeIsDirty(reportLang, reportTitle, clientMd, savedReport),
    [computeIsDirty, reportLang, reportTitle, clientMd, savedReport],
  );

  useDesktopDirtySource(`re-client-report:${taskId}`, isClientReportDirty);

  const updateReportTitle = React.useCallback(
    (next: string) => {
      editorRevRef.current += 1;
      const curTask = activeTaskIdRef.current;
      editorStateRef.current = {
        ...editorStateRef.current,
        taskId: curTask,
        title: next,
        rev: editorRevRef.current,
      };
      syncSessionDraft(curTask, editorStateRef.current.lang, next, editorStateRef.current.md, savedReportRef.current);
      setReportTitle(next);
    },
    [syncSessionDraft],
  );

  const updateClientMd = React.useCallback(
    (next: string | ((prev: string) => string)) => {
      const val = typeof next === "function" ? next(editorStateRef.current.md) : next;
      editorRevRef.current += 1;
      const curTask = activeTaskIdRef.current;
      editorStateRef.current = {
        ...editorStateRef.current,
        taskId: curTask,
        md: val,
        rev: editorRevRef.current,
      };
      syncSessionDraft(curTask, editorStateRef.current.lang, editorStateRef.current.title, val, savedReportRef.current);
      if (val.trim()) {
        setEmptyExportAlert(null);
      }
      setClientMd(val);
    },
    [syncSessionDraft],
  );

  const hydrateEditorFromSaved = React.useCallback((rep: REClientReport | null, targetTaskId: string) => {
    const lang: "vi" | "en" = rep?.language === "en" ? "en" : "vi";
    const title = rep?.title || "";
    const md = rep?.markdown || "";
    editorRevRef.current += 1;
    editorStateRef.current = {
      taskId: targetTaskId,
      lang,
      title,
      md,
      rev: editorRevRef.current,
    };
    hydratedTaskIdRef.current = targetTaskId;
    draftBaseRef.current = rep
      ? {
          contentHash: rep.content_hash || "__none__",
          bundleHash: rep.bundle_hash,
          assetHashes: rep.approved_assets ? { ...rep.approved_assets } : undefined,
        }
      : { contentHash: "__none__" };
    reviewedAssetHashesRef.current = rep?.approved_assets ? { ...rep.approved_assets } : {};
    clearSessionReportDraft(getCurrentReportAccount(), targetTaskId);
    setReportLang(lang);
    setDraftLang(lang);
    setReportTitle(title);
    setClientMd(md);
    setEmptyExportAlert(null);
    setConflictState(null);
    setAssetChangedAlert(null);
    setUnapprovedMediaAlert(null);
    setCitationAlert(null);
  }, []);

  // Authenticated blob URLs for previewing flow & PoC images inside Markdown & Gallery
  const [pocPreview, setPocPreview] = React.useState<{
    task: string;
    rows: typeof dossier.pocs;
    urls: Record<string, string>;
  } | null>(null);
  const pocUrls = React.useMemo<Record<string, string>>(
    () => pocPreview?.task === taskId && pocPreview.rows === dossier.pocs ? pocPreview.urls : {},
    [pocPreview, taskId, dossier.pocs],
  );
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
  const [iocEvidenceRef, setIocEvidenceRef] = React.useState("");
  const [editingIocId, setEditingIocId] = React.useState<number | null>(null);
  const [editIocStage, setEditIocStage] = React.useState("");
  const [editIocRole, setEditIocRole] = React.useState("");
  const [editIocCondition, setEditIocCondition] = React.useState("");
  const [editIocEvidenceRef, setEditIocEvidenceRef] = React.useState("");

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

  // The generated Markdown is only used by Tech Dump. Keep the last result
  // in this mounted view, separate from the editable client report.
  const showDump = domain !== "re" || activeTab === "auto";
  const dumpKey = JSON.stringify([initialAccount, taskId, domain, template, dumpRevision]);
  React.useEffect(() => {
    if (domain !== "re") return;
    return onTaskWrite((task, groups) => {
      if (task === encodeURIComponent(taskId) && groups.includes("report")) {
        setDumpRevision((revision) => revision + 1);
      }
    });
  }, [domain, taskId]);
  const loading = dump?.key !== dumpKey;
  const report = dump?.key === dumpKey ? dump.text : "";
  React.useEffect(() => {
    if (!showDump || !loading) return;
    let active = true;
    api.report(taskId, domain === "re" && template ? template : undefined)
      .then((text) => {
        if (active) setDump({ key: dumpKey, text });
      })
      .catch(() => {
        if (active) setDump({ key: dumpKey, text: "", failed: true });
      });
    return () => {
      active = false;
    };
  }, [domain, dumpKey, loading, showDump, taskId, template]);

  const loadDossier = React.useCallback(
    async (opts?: { metadataOnly?: boolean }) => {
      if (domain !== "re") return;
      const reqTaskId = taskId;
      const reqSeq = ++dossierReqSeqRef.current;
      const startMutationSeq = savedMutationSeqRef.current;
      const startFlowSeq = flowSavedSeqRef.current;
      try {
        // A failed read must not offer an unrelated graph as an editable replacement.
        // Older servers lack the dedicated route. All other errors require a retry.
        const graphs = (async () => {
          let rfResp: Awaited<ReturnType<typeof api.reGetReportFlow>> | null = null;
          try {
            rfResp = await api.reGetReportFlow?.(reqTaskId);
          } catch (error) {
            const status = (error as { status?: number })?.status;
            if (status !== 404 && status !== 405) throw error;
          }
          const fallbackFgResp =
            rfResp?.report_flow || rfResp?.has_execution_flow === false || reqTaskId !== activeTaskIdRef.current
              ? null
              : await api.reGetFlowGraph?.(reqTaskId);
          return { rfResp, fallbackFgResp };
        })().catch(() => null);
        const [d, flowResult] = await Promise.all([api.reGetMalwareDossier(reqTaskId), graphs]);
        // Drop responses belonging to a previous task or superseded by a newer dossier fetch.
        if (reqTaskId !== activeTaskIdRef.current || reqSeq < latestDossierSeqRef.current) {
          return;
        }
        latestDossierSeqRef.current = reqSeq;
        setSourceLoadError(null);
        const keepSources = reqSeq < latestIntelSeqRef.current;
        const keepHistory = reqSeq < latestHistorySeqRef.current;
        if (!keepSources) latestIntelSeqRef.current = reqSeq;
        if (!keepHistory) latestHistorySeqRef.current = reqSeq;
        setDossier((prev) => ({
          ...d,
          ...(keepSources ? { sources: prev.sources, claims: prev.claims } : {}),
          ...(keepHistory ? { ti_lookups: prev.ti_lookups } : {}),
        }));
        // Even a 404 cannot imply "no graph" when the dossier contains one.
        if (startFlowSeq === flowSavedSeqRef.current && flowResult && (flowResult.rfResp?.report_flow || !d.report_flow)) {
          setFlowRead("ready");
          const { rfResp, fallbackFgResp } = flowResult;
          const activeRF = rfResp?.report_flow ?? null;
          setHasReportFlow(Boolean(activeRF));
          setIsCustomReportFlow(Boolean(rfResp?.is_custom_diagram || activeRF?.is_custom_diagram));
          setHasExecutionFlow(Boolean(rfResp?.has_execution_flow || fallbackFgResp?.flow_graph));
          setReportFlowSourceChanged(Boolean(rfResp?.source_changed || activeRF?.source_changed));
          setReportFlowTopology(rfResp?.topology ?? activeRF?.topology ?? null);
          setFlowSvg((activeRF ? rfResp?.svg : fallbackFgResp?.svg) || "");
          executionHashRef.current = rfResp?.current_execution_hash || activeRF?.current_execution_hash;
          if (!flowUserEditedRef.current) {
            // Background refreshes must never rebase a dirty draft onto a newer revision.
            flowRevisionRef.current = activeRF?.revision || activeRF?.updated_at || "new";
            if (activeRF?.graph) {
              setFlowJsonText(JSON.stringify(activeRF.graph, null, 2));
            } else if (fallbackFgResp?.flow_graph) {
              setFlowJsonText(JSON.stringify(fallbackFgResp.flow_graph, null, 2));
            } else {
              setFlowJsonText(JSON.stringify(STARTER_FLOW, null, 2));
            }
          }
        } else if (startFlowSeq === flowSavedSeqRef.current) {
          setFlowRead("failed");
        }
        // Only update saved snapshot if no newer local Save completed while this GET was in flight.
        if (startMutationSeq === savedMutationSeqRef.current) {
          savedReportRef.current = d.client_report ?? null;
          setSavedReport(d.client_report ?? null);
        }
        // Check if an unsaved volatile session draft exists for this (account, taskId).
        const sessionDraft = getSessionReportDraft(getCurrentReportAccount(), reqTaskId);
        if (sessionDraft) {
          // Preserve the draft's original base version provenance — NEVER silently fast-forward
          // draftBaseRef to a newer server version D written by another session while away!
          if (!draftBaseRef.current) {
            draftBaseRef.current = {
              contentHash: sessionDraft.baseContentHash || "__none__",
              bundleHash: sessionDraft.baseBundleHash,
              assetHashes: sessionDraft.reviewedAssetHashes ? { ...sessionDraft.reviewedAssetHashes } : undefined,
            };
          }
          if (sessionDraft.reviewedAssetHashes && Object.keys(reviewedAssetHashesRef.current).length === 0) {
            reviewedAssetHashesRef.current = { ...sessionDraft.reviewedAssetHashes };
          }
          const latestServer = savedReportRef.current;
          if (!computeIsDirty(sessionDraft.language, sessionDraft.title, sessionDraft.markdown, latestServer)) {
            clearSessionReportDraft(getCurrentReportAccount(), reqTaskId);
            draftBaseRef.current = latestServer
              ? {
                  contentHash: latestServer.content_hash || "__none__",
                  bundleHash: latestServer.bundle_hash,
                  assetHashes: latestServer.approved_assets ? { ...latestServer.approved_assets } : undefined,
                }
              : { contentHash: "__none__" };
            reviewedAssetHashesRef.current = latestServer?.approved_assets ? { ...latestServer.approved_assets } : {};
          } else {
            const serverHash = latestServer?.content_hash || "__none__";
            if (sessionDraft.baseContentHash && serverHash !== sessionDraft.baseContentHash) {
              setConflictState({
                action: "save",
                mode: "final",
                message: t(
                  "Another session updated this report while you were editing this draft. Your local draft is preserved; reload the latest version or confirm overwrite.",
                ),
                currentReport: latestServer,
              });
            }
          }
          hydratedTaskIdRef.current = reqTaskId;
          return;
        }
        // Metadata refreshes (PoCs, IOCs, C2, Flow, post-Save) NEVER overwrite live editor text.
        // Initial load for a task hydrates editor only if the user has not already started editing.
        if (
          !opts?.metadataOnly &&
          hydratedTaskIdRef.current !== reqTaskId &&
          editorRevRef.current === taskInitRevRef.current
        ) {
          hydratedTaskIdRef.current = reqTaskId;
          if (d.client_report) {
            hydrateEditorFromSaved(d.client_report, reqTaskId);
          } else {
            draftBaseRef.current = { contentHash: "__none__" };
            reviewedAssetHashesRef.current = {};
          }
        }
      } catch (err) {
        // Preserve last good dossier, saved report, and live editor on source read error,
        // while clearly warning the editor instead of mistaking read failure for empty data (C07).
        if (reqTaskId === activeTaskIdRef.current && reqSeq >= latestDossierSeqRef.current) {
          latestDossierSeqRef.current = reqSeq;
          setFlowRead("failed");
          setSourceLoadError(
            (err as Error)?.message ||
              t("Failed to load dossier sources; last loaded data and unsaved edits have been preserved."),
          );
        }
      }
    },
    [domain, taskId, hydrateEditorFromSaved, computeIsDirty],
  );

  // Lightweight refresh for Intel & Sources mutations so adding/editing a source,
  // claim, or TI lookup does not re-fetch Flow graphs, PoCs, Markdown, or Facts.
  const refreshIntelOnly = React.useCallback(async (scope?: "sources" | "history") => {
    if (domain !== "re") return;
    const reqSeq = ++dossierReqSeqRef.current;
    try {
      const [sources, claims, history] = await Promise.all([
        scope !== "history" ? api.reListIntelSources(taskId) : undefined,
        scope !== "history" ? api.reListIntelClaims(taskId) : undefined,
        scope !== "sources" ? api.reListTILookups(taskId) : undefined,
      ]);
      if (taskId !== activeTaskIdRef.current) return;
      const useSources = scope !== "history" && reqSeq >= latestIntelSeqRef.current;
      const useHistory = scope !== "sources" && reqSeq >= latestHistorySeqRef.current;
      if (useSources) latestIntelSeqRef.current = reqSeq;
      if (useHistory) latestHistorySeqRef.current = reqSeq;
      setDossier((prev) => ({
        ...prev,
        ...(useSources ? { sources: sources ?? [], claims: claims ?? [] } : {}),
        ...(useHistory ? { ti_lookups: history ?? [] } : {}),
      }));
    } catch {
      if (taskId === activeTaskIdRef.current && reqSeq === dossierReqSeqRef.current) {
        await loadDossier({ metadataOnly: true });
      }
    }
  }, [domain, taskId, loadDossier]);

  React.useEffect(() => {
    if (domain !== "re") return;
    const acct = getCurrentReportAccount();
    if (activeTaskIdRef.current !== taskId || activeAccountRef.current !== acct) {
      activeTaskIdRef.current = taskId;
      activeAccountRef.current = acct;
      const restoredDraft = getSessionReportDraft(acct, taskId);
      editorRevRef.current += 1;
      taskInitRevRef.current = restoredDraft ? editorRevRef.current - 1 : editorRevRef.current;
      hydratedTaskIdRef.current = restoredDraft ? taskId : null;
      dossierReqSeqRef.current += 1;
      latestDossierSeqRef.current = dossierReqSeqRef.current;
      latestIntelSeqRef.current = dossierReqSeqRef.current;
      latestHistorySeqRef.current = dossierReqSeqRef.current;
      saveReqSeqRef.current += 1;
      latestSaveSeqRef.current = saveReqSeqRef.current;
      savedMutationSeqRef.current += 1;
      flowUserEditedRef.current = false;
      savedReportRef.current = null;
      draftBaseRef.current = restoredDraft
        ? {
            contentHash: restoredDraft.baseContentHash || "__none__",
            bundleHash: restoredDraft.baseBundleHash,
            assetHashes: restoredDraft.reviewedAssetHashes ? { ...restoredDraft.reviewedAssetHashes } : undefined,
          }
        : null;
      reviewedAssetHashesRef.current = restoredDraft?.reviewedAssetHashes
        ? { ...restoredDraft.reviewedAssetHashes }
        : {};
      const nextLang: "vi" | "en" = restoredDraft?.language ?? "vi";
      const nextTitle = restoredDraft?.title ?? "";
      const nextMd = restoredDraft?.markdown ?? "";
      editorStateRef.current = {
        taskId,
        lang: nextLang,
        title: nextTitle,
        md: nextMd,
        rev: editorRevRef.current,
      };
      setSavedReport(null);
      setReportLang(nextLang);
      setDraftLang(nextLang);
      setReportTitle(nextTitle);
      setClientMd(nextMd);
      setDossier({
        iocs: [],
        c2_commands: [],
        sources: [],
        claims: [],
        ti_lookups: [],
        flow_graph: null,
        pocs: [],
        client_report: null,
      });
      flowWriteSeqRef.current++;
      flowRevisionRef.current = "new";
      setFlowConflict(null);
      executionHashRef.current = undefined;
      setUploadingFlowImage(false);
      setIsCustomReportFlow(false);
      setSavingFlow(false);
      setSeedingFlow(false);
      setFlowRead("loading");
      setFlowSvg("");
      setFlowJsonText("");
      setHasReportFlow(false);
      setHasExecutionFlow(false);
      setReportFlowSourceChanged(false);
      setReportFlowTopology(null);
      setConfirmOverwriteSeed(false);
      setEmptyExportAlert(null);
      setConflictState(null);
      setAssetChangedAlert(null);
      setUnapprovedMediaAlert(null);
      setCitationAlert(null);
      setDraftPreview(null);
      setMissingMediaAlert(null);
      setSourceLoadError(null);
      setEditingIocId(null);
    }
    void loadDossier({ metadataOnly: false });
  }, [domain, taskId, initialAccount, loadDossier]);

  // Create authenticated object URLs for PoC gallery & inline Markdown preview (loaded concurrently)
  React.useEffect(() => {
    if (domain !== "re") return;
    let alive = true;
    const created: string[] = [];
    (async () => {
      const entries = await Promise.all(
        dossier.pocs.map(async (p) => {
          try {
            const url = await api.reFetchAuthedBlobUrl(
              `/api/tasks/${encodeURIComponent(taskId)}/re/pocs/${p.id}/image?version=${encodeURIComponent(p.image_version ?? "")}`,
            );
            return { filename: p.filename, url };
          } catch {
            return null;
          }
        }),
      );
      if (!alive) {
        for (const e of entries) {
          if (e?.url) URL.revokeObjectURL(e.url);
        }
        return;
      }
      const next: Record<string, string> = {};
      for (const e of entries) {
        if (!e) continue;
        created.push(e.url);
        next[e.filename] = e.url;
      }
      setPocPreview({ task: taskId, rows: dossier.pocs, urls: next });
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

  const previewImageUrls = React.useMemo(() => {
    const urls = new Map<string, string>();
    const add = (name: string, url: string) => {
      urls.set("assets/" + name, url);
      urls.set(name, url); // Older drafts used bare filenames.
    };
    for (const [name, url] of Object.entries(pocUrls)) add(name, url);
    if (flowSvgBlobUrl) {
      add("flow.svg", flowSvgBlobUrl);
      add("flow.png", flowSvgBlobUrl);
      if (hasReportFlow) {
        add("report_flow.svg", flowSvgBlobUrl);
        add("report_flow.png", flowSvgBlobUrl);
      }
    }
    return urls;
  }, [flowSvgBlobUrl, hasReportFlow, pocUrls]);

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

  type ClientReportApiError = Error & {
    status?: number;
    payload?: {
      code?: string;
      error?: string;
      current_client_report?: REClientReport | null;
      changed_assets?: string[];
      removed_assets?: string[];
      unapproved_images?: Array<{
        id: number;
        title: string;
        filename: string;
        image_version?: string;
        alt?: string;
        target?: string;
        line?: number;
        reason: string;
      }>;
      missing_images?: Array<{ alt: string; target: string; line: number; reason: string }>;
      asset_warnings?: string[];
      embedded_count?: number;
      citation_audit?: {
        ok?: boolean;
        unresolved_numbers?: number[];
        raw_internal_tokens?: string[];
        broken_internal_refs?: string[];
        missing_in_export?: number[];
        export_discrepancies?: string[];
        issues?: Array<{ kind: string; line?: number; ref?: string; message: string }>;
      };
    };
  };

  async function handleDraftClientReport(targetLang?: "vi" | "en") {
    const reqTaskId = taskId;
    const reqRev = editorRevRef.current;
    const reqLang: "vi" | "en" = targetLang ?? draftLang;
    const hadExisting = Boolean(
      editorStateRef.current.md.trim() || savedReportRef.current?.markdown?.trim(),
    );
    setDraftingReport(true);
    setEmptyExportAlert(null);
    try {
      // Always request an unsaved preview (save: false) so Draft from Dossier never
      // overwrites the saved DB copy or live editor without explicit confirmation.
      const rep = await api.reDraftClientReport(reqTaskId, reqLang, false);
      if (reqTaskId !== activeTaskIdRef.current) return;
      const previewLang: "vi" | "en" = rep.language === "en" ? "en" : "vi";
      const previewApprovedAssets: Record<string, string> = rep.approved_assets ? { ...rep.approved_assets } : {};
      const excludedPoCs = rep.excluded_unapproved_pocs ?? [];
      const excludedIOCs = rep.excluded_unverified_iocs ?? [];
      const srcStatus = rep.source_status ?? null;
      const sourceIncomplete = Boolean(srcStatus && !srcStatus.complete);
      const editedMidFlight = editorRevRef.current !== reqRev;
      if (!hadExisting && !editedMidFlight && excludedPoCs.length === 0 && excludedIOCs.length === 0 && !sourceIncomplete) {
        editorRevRef.current += 1;
        editorStateRef.current = {
          taskId: reqTaskId,
          lang: previewLang,
          title: rep.title || "",
          md: rep.markdown || "",
          rev: editorRevRef.current,
        };
        hydratedTaskIdRef.current = reqTaskId;
        reviewedAssetHashesRef.current = {
          ...(draftBaseRef.current?.assetHashes ?? savedReportRef.current?.approved_assets ?? {}),
          ...previewApprovedAssets,
        };
        syncSessionDraft(reqTaskId, previewLang, rep.title || "", rep.markdown || "", savedReportRef.current);
        setReportLang(previewLang);
        setDraftLang(previewLang);
        setReportTitle(rep.title || "");
        setClientMd(rep.markdown || "");
        toast.success(t("Draft generated into editor (unsaved)"));
        return;
      }
      setDraftPreview({
        taskId: reqTaskId,
        language: previewLang,
        title: rep.title || "",
        markdown: rep.markdown || "",
        approvedAssets: previewApprovedAssets,
        requestedAtRev: reqRev,
        hasExisting: hadExisting,
        excludedUnapprovedPoCs: excludedPoCs,
        excludedUnverifiedIOCs: excludedIOCs,
        sourceStatus: srcStatus,
      });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDraftingReport(false);
    }
  }

  function applyDraftPreview() {
    if (!draftPreview || draftPreview.taskId !== activeTaskIdRef.current) {
      setDraftPreview(null);
      return;
    }
    editorRevRef.current += 1;
    editorStateRef.current = {
      taskId: draftPreview.taskId,
      lang: draftPreview.language,
      title: draftPreview.title,
      md: draftPreview.markdown,
      rev: editorRevRef.current,
    };
    hydratedTaskIdRef.current = draftPreview.taskId;
    reviewedAssetHashesRef.current = {
      ...(draftBaseRef.current?.assetHashes ?? savedReportRef.current?.approved_assets ?? {}),
      ...draftPreview.approvedAssets,
    };
    syncSessionDraft(
      draftPreview.taskId,
      draftPreview.language,
      draftPreview.title,
      draftPreview.markdown,
      savedReportRef.current,
    );
    setReportLang(draftPreview.language);
    setDraftLang(draftPreview.language);
    setReportTitle(draftPreview.title);
    setClientMd(draftPreview.markdown);
    setEmptyExportAlert(null);
    setConflictState(null);
    setAssetChangedAlert(null);
    setUnapprovedMediaAlert(null);
    setCitationAlert(null);
    setDraftPreview(null);
    toast.success(t("Draft applied to editor (review and click Save to persist)"));
  }

  function restoreSavedReport() {
    const saved = savedReportRef.current;
    if (!saved) {
      hydrateEditorFromSaved(null, activeTaskIdRef.current);
      toast.success(t("Discarded unsaved draft"));
      return;
    }
    hydrateEditorFromSaved(saved, activeTaskIdRef.current);
    toast.success(t("Restored last saved report"));
  }

  async function saveCurrentClientReport(opts?: {
    force?: boolean;
    reapproveAssets?: boolean;
    conflictAction?: "save" | "docx" | "zip";
    conflictMode?: "final" | "draft";
    silentSuccess?: boolean;
  }): Promise<REClientReport | null> {
    const reqTaskId = taskId;
    const reqAccount = getCurrentReportAccount();
    const snap = { ...editorStateRef.current };
    const reqSeq = ++saveReqSeqRef.current;
    const savedSnap = savedReportRef.current;
    const baseRef = draftBaseRef.current;
    const expectedHash = opts?.force
      ? undefined
      : baseRef?.contentHash || savedSnap?.content_hash || "__none__";
    const baseBundle = baseRef ? baseRef.bundleHash : savedSnap?.bundle_hash;
    const expectedBundleHash =
      !opts?.force && !opts?.reapproveAssets && baseBundle ? baseBundle : undefined;
    const mergedExpectedAssets: Record<string, string> = {
      ...(baseRef?.assetHashes ?? savedSnap?.approved_assets ?? {}),
      ...reviewedAssetHashesRef.current,
    };
    const expectedAssetHashes =
      !opts?.reapproveAssets && Object.keys(mergedExpectedAssets).length > 0
        ? mergedExpectedAssets
        : undefined;
    setSavingReport(true);
    try {
      const saved = await api.reSaveClientReport(reqTaskId, {
        language: snap.lang,
        title: snap.title.trim(),
        markdown: snap.md,
        updated_by: "analyst",
        ...(expectedHash ? { expected_content_hash: expectedHash } : {}),
        ...(expectedBundleHash ? { expected_bundle_hash: expectedBundleHash } : {}),
        ...(expectedAssetHashes ? { expected_asset_hashes: expectedAssetHashes } : {}),
        ...(opts?.reapproveAssets ? { reapprove_assets: true } : {}),
        ...(opts?.force ? { force: true } : {}),
      });
      if (reqTaskId !== activeTaskIdRef.current || reqSeq < latestSaveSeqRef.current) {
        return null;
      }
      latestSaveSeqRef.current = reqSeq;
      savedMutationSeqRef.current += 1;
      savedReportRef.current = saved;
      draftBaseRef.current = {
        contentHash: saved.content_hash || "__none__",
        bundleHash: saved.bundle_hash,
        assetHashes: saved.approved_assets ? { ...saved.approved_assets } : undefined,
      };
      setSavedReport(saved);
      setDossier((prev) => ({ ...prev, client_report: saved }));
      setConflictState(null);
      setAssetChangedAlert(null);
      setEmptyExportAlert(null);
      // Only clear session draft and synchronize normalized title when the user did NOT
      // continue typing while the save request was in flight; otherwise preserve newer live edits!
      if (editorRevRef.current === snap.rev) {
        reviewedAssetHashesRef.current = saved.approved_assets ? { ...saved.approved_assets } : {};
        clearSessionReportDraft(reqAccount, reqTaskId);
        editorStateRef.current = {
          ...editorStateRef.current,
          title: saved.title || "",
        };
        setReportTitle(saved.title || "");
      } else {
        reviewedAssetHashesRef.current = {
          ...(saved.approved_assets ?? {}),
          ...reviewedAssetHashesRef.current,
        };
        syncSessionDraft(
          reqTaskId,
          editorStateRef.current.lang,
          editorStateRef.current.title,
          editorStateRef.current.md,
          saved,
        );
      }
      if (!opts?.silentSuccess) {
        toast.success(t("Client report saved"));
      }
      return saved;
    } catch (e) {
      if (reqTaskId !== activeTaskIdRef.current) return null;
      const err = e as ClientReportApiError;
      if (err.status === 409 && err.payload?.code === "report_asset_changed") {
        setAssetChangedAlert({
          action: opts?.conflictAction ?? "save",
          mode: opts?.conflictMode ?? "final",
          message: err.payload.error || err.message,
          changed: err.payload.changed_assets ?? [],
          removed: err.payload.removed_assets ?? [],
          forceSave: Boolean(opts?.force),
        });
        toast.error(t("Referenced images or Flow changed since approval — review before saving."));
      } else if (err.status === 409 && err.payload?.code === "report_version_conflict") {
        setConflictState({
          action: opts?.conflictAction ?? "save",
          mode: opts?.conflictMode ?? "final",
          message: err.payload.error || err.message,
          currentReport: err.payload.current_client_report ?? null,
        });
        toast.error(t("Report changed in another session — review conflict before overwriting."));
      } else {
        toast.error(err.message);
      }
      return null;
    } finally {
      setSavingReport(false);
    }
  }

  async function handleSaveClientReport(opts?: { force?: boolean; reapproveAssets?: boolean }) {
    await saveCurrentClientReport({
      force: opts?.force,
      reapproveAssets: opts?.reapproveAssets,
      conflictAction: "save",
    });
  }

  async function handleExportClientReport(
    kind: "docx" | "zip",
    mode: "final" | "draft" = "final",
    opts?: { forceSave?: boolean; reapproveAssets?: boolean },
  ) {
    const snap = { ...editorStateRef.current };
    // E02: Never skip save and silently download stale DB version A or auto-draft when editor is blank!
    if (!snap.md.trim()) {
      setEmptyExportAlert({ kind, mode });
      toast.error(t("Cannot export an empty report. Restore the saved version or generate a preview draft first."));
      return;
    }

    const setBusy = kind === "docx" ? setExportingDocx : setExportingZip;
    setBusy(true);
    setEmptyExportAlert(null);
    try {
      const savedSnap = savedReportRef.current;
      const savedLang: "vi" | "en" = savedSnap?.language === "en" ? "en" : "vi";
      const dirtyNow =
        !savedSnap ||
        !savedSnap.content_hash ||
        snap.title.trim() !== (savedSnap.title || "").trim() ||
        snap.md !== (savedSnap.markdown || "") ||
        snap.lang !== savedLang;

      let pinnedHash = savedSnap?.content_hash || "";
      let pinnedBundleHash = savedSnap?.bundle_hash || "";
      if (dirtyNow || opts?.forceSave || opts?.reapproveAssets) {
        const saved = await saveCurrentClientReport({
          force: opts?.forceSave,
          reapproveAssets: opts?.reapproveAssets,
          conflictAction: kind,
          conflictMode: mode,
          silentSuccess: true,
        });
        if (!saved) {
          // Save failed, conflicted (409), or task switched — abort export cleanly preserving edits!
          return;
        }
        if (editorRevRef.current !== snap.rev) {
          toast.error(t("Report was edited while saving; review your latest changes and export again."));
          return;
        }
        pinnedHash = saved.content_hash || "";
        pinnedBundleHash = saved.bundle_hash || "";
      }

      const modeQS = mode === "draft" ? "&mode=draft" : "";
      const hashQS = pinnedHash ? `&expected_content_hash=${encodeURIComponent(pinnedHash)}` : "";
      const bundleQS = pinnedBundleHash ? `&expected_bundle_hash=${encodeURIComponent(pinnedBundleHash)}` : "";
      const endpoint = kind === "docx" ? "docx" : "bundle.zip";
      const ext = kind === "docx" ? "docx" : "zip";
      const fn = await api.reDownloadFile(
        `/api/tasks/${encodeURIComponent(taskId)}/re/client-report/export/${endpoint}?lang=${snap.lang}${modeQS}${hashQS}${bundleQS}`,
        `task_${taskId}_malware_report.${ext}`,
      );
      setMissingMediaAlert(null);
      setConflictState(null);
      setAssetChangedAlert(null);
      setUnapprovedMediaAlert(null);
      setCitationAlert(null);
      toast.success(
        mode === "draft"
          ? kind === "docx"
            ? t("Exported draft file (with placeholders): {name} — export succeeded; review report claims before delivery.", { name: fn })
            : t("Exported draft bundle: {name} — export succeeded; review report claims before delivery.", { name: fn })
          : t("Exported file {name} — export succeeded; verify report claims and scope before client delivery.", { name: fn }),
      );
    } catch (e) {
      const err = e as ClientReportApiError;
      if (err.status === 409 && err.payload?.code === "report_asset_changed") {
        setAssetChangedAlert({
          action: kind,
          mode,
          message: err.payload.error || err.message,
          changed: err.payload.changed_assets ?? [],
          removed: err.payload.removed_assets ?? [],
        });
        toast.error(t("Export blocked: referenced images or Flow diagram changed since approval."));
      } else if (err.status === 409 && err.payload?.code === "report_version_conflict") {
        setConflictState({
          action: kind,
          mode,
          message: err.payload.error || err.message,
          currentReport: err.payload.current_client_report ?? null,
        });
        toast.error(t("Export blocked: another session modified the saved report."));
      } else if (
        err.status === 422 &&
        (err.payload?.code === "invalid_report_citations" || err.payload?.code === "missing_export_citations")
      ) {
        const audit = err.payload.citation_audit;
        const issues: Array<{ kind: string; line?: number; ref?: string; message: string }> =
          audit?.issues && audit.issues.length > 0
            ? audit.issues
            : [
                ...(audit?.unresolved_numbers ?? []).map((n) => ({
                  kind: "unresolved_number",
                  ref: `[${n}]`,
                  message: `Citation [${n}] has no matching entry in the reference table`,
                })),
                ...(audit?.raw_internal_tokens ?? []).map((tok) => ({
                  kind: "raw_internal_token",
                  ref: tok,
                  message: `Unrendered internal reference ${tok} remains in body prose`,
                })),
                ...(audit?.export_discrepancies ?? []).map((msg) => ({
                  kind: "export_discrepancy",
                  message: msg,
                })),
              ];
        setCitationAlert({
          kind,
          message: err.payload.error || err.message,
          issues,
        });
        toast.error(t("Export blocked: broken or missing citations — fix the highlighted lines or export a draft."));
      } else if (err.status === 422 && err.payload?.code === "unapproved_evidence_media") {
        setUnapprovedMediaAlert({
          kind,
          mode,
          message: err.payload.error || err.message,
          unapproved: err.payload.unapproved_images ?? [],
        });
        toast.error(t("Export blocked: report references internal/unapproved PoC images."));
      } else if (err.status === 422 && err.payload?.code === "missing_evidence_media") {
        setMissingMediaAlert({
          kind,
          message: err.payload.error || err.message,
          missing: err.payload.missing_images ?? [],
          warnings: err.payload.asset_warnings ?? [],
          embeddedCount: err.payload.embedded_count ?? 0,
        });
        toast.error(
          kind === "docx"
            ? t("Missing required evidence images — review list before delivering to client.")
            : t("Missing required evidence images — review list before exporting bundle."),
        );
      } else {
        toast.error(err.message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadDocx(mode: "final" | "draft" = "final") {
    await handleExportClientReport("docx", mode);
  }

  async function handleDownloadBundle(mode: "final" | "draft" = "final") {
    await handleExportClientReport("zip", mode);
  }

  async function handleResolveConflictReload() {
    if (conflictState?.currentReport) {
      savedReportRef.current = conflictState.currentReport;
      setSavedReport(conflictState.currentReport);
      setDossier((prev) => ({ ...prev, client_report: conflictState.currentReport }));
      hydrateEditorFromSaved(conflictState.currentReport, activeTaskIdRef.current);
      toast.success(t("Reloaded latest saved report"));
      return;
    }
    setConflictState(null);
    const fresh = await api.reGetClientReport(taskId).catch(() => null);
    if (taskId !== activeTaskIdRef.current) return;
    savedReportRef.current = fresh;
    setSavedReport(fresh);
    hydrateEditorFromSaved(fresh, activeTaskIdRef.current);
    toast.success(t("Reloaded latest saved report"));
  }

  async function handleResolveConflictOverwrite() {
    const action = conflictState?.action ?? "save";
    const mode = conflictState?.mode ?? "final";
    if (action === "docx" || action === "zip") {
      await handleExportClientReport(action, mode, { forceSave: true });
    } else {
      await handleSaveClientReport({ force: true });
    }
  }

  async function handleReapproveChangedAssets() {
    const action = assetChangedAlert?.action ?? "save";
    const mode = assetChangedAlert?.mode ?? "final";
    const force = Boolean(assetChangedAlert?.forceSave);
    if (action === "docx" || action === "zip") {
      await handleExportClientReport(action, mode, { forceSave: force, reapproveAssets: true });
    } else {
      await handleSaveClientReport({ force, reapproveAssets: true });
    }
  }

  async function handleApproveUnapprovedPoCs() {
    if (!unapprovedMediaAlert) return;
    try {
      for (const item of unapprovedMediaAlert.unapproved) {
        await api.reSetPoCApproval(taskId, item.id, true, item.image_version);
      }
      setUnapprovedMediaAlert(null);
      toast.success(t("Approved listed PoC(s) for client delivery — re-save or export to lock snapshot."));
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function handleRemoveUnapprovedRefsFromEditor() {
    if (!unapprovedMediaAlert) return;
    const blocked = new Set(unapprovedMediaAlert.unapproved.map((u) => u.filename));
    updateClientMd((prev) =>
      prev
        .split("\n")
        .filter((line) => {
          const m = line.trim().match(/^!\[([^\]]*)\]\(([^)]+)\)\s*$/);
          if (!m) return true;
          const target = m[2].trim().split(/\s+/)[0] || "";
          const base = target.split("/").pop() || target;
          return !blocked.has(base);
        })
        .join("\n"),
    );
    setUnapprovedMediaAlert(null);
    toast.success(t("Removed unapproved image reference(s) from editor; review surrounding captions before saving."));
  }

  async function handleAddIOC() {
    if (!iocValue.trim()) {
      toast.error(t("Enter an IOC value"));
      return;
    }
    try {
      // C06 / V01: Separate saving an IOC from verifying it — manual entries default to unverified.
      await api.reUpsertIOC(taskId, {
        kind: iocKind,
        value: iocValue.trim(),
        stage: iocStage.trim() || undefined,
        role: iocRole.trim() || undefined,
        condition: iocCondition.trim() || undefined,
        evidence_ref: iocEvidenceRef.trim() || undefined,
        verified: false,
      });
      setIocValue("");
      setIocRole("");
      setIocCondition("");
      setIocEvidenceRef("");
      toast.success(t("IOC saved as unverified (verify with evidence reference before client delivery)"));
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function isIOCFullyVerified(i: REIOC): boolean {
    const hasBasis =
      Boolean(i.evidence_ref?.trim()) &&
      Boolean(i.role?.trim() || i.stage?.trim() || i.condition?.trim() || i.verification_scope?.trim());
    return Boolean(i.verified) && hasBasis && !i.needs_review && !i.review_reason?.trim();
  }

  async function handleToggleIOCVerified(i: REIOC) {
    const currentlyVerified = isIOCFullyVerified(i);
    const nextVerified = !currentlyVerified;
    try {
      await api.reUpdateIOC(taskId, i.id, { verified: nextVerified });
      toast.success(
        nextVerified
          ? t("IOC marked verified for client reports")
          : t("IOC marked unverified for editorial review"),
      );
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function startEditIOC(i: REIOC) {
    setEditingIocId(i.id);
    setEditIocStage(i.stage || "");
    setEditIocRole(i.role || "");
    setEditIocCondition(i.condition || "");
    setEditIocEvidenceRef(i.evidence_ref || "");
  }

  async function handleSaveIOCEdit(iocId: number) {
    try {
      const updated = await api.reUpdateIOC(taskId, iocId, {
        stage: editIocStage.trim(),
        role: editIocRole.trim(),
        condition: editIocCondition.trim(),
        evidence_ref: editIocEvidenceRef.trim(),
      });
      setEditingIocId(null);
      if (updated.needs_review || updated.review_reason) {
        toast.info(t("IOC updated; prior verification was cleared for re-review."));
      } else {
        toast.success(t("IOC saved"));
      }
      void loadDossier({ metadataOnly: true });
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
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function showFlowError(error: unknown) {
    const err = error as Error & { status?: number; payload?: { code?: string; report_flow?: REReportFlowRecord } };
    if (err.status === 409 && err.payload?.report_flow) {
      setConfirmOverwriteSeed(false);
      setFlowConflict(err.payload.report_flow);
      return;
    }
    toast.error(error instanceof SyntaxError ? t("Invalid flow JSON: {error}", { error: error.message }) : err.message);
  }

  function rememberFlowWrite(record: REReportFlowRecord) {
    setFlowConflict(null);
    flowSavedSeqRef.current++;
    flowRevisionRef.current = record.revision || record.updated_at || "new";
    executionHashRef.current = record.current_execution_hash;
  }

  const flowBusy = savingFlow || seedingFlow || uploadingFlowImage;
  const flowWriteBlocked = flowBusy || flowRead !== "ready";

  async function handleUploadFlowImage(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || flowWriteBlocked) return;
    const seq = ++flowWriteSeqRef.current;
    setUploadingFlowImage(true);
    try {
      const res = await api.reUploadReportFlowImage(taskId, file, { expectedRevision: flowRevisionRef.current });
      if (seq !== flowWriteSeqRef.current) return;
      rememberFlowWrite(res.report_flow);
      // The upload replaces the draft. Use the committed graph immediately,
      // even if the following request for the new preview fails.
      flowUserEditedRef.current = false;
      setFlowJsonText(JSON.stringify(res.report_flow.graph, null, 2));
      setConfirmOverwriteSeed(false);
      setFlowSvg("");
      setHasReportFlow(true);
      setIsCustomReportFlow(true);
      setReportFlowSourceChanged(Boolean(res.source_changed));
      toast.success(t("Uploaded custom Report Flow artwork ({fmt})", { fmt: res.format.toUpperCase() }));
      await loadDossier();
    } catch (err) {
      if (seq !== flowWriteSeqRef.current) return;
      showFlowError(err);
    } finally {
      if (seq === flowWriteSeqRef.current) setUploadingFlowImage(false);
    }
  }

  async function handleSaveFlow(opts?: { acknowledgeSourceChange?: boolean; reviewedRevision?: string }) {
    if (flowWriteBlocked) return;
    const seq = ++flowWriteSeqRef.current;
    setSavingFlow(true);
    try {
      const parsed = opts?.acknowledgeSourceChange ? null : JSON.parse(flowJsonText) as REFlowGraph;
      const res = await api.reSaveReportFlow(taskId, parsed, {
        acknowledgeSourceChange: opts?.acknowledgeSourceChange,
        expectedRevision: opts?.reviewedRevision ?? flowRevisionRef.current,
        expectedExecutionHash: executionHashRef.current,
      });
      if (seq !== flowWriteSeqRef.current) return;
      rememberFlowWrite(res.report_flow);
      setFlowSvg(res.svg);
      setHasReportFlow(true);
      setIsCustomReportFlow(Boolean(res.is_custom_diagram || res.report_flow?.is_custom_diagram));
      setReportFlowSourceChanged(Boolean(res.source_changed));
      setReportFlowTopology(res.topology ?? res.report_flow?.topology ?? null);
      setConfirmOverwriteSeed(false);
      if (!opts?.acknowledgeSourceChange) flowUserEditedRef.current = false;
      toast.success(
        opts?.acknowledgeSourceChange
          ? t("Report Flow edits kept; Execution Flow drift notice dismissed")
          : t("Report Flow saved & rendered (independent from Execution Flow)"),
      );
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      if (seq !== flowWriteSeqRef.current) return;
      showFlowError(e);
    } finally {
      if (seq === flowWriteSeqRef.current) setSavingFlow(false);
    }
  }

  async function handleSeedReportFlow(overwrite = false) {
    if (flowWriteBlocked) return;
    if (hasReportFlow && !overwrite) {
      setConfirmOverwriteSeed(true);
      return;
    }
    const seq = ++flowWriteSeqRef.current;
    setSeedingFlow(true);
    try {
      const res = await api.reSeedReportFlow(taskId, overwrite, flowRevisionRef.current, executionHashRef.current);
      if (seq !== flowWriteSeqRef.current) return;
      rememberFlowWrite(res.report_flow);
      setFlowSvg(res.svg);
      setHasReportFlow(true);
      setIsCustomReportFlow(false);
      setReportFlowSourceChanged(Boolean(res.source_changed));
      setReportFlowTopology(res.topology ?? res.report_flow?.topology ?? null);
      setConfirmOverwriteSeed(false);
      if (res.report_flow?.graph) {
        setFlowJsonText(JSON.stringify(res.report_flow.graph, null, 2));
      }
      flowUserEditedRef.current = false;
      toast.success(t("Report Flow seeded from Execution Flow (one-way copy)"));
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      if (seq !== flowWriteSeqRef.current) return;
      const err = e as ClientReportApiError;
      if (err.status === 409 && err.payload?.code === "report_flow_exists") {
        setConfirmOverwriteSeed(true);
        toast.info(t("Report Flow already exists — confirm overwrite to replace current edits."));
      } else {
        showFlowError(err);
      }
    } finally {
      if (seq === flowWriteSeqRef.current) setSeedingFlow(false);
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
      void loadDossier({ metadataOnly: true });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setUploadingPoc(false);
    }
  }

  function insertPoCIntoClientReport(filename: string, title: string, desc?: string) {
    const snippet = `\n\n${desc?.trim() ? `${desc.trim()}\n\n` : ""}![${title || "PoC"}](assets/${filename})\n`;
    updateClientMd((prev) => prev + snippet);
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
              <TabsTrigger value="intel" className="gap-1.5 text-xs">
                <BookOpenIcon className="size-3.5" /> {t("Intel & Sources")} (
                {(dossier.sources?.length ?? 0) + (dossier.claims?.length ?? 0) + (dossier.ti_lookups?.length ?? 0)})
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

                {isClientReportDirty && (
                  <>
                    <Badge variant="outline" className="h-6 border-amber-500/40 bg-amber-500/10 px-2 text-[11px] text-amber-700 dark:text-amber-300">
                      {t("Unsaved")}
                    </Badge>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-8 px-2 text-xs text-muted-foreground"
                      disabled={savingReport}
                      onClick={restoreSavedReport}
                    >
                      {t("Discard")}
                    </Button>
                  </>
                )}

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

                <Badge
                  variant="outline"
                  data-report-doc-lang={reportLang}
                  className="h-6 px-2 text-[11px] font-medium text-muted-foreground"
                  title={
                    reportLang === "vi"
                      ? t("Current document language: Tiếng Việt (only changes when accepting a generated draft)")
                      : t("Current document language: English (only changes when accepting a generated draft)")
                  }
                >
                  {reportLang === "vi" ? "Doc: VI" : "Doc: EN"}
                </Badge>

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="icon-sm" variant="outline" className="size-8" title={t("Report options")}>
                      <MoreHorizontalIcon className="size-3.5" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-60 text-xs">
                    <DropdownMenuItem disabled={draftingReport} onClick={() => void handleDraftClientReport(draftLang)}>
                      {draftingReport ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon className="size-3.5" />}
                      {draftLang === "vi" ? t("Draft from Dossier (VI)") : t("Draft from Dossier (EN)")}
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={() => setDraftLang((prev) => (prev === "vi" ? "en" : "vi"))}
                      title={t("Applies only to the next generated draft; does not translate or relabel the current report.")}
                    >
                      <FileTextIcon className="size-3.5" />
                      {draftLang === "vi"
                        ? t("Draft language: Tiếng Việt → EN")
                        : t("Draft language: English → VI")}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            )}
          </div>

          {/* 1. Client Malware Report Composer (Vietnamese / English, Markdown + Word .docx TNR 16pt) */}
          <TabsContent value="client" className="space-y-3">
            {sourceLoadError && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-destructive">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Source read error (last loaded report preserved)")}
                    </div>
                    <p className="text-muted-foreground">{sourceLoadError}</p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => void loadDossier({ metadataOnly: true })}
                    >
                      {t("Retry load")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setSourceLoadError(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {dossier.source_status && !dossier.source_status.complete && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                    <ShieldAlertIcon className="size-4 shrink-0" />
                    {t("Incomplete source data (record limit reached)")}
                  </div>
                  <p className="text-muted-foreground">
                    {(dossier.source_status.warnings && dossier.source_status.warnings.length > 0
                      ? dossier.source_status.warnings.join(" ")
                      : t("Exploration findings or facts exceeded report caps; coverage cannot be marked complete."))}
                  </p>
                </div>
              </div>
            )}

            {dossier.review_notice?.needs_review && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                    <ShieldAlertIcon className="size-4 shrink-0" />
                    {t("Editorial review recommended (manual report unchanged)")}
                  </div>
                  <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                    {(dossier.review_notice.reasons ?? []).map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                  <p className="text-[11px] text-muted-foreground">
                    {t("Automatic checks cannot verify semantic accuracy; your saved text was not overwritten. Review manually before client delivery.")}
                  </p>
                </div>
              </div>
            )}

            {emptyExportAlert && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Export blocked: report editor is empty")}
                    </div>
                    <p className="text-muted-foreground">
                      {savedReport?.markdown?.trim()
                        ? t("Export will not download an older saved copy automatically. Restore your saved report or generate a preview draft first.")
                        : t("Add report content or generate an unsaved preview draft before exporting.")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {savedReport?.markdown?.trim() && (
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        onClick={restoreSavedReport}
                      >
                        {t("Restore saved report")}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={draftingReport}
                      onClick={() => void handleDraftClientReport()}
                    >
                      {t("Generate preview draft")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setEmptyExportAlert(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {conflictState && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-destructive">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Version conflict detected")}
                    </div>
                    <p className="text-muted-foreground">
                      {conflictState.message ||
                        t("Another session updated this report since your last load or save. Your current edits are preserved.")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => void handleResolveConflictReload()}
                    >
                      {t("Reload latest saved")}
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      className="h-7 text-xs"
                      disabled={savingReport || exportingDocx || exportingZip}
                      onClick={() => void handleResolveConflictOverwrite()}
                    >
                      {t("Overwrite with my draft")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setConflictState(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {assetChangedAlert && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-destructive">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Referenced assets changed since approval")}
                    </div>
                    <p className="text-muted-foreground">{assetChangedAlert.message}</p>
                    {(assetChangedAlert.changed.length > 0 || assetChangedAlert.removed.length > 0) && (
                      <div className="font-mono text-[11px] text-foreground">
                        {assetChangedAlert.changed.length > 0 && (
                          <div>{t("Changed: {list}", { list: assetChangedAlert.changed.join(", ") })}</div>
                        )}
                        {assetChangedAlert.removed.length > 0 && (
                          <div>{t("Removed: {list}", { list: assetChangedAlert.removed.join(", ") })}</div>
                        )}
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={savingReport || exportingDocx || exportingZip}
                      onClick={() => void handleReapproveChangedAssets()}
                    >
                      {t("Review & re-approve assets")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setAssetChangedAlert(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {citationAlert && (
              <div ref={citationAlertRef} className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-destructive">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Client export blocked: {count} citation issue(s) found", {
                        count: Math.max(citationAlert.issues.length, 1),
                      })}
                    </div>
                    <p className="text-muted-foreground">{citationAlert.message}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => void handleExportClientReport(citationAlert.kind, "draft")}
                    >
                      {t("Export draft anyway")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setCitationAlert(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
                {citationAlert.issues.length > 0 && (
                  <ul className="mt-2 max-h-44 space-y-1 overflow-y-auto rounded bg-background/60 p-2 font-mono text-[11px] text-foreground">
                    {citationAlert.issues.map((iss, idx) => (
                      <li key={`${iss.kind}-${iss.line ?? 0}-${idx}`} className="flex flex-wrap items-center gap-1.5">
                        {iss.line ? (
                          <Badge variant="outline" className="border-destructive/40 px-1 py-0 text-[10px]">
                            L{iss.line}
                          </Badge>
                        ) : null}
                        {iss.ref && <span className="font-semibold">{iss.ref}</span>}
                        <span>{iss.message}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {unapprovedMediaAlert && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Export blocked: {count} unapproved internal PoC image(s)", {
                        count: unapprovedMediaAlert.unapproved.length,
                      })}
                    </div>
                    <p className="text-muted-foreground">{unapprovedMediaAlert.message}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={unapprovedMediaAlert.unapproved.some((item) =>
                        !pocUrls[item.filename] || !dossier.pocs.some((p) =>
                          p.id === item.id && p.filename === item.filename && p.image_version === item.image_version
                        )
                      )}
                      onClick={() => void handleApproveUnapprovedPoCs()}
                    >
                      {t("Approve listed PoC(s)")}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={handleRemoveUnapprovedRefsFromEditor}
                    >
                      {t("Remove unapproved references")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setUnapprovedMediaAlert(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-foreground">
                  {unapprovedMediaAlert.unapproved.map((u) => (
                    <li key={`${u.id}-${u.filename}`} className="flex flex-wrap items-center gap-1.5">
                      {u.line ? (
                        <Badge variant="outline" className="border-amber-500/40 px-1 py-0 text-[10px]">
                          L{u.line}
                        </Badge>
                      ) : null}
                      <span className="font-semibold">{u.filename}</span>
                      {u.title && <span className="text-muted-foreground">({u.title})</span>}
                    </li>
                  ))}
                </ul>
              </div>
            )}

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
                data-desktop-ignore-dirty="true"
                value={reportTitle}
                onChange={(e) => updateReportTitle(e.target.value)}
                placeholder={t("e.g. LXBASE RAT đánh cắp thông tin đăng nhập và điều khiển máy Windows từ xa")}
                className="h-8 text-xs"
              />
            </div>

            <div className={clientView === "split" ? "grid grid-cols-1 gap-3 lg:grid-cols-2" : "grid grid-cols-1"}>
              {clientView !== "preview" && (
                <Textarea
                  data-desktop-ignore-dirty="true"
                  value={clientMd}
                  onChange={(e) => updateClientMd(e.target.value)}
                  rows={22}
                  placeholder={t("Click 'Draft from Dossier' to generate the 5-section malware report draft, or paste/edit Markdown directly...")}
                  className="font-mono text-xs leading-relaxed"
                />
              )}
              {clientView !== "edit" && (
                <div className="max-h-[58vh] overflow-auto rounded-md border bg-background p-4">
                  {clientMd ? (
                    <Markdown text={clientMd} imageUrls={previewImageUrls} />
                  ) : (
                    <div className="py-12 text-center text-xs text-muted-foreground">
                      {t("No client report draft yet. Populate IOCs / C2 / Flow / PoCs and click 'Draft from Dossier'.")}
                    </div>
                  )}
                </div>
              )}
            </div>
          </TabsContent>

          {/* 2. Decoupled Report Flow Diagram (independent from Binary Topology Execution Flow) */}
          <TabsContent value="flow" className="space-y-3">
            {flowConflict && (
              <div role="alert" className="space-y-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <strong>{t("Version conflict detected")}</strong>
                <p>{t("Another session updated this report since your last load or save. Your current edits are preserved.")}</p>
                <details>
                  <summary className="cursor-pointer">
                    {flowConflict.graph.title} · {flowConflict.revision} {flowConflict.is_custom_diagram && t("Custom Artwork")}
                  </summary>
                  <pre className="mt-2 max-h-60 overflow-auto">{JSON.stringify(flowConflict.graph, null, 2)}</pre>
                </details>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" disabled={flowBusy} onClick={() => {
                    flowUserEditedRef.current = false;
                    setFlowConflict(null);
                    setFlowRead("loading");
                    void loadDossier({ metadataOnly: true });
                  }}>
                    {t("Reload latest saved")}
                  </Button>
                  {flowUserEditedRef.current && flowConflict.revision && (
                    <Button size="sm" variant="destructive" disabled={flowWriteBlocked}
                      onClick={() => void handleSaveFlow({ reviewedRevision: flowConflict.revision })}>
                      {t("Overwrite with my draft")}
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={() => setFlowConflict(null)}>{t("Dismiss")}</Button>
                </div>
              </div>
            )}
            {flowRead === "failed" && (
              <div role="alert" className="flex items-center gap-3 text-sm">
                {t("Report Flow unavailable. Retry before saving changes.")}
                <Button size="sm" variant="outline" onClick={() => void loadDossier()}>
                  {t("Retry flow")}
                </Button>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span>
                  {t("Report Flow (supports custom agent/analyst-generated SVG/PNG artwork following malware-report-flow, or optional JSON fallback).")}
                </span>
                {isCustomReportFlow && (
                  <Badge variant="secondary" className="font-mono text-[10px]">
                    {t("Custom Artwork")}
                  </Badge>
                )}
                {!isCustomReportFlow && reportFlowTopology && (
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {reportFlowTopology.classification}
                    {reportFlowTopology.fork_stage_ids?.length
                      ? ` · ${reportFlowTopology.fork_stage_ids.length} fork(s)`
                      : ""}
                    {reportFlowTopology.zones?.length
                      ? ` · ${reportFlowTopology.zones.length} zone(s)`
                      : ""}
                  </Badge>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={flowImageInputRef}
                  type="file"
                  accept=".svg,.png,.jpg,.jpeg,image/svg+xml,image/png,image/jpeg"
                  className="hidden"
                  onChange={(e) => void handleUploadFlowImage(e)}
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={flowWriteBlocked}
                  onClick={() => flowImageInputRef.current?.click()}
                >
                  {uploadingFlowImage ? <Loader2Icon className="animate-spin" /> : <ImagePlusIcon />}
                  {t("Upload Flow (SVG/PNG)")}
                </Button>
                {hasExecutionFlow && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={flowWriteBlocked}
                    onClick={() => void handleSeedReportFlow(false)}
                  >
                    {seedingFlow ? <Loader2Icon className="animate-spin" /> : <GitBranchIcon />}
                    {t("Seed from Execution Flow")}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={flowBusy}
                  onClick={() => {
                    flowUserEditedRef.current = true;
                    setFlowJsonText(JSON.stringify(STARTER_FLOW, null, 2));
                  }}
                >
                  {t("Load Template")}
                </Button>
                <Button size="sm" disabled={flowWriteBlocked} onClick={() => void handleSaveFlow()}>
                  {savingFlow ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
                  {t("Save & Render")}
                </Button>
                {flowSvg && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        const baseEp = hasReportFlow ? "report-flow" : "flow";
                        const fname = hasReportFlow ? `task_${taskId}_report_flow.svg` : `task_${taskId}_flow.svg`;
                        void api
                          .reDownloadFile(`/api/tasks/${encodeURIComponent(taskId)}/re/${baseEp}/render.svg?download=1`, fname)
                          .then((fn) => toast.success(t("Downloaded {name}", { name: fn })))
                          .catch((e) => toast.error((e as Error).message));
                      }}
                    >
                      <DownloadIcon /> SVG
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        const baseEp = hasReportFlow ? "report-flow" : "flow";
                        const fname = hasReportFlow ? `task_${taskId}_report_flow.png` : `task_${taskId}_flow.png`;
                        void api
                          .reDownloadFile(`/api/tasks/${encodeURIComponent(taskId)}/re/${baseEp}/render.png?download=1`, fname)
                          .then((fn) => toast.success(t("Downloaded {name}", { name: fn })))
                          .catch((e) => toast.error((e as Error).message));
                      }}
                    >
                      <DownloadIcon /> PNG (1920×1080)
                    </Button>
                  </>
                )}
              </div>
            </div>

            {reportFlowSourceChanged && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 font-semibold text-amber-800 dark:text-amber-300">
                      <ShieldAlertIcon className="size-4 shrink-0" />
                      {t("Execution Flow changed in Binary Topology")}
                    </div>
                    <p className="text-muted-foreground">
                      {t("Your Report Flow edits are preserved. Acknowledge to dismiss this notice, or explicitly re-seed to overwrite with the latest Execution Flow.")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={flowWriteBlocked}
                      onClick={() => void handleSaveFlow({ acknowledgeSourceChange: true })}
                    >
                      {t("Keep edits & dismiss")}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-7 text-xs"
                      disabled={flowWriteBlocked}
                      onClick={() => setConfirmOverwriteSeed(true)}
                    >
                      {t("Re-seed from Execution Flow")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {confirmOverwriteSeed && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="font-semibold text-destructive">
                      {t("Replace current Report Flow edits with Execution Flow?")}
                    </div>
                    <p className="text-muted-foreground">
                      {t("This one-way copy overwrites the current Report Flow JSON while keeping Binary Topology unchanged.")}
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="destructive"
                      className="h-7 text-xs"
                      disabled={flowWriteBlocked}
                      onClick={() => void handleSeedReportFlow(true)}
                    >
                      {t("Confirm overwrite from Execution Flow")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setConfirmOverwriteSeed(false)}
                    >
                      {t("Cancel")}
                    </Button>
                  </div>
                </div>
              </div>
            )}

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
                readOnly={flowBusy}
                onChange={(e) => {
                  flowUserEditedRef.current = true;
                  setFlowJsonText(e.target.value);
                }}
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
                            <Badge
                              variant="outline"
                              className={
                                p.client_approved
                                  ? "border-emerald-500/40 bg-emerald-500/10 text-[10px] text-emerald-700 dark:text-emerald-300"
                                  : "border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-700 dark:text-amber-300"
                              }
                            >
                              {p.client_approved ? t("Client approved") : t("Internal only")}
                            </Badge>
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
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            disabled={!p.client_approved && !pocUrls[p.filename]}
                            onClick={() =>
                              void api
                                .reSetPoCApproval(taskId, p.id, !p.client_approved, p.image_version)
                                .then(() => {
                                  toast.success(
                                    !p.client_approved
                                      ? t("Marked PoC as approved for client delivery")
                                      : t("Marked PoC as internal only"),
                                  );
                                  void loadDossier({ metadataOnly: true });
                                })
                                .catch((e) => toast.error((e as Error).message))
                            }
                          >
                            {p.client_approved ? t("Mark internal") : t("Approve for client")}
                          </Button>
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
                                .reDeletePoC(taskId, p.id, p.image_version)
                                .then(() => {
                                  toast.success(t("PoC deleted"));
                                  void loadDossier({ metadataOnly: true });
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
                                  .then(() => void loadDossier({ metadataOnly: true }))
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
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold">{t("Indicators of Compromise (Auto-Defanged)")}</div>
                <span className="text-[11px] text-muted-foreground">
                  {t("New entries save as Unverified; verify with a concrete evidence reference to include in client drafts.")}
                </span>
              </div>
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
                  className="h-8 font-mono text-xs sm:col-span-3"
                />
                <Input
                  value={iocStage}
                  onChange={(e) => setIocStage(e.target.value)}
                  placeholder={t("Stage")}
                  className="h-8 text-xs sm:col-span-1"
                />
                <Input
                  value={iocRole}
                  onChange={(e) => setIocRole(e.target.value)}
                  placeholder={t("Role")}
                  className="h-8 text-xs sm:col-span-2"
                />
                <Input
                  value={iocCondition}
                  onChange={(e) => setIocCondition(e.target.value)}
                  placeholder={t("Condition")}
                  className="h-8 text-xs sm:col-span-1"
                />
                <Input
                  value={iocEvidenceRef}
                  onChange={(e) => setIocEvidenceRef(e.target.value)}
                  placeholder={t("Evidence ref (e.g. activity:12)")}
                  className="h-8 font-mono text-xs sm:col-span-2"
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
                        <th className="p-2 font-medium">{t("Status")}</th>
                        <th className="p-2 font-medium">{t("Stage / Role")}</th>
                        <th className="p-2 font-medium">{t("Condition / Source")}</th>
                        <th className="w-40 p-2 font-medium">{t("Actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dossier.iocs.map((i) => {
                        const verifiedClean = isIOCFullyVerified(i);
                        const legacyNoSource = i.verified && !verifiedClean;
                        const isEditing = editingIocId === i.id;
                        return (
                          <tr key={i.id} className="border-t align-top">
                            <td className="p-2">
                              <Badge variant="secondary" className="text-[10px]">
                                {i.kind}
                              </Badge>
                            </td>
                            <td className="p-2 font-mono">{i.defanged || i.value}</td>
                            <td className="p-2">
                              {verifiedClean ? (
                                <Badge variant="outline" className="border-emerald-500/40 bg-emerald-500/10 text-[10px] text-emerald-700 dark:text-emerald-300">
                                  {t("Verified")}
                                </Badge>
                              ) : legacyNoSource ? (
                                <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
                                  {t("Needs review (no source)")}
                                </Badge>
                              ) : i.needs_review || i.review_reason ? (
                                <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
                                  {t("Needs re-review")}
                                </Badge>
                              ) : (
                                <Badge variant="outline" className="text-[10px] text-muted-foreground">
                                  {t("Unverified")}
                                </Badge>
                              )}
                              {i.review_reason && (
                                <div className="mt-1 text-[10px] text-amber-700 dark:text-amber-300">
                                  {i.review_reason}
                                </div>
                              )}
                            </td>
                            <td className="p-2 text-muted-foreground">
                              {isEditing ? (
                                <div className="flex flex-col gap-1">
                                  <Input
                                    value={editIocStage}
                                    onChange={(e) => setEditIocStage(e.target.value)}
                                    placeholder={t("Stage")}
                                    className="h-7 text-xs"
                                  />
                                  <Input
                                    value={editIocRole}
                                    onChange={(e) => setEditIocRole(e.target.value)}
                                    placeholder={t("Role")}
                                    className="h-7 text-xs"
                                  />
                                </div>
                              ) : (
                                [i.stage, i.role].filter(Boolean).join(" · ") || "-"
                              )}
                            </td>
                            <td className="p-2 text-muted-foreground">
                              {isEditing ? (
                                <div className="flex flex-col gap-1">
                                  <Input
                                    value={editIocCondition}
                                    onChange={(e) => setEditIocCondition(e.target.value)}
                                    placeholder={t("Condition")}
                                    className="h-7 text-xs"
                                  />
                                  <Input
                                    value={editIocEvidenceRef}
                                    onChange={(e) => setEditIocEvidenceRef(e.target.value)}
                                    placeholder={t("Evidence ref")}
                                    className="h-7 font-mono text-xs"
                                  />
                                </div>
                              ) : (
                                <div className="space-y-0.5">
                                  <div>{i.condition || "-"}</div>
                                  {i.evidence_ref && (
                                    <div className="font-mono text-[10px] text-foreground">
                                      ref: {i.evidence_ref}
                                    </div>
                                  )}
                                </div>
                              )}
                            </td>
                            <td className="p-2">
                              <div className="flex flex-wrap items-center gap-1">
                                {isEditing ? (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      className="h-6 px-2 text-[10px]"
                                      onClick={() => void handleSaveIOCEdit(i.id)}
                                    >
                                      {t("Save IOC")}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      className="h-6 px-1.5 text-[10px]"
                                      onClick={() => setEditingIocId(null)}
                                    >
                                      {t("Cancel")}
                                    </Button>
                                  </>
                                ) : (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      className="h-6 px-2 text-[10px]"
                                      onClick={() => void handleToggleIOCVerified(i)}
                                    >
                                      {verifiedClean ? t("Unverify") : t("Verify")}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      className="h-6 px-2 text-[10px]"
                                      onClick={() => startEditIOC(i)}
                                    >
                                      {t("Edit IOC")}
                                    </Button>
                                    <Button
                                      size="icon-xs"
                                      variant="ghost"
                                      onClick={() =>
                                        void api
                                          .reDeleteIOC(taskId, i.id)
                                          .then(() => void loadDossier({ metadataOnly: true }))
                                          .catch((e) => toast.error((e as Error).message))
                                      }
                                    >
                                      <Trash2Icon className="size-3.5 text-destructive" />
                                    </Button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </TabsContent>

          {/* 5. Intel & Sources (OSINT sources, analytical claims, persisted TI/sandbox lookups) */}
          <TabsContent value="intel" className="space-y-4">
            <REIntelPanel
              taskId={taskId}
              sources={dossier.sources ?? []}
              claims={dossier.claims ?? []}
              tiLookups={dossier.ti_lookups ?? []}
              onRefresh={refreshIntelOnly}
            />
          </TabsContent>

          {/* 6. Auto Technical Dump (existing template-based Markdown dump) */}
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
            ) : dump?.failed ? (
              <div role="alert" className="flex items-center justify-center gap-3 py-16 text-sm">
                {t("Tech Dump unavailable")}
                <Button size="sm" variant="outline" onClick={() => setDump(null)}>
                  {t("Retry")}
                </Button>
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

            <div
              className="min-h-0 flex-1 overflow-auto rounded-md border bg-[#F7F8F8] p-3"
              data-lightbox-viewport="true"
            >
              {activeLightboxUrl ? (
                <div className="flex min-h-full min-w-full items-start" data-lightbox-stage="true">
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
                        ? "m-auto max-h-[calc(92vh-11rem)] max-w-full shrink-0 rounded border bg-white object-contain shadow-sm"
                        : lightboxZoom === "fit-w"
                          ? "m-auto w-full max-w-[1280px] shrink-0 rounded border bg-white shadow-sm"
                          : "m-auto shrink-0 rounded border bg-white shadow-sm"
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

        <Dialog open={Boolean(draftPreview)} onOpenChange={(open) => !open && setDraftPreview(null)}>
          <DialogContent className="flex max-h-[88vh] max-w-4xl flex-col gap-3 p-4" data-desktop-ignore-dirty="true">
            <DialogHeader className="shrink-0 space-y-1">
              <DialogTitle className="text-sm">
                {draftPreview
                  ? t("Preview Generated Draft ({lang} · Unsaved)", { lang: draftPreview.language.toUpperCase() })
                  : t("Preview Generated Draft (Unsaved)")}
              </DialogTitle>
              <DialogDescription className="text-xs">
                {t("Your saved report and current editor changes have not been modified. Cancel to keep them, or apply this preview to the editor.")}
              </DialogDescription>
            </DialogHeader>

            {draftPreview && editorRevRef.current !== draftPreview.requestedAtRev && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                {t("New edits were made while this draft was generating. Keeping current edits preserves them; applying the preview will replace the editor contents.")}
              </div>
            )}

            {draftPreview && draftPreview.excludedUnapprovedPoCs.length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                {t("{count} internal/unapproved PoC(s) were excluded from this client draft ({names}). Approve them in the PoCs tab if you want to include them.", {
                  count: draftPreview.excludedUnapprovedPoCs.length,
                  names: draftPreview.excludedUnapprovedPoCs.map((p) => p.filename).join(", "),
                })}
              </div>
            )}

            {draftPreview && draftPreview.excludedUnverifiedIOCs.length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                {t("{count} unverified/unreviewed IOC(s) were excluded from this client draft ({items}). Verify them with a concrete evidence reference in the IOC & C2 tab to include them.", {
                  count: draftPreview.excludedUnverifiedIOCs.length,
                  items: draftPreview.excludedUnverifiedIOCs.map((i) => i.defanged).join(", "),
                })}
              </div>
            )}

            {draftPreview && draftPreview.sourceStatus && !draftPreview.sourceStatus.complete && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                {(draftPreview.sourceStatus.warnings && draftPreview.sourceStatus.warnings.length > 0
                  ? draftPreview.sourceStatus.warnings.join(" ")
                  : t("Source data exceeded record limits; review coverage before applying."))}
              </div>
            )}

            {draftPreview && (
              <div className="min-h-0 flex-1 space-y-2 overflow-auto rounded-md border bg-muted/20 p-3">
                <div className="text-xs">
                  <span className="font-medium text-muted-foreground">{t("Draft title:")}</span>{" "}
                  <span className="font-semibold text-foreground">{draftPreview.title}</span>{" "}
                  <Badge variant="outline" className="ml-1 px-1.5 py-0 text-[10px] uppercase">
                    {draftPreview.language}
                  </Badge>
                </div>
                <pre className="whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-foreground">
                  {draftPreview.markdown}
                </pre>
              </div>
            )}

            <DialogFooter className="shrink-0 gap-2">
              <Button size="sm" variant="outline" onClick={() => setDraftPreview(null)}>
                {t("Keep current edits")}
              </Button>
              <Button size="sm" onClick={applyDraftPreview}>
                {t("Apply preview to editor")}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </CardContent>
    </Card>
  );
}
