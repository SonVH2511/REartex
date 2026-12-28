"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  ExternalLinkIcon,
  Link2Icon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { httpHref } from "@/lib/http-href";
import type { REIntelSource } from "@/lib/types";
import {
  ACCESS_STATUSES,
  ORIGIN_TYPES,
  SOURCE_TYPES,
  accessStatusClass,
  originTypeClass,
  sourceTypeClass,
  sourceTypeLabel,
  type REIntelSourcePrefill,
} from "./re-intel-shared";

export interface REIntelSourcesSectionProps {
  taskId: string;
  sources: REIntelSource[];
  sourceById: Map<number, REIntelSource>;
  highlightedSourceId: number | null;
  copiedRef: string | null;
  prefillDraft: REIntelSourcePrefill | null;
  onConsumePrefill: () => void;
  onCopyRef: (ref: string) => void;
  onJumpToSource: (sourceId: number) => void;
  onRefresh: () => Promise<void> | void;
}

export function REIntelSourcesSection({
  taskId,
  sources,
  sourceById,
  highlightedSourceId,
  copiedRef,
  prefillDraft,
  onConsumePrefill,
  onCopyRef,
  onJumpToSource,
  onRefresh,
}: REIntelSourcesSectionProps) {
  const [sourceTypeFilter, setSourceTypeFilter] = React.useState<string>("all");
  const [sourceQuery, setSourceQuery] = React.useState<string>("");

  const [showSourceForm, setShowSourceForm] = React.useState(false);
  const [editingSourceId, setEditingSourceId] = React.useState<number | null>(null);
  const [srcTitle, setSrcTitle] = React.useState("");
  const [srcPublisher, setSrcPublisher] = React.useState("");
  const [srcUrl, setSrcUrl] = React.useState("");
  const [srcType, setSrcType] = React.useState("auto");
  const [srcOrigin, setSrcOrigin] = React.useState("unknown");
  const [srcAccess, setSrcAccess] = React.useState("excerpt_only");
  const [srcPublishedAt, setSrcPublishedAt] = React.useState("");
  const [srcUpdatedAt, setSrcUpdatedAt] = React.useState("");
  const [srcAccessedAt, setSrcAccessedAt] = React.useState("");
  const [srcCitedId, setSrcCitedId] = React.useState("none");
  const [srcCitedRef, setSrcCitedRef] = React.useState("");
  const [srcScopeNote, setSrcScopeNote] = React.useState("");
  const [prefillBanner, setPrefillBanner] = React.useState<string | null>(null);
  const [savingSource, setSavingSource] = React.useState(false);
  const [pendingForceDelete, setPendingForceDelete] = React.useState<{
    id: number;
    message: string;
  } | null>(null);

  React.useEffect(() => {
    if (highlightedSourceId !== null) {
      setSourceTypeFilter("all");
      setSourceQuery("");
    }
  }, [highlightedSourceId]);

  React.useEffect(() => {
    if (!prefillDraft) return;
    setEditingSourceId(null);
    setSrcTitle(prefillDraft.title);
    setSrcPublisher(prefillDraft.publisher);
    setSrcUrl(prefillDraft.url);
    setSrcType(prefillDraft.source_type || "sandbox");
    setSrcOrigin(prefillDraft.origin_type || "unknown");
    setSrcAccess(prefillDraft.access_status || "unreachable");
    setSrcPublishedAt("");
    setSrcUpdatedAt("");
    setSrcAccessedAt(prefillDraft.accessed_at || "");
    setSrcCitedId("none");
    setSrcCitedRef("");
    setSrcScopeNote(prefillDraft.scope_note || "");
    setPrefillBanner(prefillDraft.banner_note || null);
    setShowSourceForm(true);
    onConsumePrefill();
  }, [prefillDraft, onConsumePrefill]);

  const sourceTypeCounts = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of sources) {
      const k = (s.source_type || "other").toLowerCase();
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    return counts;
  }, [sources]);

  const filteredSources = React.useMemo(() => {
    const q = sourceQuery.trim().toLowerCase();
    return sources.filter((s) => {
      if (sourceTypeFilter !== "all" && (s.source_type || "other").toLowerCase() !== sourceTypeFilter) {
        return false;
      }
      if (!q) return true;
      const hay = [
        `src:${s.id}`,
        s.title,
        s.publisher,
        s.url || "",
        s.scope_note || "",
        s.cited_source_ref || "",
        s.source_type || "",
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [sources, sourceTypeFilter, sourceQuery]);

  const resetSourceForm = () => {
    setEditingSourceId(null);
    setSrcTitle("");
    setSrcPublisher("");
    setSrcUrl("");
    setSrcType("auto");
    setSrcOrigin("unknown");
    setSrcAccess("excerpt_only");
    setSrcPublishedAt("");
    setSrcUpdatedAt("");
    setSrcAccessedAt("");
    setSrcCitedId("none");
    setSrcCitedRef("");
    setSrcScopeNote("");
    setPrefillBanner(null);
    setShowSourceForm(false);
  };

  const openEditSource = (s: REIntelSource) => {
    setEditingSourceId(s.id);
    setSrcTitle(s.title);
    setSrcPublisher(s.publisher);
    setSrcUrl(s.url || "");
    setSrcType(s.source_type || "other");
    setSrcOrigin(s.origin_type || "unknown");
    setSrcAccess(s.access_status || "full_text_read");
    setSrcPublishedAt(s.published_at || "");
    setSrcUpdatedAt(s.updated_at_src || "");
    setSrcAccessedAt(s.accessed_at || "");
    setSrcCitedId(s.cited_source_id ? String(s.cited_source_id) : "none");
    setSrcCitedRef(s.cited_source_ref || "");
    setSrcScopeNote(s.scope_note || "");
    setPrefillBanner(null);
    setShowSourceForm(true);
  };

  const handleSaveSource = async () => {
    if (!srcTitle.trim() || !srcPublisher.trim()) {
      toast.error(t("Source title and publisher are required."));
      return;
    }
    setSavingSource(true);
    try {
      const citedIdNum = srcCitedId !== "none" ? Number(srcCitedId) : null;
      await api.reUpsertIntelSource(taskId, {
        id: editingSourceId ?? undefined,
        title: srcTitle.trim(),
        publisher: srcPublisher.trim(),
        url: srcUrl.trim() || undefined,
        source_type: srcType === "auto" ? "" : srcType,
        origin_type: srcOrigin,
        access_status: srcAccess,
        published_at: srcPublishedAt.trim() || undefined,
        updated_at_src: srcUpdatedAt.trim() || undefined,
        accessed_at: srcAccessedAt.trim() || undefined,
        cited_source_id: citedIdNum && Number.isFinite(citedIdNum) ? citedIdNum : null,
        cited_source_ref: srcCitedRef.trim() || undefined,
        scope_note: srcScopeNote.trim() || undefined,
      });
      toast.success(editingSourceId ? t("Intel source updated") : t("Intel source saved"));
      resetSourceForm();
      await onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingSource(false);
    }
  };

  const handleDeleteSource = async (sid: number, force = false) => {
    try {
      await api.reDeleteIntelSource(taskId, sid, force ? { force: true } : undefined);
      setPendingForceDelete(null);
      toast.success(t("Intel source deleted"));
      await onRefresh();
    } catch (e) {
      const err = e as Error & { status?: number; payload?: { referencing_claim_ids?: number[]; referencing_source_ids?: number[] } };
      const baseMsg = err?.message || String(e);
      if (!force && (err?.status === 409 || baseMsg.includes("referenced by"))) {
        const refs = [
          ...(err.payload?.referencing_source_ids ?? []).map((id) => `src:${id}`),
          ...(err.payload?.referencing_claim_ids ?? []).map((id) => `claim:${id}`),
        ];
        const suffix = refs.length ? ` (${refs.join(", ")})` : "";
        setPendingForceDelete({ id: sid, message: `${baseMsg}${suffix}` });
        return;
      }
      toast.error(baseMsg);
    }
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-xs font-semibold">{t("External OSINT & Threat Intelligence Sources")}</div>
          <div className="text-[11px] text-muted-foreground">
            {t("Reports, vendor blogs, advisories, sandbox links, social posts, and datasets tracked for citation provenance.")}
          </div>
        </div>
        <Button
          size="sm"
          variant={showSourceForm ? "secondary" : "outline"}
          className="h-7 text-xs"
          onClick={() => (showSourceForm ? resetSourceForm() : setShowSourceForm(true))}
        >
          {showSourceForm ? (
            <>
              <XIcon className="mr-1 size-3.5" /> {t("Cancel")}
            </>
          ) : (
            <>
              <PlusIcon className="mr-1 size-3.5" /> {t("Add source")}
            </>
          )}
        </Button>
      </div>

      {sources.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setSourceTypeFilter("all")}
            className={`rounded-md border px-2 py-0.5 text-[11px] transition-colors ${
              sourceTypeFilter === "all"
                ? "border-primary bg-primary text-primary-foreground"
                : "bg-background text-muted-foreground hover:bg-muted"
            }`}
          >
            {t("All")} ({sources.length})
          </button>
          {SOURCE_TYPES.filter((st) => (sourceTypeCounts.get(st.value) || 0) > 0).map((st) => (
            <button
              key={st.value}
              type="button"
              onClick={() => setSourceTypeFilter(st.value)}
              className={`rounded-md border px-2 py-0.5 text-[11px] transition-colors ${
                sourceTypeFilter === st.value
                  ? "border-primary bg-primary text-primary-foreground"
                  : "bg-background text-muted-foreground hover:bg-muted"
              }`}
            >
              {sourceTypeLabel(st.value)} ({sourceTypeCounts.get(st.value)})
            </button>
          ))}
          <div className="relative ml-auto min-w-[180px] flex-1 sm:max-w-[260px]">
            <SearchIcon className="pointer-events-none absolute top-2 left-2 size-3.5 text-muted-foreground" />
            <Input
              value={sourceQuery}
              onChange={(e) => setSourceQuery(e.target.value)}
              placeholder={t("Filter sources...")}
              className="h-7 pl-7 text-xs"
            />
          </div>
        </div>
      )}

      {showSourceForm && (
        <div id="re-intel-source-form" className="space-y-2 rounded-md border bg-muted/20 p-3">
          <div className="text-xs font-medium">
            {editingSourceId ? t("Edit source src:{id}", { id: editingSourceId }) : t("Add external source")}
          </div>
          {prefillBanner && (
            <div className="flex items-start gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>{prefillBanner}</span>
            </div>
          )}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
            <Input
              value={srcTitle}
              onChange={(e) => setSrcTitle(e.target.value)}
              placeholder={t("Title (required)")}
              className="h-8 text-xs sm:col-span-5"
            />
            <Input
              value={srcPublisher}
              onChange={(e) => setSrcPublisher(e.target.value)}
              placeholder={t("Publisher (required)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Input
              value={srcUrl}
              onChange={(e) => setSrcUrl(e.target.value)}
              placeholder={t("Canonical http(s) URL")}
              className="h-8 font-mono text-xs sm:col-span-4"
            />
            <Select value={srcType} onValueChange={setSrcType}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">{t("Auto-detect type")}</SelectItem>
                {SOURCE_TYPES.map((st) => (
                  <SelectItem key={st.value} value={st.value}>
                    {sourceTypeLabel(st.value)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={srcOrigin} onValueChange={setSrcOrigin}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ORIGIN_TYPES.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={srcAccess} onValueChange={setSrcAccess}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ACCESS_STATUSES.map((a) => (
                  <SelectItem key={a.value} value={a.value}>
                    {a.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={srcCitedId} onValueChange={setSrcCitedId}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue placeholder={t("Cites upstream source")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">{t("No upstream source")}</SelectItem>
                {sources
                  .filter((s) => s.id !== editingSourceId)
                  .map((s) => (
                    <SelectItem key={s.id} value={String(s.id)}>
                      src:{s.id} — {s.publisher}
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
            <Input
              value={srcPublishedAt}
              onChange={(e) => setSrcPublishedAt(e.target.value)}
              placeholder={t("Published date (YYYY-MM-DD)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Input
              value={srcUpdatedAt}
              onChange={(e) => setSrcUpdatedAt(e.target.value)}
              placeholder={t("Updated date (optional)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Input
              value={srcAccessedAt}
              onChange={(e) => setSrcAccessedAt(e.target.value)}
              placeholder={t("Accessed date (YYYY-MM-DD)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Input
              value={srcCitedRef}
              onChange={(e) => setSrcCitedRef(e.target.value)}
              placeholder={t("Cited original ref (if external)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Textarea
              value={srcScopeNote}
              onChange={(e) => setSrcScopeNote(e.target.value)}
              placeholder={t("Scope note (observation window, cohort, metrics, errata)")}
              className="min-h-[56px] text-xs sm:col-span-12"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={resetSourceForm}>
              {t("Cancel")}
            </Button>
            <Button size="sm" className="h-7 text-xs" disabled={savingSource} onClick={() => void handleSaveSource()}>
              {editingSourceId ? t("Update source") : t("Save source")}
            </Button>
          </div>
        </div>
      )}

      {pendingForceDelete && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs">
          <span className="text-destructive">{pendingForceDelete.message}</span>
          <div className="flex items-center gap-1.5">
            <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setPendingForceDelete(null)}>
              {t("Cancel")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              className="h-7 text-xs"
              onClick={() => void handleDeleteSource(pendingForceDelete.id, true)}
            >
              {t("Force delete source")}
            </Button>
          </div>
        </div>
      )}

      {filteredSources.length === 0 ? (
        <div className="rounded-md border border-dashed p-4 text-center text-xs text-muted-foreground">
          {sources.length === 0
            ? t("No external intelligence sources recorded yet. Agents record blogs, advisories, sandbox links, and social posts via /re/sources, or add one manually above.")
            : t("No sources match the active filter.")}
        </div>
      ) : (
        <div className="space-y-2">
          {filteredSources.map((s) => {
            const safeUrl = httpHref(s.url);
            const upstream = s.cited_source_id ? sourceById.get(s.cited_source_id) : null;
            const isHighlighted = highlightedSourceId === s.id;
            const refToken = `src:${s.id}`;
            return (
              <div
                key={s.id}
                id={`re-intel-source-${s.id}`}
                className={`rounded-md border p-2.5 text-xs transition-colors ${
                  isHighlighted ? "bg-primary/5 ring-2 ring-primary/50" : "bg-card"
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onCopyRef(refToken)}
                        title={t("Copy citation reference")}
                        className="inline-flex items-center gap-1 rounded border bg-muted/60 px-1.5 py-0.5 font-mono text-[10px] font-medium hover:bg-muted"
                      >
                        {refToken}
                        {copiedRef === refToken ? (
                          <CheckIcon className="size-2.5 text-emerald-600" />
                        ) : (
                          <CopyIcon className="size-2.5 text-muted-foreground" />
                        )}
                      </button>
                      <Badge variant="outline" className={`text-[10px] ${sourceTypeClass(s.source_type)}`}>
                        {sourceTypeLabel(s.source_type)}
                      </Badge>
                      <Badge variant="outline" className={`text-[10px] ${originTypeClass(s.origin_type)}`}>
                        {s.origin_type}
                      </Badge>
                      <Badge variant="outline" className={`text-[10px] ${accessStatusClass(s.access_status)}`}>
                        {s.access_status}
                      </Badge>
                      <span className="font-medium text-muted-foreground">{s.publisher}</span>
                      {s.published_at && <span className="text-[11px] text-muted-foreground">· {s.published_at}</span>}
                      {s.updated_at_src && (
                        <span className="text-[11px] text-muted-foreground">
                          ({t("upd.")} {s.updated_at_src})
                        </span>
                      )}
                      {s.accessed_at && (
                        <span className="text-[11px] text-muted-foreground">
                          · {t("read")} {s.accessed_at}
                        </span>
                      )}
                    </div>

                    <div className="font-medium leading-snug">
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-foreground underline-offset-2 hover:text-primary hover:underline"
                        >
                          <span>{s.title}</span>
                          <ExternalLinkIcon className="size-3 shrink-0 text-muted-foreground" />
                        </a>
                      ) : (
                        <span>{s.title}</span>
                      )}
                    </div>

                    {s.url && (
                      <div className="truncate font-mono text-[11px] text-muted-foreground" title={s.url}>
                        {s.url}
                      </div>
                    )}

                    {(s.cited_source_id || s.cited_source_ref) && (
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        <Link2Icon className="size-3 shrink-0" />
                        <span>{t("Cites upstream:")}</span>
                        {s.cited_source_id ? (
                          <button
                            type="button"
                            onClick={() => onJumpToSource(s.cited_source_id!)}
                            className="rounded border bg-muted/50 px-1.5 py-0.2 font-mono text-[10px] text-foreground hover:bg-muted"
                          >
                            src:{s.cited_source_id}
                            {upstream ? ` (${upstream.publisher})` : ""}
                          </button>
                        ) : null}
                        {s.cited_source_ref && <span>{s.cited_source_ref}</span>}
                      </div>
                    )}

                    {s.scope_note && (
                      <div className="rounded bg-muted/40 px-2 py-1 text-[11px] leading-relaxed text-muted-foreground">
                        {s.scope_note}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <Button size="icon-xs" variant="ghost" title={t("Edit source")} onClick={() => openEditSource(s)}>
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="icon-xs"
                      variant="ghost"
                      title={t("Delete source")}
                      onClick={() => void handleDeleteSource(s.id)}
                    >
                      <Trash2Icon className="size-3.5 text-destructive" />
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
