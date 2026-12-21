"use client";

import * as React from "react";

import { BookOpenIcon, GlobeIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import type { REIntelClaim, REIntelSource, RETILookupRecord } from "@/lib/types";
import { REIntelClaimsSection } from "./re-intel-claims";
import { REIntelLookupsSection } from "./re-intel-lookups";
import type { REIntelSourcePrefill } from "./re-intel-shared";
import { REIntelSourcesSection } from "./re-intel-sources";

export interface REIntelPanelProps {
  taskId: string;
  sources: REIntelSource[];
  claims: REIntelClaim[];
  tiLookups: RETILookupRecord[];
  onRefresh: (scope?: "sources" | "history") => Promise<void> | void;
}

export function REIntelPanel({
  taskId,
  sources,
  claims,
  tiLookups,
  onRefresh,
}: REIntelPanelProps) {
  const [highlightedSourceId, setHighlightedSourceId] = React.useState<number | null>(null);
  const [copiedRef, setCopiedRef] = React.useState<string | null>(null);
  const [prefillDraft, setPrefillDraft] = React.useState<REIntelSourcePrefill | null>(null);

  const sourceById = React.useMemo(() => {
    const map = new Map<number, REIntelSource>();
    for (const s of sources) map.set(s.id, s);
    return map;
  }, [sources]);

  const fullTextCount = React.useMemo(
    () => sources.filter((s) => s.access_status === "full_text_read").length,
    [sources],
  );

  const copyRef = React.useCallback((ref: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(ref).catch(() => {});
    }
    setCopiedRef(ref);
    window.setTimeout(() => setCopiedRef((cur) => (cur === ref ? null : cur)), 1500);
  }, []);

  const jumpToSource = React.useCallback((sourceId: number) => {
    setHighlightedSourceId(sourceId);
    if (typeof document !== "undefined") {
      const el = document.getElementById(`re-intel-source-${sourceId}`);
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }
    window.setTimeout(() => setHighlightedSourceId((cur) => (cur === sourceId ? null : cur)), 3000);
  }, []);

  const handlePrefillSource = React.useCallback((draft: REIntelSourcePrefill) => {
    setPrefillDraft(draft);
    if (typeof document !== "undefined") {
      window.setTimeout(() => {
        const el = document.getElementById("re-intel-source-form");
        if (el && typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      }, 0);
    }
  }, []);

  const consumePrefill = React.useCallback(() => {
    setPrefillDraft(null);
  }, []);

  return (
    <div className="space-y-6">
      {/* Summary Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 font-medium">
            <BookOpenIcon className="size-3.5 text-primary" />
            {t("{count} sources", { count: sources.length })}
          </span>
          {sources.length > 0 && (
            <span className="text-muted-foreground">
              ({t("{count} full text", { count: fullTextCount })})
            </span>
          )}
          <span className="text-muted-foreground">·</span>
          <span className="inline-flex items-center gap-1 font-medium">
            <ShieldCheckIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
            {t("{count} claims", { count: claims.length })}
          </span>
          <span className="text-muted-foreground">·</span>
          <span className="inline-flex items-center gap-1 font-medium">
            <GlobeIcon className="size-3.5 text-sky-600 dark:text-sky-400" />
            {t("{count} TI lookups", { count: tiLookups.length })}
          </span>
        </div>
        <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void onRefresh()}>
          <RefreshCwIcon className="mr-1 size-3" /> {t("Refresh")}
        </Button>
      </div>

      <REIntelSourcesSection
        taskId={taskId}
        sources={sources}
        sourceById={sourceById}
        highlightedSourceId={highlightedSourceId}
        copiedRef={copiedRef}
        prefillDraft={prefillDraft}
        onConsumePrefill={consumePrefill}
        onCopyRef={copyRef}
        onJumpToSource={jumpToSource}
        onRefresh={() => onRefresh("sources")}
      />

      <REIntelClaimsSection
        taskId={taskId}
        sources={sources}
        claims={claims}
        sourceById={sourceById}
        copiedRef={copiedRef}
        onCopyRef={copyRef}
        onJumpToSource={jumpToSource}
        onRefresh={() => onRefresh("sources")}
      />

      <REIntelLookupsSection
        key={taskId}
        taskId={taskId}
        tiLookups={tiLookups}
        onCopyRef={copyRef}
        onPrefillSource={handlePrefillSource}
        onRefresh={() => onRefresh("history")}
      />
    </div>
  );
}
