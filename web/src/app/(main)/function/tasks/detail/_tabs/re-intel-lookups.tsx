"use client";

import * as React from "react";

import { AlertTriangleIcon, ExternalLinkIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { httpHref } from "@/lib/http-href";
import type { RETILookupRecord } from "@/lib/types";
import type { REIntelSourcePrefill } from "./re-intel-shared";

export interface REIntelLookupsSectionProps {
  taskId: string;
  tiLookups: RETILookupRecord[];
  onCopyRef: (ref: string) => void;
  onPrefillSource: (draft: REIntelSourcePrefill) => void;
  onRefresh: () => Promise<void> | void;
}

function providerHadHit(lookup: RETILookupRecord, providerKey: string): boolean {
  const norm = providerKey.toLowerCase().replace(/[^a-z0-9]/g, "");
  return (lookup.sources || []).some((s) => {
    const sn = (s.source || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    return s.status === "hit" && (sn === norm || sn.includes(norm) || norm.includes(sn));
  });
}

export function REIntelLookupsSection({
  taskId,
  tiLookups,
  onCopyRef,
  onPrefillSource,
  onRefresh,
}: REIntelLookupsSectionProps) {
  const [lookupIndicator, setLookupIndicator] = React.useState("");
  const [runningLookup, setRunningLookup] = React.useState(false);
  const [unsavedLookup, setUnsavedLookup] = React.useState<RETILookupRecord | null>(null);

  // Keep the key across transport failures, even if the server committed before the reply was lost.
  const pending = React.useRef<{ indicator: string; id: string } | null>(null);
  const inFlight = React.useRef(false);

  const handleRunLookup = async () => {
    const ind = lookupIndicator.trim();
    if (!ind || inFlight.current) return;
    inFlight.current = true;
    setRunningLookup(true);
    try {
      if (pending.current?.indicator !== ind) {
        const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
        pending.current = { indicator: ind, id: Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("") };
      }
      const res = await api.reRunTILookup(taskId, { indicator: ind, request_id: pending.current.id });
      if (res.persisted !== true || !Number.isSafeInteger(res.id) || (res.id ?? 0) <= 0) {
        // B01: never claim recorded when DB write failed; keep input and show transient result.
        setUnsavedLookup(res);
        toast.error(
          t("TI lookup succeeded, but failed to save to database: {err}", {
            err: res.persist_error || t("unknown error"),
          }),
        );
        return;
      }
      pending.current = null;
      setUnsavedLookup(null);
      toast.success(t("TI lookup recorded"));
      setLookupIndicator((value) => (value.trim() === ind ? "" : value));
      await onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      inFlight.current = false;
      setRunningLookup(false);
    }
  };

  const handleDeleteLookup = async (lid: number) => {
    try {
      await api.reDeleteTILookup(taskId, lid);
      toast.success(t("TI lookup deleted"));
      await onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const handleDraftPivotAsSource = (lookup: RETILookupRecord, providerKey: string, rawUrl: string) => {
    const safeUrl = httpHref(rawUrl);
    if (!safeUrl) return;
    const matchedHit = providerHadHit(lookup, providerKey);
    // B01: never auto-save a synthetic pivot URL as an original_observation; pre-fill the
    // Add Source form with conservative provenance so the analyst reviews and confirms after reading.
    onPrefillSource({
      nonce: Date.now(),
      title: `${providerKey} lookup — ${lookup.defanged || lookup.indicator}`,
      publisher: providerKey,
      url: safeUrl,
      source_type: "sandbox",
      origin_type: "unknown",
      access_status: matchedHit ? "excerpt_only" : "unreachable",
      accessed_at: (lookup.queried_at || "").slice(0, 10) || undefined,
      scope_note: matchedHit
        ? `Read-only TI lookup hit (${lookup.indicator_type})${lookup.families?.length ? `; families: ${lookup.families.join(", ")}` : ""}. Verify full record before citing.`
        : `Pivot URL generated from ${lookup.indicator_type} indicator (not yet verified or read from ${providerKey}).`,
      banner_note: matchedHit
        ? t("Pre-filled from a {provider} lookup hit. Review origin_type and read depth before saving.", {
            provider: providerKey,
          })
        : t("This pivot URL was generated from the indicator without a confirmed {provider} hit. Open and verify it before marking as read or original observation.", {
            provider: providerKey,
          }),
    });
  };

  const renderLookupCard = (lk: RETILookupRecord, isTransient = false) => {
    const pivotEntries = Object.entries(lk.pivot_urls || {}).filter(([, u]) => Boolean(httpHref(u)));
    return (
      <div
        key={isTransient ? "unsaved-lookup" : String(lk.id)}
        className={`space-y-2 rounded-md border p-3 text-xs ${
          isTransient ? "border-amber-500/50 bg-amber-500/5" : "bg-card"
        }`}
      >
        {isTransient && (
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-amber-800 dark:text-amber-200">
            <AlertTriangleIcon className="size-3.5 shrink-0" />
            <span>
              {t("Not saved to database: {err}", { err: lk.persist_error || t("unknown error") })}
            </span>
          </div>
        )}
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono font-medium">{lk.defanged || lk.indicator}</span>
            <Badge variant="outline" className="text-[10px]">
              {lk.indicator_type}
            </Badge>
            <Badge
              variant="outline"
              className={`text-[10px] ${
                lk.any_hit
                  ? "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                  : "border-border bg-muted text-muted-foreground"
              }`}
            >
              {lk.any_hit ? t("Hit") : t("No hit")}
            </Badge>
            {lk.queried_at && <span className="text-[11px] text-muted-foreground">{lk.queried_at}</span>}
          </div>
          {!isTransient && typeof lk.id === "number" && (
            <Button
              size="icon-xs"
              variant="ghost"
              title={t("Delete TI lookup")}
              onClick={() => void handleDeleteLookup(lk.id!)}
            >
              <Trash2Icon className="size-3.5 text-destructive" />
            </Button>
          )}
        </div>

        {((lk.families && lk.families.length > 0) || (lk.tags && lk.tags.length > 0)) && (
          <div className="flex flex-wrap items-center gap-1">
            {(lk.families || []).map((fam) => (
              <Badge
                key={`fam-${fam}`}
                variant="outline"
                className="border-rose-500/40 bg-rose-500/10 text-[10px] text-rose-700 dark:text-rose-300"
              >
                {fam}
              </Badge>
            ))}
            {(lk.tags || []).map((tag) => (
              <Badge key={`tag-${tag}`} variant="secondary" className="text-[10px]">
                #{tag}
              </Badge>
            ))}
          </div>
        )}

        {lk.sources && lk.sources.length > 0 && (
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {lk.sources.map((src, idx) => (
              <div
                key={`${lk.id ?? "u"}-src-${idx}`}
                className="flex flex-wrap items-center gap-1.5 rounded border bg-muted/25 px-2 py-1 text-[11px]"
              >
                <span className="font-mono font-medium">{src.source}</span>
                <Badge
                  variant="outline"
                  className={`text-[10px] ${
                    src.status === "hit"
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                      : "text-muted-foreground"
                  }`}
                >
                  {src.status}
                </Badge>
                {(src.summary || src.error) && (
                  <span className="truncate text-muted-foreground" title={src.summary || src.error}>
                    {src.summary || src.error}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}

        {lk.related_hashes && lk.related_hashes.length > 0 && (
          <div className="space-y-1 text-[11px]">
            <div className="font-medium text-muted-foreground">{t("Related sample hashes:")}</div>
            <div className="flex flex-wrap gap-1">
              {lk.related_hashes.slice(0, 8).map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => onCopyRef(h)}
                  className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] hover:bg-muted"
                  title={t("Copy hash")}
                >
                  {h.slice(0, 16)}…
                </button>
              ))}
            </div>
          </div>
        )}

        {pivotEntries.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t pt-2 text-[11px]">
            <span className="text-muted-foreground">{t("Sandbox / TI pivots:")}</span>
            {pivotEntries.map(([prov, rawUrl]) => {
              const safe = httpHref(rawUrl)!;
              return (
                <span key={prov} className="inline-flex items-center gap-0.5 rounded border bg-muted/30 px-1.5 py-0.5">
                  <a
                    href={safe}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-medium hover:text-primary hover:underline"
                  >
                    {prov}
                    <ExternalLinkIcon className="size-2.5" />
                  </a>
                  <button
                    type="button"
                    onClick={() => handleDraftPivotAsSource(lk, prov, safe)}
                    title={t("Draft Intel Source from this pivot link (requires review before saving)")}
                    className="ml-1 rounded px-1 text-[10px] text-muted-foreground hover:bg-muted hover:text-foreground"
                  >
                    +src
                  </button>
                </span>
              );
            })}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-2.5">
      <div>
        <div className="text-xs font-semibold">{t("TI & Public Sandbox Lookups")}</div>
        <div className="text-[11px] text-muted-foreground">
          {t("Read-only hash/IP/domain/URL lookups persisted from VirusTotal, MalwareBazaar, ThreatFox, URLhaus, OTX, Tria.ge, and InternetDB (raw files are never uploaded).")}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/20 p-2.5">
        <Input
          value={lookupIndicator}
          disabled={runningLookup}
          onChange={(e) => setLookupIndicator(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void handleRunLookup();
          }}
          placeholder={t("SHA-256 / IP / domain / URL / tag (requires malware task with restricted network)")}
          className="h-8 min-w-[240px] flex-1 font-mono text-xs"
        />
        <Button
          size="sm"
          className="h-8 text-xs"
          disabled={runningLookup || !lookupIndicator.trim()}
          onClick={() => void handleRunLookup()}
        >
          <SearchIcon className="mr-1.5 size-3.5" />
          {runningLookup ? t("Querying...") : t("Run TI lookup")}
        </Button>
      </div>

      {unsavedLookup && renderLookupCard(unsavedLookup, true)}

      {tiLookups.length === 0 && !unsavedLookup ? (
        <div className="rounded-md border border-dashed p-4 text-center text-xs text-muted-foreground">
          {t("No persisted TI/sandbox lookups yet.")}
        </div>
      ) : (
        <div className="space-y-2">{tiLookups.map((lk) => renderLookupCard(lk, false))}</div>
      )}
    </div>
  );
}
