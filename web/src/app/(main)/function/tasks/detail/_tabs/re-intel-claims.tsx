"use client";

import * as React from "react";

import { AlertTriangleIcon, CheckIcon, CopyIcon, PlusIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { REIntelClaim, REIntelEvidenceLink, REIntelSource } from "@/lib/types";
import { CLAIM_CATEGORIES, CLAIM_CONFIDENCES, confidenceClass, relationClass } from "./re-intel-shared";

export interface REIntelClaimsSectionProps {
  taskId: string;
  sources: REIntelSource[];
  claims: REIntelClaim[];
  sourceById: Map<number, REIntelSource>;
  copiedRef: string | null;
  onCopyRef: (ref: string) => void;
  onJumpToSource: (sourceId: number) => void;
  onRefresh: () => Promise<void> | void;
}

export function REIntelClaimsSection({
  taskId,
  sources,
  claims,
  sourceById,
  copiedRef,
  onCopyRef,
  onJumpToSource,
  onRefresh,
}: REIntelClaimsSectionProps) {
  const [claimCategoryFilter, setClaimCategoryFilter] = React.useState<string>("all");
  const [showClaimForm, setShowClaimForm] = React.useState(false);
  const [clStatement, setClStatement] = React.useState("");
  const [clSubject, setClSubject] = React.useState("");
  const [clScope, setClScope] = React.useState("");
  const [clTimeframe, setClTimeframe] = React.useState("");
  const [clConfidence, setClConfidence] = React.useState("moderate");
  const [clCategory, setClCategory] = React.useState("synthesis");
  const [clRationale, setClRationale] = React.useState("");
  const [clRevTrigger, setClRevTrigger] = React.useState("");
  const [clLinkSourceId, setClLinkSourceId] = React.useState("none");
  const [clLinkInternalRef, setClLinkInternalRef] = React.useState("");
  const [clLinkLocator, setClLinkLocator] = React.useState("");
  const [clLinkOrigin, setClLinkOrigin] = React.useState("original_observation");
  const [clLinkRelation, setClLinkRelation] = React.useState("supports");
  const [clLinkExcerpt, setClLinkExcerpt] = React.useState("");
  const [savingClaim, setSavingClaim] = React.useState(false);

  const filteredClaims = React.useMemo(() => {
    if (claimCategoryFilter === "all") return claims;
    return claims.filter((c) => c.category === claimCategoryFilter);
  }, [claims, claimCategoryFilter]);

  const resetClaimForm = () => {
    setClStatement("");
    setClSubject("");
    setClScope("");
    setClTimeframe("");
    setClConfidence("moderate");
    setClCategory("synthesis");
    setClRationale("");
    setClRevTrigger("");
    setClLinkSourceId("none");
    setClLinkInternalRef("");
    setClLinkLocator("");
    setClLinkOrigin("original_observation");
    setClLinkRelation("supports");
    setClLinkExcerpt("");
    setShowClaimForm(false);
  };

  const handleSaveClaim = async () => {
    if (!clStatement.trim() || !clSubject.trim() || !clScope.trim()) {
      toast.error(t("Claim statement, subject, and scope are required."));
      return;
    }
    const links: REIntelEvidenceLink[] = [];
    const hasSrc = clLinkSourceId !== "none";
    const hasInt = clLinkInternalRef.trim() !== "";
    if (hasSrc || hasInt) {
      links.push({
        source_id: hasSrc ? Number(clLinkSourceId) : undefined,
        internal_ref: hasInt ? clLinkInternalRef.trim() : undefined,
        locator: clLinkLocator.trim() || (hasSrc ? "summary" : "direct"),
        origin_kind: clLinkOrigin,
        relation: clLinkRelation,
        excerpt: clLinkExcerpt.trim() || undefined,
      });
    }
    setSavingClaim(true);
    try {
      await api.reUpsertIntelClaim(taskId, {
        statement: clStatement.trim(),
        subject: clSubject.trim(),
        scope: clScope.trim(),
        timeframe: clTimeframe.trim() || undefined,
        confidence: clConfidence,
        category: clCategory,
        rationale: clRationale.trim() || undefined,
        revision_trigger: clRevTrigger.trim() || undefined,
        evidence_links: links,
      });
      toast.success(t("Intel claim saved"));
      resetClaimForm();
      await onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingClaim(false);
    }
  };

  const handleDeleteClaim = async (cid: number) => {
    try {
      await api.reDeleteIntelClaim(taskId, cid);
      toast.success(t("Intel claim deleted"));
      await onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-xs font-semibold">{t("Scoped Analytical Claims & Evidence")}</div>
          <div className="text-[11px] text-muted-foreground">
            {t("Synthesis claims linked to exact passages and sample evidence, with deduplicated independent observation counts.")}
          </div>
        </div>
        <Button
          size="sm"
          variant={showClaimForm ? "secondary" : "outline"}
          className="h-7 text-xs"
          onClick={() => (showClaimForm ? resetClaimForm() : setShowClaimForm(true))}
        >
          {showClaimForm ? (
            <>
              <XIcon className="mr-1 size-3.5" /> {t("Cancel")}
            </>
          ) : (
            <>
              <PlusIcon className="mr-1 size-3.5" /> {t("Add claim")}
            </>
          )}
        </Button>
      </div>

      {claims.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setClaimCategoryFilter("all")}
            className={`rounded-md border px-2 py-0.5 text-[11px] transition-colors ${
              claimCategoryFilter === "all"
                ? "border-primary bg-primary text-primary-foreground"
                : "bg-background text-muted-foreground hover:bg-muted"
            }`}
          >
            {t("All")} ({claims.length})
          </button>
          {CLAIM_CATEGORIES.map((cat) => {
            const cnt = claims.filter((c) => c.category === cat.value).length;
            if (cnt === 0) return null;
            return (
              <button
                key={cat.value}
                type="button"
                onClick={() => setClaimCategoryFilter(cat.value)}
                className={`rounded-md border px-2 py-0.5 text-[11px] transition-colors ${
                  claimCategoryFilter === cat.value
                    ? "border-primary bg-primary text-primary-foreground"
                    : "bg-background text-muted-foreground hover:bg-muted"
                }`}
              >
                {cat.label} ({cnt})
              </button>
            );
          })}
        </div>
      )}

      {showClaimForm && (
        <div className="space-y-2 rounded-md border bg-muted/20 p-3">
          <div className="text-xs font-medium">{t("Add analytical claim")}</div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
            <Textarea
              value={clStatement}
              onChange={(e) => setClStatement(e.target.value)}
              placeholder={t("Claim statement (required)")}
              className="min-h-[56px] text-xs sm:col-span-12"
            />
            <Input
              value={clSubject}
              onChange={(e) => setClSubject(e.target.value)}
              placeholder={t("Subject / entity measured (required)")}
              className="h-8 text-xs sm:col-span-4"
            />
            <Input
              value={clScope}
              onChange={(e) => setClScope(e.target.value)}
              placeholder={t("Applicability scope / denominator (required)")}
              className="h-8 text-xs sm:col-span-4"
            />
            <Input
              value={clTimeframe}
              onChange={(e) => setClTimeframe(e.target.value)}
              placeholder={t("Timeframe (optional)")}
              className="h-8 text-xs sm:col-span-4"
            />
            <Select value={clConfidence} onValueChange={setClConfidence}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CLAIM_CONFIDENCES.map((c) => (
                  <SelectItem key={c.value} value={c.value}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={clCategory} onValueChange={setClCategory}>
              <SelectTrigger className="h-8 text-xs sm:col-span-3">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CLAIM_CATEGORIES.map((c) => (
                  <SelectItem key={c.value} value={c.value}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              value={clRationale}
              onChange={(e) => setClRationale(e.target.value)}
              placeholder={t("Rationale (why this confidence level)")}
              className="h-8 text-xs sm:col-span-6"
            />
            <Input
              value={clRevTrigger}
              onChange={(e) => setClRevTrigger(e.target.value)}
              placeholder={t("Revision trigger (what evidence would change this claim)")}
              className="h-8 text-xs sm:col-span-12"
            />
            <div className="text-[11px] font-medium text-muted-foreground sm:col-span-12">
              {t("Initial evidence link (optional)")}
            </div>
            <Select value={clLinkSourceId} onValueChange={setClLinkSourceId}>
              <SelectTrigger className="h-8 text-xs sm:col-span-4">
                <SelectValue placeholder={t("Select external source")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">{t("Internal ref only")}</SelectItem>
                {sources.map((s) => (
                  <SelectItem key={s.id} value={String(s.id)}>
                    src:{s.id} — {s.publisher}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              value={clLinkInternalRef}
              onChange={(e) => setClLinkInternalRef(e.target.value)}
              placeholder={t("Internal ref (e.g. fact:12, finding:4)")}
              className="h-8 font-mono text-xs sm:col-span-3"
            />
            <Input
              value={clLinkLocator}
              onChange={(e) => setClLinkLocator(e.target.value)}
              placeholder={t("Locator (section / table / VA)")}
              className="h-8 text-xs sm:col-span-3"
            />
            <Select value={clLinkRelation} onValueChange={setClLinkRelation}>
              <SelectTrigger className="h-8 text-xs sm:col-span-2">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="supports">supports</SelectItem>
                <SelectItem value="contradicts">contradicts</SelectItem>
                <SelectItem value="limits">limits</SelectItem>
              </SelectContent>
            </Select>
            <Select value={clLinkOrigin} onValueChange={setClLinkOrigin}>
              <SelectTrigger className="h-8 text-xs sm:col-span-4">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="original_observation">original_observation</SelectItem>
                <SelectItem value="cited_secondary">cited_secondary</SelectItem>
                <SelectItem value="unknown">unknown</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={clLinkExcerpt}
              onChange={(e) => setClLinkExcerpt(e.target.value)}
              placeholder={t("Supporting excerpt / quote")}
              className="h-8 text-xs sm:col-span-8"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={resetClaimForm}>
              {t("Cancel")}
            </Button>
            <Button size="sm" className="h-7 text-xs" disabled={savingClaim} onClick={() => void handleSaveClaim()}>
              {t("Save claim")}
            </Button>
          </div>
        </div>
      )}

      {filteredClaims.length === 0 ? (
        <div className="rounded-md border border-dashed p-4 text-center text-xs text-muted-foreground">
          {t("No analytical claims recorded yet.")}
        </div>
      ) : (
        <div className="space-y-2.5">
          {filteredClaims.map((cl) => {
            const refToken = `claim:${cl.id}`;
            return (
              <div key={cl.id} className="space-y-2 rounded-md border bg-card p-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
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
                    <Badge variant="outline" className={`text-[10px] ${confidenceClass(cl.confidence)}`}>
                      {cl.confidence}
                    </Badge>
                    <Badge variant="outline" className="text-[10px]">
                      {cl.category}
                    </Badge>
                    {typeof cl.independent_observation_count === "number" && (
                      <Badge variant="secondary" className="text-[10px]">
                        {t("{count} independent obs.", { count: cl.independent_observation_count })}
                      </Badge>
                    )}
                    {cl.unresolved_supporting_links ? (
                      <Badge
                        variant="outline"
                        className="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-700 dark:text-amber-300"
                      >
                        <AlertTriangleIcon className="mr-1 size-2.5" />
                        {t("{count} unresolved origin", { count: cl.unresolved_supporting_links })}
                      </Badge>
                    ) : null}
                  </div>
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    title={t("Delete claim")}
                    onClick={() => void handleDeleteClaim(cl.id)}
                  >
                    <Trash2Icon className="size-3.5 text-destructive" />
                  </Button>
                </div>

                <div className="font-medium leading-relaxed">{cl.statement}</div>

                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                  <span>
                    <strong>{t("Subject:")}</strong> {cl.subject}
                  </span>
                  <span>
                    <strong>{t("Scope:")}</strong> {cl.scope}
                  </span>
                  {cl.timeframe && (
                    <span>
                      <strong>{t("Timeframe:")}</strong> {cl.timeframe}
                    </span>
                  )}
                </div>

                {cl.rationale && (
                  <div className="text-[11px] leading-relaxed text-muted-foreground">
                    <strong>{t("Rationale:")}</strong> {cl.rationale}
                  </div>
                )}

                {cl.revision_trigger && (
                  <div className="text-[11px] text-muted-foreground">
                    <strong>{t("Revision trigger:")}</strong> {cl.revision_trigger}
                  </div>
                )}

                {cl.provenance_limits && cl.provenance_limits.length > 0 && (
                  <div className="rounded border border-amber-500/30 bg-amber-500/5 px-2 py-1 text-[11px] text-amber-800 dark:text-amber-200">
                    {cl.provenance_limits.join(" · ")}
                  </div>
                )}

                {cl.evidence_links && cl.evidence_links.length > 0 && (
                  <div className="space-y-1 border-t pt-2">
                    {cl.evidence_links.map((lk, idx) => {
                      const linkedSrc = lk.source_id ? sourceById.get(lk.source_id) : null;
                      return (
                        <div
                          key={`${cl.id}-lk-${idx}`}
                          className="rounded border bg-muted/25 px-2 py-1.5 text-[11px]"
                        >
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className={`text-[10px] ${relationClass(lk.relation)}`}>
                              {lk.relation}
                            </Badge>
                            <Badge variant="outline" className="text-[10px]">
                              {lk.origin_kind}
                            </Badge>
                            {lk.source_id ? (
                              <button
                                type="button"
                                onClick={() => onJumpToSource(lk.source_id!)}
                                className="rounded border bg-background px-1.5 py-0.2 font-mono text-[10px] font-medium hover:border-primary hover:text-primary"
                              >
                                src:{lk.source_id}
                                {linkedSrc ? ` (${linkedSrc.publisher})` : ` (${t("missing")})`}
                              </button>
                            ) : null}
                            {lk.internal_ref && (
                              <span className="rounded border bg-background px-1.5 py-0.2 font-mono text-[10px]">
                                {lk.internal_ref}
                              </span>
                            )}
                            {lk.locator && <span className="text-muted-foreground">@ {lk.locator}</span>}
                            {lk.cited_original_source_id ? (
                              <button
                                type="button"
                                onClick={() => onJumpToSource(lk.cited_original_source_id!)}
                                className="font-mono text-[10px] text-muted-foreground underline hover:text-primary"
                              >
                                → src:{lk.cited_original_source_id}
                              </button>
                            ) : lk.cited_original_ref ? (
                              <span className="text-muted-foreground">→ {lk.cited_original_ref}</span>
                            ) : null}
                          </div>
                          {lk.excerpt && (
                            <div className="mt-1 border-l-2 border-muted-foreground/30 pl-2 italic text-muted-foreground">
                              {lk.excerpt}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
