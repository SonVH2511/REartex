import { t } from "@/i18n";

import type { LLMPoolMember, LLMProfile } from "./types";

export interface LLMHealthBadge {
  status: "no_key" | "unavailable" | "loading" | "tripped" | "degraded" | "healthy" | "untested";
  label: string;
  cls: string;
  hint?: string;
}

export function formatCooldownText(secs: number): string {
  if (secs <= 0) return "";
  if (secs < 60) return t("{n}s", { n: secs });
  return t("{n}min", { n: Math.ceil(secs / 60) });
}

// Honest health badge for a profile card:
// - Missing API key (except Ollama) is shown immediately.
// - Pool fetch failures or in-flight loads never fall through to "Healthy".
// - Breaker "ok" without a recorded successful call in this session reports "Not tested"
//   rather than claiming "Healthy".
export function resolveLLMHealth(
  p: Pick<LLMProfile, "api_key_hint" | "format">,
  m: Pick<LLMPoolMember, "state" | "fails" | "cooldown_secs" | "last_error" | "last_ok_at"> | undefined,
  opts: { poolLoaded: boolean; poolError?: string | null },
): LLMHealthBadge {
  if (!p.api_key_hint && p.format !== "ollama") {
    return {
      status: "no_key",
      label: t("No Key configured"),
      cls: "border-muted-foreground/40 text-muted-foreground",
      hint: t("No API Key set; cannot be called"),
    };
  }
  if (opts.poolError) {
    return {
      status: "unavailable",
      label: t("Status unavailable"),
      cls: "border-amber-500/50 text-amber-600 dark:text-amber-400",
      hint: opts.poolError,
    };
  }
  if (!opts.poolLoaded) {
    return {
      status: "loading",
      label: t("Checking…"),
      cls: "border-muted-foreground/40 text-muted-foreground",
      hint: t("Loading pool health status"),
    };
  }
  if (m?.state === "tripped") {
    return {
      status: "tripped",
      label:
        m.cooldown_secs > 0
          ? t("Tripped · {cooldown}", { cooldown: formatCooldownText(m.cooldown_secs) })
          : t("Tripped"),
      cls: "border-destructive/50 text-destructive",
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      status: "degraded",
      label: t("Degraded · failed {count} times", { count: m.fails }),
      cls: "border-amber-500/50 text-amber-600 dark:text-amber-400",
      hint: m.last_error,
    };
  }
  if (m?.state === "ok" && m.last_ok_at) {
    return {
      status: "healthy",
      label: t("Healthy"),
      cls: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
      hint: t("Last verified call: {at}", { at: m.last_ok_at }),
    };
  }
  return {
    status: "untested",
    label: t("Not tested"),
    cls: "border-muted-foreground/40 text-muted-foreground",
    hint: t("No successful call recorded in this session yet"),
  };
}
