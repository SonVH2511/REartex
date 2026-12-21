import { t } from "@/i18n";

export const SOURCE_TYPES: Array<{ value: string; label: string }> = [
  { value: "vendor_blog", label: "Vendor blog" },
  { value: "advisory", label: "Advisory" },
  { value: "sandbox", label: "Sandbox" },
  { value: "social_post", label: "Social post" },
  { value: "dataset", label: "Dataset" },
  { value: "news", label: "News" },
  { value: "report", label: "Report" },
  { value: "other", label: "Other" },
];

export const ORIGIN_TYPES: Array<{ value: string; label: string }> = [
  { value: "original_observation", label: "Original observation" },
  { value: "cited_secondary", label: "Cited secondary" },
  { value: "mixed", label: "Mixed" },
  { value: "unknown", label: "Unknown" },
];

export const ACCESS_STATUSES: Array<{ value: string; label: string }> = [
  { value: "full_text_read", label: "Full text read" },
  { value: "excerpt_only", label: "Excerpt only" },
  { value: "secondary_only", label: "Secondary only" },
  { value: "unreachable", label: "Unreachable" },
];

export const CLAIM_CATEGORIES: Array<{ value: string; label: string }> = [
  { value: "sample_direct", label: "Sample direct" },
  { value: "external_context", label: "External context" },
  { value: "synthesis", label: "Synthesis" },
];

export const CLAIM_CONFIDENCES: Array<{ value: string; label: string }> = [
  { value: "high", label: "High" },
  { value: "moderate", label: "Moderate" },
  { value: "low", label: "Low" },
  { value: "insufficient", label: "Insufficient" },
];

export interface REIntelSourcePrefill {
  nonce: number;
  title: string;
  publisher: string;
  url: string;
  source_type: string;
  origin_type: string;
  access_status: string;
  accessed_at?: string;
  scope_note?: string;
  banner_note?: string;
}

export function sourceTypeLabel(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "vendor_blog":
      return t("Vendor blog");
    case "advisory":
      return t("Advisory");
    case "sandbox":
      return t("Sandbox");
    case "social_post":
      return t("Social post");
    case "dataset":
      return t("Dataset");
    case "news":
      return t("News");
    case "report":
      return t("Report");
    default:
      return t("Other");
  }
}

export function sourceTypeClass(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "sandbox":
      return "border-purple-500/40 bg-purple-500/10 text-purple-700 dark:text-purple-300";
    case "advisory":
      return "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300";
    case "vendor_blog":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "social_post":
      return "border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300";
    case "dataset":
      return "border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    case "news":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "report":
      return "border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

export function originTypeClass(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "original_observation":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "mixed":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "cited_secondary":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

export function accessStatusClass(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "full_text_read":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "excerpt_only":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "secondary_only":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "unreachable":
      return "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

export function confidenceClass(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "high":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "moderate":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "low":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300";
  }
}

export function relationClass(val?: string): string {
  switch ((val || "").toLowerCase()) {
    case "supports":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "contradicts":
      return "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300";
    case "limits":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}
