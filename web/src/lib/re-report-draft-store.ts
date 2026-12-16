import { auth } from "@/lib/auth";
import { registerDesktopDirtySource } from "@/lib/desktop-bridge";

/**
 * Volatile in-memory session store for unsaved Client Report drafts, keyed by
 * (account, taskId). Never writes to localStorage, sessionStorage, cookies, or disk,
 * and never triggers background server saves.
 */
export interface SessionClientReportDraft {
  account: string;
  taskId: string;
  language: "vi" | "en";
  title: string;
  markdown: string;
  /** Exact server report version hash this draft branched from (or "__none__" when created on an empty task). */
  baseContentHash: string;
  baseBundleHash?: string;
  /** Approved/previewed asset digests reviewed alongside this draft prior to first save. */
  reviewedAssetHashes?: Record<string, string>;
  updatedAt: number;
}

const sessionDrafts = new Map<string, SessionClientReportDraft>();
let dirtySourceRegistered = false;

export function getCurrentReportAccount(): string {
  const raw = auth.getCurrentUser()?.username?.trim().toLowerCase();
  return raw || "__anonymous__";
}

function draftKey(account: string, taskId: string): string {
  return `${account}\u0000${taskId}`;
}

export function ensureSessionReportDraftDirtySource(): void {
  if (dirtySourceRegistered) return;
  dirtySourceRegistered = true;
  registerDesktopDirtySource("re-client-report:session-drafts", () =>
    hasAnySessionReportDraft(getCurrentReportAccount()),
  );
}

export function getSessionReportDraft(account: string, taskId: string): SessionClientReportDraft | null {
  return sessionDrafts.get(draftKey(account, taskId)) ?? null;
}

export function setSessionReportDraft(
  account: string,
  taskId: string,
  draft: Omit<SessionClientReportDraft, "account" | "taskId" | "updatedAt">,
): void {
  ensureSessionReportDraftDirtySource();
  sessionDrafts.set(draftKey(account, taskId), {
    account,
    taskId,
    language: draft.language === "en" ? "en" : "vi",
    title: draft.title,
    markdown: draft.markdown,
    baseContentHash: draft.baseContentHash || "__none__",
    ...(draft.baseBundleHash ? { baseBundleHash: draft.baseBundleHash } : {}),
    ...(draft.reviewedAssetHashes && Object.keys(draft.reviewedAssetHashes).length > 0
      ? { reviewedAssetHashes: { ...draft.reviewedAssetHashes } }
      : {}),
    updatedAt: Date.now(),
  });
}

export function clearSessionReportDraft(account: string, taskId: string): void {
  sessionDrafts.delete(draftKey(account, taskId));
}

export function hasAnySessionReportDraft(account: string): boolean {
  const prefix = `${account}\u0000`;
  for (const key of sessionDrafts.keys()) {
    if (key.startsWith(prefix)) return true;
  }
  return false;
}

export function clearAllSessionReportDraftsForAccount(account: string): void {
  const prefix = `${account}\u0000`;
  for (const key of Array.from(sessionDrafts.keys())) {
    if (key.startsWith(prefix)) sessionDrafts.delete(key);
  }
}

export function resetAllSessionReportDraftsForTests(): void {
  sessionDrafts.clear();
}
