"use client";

import * as React from "react";

export type DesktopCloseBehavior = "hide_to_tray" | "ask_before_exit";
export type DesktopExitScope = "app" | "desktop";

export interface DesktopSavedRoute {
  user: string;
  path: string;
  updated_at?: string;
}

export interface DesktopState {
  closeBehavior: DesktopCloseBehavior;
  trayAvailable: boolean;
  exitScope: DesktopExitScope;
  lastRoute?: DesktopSavedRoute | null;
}

export interface DesktopExitRequest {
  seq: number;
  source: "tray" | "window_close" | string;
  scope: DesktopExitScope;
  closeBehavior: DesktopCloseBehavior;
}

export interface DesktopDraftCheck {
  hasUnsavedChanges: boolean;
  draftCount: number;
}

export const DEFAULT_DESKTOP_STATE: DesktopState = {
  closeBehavior: "hide_to_tray",
  trayAvailable: true,
  exitScope: "app",
  lastRoute: null,
};

declare global {
  interface Window {
    __ARTEX_DESKTOP__?: boolean;
    __reartexMaximized?: boolean;
    __reartexDesktopState?: DesktopState;
    __reartexPendingExitRequest?: DesktopExitRequest | null;
    __reartexPendingOpenAppPrefs?: boolean;
    __reartexWinStartDrag?: () => Promise<void> | void;
    __reartexWinMinimize?: () => Promise<void> | void;
    __reartexWinToggleMaximize?: () => Promise<void> | void;
    __reartexWinClose?: () => Promise<void> | void;
    __reartexWinIsMaximized?: () => Promise<boolean>;
    __reartexGetDesktopState?: () => Promise<DesktopState>;
    __reartexSetCloseBehavior?: (behavior: DesktopCloseBehavior) => Promise<DesktopState>;
    __reartexSaveLastRoute?: (user: string, path: string) => Promise<void> | void;
    __reartexClearLastRoute?: () => Promise<void> | void;
    __reartexOpenInBrowser?: (path: string) => Promise<void> | void;
    __reartexRequestExit?: (source: string) => Promise<void> | void;
    __reartexExitDialogMounted?: (seq: number) => Promise<void> | void;
    __reartexResolveExit?: (seq: number, confirmed: boolean) => Promise<void> | void;
  }
}

export function normalizeDesktopState(raw: unknown): DesktopState {
  if (!raw || typeof raw !== "object") return DEFAULT_DESKTOP_STATE;
  const obj = raw as Partial<DesktopState>;
  return {
    closeBehavior: obj.closeBehavior === "ask_before_exit" ? "ask_before_exit" : "hide_to_tray",
    trayAvailable: typeof obj.trayAvailable === "boolean" ? obj.trayAvailable : true,
    exitScope: obj.exitScope === "desktop" ? "desktop" : "app",
    lastRoute: obj.lastRoute && typeof obj.lastRoute.path === "string" ? obj.lastRoute : null,
  };
}

// Pure label resolver so X button tooltip, aria-label, and Preferences copy stay 100% in sync.
export function resolveDesktopCloseLabel(state: Pick<DesktopState, "closeBehavior" | "trayAvailable" | "exitScope">): string {
  if (state.closeBehavior === "ask_before_exit") {
    return state.exitScope === "desktop"
      ? "Exit desktop (asks before exiting)"
      : "Exit REartex (asks before exiting)";
  }
  if (!state.trayAvailable) {
    return "Minimize to taskbar (system tray unavailable)";
  }
  return "Hide to system tray";
}

export function shouldConfirmDesktopExit(
  source: string,
  scope: DesktopExitScope,
  closeBehavior: DesktopCloseBehavior,
  hasUnsavedChanges: boolean,
): boolean {
  if (hasUnsavedChanges) return true;
  if (scope === "app") return true;
  if (source === "window_close" && closeBehavior === "ask_before_exit") return true;
  return false;
}

export function sanitizeDesktopRoutePath(raw: string): string {
  const p = raw.trim();
  if (!p || p.length > 2048) return "";
  if (!p.startsWith("/") || p.startsWith("//")) return "";
  if (/[\x00-\x1f\x7f]/.test(p)) return "";
  const lower = p.toLowerCase();
  if (lower.startsWith("/login") || lower.startsWith("/setup") || lower.startsWith("/poc-render")) {
    return "";
  }
  return p;
}

type DirtyChecker = () => boolean;
const dirtyCheckers = new Map<string, DirtyChecker>();

export function registerDesktopDirtySource(id: string, checker: DirtyChecker): () => void {
  dirtyCheckers.set(id, checker);
  return () => {
    dirtyCheckers.delete(id);
  };
}

export function useDesktopDirtySource(id: string, isDirty: boolean): void {
  const dirtyRef = React.useRef(isDirty);
  dirtyRef.current = isDirty;

  React.useEffect(() => {
    return registerDesktopDirtySource(id, () => dirtyRef.current);
  }, [id]);
}

// Per-element user-edit tracking handles React controlled inputs where React
// synchronizes DOM `defaultValue` with `value` on every re-render.
const baselineValues = new WeakMap<Element, string>();
const userEditedElements = new WeakSet<Element>();
const trackedDocuments = new WeakSet<Document>();

function isEditableElement(el: unknown): el is HTMLElement {
  if (!el || typeof el !== "object") return false;
  const node = el as HTMLElement;
  const tag = (node.tagName || "").toUpperCase();
  if (tag === "TEXTAREA" || tag === "INPUT") {
    if ((node as HTMLInputElement).disabled || (node as HTMLInputElement).readOnly) return false;
    return true;
  }
  if (node.getAttribute?.("contenteditable") === "true" || node.isContentEditable) {
    return true;
  }
  return false;
}

function readFieldValue(el: HTMLElement): string {
  const tag = (el.tagName || "").toUpperCase();
  if (tag === "TEXTAREA" || tag === "INPUT") {
    return (el as HTMLInputElement | HTMLTextAreaElement).value ?? "";
  }
  return el.textContent ?? "";
}

function isElementVisible(el: HTMLElement): boolean {
  if (el.hidden || el.getAttribute("aria-hidden") === "true") return false;
  if (el.closest('[data-desktop-ignore-dirty="true"]')) return false;
  const view = el.ownerDocument?.defaultView;
  if (view && typeof view.getComputedStyle === "function") {
    const style = view.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") return false;
  }
  if (typeof el.getBoundingClientRect === "function") {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
  }
  return true;
}

function looksLikeFilterInput(el: HTMLElement): boolean {
  const tag = (el.tagName || "").toUpperCase();
  if (tag === "INPUT") {
    const type = ((el as HTMLInputElement).type || "text").toLowerCase();
    if (
      type === "search" ||
      type === "hidden" ||
      type === "checkbox" ||
      type === "radio" ||
      type === "button" ||
      type === "submit" ||
      type === "file"
    ) {
      return true;
    }
  }
  const role = (el.getAttribute("role") || "").toLowerCase();
  if (role === "searchbox" || role === "combobox") return true;
  const placeholder = (el.getAttribute("placeholder") || "").toLowerCase();
  const aria = (el.getAttribute("aria-label") || "").toLowerCase();
  const combined = `${placeholder} ${aria}`;
  if (/\b(search|filter|find)\b/.test(combined)) return true;
  return false;
}

function recordBaselineIfMissing(el: HTMLElement): void {
  if (!baselineValues.has(el)) {
    baselineValues.set(el, readFieldValue(el));
  }
}

function markFieldInteraction(el: HTMLElement): void {
  if (looksLikeFilterInput(el) || el.closest('[data-desktop-ignore-dirty="true"]')) return;
  const cur = readFieldValue(el);
  if (!baselineValues.has(el)) {
    const tag = (el.tagName || "").toUpperCase();
    const domDefault =
      tag === "TEXTAREA" || tag === "INPUT"
        ? ((el as HTMLInputElement | HTMLTextAreaElement).defaultValue ?? "")
        : "";
    // If React already synchronized defaultValue === value before focusin, treat "" as baseline
    // when non-empty user input arrives so controlled inputs are never missed.
    baselineValues.set(el, domDefault !== cur ? domDefault : "");
  }
  const base = baselineValues.get(el) ?? "";
  if (cur !== base) {
    userEditedElements.add(el);
  } else {
    userEditedElements.delete(el);
  }
}

function clearFormDirtyTracking(root: Element | Document): void {
  const fields = root.querySelectorAll("textarea, input, [contenteditable='true']");
  for (const field of fields) {
    userEditedElements.delete(field);
    baselineValues.set(field, readFieldValue(field as HTMLElement));
  }
}

/**
 * Explicitly clears DOM-level dirty tracking for a form, container, or document
 * ONLY after a verified save completes or the user explicitly discards changes.
 */
export function clearDesktopDraftTracking(root?: Element | Document | null): void {
  const target = root ?? (typeof document !== "undefined" ? document : null);
  if (!target) return;
  clearFormDirtyTracking(target);
}

/**
 * Installs capture-phase listeners on a document so edits in React controlled
 * inputs/textareas are tracked accurately even when React keeps DOM defaultValue
 * equal to value. Idempotent per Document.
 *
 * NOTE: Form `submit` events intentionally do NOT clear dirty state because a
 * submit handler may preventDefault(), fail client validation, or fail over the
 * network. Only explicit `reset` or post-save `clearDesktopDraftTracking()`
 * clears tracked baselines.
 */
export function installDesktopDraftTracker(doc?: Document): void {
  const targetDoc = doc ?? (typeof document !== "undefined" ? document : undefined);
  if (!targetDoc || trackedDocuments.has(targetDoc)) return;
  trackedDocuments.add(targetDoc);

  targetDoc.addEventListener(
    "focusin",
    (e) => {
      if (isEditableElement(e.target) && !looksLikeFilterInput(e.target)) {
        recordBaselineIfMissing(e.target);
      }
    },
    true,
  );

  const onEdit = (e: Event) => {
    if (isEditableElement(e.target)) {
      markFieldInteraction(e.target);
    }
  };
  targetDoc.addEventListener("input", onEdit, true);
  targetDoc.addEventListener("change", onEdit, true);

  const onFormReset = (e: Event) => {
    if (e.target instanceof Element) {
      clearFormDirtyTracking(e.target);
    }
  };
  targetDoc.addEventListener("reset", onFormReset, true);
}

if (typeof document !== "undefined") {
  installDesktopDraftTracker(document);
}

function isFieldDirty(el: HTMLElement): boolean {
  if (!isElementVisible(el) || looksLikeFilterInput(el)) return false;
  const cur = readFieldValue(el);

  if (userEditedElements.has(el)) {
    const base = baselineValues.get(el) ?? "";
    if (cur === base) {
      userEditedElements.delete(el);
      return false;
    }
    if (cur.trim().length === 0 && base.trim().length === 0) {
      userEditedElements.delete(el);
      return false;
    }
    return true;
  }

  const tag = (el.tagName || "").toUpperCase();
  if (tag === "TEXTAREA" || tag === "INPUT") {
    const domDefault = (el as HTMLInputElement | HTMLTextAreaElement).defaultValue ?? "";
    if (cur.trim().length > 0 && cur !== domDefault) {
      return true;
    }
    return false;
  }

  if (el.getAttribute("contenteditable") === "true" || el.isContentEditable) {
    const base = baselineValues.get(el) ?? "";
    return cur.trim().length > 0 && cur !== base;
  }
  return false;
}

/**
 * Inspects registered dirty sources plus visible editable drafts (including React
 * controlled textareas/inputs) so Exit warns accurately when unsaved content would
 * be discarded, while avoiding false positives on search/filter boxes.
 */
export function detectUnsavedDrafts(doc?: Document): DesktopDraftCheck {
  const targetDoc = doc ?? (typeof document !== "undefined" ? document : undefined);
  let count = 0;
  for (const check of dirtyCheckers.values()) {
    try {
      if (check()) count++;
    } catch {
      /* ignore broken checker */
    }
  }

  if (!targetDoc) {
    return { hasUnsavedChanges: count > 0, draftCount: count };
  }

  const checked = new Set<Element>();
  const textareas = targetDoc.querySelectorAll<HTMLTextAreaElement>("textarea:not([disabled]):not([readonly])");
  for (const ta of textareas) {
    checked.add(ta);
    if (isFieldDirty(ta)) count++;
  }

  const inputs = targetDoc.querySelectorAll<HTMLInputElement>("input:not([disabled]):not([readonly])");
  for (const inp of inputs) {
    if (checked.has(inp)) continue;
    // Detect user-edited controlled inputs anywhere on the page (dialogs, forms, cards)
    // plus classic unmanaged form/dialog inputs.
    const inFormOrDialog = Boolean(inp.closest('[role="dialog"], form'));
    if (!userEditedElements.has(inp) && !inFormOrDialog) continue;
    checked.add(inp);
    if (isFieldDirty(inp)) count++;
  }

  const editables = targetDoc.querySelectorAll<HTMLElement>('[contenteditable="true"]');
  for (const el of editables) {
    if (checked.has(el)) continue;
    checked.add(el);
    if (isFieldDirty(el)) count++;
  }

  return { hasUnsavedChanges: count > 0, draftCount: count };
}

export function useDesktopState(enabled: boolean): DesktopState {
  const [state, setState] = React.useState<DesktopState>(() =>
    typeof window !== "undefined" && window.__reartexDesktopState
      ? normalizeDesktopState(window.__reartexDesktopState)
      : DEFAULT_DESKTOP_STATE,
  );

  React.useEffect(() => {
    if (!enabled || typeof window === "undefined") return;
    let alive = true;
    const sync = (next: unknown) => {
      if (!alive) return;
      const normalized = normalizeDesktopState(next);
      window.__reartexDesktopState = normalized;
      setState(normalized);
    };

    if (window.__reartexDesktopState) {
      sync(window.__reartexDesktopState);
    }
    if (typeof window.__reartexGetDesktopState === "function") {
      window
        .__reartexGetDesktopState()
        .then(sync)
        .catch(() => undefined);
    }

    const onState = (e: Event) => {
      sync((e as CustomEvent<DesktopState>).detail);
    };
    const onReady = () => {
      if (typeof window.__reartexGetDesktopState === "function") {
        window
          .__reartexGetDesktopState()
          .then(sync)
          .catch(() => undefined);
      }
    };
    window.addEventListener("reartex-desktop-state", onState);
    window.addEventListener("reartex-desktop-ready", onReady);
    return () => {
      alive = false;
      window.removeEventListener("reartex-desktop-state", onState);
      window.removeEventListener("reartex-desktop-ready", onReady);
    };
  }, [enabled]);

  return state;
}

export async function setDesktopCloseBehavior(behavior: DesktopCloseBehavior): Promise<DesktopState> {
  if (typeof window !== "undefined" && typeof window.__reartexSetCloseBehavior === "function") {
    const updated = normalizeDesktopState(await window.__reartexSetCloseBehavior(behavior));
    window.__reartexDesktopState = updated;
    window.dispatchEvent(new CustomEvent("reartex-desktop-state", { detail: updated }));
    return updated;
  }
  return { ...DEFAULT_DESKTOP_STATE, closeBehavior: behavior };
}

export function saveDesktopLastRoute(user: string, path: string): void {
  const cleanUser = user.trim();
  const cleanPath = sanitizeDesktopRoutePath(path);
  if (!cleanUser || !cleanPath || typeof window === "undefined") return;
  try {
    void window.__reartexSaveLastRoute?.(cleanUser, cleanPath);
  } catch {
    /* best effort */
  }
}

export function clearDesktopLastRoute(): void {
  if (typeof window === "undefined") return;
  try {
    void window.__reartexClearLastRoute?.();
  } catch {
    /* best effort */
  }
}

export function openDesktopAppPreferences(): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent("reartex-open-app-preferences"));
}

export function openDesktopInBrowser(path?: string): void {
  if (typeof window === "undefined") return;
  const target = sanitizeDesktopRoutePath(path ?? "") || "/function/tasks";
  if (typeof window.__reartexOpenInBrowser === "function") {
    void window.__reartexOpenInBrowser(target);
  } else {
    window.open(target, "_blank", "noopener,noreferrer");
  }
}
