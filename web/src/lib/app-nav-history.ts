"use client";

import * as React from "react";

export type AppNavDirection = "back" | "forward";

export interface AppNavHandler {
  /** Return true if this layer handled the navigation step; false to cascade outward. */
  onNavigate: (dir: AppNavDirection) => boolean;
}

interface RegisteredEntry {
  id: number;
  priority: number;
  handler: AppNavHandler;
}

export const NAV_PRIORITY_DRAWER = 120;
export const NAV_PRIORITY_SUBTAB = 100;
export const NAV_PRIORITY_PAGE_TABS = 50;

const GUARD_KEY = "__reartexNavGuard";

let nextEntryId = 1;
const entries: RegisteredEntry[] = [];
const listenerCountSubscribers = new Set<() => void>();

let lastConsumedInputTs = 0;
let lastHandledNavTs = 0;
let passingThrough = false;
let passThroughTimer: number | null = null;

function notifySubscribers() {
  for (const fn of listenerCountSubscribers) {
    try {
      fn();
    } catch {
      /* ignore */
    }
  }
}

export function hasActiveNavHandlers(): boolean {
  return entries.length > 0;
}

export function subscribeNavHandlers(cb: () => void): () => void {
  listenerCountSubscribers.add(cb);
  return () => {
    listenerCountSubscribers.delete(cb);
  };
}

export function registerNavHandler(priority: number, handler: AppNavHandler): () => void {
  const id = nextEntryId++;
  entries.push({ id, priority, handler });
  // Higher priority first; ties prefer most recently registered (LIFO).
  entries.sort((a, b) => (b.priority !== a.priority ? b.priority - a.priority : b.id - a.id));
  notifySubscribers();
  return () => {
    const idx = entries.findIndex((e) => e.id === id);
    if (idx >= 0) {
      entries.splice(idx, 1);
      notifySubscribers();
    }
  };
}

export function ensureNavGuardState() {
  if (typeof window === "undefined") return;
  try {
    const cur = window.history.state as Record<string, unknown> | null;
    if (!cur?.[GUARD_KEY]) {
      window.history.pushState({ ...(cur || {}), [GUARD_KEY]: true }, "", window.location.href);
    }
  } catch {
    /* ignore */
  }
}

export function replaceUrlPreservingGuard(nextUrl: string) {
  if (typeof window === "undefined") return;
  try {
    const cur = window.history.state as Record<string, unknown> | null;
    window.history.replaceState(cur || {}, "", nextUrl);
  } catch {
    /* ignore */
  }
}

function beginPassThrough() {
  passingThrough = true;
  if (passThroughTimer !== null) {
    window.clearTimeout(passThroughTimer);
  }
  passThroughTimer = window.setTimeout(() => {
    passingThrough = false;
    passThroughTimer = null;
  }, 400);
}

/**
 * Runs registered Tier-1 (active tab/drawer) -> Tier-2 (task tab history) handlers.
 * Returns true if an in-app layer consumed the step; false if all layers are empty.
 */
export function dispatchLayeredNav(dir: AppNavDirection): boolean {
  const now = Date.now();
  if (now - lastHandledNavTs < 120) {
    return true;
  }
  // Snapshot because handlers may unmount/re-register synchronously.
  const snapshot = entries.slice();
  for (const entry of snapshot) {
    try {
      if (entry.handler.onNavigate(dir)) {
        lastHandledNavTs = now;
        return true;
      }
    } catch {
      /* continue to outer layer */
    }
  }
  return false;
}

/**
 * Unified entry point for Mouse Back/Forward, Alt+Left/Right, and Desktop WM_APPCOMMAND.
 */
export function handleAppNavInput(dir: AppNavDirection): boolean {
  if (typeof window === "undefined") return false;
  if (dispatchLayeredNav(dir)) {
    lastConsumedInputTs = Date.now();
    return true;
  }
  // All in-app layers exhausted -> cleanly fall back to Tier-3 page navigation.
  beginPassThrough();
  if (dir === "back") {
    const cur = window.history.state as Record<string, unknown> | null;
    if (cur?.[GUARD_KEY]) {
      window.history.go(-2);
    } else {
      window.history.back();
    }
  } else {
    window.history.forward();
  }
  return false;
}

/**
 * Capture-phase popstate handler installed once by AppNavBridge.
 */
export function handleAppPopState(e: PopStateEvent) {
  if (typeof window === "undefined") return;
  if (passingThrough) return;
  if (!hasActiveNavHandlers()) return;

  const now = Date.now();
  // If mouseup / WM_APPCOMMAND JUST handled an in-app back step and WebView2 still emitted popstate,
  // swallow the duplicate popstate and restore the guard without double-stepping.
  if (now - lastConsumedInputTs < 240) {
    e.stopImmediatePropagation();
    ensureNavGuardState();
    return;
  }

  // Triggered directly by browser Back button or unblocked native back:
  if (dispatchLayeredNav("back")) {
    e.stopImmediatePropagation();
    ensureNavGuardState();
    return;
  }

  // Tier 1 & Tier 2 are empty -> user wants to leave the page!
  // Because popstate already popped the guard entry onto the same URL, step back one more time.
  beginPassThrough();
  window.history.back();
}

/**
 * React hook to register a layered navigation handler while a component is mounted.
 */
export function useAppNavHandler(priority: number, onNavigate: (dir: AppNavDirection) => boolean, active = true) {
  const fnRef = React.useRef(onNavigate);
  fnRef.current = onNavigate;

  React.useEffect(() => {
    if (!active) return;
    return registerNavHandler(priority, {
      onNavigate: (dir) => fnRef.current(dir),
    });
  }, [priority, active]);
}
