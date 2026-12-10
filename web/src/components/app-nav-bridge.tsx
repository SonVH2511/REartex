"use client";

import * as React from "react";

import {
  type AppNavDirection,
  ensureNavGuardState,
  handleAppNavInput,
  handleAppPopState,
  hasActiveNavHandlers,
  subscribeNavHandlers,
} from "@/lib/app-nav-history";

declare global {
  interface Window {
    __reartexHandleAppNav?: (dir: AppNavDirection) => boolean;
    __reartexHasNavHandlers?: () => boolean;
  }
}

/**
 * Single global navigation bridge mounted once in RootLayout.
 * Routes Mouse Back/Forward (button 3 / 4), Alt+Left/Right, Desktop WM_APPCOMMAND,
 * and browser popstate cleanly through REartex's 3-tier navigation stack:
 *   Tier 1: Active tab sub-history / open drawer
 *   Tier 2: Task Detail tab switch history
 *   Tier 3: Page-level browser/router navigation
 */
export function AppNavBridge() {
  React.useEffect(() => {
    window.__reartexHandleAppNav = (dir: AppNavDirection) => handleAppNavInput(dir);
    window.__reartexHasNavHandlers = () => hasActiveNavHandlers();

    const syncGuard = () => {
      if (hasActiveNavHandlers()) {
        ensureNavGuardState();
      }
    };
    syncGuard();
    const unsub = subscribeNavHandlers(syncGuard);

    const onMouseSide = (e: MouseEvent) => {
      if (e.button !== 3 && e.button !== 4) return;
      if (!hasActiveNavHandlers()) return;
      e.preventDefault();
      e.stopPropagation();
      if (e.type === "mouseup") {
        handleAppNavInput(e.button === 3 ? "back" : "forward");
      }
    };

    const onKeyAltNav = (e: KeyboardEvent) => {
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.preventDefault();
      e.stopPropagation();
      handleAppNavInput(e.key === "ArrowLeft" ? "back" : "forward");
    };

    const onDesktopEvent = (ev: Event) => {
      const detail = (ev as CustomEvent<{ dir?: AppNavDirection }>).detail;
      if (detail?.dir === "back" || detail?.dir === "forward") {
        handleAppNavInput(detail.dir);
      }
    };

    window.addEventListener("mousedown", onMouseSide, true);
    window.addEventListener("mouseup", onMouseSide, true);
    window.addEventListener("auxclick", onMouseSide, true);
    window.addEventListener("keydown", onKeyAltNav, true);
    window.addEventListener("reartex-ide-nav", onDesktopEvent);
    window.addEventListener("popstate", handleAppPopState, true);

    return () => {
      unsub();
      delete window.__reartexHandleAppNav;
      delete window.__reartexHasNavHandlers;
      window.removeEventListener("mousedown", onMouseSide, true);
      window.removeEventListener("mouseup", onMouseSide, true);
      window.removeEventListener("auxclick", onMouseSide, true);
      window.removeEventListener("keydown", onKeyAltNav, true);
      window.removeEventListener("reartex-ide-nav", onDesktopEvent);
      window.removeEventListener("popstate", handleAppPopState, true);
    };
  }, []);

  return null;
}
