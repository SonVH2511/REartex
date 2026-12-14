"use client";

import * as React from "react";

import { ChevronLeft, ChevronRight } from "lucide-react";

import { handleAppNavInput } from "@/lib/app-nav-history";
import { resolveDesktopCloseLabel, useDesktopState } from "@/lib/desktop-bridge";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

declare global {
  interface Window {
    __ARTEX_DESKTOP__?: boolean;
    __reartexMaximized?: boolean;
    __reartexWinStartDrag?: () => Promise<void> | void;
    __reartexWinMinimize?: () => Promise<void> | void;
    __reartexWinToggleMaximize?: () => Promise<void> | void;
    __reartexWinClose?: () => Promise<void> | void;
    __reartexWinIsMaximized?: () => Promise<boolean>;
  }
}

const INTERACTIVE_SELECTOR =
  'button, a, input, textarea, select, [role="button"], [role="menuitem"], [role="tab"], [contenteditable="true"], [data-no-drag]';

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return target.closest(INTERACTIVE_SELECTOR) !== null;
}

export function useIsDesktop(): boolean {
  const [isDesktop, setIsDesktop] = React.useState(false);

  React.useEffect(() => {
    const check = () => {
      const detected =
        window.__ARTEX_DESKTOP__ === true ||
        document.documentElement.dataset.reartexDesktop === "true" ||
        typeof window.__reartexWinClose === "function";
      if (detected) setIsDesktop(true);
    };
    check();
    window.addEventListener("reartex-desktop-ready", check);
    return () => window.removeEventListener("reartex-desktop-ready", check);
  }, []);

  return isDesktop;
}

export function useWindowMaximized(enabled: boolean): boolean {
  const [maximized, setMaximized] = React.useState(false);

  React.useEffect(() => {
    if (!enabled) return;

    if (typeof window.__reartexMaximized === "boolean") {
      setMaximized(window.__reartexMaximized);
    }
    if (typeof window.__reartexWinIsMaximized === "function") {
      window
        .__reartexWinIsMaximized()
        .then((m) => setMaximized(Boolean(m)))
        .catch(() => {});
    }

    const onState = (e: Event) => {
      const detail = (e as CustomEvent<{ maximized?: boolean }>).detail;
      if (detail && typeof detail.maximized === "boolean") {
        setMaximized(detail.maximized);
      }
    };
    window.addEventListener("reartex-window-state", onState);
    return () => window.removeEventListener("reartex-window-state", onState);
  }, [enabled]);

  return maximized;
}

export function useDesktopDragHandlers(enabled: boolean) {
  const onMouseDown = React.useCallback(
    (e: React.MouseEvent<HTMLElement>) => {
      if (!enabled) return;
      if (e.button !== 0 || e.detail !== 1) return;
      if (isInteractiveTarget(e.target)) return;
      void window.__reartexWinStartDrag?.();
    },
    [enabled],
  );

  const onDoubleClick = React.useCallback(
    (e: React.MouseEvent<HTMLElement>) => {
      if (!enabled) return;
      if (isInteractiveTarget(e.target)) return;
      void window.__reartexWinToggleMaximize?.();
    },
    [enabled],
  );

  return React.useMemo(
    () => (enabled ? { onMouseDown, onDoubleClick } : {}),
    [enabled, onMouseDown, onDoubleClick],
  );
}

const windowButton =
  "inline-flex h-full w-[46px] items-center justify-center text-foreground/80 transition-colors hover:bg-foreground/10 hover:text-foreground focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";

function DesktopWindowControls() {
  const maximized = useWindowMaximized(true);
  const desktopState = useDesktopState(true);
  const closeLabel = t(resolveDesktopCloseLabel(desktopState));

  return (
    <div data-no-drag="true" className="flex h-full shrink-0 items-stretch select-none">
      <button
        type="button"
        aria-label={t("Minimize")}
        title={t("Minimize")}
        onClick={() => void window.__reartexWinMinimize?.()}
        className={windowButton}
      >
        <svg width="12" height="12" viewBox="0 0 10 10" aria-hidden="true">
          <path d="M1 5h8" stroke="currentColor" strokeWidth="1.15" />
        </svg>
      </button>
      <button
        type="button"
        aria-label={maximized ? t("Restore") : t("Maximize")}
        title={maximized ? t("Restore") : t("Maximize")}
        onClick={() => void window.__reartexWinToggleMaximize?.()}
        className={windowButton}
      >
        {maximized ? (
          <svg width="12" height="12" viewBox="0 0 10 10" aria-hidden="true">
            <path
              d="M2.5 3.5V1.5h6v6h-2"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.1"
            />
            <rect
              x="1.5"
              y="3.5"
              width="5"
              height="5"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.1"
            />
          </svg>
        ) : (
          <svg width="12" height="12" viewBox="0 0 10 10" aria-hidden="true">
            <rect
              x="1.5"
              y="1.5"
              width="7"
              height="7"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.1"
            />
          </svg>
        )}
      </button>
      <button
        type="button"
        aria-label={closeLabel}
        title={closeLabel}
        onClick={() => void window.__reartexWinClose?.()}
        className={cn(windowButton, "hover:bg-[#e81123] hover:text-white")}
      >
        <svg width="12" height="12" viewBox="0 0 10 10" aria-hidden="true">
          <path
            d="M1.5 1.5l7 7M8.5 1.5l-7 7"
            stroke="currentColor"
            strokeWidth="1.15"
          />
        </svg>
      </button>
    </div>
  );
}

// The shell reserves this row above both the sidebar and the page scrollport.
export function DesktopTitlebar({ children }: { children: React.ReactNode }) {
  const dragHandlers = useDesktopDragHandlers(true);
  return (
    <div
      {...dragHandlers}
      data-slot="desktop-titlebar"
      className="fixed inset-x-0 top-0 z-40 flex h-(--titlebar-height) items-center gap-1 bg-sidebar pl-2 select-none"
    >
      {children}
      {(["back", "forward"] as const).map((dir) => {
        const Icon = dir === "back" ? ChevronLeft : ChevronRight;
        const label = dir === "back" ? t("Back") : t("Forward");
        return (
          <button
            type="button"
            key={dir}
            aria-label={label}
            title={label}
            onClick={() => handleAppNavInput(dir)}
            className="grid size-7 place-items-center rounded-md text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground focus-visible:outline-ring"
          >
            <Icon className="size-4" />
          </button>
        );
      })}
      <div className="h-full flex-1" />
      <DesktopWindowControls />
    </div>
  );
}

export function DesktopOverlayTitlebar() {
  const isDesktop = useIsDesktop();
  const dragHandlers = useDesktopDragHandlers(isDesktop);

  if (!isDesktop) return null;

  return (
    <div
      {...dragHandlers}
      className="fixed inset-x-0 top-0 z-50 flex h-10 items-center justify-end select-none"
    >
      <DesktopWindowControls />
    </div>
  );
}
