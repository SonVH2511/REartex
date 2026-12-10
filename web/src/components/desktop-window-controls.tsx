"use client";

import * as React from "react";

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

export function DesktopWindowControls({
  variant = "header",
  className,
}: {
  variant?: "header" | "compact" | "overlay";
  className?: string;
}) {
  const isDesktop = useIsDesktop();
  const maximized = useWindowMaximized(isDesktop);

  if (!isDesktop) return null;

  const btnHeight = variant === "header" ? "h-12" : "h-10";
  const showDivider = variant !== "overlay";

  return (
    <div
      data-no-drag="true"
      className={cn("flex shrink-0 items-center select-none", className)}
    >
      {showDivider && (
        <span
          aria-hidden="true"
          className="mr-1.5 ml-1 h-4 w-px shrink-0 bg-border/80"
        />
      )}
      <div className="flex items-stretch">
        <button
          type="button"
          aria-label={t("Minimize")}
          title={t("Minimize")}
          onClick={() => void window.__reartexWinMinimize?.()}
          className={cn(
            "inline-flex w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-muted/80 hover:text-foreground focus-visible:outline-none",
            btnHeight,
          )}
        >
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <path d="M1 5h8" stroke="currentColor" strokeWidth="1.15" />
          </svg>
        </button>
        <button
          type="button"
          aria-label={maximized ? t("Restore") : t("Maximize")}
          title={maximized ? t("Restore") : t("Maximize")}
          onClick={() => void window.__reartexWinToggleMaximize?.()}
          className={cn(
            "inline-flex w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-muted/80 hover:text-foreground focus-visible:outline-none",
            btnHeight,
          )}
        >
          {maximized ? (
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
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
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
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
          aria-label={t("Close")}
          title={t("Close")}
          onClick={() => void window.__reartexWinClose?.()}
          className={cn(
            "inline-flex w-11 items-center justify-center text-muted-foreground transition-colors hover:bg-[#e81123] hover:text-white focus-visible:outline-none",
            btnHeight,
          )}
        >
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <path
              d="M1.5 1.5l7 7M8.5 1.5l-7 7"
              stroke="currentColor"
              strokeWidth="1.15"
            />
          </svg>
        </button>
      </div>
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
      <DesktopWindowControls variant="overlay" />
    </div>
  );
}
