"use client";

import * as React from "react";

import { usePathname, useRouter } from "next/navigation";

import { AlertTriangle, ExternalLink, Monitor, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { useIsDesktop } from "@/components/desktop-window-controls";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import {
  clearDesktopLastRoute,
  type DesktopCloseBehavior,
  type DesktopExitRequest,
  detectUnsavedDrafts,
  installDesktopDraftTracker,
  openDesktopInBrowser,
  resolveDesktopCloseLabel,
  sanitizeDesktopRoutePath,
  saveDesktopLastRoute,
  setDesktopCloseBehavior,
  shouldConfirmDesktopExit,
  useDesktopState,
} from "@/lib/desktop-bridge";

interface ExitImpactSnapshot {
  status: "loading" | "ready" | "unknown";
  taskMetricsAvailable?: boolean;
  runningTasks: number;
  runningSolverJobs: number;
  activeChatRuns: number;
  activeStreams: number;
}

const SESSION_RESTORED_KEY = "reartex.desktop.sessionRestored";

function extractTaskDetailId(path: string): string | null {
  try {
    const u = new URL(path, "http://localhost");
    const norm = u.pathname.replace(/\/+$/, "");
    if (norm !== "/function/tasks/detail") return null;
    const id = (u.searchParams.get("id") || "").trim();
    return id || null;
  } catch {
    return null;
  }
}

function isPermanentTaskUnavailableError(err: unknown): boolean {
  if (err && typeof err === "object" && "status" in err) {
    const status = Number((err as { status?: unknown }).status);
    return status === 404 || status === 403 || status === 410;
  }
  const msg = err instanceof Error ? err.message : String(err ?? "");
  return /\b(404|403|410)\b/.test(msg);
}

function DesktopRoutePersistence() {
  const pathname = usePathname();
  const router = useRouter();
  const routerRef = React.useRef(router);
  routerRef.current = router;
  const pathnameRef = React.useRef(pathname);
  pathnameRef.current = pathname;

  const mountedRef = React.useRef(true);
  // Explicit restore phase prevents startup persistence from overwriting the saved
  // lastRoute while an async task existence check is still in flight.
  const restorePhaseRef = React.useRef<"pending" | "restoring" | "done">("pending");
  const restoreGenRef = React.useRef(0);
  const restoreStartPathRef = React.useRef<string>("");
  const restoreStartLocRef = React.useRef<string>("");
  const preserveLastRouteOnLocRef = React.useRef<string | null>(null);
  const pendingNavTargetRef = React.useRef<string | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Restore last visited task/page ONCE on fresh launch if it belongs to the signed-in user.
  // Intentionally does NOT depend on desktopState.lastRoute so state broadcasts from Go
  // never cancel an in-flight api.task(id) validation.
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const norm = pathname.replace(/\/+$/, "");
    if (norm === "/login" || norm === "/setup" || norm === "/poc-render") return;
    const user = auth.getCurrentUser();
    if (!user?.username) return;

    const finishRestore = (markSessionDone: boolean) => {
      if (markSessionDone) {
        try {
          window.sessionStorage.setItem(SESSION_RESTORED_KEY, "1");
        } catch {
          /* ignore */
        }
      }
      restorePhaseRef.current = "done";
    };

    // If startup restore is currently in-flight and the user manually navigates away,
    // abort the pending restore immediately so a late api.task(id) response can NEVER
    // yank the user back to the old task (U03).
    if (restorePhaseRef.current === "restoring") {
      const liveLoc = `${window.location.pathname}${window.location.search}`;
      if (pathname !== restoreStartPathRef.current || liveLoc !== restoreStartLocRef.current) {
        restoreGenRef.current += 1;
        finishRestore(true);
      }
      return;
    }

    if (restorePhaseRef.current !== "pending") return;

    try {
      if (window.sessionStorage.getItem(SESSION_RESTORED_KEY) === "1") {
        restorePhaseRef.current = "done";
        return;
      }
    } catch {
      /* sessionStorage unavailable */
    }

    const startPathname = pathname;
    const startLocation = `${window.location.pathname}${window.location.search}`;
    const startUsername = user.username;
    const myGen = ++restoreGenRef.current;
    restoreStartPathRef.current = startPathname;
    restoreStartLocRef.current = startLocation;
    restorePhaseRef.current = "restoring";

    const isRestoreStale = (): boolean => {
      if (!mountedRef.current || myGen !== restoreGenRef.current) return true;
      const liveUser = auth.getCurrentUser();
      if (!liveUser?.username || liveUser.username !== startUsername) return true;
      const liveLoc = `${window.location.pathname}${window.location.search}`;
      if (liveLoc !== startLocation || pathnameRef.current !== startPathname) return true;
      return false;
    };

    const runRestore = async () => {
      let saved = window.__reartexDesktopState?.lastRoute ?? null;
      if (typeof window.__reartexGetDesktopState === "function") {
        try {
          const fresh = await window.__reartexGetDesktopState();
          if (fresh?.lastRoute) {
            saved = fresh.lastRoute;
          }
        } catch {
          /* keep cached fallback if any */
        }
      } else if (!saved) {
        saved = await new Promise((resolve) => {
          const timer = window.setTimeout(() => {
            window.removeEventListener("reartex-desktop-state", onState);
            resolve(window.__reartexDesktopState?.lastRoute ?? null);
          }, 400);
          const onState = (e: Event) => {
            const detail = (e as CustomEvent<{ lastRoute?: { user: string; path: string } | null }>).detail;
            window.clearTimeout(timer);
            window.removeEventListener("reartex-desktop-state", onState);
            resolve(detail?.lastRoute ?? window.__reartexDesktopState?.lastRoute ?? null);
          };
          window.addEventListener("reartex-desktop-state", onState, { once: true });
        });
      }
      if (isRestoreStale()) {
        if (mountedRef.current && myGen === restoreGenRef.current) {
          finishRestore(true);
        }
        return;
      }

      if (!saved) {
        finishRestore(true);
        return;
      }

      // Never restore another account's location.
      if (saved.user !== startUsername) {
        clearDesktopLastRoute();
        finishRestore(true);
        return;
      }

      const target = sanitizeDesktopRoutePath(saved.path);
      if (!target) {
        clearDesktopLastRoute();
        finishRestore(true);
        return;
      }

      if (target === startLocation || target.replace(/\/+$/, "") === "/function/tasks") {
        finishRestore(true);
        return;
      }

      // If restoring a task detail view, confirm the task still exists and is accessible.
      const taskId = extractTaskDetailId(target);
      if (taskId) {
        try {
          await api.task(taskId);
        } catch (err) {
          if (isRestoreStale()) {
            if (mountedRef.current && myGen === restoreGenRef.current) {
              finishRestore(true);
            }
            return;
          }
          if (isPermanentTaskUnavailableError(err)) {
            clearDesktopLastRoute();
            toast.info(t("Previous task #{id} is no longer available. Returned to task list.", { id: taskId }));
            finishRestore(true);
            if (norm !== "/function/tasks") {
              routerRef.current.replace("/function/tasks");
            }
            return;
          }
          // Transient timeout / network / 5xx error: preserve saved lastRoute without
          // falsely treating the task as deleted or clobbering lastRoute with landing page.
          preserveLastRouteOnLocRef.current = startLocation;
          finishRestore(true);
          return;
        }
      }

      if (isRestoreStale()) {
        if (mountedRef.current && myGen === restoreGenRef.current) {
          finishRestore(true);
        }
        return;
      }
      pendingNavTargetRef.current = target;
      finishRestore(true);
      routerRef.current.replace(target);
    };

    void runRestore();
  }, [pathname]);

  // Persist current user's active route & query (task + tab) across restarts,
  // strictly AFTER startup restore finishes so /function/tasks never clobbers a saved task.
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const persistCurrent = () => {
      if (restorePhaseRef.current !== "done") return;
      const user = auth.getCurrentUser();
      if (!user?.username) return;
      const full = `${window.location.pathname}${window.location.search}`;
      // If startup restore failed transiently on the landing route, keep the previously
      // saved lastRoute intact until the user actively navigates elsewhere.
      if (preserveLastRouteOnLocRef.current !== null) {
        if (full === preserveLastRouteOnLocRef.current) return;
        preserveLastRouteOnLocRef.current = null;
      }
      const pending = pendingNavTargetRef.current;
      if (pending) {
        const curPathOnly = window.location.pathname.replace(/\/+$/, "");
        // Wait for router.replace(target) to leave the landing /function/tasks page
        // (tolerating Next.js trailingSlash normalization on the target URL).
        if (curPathOnly === "/function/tasks") return;
        pendingNavTargetRef.current = null;
      }
      const clean = sanitizeDesktopRoutePath(full);
      if (clean) {
        saveDesktopLastRoute(user.username, clean);
      }
    };
    persistCurrent();
    window.addEventListener("popstate", persistCurrent);
    const interval = window.setInterval(persistCurrent, 2500);
    return () => {
      window.removeEventListener("popstate", persistCurrent);
      window.clearInterval(interval);
    };
  }, [pathname]);

  return null;
}

export function DesktopApplicationBehaviorControl({ compact = false }: { compact?: boolean }) {
  const desktopState = useDesktopState(true);
  const [saving, setSaving] = React.useState(false);

  const onBehaviorChange = (value: string) => {
    if (value !== "hide_to_tray" && value !== "ask_before_exit") return;
    const next = value as DesktopCloseBehavior;
    if (next === desktopState.closeBehavior) return;
    setSaving(true);
    void setDesktopCloseBehavior(next).finally(() => setSaving(false));
  };

  const closeLabel = t(resolveDesktopCloseLabel(desktopState));
  const exitVerb = desktopState.exitScope === "desktop" ? t("Exit desktop") : t("Exit REartex");

  return (
    <div className={compact ? "space-y-2" : "space-y-3"}>
      <div className="space-y-1.5">
        <Label className={compact ? "font-medium text-xs" : "font-medium text-sm"}>
          {t("Close button (X) and Alt+F4")}
        </Label>
        <ToggleGroup
          size="sm"
          spacing={0}
          variant="outline"
          type="single"
          value={desktopState.closeBehavior}
          onValueChange={onBehaviorChange}
          disabled={saving}
          className="w-full"
        >
          <ToggleGroupItem
            value="hide_to_tray"
            aria-label={t("Hide to tray")}
            className="flex-1 text-xs"
          >
            {t("Hide to tray")}
          </ToggleGroupItem>
          <ToggleGroupItem
            value="ask_before_exit"
            aria-label={t("Ask before exiting")}
            className="flex-1 text-xs"
          >
            {t("Ask before exiting")}
          </ToggleGroupItem>
        </ToggleGroup>
      </div>

      <p className="text-muted-foreground text-xs leading-relaxed">
        {t("Current close button action: {action}.", { action: closeLabel })}
      </p>

      {!desktopState.trayAvailable && desktopState.closeBehavior === "hide_to_tray" && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-2 text-xs text-amber-700 dark:text-amber-300"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <span>
            {t(
              "System tray icon is currently unavailable, so closing the window minimizes REartex to the taskbar instead of hiding it.",
            )}
          </span>
        </div>
      )}

      {!compact && (
        <p className="text-muted-foreground text-xs leading-relaxed">
          {desktopState.exitScope === "app"
            ? t(
                "Choosing {action} stops the local REartex service started by this app and disconnects open web browser tabs. Hiding to tray keeps web sessions active.",
                { action: exitVerb },
              )
            : t(
                "Choosing {action} closes only the desktop window. The independent local REartex service and any open web browser tabs stay active.",
                { action: exitVerb },
              )}
        </p>
      )}
    </div>
  );
}

function DesktopApplicationPreferencesDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md" data-desktop-ignore-dirty="true">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <Monitor className="size-4 text-indigo-500" />
            {t("Preferences · Application")}
          </DialogTitle>
          <DialogDescription>
            {t("Configure how the REartex Windows desktop app behaves when you close or reopen the window.")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-1">
          <DesktopApplicationBehaviorControl />
        </div>

        <DialogFooter className="flex-row items-center justify-between gap-2 sm:justify-between">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => openDesktopInBrowser(`${window.location.pathname}${window.location.search}`)}
          >
            <ExternalLink className="size-3.5" />
            {t("Open in browser")}
          </Button>
          <Button type="button" size="sm" onClick={() => onOpenChange(false)}>
            {t("Done")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function DesktopExitConfirmationDialog({
  request,
  hasUnsavedChanges,
  impact,
  onCancel,
  onConfirm,
}: {
  request: DesktopExitRequest | null;
  hasUnsavedChanges: boolean;
  impact: ExitImpactSnapshot;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const cancelBtnRef = React.useRef<HTMLButtonElement>(null);
  const open = request !== null;
  const isAppExit = (request?.scope ?? "app") === "app";
  const actionLabel = isAppExit ? t("Exit REartex") : t("Exit desktop");

  const activeItems: string[] = [];
  if (impact.status === "ready") {
    if (impact.runningTasks > 0) {
      activeItems.push(
        impact.taskMetricsAvailable
          ? t("{count} active task(s) in progress", { count: impact.runningTasks })
          : t("At least {count} active task(s) in progress", { count: impact.runningTasks }),
      );
    }
    if (impact.runningSolverJobs > 0) {
      activeItems.push(t("{count} background solver job(s) running", { count: impact.runningSolverJobs }));
    }
    if (impact.activeChatRuns > 0) {
      activeItems.push(t("{count} live chat run(s) in progress", { count: impact.activeChatRuns }));
    }
    if (impact.activeStreams > 0) {
      activeItems.push(t("{count} live event stream connection(s) open", { count: impact.activeStreams }));
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onCancel();
      }}
    >
      <DialogContent
        className="sm:max-w-md"
        data-desktop-ignore-dirty="true"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          cancelBtnRef.current?.focus();
        }}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <ShieldAlert className="size-4 text-destructive" />
            {isAppExit ? t("Exit REartex?") : t("Exit desktop?")}
          </DialogTitle>
          <DialogDescription>
            {isAppExit
              ? t("Confirm whether to stop REartex and its local web service.")
              : t("Confirm whether to close the REartex desktop window.")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-2.5 text-sm">
          {hasUnsavedChanges && (
            <div className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
              {t("You have unsaved changes. Exiting will discard them.")}
            </div>
          )}

          {isAppExit ? (
            <div className="space-y-2 rounded-md border bg-muted/40 px-3 py-2.5 text-xs leading-relaxed text-muted-foreground">
              <p className="font-medium text-foreground">
                {t("This action stops both the desktop app and the local web service (http://127.0.0.1:8787).")}
              </p>
              <p>
                {t(
                  "Any open browser sessions viewing REartex will lose connection. Idle browser tabs cannot be counted reliably.",
                )}
              </p>
              {impact.status === "loading" && <p>{t("Checking active tasks and background jobs…")}</p>}
              {impact.status === "unknown" && (
                <p>
                  {t(
                    "Active background tasks or solver jobs could not be verified (not signed in or service unreachable).",
                  )}
                </p>
              )}
              {impact.status === "ready" && activeItems.length > 0 && (
                <ul className="list-disc space-y-1 pl-4 text-foreground">
                  {activeItems.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              )}
              {impact.status === "ready" && !impact.taskMetricsAvailable && (
                <p role="alert">{t("Task activity could not be fully checked. Exiting may interrupt work.")}</p>
              )}
              {impact.status === "ready" && impact.taskMetricsAvailable && activeItems.length === 0 && (
                <p>{t("No active backend tasks or solver jobs were detected right now.")}</p>
              )}
            </div>
          ) : (
            <div className="rounded-md border bg-muted/40 px-3 py-2.5 text-xs leading-relaxed text-muted-foreground">
              {t(
                "Only the desktop window will close. The local REartex service and any open web browser sessions will continue running.",
              )}
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button ref={cancelBtnRef} type="button" variant="outline" onClick={onCancel}>
            {t("Cancel")}
          </Button>
          <Button type="button" variant="destructive" onClick={onConfirm}>
            {actionLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Mounted once at root layout. Renders NOTHING in normal web browsers; on the
 * Windows desktop app it hosts Preferences → Application, the single-instance
 * Cancel-focused Exit confirmation dialog, and account-safe route restoration.
 */
export function DesktopShellHost() {
  const isDesktop = useIsDesktop();
  const [prefsOpen, setPrefsOpen] = React.useState(false);
  const [exitReq, setExitReq] = React.useState<DesktopExitRequest | null>(null);
  const [hasUnsaved, setHasUnsaved] = React.useState(false);
  const [impact, setImpact] = React.useState<ExitImpactSnapshot>({
    status: "unknown",
    runningTasks: 0,
    runningSolverJobs: 0,
    activeChatRuns: 0,
    activeStreams: 0,
  });

  // Tracks the currently active exit prompt seq so late out-of-order impact
  // responses from a cancelled/previous exit request can never overwrite it.
  const activeExitSeqRef = React.useRef(0);
  const impactTimerRef = React.useRef<number | null>(null);

  const clearImpactTimer = React.useCallback(() => {
    if (impactTimerRef.current !== null && typeof window !== "undefined") {
      window.clearTimeout(impactTimerRef.current);
      impactTimerRef.current = null;
    }
  }, []);

  React.useEffect(() => {
    if (isDesktop && typeof document !== "undefined") {
      installDesktopDraftTracker(document);
    }
    return () => {
      activeExitSeqRef.current = 0;
      clearImpactTimer();
    };
  }, [isDesktop, clearImpactTimer]);

  const handleExitRequest = React.useCallback(
    (req: DesktopExitRequest) => {
      const draft = detectUnsavedDrafts();
      const needsConfirm = shouldConfirmDesktopExit(
        req.source,
        req.scope,
        req.closeBehavior,
        draft.hasUnsavedChanges,
      );

      // Acknowledge receipt immediately so the native Win32 fallback does not race us.
      void window.__reartexExitDialogMounted?.(req.seq);

      clearImpactTimer();

      if (!needsConfirm) {
        activeExitSeqRef.current = 0;
        void window.__reartexResolveExit?.(req.seq, true);
        return;
      }

      const reqSeq = req.seq;
      activeExitSeqRef.current = reqSeq;
      setHasUnsaved(draft.hasUnsavedChanges);
      setExitReq(req);

      if (req.scope !== "app") {
        setImpact({ status: "ready", runningTasks: 0, runningSolverJobs: 0, activeChatRuns: 0, activeStreams: 0 });
        return;
      }

      if (!auth.getToken()) {
        setImpact({ status: "unknown", runningTasks: 0, runningSolverJobs: 0, activeChatRuns: 0, activeStreams: 0 });
        return;
      }

      setImpact({ status: "loading", runningTasks: 0, runningSolverJobs: 0, activeChatRuns: 0, activeStreams: 0 });
      impactTimerRef.current = window.setTimeout(() => {
        if (activeExitSeqRef.current !== reqSeq) return;
        impactTimerRef.current = null;
        setImpact((prev) => (prev.status === "loading" ? { ...prev, status: "unknown" } : prev));
      }, 900);

      api
        .desktopExitImpact()
        .then((res) => {
          if (activeExitSeqRef.current !== reqSeq) return;
          clearImpactTimer();
          setImpact({
            status: "ready",
            taskMetricsAvailable: res.task_metrics_available === true,
            runningTasks: res.running_tasks ?? 0,
            runningSolverJobs: res.running_solver_jobs ?? 0,
            activeChatRuns: res.active_chat_runs ?? 0,
            activeStreams: res.active_streams ?? 0,
          });
        })
        .catch(() => {
          if (activeExitSeqRef.current !== reqSeq) return;
          clearImpactTimer();
          setImpact({ status: "unknown", runningTasks: 0, runningSolverJobs: 0, activeChatRuns: 0, activeStreams: 0 });
        });
    },
    [clearImpactTimer],
  );

  React.useEffect(() => {
    if (!isDesktop || typeof window === "undefined") return;

    const onOpenPrefs = () => {
      window.__reartexPendingOpenAppPrefs = false;
      setPrefsOpen(true);
    };
    const onExit = (e: Event) => {
      const detail = (e as CustomEvent<DesktopExitRequest>).detail;
      window.__reartexPendingExitRequest = null;
      if (detail && typeof detail.seq === "number") {
        handleExitRequest(detail);
      }
    };

    window.addEventListener("reartex-open-app-preferences", onOpenPrefs);
    window.addEventListener("reartex-desktop-exit-request", onExit);

    if (window.__reartexPendingOpenAppPrefs) {
      onOpenPrefs();
    }
    if (window.__reartexPendingExitRequest) {
      const pending = window.__reartexPendingExitRequest;
      window.__reartexPendingExitRequest = null;
      handleExitRequest(pending);
    }

    return () => {
      window.removeEventListener("reartex-open-app-preferences", onOpenPrefs);
      window.removeEventListener("reartex-desktop-exit-request", onExit);
    };
  }, [isDesktop, handleExitRequest]);

  if (!isDesktop) return null;

  const cancelExit = () => {
    const seq = exitReq?.seq ?? 0;
    activeExitSeqRef.current = 0;
    clearImpactTimer();
    setExitReq(null);
    void window.__reartexResolveExit?.(seq, false);
  };

  const confirmExit = () => {
    const seq = exitReq?.seq ?? 0;
    activeExitSeqRef.current = 0;
    clearImpactTimer();
    setExitReq(null);
    void window.__reartexResolveExit?.(seq, true);
  };

  return (
    <>
      <DesktopRoutePersistence />
      <DesktopApplicationPreferencesDialog open={prefsOpen} onOpenChange={setPrefsOpen} />
      <DesktopExitConfirmationDialog
        request={exitReq}
        hasUnsavedChanges={hasUnsaved}
        impact={impact}
        onCancel={cancelExit}
        onConfirm={confirmExit}
      />
    </>
  );
}
