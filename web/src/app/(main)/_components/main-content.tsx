"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { ArrowUpCircleIcon, CheckCircle2Icon, ExternalLinkIcon, Loader2Icon, RefreshCwIcon, X } from "lucide-react";

import { useIsDesktop } from "@/components/desktop-window-controls";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { UpdateCheckStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const RELEASES_URL = "https://github.com/SonVH2511/REartex/releases";
const UPDATE_DISMISSED_KEY = "reartex-update-dismissed";

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const isDesktop = useIsDesktop();
  const [version, setVersion] = useState("");
  const [latest, setLatest] = useState("");
  const [bannerDismissed, setBannerDismissed] = useState(false);
  const [releaseUrl, setReleaseUrl] = useState(RELEASES_URL);
  const [releaseNotes, setReleaseNotes] = useState("");
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<UpdateCheckStatus | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) => {
        setVersion((h.version ?? "").replace(/^v(?=\d)/, ""));
        const l = h.latest_version ?? "";
        setLatest(l);
        setBannerDismissed(Boolean(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) === l));
        if (h.latest_release_url) setReleaseUrl(h.latest_release_url);
        if (h.latest_release_notes) setReleaseNotes(h.latest_release_notes);
      })
      .catch(() => setVersion(""));
  }, []);

  async function handleCheckUpdatesNow() {
    setCheckingUpdates(true);
    try {
      const st = await api.checkUpdatesNow();
      setUpdateStatus(st);
      if (st.current_version) setVersion(st.current_version.replace(/^v(?=\d)/, ""));
      if (st.release_url) setReleaseUrl(st.release_url);
      setReleaseNotes(st.release_notes ?? "");
      if (st.update_available && st.latest_version) {
        setLatest(st.latest_version);
        setBannerDismissed(getLocalStorageValue(UPDATE_DISMISSED_KEY) === st.latest_version);
      } else {
        setLatest("");
      }
    } catch (e) {
      setUpdateStatus({
        current_version: version,
        update_available: false,
        release_url: releaseUrl || RELEASES_URL,
        auto_check_enabled: true,
        error: (e as Error).message,
      });
    } finally {
      setCheckingUpdates(false);
    }
  }

  function openUpdateDialog() {
    setUpdateDialogOpen(true);
    if (!updateStatus) {
      void api
        .getUpdateCheck()
        .then((st) => {
          setUpdateStatus(st);
          if (st.release_url) setReleaseUrl(st.release_url);
          if (st.release_notes) setReleaseNotes(st.release_notes);
          if (st.update_available && st.latest_version) setLatest(st.latest_version);
        })
        .catch(() => undefined);
    }
  }

  const updateBanner =
    latest && !bannerDismissed ? (
      <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-indigo-500/10 px-4 py-1 text-xs text-indigo-900 dark:text-indigo-200">
        <ArrowUpCircleIcon className="size-3.5 shrink-0 text-indigo-600 dark:text-indigo-400" />
        <button
          type="button"
          className="underline-offset-2 hover:underline"
          onClick={openUpdateDialog}
        >
          {t("REartex {version} is available. See what's new.", { version: latest })}
        </button>
        <button
          type="button"
          aria-label={t("Dismiss update notice")}
          className="text-muted-foreground hover:text-foreground"
          onClick={() => {
            setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
            setBannerDismissed(true);
          }}
        >
          <X className="size-3.5" />
        </button>
      </div>
    ) : null;

  const updateDialog = (
    <Dialog open={updateDialogOpen} onOpenChange={setUpdateDialogOpen}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {latest ? (
              <ArrowUpCircleIcon className="size-5 text-indigo-600 dark:text-indigo-400" />
            ) : (
              <CheckCircle2Icon className="size-5 text-emerald-600 dark:text-emerald-400" />
            )}
            {t("REartex Updates")}
          </DialogTitle>
          <DialogDescription>
            {t("Read-only check against GitHub Releases and tags. No telemetry or auto-overwrite.")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2">
            <div className="space-y-0.5">
              <div className="text-xs text-muted-foreground">{t("Installed version")}</div>
              <div className="font-mono font-semibold">v{version || "dev"}</div>
            </div>
            <div className="space-y-0.5 text-right">
              <div className="text-xs text-muted-foreground">{t("Latest upstream")}</div>
              <div className="flex items-center justify-end gap-1.5 font-mono font-semibold">
                {updateStatus?.latest_version || latest || "—"}
                {latest ? (
                  <Badge variant="default" className="text-[10px]">
                    {t("Update available")}
                  </Badge>
                ) : updateStatus?.latest_version ? (
                  <Badge variant="secondary" className="text-[10px]">
                    {t("Up to date")}
                  </Badge>
                ) : null}
              </div>
            </div>
          </div>

          {updateStatus?.error && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              {updateStatus.error}
            </div>
          )}

          {releaseNotes && (
            <div className="space-y-1">
              <div className="text-xs font-medium text-muted-foreground">{t("Release notes")}</div>
              <pre className="max-h-48 overflow-y-auto whitespace-pre-wrap rounded-md border bg-muted/30 p-3 font-sans text-xs leading-relaxed">
                {releaseNotes}
              </pre>
            </div>
          )}

          <div className="rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
            {isDesktop
              ? t("Download the latest REartex.exe from GitHub Releases, exit REartex from the system tray, and replace the binary (your PostgreSQL database and tasks are preserved).")
              : t("Pull the latest release from GitHub (`git pull` & rebuild, or download the updated release binary) — your PostgreSQL database and tasks are preserved.")}
          </div>
        </div>
        <DialogFooter className="gap-2 sm:justify-between">
          <Button variant="outline" size="sm" disabled={checkingUpdates} onClick={() => void handleCheckUpdatesNow()}>
            {checkingUpdates ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
            {t("Check now")}
          </Button>
          <Button asChild size="sm">
            <a href={releaseUrl || RELEASES_URL} target="_blank" rel="noreferrer">
              <ExternalLinkIcon />
              {t("Open GitHub Releases")}
            </a>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );

  if (isFullBleed(pathname)) {
    return (
      <>
        {updateBanner}
        {children}
        {updateDialog}
      </>
    );
  }

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          isDesktop && "select-none",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/85 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex h-full w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            {!isDesktop && <SidebarTrigger className="-ml-1" />}
          </div>
          <div className="flex h-full items-center gap-2">
            {version && (
              <button
                type="button"
                onClick={openUpdateDialog}
                className="flex items-center gap-1.5 rounded-md px-2 py-1 font-medium text-muted-foreground text-xs tabular-nums transition-colors hover:bg-muted hover:text-foreground"
                title={t("Check for REartex updates")}
              >
                <span>{t("Version · {version}", { version })}</span>
                {latest && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-indigo-500/15 px-1.5 py-0.5 font-semibold text-[10px] text-indigo-700 dark:text-indigo-300">
                    <span className="size-1.5 rounded-full bg-indigo-500" />
                    {latest}
                  </span>
                )}
              </button>
            )}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      {updateBanner}
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
      {updateDialog}
    </>
  );
}
