"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  CircleAlertIcon,
  PauseIcon,
  PlayIcon,
} from "lucide-react";
import { toast } from "sonner";

import { useIsDesktop } from "@/components/desktop-window-controls";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { NAV_PRIORITY_PAGE_TABS, replaceUrlPreservingGuard, useAppNavHandler } from "@/lib/app-nav-history";
import type { InterceptApprovalRow, LLMProfile, Task } from "@/lib/types";

import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CredentialsTab } from "./_tabs/credentials-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { AnalysisCoverage } from "./_tabs/re-analysis-coverage";
import { REArtifactsTab } from "./_tabs/re-artifacts-tab";
import { RECodeTab } from "./_tabs/re-code-tab";
import { RETopologyTab, type TopologyFocus } from "./_tabs/re-topology-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";
import { Badge } from "@/components/ui/badge";
import { setVisibleInterval } from "@/lib/polling";
import { cn } from "@/lib/utils";

const PENTEST_TABS = [
  { value: "sessions", label: t("Sessions") },
  { value: "overview", label: t("Overview") },
  { value: "graph", label: t("Exploration graph") },
  { value: "broadcast", label: t("Broadcast") },
  { value: "findings", label: t("Findings") },
  { value: "retests", label: t("Retests") },
  { value: "assets", label: t("Test assets") },
  { value: "credentials", label: t("Credentials") },
  { value: "coverage", label: t("Asset coverage") },
  { value: "intercept", label: t("Interception approval") },
  { value: "report", label: t("Report") },
];

// Keep each part of the RE workflow together when the tab strip wraps.
const RE_TAB_GROUPS = [
  [
    { value: "sessions", label: t("Sessions") },
    { value: "overview", label: t("Overview") },
    { value: "graph", label: t("Exploration graph") },
    { value: "re-coverage", label: t("Analysis Coverage") },
  ],
  [
    { value: "re-topology", label: t("Binary topology") },
    { value: "re-code", label: t("Functions & annotations") },
    { value: "re-artifacts", label: t("Artifacts & metadata") },
  ],
  [
    { value: "findings", label: t("Findings") },
    { value: "report", label: t("Report") },
  ],
  [
    { value: "broadcast", label: t("Broadcast") },
    { value: "intercept", label: t("Interception approval") },
  ],
];

function TaskTabs({ re, pending }: { re: boolean; pending: number }) {
  const trigger = (item: { value: string; label: string }) => (
    <TabsTrigger key={item.value} value={item.value} className={cn(re && "h-7 flex-none text-xs")}>
      {item.label}
      {item.value === "intercept" && pending > 0 && (
        <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white">
          {pending > 99 ? "99+" : pending}
        </span>
      )}
    </TabsTrigger>
  );
  if (!re) {
    return (
      <div className="no-scrollbar flex min-w-0 items-center overflow-x-auto">
        <TabsList variant="default" className="min-w-max">{PENTEST_TABS.map(trigger)}</TabsList>
      </div>
    );
  }
  return (
    <TabsList variant="default" className="h-auto! w-full flex-wrap justify-start gap-x-2 gap-y-1 bg-transparent p-0">
      {RE_TAB_GROUPS.map((group) => (
        <div key={group[0].value} role="presentation" className="flex max-w-full flex-wrap rounded-lg bg-muted p-0.5 last:ml-auto">
          {group.map(trigger)}
        </div>
      ))}
    </TabsList>
  );
}

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [llmRotate, setLLMRotate] = React.useState(task.llm_rotate ?? false);
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? t("Configuration chain exhausted")
    : task.llm_rotate
      ? t("Worker rotation ({count})", { count: chain.length })
      : (activeProfile?.name ?? (activeID ? t("Config #{id}", { id: activeID }) : t("Follow default config")));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? t("{count} backups", { count: backupCount }) : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = t(
    "Rotation changes apply to new worker intents. Profile changes apply to subsequent LLM calls; in-flight calls keep their provider. Saving resets exhausted profiles.",
  );
  if (terminal) editorDescription = t("The task has ended; changes only affect subsequent main agent conversations.");
  let saveLabel = t("Save");
  if (exhausted) saveLabel = t("Save and reset");
  if (saving) saveLabel = t("Saving");

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setLLMRotate(task.llm_rotate ?? false);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
        llmRotate,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? t("LLM configs updated and {count} quota-blocked intents reopened", { count: result.reopened_intents })
            : t("LLM configs updated"),
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error(t("Update failed: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={t("View or switch the task LLM config")}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {!task.llm_rotate && backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>
            {task.llm_rotate ? t("Task LLM config chain · Worker rotation on") : t("Task LLM config chain")}
          </PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("Configuration chain quota exhausted")}</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                t("All selected configs were judged to be out of quota. Saving the chain resets the failure state.")}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          rotate={llmRotate}
          onRotateChange={setLLMRotate}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            {t("Close")}
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const initialTab = searchParams.get("tab") || "sessions";
  const initialSubTab = searchParams.get("subtab") || "";
  const [tab, setTab] = React.useState(initialTab);
  const [reportSubTabJump, setReportSubTabJump] = React.useState<{ tab: string; nonce: number } | null>(
    initialSubTab ? { tab: initialSubTab, nonce: 1 } : null,
  );
  const tabRef = React.useRef(tab);
  tabRef.current = tab;
  const tabBackRef = React.useRef<string[]>([]);
  const tabForwardRef = React.useRef<string[]>([]);

  const syncTabUrl = React.useCallback((nextTab: string) => {
    if (typeof window === "undefined") return;
    const u = new URL(window.location.href);
    u.searchParams.set("tab", nextTab);
    replaceUrlPreservingGuard(`${u.pathname}${u.search}${u.hash}`);
  }, []);

  const selectTab = React.useCallback(
    (nextTab: string) => {
      const cur = tabRef.current;
      if (!nextTab || nextTab === cur) return;
      tabBackRef.current = [...tabBackRef.current.slice(-39), cur];
      tabForwardRef.current = [];
      setTab(nextTab);
      syncTabUrl(nextTab);
    },
    [syncTabUrl],
  );

  // Tier 2 navigation: Mouse Back/Forward & Alt+Left/Right walk through Task Detail tab history
  // once the active tab's internal Tier-1 history (Code IDE / Topology / Artifacts / Drawer) is exhausted.
  useAppNavHandler(NAV_PRIORITY_PAGE_TABS, (dir) => {
    if (dir === "back") {
      if (tabBackRef.current.length === 0) return false;
      const prev = tabBackRef.current[tabBackRef.current.length - 1];
      tabBackRef.current = tabBackRef.current.slice(0, -1);
      tabForwardRef.current = [...tabForwardRef.current.slice(-39), tabRef.current];
      setTab(prev);
      syncTabUrl(prev);
      return true;
    }
    if (tabForwardRef.current.length === 0) return false;
    const next = tabForwardRef.current[tabForwardRef.current.length - 1];
    tabForwardRef.current = tabForwardRef.current.slice(0, -1);
    tabBackRef.current = [...tabBackRef.current.slice(-39), tabRef.current];
    setTab(next);
    syncTabUrl(next);
    return true;
  });
  const [reCodeJump, setReCodeJump] = React.useState<{
    artifactId?: number;
    symbolId?: number;
    va?: string;
    name?: string;
    nonce: number;
  } | null>(null);
  const [reTopoJump, setReTopoJump] = React.useState<TopologyFocus | null>(null);
  const [pendingIntercepts, setPendingIntercepts] = React.useState<InterceptApprovalRow[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const isDesktop = useIsDesktop();
  const scrollArea = React.useRef<HTMLDivElement>(null);
  React.useLayoutEffect(() => {
    // A shared scroll container must not transfer the previous tab's offset.
    scrollArea.current?.scrollTo(0, 0);
  }, [id, tab]);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    setPendingIntercepts([]);
    const load = () =>
      api
        .interceptTask(id)
        .then((rows) => {
          if (alive) setPendingIntercepts(rows.filter((r) => r.status === "pending"));
        })
        .catch(() => {
          // Polling is best-effort; the next interval retries automatically.
        });
    void load();
    const stopPolling = setVisibleInterval(load, 5000);
    return () => {
      alive = false;
      stopPolling();
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
          base.external_brain_active = at.external_brain_active ?? s?.external_brain_active ?? base.external_brain_active;
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const stopPolling = setVisibleInterval(load, 5000);
    return stopPolling;
  }, [load]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? t("Exploration paused") : t("Exploration resumed"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success(t("Task queued for archiving"));
      router.push("/function/tasks");
    } catch (error) {
      toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? t("Task {id} was deleted, archived, or does not exist", { id }) : t("Loading…")}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> {t("Back to task list")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? t("Queued tasks must be paused first") : t("Running tasks must be paused first");
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = t(
      "The task is directly inherited by unarchived task #{id}; archive the dependent task first",
      { id: task.archive_blocked_by_task_id },
    );
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? t("Archive task") : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  const isFullBleed = ["graph", "re-code", "re-topology", "re-coverage", "coverage"].includes(tab);
  const isViewportLockedTab = isFullBleed || tab === "sessions";
  const openTaskTab = (next: string) => {
    if (next.startsWith("report:")) {
      const sub = next.slice("report:".length);
      if (sub) setReportSubTabJump({ tab: sub, nonce: Date.now() });
      selectTab("report");
      return;
    }
    if (next === "re-topology") setReTopoJump(null);
    selectTab(next);
  };

  return (
    <Tabs
      value={tab}
      data-task-viewport={isViewportLockedTab || undefined}
      onValueChange={openTaskTab}
      className={cn(
        "flex flex-1 flex-col gap-0",
        (isDesktop || isViewportLockedTab) && "min-h-0 overflow-hidden",
      )}
    >
      {/* Top fixed area (compact on viewport-locked IDE tabs to maximize code/graph area) */}
      <header
        className={cn(
          "sticky top-0 z-10 flex shrink-0 flex-col border-b bg-background/95 backdrop-blur",
          isFullBleed ? "gap-1.5 px-3 py-1.5 lg:px-4" : "gap-2 px-4 py-2.5 lg:px-6",
          isDesktop && "select-none",
        )}
      >
        <div className="flex items-center gap-2">
          {!isDesktop && <SidebarTrigger className="-ml-1" />}
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1
            className="min-w-0 flex-1 truncate text-sm font-semibold"
            title={[task.name || task.description, task.goal].filter(Boolean).join(" — ")}
          >
            {task.name || task.description}
          </h1>
          {task.domain === "re" && (
            <Badge variant="secondary" className="font-mono text-[10px] uppercase">
              {t("Reverse Engineering")}
            </Badge>
          )}
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {!terminal && paused && task.external_brain_active && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Badge
                  variant="outline"
                  className="gap-1.5 border-blue-500/30 bg-blue-500/10 font-medium text-blue-600 dark:text-blue-400"
                >
                  <span className="size-1.5 animate-pulse rounded-full bg-blue-500" />
                  {t("External Agent Active")}
                </Badge>
              </TooltipTrigger>
              <TooltipContent>
                {t("Internal auto-engine is paused while an external agent or solver job is actively driving this task.")}
              </TooltipContent>
            </Tooltip>
          )}
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("Archive task #{id}?", { id: task.id })}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(
                      "The task graph, related records, exclusive assets and traffic, working files, and LLM history will be compressed into cold storage. Once archiving completes, restore it from the \"Archived\" tab of the task list.",
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>{t("Confirm archive")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          {!terminal && (
            <Button size="sm" variant={paused ? "default" : "outline"} onClick={togglePause}>
              {paused ? <PlayIcon data-icon="inline-start" /> : <PauseIcon data-icon="inline-start" />}
              {paused ? t("Resume") : t("Pause")}
            </Button>
          )}
        </div>
        {!isFullBleed && task.goal && (
          <p className="truncate text-xs text-muted-foreground">{task.goal}</p>
        )}
        {/* Tabs */}
        <TaskTabs re={task.domain === "re"} pending={pendingIntercepts.length} />
      </header>

      {/* Only the panel scrolls on desktop. The task header stays outside it. */}
      <div
        ref={scrollArea}
        className={cn(
          "flex-1",
          isViewportLockedTab ? "flex min-h-0 flex-col overflow-hidden" : "p-4 lg:p-6",
          isDesktop && !isViewportLockedTab && "min-h-0 overflow-auto",
          tab === "sessions" && "p-2",
        )}
      >
        <TabsContent value="sessions" className="mt-0 min-h-0 flex-1">
          <SessionsTab taskId={id} taskPaused={task?.status === "paused"} pendingIntercepts={pendingIntercepts} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab key={id} task={task} taskId={id} onSelectTab={openTaskTab} />
        </TabsContent>
        {task.domain === "re" && (
          <>
            <TabsContent
              value="re-coverage"
              forceMount
              className="mt-0 min-h-0 flex-1 flex-col data-[state=active]:flex data-[state=inactive]:hidden"
            >
              <AnalysisCoverage
                key={id}
                taskId={id}
                visible={tab === "re-coverage"}
                onCode={(node) => {
                  setReCodeJump({
                    artifactId: node.artifact_id,
                    symbolId: node.symbol_id,
                    va: node.va == null ? undefined : `0x${node.va.toString(16)}`,
                    name: node.label,
                    nonce: Date.now(),
                  });
                  selectTab("re-code");
                }}
                onReferences={(node) => {
                  setReTopoJump({
                    artifactId: node.artifact_id,
                    nodeKey: node.key,
                    va: node.va == null ? "" : `0x${node.va.toString(16)}`,
                    nonce: Date.now(),
                  });
                  selectTab("re-topology");
                }}
              />
            </TabsContent>
            <TabsContent value="re-topology" className="mt-0 min-h-0 flex-1 flex-col data-[state=active]:flex data-[state=inactive]:hidden">
              <RETopologyTab
                key={id}
                taskId={id}
                initialFocus={reTopoJump}
                onOpenInCode={(aid, target) => {
                  setReCodeJump({ artifactId: aid, ...target, nonce: Date.now() });
                  selectTab("re-code");
                }}
                onOpenExploration={() => selectTab("graph")}
                onOpenFindings={() => selectTab("findings")}
              />
            </TabsContent>
            <TabsContent value="re-artifacts" className="mt-0">
              <REArtifactsTab
                key={id}
                taskId={id}
                onJumpToCode={(aid, target) => {
                  setReCodeJump({ artifactId: aid, ...target, nonce: Date.now() });
                  selectTab("re-code");
                }}
                onJumpToTopology={(aid, va) => {
                  setReTopoJump({ artifactId: aid, va, nonce: Date.now() });
                  selectTab("re-topology");
                }}
              />
            </TabsContent>
            <TabsContent value="re-code" className="mt-0 min-h-0 flex-1 flex-col data-[state=active]:flex data-[state=inactive]:hidden">
              <RECodeTab
                key={id}
                taskId={id}
                initialTarget={reCodeJump}
                onOpenInTopology={(aid, va) => {
                  setReTopoJump({ artifactId: aid, va, nonce: Date.now() });
                  selectTab("re-topology");
                }}
              />
            </TabsContent>
          </>
        )}
        <TabsContent value="graph" className="mt-0 min-h-0 flex-1 flex-col data-[state=active]:flex data-[state=inactive]:hidden">
          <GraphTab
            key={id}
            taskId={id}
            domain={task.domain}
            onJumpToTopology={
              task.domain === "re"
                ? (va) => {
                    setReTopoJump({ va, nonce: Date.now() });
                    selectTab("re-topology");
                  }
                : undefined
            }
            onJumpToCode={
              task.domain === "re"
                ? (target) => {
                    setReCodeJump({ ...target, nonce: Date.now() });
                    selectTab("re-code");
                  }
                : undefined
            }
          />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="credentials" className="mt-0">
          <CredentialsTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0 min-h-0 flex-1">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab
            taskId={id}
            domain={task.domain}
            defaultTemplate={task.re_profile?.report_template}
            initialSubTab={reportSubTabJump}
          />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
