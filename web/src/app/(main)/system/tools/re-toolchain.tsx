"use client";

import * as React from "react";
import { ChevronRightIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { http } from "@/lib/api";
import { t } from "@/i18n";

type Selection = { adapter: string; name: string; path: string; distro?: string };
type Check = Selection & {
  version?: string;
  detail: string;
  checked_at: string;
  packages?: { name: string; installed: boolean; version?: string; location?: string; error?: string }[];
};
type Tool = {
  adapter: string;
  name: string;
  active?: Check;
  detected?: Selection;
  last_test?: Check;
  error?: string;
  stale?: boolean;
};
type Inventory = {
  tools: Tool[];
  build: { revision?: string; modified?: boolean; os: string; arch: string; go: string; version: string };
};

const endpoint = "/re/toolchain";
const uiRevision = process.env.NEXT_PUBLIC_UI_REVISION;
const runtimes = ["python", "sage", "wsl_python"];

function locationOf(item: Selection) {
  return item.distro ? item.distro + " · " + item.path : item.path;
}

function CheckResult({ result }: { result: Check }) {
  return (
    <div className="rounded-lg border text-xs">
      <div className="space-y-1 p-3">
        <strong>{result.version || t("Version unknown")}</strong>
        <div className="break-all font-mono">{locationOf(result)}</div>
        <div>{result.detail}</div>
        <div className="text-muted-foreground">{new Date(result.checked_at).toLocaleString()}</div>
      </div>
      {result.packages?.map((pkg) => (
        <div key={pkg.name} className="border-t px-3 py-2">
          <div className="flex justify-between gap-2">
            <strong>{pkg.name}</strong>
            <span className={pkg.installed ? "text-emerald-600" : "text-muted-foreground"}>
              {pkg.installed ? pkg.version || t("Imported") : t("Import failed")}
            </span>
          </div>
          <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{pkg.error || pkg.location}</div>
        </div>
      ))}
    </div>
  );
}

export function REToolchain({ query }: { query: string }) {
  const [inventory, setInventory] = React.useState<Inventory>();
  const [busy, setBusy] = React.useState("");
  const [error, setError] = React.useState("");
  const [draft, setDraft] = React.useState<Selection>();
  const [result, setResult] = React.useState<Check>();
  const [confirmRemove, setConfirmRemove] = React.useState(false);
  const tools = inventory?.tools ?? [];
  const build = inventory?.build;
  const current = tools.find((tool) => tool.adapter === draft?.adapter);
  const selected = current?.active ?? current?.detected;
  const lastCheck = current?.last_test ?? current?.active;

  const load = React.useCallback(async (refresh: boolean) => {
    setBusy("refresh");
    setError("");
    try {
      setInventory(await http<Inventory>(endpoint + (refresh ? "?refresh=1" : "")));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }, []);

  React.useEffect(() => { void load(false); }, [load]);

  function edit(next?: Selection) {
    setResult(undefined);
    setError("");
    setConfirmRemove(false);
    setDraft(next);
  }

  function open(tool: Tool) {
    const choice = tool.active ?? tool.detected;
    edit({ adapter: tool.adapter, name: choice?.name ?? tool.name, path: choice?.path ?? "", distro: choice?.distro });
  }

  async function submit(action: "test" | "apply" | "remove") {
    if (!draft || !current) return;
    setBusy(action);
    setError("");
    const request = {
      method: "POST",
      body: JSON.stringify({ ...draft, action, previous: current.active?.checked_at, checked_at: result?.checked_at }),
    };
    try {
      if (action === "test") {
        setResult(undefined);
        const checked = await http<Check>(endpoint, request);
        setResult(checked);
        if (selected && locationOf(checked) === locationOf(selected)) {
          setInventory((prev) => prev && {
            ...prev,
            tools: prev.tools.map((item) => item.adapter === checked.adapter ? { ...item, stale: false, last_test: checked } : item),
          });
        }
      } else {
        setInventory(await http<Inventory>(endpoint, request));
        edit();
        toast.success(action === "apply" ? t("Configuration applied") : t("Automatic discovery restored"));
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  const filtered = tools.filter((tool) =>
    [tool.name, tool.adapter, tool.active?.name, tool.active?.path, tool.detected?.path, tool.active?.distro]
      .join(" ").toLowerCase().includes(query.trim().toLowerCase()),
  );

  return (
    <Card className="gap-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold">{t("RE Toolchain")}</h2>
          {build && (
            <div className="mt-1 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
              <span>Backend {build.revision?.slice(0, 8) || build.version} {build.modified && t("(local changes)")}</span>
              <span>UI {uiRevision?.slice(0, 8) || t("Unknown")}</span>
              <span>{build.os}/{build.arch} · {build.go}</span>
              {build.revision && uiRevision && build.revision !== uiRevision &&
                <span className="text-amber-600">{t("UI and backend revisions differ")}</span>}
            </div>
          )}
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" disabled={!!busy} onClick={() => void load(true)}>
            <RefreshCwIcon className={busy === "refresh" ? "animate-spin" : ""} />{t("Rescan")}
          </Button>
          <Button size="sm" disabled={!!busy || !tools.length} onClick={() => edit({ adapter: "", name: "", path: "" })}>
            <PlusIcon />{t("Add tool")}
          </Button>
        </div>
      </div>
      {!draft && error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {inventory && !filtered.length && <p className="text-sm text-muted-foreground">{t("No matching tools")}</p>}
      {[false, true].map((runtime) => {
        const group = filtered.filter((item) => runtimes.includes(item.adapter) === runtime);
        if (!group.length) return null;
        return (
          <section key={String(runtime)} className="space-y-2">
            <h3 className="text-xs font-medium text-muted-foreground">{runtime ? t("Runtimes and libraries") : t("Host tools")}</h3>
            <div className="divide-y rounded-lg border">
              {group.map((tool) => {
                const item = tool.active ?? tool.detected;
                const check = tool.last_test ?? tool.active;
                return (
                  <button type="button" key={tool.adapter} disabled={!!busy} onClick={() => open(tool)}
                    className="flex w-full items-center gap-3 p-3 text-left hover:bg-muted/50">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-baseline gap-2 text-sm font-medium">
                        {item?.name ?? tool.name}
                        <span className="text-xs font-normal text-muted-foreground">{tool.adapter}</span>
                      </div>
                      {item && <div className="mt-1 break-all font-mono text-xs text-muted-foreground">{locationOf(item)}</div>}
                      {tool.error && <div className="break-all text-xs text-destructive">{tool.error}</div>}
                    </div>
                    <div className="space-y-1 text-right text-xs">
                      <Badge variant={tool.error ? "destructive" : "secondary"}>
                        {tool.error ? t("Unavailable") : tool.active ? t("Configured") : item ? t("Detected") : t("Missing")}
                      </Badge>
                      {item && !tool.error && <div>{tool.stale ? t("Retest required") : check?.version || t("Version unknown")}</div>}
                    </div>
                    <ChevronRightIcon className="size-4 text-muted-foreground" />
                  </button>
                );
              })}
            </div>
          </section>
        );
      })}
      <Sheet open={!!draft} onOpenChange={(value) => { if (!value && !busy) edit(); }}>
        <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>{draft?.name || t("Add tool")}</SheetTitle>
            <SheetDescription>{t("Test the executable on the backend host before applying it to future runs.")}</SheetDescription>
          </SheetHeader>
          {draft && (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="flex-1 space-y-4 overflow-y-auto px-4 pb-4">
                <fieldset disabled={!!busy} className="space-y-3">
                  <Label htmlFor="adapter">{t("Adapter")}</Label>
                  <Select disabled={!!busy} value={draft.adapter} onValueChange={(value) => {
                    const tool = tools.find((item) => item.adapter === value);
                    if (tool) open(tool);
                  }}>
                    <SelectTrigger id="adapter" className="w-full"><SelectValue placeholder={t("Select adapter")} /></SelectTrigger>
                    <SelectContent>{tools.map((tool) => <SelectItem key={tool.adapter} value={tool.adapter}>{tool.adapter}</SelectItem>)}</SelectContent>
                  </Select>
                  {selected && (
                    <div className="rounded-md bg-muted p-3 text-xs">
                      <strong>{current?.error ? t("Unavailable") : t("In use")} · {current?.stale ? t("Retest required") : lastCheck?.version || t("Version unknown")}</strong>
                      <div className="mt-1 break-all font-mono">{locationOf(selected)}</div>
                      {current?.error && <p className="break-all text-destructive">{current.error}</p>}
                    </div>
                  )}
                  <Label htmlFor="display-name">{t("Display name")}</Label>
                  <Input id="display-name" value={draft.name} onChange={(e) => edit({ ...draft, name: e.target.value })} />
                  {build?.os === "windows" && ["sage", "wsl_python"].includes(draft.adapter) && (
                    <>
                      <Label htmlFor="distro">{t("WSL distribution")}</Label>
                      <Input id="distro" value={draft.distro ?? ""} onChange={(e) => edit({ ...draft, distro: e.target.value })} />
                    </>
                  )}
                  <Label htmlFor="executable">{t("Executable path")}</Label>
                  <Input id="executable" className="font-mono text-xs" value={draft.path} onChange={(e) => edit({ ...draft, path: e.target.value })} />
                  {current?.detected && locationOf(current.detected) !== locationOf(draft) && (
                    <Button size="sm" variant="outline" onClick={() => edit(current.detected)}>{t("Use detected path")}</Button>
                  )}
                </fieldset>
                {error && <p role="alert" className="break-all text-sm text-destructive">{error}</p>}
                {result ? <CheckResult result={result} /> : lastCheck && !current?.stale && !current?.error && (
                  <details>
                    <summary className="mb-2 cursor-pointer">{t("Last successful check")}</summary>
                    <CheckResult result={lastCheck} />
                  </details>
                )}
                {current?.active && (
                  <div className="border-t pt-3">
                    {confirmRemove && <p className="mb-2 break-all text-xs">{t("Restore automatic discovery")} · {current.detected ? locationOf(current.detected) : t("Missing")}</p>}
                    <Button variant="outline" size="sm" disabled={!!busy} onClick={() => confirmRemove ? void submit("remove") : setConfirmRemove(true)}>
                      {confirmRemove ? t("Confirm removal") : t("Remove configuration")}
                    </Button>
                  </div>
                )}
              </div>
              <div className="flex justify-end gap-2 border-t p-4">
                <Button variant="outline" disabled={!!busy || !current || !draft.path || !draft.name} onClick={() => void submit("test")}>
                  {busy === "test" ? t("Testing…") : t("Test")}
                </Button>
                <Button disabled={!!busy || !result} onClick={() => void submit("apply")}>{t("Apply")}</Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </Card>
  );
}
