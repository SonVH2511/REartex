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
import { t } from "@/i18n";
import { http } from "@/lib/api";

import { type ToolIcon, ToolMark, toolMark } from "./tool-mark";

type Software = {
  id?: string;
  revision?: string;
  tags?: string[];
  name: string;
  path: string;
  version: string;
  icon?: string;
  file_icon?: string;
  file_version?: string;
};
type Selection = { adapter: string; name: string; path: string; distro?: string };
type Draft = Selection & { software?: Software; tagText?: string };
type Check = Selection & {
  icon?: ToolIcon;
  version?: string;
  detail: string;
  checked_at: string;
  packages?: { name: string; installed: boolean; version?: string; location?: string; error?: string }[];
};
type Tool = {
  software?: Software;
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
  icons?: Record<string, ToolIcon>;
  build: { revision?: string; modified?: boolean; os: string; arch: string; go: string; version: string };
};

const endpoint = "/re/toolchain";
const uiRevision = process.env.NEXT_PUBLIC_UI_REVISION;
const inventoryEndpoint = "/tools/inventory";

function statusLabel(tool: Tool) {
  if (tool.software) return t("Inventory only");
  if (tool.error) return t("Unavailable");
  if (tool.active) return t("Configured");
  return tool.detected ? t("Detected") : t("Missing");
}

function tagsOf(tool: Tool): string[] {
  if (tool.software) return tool.software.tags ?? [];
  switch (tool.adapter) {
    case "sage":
      return ["Crypto"];
    case "python":
    case "wsl_python":
      return ["Runtime"];
    case "yara":
      return ["Forensics"];
    default:
      return ["RE"];
  }
}

function softwareIcon(item: Software): ToolIcon {
  return { custom: item.icon, image: item.file_icon, source: item.file_icon ? "executable" : undefined };
}

function locationOf(item: Selection) {
  return item.distro ? `${item.distro} · ${item.path}` : item.path;
}

function iconLabel(icon: ToolIcon) {
  if (icon.custom) return t("Custom icon");
  switch (icon.source) {
    case "executable":
      return t("Embedded in executable");
    case "folder":
      return t("Installation folder");
    case "jar":
      return t("JAR resource");
    default:
      return t("Built-in icon");
  }
}

async function prepareIcon(file: File) {
  if (file.size > 2 * 1024 * 1024 || !/\.(png|jpe?g|webp|ico)$/i.test(file.name)) {
    throw new Error(t("Choose a PNG, JPG, WebP or ICO file up to 2 MB."));
  }
  const image = new window.Image();
  const url = URL.createObjectURL(file);
  try {
    image.src = url;
    await image.decode();
    const canvas = document.createElement("canvas");
    const scale = Math.min(1, 96 / Math.max(image.naturalWidth, image.naturalHeight));
    canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error();
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/png");
  } catch {
    throw new Error(t("Could not read this icon."));
  } finally {
    URL.revokeObjectURL(url);
  }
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

export function ToolManager({ query, onSearch }: { query: string; onSearch: (value: string) => void }) {
  const [inventory, setInventory] = React.useState<Inventory>();
  const [busy, setBusy] = React.useState("");
  const [error, setError] = React.useState("");
  const [draft, setDraft] = React.useState<Draft>();
  const [software, setSoftware] = React.useState<Software[]>([]);
  const [catalogError, setCatalogError] = React.useState("");
  const [customIcon, setCustomIcon] = React.useState("");
  const picker = React.useRef<HTMLInputElement>(null);
  const [result, setResult] = React.useState<Check>();
  const [confirmRemove, setConfirmRemove] = React.useState(false);
  const tools = inventory?.tools ?? [];
  const build = inventory?.build;
  const current = tools.find((tool) => tool.adapter === draft?.adapter);
  const selected = current?.active ?? current?.detected;
  const lastCheck = current?.last_test ?? current?.active;
  const entry = draft?.software;
  const savedIcon = entry ? softwareIcon(entry) : current && inventory?.icons?.[current.adapter];
  const samePath = draft && draft.path === (selected?.path ?? "") && (draft.distro ?? "") === (selected?.distro ?? "");
  const sameSettings = samePath && draft.name === (selected?.name ?? current?.name);
  const iconChanged = customIcon !== (savedIcon?.custom ?? "");
  const preview = {
    ...(result?.icon ?? (samePath || (entry && entry.path === draft?.path) ? savedIcon : undefined)),
    custom: customIcon,
  };

  async function pickIcon(file: File) {
    setBusy("icon");
    setError("");
    try {
      setCustomIcon(await prepareIcon(file));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  const load = React.useCallback(async (refresh: boolean) => {
    setBusy("refresh");
    setError("");
    try {
      setCatalogError("");
      await Promise.all([
        http<Inventory>(endpoint + (refresh ? "?refresh=1" : "")).then(setInventory),
        http<Software[]>(inventoryEndpoint + (refresh ? "?refresh=1" : ""))
          .then(setSoftware)
          .catch((err: Error) => setCatalogError(err.message)),
      ]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }, []);

  React.useEffect(() => {
    void load(false);
  }, [load]);

  function edit(next?: Draft) {
    setResult(undefined);
    setError("");
    setConfirmRemove(false);
    setDraft(next);
  }

  function openSoftware(item?: Software) {
    const value: Software = item ?? { name: "", path: "", version: "" };
    setCustomIcon(value.icon ?? "");
    edit({
      adapter: "inventory",
      name: value.name,
      path: value.path,
      software: value,
      tagText: value.tags?.join(", ") ?? "",
    });
  }

  async function saveSoftware(action: "save" | "remove") {
    if (!draft || !entry) return;
    setBusy(action);
    setError("");
    try {
      const record = {
        id: entry.id,
        revision: entry.revision,
        tags: draft.tagText
          ?.split(/[,\uFF0C]/)
          .map((tag) => tag.trim())
          .filter(Boolean),
        name: draft.name.trim(),
        path: draft.path.trim(),
        version: entry.version.trim(),
        icon: customIcon,
      };
      const next = await http<Software[]>(inventoryEndpoint, {
        method: "POST",
        body: JSON.stringify({ action, record }),
      });
      setSoftware(next);
      setCatalogError("");
      edit();
      toast.success(action === "save" ? t("Software saved") : t("Entry removed"));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  function open(tool: Tool) {
    if (tool.software) return openSoftware(tool.software);
    const choice = tool.active ?? tool.detected;
    setCustomIcon(inventory?.icons?.[tool.adapter]?.custom ?? "");
    edit({
      adapter: tool.adapter,
      name: choice ? choice.name : tool.name,
      path: choice ? choice.path : "",
      distro: choice?.distro,
    });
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
          setInventory(
            (prev) =>
              prev && {
                ...prev,
                tools: prev.tools.map((item) =>
                  item.adapter === checked.adapter ? { ...item, stale: false, last_test: checked } : item,
                ),
              },
          );
        }
      } else {
        const onlyIcon = action === "apply" && iconChanged && sameSettings && !result;
        if (!onlyIcon) {
          const updated = await http<Inventory>(endpoint, request);
          setInventory(updated);
          setResult(undefined);
        }
        if (action === "apply" && iconChanged) {
          const { custom } = await http<{ custom: string }>(`${endpoint}/icon`, {
            method: "POST",
            body: JSON.stringify({ adapter: draft.adapter, icon: customIcon }),
          });
          setInventory(
            (prev) =>
              prev && {
                ...prev,
                icons: { ...prev.icons, [draft.adapter]: { ...prev.icons?.[draft.adapter], custom } },
              },
          );
        }
        edit();
        toast.success(action === "apply" ? t("Configuration applied") : t("Automatic discovery restored"));
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  const registered: Tool[] = software.map((row) => ({
    adapter: "inventory",
    name: row.name,
    software: row,
    detected: { adapter: "inventory", name: row.name, path: row.path },
  }));
  const search = query.trim().toLowerCase();
  const filtered = [...tools, ...registered].filter((tool) => {
    const tags = tagsOf(tool);
    if (search.startsWith("#")) return tags.some((tag) => tag.toLowerCase() === search.slice(1));
    return [
      tool.name,
      tool.adapter,
      ...tags,
      tool.active?.name,
      tool.active?.path,
      tool.detected?.path,
      tool.active?.distro,
      tool.active?.version,
      tool.last_test?.version,
      tool.software?.version,
      tool.software?.file_version,
    ]
      .join(" ")
      .toLowerCase()
      .includes(search);
  });

  return (
    <Card className="gap-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold">{t("Tool Manager")}</h2>
          {build && (
            <div className="mt-1 flex flex-wrap gap-x-3 text-muted-foreground text-xs">
              <span>
                Backend {build.revision?.slice(0, 8) || build.version} {build.modified && t("(local changes)")}
              </span>
              <span>UI {uiRevision?.slice(0, 8) || t("Unknown")}</span>
              <span>
                {build.os}/{build.arch} · {build.go}
              </span>
              {build.revision && uiRevision && build.revision !== uiRevision && (
                <span className="text-amber-600">{t("UI and backend revisions differ")}</span>
              )}
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" disabled={!!busy} onClick={() => void load(true)}>
            <RefreshCwIcon className={busy === "refresh" ? "animate-spin" : ""} />
            {t("Rescan")}
          </Button>
          <Button size="sm" disabled={!!busy} onClick={() => openSoftware()}>
            <PlusIcon />
            {t("Add tool")}
          </Button>
        </div>
      </div>
      {catalogError && (
        <p role="alert" className="text-destructive text-sm">
          {catalogError}
        </p>
      )}
      {!draft && error && (
        <p role="alert" className="text-destructive text-sm">
          {error}
        </p>
      )}
      {!busy && !filtered.length && <p className="text-muted-foreground text-sm">{t("No matching tools")}</p>}
      {filtered.length > 0 && (
        <div className="divide-y overflow-hidden rounded-lg border">
          {filtered.map((tool) => {
            const item = tool.active ?? tool.detected;
            const check = tool.last_test ?? tool.active;
            const mark = toolMark(
              tool.adapter,
              item?.path,
              tool.software ? softwareIcon(tool.software) : inventory?.icons?.[tool.adapter],
            );
            const version = tool.software?.version || tool.software?.file_version || check?.version;
            return (
              <div
                key={tool.software?.id ?? tool.adapter}
                className="group relative isolate flex w-full items-center gap-3 p-3 text-left transition-colors hover:bg-muted/30"
              >
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 -z-10 opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100 motion-reduce:transition-none"
                  style={{ background: `linear-gradient(90deg, ${mark.tint}20, transparent min(70%, 22rem))` }}
                />
                <ToolMark mark={mark} />
                <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                  <div className="flex flex-wrap items-baseline gap-2 font-medium text-sm">
                    <button
                      type="button"
                      disabled={!!busy && busy !== "refresh"}
                      onClick={() => open(tool)}
                      className="min-w-0 text-left after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-ring focus-visible:after:-outline-offset-2"
                    >
                      {item?.name ?? tool.name}
                    </button>
                    {tagsOf(tool).map((tag) => (
                      <button
                        type="button"
                        key={tag}
                        aria-pressed={search === `#${tag.toLowerCase()}`}
                        onClick={() => onSearch(search === `#${tag.toLowerCase()}` ? "" : `#${tag}`)}
                        className="relative z-10 max-w-full rounded-md bg-muted px-1.5 py-0.5 font-normal text-[11px] text-muted-foreground hover:text-foreground aria-pressed:bg-primary/15 aria-pressed:text-foreground"
                      >
                        {tag}
                      </button>
                    ))}
                  </div>
                  {item && (
                    <div className="mt-1 break-all font-mono text-muted-foreground text-xs">{locationOf(item)}</div>
                  )}
                  {tool.error && <div className="break-all text-destructive text-xs">{tool.error}</div>}
                </div>
                <div className="space-y-1 text-right text-xs">
                  <Badge variant={tool.error ? "destructive" : "secondary"}>{statusLabel(tool)}</Badge>
                  {item && !tool.error && (
                    <div>{tool.stale ? t("Retest required") : version || t("Version unknown")}</div>
                  )}
                </div>
                <ChevronRightIcon className="size-4 text-muted-foreground" />
              </div>
            );
          })}
        </div>
      )}
      <Sheet
        open={!!draft}
        onOpenChange={(value) => {
          if (!value && !busy) edit();
        }}
      >
        <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2.5 pr-6">
              {draft?.adapter && <ToolMark mark={toolMark(draft.adapter, draft.path, preview)} />}
              <span className="min-w-0 [overflow-wrap:anywhere]">{draft?.name || t("Add tool")}</span>
            </SheetTitle>
            <SheetDescription>
              {entry
                ? t("Save this application in the inventory. Agents cannot run it from this entry.")
                : t("Test the executable on the backend host before applying it to future runs.")}
            </SheetDescription>
          </SheetHeader>
          {draft && (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="flex-1 space-y-4 overflow-y-auto px-4 pb-4">
                <fieldset disabled={!!busy} className="space-y-3">
                  {!entry?.id && (
                    <>
                      <Label htmlFor="adapter">{t("Adapter")}</Label>
                      <Select
                        disabled={!!busy}
                        value={draft.adapter}
                        onValueChange={(value) => {
                          if (value === "inventory") return openSoftware();
                          const tool = tools.find((item) => item.adapter === value);
                          if (tool) open(tool);
                        }}
                      >
                        <SelectTrigger id="adapter" className="w-full">
                          <SelectValue placeholder={t("Select adapter")} />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="inventory">{t("Inventory only")}</SelectItem>
                          {tools.map((tool) => (
                            <SelectItem key={tool.adapter} value={tool.adapter} textValue={tool.adapter}>
                              <ToolMark
                                small
                                mark={toolMark(
                                  tool.adapter,
                                  (tool.active ?? tool.detected)?.path,
                                  inventory?.icons?.[tool.adapter],
                                )}
                              />
                              {tool.adapter}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </>
                  )}
                  {(current || entry) && (
                    <div className="flex flex-wrap items-center gap-2 rounded-lg border p-3">
                      <div className="min-w-24 flex-1">
                        <div className="font-medium text-sm">{t("Tool icon")}</div>
                        <div className="text-muted-foreground text-xs">{iconLabel(preview)}</div>
                      </div>
                      <input
                        hidden
                        ref={picker}
                        type="file"
                        accept=".png,.jpg,.jpeg,.webp,.ico"
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          e.target.value = "";
                          if (file) void pickIcon(file);
                        }}
                      />
                      {customIcon && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setCustomIcon("");
                            setError("");
                          }}
                        >
                          {t("Use automatic icon")}
                        </Button>
                      )}
                      <Button variant="outline" size="sm" onClick={() => picker.current?.click()}>
                        {t("Choose icon")}
                      </Button>
                    </div>
                  )}
                  {selected && (
                    <div className="rounded-md bg-muted p-3 text-xs">
                      <strong>
                        {current?.error ? t("Unavailable") : t("In use")} ·{" "}
                        {current?.stale ? t("Retest required") : lastCheck?.version || t("Version unknown")}
                      </strong>
                      <div className="mt-1 break-all font-mono">{locationOf(selected)}</div>
                      {current?.error && <p className="break-all text-destructive">{current.error}</p>}
                    </div>
                  )}
                  <Label htmlFor="display-name">{t("Display name")}</Label>
                  <Input
                    id="display-name"
                    value={draft.name}
                    onChange={(e) => edit({ ...draft, name: e.target.value })}
                  />
                  {entry && (
                    <>
                      <Label htmlFor="software-tags">{t("Tags")}</Label>
                      <Input
                        id="software-tags"
                        placeholder={t("Optional, separated by commas")}
                        value={draft.tagText ?? ""}
                        onChange={(e) => edit({ ...draft, tagText: e.target.value })}
                      />
                    </>
                  )}
                  {build?.os === "windows" && ["sage", "wsl_python"].includes(draft.adapter) && (
                    <>
                      <Label htmlFor="distro">{t("WSL distribution")}</Label>
                      <Input
                        id="distro"
                        value={draft.distro ?? ""}
                        onChange={(e) => edit({ ...draft, distro: e.target.value })}
                      />
                    </>
                  )}
                  {entry && (
                    <>
                      <Label htmlFor="software-version">{t("Version")}</Label>
                      <Input
                        id="software-version"
                        value={entry.version}
                        maxLength={96}
                        placeholder={(draft.path === entry.path && entry.file_version) || t("Optional")}
                        onChange={(e) => edit({ ...draft, software: { ...entry, version: e.target.value } })}
                      />
                    </>
                  )}
                  <Label htmlFor="executable">{t("Executable path")}</Label>
                  <Input
                    id="executable"
                    className="font-mono text-xs"
                    value={draft.path}
                    onChange={(e) => edit({ ...draft, path: e.target.value })}
                  />
                  {current?.detected && locationOf(current.detected) !== locationOf(draft) && (
                    <Button size="sm" variant="outline" onClick={() => edit(current.detected)}>
                      {t("Use detected path")}
                    </Button>
                  )}
                </fieldset>
                {error && (
                  <p role="alert" className="break-all text-destructive text-sm">
                    {error}
                  </p>
                )}
                {result ? (
                  <CheckResult result={result} />
                ) : (
                  lastCheck &&
                  !current?.stale &&
                  !current?.error && (
                    <details>
                      <summary className="mb-2 cursor-pointer">{t("Last successful check")}</summary>
                      <CheckResult result={lastCheck} />
                    </details>
                  )
                )}
                {entry?.id && (
                  <div className="border-t pt-3">
                    {confirmRemove && <p className="mb-2 text-xs">{t("Only the inventory entry will be removed.")}</p>}
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!!busy}
                      onClick={() => (confirmRemove ? void saveSoftware("remove") : setConfirmRemove(true))}
                    >
                      {confirmRemove ? t("Confirm removal") : t("Remove")}
                    </Button>
                  </div>
                )}
                {current?.active && (
                  <div className="border-t pt-3">
                    {confirmRemove && (
                      <p className="mb-2 break-all text-xs">
                        {t("Restore automatic discovery")} ·{" "}
                        {current.detected ? locationOf(current.detected) : t("Missing")}
                      </p>
                    )}
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!!busy}
                      onClick={() => (confirmRemove ? void submit("remove") : setConfirmRemove(true))}
                    >
                      {confirmRemove ? t("Confirm removal") : t("Remove configuration")}
                    </Button>
                  </div>
                )}
              </div>
              <div className="flex justify-end gap-2 border-t p-4">
                {entry ? (
                  <Button
                    disabled={!!busy || !draft.name.trim() || !draft.path.trim()}
                    onClick={() => void saveSoftware("save")}
                  >
                    {t("Save")}
                  </Button>
                ) : (
                  <>
                    <Button
                      variant="outline"
                      disabled={!!busy || !current || !draft.path || !draft.name}
                      onClick={() => void submit("test")}
                    >
                      {busy === "test" ? t("Testing…") : t("Test")}
                    </Button>
                    <Button
                      disabled={!!busy || !current || (!result && !(sameSettings && iconChanged))}
                      onClick={() => void submit("apply")}
                    >
                      {iconChanged && sameSettings && !result ? t("Save icon") : t("Apply")}
                    </Button>
                  </>
                )}
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </Card>
  );
}
