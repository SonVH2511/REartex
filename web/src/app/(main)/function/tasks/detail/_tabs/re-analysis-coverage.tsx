"use client";

import { useEffect, useMemo, useRef, useState } from "react";

import {
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  Braces,
  ChevronRight,
  CircleAlert,
  CircleHelp,
  GitBranch,
  Grid2X2,
  ListChecks,
  RefreshCw,
} from "lucide-react";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import { onTaskWrite } from "@/lib/task-reads";
import { setVisibleInterval } from "@/lib/polling";
import {
  type CoverageHandoff,
  coverageFlow,
  coverageRecords,
  type EvidenceRow,
  evidenceColumns,
  type ReviewRecord,
} from "@/lib/re-coverage";
import type { REBinaryTopology, RETopologyNode } from "@/lib/types";

import styles from "./re-analysis-coverage.module.css";

interface Props {
  taskId: string;
  visible: boolean;
  onReferences: (node: RETopologyNode) => void;
  onCode?: (node: RETopologyNode) => void;
}
type Snapshot = {
  handoff?: CoverageHandoff;
  flow?: ReturnType<typeof coverageFlow>;
  topo?: REBinaryTopology;
  errors: string[];
};
type View = "stages" | "edges" | "functions" | "review";
type Filter = "review" | "goal" | "intent" | "fact" | "dead_end";
const limits = 60;
const pretty = (v?: string) => v?.replaceAll("_", " ") || "—";
const colors: Record<string, string> = {
  fact: "var(--c-fact)",
  annotation: "var(--c-note)",
  activity: "var(--c-act)",
  finding: "var(--c-find)",
};
const color = (kind: string) => (Object.hasOwn(colors, kind) ? colors[kind] : "var(--muted-foreground)");
const kindName = (kind: string) =>
  new Map([
    ["fact", t("Facts")],
    ["activity", t("Activities")],
    ["finding", t("Findings")],
    ["annotation", t("Annotations")],
    ["intent", t("Intents")],
    ["goal", t("Goals")],
    ["dead_end", t("Dead ends")],
  ]).get(kind) ?? kind;
const refreshMs = 30_000;

function useSnapshot(taskId: string, visible: boolean) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [busy, setBusy] = useState(false);
  const shown = useRef(visible);
  const request = useRef<((force: boolean) => Promise<void>) | null>(null);

  // The panel stays mounted (keyed by task). Switching tabs should neither
  // discard an in-flight result nor start a second copy of the same requests.
  useEffect(() => {
    let disposed = false;
    let pending = false;
    let freshUntil = 0;
    let revision = 0;
    const unsubscribe = onTaskWrite((task, groups) => {
      if (task !== encodeURIComponent(taskId) || !groups.includes("coverage")) return;
      revision++;
      freshUntil = 0;
      if (shown.current) void request.current?.(false);
    });
    request.current = async (force) => {
      if (pending || document.visibilityState === "hidden" || (!force && Date.now() < freshUntil)) return;
      const started = revision;
      pending = true;
      freshUntil = 0;
      setBusy(true);
      try {
        // Only Functions needs the topology. Start it in parallel without
        // blocking the evidence map, review queue or the four counters on it.
        const isCurrent = () => !disposed && started === revision;
        const topology = Promise.allSettled([api.reTaskTopology(taskId, undefined, isCurrent)]);
        const [handoff, graph] = await Promise.allSettled([
          api.reCoverageHandoff(taskId, isCurrent),
          api.reGetFlowGraph(taskId, false, isCurrent),
        ]);
        if (!isCurrent()) return;
        const next: Snapshot = { errors: [] };
        if (handoff.status === "fulfilled" && String(handoff.value?.task_id) === taskId) next.handoff = handoff.value;
        else next.errors.push(t("Task records"));
        if (
          graph.status === "fulfilled" &&
          (!graph.value.flow_graph?.task_id || String(graph.value.flow_graph.task_id) === taskId)
        ) {
          next.flow = coverageFlow(graph.value.flow_graph, graph.value.provenance);
        } else next.errors.push(t("Execution Flow"));
        setSnapshot((previous) => ({ ...next, topo: previous?.topo }));

        const [topo] = await topology;
        if (!isCurrent()) return;
        if (topo.status === "fulfilled") {
          setSnapshot({ ...next, topo: topo.value });
          if (!next.errors.length) freshUntil = Date.now() + refreshMs;
        } else {
          setSnapshot({ ...next, errors: [...next.errors, t("Functions")] });
        }
      } finally {
        pending = false;
        if (!disposed) {
          setBusy(false);
          if (started !== revision && shown.current) void request.current?.(false);
        }
      }
    };
    return () => {
      unsubscribe();
      disposed = true;
      request.current = null;
    };
  }, [taskId]);

  useEffect(() => {
    shown.current = visible;
    if (!visible) return;
    void request.current?.(false);
    return setVisibleInterval(() => request.current?.(true), refreshMs);
  }, [taskId, visible]);

  return { snapshot, busy, refresh: () => request.current?.(true) };
}

function Metric({
  label,
  count,
  total,
  hint,
  tint,
  onClick,
}: {
  label: string;
  count: number;
  total?: number;
  hint: string;
  tint: string;
  onClick: () => void;
}) {
  const n = Math.min(total ?? 0, 16);
  return (
    <button type="button" onClick={onClick} className={styles.metric} disabled={total === undefined}>
      <span className="flex items-center justify-between gap-1">
        {label}
        <ArrowUpRight size={14} />
      </span>
      <span className="flex items-center gap-1 py-0.5 text-base tabular-nums">
        <strong className="font-semibold text-2xl tracking-tight">{total === undefined ? "—" : count}</strong>
        {total !== undefined && <span className="text-muted-foreground">/ {total}</span>}
        {n > 0 && (
          <span className="ml-auto flex w-[47%] gap-0.5" aria-hidden="true">
            {Array.from({ length: n }, (_, i) => {
              const fill = Math.max(0, Math.min(1, (count * n) / (total ?? 1) - i)) * 100;
              return (
                <i
                  key={`${String(i + 1)}/${n}`}
                  className="h-2.5 flex-1 rounded-xs bg-border"
                  style={{
                    backgroundImage: `linear-gradient(to right, ${tint} ${fill}%,transparent ${fill}%)`,
                  }}
                />
              );
            })}
          </span>
        )}
      </span>
      <span className="text-muted-foreground text-xs">{hint}</span>
    </button>
  );
}

function EvidenceMap({
  rows,
  selected,
  active,
  onSelect,
  onRef,
  flow,
  edges,
}: {
  rows: EvidenceRow[];
  selected?: EvidenceRow;
  active: string;
  onSelect: (key: string) => void;
  onRef: (r: string) => void;
  flow: ReturnType<typeof coverageFlow>;
  edges: boolean;
}) {
  const groups = useMemo(() => evidenceColumns(rows), [rows]);
  const columns = groups.flatMap((g) => g.refs);
  const table = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!table.current || !selected?.key) return;
    const target = table.current.querySelector<HTMLTableRowElement>('tr[aria-selected="true"]');
    if (
      target &&
      (target.offsetTop < table.current.scrollTop + 64 ||
        target.offsetTop + target.offsetHeight > table.current.scrollTop + table.current.clientHeight)
    ) {
      table.current.scrollTop = Math.max(0, target.offsetTop - 72);
    }
  }, [selected?.key]);
  if (!rows.length)
    return (
      <p className="p-6 text-muted-foreground">{edges ? t("No transitions recorded.") : t("No stages recorded.")}</p>
    );
  return (
    <>
      <div className={styles.caption}>
        <strong>{t("Evidence map")}</strong>
        <span>{t("{count} distinct records", { count: columns.length })}</span>
        {active && (
          <button type="button" className="ml-auto" onClick={() => onRef("")}>
            {t("Clear selection")} ×
          </button>
        )}
      </div>
      <div className={styles.scroll} ref={table}>
        <table className={styles.matrix} aria-label={t("Evidence map")}>
          <thead>
            <tr>
              <th scope="col" rowSpan={2}>
                {edges ? t("Transition") : t("Stage")}
                <span className="mt-1 block text-muted-foreground">{t("Select a row or a record")}</span>
              </th>
              {groups.map((g) => (
                <th
                  key={g.kind}
                  colSpan={g.refs.length}
                  scope="colgroup"
                  style={{ color: color(g.kind) }}
                  title={kindName(g.kind)}
                >
                  {g.refs.length < 3 ? kindName(g.kind).slice(0, 1) : kindName(g.kind)}
                </th>
              ))}
              <th rowSpan={2}>{t("Refs")}</th>
            </tr>
            <tr>
              {columns.map((r) => (
                <th scope="col" key={r}>
                  <button type="button" title={r} aria-label={r} aria-pressed={r === active} onClick={() => onRef(r)}>
                    {r.split(":").at(-1)}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={row.key} aria-selected={row.key === selected?.key}>
                <th scope="row">
                  <button type="button" title={row.title} onClick={() => onSelect(row.key)}>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    <span className="truncate">{row.title}</span>
                    {!row.backed && (
                      <CircleAlert
                        className="ml-auto shrink-0 text-amber-500"
                        size={14}
                        aria-label={t("Needs review")}
                      />
                    )}
                  </button>
                </th>
                {columns.map((r) => {
                  const linked = row.refs.includes(r),
                    info = flow.info.get(r);
                  return (
                    <td key={r} data-focus={active === r}>
                      {linked ? (
                        <button
                          type="button"
                          aria-label={`${row.title} · ${r}`}
                          title={`${r} · ${info?.reason || info?.label || row.title}`}
                          onClick={() => {
                            onSelect(row.key);
                            onRef(r);
                          }}
                        >
                          <i style={{ background: info?.valid ? color(r.split(":")[0]) : "var(--destructive)" }} />
                        </button>
                      ) : (
                        <i />
                      )}
                    </td>
                  );
                })}
                <td>{row.refs.length}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className={styles.legend}>
        {groups.map((g) => (
          <span key={g.kind}>
            <i style={{ background: color(g.kind) }} />
            {kindName(g.kind)}
          </span>
        ))}
        {columns.some((r) => !flow.info.get(r)?.valid) && (
          <span>
            <i style={{ background: "var(--destructive)" }} />
            {t("Unresolved")}
          </span>
        )}
        <span>
          <i />
          {t("No link")}
        </span>
      </div>
    </>
  );
}

function functionKey(n: RETopologyNode) {
  return `${n.artifact_id}/${n.key}`;
}
const noteKey = (r: ReviewRecord) => `${r.kind}:${r.id}`;
const textOf = (x: ReviewRecord) => x.text || x.summary || pretty(x.fact_type);
const statusOf = (x: ReviewRecord) => (x.kind === "fact" ? pretty(x.tier) : pretty(x.state));
function ReviewList({
  records,
  filter,
  change,
  select,
  chosen,
}: {
  records: ReturnType<typeof coverageRecords>;
  filter: Filter;
  change: (f: Filter) => void;
  select: (k: string) => void;
  chosen?: ReviewRecord;
}) {
  const groups = reviewGroups(records);
  const list = groups[filter];
  const [shown, setShown] = useState(limits);
  return (
    <>
      <div className={styles.filters}>
        {(Object.keys(groups) as Filter[]).map((k) => (
          <button
            type="button"
            key={k}
            aria-pressed={filter === k}
            onClick={() => {
              change(k);
              setShown(limits);
            }}
          >
            {k === "review" ? t("Needs review") : kindName(k)} {groups[k].length}
          </button>
        ))}
      </div>
      {filter === "review" && (
        <p className="px-4 pb-3 text-muted-foreground">
          {t("Unmet goals, active or blocked intents and facts below the verified tier.")}
        </p>
      )}
      <div className={styles.scroll}>
        {list.slice(0, shown).map((x) => (
          <button
            className={styles.item}
            type="button"
            key={noteKey(x)}
            aria-pressed={chosen === x}
            onClick={() => select(noteKey(x))}
          >
            <span className="min-w-20 shrink-0 text-muted-foreground capitalize">
              {x.kind} #{x.id}
            </span>
            <span className="line-clamp-2 min-w-0 flex-1">{textOf(x)}</span>
            <span className={styles.badge} data-warn={x.review}>
              {statusOf(x)}
            </span>
          </button>
        ))}
        {list.length > shown && (
          <button className="w-full p-3" type="button" onClick={() => setShown(shown + limits)}>
            {t("Show more")}
          </button>
        )}
        {!list.length && <p className="p-5">{t("No records in this group.")}</p>}
      </div>
    </>
  );
}
function reviewGroups(r: ReturnType<typeof coverageRecords>) {
  return {
    review: r.review,
    goal: r.goals,
    intent: r.intents,
    fact: r.facts,
    dead_end: r.facts.filter((f) => f.fact_type === "dead_end"),
  };
}

function Functions({
  topo,
  files,
  onCode,
  onReferences,
}: { topo: REBinaryTopology; files: Map<number, string> } & Pick<Props, "onCode" | "onReferences">) {
  const [filter, setFilter] = useState("");
  const [query, setQuery] = useState("");
  const [key, setKey] = useState("");
  const [shown, setShown] = useState(limits);
  const file = (n: RETopologyNode) => files.get(n.artifact_id ?? 0) || `#${n.artifact_id}`;
  const functions = topo.nodes.filter((n) => n.kind === "function" || n.kind === "entry");
  const counts = new Map<string, number>();
  for (const n of functions) counts.set(n.analysis_state, (counts.get(n.analysis_state) ?? 0) + 1);
  const list = functions.filter(
    (n) =>
      (!filter || n.analysis_state === filter) &&
      [n.label, file(n), n.va === undefined ? "" : `0x${n.va.toString(16)}`]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const node = list.find((x) => functionKey(x) === key) ?? list[0];
  return (
    <>
      <section>
        <div className={styles.caption}>
          <strong>{t("Visible functions and entries")}</strong>
          <span>
            {list.length} / {functions.length}
          </span>
        </div>
        <div className={styles.filters}>
          {["", ...counts.keys()].map((k) => (
            <button
              type="button"
              key={k}
              aria-pressed={filter === k}
              onClick={() => {
                setFilter(k);
                setShown(limits);
              }}
            >
              {k || t("All")} {k ? counts.get(k) : functions.length}
            </button>
          ))}
        </div>
        <div className="px-4 pb-3">
          <input
            className="w-full rounded-md border bg-background p-2"
            aria-label={t("Filter functions")}
            placeholder={t("Filter by function, file or address")}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setShown(limits);
            }}
          />
        </div>
        <div className={styles.scroll}>
          {list.slice(0, shown).map((n) => (
            <button
              type="button"
              className={styles.item}
              key={functionKey(n)}
              aria-pressed={node === n}
              onClick={() => setKey(functionKey(n))}
            >
              <span className="min-w-0 flex-1">
                <span className="block truncate font-mono">{n.label}</span>
                <span className="text-muted-foreground">{file(n)}</span>
              </span>
              <span className={styles.badge} data-warn={n.analysis_state === "unexplored"}>
                {n.analysis_state}
              </span>
            </button>
          ))}
          {!list.length && <p className="p-5">{t("No matching functions.")}</p>}
          {list.length > shown && (
            <button type="button" className="w-full p-3" onClick={() => setShown(shown + limits)}>
              {t("Show more")}
            </button>
          )}
        </div>
      </section>
      <aside>
        {node && (
          <>
            <div className={styles.label}>{t("Selected function")}</div>
            <h3>{node.label}</h3>
            <p>
              {file(node)} {node.va != null && ` · 0x${node.va.toString(16)}`}
            </p>
            <div className="flex flex-wrap gap-2">
              {onCode && node.artifact_id && (
                <button className={styles.action} type="button" onClick={() => onCode(node)}>
                  {t("Open in Functions & Annotations")} <ArrowUpRight size={14} />
                </button>
              )}
              <button className={styles.action} type="button" onClick={() => onReferences(node)}>
                {t("Call Chain")} <ArrowRight size={14} />
              </button>
            </div>
            {node.summary && <p>{node.summary}</p>}
          </>
        )}
        <div className={styles.label}>{t("Topology sample")}</div>
        <h3>
          {counts.get("unexplored") ?? 0} / {functions.length} {t("unexplored")}
        </h3>
        <p>
          {t("Only nodes returned by the task topology are listed. Their states do not establish what an agent read.")}
        </p>
        {topo.stats && (
          <>
            <div className={styles.label}>{t("Function records with pseudocode")}</div>
            <h3>
              {topo.stats.decompiled_functions.toLocaleString()} / {topo.stats.total_functions.toLocaleString()}
            </h3>
            <p>{t("These totals cover the function inventory, including records outside the sample.")}</p>
          </>
        )}
      </aside>
    </>
  );
}

export function AnalysisCoverage({ taskId, visible, onCode, onReferences }: Props) {
  const { snapshot, busy, refresh } = useSnapshot(taskId, visible);
  const [view, setView] = useState<View>("stages");
  const [filter, setFilter] = useState<Filter>("review");
  const [selection, setSelection] = useState("");
  const [ref, setRef] = useState("");
  const guide = useRef<HTMLDialogElement>(null);
  const handoff = snapshot?.handoff,
    flow = snapshot?.flow,
    topo = snapshot?.topo;
  const records = useMemo(() => (handoff ? coverageRecords(handoff) : undefined), [handoff]);
  const files = useMemo(() => new Map((handoff?.artifacts ?? []).map((a) => [a.id, a.filename])), [handoff]);
  const choose = (key: string) => {
    setSelection(key);
    setRef("");
  };
  const go = (v: View, f: Filter = "review", key = "") => {
    setView(v);
    setFilter(f);
    choose(key);
  };
  const rows = view === "stages" || view === "edges" ? flow?.[view] : undefined;
  const row = rows?.find((x) => x.key === selection) ?? rows?.[0];
  const list = records && view === "review" ? reviewGroups(records)[filter] : undefined;
  const current = list?.find((x) => noteKey(x) === selection) ?? list?.[0];
  const goalsMet = records?.goals.filter((x) => !x.review).length ?? 0;
  const outstanding = (records?.goals.length ?? 0) - goalsMet;
  const intents = records?.intents.filter((x) => x.review) ?? [];
  const blocked = intents.filter((x) => x.state === "blocked");
  const unverified = records ? records.facts.length - records.verified.size : 0;
  const stageCount = flow?.stages.filter((r) => r.backed).length ?? 0,
    edgeCount = flow?.edges.filter((r) => r.backed).length ?? 0;
  const tabs = [
    ["stages", t("Stages"), Grid2X2, flow?.stages.length],
    ["edges", t("Transitions"), GitBranch, flow?.edges.length],
    [
      "functions",
      t("Functions"),
      Braces,
      topo?.nodes.filter((x) => x.kind === "function" || x.kind === "entry").length,
    ],
    ["review", t("Review"), ListChecks, records?.review.length],
  ] as const;
  const active = ref && (rows?.some((r) => r.refs.includes(ref)) || (current && noteKey(current) === ref)) ? ref : "";
  const linkedFact = records?.facts.find((f) => noteKey(f) === active);
  const info = flow?.info.get(active);
  let message = records?.goals.length ? t("All listed goals met") : t("No goals recorded");
  if (outstanding) message = t("{count} unmet goals", { count: outstanding });
  let refStatus = info?.valid ? t("Valid reference") : t("Unresolved");
  if (!info) refStatus = t("No direct citations");
  if (linkedFact) refStatus = statusOf(linkedFact);
  const selectedRef = (k: string) => (
    <button key={k} type="button" className={styles.ref} onClick={() => setRef(k)}>
      <i style={{ background: color(k.split(":")[0]) }} />
      <span className="min-w-0 flex-1">
        <b>{k}</b>
        <span className="block truncate text-muted-foreground">
          {flow?.info.get(k)?.reason || flow?.info.get(k)?.label || t("Unresolved")}
        </span>
      </span>
      <ChevronRight size={14} />
    </button>
  );
  return (
    <div className={styles.coverage}>
      <div className={styles.top}>
        <span className="font-medium">
          {t("All artifacts")} · #{taskId}
        </span>
        {handoff?.status && <span className="capitalize">{handoff.status}</span>}
        {handoff?.generated_at && (
          <time dateTime={handoff.generated_at} className="ml-auto">
            {new Date(handoff.generated_at).toLocaleTimeString()}
          </time>
        )}
        <button type="button" className={styles.action} onClick={() => guide.current?.showModal()}>
          <CircleHelp size={14} />
          {t("How to read")}
        </button>
        <button
          type="button"
          className={styles.action}
          disabled={busy}
          title={t("Refresh")}
          aria-label={t("Refresh")}
          onClick={refresh}
        >
          <RefreshCw size={15} className={busy ? "animate-spin" : ""} />
        </button>
      </div>
      <dialog
        ref={guide}
        className="m-auto max-w-md rounded-xl border bg-card p-6 text-card-foreground text-sm backdrop:bg-black/60"
      >
        <strong>{t("Analysis Coverage")}</strong>
        <p className="my-3">
          {t("Each column is one record. Colored squares mark citations. Selecting a record shows all its uses.")}
        </p>
        <p className="my-3">
          {t(
            "Backed means confirmed with a valid task reference. It does not prove the entire flow is correct or that a goal was met.",
          )}
        </p>
        <p className="my-3">
          {t(
            "Verified facts use the verified_observation tier. The count excludes the task origin but includes separate records of the same test.",
          )}
        </p>
        <button type="button" className={styles.action} onClick={() => guide.current?.close()}>
          {t("Close")}
        </button>
      </dialog>
      {!snapshot ? (
        <p role="status">{t("Loading…")}</p>
      ) : (
        <>
          {!!snapshot.errors.length && (
            <div className={styles.notice} role="alert">
              {t("Unavailable data")} · {snapshot.errors.join(", ")}
            </div>
          )}
          {records?.partial && (
            <div className={styles.notice} role="alert">
              {t("Partial history. Counts include only the loaded records.")}
            </div>
          )}
          <div className={styles.metrics}>
            <Metric
              label={t("Goals met")}
              count={goalsMet}
              total={records?.goals.length}
              hint={t("Task deliverables")}
              tint={outstanding ? color("finding") : color("fact")}
              onClick={() => go("review", "goal")}
            />
            <Metric
              label={t("Stages backed")}
              count={stageCount}
              total={flow?.stages.length}
              hint={t("Confirmed with evidence")}
              tint={color("fact")}
              onClick={() => go("stages")}
            />
            <Metric
              label={t("Transitions backed")}
              count={edgeCount}
              total={flow?.edges.length}
              hint={t("Between recorded stages")}
              tint={color("annotation")}
              onClick={() => go("edges")}
            />
            <Metric
              label={t("Verified facts")}
              count={records?.verified.size ?? 0}
              total={records?.facts.length}
              hint={t("Excludes the task origin")}
              tint={color("activity")}
              onClick={() => go("review", "fact")}
            />
          </div>
          {records && records.review.length > 0 && (
            <button type="button" className={styles.notice} onClick={() => go("review")}>
              <CircleAlert size={16} />
              <strong>{message}</strong>
              {blocked.length > 0 && (
                <span>
                  {t("Blocked intents")} ·{" "}
                  {blocked
                    .slice(0, 3)
                    .map((x) => `#${x.id}`)
                    .join(", ")}
                  {blocked.length > 3 && ` +${blocked.length - 3}`}
                </span>
              )}
              {intents.length > blocked.length && (
                <span>
                  {t("Active intents")} · {intents.length - blocked.length}
                </span>
              )}
              {unverified > 0 && (
                <span>
                  {t("Facts below verified tier")} · {unverified}
                </span>
              )}
              <strong className="ml-auto">{t("Review")}</strong>
              <ArrowRight size={15} />
            </button>
          )}
          <nav className={styles.tabs}>
            {tabs.map(([v, name, Icon, n]) => (
              <button type="button" key={v} aria-pressed={view === v} onClick={() => go(v)}>
                <Icon size={15} />
                {name}
                <span>{n ?? "—"}</span>
              </button>
            ))}
          </nav>
          <div className={styles.body}>
            {view === "functions" && !topo && busy && <p role="status">{t("Loading…")}</p>}
            {view === "functions" && topo && (
              <Functions topo={topo} files={files} onCode={onCode} onReferences={onReferences} />
            )}
            {view === "review" && records && (
              <section>
                <ReviewList
                  records={records}
                  filter={filter}
                  change={(f) => go("review", f)}
                  chosen={current}
                  select={choose}
                />
              </section>
            )}
            {rows && flow && (
              <section>
                <EvidenceMap
                  key={view}
                  rows={rows}
                  edges={view === "edges"}
                  selected={row}
                  active={active}
                  onSelect={choose}
                  onRef={setRef}
                  flow={flow}
                />
              </section>
            )}
            {(row || current) && (
              <aside>
                {active && (
                  <>
                    <button type="button" className={styles.action} onClick={() => setRef("")}>
                      <ArrowLeft size={14} />
                      {t("Back to selection")}
                    </button>
                    <h3>{active}</h3>
                    <span className={styles.badge} data-warn={linkedFact ? linkedFact.review : !info?.valid}>
                      {refStatus}
                    </span>
                    <p>{linkedFact?.summary || info?.reason || info?.label}</p>
                    {flow &&
                      (["stages", "edges"] as const).map((m) => {
                        const used = flow[m].filter((r) => r.refs.includes(active));
                        return (
                          <div key={m}>
                            <div className={styles.label}>
                              {m === "stages" ? t("Stages") : t("Transitions")} · {used.length}
                            </div>
                            {used.map((x) => (
                              <button
                                type="button"
                                key={x.key}
                                className={styles.ref}
                                onClick={() => go(m, "review", x.key)}
                              >
                                {x.title}
                                <ArrowUpRight size={14} />
                              </button>
                            ))}
                          </div>
                        );
                      })}
                  </>
                )}
                {!active && row && (
                  <>
                    <div className={styles.label}>
                      {pretty(row.status)}{" "}
                      <span data-warn={!row.backed} className={styles.badge}>
                        {row.backed ? t("Backed") : t("Needs review")}
                      </span>
                    </div>
                    <h3>{row.title}</h3>
                    {row.artifact && <p className="font-mono">{files.get(row.artifact) || `#${row.artifact}`}</p>}
                    {row.description && <p>{row.description}</p>}
                    {records && (
                      <p>
                        {t("Verified facts cited directly")} ·{" "}
                        {row.refs.filter((k) => records.verified.has(k) && flow?.info.get(k)?.valid).length}
                      </p>
                    )}
                    <div className={styles.label}>
                      {t("Linked records")} · {row.refs.length}
                    </div>
                    {row.refs.map(selectedRef)}
                  </>
                )}
                {!active && current && (
                  <>
                    <div className={styles.label}>
                      {current.kind} #{current.id}
                      <span className={styles.badge} data-warn={current.review}>
                        {pretty(current.state)}
                      </span>
                    </div>
                    {current.tier && (
                      <p>
                        {pretty(current.fact_type)} · {pretty(current.tier)}
                      </p>
                    )}
                    <p className="whitespace-pre-wrap text-sm">{textOf(current)}</p>
                    {current.kind === "fact" && flow && (
                      <button type="button" className={styles.action} onClick={() => setRef(noteKey(current))}>
                        {t("Trace citations")} <ArrowRight size={14} />
                      </button>
                    )}
                  </>
                )}
              </aside>
            )}
          </div>
        </>
      )}
    </div>
  );
}
