import type { REFlowGraph, REFlowProvenanceSummary } from "./types";

interface Item {
  id: number;
  state: string;
  text?: string;
  summary?: string;
  fact_type?: string;
  tier?: string;
}

export interface CoverageHandoff {
  task_id: number | string;
  generated_at?: string;
  status: string;
  origin_fact_id?: number;
  artifacts?: { id: number; filename: string }[];
  goals?: Item[];
  open_intents?: Item[];
  inactive_intents?: Item[];
  done_intents?: Item[];
  facts?: Item[];
  pagination?: { goals_truncated?: boolean; intents_truncated?: boolean; facts_truncated?: boolean };
}

export type ReviewRecord = Item & { kind: "goal" | "intent" | "fact"; review: boolean };
export type EvidenceRow = {
  key: string;
  title: string;
  description?: string;
  status: string;
  refs: string[];
  backed: boolean;
  artifact?: number;
};

export function coverageRecords(h: CoverageHandoff) {
  // Active and pinned records can also occur in the history window.
  function group(kind: ReviewRecord["kind"], items: Item[]): ReviewRecord[] {
    return Array.from(new Map(items.map((i) => [i.id, i])).values(), (i) => ({
      ...i,
      kind,
      review: {
        fact: i.tier !== "verified_observation",
        goal: i.state !== "met",
        intent: ["open", "running", "blocked"].includes(i.state),
      }[kind],
    }));
  }
  const goals = group("goal", h.goals ?? []);
  const intents = group("intent", [
    ...(h.open_intents ?? []),
    ...(h.inactive_intents ?? []),
    ...(h.done_intents ?? []),
  ]);
  const facts = group(
    "fact",
    (h.facts ?? []).filter((f) => f.id !== h.origin_fact_id && f.fact_type !== "origin"),
  );
  const p = h.pagination;
  return {
    goals,
    intents,
    facts,
    review: [...goals, ...intents, ...facts].filter((r) => r.review),
    verified: new Set(facts.filter((f) => !f.review).map((f) => `fact:${f.id}`)),
    partial: [p?.goals_truncated, p?.intents_truncated, p?.facts_truncated].some(Boolean),
  };
}

export function coverageFlow(flow?: REFlowGraph | null, provenance?: REFlowProvenanceSummary) {
  const info = new Map(Object.entries(provenance?.resolved_refs ?? {}));
  const titles = new Map((flow?.stages ?? []).map((s) => [s.id, s.title]));
  function row(
    key: string,
    title: string,
    item: { status?: string; evidence_refs?: string[] },
    description?: string,
    artifact?: number,
  ): EvidenceRow {
    const refs = [...new Set((item.evidence_refs ?? []).map((r) => r.trim()).filter(Boolean))];
    const status = item.status?.trim().toLowerCase() || "unknown";
    return {
      key,
      title,
      status,
      description,
      artifact,
      refs,
      backed: status === "confirmed" && refs.some((k) => info.get(k)?.valid),
    };
  }
  const stages = (flow?.stages ?? []).map((s) => row(s.id, s.title, s, s.action || s.phase, s.artifact_id));
  const edges = (flow?.edges ?? []).map((e, i) =>
    row(JSON.stringify([e.from, e.to, i]), `${titles.get(e.from) || e.from} → ${titles.get(e.to) || e.to}`, e, e.label),
  );
  return { stages, edges, info };
}

export function evidenceColumns(rows: EvidenceRow[]) {
  const groups = new Map<string, string[]>();
  for (const ref of new Set(rows.flatMap((r) => r.refs))) {
    const kind = ref.split(":")[0];
    if (!groups.has(kind)) groups.set(kind, []);
    groups.get(kind)?.push(ref);
  }
  const order = ["fact", "annotation", "activity", "finding"];
  const rank = (k: string) => (order.includes(k) ? order.indexOf(k) : order.length);
  return Array.from(groups, ([kind, refs]) => ({
    kind,
    refs: refs.sort((a, b) => a.localeCompare(b, "en", { numeric: true })),
  })).sort((a, b) => rank(a.kind) - rank(b.kind));
}
