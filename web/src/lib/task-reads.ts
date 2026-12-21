// Only JSON GETs with the standard session headers participate. The exact
// URL preserves task, filters, pagination, preview, SVG and detail variants.
type Group = "inventory" | "coverage" | "flow" | "report" | "intel";
type Flight = { result: Promise<unknown>; stale: boolean };
type Snapshot = { json: string; expires: number };

const flights = new Map<string, Flight>();
const snapshots = new Map<string, Snapshot>();
const listeners = new Set<(task: string, groups: readonly Group[]) => void>();
const metadataTTL = 4_000;
const maxEntries = 64;
let session: string | null = null;
let epoch = 0;

const resources = new Map<string, Group>([
  ["artifacts", "inventory"],
  ["topology", "inventory"],
  ["annotations", "inventory"],
  ["flow", "flow"],
  ["report-flow", "flow"],
  ["dossier", "report"],
  ["client-report", "report"],
  ["pocs", "report"],
  ["c2-commands", "report"],
  ["intel", "intel"],
  ["ti-lookup", "intel"],
  ["ti-lookups", "intel"],
  ["sources", "intel"],
  ["claims", "intel"],
  ["iocs", "intel"],
]);

function groupOf(path: string): Group | undefined {
  if (/^\/tasks\/[^/]+\/brain\/handoff\?view=coverage(?:&|$)/.test(path)) return "coverage";
  const resource = /^\/tasks\/[^/]+\/re\/([^/?]+)/.exec(path)?.[1];
  return resource ? resources.get(resource) : undefined;
}

export function clearTaskReads() {
  epoch++;
  session = null;
  snapshots.clear();
  flights.clear();
}

export function onTaskWrite(listener: (task: string, groups: readonly Group[]) => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function expireTaskMetadata(taskId: string) {
  const prefix = `/tasks/${encodeURIComponent(taskId)}/`;
  for (const key of snapshots.keys()) if (key.startsWith(prefix)) snapshots.delete(key);
}

// The dossier includes several domains. A write only expires the affected
// group and its dependents. In particular, never replace an editor draft.
export function taskWritten(path: string, body?: BodyInit | null) {
  // Preview and save share the same POST route. A preview does not change the dossier.
  if (path.endsWith("/re/client-report/draft") && typeof body === "string") {
    try {
      if (JSON.parse(body)?.save === false) return;
    } catch {
      // Unknown request shape: conservatively invalidate on success.
    }
  }
  if (path.startsWith("/task-archives/") || path === "/tasks/archive/batch") {
    // Batch responses contain archive IDs, not necessarily task IDs.
    snapshots.clear();
    for (const flight of flights.values()) flight.stale = true;
    flights.clear();
    return;
  }
  const task = /^\/tasks\/([^/?]+)(?:[/?]|$)/.exec(path)?.[1];
  if (!task || /\/citations\/(?:validate|render)(?:\?|$)/.test(path)) return;
  const group = groupOf(path);
  let groups: Group[];
  if (group === "intel") groups = ["intel", "report"];
  else if (group === "report") groups = ["report"];
  else if (group === "flow") groups = ["flow", "coverage", "report"];
  else if (group === "inventory") groups = ["inventory", "flow", "coverage", "report"];
  else if (path.startsWith(`/tasks/${task}/goals`)) groups = ["coverage"];
  else if (path.split("?")[0] === `/tasks/${task}` || path === `/tasks/${task}/archive`)
    groups = ["inventory", "coverage", "flow", "report", "intel"];
  else return;
  const affected = (key: string) => {
    const kind = groupOf(key);
    return key.startsWith(`/tasks/${task}/`) && kind && groups.includes(kind);
  };
  for (const key of snapshots.keys()) if (affected(key)) snapshots.delete(key);
  for (const [key, flight] of flights) {
    if (!affected(key)) continue;
    flight.stale = true;
    flights.delete(key);
  }
  for (const listener of listeners) listener(task, groups);
}

export async function taskRead<T>(
  path: string,
  account: () => string | null,
  read: () => Promise<T>,
  isCurrent?: () => boolean,
): Promise<T> {
  if (!groupOf(path)) return read();
  const token = account();
  if (token !== session) {
    clearTaskReads();
    session = token;
  }
  if (!token) return read();
  const generation = epoch;
  const checkConsumer = () => {
    if (isCurrent && !isCurrent()) throw new Error("View changed");
    if (generation !== epoch || token !== account()) throw new Error("Session changed");
  };
  const now = Date.now();
  for (const [key, entry] of snapshots) if (entry.expires <= now) snapshots.delete(key);
  const cached = snapshots.get(path);
  if (cached) return JSON.parse(cached.json) as T;
  // Share only the HTTP read. Each consumer decides independently whether a
  // stale response still needs a retry (e.g. Coverage may have been hidden).
  const running = flights.get(path);
  const flight = running ?? { result: read(), stale: false };
  if (!running) flights.set(path, flight);
  let value: T;
  try {
    value = (await flight.result) as T;
  } catch (error) {
    checkConsumer();
    if (flight.stale) return taskRead(path, account, read, isCurrent);
    throw error;
  } finally {
    if (flights.get(path) === flight) flights.delete(path);
  }

  checkConsumer();
  if (flight.stale) return taskRead(path, account, read, isCurrent);
  if (running) return structuredClone(value);
  if (value != null && /\/re\/(artifacts|intel\/summary|topology\?view=stats)$/.test(path)) {
    const json = JSON.stringify(value);
    if (json.length <= 65536) {
      const oldest = snapshots.keys().next();
      if (snapshots.size >= maxEntries && !oldest.done) snapshots.delete(oldest.value);
      snapshots.set(path, { json, expires: Date.now() + metadataTTL });
    }
  }
  return value;
}
