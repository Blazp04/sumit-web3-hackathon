/** What the dashboard knows about the workspace, worked out from the audits and monitoring sessions. */
import { useApi, type Alert, type MonitorSession, type RunSummary, type Severity } from "./api";
import { SEVERITIES, between, modeLabel, plural, relTime } from "./format";
import { monitorPath } from "../protection/paths";

/** Acceptance criteria in the order the harness scores them, with a short column name. */
export const CRITERIA: [string, string][] = [
  ["compiles", "Build"],
  ["deploys", "Deploy"],
  ["functional_tests", "Tests"],
  ["security_regression_tests", "Regress"],
  ["invariants_and_fuzzing", "Fuzz"],
  ["no_open_findings", "Open"],
  ["tool_findings_triaged", "Triage"],
  ["independent_reaudit", "Reaudit"],
];

export const contractName = (r: RunSummary) => r.target.replace(/\.sol$/, "");

/** One state per criterion for a run: met, not met, or not scored. */
export function criteriaOf(r: RunSummary): (boolean | null)[] {
  return CRITERIA.map(([k]) => {
    const c = r.criteria?.find((x) => x.name === k);
    return c ? c.passed : null;
  });
}

export interface AuditPoint {
  id: string;
  name: string;
  fixed: number;
  open: number;
  /** Raised but neither fixed nor open: dismissed or not reproduced. */
  other: number;
  seconds: number;
  accepted: boolean;
  at: string | null;
}

export interface ActivityItem {
  key: string;
  t: number;
  kind: "live" | "pass" | "fail" | "error" | "monitor" | "alert";
  tone: "bad" | "ok" | "live" | null;
  /** A short code for log-style lists. */
  tag: string;
  title: string;
  sub: string;
  at: string | null;
  to: string;
}

export interface OverviewData {
  loading: boolean;
  error: string | null;
  all: RunSummary[];
  done: RunSummary[];
  live?: RunSummary;
  /** The latest finished audit of each contract: its current standing. */
  latest: RunSummary[];
  open: number;
  found: number;
  fixed: number;
  /** Contracts whose latest audit met every criterion. */
  cleared: number;
  /** Contracts that still have open findings. */
  exposed: string[];
  checks: number;
  checksPassed: number;
  /** Share of criteria met on current versions, 0 to 1. */
  score: number;
  /** Findings raised in the latest audits, by severity. */
  severity: Record<Severity, number>;
  /** Finished audits, oldest first. */
  history: AuditPoint[];
  lastSeconds: number | null;
  medianSeconds: number | null;
  /** Finding classes, most common first. */
  classes: [string, number][];
  session?: MonitorSession;
  activity: ActivityItem[];
}

export function useOverview(): OverviewData {
  const runs = useApi<RunSummary[]>("/api/runs", 4000);
  const sessions = useApi<MonitorSession[]>("/api/monitor/sessions", 6000);
  const session = sessions.data?.[0];
  const detail = useApi<{ alerts: Alert[] }>(session ? `/api/monitor/sessions/${session.id}` : null);

  const all = runs.data ?? [];
  const done = all.filter((r) => r.status === "finished");
  const live = all.find((r) => r.status === "running");

  const seen = new Map<string, RunSummary>();
  for (const r of done) if (!seen.has(r.target)) seen.set(r.target, r);
  const latest = [...seen.values()];

  const sum = (f: (r: RunSummary) => number) => latest.reduce((n, r) => n + f(r), 0);
  const checks = sum((r) => r.criteria_total);
  const checksPassed = sum((r) => r.criteria_passed);

  const severity = Object.fromEntries(SEVERITIES.map((s) => [s, sum((r) => r.findings?.[s] ?? 0)])) as Record<Severity, number>;

  const history: AuditPoint[] = [...done].reverse().map((r) => ({
    id: r.run_id,
    name: contractName(r),
    fixed: r.findings_resolved,
    open: r.findings_open,
    other: Math.max(0, r.findings_total - r.findings_resolved - r.findings_open),
    seconds: between(r.started_at, r.finished_at) ?? 0,
    accepted: !!r.accepted,
    at: r.finished_at,
  }));
  const sorted = history.map((h) => h.seconds).sort((a, b) => a - b);

  const classes = new Map<string, number>();
  for (const r of latest) for (const [k, n] of Object.entries(r.categories ?? {})) classes.set(k, (classes.get(k) ?? 0) + n);

  return {
    loading: !runs.data,
    error: runs.error && !runs.data ? runs.error : null,
    all,
    done,
    live,
    latest,
    open: sum((r) => r.findings_open),
    found: sum((r) => r.findings_total),
    fixed: sum((r) => r.findings_resolved),
    cleared: latest.filter((r) => r.accepted).length,
    exposed: latest.filter((r) => r.findings_open > 0).map(contractName),
    checks,
    checksPassed,
    score: checks ? checksPassed / checks : 0,
    severity,
    history,
    lastSeconds: history.length ? history[history.length - 1].seconds : null,
    medianSeconds: sorted.length ? sorted[Math.floor(sorted.length / 2)] : null,
    classes: [...classes.entries()].sort((a, b) => b[1] - a[1]),
    session,
    activity: buildActivity(all, session, detail.data?.alerts ?? []),
  };
}

function buildActivity(runs: RunSummary[], session: MonitorSession | undefined, alerts: Alert[]): ActivityItem[] {
  const items: ActivityItem[] = [];
  for (const r of runs) {
    const at = r.finished_at ?? r.started_at;
    const t = Date.parse(at ?? "") || 0;
    const name = contractName(r);
    const to = `/audits/${r.run_id}`;
    const score = `${r.criteria_passed}/${r.criteria_total} criteria`;
    if (r.status === "running") items.push({ key: r.run_id, t: Date.now(), kind: "live", tone: "live", tag: "RUN", title: `${name} is under attack`, sub: `${modeLabel[r.mode]} · started ${relTime(r.started_at)}`, at: r.started_at, to });
    else if (r.status === "failed") items.push({ key: r.run_id, t, kind: "error", tone: "bad", tag: "ERR", title: `Audit of ${name} did not finish`, sub: modeLabel[r.mode], at, to });
    else if (r.accepted) items.push({ key: r.run_id, t, kind: "pass", tone: "ok", tag: "PASS", title: `${name} met its criteria`, sub: `${score}${r.findings_resolved ? ` · ${plural(r.findings_resolved, "finding")} fixed` : ""}`, at, to });
    else items.push({ key: r.run_id, t, kind: "fail", tone: "bad", tag: "FAIL", title: `${name} did not meet its criteria`, sub: `${score}${r.findings_open ? ` · ${plural(r.findings_open, "finding")} open` : ""}`, at, to });
  }
  if (session) {
    const at = session.finished_at ?? session.started_at;
    const t = Date.parse(at ?? "") || 0;
    const to = monitorPath(session.id);
    items.push({ key: session.id, t: t + 1, kind: "monitor", tone: null, tag: "MON", title: `${session.title} ${session.status === "running" ? "is running" : "finished"}`, sub: `${plural(session.alerts_total, "alert")}, ${session.alerts.critical} critical`, at, to });
    for (const a of alerts.filter((x) => x.severity === "critical").slice(-3))
      items.push({ key: a.id, t: Date.parse(a.created_at) || t, kind: "alert", tone: "bad", tag: "ALERT", title: a.title, sub: `${session.contracts[0]?.name || "Watched contract"} · block ${a.block_number ?? "?"} · risk ${a.risk_score}`, at: a.created_at, to });
  }
  return items.sort((a, b) => b.t - a.t);
}
