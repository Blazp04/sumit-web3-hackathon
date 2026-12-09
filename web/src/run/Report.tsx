/**
 * The Report tab of a finished audit. On top, every tool run placed on the clock, one lane per
 * tool, so it is plain what ran, for how long, on which version, and what it came to. Below,
 * what the tools flagged, the risks that remain, and the limits of the result.
 */
import { ChevronDown, Download } from "lucide-react";
import { motion } from "motion/react";
import { useMemo, useState, type ReactNode } from "react";
import { cx } from "../components/ui";
import type { AuditReport, IterationRecord, RunDetail, ToolFinding } from "../lib/api";
import { duration, plural } from "../lib/format";
import { TOOL_KEYS, TOOL_META, shortSummary, type RunState, type ToolKey } from "../lib/run";
import { ActorMark } from "./parts";

/* ------------------------------------------------------------------ model */
type Tone = "ok" | "warn" | "bad" | "info";

/** One tool invocation placed on the clock. */
interface Span {
  label: string;
  start: number;
  end: number;
  text: string;
  tone: Tone;
}

interface Lane {
  key: ToolKey;
  spans: Span[];
  seconds: number;
  /** What the tool came to on the latest version it ran on. */
  result: { text: string; tone: Tone } | null;
}

interface Model {
  lanes: Lane[];
  ran: number;
  toolSeconds: number;
  t0: number;
  t1: number;
  /** Where each version after the first begins. */
  later: { n: number; at: number }[];
  triage: ToolFinding[];
  untriaged: number;
  coverage?: string;
}

const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
const tidy = (summary: string) =>
  summary.replace(/^(slither|mythril|echidna|medusa):\s*/i, "").replace(/(\d+) issue\(s\)/, (_m, n) => plural(Number(n), "issue")).replace(/Informational/g, "Info");
const laneOf = (tool: string): ToolKey | null => (tool.startsWith("forge") ? "forge" : (TOOL_KEYS as string[]).includes(tool) ? (tool as ToolKey) : null);
const seconds = (iso: string | null | undefined) => (iso ? Date.parse(iso) / 1000 : NaN);

/** The result a lane shows: the tool's last run on the latest version it ran on. */
function laneResult(key: ToolKey, versions: IterationRecord[]): Lane["result"] {
  const tool = key === "forge" ? "forge-test" : key;
  const it = [...versions].reverse().find((v) => v.tool_runs.some((t) => t.tool === tool));
  if (!it) return null;
  // The agents re-run single tests many times; the version's own test list is the result that counts.
  if (key === "forge" && it.test_outcomes.length) {
    const passed = it.test_outcomes.filter((o) => o.passed).length, total = it.test_outcomes.length;
    return { text: `${passed}/${total} passed`, tone: passed === total ? "ok" : "bad" };
  }
  const last = it.tool_runs.filter((t) => t.tool === tool).pop()!;
  if (!last.available) return { text: "Not installed", tone: "info" };
  const s = shortSummary(tool, last.summary);
  return { text: s.short.charAt(0).toUpperCase() + s.short.slice(1), tone: !last.ok ? "bad" : s.tone === "say" ? "info" : s.tone };
}

function buildModel(view: RunState, detail: RunDetail): Model {
  const report = detail.report!;
  const versions = report.iterations;
  const runs = versions.flatMap((it) => it.tool_runs);
  const lanes = TOOL_KEYS.map((key): Lane => {
    // A tool run is stamped when it ends, so it began `duration_s` before its timestamp.
    const spans = runs.flatMap((t): Span[] => {
      const end = seconds(t.started_at);
      if (laneOf(t.tool) !== key || !isFinite(end)) return [];
      const s = shortSummary(t.tool, t.summary);
      // A test run that did not fully pass counts as a failure here, like a broken fuzzing property.
      const tone: Tone = !t.ok || (t.tool === "forge-test" && s.tone === "warn") ? "bad" : s.tone === "say" ? "info" : s.tone;
      const label = t.tool === "forge-build" ? "Foundry build" : t.tool === "forge-test" ? "Foundry tests" : TOOL_META[key].name;
      return [{ label, start: end - t.duration_s, end, text: tidy(t.summary), tone }];
    });
    return { key, spans, seconds: sum(spans.map((s) => s.end - s.start)), result: laneResult(key, versions) };
  });
  const all = lanes.flatMap((l) => l.spans);
  const t0 = Math.min(seconds(report.started_at), ...all.map((s) => s.start));
  const finished = seconds(report.finished_at);
  const triage = detail.tool_findings.filter((t) => ["Critical", "High", "Medium"].includes(t.severity));
  const audits = view.reports.filter((x) => x.agent === "auditor");
  return {
    lanes, t0, triage,
    t1: Math.max(isFinite(finished) ? finished : t0 + 1, ...all.map((s) => s.end)),
    ran: lanes.filter((l) => l.spans.length).length,
    toolSeconds: sum(runs.map((t) => t.duration_s)),
    later: versions.slice(1).map((it) => ({ n: it.iteration, at: seconds(it.started_at) })).filter((v) => isFinite(v.at)),
    untriaged: triage.filter((t) => !t.triage).length,
    coverage: audits[audits.length - 1]?.coverage,
  };
}

/* ------------------------------------------------------------------ pieces */
const TITLE = "font-display font-bold tracking-[-0.03em]";
const TILE = "rounded-(--radius-card) bg-surface";
const toneText: Record<Tone, string> = { ok: "text-ok", warn: "text-warn", bad: "text-bad", info: "text-ink-2" };
const toneFill: Record<Tone, string> = { ok: "bg-ink", info: "bg-ink", warn: "bg-sev-medium", bad: "bg-bad" };
const LEGEND = [["bg-ink", "Clean"], ["bg-sev-medium", "Flagged something"], ["bg-bad", "Failed"]] as const;
const TOOL_SEV: Record<string, string> = {
  Critical: "var(--color-sev-critical)", High: "var(--color-sev-high)", Medium: "var(--color-sev-medium)", Low: "var(--color-sev-low)", Informational: "var(--color-sev-info)",
};
const COLS = "grid grid-cols-[148px_minmax(0,1fr)_210px] gap-4";

function Micro({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("label-micro", className)}>{children}</div>;
}

function triageLabel(t: ToolFinding): { text: string; open: boolean } {
  if (t.triage === "true_positive") return { text: t.linked_finding ? `Real · ${t.linked_finding}` : "Real", open: false };
  if (t.triage === "false_positive") return { text: "False positive", open: false };
  return { text: "Not triaged", open: true };
}

function TriageList({ items }: { items: ToolFinding[] }) {
  return (
    <ul className="divide-y divide-line">
      {items.map((t) => {
        const s = triageLabel(t);
        const tool = TOOL_META[t.tool as ToolKey]?.name ?? t.tool;
        return (
          <li key={t.id} className="flex items-center gap-2.5 py-[7px] text-[12.5px]" title={t.justification ?? undefined}>
            <span className="size-1.5 shrink-0 rounded-[2px]" style={{ background: TOOL_SEV[t.severity] }} />
            <span className="w-[46px] shrink-0 font-mono text-[11.5px] text-muted">{t.id}</span>
            <span className="min-w-0 flex-1 truncate font-medium" title={`${tool} · ${t.title}`}>{t.title}</span>
            <span className={cx("shrink-0 text-[12px] font-medium", s.open ? "text-warn" : "text-muted")}>{s.text}</span>
          </li>
        );
      })}
    </ul>
  );
}

/** Every tool result of the run, split by the severity the tool gave it. */
function SeverityBar({ items }: { items: ToolFinding[] }) {
  const parts = Object.keys(TOOL_SEV).map((sev) => ({ sev, n: items.filter((t) => t.severity === sev).length })).filter((p) => p.n);
  if (!parts.length) return null;
  return (
    <div>
      <div className="flex h-2 w-full gap-[2px]">
        {parts.map((p) => <div key={p.sev} className="rounded-full" style={{ flexGrow: p.n, flexBasis: 0, background: TOOL_SEV[p.sev] }} title={`${p.n} ${p.sev}`} />)}
      </div>
      <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[11.5px] text-muted">
        {parts.map((p) => (
          <span key={p.sev} className="inline-flex items-center gap-1.5">
            <span className="size-1.5 rounded-[2px]" style={{ background: TOOL_SEV[p.sev] }} />
            <span className="font-mono text-ink-2 tabular-nums">{p.n}</span> {p.sev === "Informational" ? "Info" : p.sev}
          </span>
        ))}
      </div>
    </div>
  );
}

/**
 * The audit's standing limitations: one line each until the reader opens them from the heading,
 * so the tab fits a screen and the full sentences stay one click away.
 */
function Limits({ items }: { items: string[] }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button onClick={() => setOpen((v) => !v)} aria-expanded={open} className="group mb-2 flex w-full items-center justify-between gap-3 text-left">
        <Micro>Limitations · {items.length}</Micro>
        <span className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-ink group-hover:text-muted">
          {open ? "Show less" : "Read in full"}
          <ChevronDown size={13} className={cx("transition-transform", open && "rotate-180")} />
        </span>
      </button>
      <ol className={open ? "space-y-2" : "space-y-1"}>
        {items.map((x, i) => (
          <li key={i} className="flex gap-2.5 text-[12.5px] leading-snug text-ink-2" title={open ? undefined : x}>
            <span className="shrink-0 pt-px font-mono text-[10.5px] text-faint">{String(i + 1).padStart(2, "0")}</span>
            <span className={cx("min-w-0", !open && "truncate")}>{x}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

/** What the audit agent says it covered. Two lines until opened. */
function Coverage({ text }: { text?: string }) {
  const [open, setOpen] = useState(false);
  if (!text) return null;
  return (
    <div className="mt-3.5">
      <Micro className="mb-1.5">Coverage notes from the audit agent</Micro>
      <button onClick={() => setOpen((v) => !v)} aria-expanded={open} title={open ? undefined : "Show the full note"} className="block text-left">
        <span className={cx("text-[12.5px] leading-snug text-ink-2", open ? "block" : "line-clamp-2")}>{text}</span>
      </button>
    </div>
  );
}

const FORMATS = [
  { fmt: "html", label: "HTML" },
  { fmt: "md", label: "Markdown" },
  { fmt: "json", label: "JSON" },
] as const;

function Exports({ report }: { report: AuditReport }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      {FORMATS.map(({ fmt, label }) => (
        <a
          key={fmt} href={`/api/runs/${report.run_id}/report.${fmt}`} target={fmt === "html" ? "_blank" : undefined} rel="noreferrer"
          className="inline-flex h-8 items-center gap-1.5 rounded-[8px] border border-line-strong bg-surface px-3 text-[12.5px] font-semibold whitespace-nowrap text-ink transition-colors hover:border-ink"
        >
          {label}
          <Download size={13} />
        </a>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ timeline */
function Timeline({ m }: { m: Model }) {
  const total = Math.max(1, m.t1 - m.t0);
  const pct = (t: number) => ((t - m.t0) / total) * 100;
  const step = [10, 15, 30, 60, 120, 300, 600, 1800].find((s) => total / s <= 7) ?? 3600;
  const ticks = Array.from({ length: Math.floor(total / step) + 1 }, (_, i) => i * step);
  const slowest = [...m.lanes].sort((a, b) => b.seconds - a.seconds)[0];
  const share = m.toolSeconds > 0 ? Math.round((slowest.seconds / m.toolSeconds) * 100) : 0;
  const clockLabel = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  return (
    <section className={cx(TILE, "px-5 pt-4 pb-3")}>
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
        <div className="flex items-end gap-3.5">
          <span className="figure text-[42px]">{share}<span className="text-[21px]">%</span></span>
          <div className="pb-0.5">
            <div className={cx(TITLE, "text-[17px] leading-5")}>of tool time went to {TOOL_META[slowest.key].name}</div>
            <div className="text-[12.5px] text-muted">{duration(slowest.seconds)} of {duration(m.toolSeconds)}, {m.ran} of {m.lanes.length} tools ran</div>
          </div>
        </div>
        <div className="flex items-center gap-4 pb-1 text-[11.5px] text-muted">
          {LEGEND.map(([fill, label]) => (
            <span key={label} className="inline-flex items-center gap-1.5"><span className={cx("h-2 w-3.5 rounded-[3px]", fill)} />{label}</span>
          ))}
        </div>
      </div>

      <div className="relative mt-3">
        <div className="pointer-events-none absolute inset-y-0 right-[226px] left-[164px] z-10">
          {m.later.map((v) => (
            <div key={v.n} className="absolute inset-y-0 border-l border-dashed border-ink/40" style={{ left: `${pct(v.at)}%` }}>
              <span className="absolute -top-0.5 left-1.5 rounded-[5px] bg-ink px-1.5 font-mono text-[10px] leading-4 text-on-ink">v{v.n}</span>
            </div>
          ))}
        </div>
        {m.lanes.map((l, li) => (
          <div key={l.key} className={cx(COLS, "h-[30px] items-center")}>
            <div className={cx("flex min-w-0 items-center gap-2.5", !l.spans.length && "opacity-45")}>
              <ActorMark actor={l.key} size={22} />
              <span className="truncate text-[13px] font-semibold">{TOOL_META[l.key].name}</span>
            </div>
            <div className={cx("relative h-[16px] rounded-[5px]", l.spans.length ? "bg-sunken" : "border border-dashed border-line-strong")}>
              {l.spans.map((s, i) => (
                <motion.div
                  key={i} title={`${s.label} · ${s.text} · ${duration(s.end - s.start)}`}
                  className={cx("absolute inset-y-0 min-w-[3px] origin-left rounded-[4px]", toneFill[s.tone])}
                  style={{ left: `${pct(s.start)}%`, width: `${pct(s.end) - pct(s.start)}%` }}
                  initial={{ scaleX: 0 }} animate={{ scaleX: 1 }} transition={{ duration: 0.5, delay: 0.06 * li, ease: "easeOut" }}
                />
              ))}
            </div>
            <div className="flex min-w-0 items-baseline justify-between gap-3">
              <span className={cx("truncate text-[12.5px] font-medium", l.result ? toneText[l.result.tone] : "text-faint")}>{l.result?.text ?? "Did not run"}</span>
              <span className="shrink-0 font-mono text-[11.5px] text-muted tabular-nums">{l.spans.length ? duration(l.seconds) : ""}</span>
            </div>
          </div>
        ))}
        <div className={cx(COLS, "h-5")}>
          <span />
          <div className="relative border-t border-line">
            {ticks.map((t) => (
              <span key={t} className="absolute top-1 font-mono text-[10px] text-faint tabular-nums" style={{ left: `${pct(m.t0 + t)}%`, transform: t === 0 ? undefined : "translateX(-50%)" }}>{clockLabel(t)}</span>
            ))}
          </div>
          <span />
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ tab */
export function ReportTab({ view, detail }: { view: RunState; detail: RunDetail }) {
  const m = useMemo(() => buildModel(view, detail), [view.reports, detail]);
  const r = detail.report!;
  return (
    <motion.div className="flex flex-col gap-3.5" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.22 }}>
      <Timeline m={m} />

      <section className={TILE}>
        <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1.2fr)_minmax(0,1.3fr)] lg:divide-x lg:divide-line">
          <div className="px-5 py-3.5">
            <Micro className="mb-1.5">Flagged by tools{m.triage.length > 0 && ` · ${m.untriaged} not triaged`}</Micro>
            {m.triage.length > 0 ? <TriageList items={m.triage} /> : <p className="mb-2.5 text-[12.5px] text-muted">No high or medium tool result is waiting.</p>}
            <div className="mt-2.5"><SeverityBar items={detail.tool_findings} /></div>
          </div>
          <div className="px-5 py-3.5">
            <Micro className="mb-2">Residual risks · {r.residual_risks.length}</Micro>
            {r.residual_risks.length === 0 && <p className="text-[12.5px] text-muted">None recorded beyond the limitations.</p>}
            <ul className="space-y-1.5">
              {r.residual_risks.map((x, i) => (
                <li key={i} className="flex gap-2.5 text-[13px] leading-snug">
                  <span className="mt-[6px] size-1.5 shrink-0 rounded-full bg-sev-medium" />
                  {x}
                </li>
              ))}
            </ul>
          </div>
          <div className="px-5 py-3.5">
            <Limits items={r.limitations} />
            <Coverage text={m.coverage} />
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2.5 border-t border-line px-5 py-2.5">
          <p className="min-w-0 flex-1 basis-[320px] text-[12.5px] leading-snug text-muted">
            <span className="font-semibold text-ink">BreachZero never certifies a contract as secure.</span> A met verdict means the defined checks passed, within these limits.
          </p>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="font-mono text-[10.5px] text-faint">{plural(r.iterations.length, "version")} · run {r.run_id}</span>
            <Exports report={r} />
          </div>
        </div>
      </section>
    </motion.div>
  );
}
