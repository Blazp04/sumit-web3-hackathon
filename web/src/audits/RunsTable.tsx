/**
 * The audits list. Every audit is its own white strip on the page, opened by a solid block
 * with its score: lime when every acceptance criterion is met, black when not, red when the
 * audit did not finish. Red elsewhere means findings that are still open.
 */
import { Link } from "react-router-dom";
import { Cells } from "../components/Charts";
import { cx } from "../components/ui";
import type { RunSummary, Severity } from "../lib/api";
import { between, criterionLabel, duration, exactTime, modeLabel, relTime, sevLabel } from "../lib/format";

type State = "running" | "failed" | "met" | "unmet";

const stateOf = (r: RunSummary): State => (r.status === "running" ? "running" : r.status === "failed" ? "failed" : r.accepted ? "met" : "unmet");

function took(r: RunSummary): string {
  const s = between(r.started_at, r.finished_at);
  return s == null ? "–" : duration(s);
}

/** "3 high · 1 medium" */
function severityLine(counts: Record<Severity, number>): string {
  return (Object.keys(sevLabel) as Severity[]).filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${sevLabel[s].toLowerCase()}`).join(" · ");
}

/** One cell per acceptance criterion, in the order the harness checks them. Left blank until the audit is scored. */
function CriteriaCells({ r }: { r: RunSummary }) {
  const scored = r.status === "finished" && r.criteria?.length > 0;
  const items = scored ? r.criteria.map((c) => c.passed) : Array.from({ length: r.criteria_total || 8 }, () => null);
  const titles = scored ? r.criteria.map((c) => `${criterionLabel[c.name] ?? c.name}: ${c.passed ? "met" : "not met"}`) : undefined;
  return <Cells items={items} titles={titles} height={10} gap={2} radius={3} ok="var(--color-ink)" bad="var(--color-bad)" track="var(--color-line)" />;
}

function LiveBars() {
  return (
    <span className="flex h-4 items-end gap-[3px]" aria-hidden>
      {[0, 0.2, 0.4].map((d) => <span key={d} className="h-full w-[3px] origin-bottom animate-bars rounded-full bg-brand" style={{ animationDelay: `${d}s` }} />)}
    </span>
  );
}

/*
  A grid with subgrid rows rather than a <table>: each row is one element, so it can have its own
  rounded background and hover shadow, and the columns still line up across rows.
  Columns: score · contract · [criteria, md] · findings · [mode, xl] · [duration, lg] · started
*/
const COLS = "grid-cols-[64px_minmax(0,1.5fr)_minmax(max-content,1fr)_auto] md:grid-cols-[64px_minmax(0,1.5fr)_auto_minmax(max-content,1fr)_auto] lg:grid-cols-[64px_minmax(0,1.5fr)_auto_minmax(max-content,1fr)_auto_auto] xl:grid-cols-[64px_minmax(0,1.5fr)_auto_minmax(max-content,1fr)_minmax(max-content,1fr)_auto_auto]";
const ROW = "col-span-full grid grid-cols-subgrid items-center";

export function RunsTable({ runs }: { runs: RunSummary[] }) {
  return (
    <div className={cx("grid gap-x-6 gap-y-1.5 text-[13.5px]", COLS)}>
      <div className={cx(ROW, "label-micro h-7")}>
        <span />
        <span>Contract</span>
        <span className="hidden md:block">Criteria</span>
        <span>Findings</span>
        <span className="hidden xl:block">Mode</span>
        <span className="hidden text-right lg:block">Duration</span>
        <span className="pr-6 text-right">Started</span>
      </div>
      {runs.map((r) => {
        const s = stateOf(r);
        return (
          <Link key={r.run_id} to={`/audits/${r.run_id}`} className={cx(ROW, "h-[56px] overflow-hidden rounded-[14px] bg-surface transition-shadow duration-200 hover:shadow-lift")}>
            <span
              className={cx(
                "flex h-full items-center justify-center font-display text-[19px] font-bold tracking-[-0.04em] tabular-nums",
                s === "met" ? "bg-brand text-on-brand" : s === "failed" ? "bg-bad text-on-status" : "bg-ink text-on-ink",
              )}
              title={s === "met" || s === "unmet" ? `${r.criteria_passed} of ${r.criteria_total} acceptance criteria met` : undefined}
            >
              {s === "running" ? <LiveBars /> : s === "failed" ? "–" : <>{r.criteria_passed}<span className="text-[13px] tracking-normal">/{r.criteria_total}</span></>}
            </span>
            <span className="truncate font-semibold" title={r.target}>{r.target}</span>
            <span className="hidden w-[86px] md:block"><CriteriaCells r={r} /></span>
            <span className="flex items-center whitespace-nowrap">
              {s === "running" ? <span className="text-muted">Under attack</span> : s === "failed" ? <span className="text-bad">Did not finish</span> : r.findings_total > 0 ? (
                <>
                  <span className="font-semibold tabular-nums">{r.findings_total}</span>
                  <span className="ml-2 hidden text-muted xl:inline">{severityLine(r.findings)}</span>
                  {r.findings_open > 0 && (
                    <span className="ml-3 inline-flex h-[22px] items-center rounded-[6px] bg-bad px-1.5 font-mono text-[12px] font-semibold text-on-status tabular-nums">{r.findings_open} open</span>
                  )}
                </>
              ) : <span className="text-faint">None</span>}
            </span>
            <span className="hidden whitespace-nowrap text-muted xl:block">{modeLabel[r.mode]}</span>
            <span className="hidden text-right font-mono text-[12.5px] whitespace-nowrap text-muted tabular-nums lg:block">{took(r)}</span>
            <span className="pr-6 text-right whitespace-nowrap text-muted" title={exactTime(r.started_at)}>{relTime(r.started_at)}</span>
          </Link>
        );
      })}
    </div>
  );
}
