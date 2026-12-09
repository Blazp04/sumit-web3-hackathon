/**
 * The dashboard. The headline says where things stand; the tiles underneath back it up.
 */
import { ArrowUpRight } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Cells, Ring, SplitBar } from "../components/Charts";
import { Empty, ErrorNote, Skeleton, cx } from "../components/ui";
import { duration, modeLabel, plural, relTime, titleCase } from "../lib/format";
import { contractName, criteriaOf, useOverview, type ActivityItem } from "../lib/overview";

const DISPLAY = "font-display font-bold tracking-[-0.04em]";

export default function Overview() {
  const d = useOverview();
  if (d.error) return <ErrorNote>The API is not reachable ({d.error}). Start it with `breachzero serve`.</ErrorNote>;

  const ticks = d.latest.flatMap(criteriaOf);
  const last = d.done[0];
  const today = new Date().toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });

  return (
    <div>
      <header className="mb-7">
        <p className="text-[13px] font-medium text-muted">{today}</p>
        {d.loading ? <Skeleton className="mt-3 h-[108px] max-w-[520px]" /> : (
          <h1 className={cx(DISPLAY, "mt-2 text-[40px] leading-[1] sm:text-[58px]")}>
            {d.latest.length === 0 ? "No audits yet." : d.open > 0 ? `${plural(d.open, "finding")} open` : "Nothing open"}
            {d.latest.length > 0 && <span className="block text-faint">across {plural(d.latest.length, "contract")}.</span>}
          </h1>
        )}
      </header>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        {/* What is happening right now */}
        <section className="flex min-h-[236px] flex-col justify-between rounded-(--radius-card) bg-ink p-7 text-on-ink lg:col-span-7">
          <div className="mb-6 flex flex-1 flex-col justify-center">
            <div className={cx(DISPLAY, "text-[30px] leading-[1.05] sm:text-[36px]")}>
              {d.live ? `${contractName(d.live)} is under attack` : "Nothing is running"}
            </div>
            <p className="mt-2 text-[13.5px] text-on-ink/60">
              {d.live ? `${modeLabel[d.live.mode]} · started ${relTime(d.live.started_at)}`
                : last ? `Last verdict ${relTime(last.finished_at)}: ${contractName(last)} ${last.accepted ? "met its criteria" : "did not meet its criteria"}.`
                : "Pick a contract and let the agents attack it."}
            </p>
          </div>
          <Link to={d.live ? `/audits/${d.live.run_id}` : "/audits/new"} className="inline-flex h-11 w-fit items-center gap-2 rounded-full bg-brand px-5 text-[14px] font-semibold text-on-brand transition-colors hover:bg-brand-strong">
            {d.live ? "Watch live" : "Start an audit"} <ArrowUpRight size={16} strokeWidth={2.25} />
          </Link>
        </section>

        {/* The one number */}
        <section className="flex min-h-[236px] flex-col justify-between rounded-(--radius-card) bg-brand p-7 text-on-brand lg:col-span-5">
          <span className="text-[12.5px] font-semibold">Criteria met</span>
          <div className={cx(DISPLAY, "my-3 text-[88px] leading-[0.9] tracking-[-0.06em]")}>
            {d.loading || !d.checks ? "–" : Math.round(d.score * 100)}{d.checks > 0 && <span className="text-[44px]">%</span>}
          </div>
          <div>
            <Cells items={ticks.length ? ticks : Array.from({ length: 24 }, () => null)} height={26} gap={3} radius={5} ok="var(--color-on-brand)" bad="var(--color-surface)" track="color-mix(in srgb, var(--color-on-brand) 14%, transparent)" />
            <p className="mt-3 text-[12.5px] font-medium">{d.checksPassed} of {d.checks} checks pass on current versions</p>
          </div>
        </section>

        {/* Each contract */}
        <Tile className="lg:col-span-7 lg:row-span-2">
          <TileHead title="Contracts" aside={<Link to="/audits" className="flex items-center gap-1 text-[12.5px] font-semibold text-muted hover:text-ink">All audits <ArrowUpRight size={14} /></Link>} />
          {d.loading ? <div className="space-y-3 px-7 pb-7">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-14" />)}</div> : d.latest.length === 0 ? (
            <Empty title="No audits yet" action={<Link to="/audits/new" className="text-[13px] font-semibold underline underline-offset-4">Start the first audit</Link>}>Each audited contract shows up here with its score.</Empty>
          ) : (
            <ul className="px-3 pb-3">
              {d.latest.map((r) => (
                <li key={r.run_id}>
                  <Link to={`/audits/${r.run_id}`} className="group flex items-center gap-4 rounded-[16px] px-4 py-3.5 transition-colors hover:bg-sunken">
                    <Ring value={r.criteria_total ? r.criteria_passed / r.criteria_total : 0} size={50} thickness={6} color={r.accepted ? "var(--color-ok)" : "var(--color-ink)"}>
                      <span className="font-mono text-[11px] font-semibold tabular-nums">{r.criteria_passed}/{r.criteria_total}</span>
                    </Ring>
                    <span className="min-w-0 flex-1">
                      <span className={cx(DISPLAY, "block truncate text-[19px] leading-6 tracking-[-0.02em]")} title={r.target}>{contractName(r)}</span>
                      <span className="block truncate text-[12.5px] text-muted">{modeLabel[r.mode]} · {relTime(r.finished_at)}</span>
                    </span>
                    <span className="hidden shrink-0 items-center gap-1.5 sm:flex">
                      {r.findings_open > 0 && <Chip className="bg-bad text-on-status">{r.findings_open} open</Chip>}
                      {r.findings_resolved > 0 && <Chip className="bg-ok-soft text-ok">{r.findings_resolved} fixed</Chip>}
                      {r.findings_total === 0 && <Chip className="bg-sunken text-muted">No findings</Chip>}
                    </span>
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-full border border-line-strong transition-colors group-hover:border-ink group-hover:bg-ink group-hover:text-on-ink"><ArrowUpRight size={16} /></span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Tile>

        <div className="grid grid-cols-2 gap-3 lg:col-span-5">
          <Tile className="p-6">
            <div className="text-[12.5px] font-semibold text-muted">Findings fixed</div>
            <div className={cx(DISPLAY, "mt-3 text-[44px] leading-none")}>{d.loading ? "–" : d.fixed}<span className="text-[22px] text-faint"> / {d.found}</span></div>
            <div className="mt-4"><SplitBar height={8} parts={[{ value: d.fixed, color: "var(--color-ink)", label: "fixed" }, { value: d.found - d.fixed, color: "var(--color-bad)", label: "not fixed" }]} /></div>
          </Tile>
          <Tile className="p-6">
            <div className="text-[12.5px] font-semibold text-muted">Time to verdict</div>
            <div className={cx(DISPLAY, "mt-3 text-[44px] leading-none whitespace-nowrap")}>{d.lastSeconds === null ? "–" : duration(d.lastSeconds)}</div>
            <div className="mt-4 text-[12.5px] text-muted">{d.medianSeconds === null ? "no finished audit yet" : `median ${duration(d.medianSeconds)}`}</div>
          </Tile>
        </div>

        {/* What kind of bugs */}
        <Tile className="lg:col-span-5">
          <TileHead title="Where contracts break" />
          {d.loading ? <div className="px-7 pb-7"><Skeleton className="h-24" /></div> : d.classes.length === 0 ? (
            <p className="px-7 pb-7 text-[13px] text-muted">No findings raised in the latest audits.</p>
          ) : (
            <ul className="space-y-3.5 px-7 pb-7">
              {d.classes.slice(0, 4).map(([k, n]) => (
                <li key={k} className="flex items-center gap-4">
                  <span className={cx(DISPLAY, "w-6 text-[22px] leading-none tabular-nums")}>{n}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium">{titleCase(k)}</span>
                    <span className="mt-1.5 block h-2 overflow-hidden rounded-full bg-sunken"><span className="block h-full rounded-full bg-ink" style={{ width: `${(n / d.classes[0][1]) * 100}%` }} /></span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Tile>

        {/* What happened */}
        <Tile className="lg:col-span-12">
          <TileHead title="Recent activity" aside={<span className="text-[12.5px] text-muted">Audits and monitoring</span>} />
          {d.loading ? <div className="px-7 pb-7"><Skeleton className="h-24" /></div> : d.activity.length === 0 ? (
            <Empty title="Nothing has happened yet">Audits and monitoring sessions show up here as they run.</Empty>
          ) : (
            <ul className="grid gap-x-3 px-3 pb-3 lg:grid-cols-2">
              {d.activity.slice(0, 6).map((it) => (
                <li key={it.key}>
                  <Link to={it.to} className="flex items-center gap-3.5 rounded-[16px] px-4 py-3 transition-colors hover:bg-sunken">
                    <Tag item={it} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13.5px] font-semibold" title={it.title}>{it.title}</span>
                      <span className="block truncate text-[12px] text-muted">{it.sub}</span>
                    </span>
                    <span className="shrink-0 text-[12px] text-faint">{it.kind === "live" ? "now" : relTime(it.at)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Tile>
      </div>
    </div>
  );
}

function Tile({ className, children }: { className?: string; children: ReactNode }) {
  return <section className={cx("rounded-(--radius-card) bg-surface", className)}>{children}</section>;
}

function TileHead({ title, aside }: { title: string; aside?: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between px-7 pt-6 pb-4">
      <h2 className={cx(DISPLAY, "text-[20px] tracking-[-0.02em]")}>{title}</h2>
      {aside}
    </div>
  );
}

function Chip({ className, children }: { className?: string; children: ReactNode }) {
  return <span className={cx("inline-flex h-7 items-center rounded-full px-3 text-[12px] font-semibold whitespace-nowrap", className)}>{children}</span>;
}

function Tag({ item }: { item: ActivityItem }) {
  return (
    <span className={cx("flex h-6 w-[52px] shrink-0 items-center justify-center rounded-full font-mono text-[10.5px] font-semibold tracking-[0.04em]", item.tone === "live" ? "bg-brand text-on-brand" : item.tone === "bad" ? "bg-bad-soft text-bad" : item.tone === "ok" ? "bg-ok-soft text-ok" : "bg-sunken text-muted")}>
      {item.kind === "live" ? "LIVE" : item.tag}
    </span>
  );
}
