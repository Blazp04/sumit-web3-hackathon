/**
 * The funding requests, drawn like the audits list: every request is a white strip opened by a
 * block that fills with lime from the bottom as the goal is raised, like a glass filling up; the
 * black above it is what is still missing. A failed request's block is red.
 */
import { FlaskConical } from "lucide-react";
import { motion, useReducedMotion } from "motion/react";
import { Link } from "react-router-dom";
import { Cells } from "../components/Charts";
import { cx } from "../components/ui";
import type { RequestListItem } from "../lib/market";
import { amount, pct, phaseShort, relSpan, span, stageOf } from "./view";

/*
  A grid with subgrid rows, like the runs table: each row is one link with its own rounded
  background, and the columns still line up. Columns: raised · request · raised bar · [stage, lg] · closes
*/
const COLS = "grid-cols-[72px_minmax(0,1.6fr)_minmax(0,1fr)_auto] lg:grid-cols-[72px_minmax(0,1.6fr)_minmax(0,1fr)_minmax(max-content,0.8fr)_auto]";
const ROW = "col-span-full grid grid-cols-subgrid items-center";
/** Row height in pixels; the raised block is cut in whole pixels of it (matches h-[64px] below). */
const ROW_H = 64;

export function RequestsTable({ items, fallbackNow }: { items: RequestListItem[]; fallbackNow: number | null }) {
  return (
    <div className={cx("grid gap-x-6 gap-y-1.5 text-[13.5px]", COLS)}>
      <div className={cx(ROW, "label-micro h-7")}>
        <span />
        <span>Request</span>
        <span>Raised</span>
        <span className="hidden lg:block">Stage</span>
        <span className="pr-6 text-right">Funding closes</span>
      </div>
      {items.map((r, i) => {
        const s = stageOf(r);
        const p = pct(r.funding.bps);
        const raised = amount(r.funding.collected, r.token);
        const goal = amount(r.funding.goal, r.token);
        const closes = span(r.terms?.fundingDeadline, r.block_time ?? fallbackNow);
        return (
          <Link key={r.id} to={`/fund/${r.id}`} className={cx(ROW, "h-[64px] overflow-hidden rounded-[14px] bg-surface transition-shadow duration-200 hover:shadow-lift")}>
            <RaisedBlock r={r} index={i} />
            <span className="min-w-0">
              <span className="flex items-center gap-1.5">
                <span className="truncate font-semibold" title={r.title}>{r.title}</span>
                {r.draft && <span className="shrink-0 rounded-[6px] bg-warn-soft px-1.5 text-[11.5px] font-medium text-warn">Draft</span>}
                {r.demonstration && (
                  <span className="shrink-0 text-warn" role="img" aria-label="Local demonstration" title="Local demonstration: the escrow uses a mock verifier, so its proofs are not cryptographic">
                    <FlaskConical size={13} />
                  </span>
                )}
              </span>
              <span className="block truncate font-mono text-[12px] text-muted" title={`${r.repo}${r.commit ? `@${r.commit}` : ""}`}>{r.target_contract || r.repo}</span>
            </span>
            <span className="flex items-center gap-3 whitespace-nowrap">
              <span className="hidden w-[90px] sm:block">
                <Cells items={Array.from({ length: 10 }, (_, i) => (i < Math.round(p / 10) ? true : null))} height={10} gap={2} radius={3} ok="var(--color-ink)" track="var(--color-line)" />
              </span>
              <span className="font-mono text-[12.5px] tabular-nums">
                <span className="font-semibold">{raised.n}</span>
                <span className="text-muted"> / {goal.n} {goal.sym}</span>
              </span>
            </span>
            <span className="hidden text-muted lg:block">{phaseShort(r)}</span>
            <span className="pr-6 text-right whitespace-nowrap text-muted">{s === "collecting" && closes ? relSpan(closes) : s === "draft" ? "Not open" : "Closed"}</span>
          </Link>
        );
      })}
    </div>
  );
}

/**
 * The share of the goal raised as a block that fills from the bottom: lime for what is in, black for
 * what is missing. The two parts are cut in whole pixels and never overlap, so the rounded corners
 * of the strip stay clean. The figure is drawn twice and the dark copy is clipped to the lime, so it
 * reads white on black and black on lime wherever the surface falls. The fill rises on first draw.
 */
function RaisedBlock({ r, index }: { r: RequestListItem; index: number }) {
  const reduce = useReducedMotion();
  const s = stageOf(r);
  const base = "relative flex h-full items-center justify-center font-display text-[20px] font-bold tracking-[-0.04em] tabular-nums";
  if (s === "failed") return <span className={cx(base, "bg-bad text-on-status")} title="Failed: contributors can claim a refund">–</span>;
  const p = pct(r.funding.bps);
  const figure = <>{p}<span className="text-[13px] tracking-normal">%</span></>;
  if (s === "draft") return <span className={cx(base, "bg-sunken text-muted")} title="Draft: not open for funding yet">{figure}</span>;

  const lime = Math.round((ROW_H * Math.max(0, Math.min(10000, r.funding.bps))) / 10000);
  const ink = ROW_H - lime;
  const transition = reduce ? { duration: 0 } : { duration: 0.9, delay: 0.15 + index * 0.06, ease: [0.22, 1, 0.36, 1] as const };
  return (
    <span className={base} title={`${p}% of the goal raised`}>
      <motion.span aria-hidden className="absolute inset-x-0 top-0 bg-ink" initial={{ height: ROW_H }} animate={{ height: ink }} transition={transition} />
      <motion.span aria-hidden className="absolute inset-x-0 bottom-0 bg-brand" initial={{ height: 0 }} animate={{ height: lime }} transition={transition} />
      <span className="relative text-on-ink">{figure}</span>
      <motion.span
        aria-hidden
        className="absolute inset-0 flex items-center justify-center text-on-brand"
        initial={{ clipPath: `inset(${ROW_H}px 0px 0px 0px)` }}
        animate={{ clipPath: `inset(${ink}px 0px 0px 0px)` }}
        transition={transition}
      >
        {figure}
      </motion.span>
    </span>
  );
}
