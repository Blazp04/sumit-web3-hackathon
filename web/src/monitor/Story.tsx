/**
 * A monitoring session on one screen. The header says what is being watched and how it went;
 * the left column tells the session step by step, newest first, with each step's alerts under
 * it; the selected alert is open on the right with its evidence and response plan.
 */
import { AnimatePresence, motion } from "motion/react";
import type { ReactNode } from "react";
import { SeverityCounts, cx } from "../components/ui";
import { plural, sevColor } from "../lib/format";
import { detectorLabel, offset, type Moment, type MonView, type TimedAlert } from "./model";
import { AlertRow, Detail, FIT, Identity, MiniBlocks, NoAlerts, byRisk, useWalk } from "./parts";
import { StepTicker } from "./shared";
import type { Level } from "../protection/parts";

/** `controls`: replay, stop and the session picker, which the page owns. `lead`: what comes before the name, such as a way back. */
export function Story({ v, controls, lead, level }: { v: MonView; controls: ReactNode; lead?: ReactNode; level?: Level }) {
  const moments = [...v.moments].reverse();
  const order = moments.flatMap((m) => [...m.alerts].sort(byRisk));
  const walk = useWalk(order);

  return (
    <div className={cx("flex flex-col gap-3", FIT)}>
      <section className="shrink-0 rounded-(--radius-card) bg-surface px-7 py-4">
        <div className="flex flex-wrap items-center gap-x-8 gap-y-3">
          <div className="flex min-w-0 items-center gap-3">
            {lead}
            <Identity v={v} level={level} />
          </div>
          {v.blocks.length > 0 && <MiniBlocks v={v} />}
          <SeverityCounts counts={v.counts} />
          <div className="ml-auto flex items-center gap-2">{controls}</div>
        </div>
        <StepTicker step={v.step} />
      </section>

      {v.alerts.length === 0 && moments.length === 0 ? <NoAlerts v={v} /> : (
        <div className="grid min-h-0 flex-1 gap-3 lg:grid-cols-[minmax(400px,480px)_minmax(0,1fr)]">
          <section className="flex min-h-0 flex-col rounded-(--radius-card) bg-surface">
            <div className="flex shrink-0 items-baseline justify-between px-6 pt-5 pb-2">
              <h2 className="font-display text-[18px] font-bold tracking-[-0.02em]">What happened</h2>
              <span className="text-[12px] text-muted">{plural(v.alerts.length, "alert")} · newest first</span>
            </div>
            <ol className="scroll-thin min-h-0 flex-1 overflow-y-auto px-3 pb-3">
              <AnimatePresence initial={false}>
                {moments.map((m, i) => (
                  <MomentItem key={m.key} m={m} v={v} last={i === moments.length - 1} current={walk.current} onPick={walk.pick} />
                ))}
              </AnimatePresence>
            </ol>
            <div className="shrink-0 border-t border-line px-6 py-2.5 text-[11.5px] text-faint">
              <kbd className="font-mono">↑</kbd> <kbd className="font-mono">↓</kbd> to move through the alerts.
            </div>
          </section>
          {v.alerts.length === 0 ? <NoAlerts v={v} /> : <Detail a={walk.current} v={v} />}
        </div>
      )}
    </div>
  );
}

function MomentItem({ m, v, last, current, onPick }: { m: Moment; v: MonView; last: boolean; current: TimedAlert | null; onPick: (a: TimedAlert) => void }) {
  const quiet = m.alerts.length === 0;
  const title = m.step?.label ?? `Block ${m.blocks[0]}`;
  const blocks = m.blocks.length > 1 ? `blocks ${m.blocks[0]}–${m.blocks[m.blocks.length - 1]}` : m.blocks.length ? `block ${m.blocks[0]}` : "";
  return (
    <motion.li layout="position" initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="grid grid-cols-[46px_20px_minmax(0,1fr)]">
      <div className={cx("text-right font-mono text-[11.5px] tabular-nums", quiet ? "pt-[7px] text-faint" : "pt-[13px] font-semibold text-ink")}>{offset(m.t, v.t0)}</div>
      <div className="relative flex justify-center">
        {!last && <span className="absolute top-0 bottom-0 w-px bg-line" />}
        <span
          className={cx("relative rounded-full", quiet ? "mt-[12px] size-[7px] bg-line-strong" : "mt-[15px] size-[11px] ring-4 ring-surface")}
          style={quiet ? undefined : { background: sevColor[m.worst!] }}
        />
      </div>
      {quiet ? (
        <div className="flex items-baseline gap-2 py-1.5 pl-2 text-[12.5px] text-muted">
          <span className="truncate" title={title}>{title}</span>
          {m.step?.actor && <span className="shrink-0 font-mono text-[10.5px] text-faint">{m.step.actor}</span>}
        </div>
      ) : (
        <div className="min-w-0 pt-2.5 pb-3">
          <div className="px-3">
            <div className="text-[14px] leading-snug font-semibold tracking-[-0.01em]">{title}</div>
            <div className="mt-0.5 flex flex-wrap gap-x-2 font-mono text-[10.5px] text-muted">
              {m.step?.actor && <span>{m.step.actor}</span>}
              <span>{blocks}</span>
            </div>
          </div>
          <div className="mt-1.5">
            {[...m.alerts].sort(byRisk).map((a) => (
              <AlertRow key={a.id} a={a} compact on={current?.id === a.id} onClick={() => onPick(a)} sub={`${detectorLabel(a.detector)} · ${v.senderOf(a).label}`} />
            ))}
          </div>
        </div>
      )}
    </motion.li>
  );
}
