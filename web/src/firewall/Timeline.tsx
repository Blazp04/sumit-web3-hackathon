/**
 * The drill as a timeline, the way a monitoring session is told (monitor/Story.tsx), for Demo mode.
 * No acts: across the top one bar per step (what each one ended in) and the blocks it reached; on
 * the left the steps newest first, each at its time since the start; on the right the selected step.
 */
import { ShieldCheck, TriangleAlert } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { cx } from "../components/ui";
import { plural } from "../lib/format";
import { offset } from "../monitor/model";
import { outcomeOf, type DrillState, type StepView } from "./model";
import { TILE } from "./parts";
import { StepDetail } from "./Story";

type Tone = "loss" | "guard" | "service" | "plain" | "failed" | "running";

function toneOf(step: StepView): Tone {
  if (step.ok === null) return "running";
  if (step.ok === false) return "failed";
  const o = outcomeOf(step);
  if (!o) return "plain";
  return o.tone === "loss" || o.tone === "leak" ? "loss" : o.tone === "guard" ? "guard" : "service";
}

const COLOR: Record<Tone, string> = {
  loss: "var(--color-bad)",
  failed: "var(--color-bad)",
  guard: "var(--color-ink)",
  service: "var(--color-warn)",
  plain: "var(--color-line-strong)",
  running: "var(--color-ink)",
};
const HEIGHT: Record<Tone, number> = { loss: 32, failed: 32, guard: 24, service: 16, plain: 6, running: 6 };

function blocksOf(steps: StepView[]): number[] {
  return steps.flatMap((st) => st.items.flatMap((i) => (i.kind === "tx" && i.tx.block ? [i.tx.block] : [])));
}

/** One bar per step, in order: an attack that took money is tall and red, one the guard stopped tall and black. */
/** Which steps the list below has on screen, as indexes into `s.steps` (oldest first). */
export type View = { from: number; to: number } | null;

export function StepStrip({ s, selected, onPick, moving, view }: { s: DrillState; selected: string | null; onPick: (id: string) => void; moving: boolean; view?: View }) {
  // The frame around the bars of the steps the list shows, measured from the bars themselves.
  const bars = useRef<HTMLDivElement>(null);
  const [frame, setFrame] = useState<{ left: number; width: number } | null>(null);
  useLayoutEffect(() => {
    const el = bars.current;
    if (!el || !view) return setFrame(null);
    const all = el.querySelectorAll<HTMLElement>("[data-bar]");
    const a = all[view.from], b = all[view.to];
    if (!a || !b) return setFrame(null);
    setFrame({ left: a.offsetLeft - 4, width: b.offsetLeft + b.offsetWidth - a.offsetLeft + 8 });
  }, [view?.from, view?.to, s.steps.length]);
  const blocks = blocksOf(s.steps);
  const first = blocks.length ? Math.min(...blocks) : null, last = blocks.length ? Math.max(...blocks) : null;
  const stopped = s.steps.filter((st) => toneOf(st) === "guard").length;
  const lost = s.steps.filter((st) => toneOf(st) === "loss").length;
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-6 gap-y-2">
      <div ref={bars} className="relative flex h-8 items-end gap-[3px]" aria-label="Steps">
        {frame && (
          <motion.span
            aria-hidden className="pointer-events-none absolute -top-1 -bottom-1 rounded-[6px] bg-sunken"
            initial={false} animate={{ left: frame.left, width: frame.width }} transition={{ type: "spring", stiffness: 520, damping: 44 }}
          />
        )}
        {s.steps.map((st, i) => {
          const tone = toneOf(st);
          // Outside the part of the timeline the list shows, the bars step back.
          const out = !!view && (i < view.from || i > view.to);
          return (
            <motion.button
              key={st.id} data-bar type="button" onClick={() => onPick(st.id)} title={`${st.id} ${st.title}`}
              className={cx("relative w-[9px] shrink-0 rounded-[3px] transition-opacity duration-300", out && "opacity-30", tone === "running" && "animate-breathe", selected === st.id && "outline-2 outline-offset-2 outline-ink")}
              style={{ background: COLOR[tone] }}
              initial={{ height: 0 }} animate={{ height: HEIGHT[tone] }} transition={{ type: "spring", stiffness: 420, damping: 26 }}
            />
          );
        })}
        {moving && !s.running && <span className="h-[6px] w-[9px] shrink-0 animate-breathe rounded-[3px] bg-ink" />}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px] text-muted">
        {first !== null && <span className="font-mono text-[12px]">{first === last ? `block ${first}` : `blocks ${first} → ${last}`}</span>}
        {stopped > 0 && <span className="inline-flex items-center gap-1.5"><span className="size-2 rounded-[2px] bg-ink" />{stopped} stopped by the guard</span>}
        {lost > 0 && <span className="inline-flex items-center gap-1.5"><span className="size-2 rounded-[2px] bg-bad" />{lost} drained the open twin</span>}
      </div>
    </div>
  );
}

function Moment({ step, t0, last, on, onPick }: { step: StepView; t0: number | null; last: boolean; on: boolean; onPick: () => void }) {
  const tone = toneOf(step);
  const quiet = tone === "plain" || tone === "running";
  const o = outcomeOf(step);
  return (
    <motion.li layout="position" initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="grid grid-cols-[46px_20px_minmax(0,1fr)]">
      <div className={cx("pt-[13px] text-right font-mono text-[11.5px] tabular-nums", quiet ? "text-faint" : "font-semibold text-ink")}>{offset(step.t, t0)}</div>
      <div className="relative flex justify-center">
        {!last && <span className="absolute top-0 bottom-0 w-px bg-line" />}
        <span
          className={cx("relative rounded-full", quiet ? "mt-[16px] size-[7px]" : "mt-[15px] size-[11px] ring-4 ring-surface", tone === "running" && "animate-breathe")}
          style={{ background: COLOR[tone] }}
        />
      </div>
      <button
        type="button" data-step={step.id} onClick={onPick} aria-pressed={on}
        className={cx("my-0.5 min-w-0 rounded-[12px] px-3 py-2 text-left transition-colors", on ? "bg-ink text-on-ink" : tone === "failed" ? "bg-bad-soft" : "hover:bg-sunken")}
      >
        <span className="block text-[13.5px] leading-snug font-semibold tracking-[-0.01em]">{step.title}</span>
        <span className={cx("mt-0.5 flex min-w-0 items-center gap-x-2 font-mono text-[10.5px]", on ? "text-on-ink/60" : "text-muted")}>
          <span className="shrink-0">{step.actor}</span>
          {o && (
            <span className={cx("inline-flex min-w-0 items-center gap-1", !on && (o.tone === "loss" ? "text-bad" : o.tone === "leak" ? "text-warn" : o.tone === "guard" ? "text-ink" : ""))}>
              {o.tone === "guard" ? <ShieldCheck size={11} strokeWidth={2.5} className="shrink-0" /> : o.tone === "loss" || o.tone === "leak" ? <TriangleAlert size={11} strokeWidth={2.5} className="shrink-0" /> : null}
              <span className="truncate">{o.text}</span>
            </span>
          )}
          {tone === "failed" && <span className={on ? "" : "font-semibold text-bad"}>not as expected</span>}
        </span>
      </button>
    </motion.li>
  );
}

/** The steps newest first. While the drill moves, the list keeps the selected step in view. */
function TimelineSpine({ s, selected, onPick, follow, onView, className }: { s: DrillState; selected: string | null; onPick: (id: string) => void; follow: boolean; onView?: (v: View) => void; className?: string }) {
  const box = useRef<HTMLOListElement>(null);

  // Tell the strip which steps are on screen, as the list scrolls, resizes or grows.
  const report = useRef(onView);
  report.current = onView;
  const remeasure = useRef<() => void>(() => {});
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    let raf = 0;
    const measure = () => {
      raf = 0;
      const top = el.getBoundingClientRect().top, bottom = top + el.clientHeight;
      const idx: number[] = [];
      el.querySelectorAll<HTMLElement>("[data-step]").forEach((row) => {
        const r = row.getBoundingClientRect();
        if (r.bottom > top + 4 && r.top < bottom - 4) {
          const i = s.steps.findIndex((st) => st.id === row.dataset.step);
          if (i >= 0) idx.push(i);
        }
      });
      report.current?.(idx.length ? { from: Math.min(...idx), to: Math.max(...idx) } : null);
    };
    const schedule = () => { if (!raf) raf = requestAnimationFrame(measure); };
    remeasure.current = schedule;
    schedule();
    el.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
    return () => { el.removeEventListener("scroll", schedule); window.removeEventListener("resize", schedule); if (raf) cancelAnimationFrame(raf); };
  }, [s.steps]);

  // A pick from the strip scrolls the list programmatically: measure again once it has moved,
  // and once more after a smooth scroll has settled.
  useEffect(() => {
    remeasure.current();
    const t = setTimeout(() => remeasure.current(), 450);
    return () => clearTimeout(t);
  }, [selected]);
  useEffect(() => {
    const el = box.current, row = selected ? el?.querySelector<HTMLElement>(`[data-step="${selected}"]`) : null;
    if (!el || !row || el.scrollHeight <= el.clientHeight) return;
    const top = row.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop;
    if (top < el.scrollTop + 48 || top + row.offsetHeight > el.scrollTop + el.clientHeight - 48) el.scrollTo({ top: Math.max(0, top - el.clientHeight / 3), behavior: follow ? "smooth" : "auto" });
  }, [selected, follow]);

  const steps = [...s.steps].reverse();
  return (
    <section className={cx(TILE, "flex min-h-0 flex-col", className)}>
      <div className="flex shrink-0 items-baseline justify-between px-6 pt-5 pb-2">
        <h2 className="font-display text-[18px] font-bold tracking-[-0.02em]">What happened</h2>
        <span className="text-[12px] text-muted">{plural(s.steps.length, "step")} · newest first</span>
      </div>
      <ol ref={box} className="scroll-thin min-h-0 flex-1 overflow-y-auto px-3 pb-3">
        <AnimatePresence initial={false}>
          {steps.map((st, i) => <Moment key={st.id} step={st} t0={s.t0} last={i === steps.length - 1} on={selected === st.id} onPick={() => onPick(st.id)} />)}
        </AnimatePresence>
      </ol>
      <div className="hidden shrink-0 border-t border-line px-6 py-2.5 text-[11.5px] text-faint fit:block">
        <kbd className="font-mono">↑</kbd> <kbd className="font-mono">↓</kbd> to move through the steps.
      </div>
    </section>
  );
}

/** Same frame as the act view (`Story`), with the timeline on the left. */
export function TimelineStory({ s, selected, onPick, follow, moving, onView }: { s: DrillState; selected: StepView | null; onPick: (id: string) => void; follow: boolean; moving: boolean; onView?: (v: View) => void }) {
  return (
    <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(380px,460px)_minmax(0,1fr)] fit:min-h-0 fit:flex-1 fit:grid-rows-[minmax(0,1fr)]">
      <StepDetail s={s} step={selected} onPick={onPick} moving={moving} acts={false} className="xl:order-2" />
      <TimelineSpine s={s} selected={selected?.id ?? null} onPick={onPick} follow={follow} onView={onView} className="xl:order-1" />
    </div>
  );
}
