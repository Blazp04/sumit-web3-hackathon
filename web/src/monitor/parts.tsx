/**
 * The pieces of the monitoring page: the session's blocks as a strip, the alert row and the
 * open alert, and the selection that ties the list to the detail.
 */
import { motion } from "motion/react";
import { useEffect, useState, type ReactNode } from "react";
import { Pill, SeverityTag, cx } from "../components/ui";
import { LevelTag, type Level } from "../protection/parts";
import { plural, sevColor, shortAddr } from "../lib/format";
import { detectorLabel, offset, type Moment, type MonView, type TimedAlert } from "./model";
import { AlertBody, DISPLAY, Meta, RiskBadge, StatusPill } from "./shared";

/**
 * One fixed screen on a large window: the panes scroll, the page does not. The negative margin
 * takes back most of the shell's bottom padding, which a page that never scrolls has no use for.
 */
export const FIT = "lg:-mb-14 lg:h-[calc(100vh-144px)] lg:min-h-[600px]";

export const byRisk = (a: TimedAlert, b: TimedAlert) => b.risk_score - a.risk_score || b.t - a.t;
export function momentOf(v: MonView, a: TimedAlert | null): Moment | null {
  return a ? (v.moments.find((m) => m.alerts.some((x) => x.id === a.id)) ?? null) : null;
}

/** The selected alert, and up and down arrows to walk `list` in the order it is shown. */
export function useWalk(list: TimedAlert[]) {
  const [picked, setPicked] = useState<string | null>(null);
  const current = list.find((a) => a.id === picked) ?? list[0] ?? null;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      if (e.target instanceof HTMLElement && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      const index = current ? list.findIndex((a) => a.id === current.id) : -1;
      const next = list[Math.max(0, Math.min(list.length - 1, index + (e.key === "ArrowDown" ? 1 : -1)))];
      if (!next) return;
      setPicked(next.id);
      document.querySelector(`[data-alert="${next.id}"]`)?.scrollIntoView({ block: "nearest" });
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  return { current, pick: (a: TimedAlert) => setPicked(a.id) };
}

/* ------------------------------------------------------------------ identity */
/** `level`: guarded when the watched contract is also a guard of the attached deployment. */
export function Identity({ v, level = "watched" }: { v: MonView; level?: Level }) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2.5">
        <h2 className={cx(DISPLAY, "truncate text-[22px] leading-7")}>{v.contractName}</h2>
        <LevelTag level={level} />
        <StatusPill v={v} />
        {v.summary.sandbox && <Pill>Sandbox</Pill>}
      </div>
      <Meta v={v} className="mt-1 text-muted" />
    </div>
  );
}

/* ------------------------------------------------------------------ blocks */
/** One small bar per scanned block: grey when quiet, as tall and as red as the worst alert it raised. */
export function MiniBlocks({ v }: { v: MonView }) {
  const blocks = v.blocks.slice(-48);
  return (
    <div className="flex h-8 items-end gap-[3px]" aria-label="Blocks scanned">
      {blocks.map((b) => (
        <motion.span
          key={b.number} title={`Block ${b.number}: ${b.alerts ? `${plural(b.alerts, "alert")}, risk ${b.risk}` : "quiet"}`}
          className="w-[9px] shrink-0 rounded-[3px]" style={{ background: b.severity ? sevColor[b.severity] : b.touched ? "var(--color-faint)" : "var(--color-line)" }}
          initial={{ height: 0 }} animate={{ height: b.severity ? Math.max(10, (b.risk / 100) * 32) : 6 }} transition={{ type: "spring", stiffness: 420, damping: 26 }}
        />
      ))}
      {v.moving && <span className="h-[6px] w-[9px] shrink-0 animate-breathe rounded-[3px] bg-ink" />}
    </div>
  );
}

/* ------------------------------------------------------------------ alerts */
/** An alert in a list. The selected one is solid black. */
export function AlertRow({ a, on, onClick, sub, compact }: { a: TimedAlert; on: boolean; onClick: () => void; sub: ReactNode; compact?: boolean }) {
  return (
    <motion.button
      data-alert={a.id} layout="position" onClick={onClick} aria-pressed={on}
      initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }}
      className={cx("flex w-full items-center gap-3 rounded-[14px] px-3 text-left transition-colors", compact ? "py-2" : "py-2.5", on ? "bg-ink text-on-ink" : "hover:bg-sunken")}
    >
      <RiskBadge score={a.risk_score} severity={a.severity} size={compact ? 30 : 34} />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[13.5px] font-semibold" title={a.title}>{a.title}</span>
        <span className={cx("block truncate text-[12px]", on ? "text-on-ink/60" : "text-muted")}>{sub}</span>
      </span>
    </motion.button>
  );
}

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 border-surface px-4 py-3.5 not-first:border-l-2">
      <dt className="label-micro mb-1.5">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

/** Severity, title and the three facts every open alert leads with. */
export function AlertHead({ a, v }: { a: TimedAlert; v: MonView }) {
  const sender = v.senderOf(a);
  const step = momentOf(v, a)?.step;
  const loud = a.severity === "critical" || a.severity === "high";
  return (
    <>
      <div className="flex items-center gap-3">
        <SeverityTag severity={a.severity} />
        <span className="shrink-0 text-[12px] text-muted">{detectorLabel(a.detector)}</span>
        {step && <span className="truncate text-[12px] text-faint" title={step.label}>during “{step.label}”</span>}
      </div>
      <h2 className={cx(DISPLAY, "mt-2 text-[26px] leading-[1.15] wrap-break-word")}>{a.title}</h2>
      <dl className="mt-5 mb-7 grid grid-cols-3 overflow-hidden rounded-[14px] bg-sunken">
        <Fact label="Risk">
          <span className={cx(DISPLAY, "text-[30px] leading-none tabular-nums")} style={{ color: loud ? sevColor[a.severity] : undefined }}>{a.risk_score}</span>
          <span className="ml-1 text-[12.5px] text-muted">/ 100</span>
        </Fact>
        <Fact label="Sent by">
          <span className="block truncate text-[15px] font-semibold">{sender.label}</span>
          {sender.address && <span className="block truncate font-mono text-[11.5px] text-muted" title={sender.address}>{shortAddr(sender.address, 8, 6)}</span>}
        </Fact>
        <Fact label="Raised">
          <span className="block text-[15px] font-semibold tabular-nums">Block {a.block_number ?? "–"}</span>
          <span className="block font-mono text-[11.5px] text-muted">{offset(a.t, v.t0)} into the session</span>
        </Fact>
      </dl>
    </>
  );
}

/** The open alert as one scrolling column. */
export function Detail({ a, v }: { a: TimedAlert | null; v: MonView }) {
  return (
    <section className="scroll-thin min-h-0 overflow-y-auto rounded-(--radius-card) bg-surface">
      {a && (
        <motion.div key={a.id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.18 }} className="max-w-[860px] px-8 py-7">
          <AlertHead a={a} v={v} />
          <AlertBody alert={a} sandbox={v.summary.sandbox} drill={v.summary.kind === "drill"} />
        </motion.div>
      )}
    </section>
  );
}

export function NoAlerts({ v }: { v: MonView }) {
  return (
    <section className="flex flex-1 flex-col items-center justify-center rounded-(--radius-card) bg-surface px-6 py-16 text-center">
      <div className="text-[14px] font-medium">{v.moving ? "No alerts so far" : "No alerts in this session"}</div>
      <p className="mt-1 max-w-sm text-[13px] text-muted">
        {v.moving ? "Alerts show up here as soon as a detector fires." : "Nothing a detector considers suspicious happened while this session ran."}
      </p>
    </section>
  );
}
