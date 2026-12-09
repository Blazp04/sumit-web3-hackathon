import { AnimatePresence, motion } from "motion/react";
import { Box, Bug, Check, LoaderCircle, Minus, ShieldCheck, TriangleAlert, Wrench, X } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { FindingStatusPill, Segmented, SeverityTag, cx } from "../components/ui";
import { sevColor } from "../lib/format";
import { clock, criterionDetail, criterionLabel, titleCase } from "../lib/format";
import { ACTOR_NAME, PHASE_LABEL, TOOL_META, phasesFor, type Actor, type FeedItem, type FindingView, type RunState, type ToolKey } from "../lib/run";

/* ------------------------------------------------------------------ actor mark */
export function ActorMark({ actor, size = 22 }: { actor: Actor; size?: number }) {
  const tool = TOOL_META[actor as ToolKey];
  const base = "flex shrink-0 items-center justify-center border";
  if (tool)
    return (
      <span className={cx(base, "rounded-[8px] border-line-strong bg-surface font-mono font-medium text-ink")} style={{ width: size, height: size, fontSize: size * 0.38 }}>
        {tool.mono}
      </span>
    );
  const Icon = actor === "auditor" ? Bug : actor === "remediator" ? Wrench : actor === "sandbox" ? Box : ShieldCheck;
  return (
    <span
      className={cx(base, "rounded-full", actor === "harness" ? "border-ink bg-ink text-on-ink" : actor === "remediator" ? "border-ok-line bg-ok-soft text-ok" : "border-line-strong bg-surface text-ink")}
      style={{ width: size, height: size }}
    >
      <Icon size={size * 0.56} strokeWidth={2} />
    </span>
  );
}

/* ------------------------------------------------------------------ phase track */
const SHORT_PHASE: Partial<Record<string, string>> = { baseline: "Baseline", remediate: "Fix", guard: "Guard" };

export function PhaseTrack({ view, elapsed, running }: { view: RunState; elapsed?: number; running?: boolean }) {
  const it = view.iterations.find((i) => i.n === view.iteration);
  const last = view.status !== "running";
  // The guard comes once, after the last score: it is drawn when it starts, and from then on no fix round can follow.
  const steps = phasesFor(view.mode).filter((p) => (p === "guard" ? !!it?.phases.guard : !(p === "remediate" && (last || it?.phases.guard) && !it?.phases.remediate)));
  return (
    <div className="scroll-thin flex items-center gap-3 overflow-x-auto px-4 py-3 lg:gap-4 lg:px-5">
      <div className="flex shrink-0 items-center gap-1">
        {view.iterations.map((i) => {
          const done = i.criteria !== undefined && i.n !== view.iteration;
          return (
            <span
              key={i.n}
              className={cx(
                "flex h-6 items-center gap-1 rounded-md px-1.5 font-mono text-[11.5px] font-semibold",
                i.n === view.iteration ? "bg-ink text-on-ink" : "bg-ink/5 text-muted",
              )}
              title={done ? `v${i.n}: ${i.criteria!.filter((c) => c.passed).length} of ${i.criteria!.length} criteria met` : `v${i.n}`}
            >
              v{i.n}
              {done && <span className="hidden text-[10px] text-faint lg:inline">{i.criteria!.filter((c) => c.passed).length}/{i.criteria!.length}</span>}
            </span>
          );
        })}
        {view.iterations.length === 0 && <span className="h-6 w-8 rounded-md bg-ink/5" />}
      </div>
      <div className="flex min-w-0 flex-1 items-center">
        {steps.map((p, idx) => {
          const ph = it?.phases[p];
          // A guard that was not generated is not a failed audit: the phase is marked as left out, not as broken.
          const state = !ph ? "todo" : ph.status === "started" ? "now" : ph.status === "failed" ? (p === "guard" ? "left" : "failed") : "done";
          const score = p === "criteria" && it?.criteria ? `${it.criteria.filter((c) => c.passed).length}/${it.criteria.length}` : null;
          return (
            <Fragment key={p}>
              {idx > 0 && (
                <span className="relative mx-1.5 h-px min-w-2 flex-1 bg-line lg:mx-2 lg:min-w-3">
                  <motion.span className="absolute inset-y-0 left-0 bg-ink" initial={false} animate={{ width: state === "todo" ? "0%" : "100%" }} transition={{ duration: 0.4 }} />
                </span>
              )}
              <span className={cx("flex shrink-0 items-center gap-1 rounded-full text-[12px] font-medium whitespace-nowrap transition-all duration-300 lg:gap-1.5 lg:text-[12.5px]", state === "todo" ? "text-faint" : state === "now" ? "bg-ink py-1 pr-2.5 pl-1.5 text-on-ink" : state === "failed" ? "text-bad" : state === "left" ? "text-warn" : "text-ink")} title={state === "left" ? `No guard was generated${ph?.detail ? `: ${ph.detail}` : ""}` : undefined}>
                <span
                  className={cx(
                    "flex size-[15px] items-center justify-center rounded-full border",
                    state === "todo" && "border-line-strong",
                    state === "now" && "border-on-ink/60",
                    state === "done" && "border-ink bg-ink text-on-ink",
                    state === "failed" && "border-bad bg-bad text-on-status",
                    state === "left" && "border-warn bg-warn text-on-status",
                  )}
                >
                  {state === "done" && <Check size={9} strokeWidth={3.5} />}
                  {state === "failed" && <X size={9} strokeWidth={3.5} />}
                  {state === "left" && <Minus size={9} strokeWidth={3.5} />}
                  {state === "now" && <span className="size-[7px] animate-breathe rounded-full bg-on-ink" />}
                </span>
                {SHORT_PHASE[p] ? <><span className="2xl:hidden">{SHORT_PHASE[p]}</span><span className="hidden 2xl:inline">{PHASE_LABEL[p]}</span></> : PHASE_LABEL[p]}
                {score && <span className="font-mono text-[11px] text-muted tabular-nums">{score}</span>}
              </span>
            </Fragment>
          );
        })}
      </div>
      {elapsed !== undefined && (
        <div className="ml-1 hidden shrink-0 items-baseline gap-2 border-l border-line pl-4 2xl:flex">
          <span className="label-micro">{running ? "Elapsed" : "Took"}</span>
          <span className="font-mono text-[14px] tabular-nums">{clock(elapsed)}</span>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ narration */
export function Narration({ view, now, ticking }: { view: RunState; now: () => number; ticking: boolean }) {
  const n = view.narration;
  const elapsed = n ? Math.max(0, now() - n.since) : 0;
  const tool = n ? view.tools[n.actor as ToolKey] : undefined;
  const timed = ticking && tool?.state === "running";
  const toneText = n?.tone === "bad" ? "text-bad" : n?.tone === "ok" ? "text-ok" : n?.tone === "warn" ? "text-warn" : "text-ink";
  return (
    <div className="flex min-h-[72px] shrink-0 items-center gap-3.5 border-t border-line px-5 py-3.5 fit:h-[88px]">
      {n ? <ActorMark actor={n.actor} size={36} /> : <span className="size-9 rounded-full bg-ink/5" />}
      <div className="min-w-0 flex-1">
        <div className="label-micro mb-0.5">{n ? ACTOR_NAME[n.actor] : "Waiting"}</div>
        <div className="relative h-[22px] overflow-hidden">
          <AnimatePresence mode="popLayout" initial={false}>
            <motion.div
              key={n ? `${n.since}-${n.text}` : "empty"}
              className={cx("absolute inset-0 truncate text-[15.5px] leading-[22px] font-medium tracking-[-0.01em]", toneText)}
              initial={{ y: 14, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: -14, opacity: 0 }}
              transition={{ duration: 0.22, ease: "easeOut" }}
              title={n?.text}
            >
              {n?.text ?? "Waiting for the first event"}
            </motion.div>
          </AnimatePresence>
        </div>
        <AnimatePresence initial={false}>
          {view.quote && (
            <motion.div
              key="quote" className="overflow-hidden"
              initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }}
            >
              <motion.div
                key={view.quote.text} className="mt-1 truncate text-[12.5px] text-muted" title={view.quote.text}
                initial={{ clipPath: "inset(0 100% 0 0)" }} animate={{ clipPath: "inset(0 0% 0 0)" }} transition={{ duration: ticking ? 0.7 : 0, ease: "linear" }}
              >
                <span className="text-faint">{view.quote.thinking ? "thinking" : "says"}:</span> {view.quote.text}
              </motion.div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      {ticking && !timed && view.status === "running" && (
        <span className="flex h-5 shrink-0 items-end gap-[3px] text-ink" aria-hidden>
          {[0, 1, 2, 3].map((i) => (
            <span key={i} className="h-full w-[3px] origin-bottom animate-bars rounded-full bg-current" style={{ animationDelay: `${i * 0.13}s` }} />
          ))}
        </span>
      )}
      {timed && n && (
        <div className="w-[132px] shrink-0 text-right">
          <div className="font-mono text-[12.5px] text-ink-2 tabular-nums">
            {clock(elapsed)}
            {n.budget ? <span className="text-faint"> / {clock(n.budget)}</span> : null}
          </div>
          {n.budget ? (
            <div className="mt-1.5 h-[3px] overflow-hidden rounded-full bg-line">
              <div className="h-full bg-ink transition-[width] duration-200 ease-linear" style={{ width: `${Math.min(100, (elapsed / n.budget) * 100)}%` }} />
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ findings rail */
/** The findings as cards. Given a bounded height, the list scrolls inside it and the heading stays put. */
export function FindingsRail({ view, onOpen, className }: { view: RunState; onOpen: (f: FindingView) => void; className?: string }) {
  const resolved = view.findings.filter((f) => f.status === "resolved").length;
  return (
    <div className={cx("flex min-h-0 flex-col", className)}>
      <div className="mb-2.5 flex shrink-0 items-baseline justify-between">
        <h2 className="text-[15px] font-bold tracking-[-0.01em]">
          Findings <span className="ml-1 font-mono text-[12.5px] font-normal text-muted tabular-nums">{view.findings.length}</span>
        </h2>
        {resolved > 0 && <span className="text-[12.5px] font-medium text-ok">{resolved} resolved</span>}
      </div>
      {view.findings.length === 0 ? (
        <div className="rounded-[14px] border border-dashed border-line-strong px-5 py-6 text-center">
          <div className="text-[13.5px] font-semibold">{view.status === "running" ? "Nothing proven yet" : "No findings recorded"}</div>
          <p className="mx-auto mt-1 max-w-[250px] text-[12.5px] text-muted">
            {view.mode === "tools"
              ? "Tool results are listed as suspected once the run ends. Nothing is validated without the agents."
              : "A finding appears here once the harness has re-run its regression test."}
          </p>
        </div>
      ) : (
        <div className="scroll-thin -mr-2 flex min-h-0 flex-col gap-2 overflow-y-auto pr-2">
          <AnimatePresence initial={false}>
            {view.findings.map((f) => {
              const where = f.status === "verifying" ? "Harness is re-running its test" : f.status === "resolved" ? `Found in v${f.foundIn}, fixed in v${f.resolvedIn ?? "?"}` : `Found in v${f.foundIn} · ${titleCase(f.category)}`;
              return (
                <motion.button
                  key={f.id} layout onClick={() => onOpen(f)} title={`${f.title}\n${where}`}
                  className="panel group w-full shrink-0 rounded-[14px] px-3.5 py-2.5 text-left transition-colors hover:border-ink"
                  initial={{ opacity: 0, y: 12, scale: 0.97 }} animate={{ opacity: 1, y: 0, scale: 1 }}
                  transition={{ type: "spring", stiffness: 380, damping: 30 }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2">
                      <span className="font-mono text-[11.5px] text-muted">{f.id}</span>
                      <SeverityTag severity={f.severity} />
                    </span>
                    <motion.span key={f.status} initial={{ scale: 0.8, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ type: "spring", stiffness: 500, damping: 24 }}>
                      <FindingStatusPill status={f.status} />
                    </motion.span>
                  </div>
                  <div className="mt-1.5 line-clamp-2 text-[13px] leading-snug font-semibold text-ink">{f.title}</div>
                </motion.button>
              );
            })}
          </AnimatePresence>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ findings dock */
/** Findings as a row of chips right under the stage: they land here the moment the harness has a verdict. */
export function FindingsDock({ view, onOpen }: { view: RunState; onOpen: (f: FindingView) => void }) {
  return (
    <AnimatePresence initial={false}>
      {view.findings.length > 0 && (
        <motion.div key="dock" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="overflow-hidden border-t border-line">
          <div className="scroll-thin flex items-center gap-2 overflow-x-auto px-5 py-3">
            <span className="label-micro mr-1 shrink-0">Findings</span>
            <AnimatePresence initial={false}>
              {view.findings.map((f) => {
                const tone = f.status === "resolved" ? "ok" : f.status === "confirmed" ? "bad" : f.status === "verifying" ? "live" : f.status === "suspected" ? "warn" : "idle";
                return (
                  <motion.button
                    key={f.id} layout onClick={() => onOpen(f)} title={`${f.title} (${f.status})`}
                    className={cx(
                      "flex h-7.5 shrink-0 items-center gap-1.5 rounded-[7px] border pr-2 pl-2 font-mono text-[12px] font-medium transition-colors",
                      tone === "ok" && "border-ok-line bg-ok-soft text-ok",
                      tone === "bad" && "border-bad-line bg-bad-soft text-bad",
                      tone === "live" && "border-ink bg-surface text-ink",
                      tone === "warn" && "border-warn-line bg-warn-soft text-warn",
                      tone === "idle" && "border-line bg-sunken text-muted",
                    )}
                    initial={{ scale: 0.3, y: 14, opacity: 0 }} animate={{ scale: 1, y: 0, opacity: 1 }}
                    transition={{ type: "spring", stiffness: 420, damping: 20 }}
                  >
                    <span className="size-2 rounded-[3px]" style={{ background: sevColor[f.severity] }} />
                    {f.id}
                    <motion.span key={f.status} initial={{ scale: 0, rotate: -90 }} animate={{ scale: 1, rotate: 0 }} transition={{ type: "spring", stiffness: 500, damping: 18 }} className="flex">
                      {f.status === "verifying" ? <LoaderCircle size={13} className="animate-spin" /> : f.status === "resolved" ? <Check size={13} strokeWidth={3.5} /> : f.status === "confirmed" ? <TriangleAlert size={12} strokeWidth={2.75} /> : null}
                    </motion.span>
                  </motion.button>
                );
              })}
            </AnimatePresence>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

/* ------------------------------------------------------------------ run log */
const toneDot: Record<FeedItem["tone"], string> = { info: "bg-line-strong", ok: "bg-ok", bad: "bg-bad", warn: "bg-warn", say: "bg-ink" };

/**
 * One panel, two views: what has happened so far (newest first), and how the current version
 * scored against the acceptance criteria. The list scrolls inside the panel.
 */
export function RunLog({ view, done, className }: { view: RunState; done: boolean; className?: string }) {
  type View = "activity" | "acceptance";
  const [tab, setTab] = useState<View>(done ? "acceptance" : "activity");
  useEffect(() => setTab(done ? "acceptance" : "activity"), [done]);
  const criteria = view.criteria;
  const passed = criteria?.filter((c) => c.passed).length ?? 0;
  const items = [...view.feed].reverse();
  return (
    <section className={cx("panel flex min-h-0 flex-col overflow-hidden rounded-[16px]", className)}>
      <div className="flex shrink-0 items-center justify-between gap-3 border-b border-line px-2.5 py-2">
        <Segmented<View>
          size="sm" value={tab} onChange={setTab}
          options={[
            { id: "activity", label: "Activity", count: items.length || undefined },
            { id: "acceptance", label: "Acceptance", count: criteria ? `${passed}/${criteria.length}` : undefined },
          ]}
        />
        {tab === "acceptance" && criteria && <span className="pr-1.5 font-mono text-[11.5px] text-muted">v{view.iteration}</span>}
      </div>
      <div className="scroll-thin min-h-0 flex-1 overflow-y-auto">
        {tab === "activity" ? (
          items.length === 0 ? <p className="px-4 py-6 text-center text-[12.5px] text-muted">Events appear here as the run progresses.</p> : (
            <ol className="px-3.5">
              <AnimatePresence initial={false}>
                {items.map((f) => (
                  <motion.li key={f.seq + f.text} className="border-b border-line py-2 last:border-0" initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
                    <div className="flex items-center gap-2 text-[11.5px] text-muted">
                      <span className="font-mono text-faint tabular-nums">{clock(f.t - view.startedAt)}</span>
                      <span className={cx("size-1.5 shrink-0 rounded-full", toneDot[f.tone])} />
                      <span className="truncate">{ACTOR_NAME[f.actor]}</span>
                      {f.meta && <span className="ml-auto max-w-[130px] shrink-0 truncate pl-2 font-mono text-[11px]" title={f.meta}>{f.meta}</span>}
                    </div>
                    <div className={cx("mt-0.5 line-clamp-3 text-[12.5px] leading-snug", f.tone === "say" ? "text-ink-2 italic" : "text-ink")} title={f.text}>{f.text}</div>
                  </motion.li>
                ))}
              </AnimatePresence>
            </ol>
          )
        ) : !criteria ? (
          <p className="px-4 py-6 text-center text-[12.5px] text-muted">Scored at the end of each version.</p>
        ) : (
          <ul>
            {criteria.map((c) => (
              <li key={c.name} className="flex items-center gap-2.5 border-b border-line px-3.5 py-[7px] last:border-0" title={c.detail || undefined}>
                <span className={cx("flex size-[14px] shrink-0 items-center justify-center rounded-full text-on-status", c.passed ? "bg-ok" : c.required ? "bg-bad" : "bg-faint")}>
                  {c.passed ? <Check size={9} strokeWidth={3.5} /> : <X size={9} strokeWidth={3.5} />}
                </span>
                <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium">{criterionLabel[c.name] ?? c.description}</span>
                {criterionDetail(c.name, c.detail) && <span className="max-w-[42%] shrink-0 truncate text-[11.5px] text-muted">{criterionDetail(c.name, c.detail)}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
