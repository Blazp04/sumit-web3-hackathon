/**
 * What a finished drill comes to, from the summary the drill itself writes: each exploit on the
 * open twin against the guarded twin, the legitimate calls that still passed, what the guard
 * costs in gas, what the services did, and the three things the services cannot do. What the run
 * does not show sits next to the results at the same size: it is part of the result.
 */
import { TriangleAlert } from "lucide-react";
import { motion } from "motion/react";
import type { ReactNode } from "react";
import { cx } from "../components/ui";
import { clock, plural } from "../lib/format";
import { codeText, errorTitleFromText, eth, ethExact, gas, span, wei } from "./format";
import { failedSteps, type DrillState } from "./model";
import { DISPLAY, ErrorChip, Micro, TILE, Tick, TileHead, TwinTag } from "./parts";
import type { DrillSummary, Layer } from "./types";

/** Opens a step in the story. `has` says whether the drill got to it: a stopped drill names steps it never ran. */
interface OpenStep {
  (id: string): void;
  has: (id: string) => boolean;
}

function StepLink({ id, onOpen }: { id: string; onOpen: OpenStep }) {
  if (!onOpen.has(id)) return <span className="font-mono text-[11.5px] text-faint" title="The drill did not get to this step">{id}</span>;
  return (
    <button type="button" onClick={() => onOpen(id)} title={`Open step ${id} in the story`} className="font-mono text-[11.5px] font-medium text-muted underline decoration-line-strong underline-offset-2 hover:text-ink">
      {id}
    </button>
  );
}

const EMPTY = "mt-2 border-t border-line pt-3 text-[13px] text-muted";
const TH = "label-micro px-3 py-2 text-left font-normal first:pl-0 last:pr-0";
const TD = "border-t border-line px-3 py-2 align-top first:pl-0 last:pr-0";

function Table({ head, children, min = 420 }: { head: ReactNode; children: ReactNode; min?: number }) {
  return (
    <div className="scroll-thin overflow-x-auto">
      <table className="w-full text-[13px]" style={{ minWidth: min }}>
        <thead><tr>{head}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

/* ------------------------------------------------------------------ headline */
function Headline({ s, sum, elapsed }: { s: DrillState; sum: DrillSummary; elapsed: number }) {
  const r = s.result!;
  // A stopped drill lists every exploit it knows; count the ones that ran against the guarded twin.
  const tried = sum.exploits.filter((x) => x.guarded?.status);
  const blocked = tried.filter((x) => x.blocked).length, total = tried.length, skipped = sum.exploits.length - total;
  const clean = r.ok && !r.stopped && skipped === 0 && blocked === total && sum.legitimate.passed === sum.legitimate.total;
  const title = r.stopped
    ? `Stopped after ${plural(r.stepsTotal, "step")}. ${blocked} of the ${plural(total, "exploit attempt")} it got to ${blocked === 1 ? "was" : "were"} blocked on the guarded twin`
    : `${blocked} of ${total} exploit attempts were blocked on the guarded twin in this run`;
  const stats: { label: string; value: ReactNode; bad?: boolean }[] = [
    { label: "Legitimate calls passed", value: sum.legitimate.total ? `${sum.legitimate.passed}/${sum.legitimate.total}` : "–", bad: sum.legitimate.passed < sum.legitimate.total },
    { label: "Steps as expected", value: `${r.stepsPassed}/${r.stepsTotal}`, bad: r.stepsPassed < r.stepsTotal },
    { label: "Screener, median", value: sum.screener.latency_ms ? `${sum.screener.latency_ms.median} ms` : "–" },
    { label: "Took", value: clock(elapsed) },
  ];
  return (
    <div className={cx("flex flex-wrap items-center gap-x-7 gap-y-4 rounded-(--radius-card) py-4 pr-7 pl-6", clean ? "bg-brand text-on-brand" : "bg-surface")}>
      <div className={cx(DISPLAY, "shrink-0 text-[56px] leading-[0.9] tracking-[-0.06em] tabular-nums", !clean && blocked < total && "text-bad")} title={`${blocked} of ${total} exploit attempts blocked`}>
        {blocked}<span className="text-[27px] tracking-[-0.03em]">/{total}</span>
      </div>
      <div className="min-w-0 flex-1 basis-[340px]">
        <div className={cx(DISPLAY, "text-[20px] leading-6")}>{title}</div>
        <p className={cx("mt-1 max-w-3xl text-[12.5px] leading-snug", clean ? "text-on-brand/90" : "text-muted")}>
          {skipped > 0 && <span className="font-semibold text-ink">{plural(skipped, "exploit")} and the later acts were not reached. </span>}
          {sum.wording}
        </p>
      </div>
      <dl className="flex shrink-0 flex-wrap gap-x-7 gap-y-3">
        {stats.map((st) => (
          <div key={st.label}>
            <dt className={cx("text-[11.5px] font-medium", clean ? "text-on-brand/80" : "text-muted")}>{st.label}</dt>
            <dd className={cx(DISPLAY, "mt-0.5 text-[22px] leading-7 whitespace-nowrap tabular-nums", st.bad && "text-bad")}>{st.value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/* ------------------------------------------------------------------ exploits */
function Exploits({ sum, layers, onOpen }: { sum: DrillSummary; layers: Layer[]; onOpen: OpenStep }) {
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="The same attack on both twins" aside="Both twins hold the same vulnerable code" />
      <div className="mt-2 hidden grid-cols-[minmax(0,1.15fr)_minmax(0,0.9fr)_minmax(0,1.25fr)] gap-x-5 md:grid">
        <Micro className="py-2">Exploit attempt</Micro>
        <Micro className="py-2">Unprotected twin</Micro>
        <Micro className="py-2">Guarded twin</Micro>
      </div>
      {sum.exploits.length === 0 && <p className="mt-3 border-t border-line pt-3 text-[13px] text-muted">The drill did not get to an exploit attempt.</p>}
      {sum.exploits.map((x) => {
        const lost = wei(x.open?.lost_wei), taken = wei(x.open?.taken_wei);
        const layer = layers.find((l) => l.layer === x.layer);
        const guardLost = wei(x.guarded?.lost_wei), guardTaken = wei(x.guarded?.taken_wei);
        return (
          <div key={x.id} className="grid grid-cols-1 gap-x-5 gap-y-3 border-t border-line py-3.5 md:grid-cols-[minmax(0,1.15fr)_minmax(0,0.9fr)_minmax(0,1.25fr)]">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-[14.5px] leading-snug font-semibold">{x.title}</span>
                <span className="rounded-[5px] bg-sunken px-1.5 text-[11px] leading-[18px] font-medium text-muted">{x.kind}</span>
              </div>
              {x.note && <p className="mt-1 text-[12.5px] leading-snug text-muted">{x.note}</p>}
            </div>

            <div className="min-w-0">
              <TwinTag twin="open" className="md:hidden" />
              {x.open?.status ? (
                <>
                  <div className={cx(DISPLAY, "text-[22px] leading-7 whitespace-nowrap tabular-nums", lost > 0n ? "text-bad" : "text-warn")} title={ethExact(lost > 0n ? lost : taken)}>
                    {lost > 0n ? `Lost ${eth(lost)}` : `${eth(taken)} out`}
                  </div>
                  <p className="text-[12px] leading-snug text-muted">
                    {lost > 0n ? (taken !== lost ? `${eth(taken)} left the contract in all.` : "Other members' money.") : "The sender's own deposit, with no check on the total."}{" "}
                    Step <StepLink id={x.open.step} onOpen={onOpen} />
                  </p>
                </>
              ) : <span className="text-[12.5px] text-muted">Not reached in this run</span>}
            </div>

            <div className="min-w-0">
              <TwinTag twin="guarded" className="mb-1 md:hidden" />
              {x.guarded?.status ? (
                <>
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                    <Tick ok={x.blocked} yes="Blocked" no="Not blocked" />
                    {(x.guarded.error || x.stopped_by) && <ErrorChip name={errorTitleFromText(x.guarded.error_text, x.guarded.error ?? x.stopped_by)} title={x.guarded.error_text ?? undefined} />}
                  </div>
                  <p className="mt-1 text-[12px] leading-snug text-muted">
                    {guardLost === 0n && guardTaken === 0n ? "Reverted, lost nothing." : `${eth(guardLost > 0n ? guardLost : guardTaken)} still left the contract.`}{" "}
                    {x.blocked && <>Stopped by layer {x.layer}{layer ? `, ${layer.name.toLowerCase()}` : ""}. </>}
                    Step <StepLink id={x.guarded.step} onOpen={onOpen} />
                  </p>
                </>
              ) : <span className="text-[12.5px] text-muted">Not reached in this run</span>}
            </div>
          </div>
        );
      })}
    </section>
  );
}

/** The drill's own list of what it leaves out. Same tile, same heading, same text size as the results. */
function NotShown({ items }: { items: string[] }) {
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="What this run does not show" aside={plural(items.length, "limit")} />
      <ol className="mt-3 space-y-2.5">
        {items.map((x, i) => (
          <li key={i} className="flex gap-3 text-[13px] leading-snug text-ink">
            <span className="shrink-0 pt-px font-mono text-[11px] text-faint">{String(i + 1).padStart(2, "0")}</span>
            <span className="min-w-0">{x}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* ------------------------------------------------------------------ the rest */
function Liveness({ sum, onOpen }: { sum: DrillSummary; onOpen: OpenStep }) {
  if (!sum.liveness.length) return null;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="Limits that hold whoever asks" aside="Enforced by the contract, tried in this run" />
      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-3">
        {sum.liveness.map((l) => (
          <div key={l.id} className="rounded-[14px] bg-sunken px-4 py-3.5">
            {l.shown ? <Tick ok yes="Shown in this run" no="" /> : <span className="text-[12.5px] font-semibold text-muted">Not shown in this run</span>}
            <div className="mt-2 text-[14.5px] leading-snug font-semibold">{l.title}</div>
            <p className="mt-1 text-[12.5px] leading-snug text-ink-2">{l.detail}</p>
            <p className="mt-2 flex flex-wrap items-center gap-x-2 text-[12px] text-muted">
              Steps {l.steps.map((id) => <StepLink key={id} id={id} onOpen={onOpen} />)}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}

function Gas({ sum }: { sum: DrillSummary }) {
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="What the guard costs in gas" aside="Single transactions, not a benchmark" />
      {sum.gas.length === 0 && <p className={EMPTY}>Not reached in this run.</p>}
      <div className={cx("mt-2", sum.gas.length === 0 && "hidden")}>
        <Table min={460} head={<><th className={TH}>Call</th><th className={cx(TH, "text-right")}>Open</th><th className={cx(TH, "text-right")}>Guarded</th><th className={cx(TH, "text-right")}>Overhead</th></>}>
          {sum.gas.map((g) => (
            <tr key={g.call}>
              <td className={TD}>
                <div className="font-medium">{g.call}</div>
                {g.note && <div className="mt-0.5 text-[11.5px] leading-snug text-muted">{g.note}</div>}
              </td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap text-muted tabular-nums")}>{gas(g.open_gas)}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap tabular-nums")}>{gas(g.guarded_gas)}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap tabular-nums")}>
                +{gas(g.overhead_gas)}
                <span className="ml-1.5 text-muted">{g.overhead_pct}%</span>
              </td>
            </tr>
          ))}
        </Table>
      </div>
    </section>
  );
}

function Legitimate({ sum, onOpen }: { sum: DrillSummary; onOpen: OpenStep }) {
  const l = sum.legitimate;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="Legitimate calls on the guarded twin" aside={`${l.passed} of ${l.total} passed`} />
      {l.calls.length === 0 && <p className={EMPTY}>Not reached in this run.</p>}
      <ul className="mt-2">
        {l.calls.map((c, i) => (
          <li key={i} className="flex items-center gap-3 border-t border-line py-[7px] text-[13px] first:border-0">
            <span className="w-8 shrink-0"><StepLink id={c.step} onOpen={onOpen} /></span>
            <span className="min-w-0 flex-1 truncate" title={c.label}>{c.label}</span>
            <Tick ok={c.status === "mined"} yes="Mined" no="Reverted" />
          </li>
        ))}
      </ul>
    </section>
  );
}

function Screener({ sum, onOpen }: { sum: DrillSummary; onOpen: OpenStep }) {
  const sc = sum.screener;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="Screener decisions" aside={sc.latency_ms ? `${sc.latency_ms.min} to ${sc.latency_ms.max} ms, median ${sc.latency_ms.median} ms` : undefined} />
      <p className="mt-1 text-[12.5px] text-muted">{plural(sc.requests, "request")}: {sc.approved} approved, {sc.declined} declined. Every answer comes from simulating the exact call on a private copy of the chain.</p>
      <div className={cx("mt-2", sc.decisions.length === 0 && "hidden")}>
        <Table min={500} head={<><th className={TH}>Step</th><th className={TH}>Asked by</th><th className={TH}>Call</th><th className={TH}>Answer</th><th className={cx(TH, "text-right")}>Time</th></>}>
          {sc.decisions.map((d, i) => (
            <tr key={i}>
              <td className={TD}><StepLink id={d.step} onOpen={onOpen} /></td>
              <td className={cx(TD, "max-w-[160px] truncate")} title={d.account}>{d.account}</td>
              <td className={cx(TD, "font-mono text-[12px]")}>{d.function ?? "–"}</td>
              <td className={TD}>
                <Tick ok={d.decision === "approve"} yes="Approved" no={d.route === "hold" ? "Declined: use a hold" : "Declined"} />
                {d.codes.length > 0 && <div className="mt-0.5 text-[11.5px] leading-snug text-muted">{d.codes.map(codeText).join(", ")}</div>}
              </td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap text-muted tabular-nums")}>{d.latency_ms} ms</td>
            </tr>
          ))}
        </Table>
      </div>
    </section>
  );
}

function Holds({ sum, onOpen }: { sum: DrillSummary; onOpen: OpenStep }) {
  const p = sum.pause;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <TileHead title="Holds and the pause" aside={plural(sum.holds.length, "hold")} />
      {sum.holds.length === 0 && <p className={EMPTY}>No hold was opened in this run.</p>}
      <div className={cx("mt-2", sum.holds.length === 0 && "hidden")}>
        <Table min={420} head={<><th className={TH}>Step</th><th className={TH}>Hold</th><th className={TH}>Account</th><th className={cx(TH, "text-right")}>Amount</th><th className={TH}>What became of it</th></>}>
          {sum.holds.map((h) => (
            <tr key={`${h.step}-${h.hold_id}`}>
              <td className={TD}><StepLink id={h.step} onOpen={onOpen} /></td>
              <td className={cx(TD, "font-mono text-[12.5px] whitespace-nowrap")}>
                {h.hold_id}
                {h.forced && <span className="ml-1.5 rounded-[5px] bg-sunken px-1.5 font-sans text-[11px] leading-[18px] font-medium text-muted">forced</span>}
              </td>
              <td className={cx(TD, "max-w-[150px] truncate")} title={h.account}>{h.account}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap tabular-nums")} title={ethExact(h.amount_wei)}>{eth(h.amount_wei)}</td>
              <td className={cx(TD, "text-ink-2")}>{h.outcome}</td>
            </tr>
          ))}
        </Table>
      </div>
      {p?.scope && (
        <p className="mt-3 border-t border-line pt-3 text-[13px] leading-snug text-ink-2">
          <span className="font-semibold text-ink">Pause:</span> the scope <code className="font-mono text-[12.5px]">{p.scope}</code> was paused for {span(p.duration_s ?? 0)}.{" "}
          {p.expired ? "It ended on its own, with no unpause sent." : "It had not ended when the drill finished."}{" "}
          {p.second_refused ? <>A second pause inside the cooldown was refused{p.refused_with ? <> with <ErrorChip name={p.refused_with} size="sm" /></> : null}.</> : "A second pause inside the cooldown was not refused."}
        </p>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ page */
export function Finale({ s, elapsed, onOpenStep: open }: { s: DrillState; elapsed: number; onOpenStep: (id: string) => void }) {
  const sum = s.result?.summary;
  if (!sum) return null;
  const layers = s.info?.layers ?? [];
  const failed = failedSteps(s);
  const onOpenStep: OpenStep = Object.assign((id: string) => open(id), { has: (id: string) => s.steps.some((st) => st.id === id) });
  return (
    <motion.div className="flex flex-col gap-3" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.22 }}>
      {failed.length > 0 && (
        <div className="flex items-start gap-3 rounded-(--radius-card) bg-bad px-6 py-4 text-on-status" role="alert">
          <TriangleAlert size={22} strokeWidth={2.25} className="mt-0.5 shrink-0" />
          <div className="min-w-0">
            <div className={cx(DISPLAY, "text-[18px] leading-6")}>{failed.length === 1 ? "One step did not go as expected" : `${failed.length} steps did not go as expected`}</div>
            <ul className="mt-1.5 space-y-1">
              {failed.map((st) => (
                <li key={st.id}>
                  <button type="button" onClick={() => open(st.id)} className="text-left text-[13.5px] font-medium underline decoration-on-status/50 underline-offset-2 hover:decoration-on-status">
                    <span className="font-mono text-[12.5px]">{st.id}</span> {st.title}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
      <Headline s={s} sum={sum} elapsed={elapsed} />
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1.75fr)_minmax(0,1fr)]">
        <Exploits sum={sum} layers={layers} onOpen={onOpenStep} />
        <NotShown items={sum.limits} />
      </div>
      <Liveness sum={sum} onOpen={onOpenStep} />
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
        <Gas sum={sum} />
        <Legitimate sum={sum} onOpen={onOpenStep} />
        <Screener sum={sum} onOpen={onOpenStep} />
        <Holds sum={sum} onOpen={onOpenStep} />
      </div>
    </motion.div>
  );
}
