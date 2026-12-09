/**
 * One step of a drill, drawn like an alert in a monitoring session: the outcome and the step's
 * place on one line, a large title, three facts in a band, then what was expected, what the chain
 * did, the transactions as a table (both twins in two columns when paired) and the services.
 */
import { Field, cx } from "../../components/ui";
import { eth, ethExact, gas } from "../format";
import { DISPLAY, ErrorChip, Expectation } from "../parts";
import type { DrillTx } from "../types";
import { TxResult, serviceLine, verdictOf, zip, type SideView, type StepModel } from "./shared";

export function StepSheet({ m, moving, acts = true }: { m: StepModel; moving: boolean; acts?: boolean }) {
  const { step, twins, single } = m;
  // The services come first when the step began with one (a hold seen before the verdict's transactions).
  const servicesFirst = step.items[0] !== undefined && step.items[0].kind !== "tx";
  const services = (
    m.services.length > 0 && (
        <div className="mb-6">
          <div className="label-micro mb-2">BreachZero's services</div>
          <dl className="overflow-hidden rounded-xl border border-line">
            {m.services.map((it) => {
              const l = serviceLine(it, m.names);
              return (
                <div key={l.key} className="flex gap-3 border-b border-line px-3.5 py-2.5 last:border-0">
                  <span className={cx("mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full", l.acted ? "bg-brand text-on-brand" : "bg-sunken text-ink-2")}>{l.icon}</span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline justify-between gap-3"><span className="text-[11.5px] text-muted">{l.who}</span>{l.aside && <span className="font-mono text-[11px] text-faint">{l.aside}</span>}</div>
                    <div className="text-[13.5px] font-semibold">{l.title}</div>
                    {l.note && <div className="mt-0.5 line-clamp-2 text-[12.5px] leading-snug text-ink-2">{l.note}</div>}
                  </div>
                </div>
              );
            })}
          </dl>
        </div>
      )
  );
  return (
    <div className="max-w-[920px] px-8 py-7">
      <div className="flex flex-wrap items-center gap-3">
        <Expectation ok={step.ok} moving={moving} />
        <span className="text-[12px] text-muted">{acts ? `Act ${step.act}${m.layer ? ` · layer ${m.layer.layer}, ${m.layer.name}` : ""}` : m.layer ? `Layer ${m.layer.layer}, ${m.layer.name}` : ""}</span>
        <span className="truncate font-mono text-[11.5px] text-faint">step {step.id} · {step.actor}</span>
      </div>
      <h2 className={cx(DISPLAY, "mt-2 text-[28px] leading-[1.12] wrap-break-word")}>{step.title}</h2>

      <dl className="mt-5 mb-7 grid grid-cols-3 overflow-hidden rounded-[14px] bg-sunken">
        {twins ? (
          <>
            <Fact label="Without the guard"><SideFigure side={twins.open} /></Fact>
            <Fact label="With the guard"><SideFigure side={twins.guarded} /></Fact>
            <Fact label="The contract">
              <span className="block text-[17px] font-semibold">{twins.guarded.after !== null ? `${eth(twins.guarded.after, 0)} kept` : "–"}</span>
              <span className="mt-0.5 block font-mono text-[11.5px] text-muted">{twins.open.before !== null && twins.open.after !== null ? `open twin: ${eth(twins.open.before, 0)} → ${eth(twins.open.after, 0)}` : "no balance check"}</span>
            </Fact>
          </>
        ) : (
          <>
            <Fact label="Outcome"><SideFigure side={single} /></Fact>
            <Fact label="Sent by"><span className="block truncate text-[17px] font-semibold">{step.actor}</span><span className="mt-0.5 block font-mono text-[11.5px] text-muted">{m.txs.length} {m.txs.length === 1 ? "transaction" : "transactions"}</span></Fact>
            <Fact label="Gas"><span className="block text-[17px] font-semibold tabular-nums">{gas(m.txs.reduce((n, t) => n + (t.gas_used ?? 0), 0))}</span><span className="mt-0.5 block font-mono text-[11.5px] text-muted">all transactions together</span></Fact>
          </>
        )}
      </dl>

      <Field label="Expected">{step.expected}</Field>
      {step.observed !== null && <Field label="What the chain did">{step.observed}</Field>}

      {servicesFirst && services}
      {m.txs.length > 0 && (
        <div className="mb-6">
          <div className="label-micro mb-2">Transactions</div>
          <div className="overflow-hidden rounded-xl border border-line">
            {twins ? (
              <>
                <div className="grid grid-cols-2 border-b border-line bg-sunken text-[11.5px] font-semibold text-muted">
                  <div className="px-3.5 py-2">Without the guard</div>
                  <div className="border-l border-line px-3.5 py-2">With the guard</div>
                </div>
                {zip(twins.open.txs, twins.guarded.txs).map(([o, g], i) => (
                  <div key={i} className="grid grid-cols-2 border-b border-line last:border-0">
                    <Cell tx={o} />
                    <div className="border-l border-line"><Cell tx={g} /></div>
                  </div>
                ))}
              </>
            ) : m.txs.map((tx) => (
              <div key={tx.tx_hash} className="border-b border-line last:border-0"><Cell tx={tx} showTwin /></div>
            ))}
          </div>
        </div>
      )}

      {!servicesFirst && services}
      {m.note && <p className="text-[12.5px] leading-snug text-muted">{m.note}</p>}
    </div>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 border-surface px-4 py-3.5 not-first:border-l-2">
      <dt className="label-micro mb-1.5">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

function SideFigure({ side }: { side: SideView }) {
  const v = verdictOf(side);
  if (v.tone === "guard") return <><ErrorChip name={v.label} /><span className="mt-1 block text-[11.5px] text-muted">{side.attack ? "lost nothing" : "reverted"}</span></>;
  return (
    <>
      <span className={cx(DISPLAY, "block text-[26px] leading-none", v.tone === "loss" ? "text-bad" : v.tone === "leak" ? "text-warn" : "text-ink")} title={side.lost > 0n ? ethExact(side.lost) : undefined}>
        {v.tone === "loss" ? `−${eth(side.lost, 0)}` : v.tone === "leak" ? `${eth(side.taken, 0)}` : v.label}
      </span>
      <span className="mt-1 block text-[11.5px] text-muted">{v.tone === "loss" ? "other members' money" : v.tone === "leak" ? "out with no check" : side.done ? "as sent" : "waiting"}</span>
    </>
  );
}

function Cell({ tx, showTwin }: { tx: DrillTx | null; showTwin?: boolean }) {
  if (!tx) return <div className="h-full px-3.5 py-2.5 text-[12px] text-faint">—</div>;
  return (
    <div className="flex items-center gap-3 px-3.5 py-2.5">
      {showTwin && <span className={cx("size-2 shrink-0 rounded-full", tx.twin === "guarded" ? "bg-brand ring-1 ring-ink/20" : tx.twin === "open" ? "bg-line-strong" : "bg-transparent")} title={tx.twin ?? undefined} />}
      <div className="min-w-0 flex-1">
        <div className="truncate text-[13.5px] font-semibold" title={tx.label}>{tx.label}</div>
        <div className="truncate font-mono text-[11px] text-muted" title={tx.call}>{tx.call} · {gas(tx.gas_used)} gas</div>
      </div>
      <TxResult tx={tx} />
    </div>
  );
}
