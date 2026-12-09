/**
 * The body of a funding request: the five-stage track and the content of each tab (overview,
 * terms, donors, on-chain record). The page around them (header, money strip, rail) is
 * pages/FundRequest.tsx.
 */
import { Check } from "lucide-react";
import type { ReactNode } from "react";
import { Button, Segmented, cx } from "../components/ui";
import { bpsPct, chainName, seconds, toBig, type ChainConfig, type MarketConfig, type RequestDetail } from "../lib/market";
import { DonateSteps, useDonate } from "./donate";
import { Addr, ChainTime, Hash, InlineError, Input, Tx } from "./parts";
import { RequestActions } from "./RequestActions";
import { TierTag } from "./status";
import { leftoverText, money, stagesOf, tiersOf, timelineOf } from "./view";

const FIGURE = "font-display font-bold tracking-[-0.03em]";

function H({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-3 flex items-baseline justify-between gap-4">
      <h3 className="text-[15px] font-bold tracking-[-0.01em]">{children}</h3>
      {aside && <span className="text-[12.5px] text-muted">{aside}</span>}
    </div>
  );
}

/** The on-chain timeline folded into five stages, drawn like the audit's phase track. */
export function StageTrack({ d }: { d: RequestDetail }) {
  const stages = stagesOf(d);
  return (
    <div className="flex items-center gap-3 overflow-x-auto px-5 py-3.5 text-[13px]">
      {stages.map((st, i) => (
        <div key={st.id} className="flex min-w-0 flex-1 items-center gap-3 last:flex-none">
          <span className="flex shrink-0 items-center gap-2">
            <span className={cx("flex size-[18px] items-center justify-center rounded-full", st.done ? "bg-ink text-on-ink" : st.current ? "border-2 border-ink" : "border border-line-strong")}>
              {st.done && <Check size={11} strokeWidth={3} />}
            </span>
            <span className={cx("whitespace-nowrap", st.done || st.current ? "font-semibold text-ink" : "text-muted")}>{st.label}</span>
          </span>
          {i < stages.length - 1 && <span className={cx("h-px min-w-6 flex-1", st.done ? "bg-ink" : "bg-line-strong")} />}
        </div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ overview */
export function OverviewTab({ d, chain, reload }: { d: RequestDetail; chain: ChainConfig; reload: () => void }) {
  const steps = timelineOf(d);
  return (
    <div className="space-y-7">
      <DonateForm d={d} chain={chain} reload={reload} />
      <RequestActions d={d} chain={chain} reload={reload} />
      {d.description && <p className="max-w-2xl text-[13.5px] leading-relaxed text-ink-2">{d.description}</p>}
      <section>
        <H>What happened</H>
        {steps.length === 0 ? (
          <p className="text-[13px] text-muted">Nothing has happened on-chain yet.</p>
        ) : (
          <ul className="grid gap-x-6 sm:grid-cols-2">
            {steps.map((t) => (
              <li key={t.event} className="flex items-baseline justify-between gap-3 border-b border-line py-2 text-[13px]">
                <span className={cx("inline-flex min-w-0 items-center gap-2", t.done ? "text-ink" : "text-faint")}>
                  <span className={cx("size-1.5 shrink-0 rounded-full", t.done ? "bg-ink" : "bg-line-strong")} />
                  <span className="truncate">{t.label}</span>
                </span>
                {t.done && <span className="shrink-0 text-[12px] text-muted"><ChainTime at={t.at} withTime={false} /></span>}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function DonateForm({ d, chain, reload }: { d: RequestDetail; chain: ChainConfig; reload: () => void }) {
  const f = useDonate(d, chain, reload);
  if (!f.available) return null;
  return (
    <section>
      <H aside={f.kinds.length > 1 ? undefined : "Refunded in full if the request fails"}>
        Contribute
      </H>
      {f.kinds.length > 1 && (
        <div className="-mt-1 mb-3">
          <Segmented size="sm" value={f.kind} onChange={f.setKind} options={f.kinds.map((k) => ({ id: k, label: k === "donate" ? "Donate" : "Sponsor" }))} />
        </div>
      )}
      {!f.signedIn ? (
        <div className="flex flex-wrap items-center gap-3 rounded-[14px] bg-sunken py-2 pr-2 pl-4">
          <span className="min-w-0 flex-1 text-[13px] text-muted">{f.walletReason ?? "Connect a wallet and sign in to donate."}</span>
          {!f.walletReason && (
            <Button variant="primary" onClick={f.connect} disabled={!f.walletReady}>
              {!f.walletReady ? "Loading wallet" : f.hasAddress ? "Sign in with this wallet" : "Connect wallet"}
            </Button>
          )}
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-3 rounded-[14px] bg-sunken p-2 pl-2">
          <Input
            value={f.text} onChange={(e) => f.setText(e.target.value)} disabled={f.busy} inputMode="decimal" aria-label="Amount"
            placeholder={`Amount in ${d.token?.symbol ?? "tokens"}`} className="w-[200px] border-transparent"
          />
          <span className="min-w-0 flex-1 text-[12.5px] text-muted">
            Minimum {money(f.min, d.token)}{f.balance != null && <> · wallet {money(f.balance, d.token)}</>}
          </span>
          <Button variant="primary" onClick={f.submit} disabled={!f.canSubmit}>{f.buttonLabel}</Button>
        </div>
      )}
      {f.signInError && !f.signedIn && <InlineError>Sign-in failed: {f.signInError}</InlineError>}
      <InlineError>{f.problem ?? f.error}</InlineError>
      <DonateSteps f={f} className="mt-3" />
      {f.kind === "sponsor" && <p className="mt-2 text-[12px] text-muted">A sponsor contribution counts towards the goal too and is listed under Sponsors.</p>}
    </section>
  );
}

/* ------------------------------------------------------------------ terms */
export function TermsTab({ d, config }: { d: RequestDetail; config: MarketConfig }) {
  if (!d.terms) return <p className="text-[13px] text-muted">The terms are read from the escrow once the request is on-chain.</p>;
  const tiers = tiersOf(d, config);
  const max = Math.max(Number(d.terms.baseFeeBps), ...tiers.map((t) => t.bps), 1);
  const bar = "grid grid-cols-[120px_minmax(0,1fr)_56px] items-center gap-4 text-[13px]";
  return (
    <div className="space-y-7">
      <section>
        <H aside="of the funds collected">Who is paid what</H>
        <ul className="space-y-2.5">
          <li className={bar}>
            <span className="font-medium">Base fee</span>
            <span className="h-2.5 overflow-hidden rounded-full bg-sunken"><span className="block h-full rounded-full bg-ink" style={{ width: `${(Number(d.terms.baseFeeBps) / max) * 100}%` }} /></span>
            <span className="text-right font-mono text-[12.5px] tabular-nums">{bpsPct(d.terms.baseFeeBps)}</span>
          </li>
          {tiers.map((t) => (
            <li key={t.name} className={bar}>
              <TierTag name={t.name} />
              <span className="h-2.5 overflow-hidden rounded-full bg-sunken"><span className="block h-full rounded-full bg-line-strong" style={{ width: `${(t.bps / max) * 100}%` }} /></span>
              <span className="text-right font-mono text-[12.5px] tabular-nums">{bpsPct(t.bps)}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-[12.5px] text-muted">
          The base fee, then a reward per finding by its tier. Money left over: {leftoverText(d)?.toLowerCase()}. Minimum donation {money(d.terms.minDonation, d.token)}.
        </p>
      </section>

      <section>
        <H>Windows</H>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {[
            { label: "Start", v: d.terms.startWindow },
            { label: "Acknowledge", v: d.terms.ackWindow },
            { label: "Disclosure delay", v: d.terms.disclosureDelay },
            { label: "Challenge", v: d.terms.challengeWindow },
          ].map((w) => (
            <div key={w.label} className="rounded-[14px] bg-sunken px-4 py-3">
              <div className="text-[12px] font-medium text-muted">{w.label}</div>
              <div className={cx(FIGURE, "mt-1 text-[22px] leading-7")}>{seconds(w.v)}</div>
            </div>
          ))}
        </div>
        {d.disclosure && (
          <p className="mt-3 text-[12.5px] text-muted">
            {d.disclosure.require_fix_before_disclosure ? "Disclosure waits for a deployed fix" : "Disclosure does not wait for a deployed fix"},{" "}
            {d.disclosure.publish_technical_report ? "and the technical report is published with it." : "and only the report summary is published."}
          </p>
        )}
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ donors */
export function DonorsTab({ d }: { d: RequestDetail }) {
  const rows = [
    ...(d.donations ?? []).map((x) => ({ who: x.from, amount: x.amount, at: x.at, tx: x.tx, kind: toBig(x.matched) > 0n ? `Donation, matched with ${money(x.matched, d.token)}` : "Donation" })),
    ...(d.sponsors ?? []).map((x) => ({ who: x.sponsor, amount: x.amount, at: x.at, tx: x.tx, kind: "Sponsor" })),
  ].sort((a, b) => b.at - a.at);
  return (
    <div>
      {d.matching && (
        <div className="mb-4 rounded-[14px] bg-sunken px-4 py-3 text-[13px]">
          <span className="font-semibold">Matching pool of {money(d.matching.pool, d.token)}</span>
          <span className="text-muted"> · up to {money(d.matching.per_address_cap, d.token)} matched per donor, from </span>
          <Addr value={d.matching.sponsor} />
        </div>
      )}
      {rows.length === 0 ? (
        <p className="text-[13px] text-muted">No one has given yet.</p>
      ) : (
        <ul className="-mx-2">
          {rows.map((r) => (
            <li key={r.tx} className="flex flex-wrap items-center gap-x-6 gap-y-1 rounded-[10px] px-2 py-2.5 text-[13px] hover:bg-sunken">
              <span className="w-[170px]"><Addr value={r.who} /></span>
              <span className="w-[120px] text-right font-mono text-[13px] font-semibold tabular-nums">{money(r.amount, d.token)}</span>
              <span className="min-w-0 flex-1 text-[12.5px] text-muted">{r.kind}</span>
              <span className="text-[12.5px] text-muted"><ChainTime at={r.at} withTime={false} /></span>
              <Tx hash={r.tx} chainId={d.chain_id} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ on-chain record */
function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-4 py-1.5 text-[13px]">
      <dt className="w-[130px] shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 flex-1 break-words">{children}</dd>
    </div>
  );
}

export function RecordTab({ d }: { d: RequestDetail }) {
  const c = d.commitments;
  const events = timelineOf(d).filter((t) => t.done);
  return (
    <div className="space-y-7">
      <section>
        <H>Request</H>
        <dl>
          <Fact label="Repository"><span className="font-mono text-[12.5px]">{d.repo}{d.commit ? `@${d.commit}` : ""}</span></Fact>
          <Fact label="Target chain">{chainName(d.target_chain_id)}</Fact>
          {d.audit_type && <Fact label="Audit type"><span className="font-mono text-[12.5px]">{d.audit_type}</span></Fact>}
          <Fact label="Requester"><Addr value={d.requester} /></Fact>
          <Fact label="Escrow">
            <Addr value={d.escrow} />
            <span className="ml-2 text-muted">{chainName(d.chain_id)}{d.onchain_id != null ? ` · request #${d.onchain_id}` : " · not on-chain"}</span>
          </Fact>
        </dl>
      </section>

      {events.length > 0 && (
        <section>
          <H>Transactions</H>
          <ul>
            {events.map((t) => (
              <li key={t.event} className="flex flex-wrap items-baseline gap-x-4 gap-y-0.5 border-b border-line py-2 text-[13px] last:border-0">
                <span className="min-w-0 flex-1">{t.label}</span>
                <span className="text-[12.5px] text-muted"><ChainTime at={t.at} /></span>
                <span className="w-[150px]">{t.tx ? <Tx hash={t.tx} chainId={d.chain_id} /> : <span className="text-faint">–</span>}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <H aside={c?.report_revealed ? "Report revealed" : undefined}>Commitments</H>
        <p className="-mt-1 mb-3 text-[12.5px] text-muted">
          Recorded when the report is delivered. They have the same shape whether or not anything was found: the findings tree is always padded to the same size.
        </p>
        {c?.delivered ? (
          <dl>
            <Fact label="Report"><Hash value={c.report_commitment} full /></Fact>
            <Fact label="Findings root"><Hash value={c.findings_root} full /></Fact>
            <Fact label="Run"><Hash value={c.run_hash} full /></Fact>
            {c.findings_tree_size != null && <Fact label="Tree size">{c.findings_tree_size} leaves, always</Fact>}
          </dl>
        ) : (
          <p className="text-[13px] text-faint">No report has been delivered yet.</p>
        )}
      </section>

      <section>
        <H aside={d.pact ? <span className="font-mono">{d.pact.status}</span> : undefined}>Scope</H>
        {!d.pact ? (
          <p className="text-[13px] text-faint">The scope has not been registered yet.</p>
        ) : (
          <>
            <dl className="mb-3">
              <Fact label="Setup contract"><span className="font-mono text-[12.5px]">{d.pact.setup_contract}</span></Fact>
              <Fact label="Setup hash"><Hash value={d.pact.setup_hash} full /></Fact>
              <Fact label="Invariants hash"><Hash value={d.pact.invariants_hash} full /></Fact>
              <Fact label="Target code hash"><Hash value={d.pact.target_code_hash} full /></Fact>
              {d.pact.registered_tx && <Fact label="Registered in"><Tx hash={d.pact.registered_tx} chainId={d.chain_id} /></Fact>}
            </dl>
            <ul className="space-y-1.5">
              {(d.pact.invariants ?? []).map((inv) => (
                <li key={inv.id} className="flex items-center gap-4 rounded-[10px] bg-sunken px-3.5 py-2.5">
                  <span className="w-4 font-mono text-[12px] text-faint">{inv.id}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block font-mono text-[12.5px]">{inv.name ?? inv.selector}</span>
                    {inv.doc && <span className="block text-[12px] text-muted">{inv.doc}</span>}
                  </span>
                  <TierTag name={inv.tier_name} />
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
    </div>
  );
}
