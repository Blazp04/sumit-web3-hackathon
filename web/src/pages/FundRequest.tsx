/**
 * One funding request, laid out like an audit: back button, title and tabs in the header, the money
 * as a verdict-style strip (lime once the goal is reached), then the five-stage track over the
 * tab's content and a narrow rail with deadlines, the viewer's contribution and the target.
 */
import { ArrowLeft, ArrowUpRight, Clock } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Button, Card, Empty, ErrorNote, Segmented, cx } from "../components/ui";
import { api, useApi } from "../lib/api";
import { bpsPct, chainName, isZeroAddress, toBig, type ChainConfig, type MarketConfig, type RequestDetail } from "../lib/market";
import { useAuth, useMarket } from "../lib/wallet";
import { DisclosedSection, SettlementSection } from "../market/Disclosure";
import { FinishDraft } from "../market/RequestActions";
import { DonorsTab, OverviewTab, RecordTab, StageTrack, TermsTab } from "../market/RequestTabs";
import { Addr, CardSkeleton, ChainGate, ChainTime, InlineError, useAction } from "../market/parts";
import { DemoTag, PhasePill } from "../market/status";
import { amount, deadlinesOf, donorCount, money, pct, phaseShort, relSpan, span, stageOf, tiersOf } from "../market/view";

const TITLE = "font-display font-bold tracking-[-0.03em]";

export default function FundRequest() {
  const { id = "" } = useParams();
  const market = useMarket();
  return <ChainGate>{market.config && market.chain && <Detail key={id} id={id} config={market.config} chain={market.chain} />}</ChainGate>;
}

type Tab = "overview" | "terms" | "donors" | "record" | "findings";

function Detail({ id, config, chain }: { id: string; config: MarketConfig; chain: ChainConfig }) {
  const auth = useAuth();
  const detail = useApi<RequestDetail>(`/api/market/requests/${encodeURIComponent(id)}`, 4000);
  const { reload } = detail;
  const [tab, setTab] = useState<Tab>("overview");

  // What the viewer may see and do depends on who is signed in: ask again when that changes.
  const seen = useRef(auth.address);
  useEffect(() => {
    if (seen.current === auth.address) return;
    seen.current = auth.address;
    reload();
  }, [auth.address, reload]);

  const d = detail.data;
  if (!d) {
    if (detail.status === 404) {
      return (
        <Card>
          <Empty title="Request not found" action={<Link to="/fund"><Button>Back to the list</Button></Link>}>
            There is no request with this id, or it is a draft that only its creator can open.
          </Empty>
        </Card>
      );
    }
    if (detail.error) return <ErrorNote>The request could not be loaded: {detail.error}</ErrorNote>;
    return <CardSkeleton rows={6} />;
  }

  const s = stageOf(d);
  const now = d.block_time ?? chain.block_time;
  const reached = d.funding.bps >= 10000 && s !== "failed";
  const raised = amount(d.funding.collected, d.token);
  const goal = amount(d.funding.goal, d.token);
  const closes = span(d.terms?.fundingDeadline, now);
  const tiers = tiersOf(d, config);
  const isOperator = (d.viewer?.roles ?? []).includes("operator");
  const hasFindings = !!(d.disclosed || d.settlement);
  const contributions = (d.donations?.length ?? 0) + (d.sponsors?.length ?? 0);
  const you = d.viewer?.contribution && toBig(d.viewer.contribution.contributed) > 0n ? d.viewer.contribution : null;
  const current: Tab = tab === "findings" && !hasFindings ? "overview" : tab;

  const sentence =
    s === "collecting" ? `${money(d.funding.remaining, d.token)} to go.${closes ? ` Funding closes ${relSpan(closes)}.` : ""}`
    : s === "draft" ? "A draft: not opened on the escrow yet, so it cannot be funded."
    : s === "failed" ? "The request did not move on in time. Every contributor can claim a full refund."
    : d.phase_label;

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-3">
            <Link to="/fund" aria-label="Back to Fund" title="Back to Fund" className="flex size-8 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface text-ink-2 transition-colors hover:border-ink hover:text-ink">
              <ArrowLeft size={16} />
            </Link>
            <h1 className="truncate text-[26px] leading-8 font-bold tracking-[-0.03em]" title={d.title}>{d.title}</h1>
            <PhasePill phase={d.phase} label={phaseShort(d)} />
            {d.demonstration && <DemoTag />}
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 pl-11 text-[13px] text-muted">
            <span className="font-mono text-[12.5px]">{d.repo}{d.commit ? `@${d.commit}` : ""}</span>
            <Dot />
            <span>{chainName(d.chain_id)}</span>
            {d.onchain_id != null && <><Dot /><span>Escrow request #{d.onchain_id}</span></>}
          </div>
        </div>
        <Segmented<Tab>
          value={current}
          onChange={setTab}
          options={[
            { id: "overview", label: "Overview" },
            { id: "terms", label: "Terms" },
            { id: "donors", label: "Donors", count: contributions || undefined },
            { id: "record", label: "On-chain" },
            ...(hasFindings ? [{ id: "findings" as const, label: "Findings", count: d.disclosed?.findings?.length || undefined }] : []),
          ]}
        />
      </div>

      {/* The money, set like an audit's verdict */}
      <div className={cx("mb-3.5 flex items-center gap-6 rounded-(--radius-card) py-3 pr-7 pl-6", reached ? "bg-brand text-on-brand" : "bg-surface")}>
        <div className={cx(TITLE, "shrink-0 text-[56px] leading-[0.9] tracking-[-0.06em] tabular-nums", s === "failed" && "text-bad")}>
          {pct(d.funding.bps)}<span className="text-[27px] tracking-[-0.03em]">%</span>
        </div>
        <div className="min-w-0 flex-1">
          <div className={cx(TITLE, "text-[20px] leading-6")}>{raised.n} of {goal.n} {goal.sym} raised</div>
          <p className={cx("mt-1 line-clamp-2 max-w-3xl text-[12.5px] leading-snug", reached ? "text-on-brand/90" : "text-muted")}>{sentence}</p>
        </div>
        <dl className="hidden shrink-0 gap-7 md:flex">
          {[
            { label: "Donors", value: donorCount(d) },
            { label: "Sponsors", value: d.sponsors?.length ?? 0 },
            { label: "Base fee", value: d.terms ? bpsPct(d.terms.baseFeeBps) : "–" },
            { label: "Top reward", value: tiers[0] ? bpsPct(tiers[0].bps) : "–" },
          ].map((x) => (
            <div key={x.label}>
              <dt className={cx("text-[11.5px] font-medium", reached ? "text-on-brand/80" : "text-muted")}>{x.label}</dt>
              <dd className={cx(TITLE, "mt-0.5 text-[22px] leading-7 whitespace-nowrap tabular-nums")}>{x.value}</dd>
            </div>
          ))}
        </dl>
      </div>

      {d.draft && <div className="mb-3.5"><FinishDraft d={d} chain={chain} reload={reload} /></div>}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Card className="min-w-0 overflow-hidden">
          <StageTrack d={d} />
          <div className="border-t border-line p-6">
            {current === "overview" && <OverviewTab d={d} chain={chain} reload={reload} />}
            {current === "terms" && <TermsTab d={d} config={config} />}
            {current === "donors" && <DonorsTab d={d} />}
            {current === "record" && <RecordTab d={d} />}
            {current === "findings" && (
              <div className="-mb-8">
                {d.disclosed && <DisclosedSection d={d} disclosed={d.disclosed} />}
                {d.settlement && <SettlementSection d={d} settlement={d.settlement} reload={reload} />}
              </div>
            )}
          </div>
        </Card>

        <div className="flex min-w-0 flex-col gap-4">
          <Card className="overflow-hidden">
            <div className="flex items-baseline justify-between gap-3 px-5 pt-4 pb-2">
              <h2 className="text-[15px] font-bold tracking-[-0.01em]">Deadlines</h2>
              {now && <span className="text-[12px] text-muted">chain time <ChainTime at={now} withTime={false} /></span>}
            </div>
            <ul className="px-2 pb-2">
              {deadlinesOf(d).map((x) => {
                const left = span(x.at, now);
                return (
                  <li key={x.id} className="flex items-center justify-between gap-3 px-3 py-2.5">
                    <span className="min-w-0">
                      <span className="block text-[13px] font-medium">{x.label}</span>
                      <span className="block text-[12px] text-muted">{x.at ? <ChainTime at={x.at} /> : "Not set yet"}</span>
                    </span>
                    {left && (
                      <span className={cx("shrink-0 rounded-[6px] px-2 py-0.5 font-mono text-[11.5px] font-semibold tabular-nums", left.past ? "bg-sunken text-muted" : "bg-ink text-on-ink")}>
                        {relSpan(left)}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          </Card>

          {you && (
            <Card className="px-5 py-4">
              <div className="text-[12.5px] font-medium text-muted">Your contribution</div>
              <div className={cx(TITLE, "mt-1 text-[26px] leading-8")}>{money(you.contributed, d.token)}</div>
              {toBig(you.matched) > 0n && <div className="mt-1 text-[12.5px] text-muted">matched with {money(you.matched, d.token)}</div>}
            </Card>
          )}

          <Card className="px-5 py-4">
            <div className="text-[12.5px] font-medium text-muted">Target</div>
            <div className={cx(TITLE, "mt-1 truncate text-[19px] leading-6 tracking-[-0.02em]")}>{d.target_contract || "Contract"}</div>
            <div className="mt-1 flex flex-wrap items-center gap-x-3 text-[12.5px]">
              {!isZeroAddress(d.target) ? <Addr value={d.target} /> : <span className="text-muted">not deployed</span>}
              {!isZeroAddress(d.target) && (
                <Link to={`/registry/${d.target}`} className="inline-flex items-center gap-0.5 font-semibold text-muted hover:text-ink">Public registry <ArrowUpRight size={13} /></Link>
              )}
            </div>
            <div className="mt-3 text-[12.5px] text-muted">{d.controller_verified ? "Project controller verified" : "Project controller not verified yet"}</div>
          </Card>

          {chain.local && isOperator && <LocalClock reload={reload} />}
        </div>
      </div>
    </div>
  );
}

const Dot = () => <span className="text-faint">·</span>;

/** Local development only: move the node's clock so embargo and challenge windows can be walked through. */
function LocalClock({ reload }: { reload: () => void }) {
  const act = useAction();
  async function travel(days: number) {
    const r = await act.run(() => api.post<{ block_time: number }>("/api/market/dev/time-travel", { seconds: days * 86400 }));
    if (r) reload();
  }
  return (
    <Card className="px-5 py-4">
      <div className="flex items-center gap-2 text-[13px] font-semibold">
        <Clock size={14} /> Local clock
      </div>
      <p className="mt-1 text-[12.5px] text-muted">Development chain only. Moves the node's clock forward; the deadlines above follow it.</p>
      <div className="mt-3 flex flex-wrap gap-2">
        {[1, 7, 31].map((n) => (
          <Button key={n} size="sm" onClick={() => travel(n)} disabled={act.busy}>+{n} {n === 1 ? "day" : "days"}</Button>
        ))}
      </div>
      <InlineError>{act.error}</InlineError>
    </Card>
  );
}
