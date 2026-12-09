/**
 * The public record of a disclosed request: its published findings, the revealed report summary
 * and the settlement as the escrow reports it. These sections exist only when the API returns
 * `disclosed` / `settlement`; before that the page shows nothing about findings at all.
 */
import { useState } from "react";
import { Button, Card, Empty } from "../components/ui";
import { api } from "../lib/api";
import { plural, titleCase } from "../lib/format";
import { fmtToken, isoDate, type Disclosed, type OnchainFinding, type RequestDetail, type Settlement } from "../lib/market";
import { useAuth, useMarket } from "../lib/wallet";
import { FindingCard } from "./FindingCard";
import { ChainTime, Hash, InlineError, Row, Rows, Section, Tx, useAction } from "./parts";
import { FixStatusPill, TierTag, VerificationBadge } from "./status";

export function DisclosedSection({ d, disclosed }: { d: RequestDetail; disclosed: Disclosed }) {
  const findings = disclosed.findings ?? [];
  return (
    <>
      <Section id="findings" title="Disclosed findings" aside={findings.length ? plural(findings.length, "finding") : undefined}>
        {findings.length === 0 ? (
          <Card><Empty title="No findings have been published for this request" /></Card>
        ) : (
          <div className="space-y-3">
            {findings.map((f) => <FindingCard key={f.id} finding={f} requestId={d.id} token={d.token} chainId={d.chain_id} blockTime={d.block_time} />)}
          </div>
        )}
      </Section>
      <ReportSection d={d} report={disclosed.report} />
    </>
  );
}

function ReportSection({ d, report }: { d: RequestDetail; report: Disclosed["report"] }) {
  const s = report?.revealed ? report.summary : null;
  if (!report) return null;
  return (
    <Section id="report" title="Report summary" aside={report.revealed ? <a className="underline underline-offset-2 hover:text-ink" href={`/api/market/reports/${d.id}/summary`} target="_blank" rel="noreferrer">Revealed summary as JSON</a> : undefined}>
      {!s ? (
        <Card><Empty title="The report summary has not been revealed yet">It is revealed once every finding in it has been published.</Empty></Card>
      ) : (
        <>
          <Rows>
            <Row label="Generated">{isoDate(s.generated_at)}</Row>
            <Row label="Repository" mono>{s.repository}{s.commit ? `@${s.commit}` : ""}</Row>
            <Row label="Findings">
              {s.findings_total ?? 0} in total
              {s.findings_by_tier && (
                <span className="text-muted">
                  {" · "}
                  {Object.entries(s.findings_by_tier).filter(([, n]) => n > 0).map(([tier, n]) => `${n} ${tier}`).join(", ") || "none with a reward tier"}
                </span>
              )}
              {s.findings_attested ? <span className="text-muted"> · {s.findings_attested} attested by an operator</span> : null}
            </Row>
            <Row label="Summary hash"><Hash value={report.summary_hash} /></Row>
            <Row label="Commitment opened"><Hash value={report.commitment} />{report.tx && <span className="ml-3 text-muted">reveal <Tx hash={report.tx} chainId={d.chain_id} /></span>}</Row>
          </Rows>
          {(s.findings?.length ?? 0) > 0 && (
            <Card className="mt-3 overflow-hidden">
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="label-micro border-b border-line text-left">
                    <th className="py-2 pl-5 font-normal">Finding</th>
                    <th className="py-2 font-normal">Tier</th>
                    <th className="py-2 font-normal">Verification</th>
                    <th className="py-2 pr-5 font-normal">Fix at report time</th>
                  </tr>
                </thead>
                <tbody>
                  {s.findings!.map((f) => (
                    <tr key={f.id} className="border-b border-line align-top last:border-0">
                      <td className="py-2.5 pr-4 pl-5">
                        <div className="font-medium">{f.title}</div>
                        <div className="font-mono text-[11.5px] text-muted">{f.id}{f.invariant ? ` · ${f.invariant}` : ""}</div>
                      </td>
                      <td className="py-2.5 pr-4 whitespace-nowrap"><TierTag name={f.tier_name} /></td>
                      <td className="max-w-[260px] py-2.5 pr-4"><VerificationBadge facts={f} /></td>
                      <td className="py-2.5 pr-5"><FixStatusPill status={f.fix_status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
          {(s.limitations?.length ?? 0) > 0 && (
            <ul className="mt-3 list-disc space-y-1 pl-5 text-[12.5px] text-muted">
              {s.limitations!.map((l) => <li key={l}>{l}</li>)}
            </ul>
          )}
        </>
      )}
    </Section>
  );
}

/* ------------------------------------------------------------------ settlement */
export function SettlementSection({ d, settlement: s, reload }: { d: RequestDetail; settlement: Settlement; reload: () => void }) {
  const auth = useAuth();
  const { config } = useMarket();
  const finalize = useAction();
  const payout = useAction();
  const [note, setNote] = useState<string | null>(null);
  // Per-finding figures are part of the disclosed record; a failed request shows the money only.
  const showFindings = d.disclosed != null;
  const rows = showFindings ? (s.findings ?? []) : [];
  const refunds = d.refunds ?? [];

  async function runFinalize() {
    const r = await finalize.run(() => api.post<{ finalized?: unknown[]; waiting?: { challenge_end: number }[] }>(`/api/market/requests/${d.id}/finalize`));
    if (!r) return;
    const done = r.finalized?.length ?? 0;
    const waiting = r.waiting?.length ?? 0;
    setNote(`${plural(done, "finding")} finalized${waiting ? `, ${waiting} still inside the challenge window` : ""}.`);
    reload();
  }

  async function runPayout() {
    const r = await payout.run(() => api.post<{ paid?: unknown[] }>(`/api/market/requests/${d.id}/withdraw-rewards`));
    if (!r) return;
    setNote(`${plural(r.paid?.length ?? 0, "reward")} paid out.`);
    reload();
  }

  return (
    <Section id="settlement" title="Settlement" aside="Amounts as the escrow reports them">
      <Rows>
        <Row label="Collected">{fmtToken(s.collected, d.token)}</Row>
        <Row label="Base fee">{fmtToken(s.base_fee, d.token)} <span className="text-muted">· {s.base_fee_paid ? "paid" : "not paid yet"}</span></Row>
        {showFindings && (
          <>
            <Row label="Reward budget">{fmtToken(s.reward_budget, d.token)}</Row>
            <Row label="Paid out">{fmtToken(s.paid_out, d.token)}</Row>
            <Row label="Left over">{fmtToken(s.leftover, d.token)}</Row>
            <Row label="Findings awaiting finalization">{s.pending_findings}</Row>
          </>
        )}
      </Rows>

      {rows.length > 0 && (
        <Card className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[620px] text-[13px]">
            <thead>
              <tr className="label-micro border-b border-line text-left">
                <th className="py-2 pl-5 font-normal">Finding key</th>
                <th className="py-2 font-normal">Tier</th>
                <th className="py-2 font-normal">Status</th>
                <th className="py-2 text-right font-normal">Reward</th>
                <th className="py-2 pr-5 pl-4 font-normal">Challenge window ends</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f: OnchainFinding) => (
                <tr key={f.key} className="border-b border-line last:border-0">
                  <td className="py-2.5 pl-5"><Hash value={f.key} head={8} tail={4} /></td>
                  <td className="py-2.5"><TierTag name={config?.tier_names?.[f.tier]} fallback={`Tier ${f.tier}`} /></td>
                  <td className="py-2.5">{titleCase(f.status)}<span className="text-muted">{f.paid ? " · paid" : ""}</span></td>
                  <td className="py-2.5 text-right font-mono text-[12.5px] tabular-nums">{fmtToken(f.reward, d.token)}</td>
                  <td className="py-2.5 pr-5 pl-4 text-[12.5px]"><ChainTime at={f.challenge_end} now={d.block_time} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      {refunds.length > 0 && (
        <Card className="mt-3 overflow-hidden">
          <div className="label-micro border-b border-line px-5 py-2">Refunds claimed</div>
          {refunds.map((r) => (
            <div key={r.tx} className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-2.5 text-[13px] last:border-0">
              <Hash value={r.to} head={8} tail={6} />
              <span className="font-mono text-[12.5px] tabular-nums">{fmtToken(r.amount, d.token)}</span>
              <Tx hash={r.tx} chainId={d.chain_id} />
            </div>
          ))}
        </Card>
      )}

      {auth.signedIn && showFindings && (
        <div className="mt-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={runFinalize} disabled={finalize.busy}>{finalize.busy ? "Finalizing" : "Finalize findings"}</Button>
            <Button onClick={runPayout} disabled={payout.busy}>{payout.busy ? "Paying out" : "Trigger reward payouts"}</Button>
            <span className="text-[12.5px] text-muted">Anyone signed in may trigger these. Rewards go to the claimant committed in each proof.</span>
          </div>
          {note && <p className="mt-2 text-[12.5px] text-ink-2">{note}</p>}
          <InlineError>{finalize.error ?? payout.error}</InlineError>
        </div>
      )}
    </Section>
  );
}
